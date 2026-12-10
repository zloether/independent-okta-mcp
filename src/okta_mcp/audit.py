"""The audit log (design §12.3): one JSON line per `tools/call`, `tool_denied` for a policy
refusal, `tool_call` for everything else.

What a line may hold:

- Who: `uid`, `sub`, `client_id` and the caller's roles (the policy's: `embedded` in embedded
  mode, where the embedder's display names for the caller, if any, are `labels`, and the
  `basis` its `authorize` gave each decision that allowed the call is `basis`). Okta's own
  System Log attributes every call to the service app, so this is the only per-human record
  (§10).
- What: the tool and command, the args and options. Caller-sent names (a tool or command that
  doesn't exist) are cut to 64 characters. Args are logged only for a command that exists, and
  only the ones it declares; an undeclared key is counted, never named. An arg whose name a
  scrub.yaml rule names is `[redacted]`. A value is cut to `VALUE_MAX` characters of its JSON.
  A cursor is never logged, only that one was sent: it carries the page's query string.
  `MCP_AUDIT_ARGS=hash` replaces each arg value with a keyed hash (`hash_key`), so equal values
  can be matched across lines without the log holding them. Such a line names its key in a
  `key_id` field (`key_id()`), so lines from before and after a key rotation can be told apart.
- Which records (plan 10.5, from `okta_mcp.attribution`): `targets`, the ID each path arg
  named (a user given as a login is its user ID), the same canonical form whatever the caller
  typed; with `MCP_AUDIT_RESULT_IDS` on, `result_ids`, the IDs of the items returned, capped
  and flagged `result_ids_truncated`; on a resumed page, `parent_request_id`, the chain's first
  call. Targets and result IDs are hashed in hash mode, as arg values are, so an ID sent as an
  arg and the same ID as a target hash alike.
- How it went: the outcome (`ok` or the error code), the last Okta status, the Okta requests
  sent and Okta's request IDs for them (`okta_request_ids`, capped and flagged; Okta's values,
  not the caller's, so never hashed), items, bytes and truncation from the envelope, and the
  duration.

Never a result body, a token or a key. Each line is written before the result is returned: if
it can't be written, the call fails (`AuditError`) rather than go unrecorded.
"""

import hashlib
import hmac
import json
import logging
import os
import sys
import time
from collections.abc import Callable, Collection, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, cast

# Re-exported: the server opens a call's stats here, and the client records into them.
from okta_mcp.attribution import CallStats as CallStats
from okta_mcp.attribution import collect as collect
from okta_mcp.attribution import record_sent as record_sent
from okta_mcp.auth.principal import Principal
from okta_mcp.exec.executor import Code, Failure, Success, tool_name
from okta_mcp.exec.output import REDACTED, ScrubRules, scrub
from okta_mcp.policy.engine import Engine
from okta_mcp.registry.loader import Registry

log = logging.getLogger(__name__)

NAME_MAX = 64
"""Characters of a caller-sent tool or command name a line carries."""
VALUE_MAX = 512
"""Characters of one arg value's JSON a line carries."""
CUT = "…[cut]"
HASH_LABEL = b"okta-mcp audit args v1"
KEY_ID_LABEL = b"okta-mcp audit key id v1"
KEY_ID_HEX = 12
DERIVED_KEY = (
    "MCP_AUDIT_HASH_KEY: unset, so MCP_AUDIT_ARGS=hash uses a key derived from MCP_CURSOR_KEY,"
    " and rotating the cursor key changes every hash"
)

_HELP = "okta_help"
_STATUS = "okta_status"
_OPTIONS = ("select", "links", "limit")

ArgsMode = Literal["full", "hash"]
Reason = Literal[
    "unknown_tool",
    "tool_not_permitted",
    "command_not_permitted",
    "args_not_permitted",
    "provider_refused",
]


class AuditError(Exception):
    """The audit line couldn't be written."""


class Sink(Protocol):
    def write(self, s: str, /) -> object: ...
    def flush(self) -> object: ...


def hash_key(secret: bytes) -> bytes:
    """The key `MCP_AUDIT_ARGS=hash` uses, derived under its own label from
    `MCP_AUDIT_HASH_KEY`, or from `MCP_CURSOR_KEY` when that is unset (as before plan 10.5),
    so neither configured key itself keys anything else. Rotating the key it derives from
    changes every hash."""
    return hmac.new(secret, HASH_LABEL, hashlib.sha256).digest()


def key_id(key: bytes) -> str:
    """`key_id` on a hash-mode line: a keyed fingerprint of the hash key, naming it without
    revealing it."""
    return hmac.new(key, KEY_ID_LABEL, hashlib.sha256).hexdigest()[:KEY_ID_HEX]


def hash_text(key: bytes, text: str) -> str:
    """A hash-mode value: `hmac:` + 128 bits of HMAC-SHA256 of `text` (a value's JSON) under
    `key` (`hash_key`)."""
    return "hmac:" + hmac.new(key, text.encode(), hashlib.sha256).hexdigest()[:32]


def hash_value(key: bytes, value: object) -> str:
    """What a hash-mode line holds for `value` sent as an arg, or logged as a target or result
    ID: the hash of its compact JSON (`okta-mcp audit-hash` computes it for investigators)."""
    return hash_text(key, json.dumps(value, sort_keys=True, separators=(",", ":")))


def key_warning(args_mode: ArgsMode, audit_hash_key_set: bool) -> str | None:
    """The startup warning for hash mode keyed from the cursor key, if it applies: logged by
    `warn_key` when the sink is opened, printed by `okta-mcp --check`."""
    return DERIVED_KEY if args_mode == "hash" and not audit_hash_key_set else None


def warn_key(args_mode: ArgsMode, audit_hash_key_set: bool) -> None:
    """Log `key_warning`'s warning, if it applies, as `open_sink` logs its own."""
    if warning := key_warning(args_mode, audit_hash_key_set):
        log.warning(warning)


OTHERS_CAN_ACCESS = "MCP_AUDIT_LOG: the file is readable or writable by others than its owner"


def open_sink(target: str, *, stdio: bool) -> Sink:
    """`MCP_AUDIT_LOG`: `stdout`, `stderr` or a file path (appended to, one line per write).
    Over stdio, stdout is the transport, so `stdout` means stderr. Raises `OSError` for a file
    that can't be opened."""
    if target == "stderr" or (target == "stdout" and stdio):
        return sys.stderr
    if target == "stdout":
        return sys.stdout
    # Owner-only when created: full-mode args are PII (§12.3). An existing file keeps its mode,
    # which is the operator's choice; one others can read is warned about.
    fd = os.open(Path(target), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    if os.fstat(fd).st_mode & 0o077:
        log.warning(OTHERS_CAN_ACCESS)
    return os.fdopen(fd, "a", encoding="utf-8", buffering=1)


def probe_sink(target: str) -> str | None:
    """For `okta-mcp --check`: raise the `OSError` `open_sink(target)` would, without creating
    the file or writing to it, and return the warning it would log, if any. An existing file
    is opened for appending and closed (`O_NONBLOCK`, so a FIFO with no reader fails rather
    than blocks); for a new one, the directory must exist and let this process create files.
    A dangling symlink is refused, though `open_sink` would create its target."""
    if target in ("stdout", "stderr"):
        return None
    path = Path(target)
    if os.path.lexists(path):
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NONBLOCK)
        try:
            mode = os.fstat(fd).st_mode
        finally:
            os.close(fd)
        return OTHERS_CAN_ACCESS if mode & 0o077 else None
    if not path.parent.is_dir():
        raise FileNotFoundError(target)
    if not os.access(path.parent, os.W_OK | os.X_OK):
        raise PermissionError(target)
    return None


def cannot_open(e: OSError) -> str:
    """The startup error for an audit file `open_sink` or `probe_sink` refused. The type only:
    an `OSError`'s message holds the path."""
    return f"MCP_AUDIT_LOG: cannot open the file ({type(e).__name__})"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    return value if len(value) <= NAME_MAX else value[:NAME_MAX] + CUT


class AuditLog:
    """One per process. `sink` gets one line per call; `clock` and `now` are for tests."""

    def __init__(
        self,
        sink: Sink,
        *,
        registry: Registry,
        engine: Engine,
        args_mode: ArgsMode,
        key: bytes,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], str] = _now,
    ) -> None:
        self._sink = sink
        self._registry = registry
        self._engine = engine
        self._mode: ArgsMode = args_mode
        self._key = key
        self.key_id = key_id(key)
        self._clock = clock
        self._now = now
        self._domains = {tool_name(d): d for d in registry.domains}
        self._redacted = _arg_names(engine.scrub)
        self._tools = frozenset(self._domains) | {_HELP, _STATUS}

    def start(self) -> float:
        return self._clock()

    def record(
        self,
        *,
        request_id: str,
        principal: Principal,
        tool: object,
        arguments: object,
        outcome: object,
        started: float,
        stats: CallStats,
    ) -> None:
        """Write the line for one call. `tool` and `arguments` are as the client sent them;
        `outcome` is what `Tools.call` returned (`Success`, `okta_mcp.tools.Text` or `Failure`),
        or None for a call cancelled before it returned. Raises `AuditError` if the line can't
        be written."""
        given: Mapping[str, object] = (
            cast(Mapping[str, object], arguments) if isinstance(arguments, dict) else {}
        )
        line: dict[str, Any] = {
            "ts": self._now(),
            "event": "tool_call",
            "request_id": request_id,
            "uid": principal.uid,
            "sub": principal.sub,
            "client_id": principal.client_id,
            "roles": sorted(self._engine.roles(principal)),
            "tool": self._caller_name(tool, self._tools),
        }
        if principal.labels is not None:
            line["labels"] = sorted(principal.labels)
        domain = self._domains.get(tool) if isinstance(tool, str) else None
        command = given.get("command")
        if tool == _HELP:
            target = given.get("tool")
            names = self._commands(self._domains.get(target) if isinstance(target, str) else None)
            known = {"tool": frozenset(self._domains), "command": names}
            line["args"] = {
                k: self._caller_name(given[k], known[k]) for k in ("tool", "command") if k in given
            }
        elif domain is not None:
            line["command"] = self._caller_name(command, self._commands(domain))
            self._call_args(line, domain, command, given)
        if outcome is None:
            line["outcome"] = "cancelled"
        elif isinstance(outcome, Failure):
            line["outcome"] = outcome.code.value
            if outcome.reason == "provider_refused":
                # Embedded mode: also a `not_found` answer after a login lookup (it hides that
                # the login exists), still a denial here.
                line["event"] = "tool_denied"
                line["reason"] = "provider_refused"
            elif outcome.code is Code.FORBIDDEN_BY_POLICY:
                line["event"] = "tool_denied"
                line["reason"] = self._reason(principal, tool, domain, command, given)
        else:
            line["outcome"] = "ok"
            text = cast(str, getattr(outcome, "text", ""))
            line["bytes"] = len(text.encode())
            if isinstance(outcome, Success):
                _envelope(line, text)
        if self._mode == "hash":
            line["key_id"] = self.key_id
        self._attribution(line, stats)
        line["status"] = stats.status
        line["okta_requests"] = stats.okta_requests
        line["duration_ms"] = round((self._clock() - started) * 1000)
        try:
            self._sink.write(json.dumps(line, separators=(",", ":")) + "\n")
            self._sink.flush()
        except (OSError, ValueError) as e:
            # The message names the file, never the line.
            raise AuditError(type(e).__name__) from None

    def _attribution(self, line: dict[str, Any], stats: CallStats) -> None:
        if stats.targets:
            line["targets"] = {k: self._value(v) for k, v in sorted(stats.targets.items())}
        if stats.result_ids is not None:
            line["result_ids"] = [self._value(v) for v in stats.result_ids]
            if stats.result_ids_truncated:
                line["result_ids_truncated"] = True
        if stats.parent_request_id is not None:
            line["parent_request_id"] = stats.parent_request_id
        if stats.okta_request_ids:
            line["okta_request_ids"] = list(stats.okta_request_ids)
            if stats.okta_request_ids_truncated:
                line["okta_request_ids_truncated"] = True
        if stats.basis:
            # The embedder's own text, not the caller's: never hashed, as `labels`.
            line["basis"] = list(stats.basis)
            if stats.basis_truncated:
                line["basis_truncated"] = True

    # --- args ----------------------------------------------------------------------------

    def _call_args(
        self, line: dict[str, Any], domain: str, command: object, given: Mapping[str, object]
    ) -> None:
        commands = self._registry.domains[domain].commands
        cmd = commands.get(command) if isinstance(command, str) else None
        if cmd is None:
            return  # an unknown command's args are the caller's, not ours to name
        sent = given.get("args", {})
        if isinstance(sent, dict):
            declared = cmd.entry.args
            args: dict[str, Any] = {}
            unknown = 0
            for key, value in cast(dict[object, object], sent).items():
                if not isinstance(key, str) or key not in declared:
                    unknown += 1
                elif key.lower() in self._redacted:
                    args[key] = REDACTED
                else:
                    args[key] = self._value(value, key)
            line["args"] = dict(sorted(args.items()))
            if unknown:
                line["unknown_args"] = unknown
        elif "args" in given:
            line["args"] = "invalid"
        options: dict[str, Any] = {}
        for key in _OPTIONS:
            if key in given:
                value = given[key]
                options[key] = (
                    self._caller_name(value, ()) if isinstance(value, str) else _scalar(value)
                )
        if "cursor" in given:
            options["cursor"] = True
        if options:
            line["options"] = options

    def _commands(self, domain: str | None) -> Collection[str]:
        if domain is None:
            return ()
        return self._registry.domains[domain].commands.keys()

    def _caller_name(self, value: object, known: Collection[str]) -> str | None:
        """A tool or command name, or `select`, as the caller sent it: as is if it is one of
        ours, else cut to `NAME_MAX`, or hashed in hash mode (it is free text, so it could
        hold what an arg would)."""
        if not isinstance(value, str):
            return None
        if value in known:
            return value
        if self._mode == "hash":
            # Hashed as an arg value is (its JSON), so the same text matches wherever it was sent.
            return self._hash(json.dumps(value, sort_keys=True, separators=(",", ":")))
        return _name(value)

    def _hash(self, text: str) -> str:
        return hash_text(self._key, text)

    def _value(self, value: object, key: str | None = None) -> object:
        try:
            if key is not None and self._mode == "full" and isinstance(value, dict | list):
                # Caller input, not an Okta result, but a credential object passed inside an
                # arg by mistake gets the same key-name redaction results do, the arg's own
                # name as the first key (`credentials.password.value`). The JWK members (`q`,
                # `k`) are redacted here too: over-redaction of rejected input only. A secret
                # sent as a plain string isn't caught: `hash` mode is for that.
                value = scrub({key: value}, self._engine.scrub)[key]
            text = json.dumps(value, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError, AttributeError):  # AttributeError: a non-string key
            return "invalid"
        if self._mode == "hash":
            return self._hash(text)
        if len(text) <= VALUE_MAX:
            return value
        return text[:VALUE_MAX] + CUT

    # --- denials -------------------------------------------------------------------------

    def _reason(
        self,
        principal: Principal,
        tool: object,
        domain: str | None,
        command: object,
        given: Mapping[str, object],
    ) -> Reason:
        """Which check refused it, from the same `Engine.permitted` the call used."""
        permitted = self._engine.permitted(principal)
        if tool == _HELP:
            # Help is refused only for a target the caller can't call or that doesn't exist;
            # the same reasons as a call to that target.
            target = given.get("tool")
            domain = self._domains.get(target) if isinstance(target, str) else None
            command = given.get("command")
        if domain is None:
            return "unknown_tool"
        if not any(d == domain for d, _ in permitted):
            return "tool_not_permitted"
        if not isinstance(command, str) or (domain, command) not in permitted:
            return "command_not_permitted"
        return "args_not_permitted"


# Private JWK members (scrub.yaml): response fields only. `q` is also the search arg on ten
# commands, whose text the log keeps.
_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})


def _arg_names(rules: ScrubRules) -> frozenset[str]:
    """Single-key scrub paths, but the JWK members: an arg so named is redacted from the log."""
    return frozenset(
        chain[0] for chain, _ in rules.chains if len(chain) == 1 and chain[0] not in _JWK_MEMBERS
    )


def _scalar(value: object) -> object:
    if value is None or isinstance(value, bool | int | float):
        return value
    return "invalid"


def _envelope(line: dict[str, Any], text: str) -> None:
    """`items` and `truncated` from a list envelope (`count`), `items: 1` for a single
    resource. `okta_status` is a `Success` too, with no `untrusted` key: nothing is added."""
    try:
        envelope = json.loads(text)
    except ValueError:
        return
    if not isinstance(envelope, dict) or "untrusted" not in envelope:
        return
    body = cast(dict[str, Any], envelope)
    count = body.get("count")
    line["items"] = count if isinstance(count, int) and not isinstance(count, bool) else 1
    line["truncated"] = body.get("truncated", False)
