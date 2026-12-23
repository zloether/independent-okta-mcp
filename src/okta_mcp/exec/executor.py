"""One tool call, from the caller's request to the response text (design §5.5, §5.6, §7).

The order of the steps is a security property:

1. The command must be in `Engine.permitted(principal)`, else `forbidden_by_policy`. This comes
   before anything reads the args, so a command the caller can't use doesn't name its args in
   an `invalid_arguments` message.
2. The args are validated: the command's schema and the §6.4 path rule (`params.check_args`),
   then `select`, `links`, `limit` and `cursor`. The policy engine reads arg names, and the
   value of an expression arg, so it must not see args the schema hasn't passed.
3. With a cursor: the cursor must fit a resumable list call, and `Cursors.open` checks it is
   this caller's, for this command and these args.
4. `Engine.check` on the validated args. Only `ALLOWED` goes on; every other verdict, including
   one this module doesn't know, is a refusal. In embedded mode the executor's `Authorizer` then
   decides on the same args, cursor or not; only a `Granted` goes on, and its field limit holds
   for every item the call returns, whatever `select` or `links` ask for. Under a limit the
   args must not read back what it hides (`authorize.within_limit`). A user arg given as a
   login is decided again with the ID it resolved to, before the call's own request.
5. Then, and only then, Okta: the `user_id` resolver (first calls only: a cursor holds resolved
   path params), then the request, under the call's deadline. A refused call sends nothing, so
   the resolver can't tell a caller whether a login exists; on an allowed call that looked a
   login up, Okta's 404 gets the resolver's own `not_found` (`_not_found`), so it can't tell an
   unknown login from an unassigned one.

Along the way the call records, for its audit line (`okta_mcp.attribution`, plan 10.5): the ID
each path arg names (`targets`, a login once it resolves, before the call is decided again with
it), the IDs of the items returned (`result_ids`, when on), and on a resumed page the request
ID of the chain's first call. None of it changes what the call does.

Every failure becomes a `Failure` with a §5.5 code and a message safe to return. Anything
unexpected is `internal_error`, with the exception's type and frames, never its message, in the
server log.
"""

import copy
import enum
import json
import logging
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, cast
from urllib.parse import quote

import anyio
import httpx2

from okta_mcp.attribution import (
    RESULT_ID_MAX,
    mark_result_ids_truncated,
    record_parent,
    record_result_id,
    record_target,
)
from okta_mcp.auth.principal import Principal
from okta_mcp.exec.authorize import Authorizer, Granted, Refused, covered, narrower, within_limit
from okta_mcp.exec.composite import Context, Handler
from okta_mcp.exec.cursor import (
    NOT_VALID,
    RESUMED_WARNING,
    SEAL_OVERHEAD,
    CursorError,
    Cursors,
    Resume,
    after,
    path_params,
    resumable,
    resume_url,
)
from okta_mcp.exec.envelope import (
    DEADLINE_HEADROOM,
    UNFOLLOWED_WARNING,
    UNPAGED_WARNING,
    ResultTooLarge,
    item_result,
    list_budget,
    list_result,
)
from okta_mcp.exec.output import FieldLimit, columns
from okta_mcp.exec.params import build_request, check_args
from okta_mcp.exec.resolve import NOT_FOUND, USER_ID, NotFound, UserResolver
from okta_mcp.handlers import HANDLERS
from okta_mcp.logs import log_internal, request_id
from okta_mcp.okta import ratelimit
from okta_mcp.okta.client import OktaClient, UpstreamError, json_body
from okta_mcp.okta.paginate import Mode, PaginationError, paginate
from okta_mcp.okta.ratelimit import RateLimited
from okta_mcp.policy.engine import Engine, Verdict
from okta_mcp.registry.loader import Command, Registry
from okta_mcp.registry.schema import InvalidArguments

log = logging.getLogger(__name__)

FORBIDDEN = "the command or an argument is not permitted by policy"
"""The one sentence for `forbidden_by_policy` (§5.5): no role names, no other commands."""
UNAVAILABLE = "the server's Okta service app can't run this command; contact the MCP administrator"
INTERNAL = "internal error; the server log has the details"
TOO_LONG = "the args make the request too long; shorten them"
EXPRESSION = (
    "a search, filter or sort expression can't be read: use attribute names in dotted segments, "
    "the operators eq ne gt ge lt le sw co ew pr and or not, true false null, numbers, "
    "parentheses, single spaces and double-quoted values without backslashes; a sort takes one "
    "attribute name"
)
ARGS_ONLY = "this command takes only args: no select, links, limit or cursor"
"""`invalid_arguments` for a handler command called with list options."""
CURSOR_MAX = 90_000
"""Longest cursor read, in characters. A cursor holds one page's query string, which httpx2's
64 KiB URL limit bounds, base64-encoded (x 4/3) with a small header; anything longer can't be
one of ours, and is refused before the tag is computed over it."""
_CURSOR_QUERY_MAX = CURSOR_MAX * 3 // 4 - 1024
"""Longest query a resumable list may send: its cursor (~4/3 of it, plus the payload's other
fields, under 1 KiB) must fit `CURSOR_MAX`."""
_ATTRIBUTES_SHOWN = 20
_LOGGED_NAME = 64
"""Characters of a caller-sent domain or command name a log line may carry."""


class Code(enum.StrEnum):
    """The error codes of design §5.5."""

    INVALID_ARGUMENTS = "invalid_arguments"
    FORBIDDEN_BY_POLICY = "forbidden_by_policy"
    UNAVAILABLE = "unavailable"
    NOT_FOUND = "not_found"
    UPSTREAM_ERROR = "upstream_error"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    RESULT_TOO_LARGE = "result_too_large"
    INTERNAL_ERROR = "internal_error"


@dataclass(frozen=True)
class Success:
    text: str
    """The response envelope (§7.1): one compact JSON text."""


@dataclass(frozen=True)
class Failure:
    code: Code
    message: str
    """Safe to return to the caller."""
    reason: str | None = None
    """For the audit log's `reason`, when the executor knows it better than the audit log can
    work out (`provider_refused`). Never returned to the caller."""

    def text(self, request_id: str) -> str:
        """The error envelope (§5.5, T1 §3.4). `request_id` comes from the server (4.1)."""
        error = {"code": self.code.value, "message": self.message, "request_id": request_id}
        return json.dumps({"error": error}, separators=(",", ":"))


Outcome = Success | Failure


@dataclass(frozen=True)
class Call:
    """One `tools/call`. `domain` is the registry domain the tool serves (`tool_name`). The
    other fields are as the client sent them, so the executor checks their types."""

    principal: Principal
    domain: str
    command: str
    args: object = field(default_factory=dict[str, Any])
    select: object = None
    links: object = False
    limit: object = None
    cursor: object = None


def expression_args(command: Command) -> list[str]:
    """The command's `attribute_expression` args, the ones `search_attributes` govern."""
    return [
        name
        for name, arg in command.entry.args.items()
        if arg.arg_rule is not None and arg.arg_rule.attribute_expression
    ]


def searchable(engine: Engine, principal: Principal, command: Command) -> str:
    """What the principal's roles let them name in an expression on this command (§5.5). Also
    `okta_help`'s line for a command with expression args. Only those args are role-checked:
    a `reviewed` filter is not, so the message names the args it is about."""
    names = engine.search_attributes(principal, command.domain, command.name)
    # The roles' field limit narrows the list; embedded mode's, which only the call's decision
    # gives, narrows it further, so that one is only noted.
    fields = engine.fields(principal, command.domain, command.name)
    if fields is not None and "*" not in names:
        names = frozenset(a for a in names if covered(a, fields))
    limited = principal.grants is not None
    note = "; under a field limit, only fields the results return" if limited else ""
    # A registry closed set (`arg_rule.attributes`) narrows every role's list, `*` included.
    # The loader gives a command's expression args one set or none. Shown in full and in
    # registry order: it is public and fixed, and lists the most useful first.
    closed = next(
        (
            r.attributes
            for a in expression_args(command)
            if (r := command.entry.args[a].arg_rule) is not None and r.attributes is not None
        ),
        None,
    )
    if closed is not None:
        shown = [
            a
            for a in closed
            if ("*" in names and (fields is None or covered(a, fields))) or a in names
        ]
        cap = len(closed)
    elif "*" in names and fields == ():
        shown, cap = [], 0  # an empty limit returns nothing to name
    elif "*" in names:
        if fields is not None:
            within = ", ".join(".".join(p) for p in fields)
            return (
                "expressions may name only returned fields, or attributes under them that "
                f"results don't redact: {within}"
            )
        if limited:
            return "expressions may name attributes that results don't redact" + note
        return "expressions may name any attribute that results don't redact"
    else:
        shown, cap = sorted(names), _ATTRIBUTES_SHOWN
    if not shown:
        args = " or ".join(expression_args(command)) or "an expression"
        return f"your roles allow no {args} on this command"
    more = len(shown) - cap
    listed = ", ".join(shown[:cap]) + (f" (+{more})" if more > 0 else "")
    return f"expressions may name only: {listed}{note}"


def tool_name(domain: str) -> str:
    """The MCP tool for a registry domain (§5.1): `network-zones` → `okta_network_zones`.
    Domain names are kebab-case, so this is one-to-one. Cursors are bound to it."""
    return "okta_" + domain.replace("-", "_")


@dataclass(frozen=True)
class _Options:
    args: dict[str, Any]
    cols: tuple[str, ...] | None
    links: bool
    limit: int
    resume: Resume | None
    lookups: dict[str, str] = field(default_factory=dict[str, str])
    """The resolver's per-call cache: non-empty once it looked a login up on this call."""
    grant: "_Grant | None" = None
    """Embedded mode: the call's grant, once the authorizer has given one."""
    fields: FieldLimit | None = None
    """The field limit the caller's roles set (`Engine.fields`), once the call is allowed."""

    @property
    def result_fields(self) -> FieldLimit | None:
        """The call's field limit: embedded mode's grant, which starts from the roles' limit
        and only narrows, else the roles'."""
        return self.fields if self.grant is None else self.grant.fields


@dataclass
class _Grant:
    """One call's grant in embedded mode. `fields` only narrows: each further decision
    (`again`, after a login resolves) keeps what both allow."""

    fields: FieldLimit | None
    again: Callable[[Mapping[str, str]], Awaitable[None]]
    """Decide again with these resolved user IDs (arg → ID); raises `Refused`."""


NOT_FOUND_HELD = NOT_FOUND + ", or what the call's other args name doesn't hold that user"
"""`not_found` for a resolved command with another path param (`apps get-user`)."""


def _not_found(command: Command) -> str:
    """One `not_found` message per command, for the resolver's miss and for Okta's 404 after a
    lookup alike, so a caller can't tell a login that exists nowhere from one that exists but
    isn't, say, assigned to the app it named (8.1 sweep)."""
    path_args = [a for a in command.entry.args.values() if a.path_param is not None]
    return NOT_FOUND if len(path_args) == 1 else NOT_FOUND_HELD


PROVIDER_REFUSED = "provider_refused"
"""Audit `reason` for a call embedded mode's authorizer refused."""


def _resumed_ids(command: Command, options: _Options) -> dict[str, str]:
    """On a resumed call, each user arg given as a login → the ID its cursor holds."""
    if options.resume is None:
        return {}
    out: dict[str, str] = {}
    for name, arg in command.entry.args.items():
        if arg.resolve == "user_id" and arg.path_param is not None and name in options.args:
            held = options.resume.path_params.get(arg.path_param)
            if held is not None and held != options.args[name]:
                out[name] = held
    return out


def _gets_user(command: Command) -> bool:
    """`users get`: a simple command on getUser, whose path value Okta reads as an ID, a
    login or a login shortname."""
    return command.handler is None and command.op().operation_id == "getUser"


def _user_ids(command: Command, args: Mapping[str, Any]) -> list[str]:
    """The ID-shaped path values the caller sent (the values the policy decided on)."""
    return [
        value
        for name, arg in command.entry.args.items()
        if arg.path_param is not None
        and isinstance(value := args.get(name), str)
        and USER_ID.fullmatch(value) is not None
    ]


def _reads_logins(command: Command) -> list[str]:
    """`resolve: user_id` args whose operation reads the path value as a login too (the spec
    says "login" for it, as for listUserGroups' `id` or `userIdOrLogin`), so Okta may also take
    an ID-shaped value as a login shortname."""
    if command.operation is None:
        return []
    out: list[str] = []
    for name, arg in command.entry.args.items():
        if arg.resolve != "user_id" or arg.path_param is None:
            continue
        param = command.operation.params.get(arg.path_param)
        if param is not None and (
            "login" in param.description.lower() or "login" in param.name.lower()
        ):
            out.append(name)
    return out


def _same_user(command: Command, args: Mapping[str, Any], body: Any) -> None:
    """`users get` with a value shaped like a user ID answers only with that user. Okta's
    getUser also reads the value as a login shortname, so a login whose local part merely looks
    like an ID would otherwise answer for an ID the policy (or provider) decided on. Raises
    `NotFound`, the resolver's answer for a user that isn't there."""
    for value in _user_ids(command, args):
        if not isinstance(body, dict) or cast(dict[str, Any], body).get("id") != value:
            raise NotFound(NOT_FOUND)


def _on_user(grant: _Grant) -> Callable[[str, str], Awaitable[None]]:
    async def on_user(arg: str, user_id: str) -> None:
        await grant.again({arg: user_id})

    return on_user


def _logged(name: object) -> str:
    return repr(name[:_LOGGED_NAME]) if isinstance(name, str) else type(name).__name__


async def _replay(items: list[tuple[Any, str, int]]) -> AsyncGenerator[tuple[Any, str, int]]:
    for item in items:
        yield item


def _item_id(item: Any) -> str | None:
    """An item's top-level `id`, if it is a string: all `result_ids` keeps of an item."""
    if isinstance(item, dict) and isinstance(value := cast(dict[str, Any], item).get("id"), str):
        return value
    return None


def _known_targets(command: Command, options: _Options) -> None:
    """Record the targets known before any Okta request: path values given as IDs (a user
    arg's login waits for its lookup), and on a resumed call the IDs its cursor holds."""
    for name, arg in command.entry.args.items():
        if arg.path_param is None:
            continue
        if options.resume is not None and (held := options.resume.path_params.get(arg.path_param)):
            record_target(name, held)
            continue
        value = options.args.get(name)
        if not isinstance(value, str):
            continue
        if (arg.resolve == "user_id" or _gets_user(command)) and not USER_ID.fullmatch(value):
            continue
        record_target(name, value)


def _resolves(command: Command) -> bool:
    return command.handler is not None or any(
        a.resolve is not None for a in command.entry.args.values()
    )


class Executor:
    """One per process, built at startup. Results are scrubbed with `Engine.scrub`, the rules
    the policy was checked against. Raises `ValueError` for a configuration no call could
    work under: a `call_timeout` a list can't fit in, no `resolver` while a command has a
    `resolve` arg or a handler, or a handler command whose handler isn't in `handlers`
    (default: `okta_mcp.handlers.HANDLERS`). `authorizer` is embedded mode's call-time
    check (`okta_mcp.exec.authorize`); without one, `Engine.check` alone decides.
    `result_ids_max` > 0 records up to that many returned items' IDs per call for the audit
    log (`MCP_AUDIT_RESULT_IDS`); none if a scrub rule names a top-level `id`."""

    def __init__(
        self,
        *,
        registry: Registry,
        engine: Engine,
        client: OktaClient,
        cursors: Cursors,
        resolver: UserResolver | None,
        org_url: str,
        default_limit: int,
        max_items: int,
        max_bytes: int,
        call_timeout: float,
        handlers: Mapping[str, Handler] = HANDLERS,
        authorizer: Authorizer | None = None,
        result_ids_max: int = 0,
    ) -> None:
        if not 0 < default_limit <= max_items:
            raise ValueError("default_limit must be from 1 to max_items")
        if call_timeout < 2 * DEADLINE_HEADROOM:
            # A resumable list stops DEADLINE_HEADROOM before the deadline; with less than
            # that again left to read in, every list would time out or come back cut.
            raise ValueError(f"call_timeout must be at least {2 * DEADLINE_HEADROOM:g} s")
        commands = [c for d in registry.domains.values() for c in d.commands.values()]
        if resolver is None and any(
            _resolves(c) or (authorizer is not None and _gets_user(c)) for c in commands
        ):
            raise ValueError("a command resolves users, so the executor needs a resolver")
        missing = sorted(
            f"{c.domain} {c.name}" for c in commands if c.handler and c.handler not in handlers
        )
        if missing:
            raise ValueError(f"no handler for {', '.join(missing)}")
        self._handlers = handlers
        self._registry = registry
        self._engine = engine
        self._client = client
        self._cursors = cursors
        self._resolver = resolver
        self._org_url = org_url
        self._default_limit = default_limit
        self._max_items = max_items
        self._max_bytes = max_bytes
        self._call_timeout = call_timeout
        self._authorizer = authorizer
        # A redacted field never reaches the audit log either.
        scrubbed = any(chain == ("id",) for chain, _ in engine.scrub.chains)
        self._result_ids = 0 if scrubbed else result_ids_max

    def _record_result_ids(self, ids: list[str | None]) -> None:
        """Record the IDs (`_item_id`) of the items the call returns; call only once the result
        is built, so a call that fails part-way names none. An item without a string `id`
        (None) is skipped; one longer than `RESULT_ID_MAX` (no Okta object ID is) flags the list
        incomplete instead, which keeps the line's size bounded in `full` mode."""
        for value in ids:
            if value is None:
                continue
            if len(value) > RESULT_ID_MAX:
                mark_result_ids_truncated()
            else:
                record_result_id(value, self._result_ids)

    async def execute(self, call: Call) -> Outcome:
        """The response for `call`. Never raises, except for cancellation by the caller."""
        token = ratelimit.principal.set(call.principal.uid)
        try:
            return await self._execute(call)
        except (InvalidArguments, CursorError) as e:
            return Failure(Code.INVALID_ARGUMENTS, str(e))
        except httpx2.InvalidURL as e:
            # Raised by the client before anything is sent, for a URL its args make too long
            # (combined or non-ASCII args can pass the per-arg bound). Logged by type only, so
            # a path-rule regression relabelled as the caller's error still leaves a trace.
            log.debug("request URL refused by the HTTP client: %s", type(e).__name__)
            return Failure(Code.INVALID_ARGUMENTS, TOO_LONG)
        except Refused as e:
            if e.not_found is not None:
                return Failure(Code.NOT_FOUND, e.not_found, reason=PROVIDER_REFUSED)
            return Failure(Code.FORBIDDEN_BY_POLICY, FORBIDDEN, reason=PROVIDER_REFUSED)
        except NotFound as e:
            return Failure(Code.NOT_FOUND, str(e))
        except (UpstreamError, PaginationError) as e:
            return Failure(Code.UPSTREAM_ERROR, str(e))
        except RateLimited as e:
            return Failure(Code.RATE_LIMITED, str(e))
        except ResultTooLarge as e:
            return Failure(Code.RESULT_TOO_LARGE, str(e))
        except TimeoutError:
            return Failure(Code.TIMEOUT, f"the call took longer than {self._call_timeout:g} s")
        except Exception as e:
            # `OriginError`, `RuntimeError` (a DPoP token without a key, a URL off its
            # template, no principal for the limiter) and anything else. The message may hold
            # data, so only the type and the frames are logged.
            log_internal(log, f"{_logged(call.domain)} {_logged(call.command)}", e)
            return Failure(Code.INTERNAL_ERROR, INTERNAL)
        finally:
            ratelimit.principal.reset(token)

    async def _execute(self, call: Call) -> Outcome:
        principal = call.principal
        # Typed `str`, but from the client: refused as an unknown command is, before anything
        # uses them as names.
        if not isinstance(cast(object, call.domain), str) or not isinstance(
            cast(object, call.command), str
        ):
            return Failure(Code.FORBIDDEN_BY_POLICY, FORBIDDEN)
        if not principal.uid:
            # A cursor binds the uid and the limiter keys on it: an empty one would be shared.
            raise RuntimeError("principal without a uid")
        # 1. Permitted at all, before the args are read.
        if (call.domain, call.command) not in self._engine.permitted(principal):
            return Failure(Code.FORBIDDEN_BY_POLICY, FORBIDDEN)
        command = self._registry.domains[call.domain].commands[call.command]
        # 2 and 3. Validate everything the caller sent; open the cursor.
        options = self._options(call, command)
        _known_targets(command, options)
        if options.resume is not None:
            record_parent(options.resume.origin)
        # 4. The policy decision on those args; only ALLOWED goes on.
        verdict = self._engine.check(principal, call.domain, call.command, options.args)
        match verdict:
            case Verdict.ALLOWED:
                pass
            case Verdict.FORBIDDEN:
                return Failure(Code.FORBIDDEN_BY_POLICY, self._forbidden(call, command, options))
            case Verdict.INVALID:
                return Failure(Code.INVALID_ARGUMENTS, self._unreadable(call, command))
            case Verdict.UNAVAILABLE:
                return Failure(Code.UNAVAILABLE, UNAVAILABLE)
            case _:  # pyright: ignore[reportUnnecessaryComparison]
                raise RuntimeError("unknown policy verdict")
        options = replace(options, fields=self._engine.fields(principal, call.domain, call.command))
        if self._authorizer is not None:
            options = replace(options, grant=await self._grant(call, command, options))
        # 5. Okta, under the call's deadline.
        try:
            with anyio.fail_after(self._call_timeout):
                if command.handler is not None:
                    return Success(await self._composite(command, options))
                if command.is_list:
                    return Success(await self._list(call, command, options))
                return Success(await self._item(command, options))
        except NotFound:
            if command.handler is not None:
                raise  # the resolver's answer, or the handler's own for another object
        except UpstreamError as e:
            # Okta's own 404 after a lookup gets the resolver's answer. An ID given as is, or a
            # cursor (which never resolves), keeps Okta's text: no lookup to give away. (`users get`
            # with an ID-shaped value answers `not_found` in `_item`, before this.)
            if e.status != 404 or not options.lookups:
                raise
        raise NotFound(_not_found(command))

    def _options(self, call: Call, command: Command) -> _Options:
        check_args(command, call.args)
        if not isinstance(call.args, dict):  # the schema's `type: object` should have said so
            raise InvalidArguments("args must be an object")
        # A copy, so the args checked are the args sent, whatever holds the caller's dict.
        args = dict(cast(dict[str, Any], call.args))  # pyright: ignore[reportUnknownMemberType]
        if command.handler is not None:
            # One shaped result: nothing to page, project or resume.
            if call.select is not None or call.links is not False or call.limit is not None:
                raise InvalidArguments(ARGS_ONLY)
            if call.cursor is not None:
                raise CursorError(NOT_VALID)
            return _Options(args, None, False, self._default_limit, None)
        if call.select is not None and not isinstance(call.select, str):
            raise InvalidArguments("select must be a string")
        cols = columns(call.select, command.entry.view)
        if command.is_list and resumable(command, args):
            self._query_fits(command, args)
        if not isinstance(call.links, bool):
            raise InvalidArguments("links must be true or false")
        limit = self._limit(call.limit)
        resume = None
        if call.cursor is not None:
            if (
                not isinstance(call.cursor, str)
                or len(call.cursor) > CURSOR_MAX
                or not resumable(command, args)
            ):
                # Not a cursor, or a single resource or a list that is never resumed with
                # these args: no cursor of this call's could exist.
                raise CursorError(NOT_VALID)
            resume = self._cursors.open(
                call.cursor,
                uid=call.principal.uid,
                tool=tool_name(call.domain),
                command=call.command,
                args=args,
            )
        return _Options(args, cols, call.links, limit, resume)

    def _query_fits(self, command: Command, args: Mapping[str, Any]) -> None:
        """A resumable list's cursor carries the page's query string, and every row is charged
        for it, so long query args (each within its own bound) can fill `max_bytes` with cursor
        and fail as `result_too_large` after an Okta request (2.10 F3). Refused here instead,
        before any request, at a quarter of `max_bytes` once URL-encoded (the cursor is ~4/3 of
        it). The real encoding may differ by a little; the byte budget still backs this up."""
        size = 0
        for name, value in args.items():
            if command.entry.args[name].query is None:
                continue
            values = cast(list[object], value) if isinstance(value, list) else [value]
            size += sum(len(quote(str(v), safe="")) for v in values)
        # A cursor is ~4/3 of its query and must stay under `CURSOR_MAX`, which `_options`
        # enforces on the way back in, whatever `max_bytes` allows.
        budget = min(self._max_bytes // 4, _CURSOR_QUERY_MAX) - SEAL_OVERHEAD
        if size > budget:
            raise InvalidArguments(
                f"the query args are too long for a list: at most {budget} characters together "
                "once URL-encoded; shorten them"
            )

    def _limit(self, limit: object) -> int:
        if limit is None:
            return self._default_limit
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 0 < limit <= self._max_items
        ):
            raise InvalidArguments(f"limit must be an integer from 1 to {self._max_items}")
        return limit

    def _forbidden(self, call: Call, command: Command, options: _Options) -> str:
        """`FORBIDDEN`, and when an expression arg is what was refused, what the caller may
        name in one: their own roles' `search_attributes` for this command, which they may
        call. The engine gives no reason, so the call is checked again without the expression
        args: still forbidden means another arg (or the command) is the cause."""
        expressions = {
            name
            for name in options.args
            if (arg := command.entry.args.get(name)) is not None
            and arg.arg_rule is not None
            and arg.arg_rule.attribute_expression
        }
        if not expressions:
            return FORBIDDEN
        rest = {k: v for k, v in options.args.items() if k not in expressions}
        if self._engine.check(call.principal, call.domain, call.command, rest) is Verdict.FORBIDDEN:
            return FORBIDDEN
        return f"{FORBIDDEN}; {searchable(self._engine, call.principal, command)}"

    def _unreadable(self, call: Call, command: Command) -> str:
        return f"{EXPRESSION}; {searchable(self._engine, call.principal, command)}"

    async def _ask(
        self, call: Call, options: _Options, resolved: Mapping[str, str]
    ) -> FieldLimit | None:
        """One decision of the authorizer's; raises `Refused` unless it is a `Granted`."""
        authorizer = cast(Authorizer, self._authorizer)
        granted = await authorizer(
            call.principal,
            call.domain,
            call.command,
            MappingProxyType(copy.deepcopy(options.args)),
            resumed=options.resume is not None,
            resolved=MappingProxyType(dict(resolved)),
        )
        if type(granted) is not Granted:
            raise Refused
        return granted.fields

    async def _grant(self, call: Call, command: Command, options: _Options) -> _Grant:
        """Embedded mode's first decision, before any Okta request: on a resumed call with the
        user IDs the cursor holds, else with none resolved yet."""

        # After a lookup: a refusal answers as a login that doesn't exist would.
        hidden = NOT_FOUND if command.handler is not None else _not_found(command)

        async def again(resolved: Mapping[str, str]) -> None:
            try:
                decided = await self._ask(call, options, resolved)
            except Refused:
                raise Refused(hidden) from None
            # Narrowed against the grant as it is now, after the await, so two decisions in
            # flight at once can't undo each other's limit.
            fields = narrower(grant.fields, decided)
            if not within_limit(command, options.args, fields):
                raise Refused(hidden)
            grant.fields = fields

        known = _resumed_ids(command, options)
        grant = _Grant(narrower(options.fields, await self._ask(call, options, known)), again)
        if not within_limit(command, options.args, grant.fields):
            raise Refused
        return grant

    async def _resolved(self, command: Command, options: _Options) -> dict[str, Any]:
        if not _resolves(command):
            return options.args
        # `__init__` refused a missing resolver while any command resolves.
        resolver = cast(UserResolver, self._resolver)
        if options.grant is not None and options.resume is None:
            # Embedded mode decided on the ID the caller sent; an endpoint that also reads a
            # login shortname could answer for another user whose login looks like it, so the
            # ID must name a user (one getUser, which checks `id`), else `not_found`. A resumed page
            # was checked on its first.
            for name in _reads_logins(command):
                value = options.args.get(name)
                if isinstance(value, str) and USER_ID.fullmatch(value):
                    await resolver.user(name, value)
        out = await resolver.resolve(command, options.args, options.lookups)
        for name, arg in command.entry.args.items():
            if arg.resolve == "user_id" and isinstance(out.get(name), str):
                record_target(name, out[name])
        if options.grant is not None:
            looked_up = {
                name: out[name]
                for name, arg in command.entry.args.items()
                if arg.resolve == "user_id" and name in out and out[name] != options.args[name]
            }
            if looked_up:
                await options.grant.again(looked_up)
        return out

    async def _by_login(self, command: Command, options: _Options, grant: _Grant) -> Any | None:
        """Embedded mode's `users get` with a login: Okta's getUser also takes a login
        shortname, so the value goes through the resolver's exact-login lookup instead, the
        call is decided again by the ID it names, and the user the lookup returned is the
        result (one request, as without embedding). `None` for a value shaped like an ID,
        which the caller fetches as usual (and `_same_user` checks)."""
        (name,) = [n for n, a in command.entry.args.items() if a.path_param is not None]
        value = options.args.get(name)
        if not isinstance(value, str) or USER_ID.fullmatch(value):
            return None
        user = await cast(UserResolver, self._resolver).user(name, value)
        options.lookups[value] = cast(str, user["id"])  # `user` checked it is a user ID
        record_target(name, options.lookups[value])
        await grant.again({name: options.lookups[value]})
        return user

    async def _composite(self, command: Command, options: _Options) -> str:
        """A handler command's result: whatever the handler returns, scrubbed and held to
        `max_bytes` like a single resource. The field limit filters its result paths, or, for a
        command over another's items (`fields_of`), the items as the handler reads them: its
        result has other paths, so there the limit must have been checked on the args."""
        over_items = command.fields_op is not None
        if over_items and not within_limit(command, options.args, options.result_fields):
            raise RuntimeError("a field-limited call reached its handler unchecked")
        context = Context(
            command=command,
            client=self._client,
            engine=self._engine,
            resolver=cast(UserResolver, self._resolver),  # `__init__` refused None
            org_url=self._org_url,
            max_bytes=self._max_bytes,
            on_user=None if options.grant is None else _on_user(options.grant),
            fields=lambda: options.result_fields,
        )
        result = await self._handlers[cast(str, command.handler)](context, options.args)
        return item_result(
            result,
            self._engine.scrub,
            links=False,
            cols=None,
            max_bytes=self._max_bytes,
            fields=None if over_items else options.result_fields,
        )

    async def _item(self, command: Command, options: _Options) -> str:
        body = None
        if options.grant is not None and _gets_user(command):
            body = await self._by_login(command, options, options.grant)
        if body is None:
            args = await self._resolved(command, options)
            url, params = build_request(command, args, self._org_url)
            try:
                response = await self._client.get(url, params)
            except UpstreamError as e:
                # An ID nobody has answers as an ID someone's login merely looks like
                # (`_same_user`), so neither tells whether such a login exists.
                if e.status == 404 and _gets_user(command) and _user_ids(command, options.args):
                    raise NotFound(NOT_FOUND) from None
                # Only around this command's own request: a lookup's 500 says nothing of it.
                if e.status == 500 and command.entry.hint_500 is not None:
                    message = f"{str(e).removesuffix('.')}. {command.entry.hint_500}"
                    raise UpstreamError(e.status, message) from None
                raise
            body = json_body(response)
            if body is None:
                raise UpstreamError(response.status_code, "Okta's response is not JSON")
            if _gets_user(command):
                _same_user(command, options.args, body)
        if _gets_user(command) and isinstance(body, dict):
            # A login or shortname Okta looked up itself: the user it answered with.
            found = cast(dict[str, Any], body).get("id")
            (name,) = [n for n, a in command.entry.args.items() if a.path_param is not None]
            if isinstance(found, str) and USER_ID.fullmatch(found):
                record_target(name, found)
        text = item_result(
            body,
            self._engine.scrub.adding(command.entry.redact),
            links=options.links,
            cols=options.cols,
            max_bytes=self._max_bytes,
            fields=options.result_fields,
        )
        if self._result_ids:
            self._record_result_ids([_item_id(body)])
        return text

    async def _list(self, call: Call, command: Command, options: _Options) -> str:
        entry = command.entry
        args = options.args
        items: AsyncGenerator[tuple[Any, str, int]]
        cut_by_okta = False
        unfollowed = False
        unpaged = any(a in args for a in entry.unpaged_args)
        resume = options.resume
        # `response_override: wrapped` (V8): Okta may send the wrapper's list as null.
        null_items = (
            entry.response_override is not None and entry.response_override.kind == "wrapped"
        )
        key = entry.items_key
        caveat = () if entry.caveat is None else (entry.caveat,)
        # Before the resolver and any page: a `select` long enough to fill `max_bytes` with the
        # envelope alone fails without an Okta request. Reserved at the most warnings it can get.
        list_budget(
            cols=options.cols,
            limit=options.limit,
            max_bytes=self._max_bytes,
            warnings=(
                *caveat,
                *(
                    (RESUMED_WARNING,)
                    if resume
                    else (UNPAGED_WARNING,)
                    if unpaged
                    else (UNFOLLOWED_WARNING,)
                    if entry.paginate == "none"
                    else ()
                ),
            ),
        )
        if resume is not None:
            # No resolver: the cursor's path params are the resolved ones.
            url = resume_url(command, resume, self._org_url)
            items = after(
                paginate(
                    self._client, url, mode=entry.paginate, items_key=key, null_items=null_items
                ),
                resume.skip,
            )
            bound: Mapping[str, str] = resume.path_params
            warnings: tuple[str, ...] = (RESUMED_WARNING,)
        else:
            resolved = await self._resolved(command, options)
            url, params = build_request(command, resolved, self._org_url)
            if unpaged:
                # One page, links ignored. Read whole first, so the cut is judged on the page
                # Okta returned, not on how much of it `limit` or the byte budget lets out.
                page = [
                    x
                    async for x in paginate(
                        self._client, url, params, mode="none", items_key=key, null_items=null_items
                    )
                ]
                cut_by_okta = len(page) >= cast(int, entry.page_size)
                items = _replay(page)
            elif entry.paginate == "none":
                # One page by the spec (no `after`), read whole: if Okta sends a next link
                # anyway (a newer API than the pinned spec), the list is cut, not complete.
                more: list[bool] = []
                page = [
                    x
                    async for x in paginate(
                        self._client,
                        url,
                        params,
                        mode="none",
                        items_key=key,
                        null_items=null_items,
                        on_unfollowed=lambda: more.append(True),
                    )
                ]
                unfollowed = bool(more)
                items = _replay(page)
            else:
                mode: Mode = entry.paginate
                items = paginate(
                    self._client, url, params, mode=mode, items_key=key, null_items=null_items
                )
            bound = path_params(command, resolved)
            warnings = ()
        issue = (
            self._cursors.issuer(
                uid=call.principal.uid,
                tool=tool_name(call.domain),
                command=call.command,
                args=args,
                path_params=bound,
                # The chain's first call: this one, or the one the cursor came from.
                origin=resume.origin if resume is not None else request_id.get() or "",
            )
            if resumable(command, args) and not unfollowed
            else None
        )
        if unfollowed:
            cut_by_okta = True
            warnings = (UNFOLLOWED_WARNING,)
        returned: list[str | None] = []
        text = await list_result(
            items,
            self._engine.scrub.adding(command.entry.redact),
            links=options.links,
            cols=options.cols,
            limit=options.limit,
            max_bytes=self._max_bytes,
            next_cursor=issue,
            warnings=(*caveat, *warnings),
            cut_by_okta=cut_by_okta,
            fields=options.result_fields,
            on_row=(lambda item: returned.append(_item_id(item))) if self._result_ids else None,
        )
        if self._result_ids:
            self._record_result_ids(returned)
        return text
