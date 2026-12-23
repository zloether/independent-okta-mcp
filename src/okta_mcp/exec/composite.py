"""What a handler command (design §5.6) may do: the one way its code reaches Okta.

A handler gets a `Context` bound to its registry command. Every request goes through the same
GET-only `OktaClient`, URL builder (§6.4 path rule, reserved segments) and paginator (next links
kept on the operation's path) as a simple command's, and names an operation the command's
`uses` lists; any other is a bug and raises `RuntimeError`, so the registry entry is the
reviewable list of what a composite can read. An optional operation the service app lacks the
scopes for raises `Unavailable`, which the handler reports as skipped instead of failing the call
(`available` asks first). The caller's policy check has already passed before a handler runs.

A command over another's items (`fields_of`: `logs count` over `logs list`'s events) gets those
items scrubbed and cut to the caller's field limit, so nothing the handler makes of them can show
what the other command would hide, whatever shape the result has.

The paging token (`after`) is the paginator's; a handler can't set it.
"""

import logging
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from contextlib import aclosing
from dataclasses import dataclass
from typing import Any

import anyio
import anyio.lowlevel

from okta_mcp.attribution import record_target
from okta_mcp.exec.envelope import DEADLINE_HEADROOM
from okta_mcp.exec.output import FieldLimit, ScrubRules, limit_fields, scrub
from okta_mcp.exec.params import build_url, path_segment
from okta_mcp.exec.resolve import UserResolver
from okta_mcp.logs import log_internal
from okta_mcp.okta.client import OktaClient, UpstreamError, json_body
from okta_mcp.okta.paginate import Mode, PaginationError, paginate
from okta_mcp.okta.ratelimit import RateLimited
from okta_mcp.policy.engine import Engine
from okta_mcp.registry.loader import Command
from okta_mcp.registry.schema import InvalidArguments
from okta_mcp.registry.spec import Operation

INTERNAL = "internal error; the server log has the details"
OUT_OF_TIME = "not read before the call's time limit"
"""The reason of a lookup `in_time` gave up."""

WAVE_SHARE = 0.5
"""Of the time left, what one wave of optional lookups may use when another may follow it."""
_YIELD_EVERY = 25
"""Items a `stream` hands over between two chances for other tasks to run."""
_SERVER_PARAMS = frozenset({"after"})


class Unavailable(Exception):
    """The service app holds none of the operation's scope sets. The message names the
    operation and its scopes, which a handler may report (they are in the public spec);
    `needs` is the scopes alone."""

    def __init__(self, operation_id: str, needs: str) -> None:
        super().__init__(f"{operation_id} needs {needs}")
        self.needs = needs


@dataclass(frozen=True)
class Skipped:
    """Why a best-effort lookup was left out; `reason` is safe to return to the caller."""

    reason: str


async def best_effort[T](
    what: str,
    job: Callable[[], Awaitable[T]],
    log: logging.Logger,
    *,
    invalid: str | None = None,
) -> T | Skipped:
    """`job()`, or why it was skipped, so one failed lookup leaves the rest of a result
    standing: missing scopes, an Okta or paging error, a rate limit, and (with `invalid`, its
    reason) an argument the server wouldn't send. A contract bug (`RuntimeError`: an operation
    or query param the command doesn't declare) is raised, so it fails the call as design §5.6
    says; anything else is logged (type and frames only) and skipped as internal."""
    try:
        return await job()
    except Unavailable as e:
        return Skipped(f"the service app needs {e.needs}")
    except (UpstreamError, PaginationError, RateLimited) as e:
        # The message is safe to return (it never holds Okta's text for 401/403).
        return Skipped(str(e))
    except InvalidArguments as e:
        if invalid is not None:
            return Skipped(invalid)
        log_internal(log, what, e)
        return Skipped(INTERNAL)
    except RuntimeError:
        raise
    except Exception as e:
        log_internal(log, what, e)
        return Skipped(INTERNAL)


def cutoff(share: float = 1.0) -> float:
    """When optional lookups started now must stop: after `share` of the time left until
    `DEADLINE_HEADROOM` before the call's deadline. A handler that reads in waves gives each
    but the last a share under 1, so one hung lookup can't leave the later waves no time."""
    now = anyio.current_time()
    left = anyio.current_effective_deadline() - DEADLINE_HEADROOM - now
    return now + max(left, 0.0) * share


async def in_time[T](
    what: str,
    job: Callable[[], Awaitable[T]],
    log: logging.Logger,
    *,
    until: float | None = None,
    invalid: str | None = None,
) -> T | Skipped:
    """`best_effort`, given up at `until` (default `cutoff()`), so a slow optional lookup is
    skipped instead of failing, as `timeout`, a call whose main answer was already read. Not
    for a lookup the answer needs: that one should fail the call."""
    with anyio.move_on_at(cutoff() if until is None else until):
        return await best_effort(what, job, log, invalid=invalid)
    return Skipped(OUT_OF_TIME)


class Context:
    """One per handler call."""

    def __init__(
        self,
        *,
        command: Command,
        client: OktaClient,
        engine: Engine,
        resolver: UserResolver,
        org_url: str,
        max_bytes: int = 65536,
        on_user: Callable[[str, str], Awaitable[None]] | None = None,
        fields: Callable[[], FieldLimit | None] = lambda: None,
    ) -> None:
        if command.handler is None:
            raise RuntimeError("a Context is for handler commands")
        self._command = command
        self._client = client
        self._engine = engine
        self._resolver = resolver
        self._org_url = org_url
        self._fields = fields
        """The call's field limit now: a looked-up user can narrow it."""
        self._on_user = on_user
        """Embedded mode: decides the call again with a looked-up user's ID (raises
        `exec.authorize.Refused`), before the handler sees the user."""
        self.max_bytes = max_bytes
        """The result's budget (`MCP_MAX_BYTES`), envelope included: a handler that can make
        more detail than fits trims it, rather than failing as `result_too_large`."""

    @property
    def users_rechecked(self) -> bool:
        """Embedded mode: a looked-up user is decided again by ID. A handler must not answer
        a login no user has with anything but the resolver's `not_found` then: a refusal after
        the lookup answers `not_found` too, and anything else would tell the two apart."""
        return self._on_user is not None

    @property
    def fields(self) -> FieldLimit | None:
        """With `fields_of`: the item fields the caller may see (`None`: all), for a handler to
        say which of its columns are hidden. The items it reads are already cut to them."""
        return self._fields()

    def available(self, operation_id: str) -> bool:
        """The command may call it and the service app holds its scopes."""
        return self._engine.runs(self._declared(operation_id))

    def needs(self, operation_id: str) -> str:
        """What the service app would need to call it: its scope sets, any one of them."""
        op = self._declared(operation_id)
        return " or ".join(sorted(" + ".join(sorted(s)) for s in op.scope_sets))

    async def user(self, arg: str, value: object) -> dict[str, Any]:
        """The user `value` (an ID or exact login, the caller's arg `arg`) names: the
        resolver's lookup, so its rules and its `not_found` apply."""
        self._operation("getUser")
        user = await self._resolver.user(arg, value)
        user_id = user.get("id")
        if isinstance(user_id, str):
            # Before the call is decided again: a refusal's audit line names the user too.
            record_target(arg, user_id)
        if self._on_user is not None and value != user_id:
            if not isinstance(user_id, str):
                raise RuntimeError("the resolver returned a user without an ID")
            await self._on_user(arg, user_id)
        return user

    async def get(
        self,
        operation_id: str,
        path: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
    ) -> Any:
        """One resource's JSON body. Raises `Unavailable`, `InvalidArguments` (a path value the
        §6.4 rule refuses) and what `OktaClient.get` raises."""
        op = self._operation(operation_id)
        response = await self._client.get(self._url(op, path), self._params(op, params))
        body = json_body(response)
        if body is None:
            raise UpstreamError(response.status_code, "Okta's response is not JSON")
        return self._shown(op)(body)

    async def items(
        self,
        operation_id: str,
        path: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        *,
        mode: Mode,
        max_items: int,
        items_key: str | None = None,
    ) -> tuple[list[Any], bool]:
        """A list's first `max_items` items, following next links per `mode`. Returns them and
        whether Okta had more (no page past the one holding item `max_items` + 1 is fetched)."""
        out: list[Any] = []
        stream = self.stream(operation_id, path, params, mode=mode, items_key=items_key)
        async with aclosing(stream) as items:
            async for item in items:
                if len(out) == max_items:
                    return out, True
                out.append(item)
        return out, False

    async def stream(
        self,
        operation_id: str,
        path: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        *,
        mode: Mode,
        items_key: str | None = None,
    ) -> AsyncGenerator[Any]:
        """A list's items one at a time, for a handler that reduces more of them than it could
        hold. Use it in `contextlib.aclosing`."""
        op = self._operation(operation_id)
        shown = self._shown(op)
        pages = paginate(
            self._client,
            self._url(op, path),
            self._params(op, params),
            mode=mode,
            items_key=items_key,
        )
        async with aclosing(pages):
            async for item, _, index in pages:
                if index % _YIELD_EVERY == 0:
                    # A page can hold 1,000 items, each scrubbed here: let other calls run, and
                    # this one's deadline apply.
                    await anyio.lowlevel.checkpoint()
                yield shown(item)

    def _shown(self, op: Operation) -> Callable[[Any], Any]:
        """What a handler gets of an item of `op`: as `fields_of`'s command would output it."""
        of = self._command.fields_op
        if of is None or op.operation_id != of:
            return lambda item: item
        rules: ScrubRules = self._engine.scrub

        def shown(item: Any) -> Any:
            item, limit = scrub(item, rules), self._fields()
            return item if limit is None else limit_fields(item, limit)

        return shown

    def _declared(self, operation_id: str) -> Operation:
        op = self._command.uses.get(operation_id)
        if op is None:
            raise RuntimeError(f"{operation_id} is not in the command's uses")
        return op

    def _operation(self, operation_id: str) -> Operation:
        op = self._declared(operation_id)
        if not self._engine.runs(op):
            raise Unavailable(operation_id, self.needs(operation_id))
        return op

    def _url(self, op: Operation, path: Mapping[str, str] | None) -> str:
        segments = {
            name: path_segment(name, value, op.reserved.get(name, frozenset()))
            for name, value in (path or {}).items()
        }
        return build_url(self._org_url, op.path, segments)

    def _params(self, op: Operation, params: Mapping[str, str] | None) -> dict[str, str]:
        out = dict(params or {})
        for name in out:
            param = op.params.get(name)
            if param is None or param.location != "query" or name in _SERVER_PARAMS:
                raise RuntimeError(f"{op.operation_id} takes no query param {name}")
        return out


Handler = Callable[[Context, Mapping[str, Any]], Awaitable[dict[str, Any]]]
"""A handler: the call's validated args in, the result (scrubbed and size-checked by the
executor) out."""
