"""Embedding the server behind your own identity and authorization (docs/embedding.md).

This module is the supported Python interface; everything else under `okta_mcp` is private.
`build_app` returns the same stateless Streamable HTTP app `okta-mcp` serves, with the same
command validation, read-only Okta client, pagination, redaction and audit log, but who the
caller is comes from an `IdentityProvider` and what they may call from an
`AuthorizationProvider`, in place of Okta OAuth and `policy.yaml`.

Per request to `/mcp`:

1. `IdentityProvider.identify(request)` names the caller, or the request gets 401.
2. `AuthorizationProvider.visible(caller)` lists the commands the caller may discover. Tool
   lists, `okta_help`, `okta_status` and the first gate of a call use this snapshot, fetched
   again on every request: a client's cached tool list grants nothing.
3. A call that passes validation then goes to `AuthorizationProvider.authorize`, with its
   validated args, every time, a resumed page included. Only an `Allow` lets it reach Okta,
   and its `fields` limit every item returned, whatever `select` or `links` the call asks for.

   If a user arg was given as a login, `authorize` is asked once more after the lookup, with
   the user ID (`AuthorizationRequest.resolved`), before the call's own request.

Fail closed: a provider that raises, takes longer than `provider_timeout` (even if it then
returns), or returns anything but what its signature says is a refusal (401 for `identify`,
nothing visible for `visible`, `forbidden_by_policy` for `authorize`, or `not_found` for the
decision after a login lookup, as for a login that doesn't exist), and no further Okta
request is sent. Under a field limit, a search, filter or sort expression may name only
returned fields, and a `q` (or other free-text match) is refused: either could read back what
the limit hides. Arguments that raise a call to sensitive are refused in this mode. Cursors
are encrypted, so they show nothing a field limit hides.
"""

import logging
import math
import time
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable, Mapping
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar, cast

import anyio
import httpx2
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Receive, Scope, Send

from okta_mcp.app import OriginGuard, health_routes, ready_or_not
from okta_mcp.attribution import record_basis
from okta_mcp.auth.principal import Principal
from okta_mcp.config import MCP_PATH, ConfigError, load_config
from okta_mcp.exec.authorize import Granted
from okta_mcp.exec.output import field_limit
from okta_mcp.logs import event, log_internal
from okta_mcp.okta.client import new_http_client
from okta_mcp.okta.token import keep_fresh
from okta_mcp.policy.loader import EMBEDDED_GROUP
from okta_mcp.server import build_runtime, mcp_server

__all__ = [
    "Allow",
    "AuthorizationProvider",
    "AuthorizationRequest",
    "Caller",
    "ConfigError",
    "IdentityProvider",
    "Request",
    "build_app",
]

log = logging.getLogger(__name__)

UNAUTHENTICATED = "unauthenticated"
_TEXT_MAX = 256
_MAX_LABELS = 16
_LABEL_MAX = 64
_BASIS_MAX = 128
"""Labels and basis go on every audit line unhashed: these caps keep them to about 1.6 KB of
it, so a line with the most `result_ids` stays under the 16 KB log drivers split at."""
_LOG_EVERY = 60.0


def _text(value: object, what: str, limit: int = _TEXT_MAX) -> str:
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= limit
        or not value.isprintable()
        or value != value.strip()
    ):
        raise ValueError(
            f"{what} must be 1 to {limit} printable characters without surrounding spaces"
        )
    return value


def _check_labels(value: object) -> None:
    if not isinstance(value, tuple):
        raise ValueError("Caller.labels must be a tuple of strings")
    for label in cast(tuple[object, ...], value):
        _text(label, "Caller.labels", _LABEL_MAX)
    if len(set(cast(tuple[str, ...], value))) > _MAX_LABELS:
        raise ValueError(f"Caller.labels must hold at most {_MAX_LABELS} distinct labels")


def _check_basis(value: object) -> None:
    if value is not None:
        _text(value, "Allow.basis", _BASIS_MAX)


@dataclass(frozen=True)
class Caller:
    """Who a request is from, as your `IdentityProvider` verified it."""

    id: str
    """Stable and unique per person (or workload): cursors, the per-caller rate limit and
    the audit log's `uid` key on it. Never reuse one for someone else."""
    name: str | None = None
    """For display (`okta_status`, the audit log's `sub`); defaults to `id`. Set it to
    something a person recognizes, such as an email or login, when `id` is an opaque number."""
    client_id: str | None = None
    """The client or gateway credential the request came through, if any (audit log)."""
    labels: tuple[str, ...] = ()
    """Your names for the access this caller has, such as the role names your permission
    service returned: `okta_status` shows them as `roles`, and each audit line logs them as
    `labels`. Display only, and shown to the caller: never read for authorization, which is
    `visible`'s and `authorize`'s alone. At most 16 distinct labels of up to 64 characters;
    duplicates are dropped and the rest sorted. A bad value raises `ValueError`, so the
    request is 401 if it happens in `identify`. Empty: `okta_status` shows the internal role,
    `embedded`."""

    def __post_init__(self) -> None:
        _text(self.id, "Caller.id")
        if self.name is not None:
            _text(self.name, "Caller.name")
        if self.client_id is not None:
            _text(self.client_id, "Caller.client_id")
        _check_labels(self.labels)


@dataclass(frozen=True)
class AuthorizationRequest:
    """One call, after validation and before any Okta request."""

    caller: Caller
    domain: str
    """Registry domain: `groups` for the `okta_groups` tool."""
    command: str
    """Command in that domain: `get`."""
    args: Mapping[str, Any]
    """The validated args, read-only, named as `okta_help` names them (`{"group": "00g…"}`).
    The target is as the caller wrote it: a `user` arg may be a login, looked up in Okta only
    after you allow the call, and then decided again with `resolved`."""
    resumed: bool
    """The call carries a cursor from an earlier page of the same command and args."""
    resolved: Mapping[str, str]
    """Each user arg given as a login → the user ID it names. Empty on the first decision of
    a new call; filled on the decision after the lookup, and on a resumed call (from the
    cursor). Decide by these IDs if your policy is by ID."""


@dataclass(frozen=True)
class Allow:
    """Your `authorize`'s grant. Return `None` to refuse."""

    fields: tuple[str, ...] | None = None
    """Dotted paths (`id`, `profile.name`) of each result item that may leave the server, after
    redaction; everything else is dropped before `select` or `links` read the item. Keys match
    ignoring case, as Okta reads attribute names. `None`: no limit. `()`: empty items. Under a
    limit, a call's search expressions may name only these fields, and `q` is refused. Raises
    `ValueError` for a path with `*` or an empty segment."""
    basis: str | None = None
    """Why you allowed this call, for the audit log only, such as the rule or role that matched
    in your permission service. Each allowing decision's is logged in the line's `basis` list,
    in order, once each; a call decided twice (after a login lookup) can have two, and a call
    refused after an allowing decision (the second decision, or the field-limit check) keeps
    it, so the line shows what allowed it before the refusal. Never shown to the caller and
    never read for anything else. Up to 128 printable characters: `ValueError` otherwise."""

    def __post_init__(self) -> None:
        if self.fields is not None:
            if not isinstance(self.fields, tuple):  # pyright: ignore[reportUnnecessaryIsInstance]
                raise ValueError("Allow.fields must be a tuple of dotted paths or None")
            field_limit(self.fields)
        _check_basis(self.basis)


class IdentityProvider(Protocol):
    async def identify(self, request: Request) -> Caller | None:
        """Verify the request (headers, client address, URL; the body is not readable here)
        and return its caller, or `None` for 401. Verify every credential you rely on: a
        gateway's own and, separately, the identity of the person it acts for."""
        ...


class AuthorizationProvider(Protocol):
    async def visible(self, caller: Caller) -> Iterable[tuple[str, str]]:
        """The (domain, command) pairs this caller may discover. Called on every request;
        cache in your provider if your permission service needs it. Unknown pairs are
        ignored. Visibility never authorizes a call on its own."""
        ...

    async def authorize(self, request: AuthorizationRequest) -> Allow | None:
        """Decide one call. Called on every call, a resumed page included, after the command
        passed `visible` and validation and before any Okta request; and again, with
        `resolved` filled, after a login given as a user arg has been looked up."""
        ...


_caller: ContextVar[Caller | None] = ContextVar("okta_mcp_embed_caller", default=None)
_principal: ContextVar[Principal | None] = ContextVar("okta_mcp_embed_principal", default=None)

T = TypeVar("T")


class _Invalid(Exception):
    """A provider returned something its signature doesn't allow."""


_MAX_GRANTS = 10_000
"""Most entries read from `visible`: far more than the registry has commands, so a longer
result (an endless generator, say) is a provider bug, refused."""


class _Bounded:
    """Run a provider call, and the check of what it returns, under a deadline. An exception,
    a failed check or the deadline is `None`, logged by type only and at most once a minute
    per provider method, since callers can repeat them. Once the deadline has fired the result
    is refused even if the provider swallowed the cancellation and returned."""

    def __init__(self, timeout: float, monotonic: Callable[[], float] = time.monotonic) -> None:
        self.timeout = timeout
        self.monotonic = monotonic
        self.last: dict[str, float] = {}

    def _log(self, where: str, reason: str, e: BaseException | None = None) -> None:
        now = self.monotonic()
        if now - self.last.get(where, -math.inf) < _LOG_EVERY:
            return
        self.last[where] = now
        if e is not None:
            log_internal(log, f"embed provider {where}", e)
        log.warning(
            "embed provider %s failed (%s); refused",
            where,
            reason,
            extra=event("embed_provider_failed", provider=where, reason=reason),
        )

    async def __call__(
        self, where: str, call: Callable[[], Awaitable[object]], check: Callable[[object], T]
    ) -> T | None:
        """`check(await call())`, or `None`. `check` raises `_Invalid` for a result it
        refuses; `None` from the provider is passed to it too."""
        result: T | None = None
        try:
            with anyio.move_on_after(self.timeout) as scope:
                result = check(await call())
        except _Invalid:
            self._log(where, "invalid")
            return None
        except Exception as e:
            self._log(where, "error", e)
            return None
        if scope.cancel_called:
            self._log(where, "timeout")
            return None
        return result


def _caller_of(value: object) -> Caller | None:
    if value is None:
        return None
    if type(value) is not Caller:
        raise _Invalid
    try:
        _check_labels(value.labels)  # again: they go on every audit line unhashed
    except ValueError:
        raise _Invalid from None
    return value


def _grants(value: object) -> frozenset[tuple[str, str]]:
    """`visible`'s result as grants. Raises `_Invalid` unless it is an iterable of at most
    `_MAX_GRANTS` (str, str) pairs; whatever iterating it raises passes through."""
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Iterable):
        raise _Invalid
    out: set[tuple[str, str]] = set()
    for n, entry in enumerate(cast(Iterable[object], value)):
        if n >= _MAX_GRANTS or not isinstance(entry, tuple):
            raise _Invalid
        pair = cast(tuple[object, ...], entry)
        if len(pair) != 2 or not all(isinstance(x, str) for x in pair):
            raise _Invalid
        out.add(cast(tuple[str, str], pair))
    return frozenset(out)


def _allow_of(value: object) -> Allow | None:
    if value is None:
        return None
    if type(value) is not Allow:
        raise _Invalid
    try:
        _check_basis(value.basis)  # again: it goes on the audit line unhashed
    except ValueError:
        raise _Invalid from None
    return value


class _IdentityGate:
    """ASGI app around the SDK's `/mcp` endpoint: identify, snapshot the grants, and hold
    both in context variables for the handlers (`_current`, `_Authorize`)."""

    def __init__(
        self,
        app: ASGIApp,
        identity: IdentityProvider,
        authorization: AuthorizationProvider,
        bounded: _Bounded,
    ) -> None:
        self.app = app
        self.identity = identity
        self.authorization = authorization
        self.bounded = bounded

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            raise RuntimeError("the /mcp endpoint serves HTTP only")
        request = Request(scope)  # no `receive`: the body stays the SDK's to read
        caller = await self.bounded("identify", lambda: self.identity.identify(request), _caller_of)
        if caller is None:
            response = JSONResponse({"error": UNAUTHENTICATED}, status_code=401)
            await response(scope, receive, send)
            return
        grants = await self.bounded("visible", lambda: self.authorization.visible(caller), _grants)
        if grants is None:
            grants = frozenset[tuple[str, str]]()
        principal = Principal(
            uid=caller.id,
            sub=caller.name or caller.id,
            groups=frozenset({EMBEDDED_GROUP}),
            client_id=caller.client_id,
            grants=grants,
            labels=frozenset(caller.labels) or None,
        )
        caller_token = _caller.set(caller)
        principal_token = _principal.set(principal)
        try:
            await self.app(scope, receive, send)
        finally:
            _principal.reset(principal_token)
            _caller.reset(caller_token)


def _current() -> Principal:
    """The handlers' caller: raises (the fixed internal error) outside `_IdentityGate`."""
    principal = _principal.get()
    if principal is None:
        raise RuntimeError("no identified caller in the request context")
    return principal


class _Authorize:
    """The executor's `Authorizer`: the provider's `authorize`, fail closed."""

    def __init__(self, authorization: AuthorizationProvider, bounded: _Bounded) -> None:
        self.authorization = authorization
        self.bounded = bounded

    async def __call__(
        self,
        principal: Principal,
        domain: str,
        command: str,
        args: Mapping[str, Any],
        *,
        resumed: bool,
        resolved: Mapping[str, str],
    ) -> Granted | None:
        caller = _caller.get()
        if caller is None or caller.id != principal.uid:
            return None
        request = AuthorizationRequest(
            caller=caller,
            domain=domain,
            command=command,
            args=args,
            resumed=resumed,
            resolved=resolved,
        )
        result = await self.bounded(
            "authorize", lambda: self.authorization.authorize(request), _allow_of
        )
        if result is None:
            return None
        if result.basis is not None:
            record_basis(result.basis)
        return Granted(fields=None if result.fields is None else field_limit(result.fields))


def _gate(app: Starlette, gate: Callable[[ASGIApp], ASGIApp]) -> None:
    routes = [r for r in app.router.routes if isinstance(r, Route) and r.path == MCP_PATH]
    if len(routes) != 1:
        raise RuntimeError(f"expected one SDK route at {MCP_PATH}, found {len(routes)}")
    routes[0].app = gate(routes[0].app)


def build_app(
    *,
    identity: IdentityProvider,
    authorization: AuthorizationProvider,
    environ: Mapping[str, str] | None = None,
    provider_timeout: float = 5.0,
    okta_transport: httpx2.AsyncBaseTransport | None = None,
    show_org_url: bool = True,
) -> Starlette:
    """The ASGI app: `/mcp`, `/healthz` and `/readyz` (ready once the service token is in
    hand). Serve it with any ASGI server, lifespan on; the lifespan keeps the service token
    fresh and closes the Okta client.

    Configuration comes from `environ` (default `os.environ`) as for `okta-mcp`
    (docs/runbook.md), but for the variables this mode replaces: `MCP_POLICY_FILE`,
    `MCP_ISSUER`, `MCP_PUBLIC_URL`, `MCP_ALLOWED_CLIENT_IDS` and dev mode are refused.
    `MCP_ALLOWED_ORIGINS` still applies. Raises `ConfigError` (its `errors` lists every
    problem) for a bad configuration, before anything is served.

    `provider_timeout` bounds each provider call, in seconds. `show_org_url=False` leaves
    `OKTA_ORG_URL` out of `okta_status` (and its tool description), for a deployment whose
    callers shouldn't learn which Okta org it reads; it hides nothing else, such as an Okta
    URL in a result's links. `okta_transport` is for tests: an `httpx2` transport that stands
    in for Okta."""
    if not 0 < provider_timeout <= 60:
        raise ValueError("provider_timeout must be over 0 and at most 60 seconds")
    config = load_config(environ, embedded=True)
    bounded = _Bounded(provider_timeout)
    http = new_http_client(okta_transport)
    runtime = build_runtime(
        config, http, authorizer=_Authorize(authorization, bounded), show_org_url=show_org_url
    )
    server = mcp_server(runtime, _current)
    mcp = server.streamable_http_app(
        streamable_http_path=MCP_PATH,
        stateless_http=True,
        json_response=True,
        # As in `okta_mcp.app`: `OriginGuard` does this, for every route.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    _gate(mcp, lambda endpoint: _IdentityGate(endpoint, identity, authorization, bounded))
    has_token = ready_or_not(runtime.tokens.ready)

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncGenerator[None]:
        try:
            async with anyio.create_task_group() as tg:
                tg.start_soon(keep_fresh, runtime.tokens)
                async with mcp.router.lifespan_context(mcp):
                    yield
                tg.cancel_scope.cancel()
        finally:
            await http.aclose()

    return Starlette(
        routes=[*health_routes(has_token), Mount("", app=mcp)],
        middleware=[Middleware(OriginGuard, allowed=config.allowed_origins)],
        lifespan=lifespan,
    )
