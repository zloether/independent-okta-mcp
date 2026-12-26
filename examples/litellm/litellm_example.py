"""A reference embedder (docs/embedding-litellm.md): `okta_mcp.embed` behind a LiteLLM gateway,
which signs each request with the user's identity (its MCP JWT signer). Users sign in to
LiteLLM; no Okta token is involved.

- `SignerVerifier` checks LiteLLM's token: RS256 from its JWKS, `iss`, `aud` and age.
- `LiteLLMIdentity` names the caller by `sub`, the LiteLLM user ID, and refuses any ID that
  `LITELLM_USERS` doesn't list.
- `UserPermissions` maps listed users to roles and roles to commands: a toy permission
  service. It allows a call only if LiteLLM signed the token for that same tool.

Run it (with the Okta variables from docs/runbook.md, but no MCP_POLICY_FILE, MCP_ISSUER,
MCP_PUBLIC_URL or MCP_ALLOWED_CLIENT_IDS):

    LITELLM_ISSUER=https://litellm.example.com \\
    LITELLM_JWKS_URL=https://litellm.example.com/.well-known/jwks.json \\
    LITELLM_AUDIENCE=okta-mcp \\
    LITELLM_ROLES='{"readers": ["users get", "groups get"]}' \\
    LITELLM_USERS='{"alice": ["readers"]}' \\
        uv run python examples/litellm/litellm_example.py

Imports only the supported interface, `okta_mcp.embed`.
"""

import contextlib
import json
import os
import re
import time
from collections.abc import Callable, Iterable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, cast

import anyio
import httpx2
import jwt
from starlette.types import ASGIApp

from okta_mcp.embed import (
    Allow,
    AuthorizationProvider,
    AuthorizationRequest,
    Caller,
    IdentityProvider,
    Request,
    build_app,
)

TOKEN_MAX = 16 * 1024
LEEWAY = 30
MAX_AGE = 300
"""Oldest `iat` accepted, in seconds: the signer's default `ttl_seconds`."""
JWKS_TTL = 3600.0
JWKS_RETRY = 60.0
JWKS_RETRY_FAILED = 5.0
"""After a failed fetch, for a `kid` not held: a blip at startup mustn't lock everyone out."""
JWKS_TIMEOUT = 3.0
"""Under `build_app`'s provider timeout (5 s), so a slow fetch fails here, not `identify`."""
LABELS_MAX = 16
LABEL_MAX = 64
BASIS_MAX = 128
TEXT_MAX = 256
NOT_PEOPLE = frozenset({"litellm-proxy", "default_user_id"})
"""What LiteLLM puts in `sub` for a caller with no user, and for its master key: shared by
everyone who holds one, so never a person."""

_HTTPS = re.compile(r"https://[a-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?")
_LOOPBACK = re.compile(r"http://(localhost|127\.0\.0\.1)(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?")

type Roles = Mapping[str, frozenset[tuple[str, str]]]


# --- settings -------------------------------------------------------------------------------


@dataclass(frozen=True)
class Settings:
    issuer: str
    """The signer's `issuer`, compared exactly."""
    jwks_url: str
    audience: str
    """The signer's `audience`."""
    roles: Roles
    """Role name → the (domain, command) pairs it grants."""
    users: Mapping[str, frozenset[str]]
    """LiteLLM user ID → role names."""


def _lists(name: str, text: str) -> dict[str, list[str]]:
    """A non-empty JSON object of name to a list of strings. Raises `ValueError`."""
    try:
        loaded: object = json.loads(text)
    except ValueError:
        loaded = None
    if not isinstance(loaded, dict) or not loaded:
        raise ValueError(f"{name}: a JSON object of names to lists")
    parsed: dict[str, list[str]] = {}
    for key, values in cast(dict[str, object], loaded).items():
        if not isinstance(values, list) or not all(
            isinstance(v, str) for v in cast(list[object], values)
        ):
            raise ValueError(f"{name}: each entry is a name and a list of strings")
        parsed[key] = cast(list[str], values)
    return parsed


def parse_roles(text: str) -> dict[str, frozenset[tuple[str, str]]]:
    """`{"<role>": ["<domain> <command>", ...]}`. Raises `ValueError`."""
    roles: dict[str, frozenset[tuple[str, str]]] = {}
    for name, commands in _lists("LITELLM_ROLES", text).items():
        if not 0 < len(name) <= LABEL_MAX or not name.isprintable() or name != name.strip():
            # A role's name becomes a `Caller.label`, which refuses anything else (a 401).
            raise ValueError(f"LITELLM_ROLES: names are 1 to {LABEL_MAX} printable characters")
        pairs: set[tuple[str, str]] = set()
        for entry in commands:
            parts = entry.split()
            if len(parts) != 2:
                raise ValueError(f"LITELLM_ROLES: {name}: entries are '<domain> <command>'")
            pairs.add((parts[0], parts[1]))
        roles[name] = frozenset(pairs)
    return roles


def parse_users(text: str, roles: Roles) -> dict[str, frozenset[str]]:
    """`{"<LiteLLM user ID>": ["<role>", ...]}`. Raises `ValueError`."""
    users: dict[str, frozenset[str]] = {}
    for user, held in _lists("LITELLM_USERS", text).items():
        if not user or user in NOT_PEOPLE:
            raise ValueError(f"LITELLM_USERS: {user!r} is not one person")
        if unknown := sorted(set(held) - set(roles)):
            raise ValueError(f"LITELLM_USERS: {user}: not in LITELLM_ROLES: {', '.join(unknown)}")
        users[user] = frozenset(held)
    return users


def load_settings(env: Mapping[str, str]) -> Settings:
    """Raises `ValueError` naming every problem."""
    errors: list[str] = []
    issuer = env.get("LITELLM_ISSUER", "")
    if not issuer:
        errors.append("LITELLM_ISSUER: the signer's issuer")
    jwks_url = env.get("LITELLM_JWKS_URL", "")
    if not _HTTPS.fullmatch(jwks_url) and not _LOOPBACK.fullmatch(jwks_url):
        # Whoever can answer this URL decides who every caller is.
        errors.append("LITELLM_JWKS_URL: https (http only on a loopback host)")
    audience = env.get("LITELLM_AUDIENCE", "")
    if not audience:
        errors.append("LITELLM_AUDIENCE: the signer's audience")
    roles: dict[str, frozenset[tuple[str, str]]] = {}
    users: dict[str, frozenset[str]] = {}
    try:
        roles = parse_roles(env.get("LITELLM_ROLES", ""))
    except ValueError as e:
        errors.append(str(e))
    try:
        users = parse_users(env.get("LITELLM_USERS", ""), roles)
    except ValueError as e:
        errors.append(str(e))
    if errors:
        raise ValueError("; ".join(errors))
    return Settings(issuer, jwks_url, audience, roles, users)


# --- tokens ---------------------------------------------------------------------------------


class TokenError(Exception):
    """A token that doesn't pass. `str()` is a fixed reason, never the token or a claim."""


def display(value: object) -> str | None:
    """A claim that is only shown and logged, or `None` if `Caller` would refuse it: a stray
    space in someone's email must not lock them out."""
    if not isinstance(value, str) or not 0 < len(value) <= TEXT_MAX:
        return None
    return value if value.isprintable() and value == value.strip() else None


@dataclass(frozen=True)
class Verified:
    sub: str
    """The LiteLLM user ID."""
    email: str | None
    via: str | None
    """`act.sub`: the LiteLLM team or organization the key belongs to, or `litellm-proxy`."""
    scopes: frozenset[str]


class SignerVerifier:
    """Verifies the tokens LiteLLM's `mcp_jwt_signer` guardrail makes.

    JWKS: fetched on first use and hourly; an unknown `kid` refetches at most once a minute, so
    made-up `kid`s can't drive requests to LiteLLM; a failed fetch keeps the keys held, and an
    unknown `kid` may retry it after a few seconds."""

    def __init__(
        self,
        http: httpx2.AsyncClient,
        settings: Settings,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.http = http
        self.settings = settings
        self.clock = clock
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched = -float("inf")
        self._tried = -float("inf")
        self._failed = False
        self._lock = anyio.Lock()

    async def refresh(self) -> None:
        response = await self.http.get(self.settings.jwks_url, timeout=JWKS_TIMEOUT)
        response.raise_for_status()
        data: object = response.json()
        listed = cast(dict[str, object], data).get("keys") if isinstance(data, dict) else None
        keys: dict[str, jwt.PyJWK] = {}
        if not isinstance(listed, list):
            raise ValueError("not a JWKS")
        for entry in cast(list[object], listed):
            if not isinstance(entry, dict):
                continue
            jwk = cast(dict[str, Any], entry)
            kid = jwk.get("kid")
            if (
                jwk.get("kty") == "RSA"
                and jwk.get("alg", "RS256") == "RS256"
                and jwk.get("use", "sig") == "sig"
                and isinstance(kid, str)
            ):
                # A malformed entry mustn't cost the others, or a key held for the same `kid`.
                if kid in self._keys and kid not in keys:
                    keys[kid] = self._keys[kid]
                with contextlib.suppress(Exception):
                    keys[kid] = jwt.PyJWK(jwk, algorithm="RS256")
        self._keys = keys
        self._fetched = time.monotonic()
        if not keys:  # withdrawn: nothing is trusted, and `_key` asks again soon
            raise ValueError("JWKS has no RS256 signing key")

    async def _key(self, kid: str) -> jwt.PyJWK:
        now = time.monotonic()
        stale = now - self._fetched >= JWKS_TTL
        missing = kid not in self._keys
        retry = JWKS_RETRY_FAILED if missing and self._failed else JWKS_RETRY
        if (missing or stale) and now - self._tried >= retry:
            async with self._lock:
                if now - self._tried >= retry:
                    self._failed = True
                    try:
                        # A total deadline: httpx's applies to each connect and read.
                        with contextlib.suppress(Exception), anyio.fail_after(JWKS_TIMEOUT):
                            await self.refresh()
                            self._failed = False
                    finally:  # also when the request is cancelled, or every one would refetch
                        self._tried = now
        key = self._keys.get(kid)
        if key is None:
            raise TokenError("unknown kid")
        return key

    async def verify(self, token: str) -> Verified:
        if not token or len(token.encode()) > TOKEN_MAX:
            raise TokenError("size")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise TokenError("malformed") from None
        if header.get("alg") != "RS256":
            raise TokenError("alg")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise TokenError("kid")
        key = await self._key(kid)
        try:
            claims: Mapping[str, Any] = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                issuer=self.settings.issuer,
                leeway=LEEWAY,
                options={
                    "require": ["exp", "iat", "iss", "aud", "sub", "scope"],
                    "verify_aud": False,  # checked below: exactly ours, not one of several
                },
            )
        except jwt.PyJWTError:
            raise TokenError("invalid") from None
        aud = claims["aud"]
        audiences = cast(list[object], aud) if isinstance(aud, list) else [aud]
        if audiences != [self.settings.audience]:
            raise TokenError("aud")
        iat, now = claims["iat"], self.clock()
        if not isinstance(iat, (int, float)) or not -LEEWAY <= now - iat <= MAX_AGE + LEEWAY:
            raise TokenError("iat")
        sub, scope = claims["sub"], claims["scope"]
        if not isinstance(sub, str) or not sub:
            raise TokenError("sub")
        if not isinstance(scope, str):
            raise TokenError("scope")
        act = claims.get("act")
        via = cast(dict[str, object], act).get("sub") if isinstance(act, dict) else None
        return Verified(
            sub=sub,
            email=display(claims.get("email")),
            via=display(via),
            scopes=frozenset(scope.split()),
        )


# --- providers ------------------------------------------------------------------------------

_verified: ContextVar[Verified | None] = ContextVar("litellm_example_verified", default=None)
"""The request's verified token, set by `identify`; `authorize` runs later in the same request
and reads its scopes."""


class LiteLLMIdentity(IdentityProvider):
    def __init__(self, verifier: SignerVerifier, users: Mapping[str, frozenset[str]]) -> None:
        self.verifier = verifier
        self.users = users

    async def identify(self, request: Request) -> Caller | None:
        _verified.set(None)
        values = request.headers.getlist("authorization")
        if len(values) != 1:
            return None
        scheme, _, token = values[0].partition(" ")
        if scheme.lower() != "bearer" or not token or " " in token:
            return None
        try:
            verified = await self.verifier.verify(token)
        except TokenError:
            return None
        # An unlisted ID may be a fallback several callers share, not a person.
        roles = self.users.get(verified.sub)
        if roles is None:
            return None
        _verified.set(verified)
        return Caller(
            id=verified.sub,
            name=verified.email,
            client_id=verified.via,
            labels=tuple(sorted(roles)[:LABELS_MAX]),
        )


def tool_scope(domain: str) -> str:
    """The scope LiteLLM puts in a token it signs for a call of this domain's tool."""
    return f"mcp:tools/okta_{domain.replace('-', '_')}:call"


class UserPermissions(AuthorizationProvider):
    """Each role grants its commands, with no field limit (`Allow(fields=None)`: the server's
    redaction still applies). Replace with your permission service, but keep the scope check."""

    def __init__(self, settings: Settings) -> None:
        self.roles = settings.roles
        self.users = settings.users

    async def visible(self, caller: Caller) -> Iterable[tuple[str, str]]:
        held = self.users.get(caller.id, frozenset[str]())
        return frozenset(pair for role in held for pair in self.roles[role])

    async def authorize(self, request: AuthorizationRequest) -> Allow | None:
        verified = _verified.get()
        if verified is None or verified.sub != request.caller.id:
            return None
        # Every MCP server behind the signer gets tokens with the same `aud`. The scope names
        # the tool, so a token another server was sent can't be replayed here to read Okta,
        # unless that server has a tool of the same name.
        if tool_scope(request.domain) not in verified.scopes:
            return None
        wanted = (request.domain, request.command)
        held = self.users.get(request.caller.id, frozenset[str]())
        allowing = sorted(role for role in held if wanted in self.roles[role])
        if not allowing:
            return None
        basis = "roles:" + ",".join(allowing)
        return Allow(basis=basis if len(basis) <= BASIS_MAX else f"roles:{len(allowing)}")


def build(
    settings: Settings, http: httpx2.AsyncClient, environ: Mapping[str, str], **kwargs: Any
) -> ASGIApp:
    """The served app. `environ` is the server's own configuration, without `LITELLM_*`."""
    return build_app(
        identity=LiteLLMIdentity(SignerVerifier(http, settings), settings.users),
        authorization=UserPermissions(settings),
        environ=environ,
        **kwargs,
    )


def main() -> None:
    import uvicorn

    settings = load_settings(os.environ)
    environ = {k: v for k, v in os.environ.items() if not k.startswith("LITELLM_")}
    # `http` is allowed only on this host, so it must not go through a proxy.
    http = httpx2.AsyncClient(trust_env=settings.jwks_url.startswith("https:"))
    app = build(settings, http, environ)
    uvicorn.run(app, host="127.0.0.1", port=8080, lifespan="on")


if __name__ == "__main__":
    main()
