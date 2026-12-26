"""A reference embedder (docs/embedding-cognito.md): `okta_mcp.embed` with Amazon Cognito as the
MCP authorization server, federated to Okta's org authorization server, so no Okta custom
authorization server (API Access Management) is needed.

- `CognitoVerifier` checks a Cognito access token: RS256 from the pool's JWKS, `iss` the pool,
  `token_use` access, an allowed `client_id`, this server's scope, `aud` (if present) this
  server's URL, and its age.
- `CognitoIdentity` names the caller by Cognito's `sub`; `labels` are the role groups it holds.
- `GroupPermissions` maps Okta role group names (the `okta_groups` claim, which the pre token
  generation Lambda in `pre_token.py` sets) to commands: a toy permission service.
- `DiscoveryFront` serves the protected resource metadata (RFC 9728) and this origin's
  authorization server metadata (RFC 8414) pointing at the pool, and adds `WWW-Authenticate`
  to `/mcp`'s 401s, so MCP clients can find Cognito.

Run it (with the Okta variables from docs/runbook.md, but no MCP_POLICY_FILE, MCP_ISSUER,
MCP_PUBLIC_URL or MCP_ALLOWED_CLIENT_IDS):

    COGNITO_PUBLIC_URL=https://mcp.example.com/mcp COGNITO_REGION=us-east-2 \\
    COGNITO_USER_POOL_ID=us-east-2_... COGNITO_CLIENT_IDS=... \\
    COGNITO_DOMAIN=https://<prefix>.auth.us-east-2.amazoncognito.com \\
    COGNITO_ROLES='{"mcp-okta-readers": ["users get", "groups get"]}' \\
        uv run python examples/cognito/cognito_example.py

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
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from okta_mcp.embed import (
    Allow,
    AuthorizationProvider,
    AuthorizationRequest,
    Caller,
    IdentityProvider,
    Request,
    build_app,
)

PRM_PATHS = ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp")
AS_PATH = "/.well-known/oauth-authorization-server"
GROUPS_CLAIM = "okta_groups"
TOKEN_MAX = 16 * 1024
LEEWAY = 30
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

_URL = re.compile(r"https://[a-z0-9.-]+(:\d{1,5})?/mcp")
_DOMAIN = re.compile(r"https://[a-z0-9-]+(\.[a-z0-9-]+)+")


# --- settings -------------------------------------------------------------------------------


@dataclass(frozen=True)
class Settings:
    public_url: str
    """This server's `/mcp` URL: the resource, and the Cognito resource server's identifier."""
    issuer: str
    """The user pool: `https://cognito-idp.<region>.amazonaws.com/<pool ID>`."""
    domain: str
    """The pool's sign-in domain (Managed Login): `https://<prefix>.auth.<region>.amazoncognito.com`."""
    client_ids: frozenset[str]
    roles: Mapping[str, frozenset[tuple[str, str]]]
    """Okta role group name → the (domain, command) pairs it grants."""

    @property
    def origin(self) -> str:
        return self.public_url.removesuffix("/mcp")

    @property
    def scope(self) -> str:
        """The resource server's one custom scope, which binds a token to this server."""
        return self.public_url + "/access"


def parse_roles(text: str) -> dict[str, frozenset[tuple[str, str]]]:
    """`{"<group name>": ["<domain> <command>", ...]}`. Raises `ValueError`."""
    loaded: object = json.loads(text)
    if not isinstance(loaded, dict) or not loaded:
        raise ValueError("COGNITO_ROLES: a JSON object of group name to commands")
    roles: dict[str, frozenset[tuple[str, str]]] = {}
    for name, commands in cast(dict[object, object], loaded).items():
        if not isinstance(name, str) or not isinstance(commands, list):
            raise ValueError("COGNITO_ROLES: each entry is a group name and a list")
        if not 0 < len(name) <= LABEL_MAX or not name.isprintable() or name != name.strip():
            # A role's name becomes a `Caller.label`, which refuses anything else (a 401).
            raise ValueError(
                f"COGNITO_ROLES: group names are 1 to {LABEL_MAX} printable characters"
            )
        pairs: set[tuple[str, str]] = set()
        for entry in cast(list[object], commands):
            parts = entry.split() if isinstance(entry, str) else []
            if len(parts) != 2:
                raise ValueError(f"COGNITO_ROLES: {name}: entries are '<domain> <command>'")
            pairs.add((parts[0], parts[1]))
        roles[name] = frozenset(pairs)
    return roles


def load_settings(env: Mapping[str, str]) -> Settings:
    """Raises `ValueError` naming every problem."""
    errors: list[str] = []
    public_url = env.get("COGNITO_PUBLIC_URL", "")
    if not _URL.fullmatch(public_url):
        errors.append("COGNITO_PUBLIC_URL: https://<host>/mcp")
    region = env.get("COGNITO_REGION", "")
    pool = env.get("COGNITO_USER_POOL_ID", "")
    if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region):
        errors.append("COGNITO_REGION: an AWS region")
    if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d_[A-Za-z0-9]+", pool) or not pool.startswith(
        region + "_"
    ):
        errors.append("COGNITO_USER_POOL_ID: <region>_<ID>, in COGNITO_REGION")
    domain = env.get("COGNITO_DOMAIN", "").lower()
    if not _DOMAIN.fullmatch(domain):
        errors.append("COGNITO_DOMAIN: https://<prefix>.auth.<region>.amazoncognito.com")
    client_ids = frozenset(c.strip() for c in env.get("COGNITO_CLIENT_IDS", "").split(","))
    client_ids -= {""}
    if not client_ids:
        errors.append("COGNITO_CLIENT_IDS: the app client IDs whose tokens are accepted")
    roles: dict[str, frozenset[tuple[str, str]]] = {}
    try:
        roles = parse_roles(env.get("COGNITO_ROLES", ""))
    except ValueError as e:
        errors.append(str(e) if str(e).startswith("COGNITO_ROLES") else "COGNITO_ROLES: JSON")
    if errors:
        raise ValueError("; ".join(errors))
    return Settings(
        public_url=public_url,
        issuer=f"https://cognito-idp.{region}.amazonaws.com/{pool}",
        domain=domain,
        client_ids=client_ids,
        roles=roles,
    )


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
    """Cognito's user ID: stable and never reused in the pool."""
    name: str | None
    client_id: str
    groups: frozenset[str]


class CognitoVerifier:
    """Verifies Cognito access tokens. The scope is what binds a token to this server: Cognito
    access tokens carry `aud` only under resource binding (the client sent `resource`, RFC 8707,
    to a pool on Managed Login); then it must name this server too.

    JWKS: fetched on first use and hourly; an unknown `kid` refetches at most once a minute, so
    made-up `kid`s can't drive requests to Cognito; a failed fetch keeps the keys held, and an
    unknown `kid` may retry it after a few seconds."""

    def __init__(
        self,
        http: httpx2.AsyncClient,
        settings: Settings,
        *,
        max_age: int = 3900,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.http = http
        self.issuer = settings.issuer
        self.client_ids = settings.client_ids
        self.scope = settings.scope
        self.resource = settings.public_url
        self.max_age = max_age
        """Oldest `iat` accepted, in seconds: the pool's access token lifetime plus a margin."""
        self.clock = clock
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched = -float("inf")
        self._tried = -float("inf")
        self._failed = False
        self._lock = anyio.Lock()

    async def refresh(self) -> None:
        response = await self.http.get(f"{self.issuer}/.well-known/jwks.json", timeout=JWKS_TIMEOUT)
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
                issuer=self.issuer,
                leeway=LEEWAY,
                options={
                    "require": ["exp", "iat", "iss", "sub", "token_use", "client_id", "scope"],
                    "verify_aud": False,  # checked below: often absent
                },
            )
        except jwt.PyJWTError:
            raise TokenError("invalid") from None
        if claims.get("token_use") != "access":
            raise TokenError("token_use")
        client_id = claims.get("client_id")
        if not isinstance(client_id, str) or client_id not in self.client_ids:
            raise TokenError("client_id")
        scope = claims.get("scope")
        if not isinstance(scope, str) or self.scope not in scope.split():
            raise TokenError("scope")
        if "aud" in claims:
            aud = claims["aud"]
            if (cast(list[object], aud) if isinstance(aud, list) else [aud]) != [self.resource]:
                raise TokenError("aud")
        iat = claims.get("iat")
        now = self.clock()
        if not isinstance(iat, (int, float)) or iat > now + LEEWAY or now - iat > self.max_age:
            raise TokenError("iat")
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            raise TokenError("sub")
        groups = claims.get(GROUPS_CLAIM, [])
        if not isinstance(groups, list) or not all(
            isinstance(g, str) for g in cast(list[object], groups)
        ):
            raise TokenError("groups")
        return Verified(
            sub=sub,
            name=display(claims.get("okta_login")) or display(claims.get("username")),
            client_id=client_id,
            groups=frozenset(cast(list[str], groups)),
        )


# --- providers ------------------------------------------------------------------------------

_verified: ContextVar[Verified | None] = ContextVar("cognito_example_verified", default=None)
"""The request's verified token, set by `identify`; `visible` and `authorize` run later in the
same request and read it. Groups come from here, never from `Caller.labels`."""


class CognitoIdentity(IdentityProvider):
    def __init__(self, verifier: CognitoVerifier, roles: Mapping[str, object]) -> None:
        self.verifier = verifier
        self.roles = roles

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
        _verified.set(verified)
        held = sorted(g for g in verified.groups if g in self.roles)
        return Caller(
            id=verified.sub,
            name=verified.name,
            client_id=verified.client_id,
            labels=tuple(held[:LABELS_MAX]),
        )


class GroupPermissions(AuthorizationProvider):
    """Each role group grants its commands, with no field limit (`Allow(fields=None)`: the
    server's redaction still applies). Replace with your permission service."""

    def __init__(self, roles: Mapping[str, frozenset[tuple[str, str]]]) -> None:
        self.roles = roles

    def _groups(self, caller: Caller) -> frozenset[str]:
        verified = _verified.get()
        if verified is None or verified.sub != caller.id:
            return frozenset()
        return frozenset(g for g in verified.groups if g in self.roles)

    async def visible(self, caller: Caller) -> Iterable[tuple[str, str]]:
        granted: set[tuple[str, str]] = set()
        for g in self._groups(caller):
            granted |= self.roles[g]
        return frozenset(granted)

    async def authorize(self, request: AuthorizationRequest) -> Allow | None:
        wanted = (request.domain, request.command)
        allowing = sorted(g for g in self._groups(request.caller) if wanted in self.roles[g])
        if not allowing:
            return None
        basis = "groups:" + ",".join(allowing)
        return Allow(basis=basis if len(basis) <= BASIS_MAX else f"groups:{len(allowing)}")


# --- discovery ------------------------------------------------------------------------------


def resource_metadata(settings: Settings) -> dict[str, Any]:
    """RFC 9728. `authorization_servers` is this origin, which serves the RFC 8414 document
    below: the pool publishes only OpenID Connect discovery, whose `issuer` (the pool) is not
    where its endpoints are (the domain)."""
    return {
        "resource": settings.public_url,
        "authorization_servers": [settings.origin],
        "scopes_supported": [settings.scope],
        "bearer_methods_supported": ["header"],
        "resource_name": "okta-mcp",
    }


def server_metadata(settings: Settings) -> dict[str, Any]:
    """RFC 8414 for this origin: the pool's endpoints, public clients with PKCE."""
    return {
        "issuer": settings.origin,
        "authorization_endpoint": f"{settings.domain}/oauth2/authorize",
        "token_endpoint": f"{settings.domain}/oauth2/token",
        "revocation_endpoint": f"{settings.domain}/oauth2/revoke",
        "jwks_uri": f"{settings.issuer}/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        # Not `openid`: an ID token's `iss` is the pool, not this `issuer`.
        "scopes_supported": [settings.scope],
    }


class DiscoveryFront:
    """ASGI app around `build_app`'s: serves the metadata, marks `/mcp`'s 401s with
    `WWW-Authenticate`, and passes everything else (lifespan included) through."""

    def __init__(self, inner: ASGIApp, settings: Settings) -> None:
        self.inner = inner
        prm = json.dumps(resource_metadata(settings)).encode()
        self.documents = {p: prm for p in PRM_PATHS}
        self.documents[AS_PATH] = json.dumps(server_metadata(settings)).encode()
        self.challenge = (
            f'Bearer resource_metadata="{settings.origin}{PRM_PATHS[1]}", scope="{settings.scope}"'
        ).encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.inner(scope, receive, send)
            return
        body = self.documents.get(scope["path"])
        if body is not None:
            await self._document(scope, send, body)
            return
        if scope["path"] != "/mcp":
            await self.inner(scope, receive, send)
            return

        async def challenge(message: Message) -> None:
            if message["type"] == "http.response.start" and message["status"] == 401:
                headers = [h for h in message.get("headers", []) if h[0] != b"www-authenticate"]
                message = {**message, "headers": [*headers, (b"www-authenticate", self.challenge)]}
            await send(message)

        await self.inner(scope, receive, challenge)

    async def _document(self, scope: Scope, send: Send, body: bytes) -> None:
        if scope["method"] not in ("GET", "HEAD"):
            headers = [(b"allow", b"GET, HEAD"), (b"content-length", b"0")]
            await send({"type": "http.response.start", "status": 405, "headers": headers})
            await send({"type": "http.response.body", "body": b""})
            return
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"max-age=3600"),
            (b"access-control-allow-origin", b"*"),
        ]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send(
            {"type": "http.response.body", "body": b"" if scope["method"] == "HEAD" else body}
        )


def build(
    settings: Settings,
    http: httpx2.AsyncClient,
    environ: Mapping[str, str],
    **kwargs: Any,
) -> DiscoveryFront:
    """The served app. `environ` is the server's own configuration, without `COGNITO_*`."""
    verifier = CognitoVerifier(http, settings)
    inner = build_app(
        identity=CognitoIdentity(verifier, settings.roles),
        authorization=GroupPermissions(settings.roles),
        environ=environ,
        **kwargs,
    )
    return DiscoveryFront(inner, settings)


def main() -> None:
    import uvicorn

    settings = load_settings(os.environ)
    environ = {k: v for k, v in os.environ.items() if not k.startswith("COGNITO_")}
    app = build(settings, httpx2.AsyncClient(), environ)
    uvicorn.run(app, host="127.0.0.1", port=8080, lifespan="on")


if __name__ == "__main__":
    main()
