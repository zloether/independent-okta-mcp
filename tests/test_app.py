"""The HTTP app (plan 4.2, design §4, §5.2, §11.3, §11.4)."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import anyio
import httpx2
import mcp_types as types
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.auth.provider import AccessToken
from mcp.shared.exceptions import MCPError
from starlette.applications import Starlette

from okta_mcp.app import NOT_READY, ORIGIN_REFUSED, build_app, serve_http, uvicorn_config
from okta_mcp.auth.principal import Principal, VerifiedToken
from okta_mcp.config import Config, load_config
from okta_mcp.exec.executor import INTERNAL
from okta_mcp.okta.client import new_http_client
from okta_mcp.policy.loader import PolicyError
from okta_mcp.registry.loader import Registry, load_registry
from okta_mcp.registry.spec import SpecIndex, load_spec
from okta_mcp.server import LIST_TTL_MS, build_runtime

PILOT = Path(__file__).parent / "policy" / "fixtures" / "pilot.yaml"
ORG = "https://example.okta.com"
PUBLIC = "https://mcp.example.com/mcp"
ISSUER = "https://example.okta.com/oauth2/aus1example000000000"
ALLOWED = "https://app.example.com"
READERS = "00g1readers000000000"
HELPDESK = "00g1helpdsk000000000"
GROUP = "00g1emaKYZTWRYYRRTSK"
SCOPE = "okta-mcp"
MODES = ["2026-07-28", "legacy"]
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
JSON_HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


def caller(*groups: str) -> Principal:
    return Principal(uid="00u1httpuser00000000", sub="user@example.com", groups=frozenset(groups))


def verified(principal: Principal, scopes: list[str] | None = None) -> VerifiedToken:
    return VerifiedToken(
        token="t",  # noqa: S106
        client_id="0oa1client0000000000",
        subject=principal.uid,
        claims={"iss": ISSUER},
        scopes=[SCOPE] if scopes is None else scopes,
        principal=principal,
    )


class FakeVerifier:
    """Stands in for 4.3's verifier: a fixed token → result table."""

    def __init__(self, tokens: dict[str, AccessToken], ready: bool = True) -> None:
        self.tokens = tokens
        self.is_ready = ready
        self.calls = 0

    async def verify_token(self, token: str) -> AccessToken | None:
        self.calls += 1
        return self.tokens.get(token)

    def ready(self) -> bool:
        return self.is_ready


TOKENS: dict[str, AccessToken] = {
    "reader": verified(caller(READERS)),
    "helpdesk": verified(caller(HELPDESK)),
    "no-scope": verified(caller(READERS), scopes=["openid"]),
    # A token the SDK accepts but that isn't ours: the handlers must refuse to serve it.
    "foreign": AccessToken(token="f", client_id="0oa1client0000000000", scopes=[SCOPE]),  # noqa: S106
}


class Okta:
    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if request.url.path == "/oauth2/v1/token":
            return httpx2.Response(
                200, json={"access_token": "svc", "token_type": "Bearer", "expires_in": 3600}
            )
        if request.url.path == "/api/v1/groups":
            return httpx2.Response(
                200, json=[{"id": GROUP, "type": "OKTA_GROUP", "profile": {"name": "Staff"}}]
            )
        return httpx2.Response(404, json={"errorSummary": "Not found"})


def write_key(tmp_path: Path) -> Path:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "key.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


def env(tmp_path: Path, **extra: str) -> dict[str, str]:
    values = {
        "MCP_PUBLIC_URL": PUBLIC,
        "MCP_ISSUER": ISSUER,
        "MCP_ALLOWED_CLIENT_IDS": "0oa1client0000000000",
        "MCP_ALLOWED_ORIGINS": ALLOWED,
        "MCP_POLICY_FILE": str(PILOT),
        "MCP_CURSOR_KEY": "A" * 44,
        "OKTA_ORG_URL": ORG,
        "OKTA_SCOPES": "okta.groups.read okta.networkZones.read",
        "OKTA_CLIENT_ID": "0oa1service000000000",
        "OKTA_PRIVATE_KEY_FILE": str(write_key(tmp_path)),
        "OKTA_DPOP": "false",
    }
    return {**values, **extra}


@pytest.fixture(scope="module")
def loaded() -> tuple[SpecIndex, Registry]:
    spec = load_spec()
    return spec, load_registry(spec)


@pytest.fixture(autouse=True)
def load_once(loaded: tuple[SpecIndex, Registry], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("okta_mcp.server.load_spec", lambda: loaded[0])
    monkeypatch.setattr("okta_mcp.server.load_registry", lambda spec: loaded[1])


@pytest.fixture
def config(tmp_path: Path) -> Config:
    return load_config(env(tmp_path))


@asynccontextmanager
async def serving(
    config: Config,
    verifier: FakeVerifier | None = None,
    okta: Okta | None = None,
    *,
    warm: bool = True,
) -> AsyncIterator[Starlette]:
    async with new_http_client(httpx2.MockTransport(okta or Okta())) as http:
        runtime = build_runtime(config, http)
        if warm:
            await runtime.tokens.token()  # as `keep_fresh` does in `serve_http`
        app = build_app(runtime, config, verifier or FakeVerifier(TOKENS))
        async with app.router.lifespan_context(app):
            yield app


def http_for(app: Starlette, **headers: str) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url="https://mcp.example.com", headers=headers
    )


@asynccontextmanager
async def mcp_client(app: Starlette, token: str, mode: str) -> AsyncIterator[Client]:
    async with (
        http_for(app, authorization=f"Bearer {token}") as http,
        Client(streamable_http_client(PUBLIC, http_client=http), mode=mode) as client,
    ):
        yield client


# --- health -----------------------------------------------------------------------------


@pytest.mark.anyio
async def test_healthz_needs_no_token(config: Config) -> None:
    async with serving(config) as app, http_for(app) as http:
        r = await http.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("ready", "status", "body"), [(True, 200, "ready"), (False, 503, "not ready")]
)
async def test_readyz_follows_the_verifier(
    config: Config, ready: bool, status: int, body: str
) -> None:
    verifier = FakeVerifier(TOKENS, ready=ready)
    async with serving(config, verifier) as app, http_for(app) as http:
        r = await http.get("/readyz")
    assert r.status_code == status
    assert r.json() == {"status": body}
    assert verifier.calls == 0


@pytest.mark.anyio
async def test_readyz_needs_the_service_token_but_mcp_does_not(config: Config) -> None:
    """§11.4: `/readyz` reports the service token from state (never fetched per probe); `/mcp`
    isn't gated on it, since a call fetches its own."""
    okta = Okta()
    async with (
        serving(config, okta=okta, warm=False) as app,
        http_for(app, authorization="Bearer reader") as http,
    ):
        r = await http.get("/readyz")
        mcp = await http.post("/mcp", json=INIT, headers=JSON_HEADERS)
    assert r.status_code == 503
    assert okta.requests == []
    assert mcp.status_code == 200


@pytest.mark.anyio
async def test_health_with_the_bind_host_header(config: Config) -> None:
    """The container healthcheck calls `http://127.0.0.1:8080/healthz` (design §11.2)."""
    async with serving(config) as app:
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080") as h:
            assert (await h.get("/healthz")).status_code == 200


# --- Origin -----------------------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("path", ["/mcp", "/healthz", "/readyz"])
@pytest.mark.parametrize(
    "origin",
    [
        "https://evil.example.com",
        "null",
        "https://app.example.com:443",  # not the canonical form a browser sends
        "HTTPS://APP.EXAMPLE.COM",
        "https://app.example.com/",
        "http://app.example.com",
    ],
)
async def test_disallowed_origin_is_refused_before_auth(
    config: Config, path: str, origin: str
) -> None:
    verifier = FakeVerifier(TOKENS)
    async with serving(config, verifier) as app, http_for(app, origin=origin) as http:
        r = await http.post(
            path, json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
        )
    assert r.status_code == 403
    assert r.text == ORIGIN_REFUSED
    assert verifier.calls == 0


@pytest.mark.anyio
async def test_two_origin_headers_are_refused(config: Config) -> None:
    async with serving(config) as app, http_for(app) as http:
        r = await http.get("/healthz", headers=[("origin", ALLOWED), ("origin", ALLOWED)])
    assert r.status_code == 403


@pytest.mark.anyio
@pytest.mark.parametrize("headers", [{}, {"origin": ALLOWED}])
async def test_allowed_or_missing_origin_passes(config: Config, headers: dict[str, str]) -> None:
    async with serving(config) as app, http_for(app, **headers) as http:
        r = await http.post(
            "/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
        )
    assert r.status_code == 200


@pytest.mark.anyio
async def test_no_allowed_origins_refuses_every_origin(tmp_path: Path) -> None:
    config = load_config(env(tmp_path, MCP_ALLOWED_ORIGINS=""))
    async with serving(config) as app, http_for(app, origin=ALLOWED) as http:
        assert (await http.get("/healthz")).status_code == 403


@pytest.mark.anyio
async def test_public_host_is_served_with_a_loopback_bind(config: Config) -> None:
    """The SDK turns its Host check on by itself for a loopback bind (the default `MCP_HOST`);
    with it, every request through the proxy would get 421."""
    assert config.host == "127.0.0.1"
    async with serving(config) as app, http_for(app) as http:
        r = await http.post(
            "/mcp",
            json=INIT,
            headers={**JSON_HEADERS, "authorization": "Bearer reader", "host": "mcp.example.com"},
        )
    assert r.status_code == 200


# --- auth -------------------------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("authorization", [None, "Bearer unknown", "Basic cmVhZGVyOg=="])
async def test_mcp_without_a_valid_token_is_401(config: Config, authorization: str | None) -> None:
    headers = dict(JSON_HEADERS)
    if authorization:
        headers["authorization"] = authorization
    async with serving(config) as app, http_for(app) as http:
        r = await http.post("/mcp", json=INIT, headers=headers)
    assert r.status_code == 401
    challenge = r.headers["www-authenticate"]
    assert "https://mcp.example.com/.well-known/oauth-protected-resource/mcp" in challenge


@pytest.mark.anyio
async def test_token_without_the_required_scope_is_403(config: Config) -> None:
    async with serving(config) as app, http_for(app) as http:
        r = await http.post(
            "/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer no-scope"}
        )
    assert r.status_code == 403
    assert "insufficient_scope" in r.headers["www-authenticate"]


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_a_token_that_is_not_ours_is_never_served(config: Config, mode: str) -> None:
    async with serving(config) as app, mcp_client(app, "foreign", mode) as client:
        with pytest.raises(MCPError) as caught:
            await client.list_tools()
    assert caught.value.error.message == INTERNAL


# --- MCP over HTTP ----------------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_tools_list_per_principal_and_private(config: Config, mode: str) -> None:
    async with serving(config) as app:
        async with mcp_client(app, "reader", mode) as client:
            reader = await client.list_tools()
            resources = await client.list_resources()
        async with mcp_client(app, "helpdesk", mode) as client:
            helpdesk = await client.list_tools()
    assert [t.name for t in reader.tools] == ["okta_groups", "okta_help", "okta_status"]
    assert [t.name for t in helpdesk.tools] == [
        "okta_groups",
        "okta_network_zones",
        "okta_help",
        "okta_status",
    ]
    if mode != "legacy":
        for listed in (reader, helpdesk, resources):
            assert listed.cache_scope == "private"
            assert listed.ttl_ms == LIST_TTL_MS


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_call_over_http(config: Config, mode: str) -> None:
    okta = Okta()
    async with serving(config, okta=okta) as app, mcp_client(app, "reader", mode) as client:
        result = await client.call_tool("okta_groups", {"command": "list"})
        status = await client.call_tool("okta_status", {})
    assert result.is_error is False
    assert result.structured_content is not None
    assert result.structured_content["rows"] == [[GROUP, "OKTA_GROUP", "Staff"]]
    (block,) = status.content
    assert isinstance(block, types.TextContent)
    # The token's principal, not some other caller's.
    assert json.loads(block.text)["user"] == "user@example.com"
    assert json.loads(block.text)["org_url"] == ORG  # OKTA_ORG_URL, as configured
    assert [r.method for r in okta.requests] == ["POST", "GET"]
    assert okta.requests[0].url.path == "/oauth2/v1/token"


@pytest.mark.anyio
@pytest.mark.parametrize("mode", MODES)
async def test_concurrent_callers_keep_their_own_identity(config: Config, mode: str) -> None:
    """The caller comes from a context variable the SDK sets per request (`http_principal`).
    Requests of two users in flight together must each see their own, which a change in how
    the SDK runs handlers (an upgrade) could break without any other test noticing: the other
    tests' tokens share one `uid` and `sub`, and run one after the other."""
    ann = Principal(uid="00u1ann0000000000000", sub="ann@example.com", groups=frozenset({READERS}))
    bob = Principal(uid="00u1bob0000000000000", sub="bob@example.com", groups=frozenset({HELPDESK}))
    verifier = FakeVerifier({"ann": verified(ann), "bob": verified(bob)})
    expected = {
        "ann": ("ann@example.com", ["okta_groups"]),
        "bob": ("bob@example.com", ["okta_groups", "okta_network_zones"]),
    }
    seen: list[tuple[str, str, list[str]]] = []

    async def calls(app: Starlette, token: str) -> None:
        async with mcp_client(app, token, mode) as client:
            for _ in range(10):
                status = await client.call_tool("okta_status", {})
                (block,) = status.content
                assert isinstance(block, types.TextContent)
                body = json.loads(block.text)
                seen.append((token, body["user"], sorted(body["tools"])))
                await anyio.sleep(0)

    async with serving(config, verifier) as app, anyio.create_task_group() as tg:
        for _ in range(4):
            tg.start_soon(calls, app, "ann")
            tg.start_soon(calls, app, "bob")
    assert len(seen) == 80
    assert all((user, tools) == expected[token] for token, user, tools in seen)


@pytest.mark.anyio
async def test_stateless_issues_no_session_id(config: Config) -> None:
    async with serving(config) as app, http_for(app) as http:
        r = await http.post(
            "/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
        )
    assert r.status_code == 200
    assert "mcp-session-id" not in r.headers


@pytest.mark.anyio
@pytest.mark.parametrize(("authorization", "status"), [("Bearer reader", 413), (None, 401)])
async def test_an_oversized_body_is_refused(
    config: Config, authorization: str | None, status: int
) -> None:
    """Design §12.1 (DoS): the SDK's default body limit (4 MiB) holds on `/mcp`, and a sender
    without a token gets the 401, not a read of its body."""
    headers = {**JSON_HEADERS, "content-type": "application/json"}
    if authorization:
        headers["authorization"] = authorization
    body = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"' + b"a" * (4 * 1024 * 1024)
    async with serving(config) as app, http_for(app) as http:
        r = await http.post("/mcp", content=body + b'"}}', headers=headers)
    assert r.status_code == status


# --- construction and uvicorn -----------------------------------------------------------


@pytest.mark.anyio
async def test_build_app_refuses_dev_mode(tmp_path: Path) -> None:
    principal = tmp_path / "principal.yaml"
    principal.write_text("uid: 00u1devuser000000000\nsub: dev@example.com\ngroups: []\n")
    config = load_config(env(tmp_path, MCP_DEV_MODE="1", MCP_DEV_PRINCIPAL_FILE=str(principal)))
    async with new_http_client(httpx2.MockTransport(Okta())) as http:
        runtime = build_runtime(config, http)
        with pytest.raises(ValueError, match="stdio only"):
            build_app(runtime, config, FakeVerifier(TOKENS))


@pytest.mark.anyio
@pytest.mark.parametrize("trust", [False, True])
async def test_uvicorn_config(tmp_path: Path, trust: bool) -> None:
    config = load_config(
        env(tmp_path, MCP_TRUST_PROXY=str(trust).lower(), MCP_HOST="0.0.0.0", MCP_PORT="9090")  # noqa: S104
    )
    async with serving(config) as app:
        settings = uvicorn_config(config, app)
    assert (settings.host, settings.port) == ("0.0.0.0", 9090)  # noqa: S104
    assert settings.proxy_headers is trust
    if trust:
        assert settings.forwarded_allow_ips == "*"
    assert settings.log_config is None
    assert settings.access_log is False
    assert settings.server_header is False
    assert settings.lifespan == "on"


SECRET = "-".join(["token", "said", "secret"])
"""Built at run time, so a logged traceback's source lines don't hold it."""


class RaisingVerifier(FakeVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        self.calls += 1
        raise RuntimeError(SECRET)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "path",
    [
        "/healthz",
        "/readyz",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
    ],
)
async def test_health_never_runs_the_verifier(config: Config, path: str) -> None:
    """The health and PRM routes sit outside the SDK's auth middleware, which would verify any
    bearer header and fail with the verifier."""
    verifier = RaisingVerifier(TOKENS)
    async with serving(config, verifier) as app, http_for(app) as http:
        r = await http.get(path, headers={"authorization": "Bearer reader"})
    assert r.status_code == 200
    assert verifier.calls == 0


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("method", "path", "status"),
    [
        ("POST", "/.well-known/oauth-protected-resource/mcp", 404),
        ("POST", "/healthz", 404),
        ("GET", "/healthz/", 404),
        ("POST", "/mcp", 401),
    ],
)
async def test_a_failing_verifier_is_never_a_500(
    config: Config, method: str, path: str, status: int, caplog: pytest.LogCaptureFixture
) -> None:
    """Routes other than the GET health probes are behind the SDK's auth middleware, which runs
    the verifier on any bearer header; a raise there means "not authenticated"."""
    verifier = RaisingVerifier(TOKENS)
    async with serving(config, verifier) as app, http_for(app) as http:
        r = await http.request(
            method, path, json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
        )
    assert r.status_code == status
    assert verifier.calls == 1
    assert SECRET not in r.text
    assert SECRET not in caplog.text
    assert "internal error in token verification: RuntimeError" in caplog.text


@pytest.mark.anyio
@pytest.mark.parametrize(
    "path", ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"]
)
async def test_prm_is_served_at_both_urls(config: Config, path: str) -> None:
    async with serving(config) as app, http_for(app) as http:
        r = await http.get(path)
    assert r.status_code == 200
    assert r.json() == {
        "resource": PUBLIC,
        "authorization_servers": [ISSUER],
        "scopes_supported": [SCOPE],
        "bearer_methods_supported": ["header"],
    }


@pytest.mark.anyio
async def test_the_challenges_are_ours_not_the_sdks(config: Config) -> None:
    """`build_app` swaps the SDK's `RequireAuthMiddleware` for `RequireToken`: no error code
    without a token, `scope` always, a query token refused."""
    prm = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
    async with serving(config) as app, http_for(app) as http:
        bare = await http.post("/mcp", json=INIT, headers=JSON_HEADERS)
        scopeless = await http.post(
            "/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer no-scope"}
        )
        query = await http.post(
            "/mcp?access_token=reader",
            json=INIT,
            headers={**JSON_HEADERS, "authorization": "Bearer reader"},
        )
    assert bare.headers["www-authenticate"] == f'Bearer resource_metadata="{prm}", scope="{SCOPE}"'
    assert 'scope="okta-mcp"' in scopeless.headers["www-authenticate"]
    assert query.status_code == 400


def test_build_app_refuses_an_unexpected_sdk_endpoint() -> None:
    """If an SDK upgrade stops wrapping `/mcp` in `RequireAuthMiddleware`, or moves its PRM
    route, the app must not build with the SDK's challenge, or none."""
    from mcp.server.auth.middleware.bearer_auth import RequireAuthMiddleware
    from starlette.routing import Route

    from okta_mcp.app import _gate_endpoint  # pyright: ignore[reportPrivateUsage]

    async def bare(scope: object, receive: object, send: object) -> None: ...

    plain = Starlette(routes=[Route("/mcp", bare)])
    with pytest.raises(RuntimeError, match="RequireAuthMiddleware"):
        _gate_endpoint(plain, lambda: True, scope=SCOPE, public_url=PUBLIC)
    prm = "/.well-known/oauth-protected-resource"
    for extra in ([], [Route(prm + "/mcp", bare), Route(prm, bare)]):
        wrapped = Route("/mcp", RequireAuthMiddleware(bare, [SCOPE]))
        app = Starlette(routes=[wrapped, *extra])
        with pytest.raises(RuntimeError, match="one SDK route under"):
            _gate_endpoint(app, lambda: True, scope=SCOPE, public_url=PUBLIC)
        assert isinstance(wrapped.app, RequireAuthMiddleware)  # nothing changed before the raise


def test_verified_token_must_name_its_principal() -> None:
    p = Principal(uid="00u1httpuser00000000", sub="user@example.com", groups=frozenset())
    for subject in (None, "user@example.com", "00u1other0000000000"):
        with pytest.raises(ValueError, match="must match its principal"):
            VerifiedToken(
                token="t",  # noqa: S106
                client_id="0oa1",
                scopes=[],
                subject=subject,
                claims={"iss": ISSUER},
                principal=p,
            )
    bound = Principal(uid=p.uid, sub=p.sub, groups=frozenset(), client_id="0oa1client0000000000")
    with pytest.raises(ValueError, match="must match its principal"):
        VerifiedToken(
            token="t",  # noqa: S106
            client_id="0oa2",
            scopes=[],
            subject=p.uid,
            claims={"iss": ISSUER},
            principal=bound,
        )
    for claims in (None, {}, {"iss": ""}, {"iss": 1}):
        with pytest.raises(ValueError, match="iss"):
            VerifiedToken(
                token="t",  # noqa: S106
                client_id="0oa1client0000000000",
                scopes=[],
                subject=p.uid,
                claims=claims,
                principal=bound,
            )
    VerifiedToken(
        token="t",  # noqa: S106
        client_id="0oa1client0000000000",
        scopes=[],
        subject=p.uid,
        claims={"iss": ISSUER},
        principal=bound,
    )


@pytest.mark.anyio
async def test_serve_http_loads_everything_before_serving(
    config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    served: list[uvicorn.Config] = []

    async def serve(self: uvicorn.Server) -> None:
        served.append(self.config)

    monkeypatch.setattr(uvicorn.Server, "serve", serve)
    await serve_http(config, httpx2.MockTransport(Okta()))
    (settings,) = served
    assert isinstance(settings.app, Starlette)
    assert settings.log_config is None


@pytest.mark.anyio
async def test_serve_http_startup_error_comes_before_the_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = tmp_path / "policy.yaml"
    bad.write_text("roles: nope\n")
    config = load_config(env(tmp_path, MCP_POLICY_FILE=str(bad)))
    served: list[object] = []

    async def serve(self: uvicorn.Server) -> None:
        served.append(self)

    monkeypatch.setattr(uvicorn.Server, "serve", serve)
    with pytest.raises(PolicyError):
        await serve_http(config, httpx2.MockTransport(Okta()))
    assert served == []


@pytest.mark.anyio
async def test_mcp_is_503_until_ready_even_with_a_valid_token(config: Config) -> None:
    """A valid token must not get 401 while the verifier can't verify yet: clients would drop
    it and sign in again."""
    verifier = FakeVerifier(TOKENS, ready=False)
    async with serving(config, verifier) as app, http_for(app) as http:
        r = await http.post(
            "/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
        )
        prm = await http.get("/.well-known/oauth-protected-resource/mcp")
        verifier.is_ready = True
        after = await http.post(
            "/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
        )
    assert r.status_code == 503
    assert r.json() == {"error": NOT_READY}
    assert r.headers["retry-after"] == "5"
    assert prm.status_code == 200
    assert after.status_code == 200
    # The SDK's auth middleware runs before the gated endpoint; the real verifier answers
    # `None` while not ready, without fetching.
    assert verifier.calls == 2


@pytest.mark.anyio
async def test_origin_is_checked_before_readiness(config: Config) -> None:
    verifier = FakeVerifier(TOKENS, ready=False)
    async with (
        serving(config, verifier) as app,
        http_for(app, origin="https://evil.example.com") as h,
    ):
        r = await h.post("/mcp", json=INIT, headers=JSON_HEADERS)
    assert r.status_code == 403


@pytest.mark.anyio
async def test_not_ready_gates_mcp_only_token_or_not(config: Config) -> None:
    verifier = FakeVerifier(TOKENS, ready=False)
    async with serving(config, verifier) as app, http_for(app) as http:
        bare = await http.post("/mcp", json=INIT, headers=JSON_HEADERS)
        health = await http.get("/healthz")
        slash = await http.post("/mcp/", json=INIT, headers=JSON_HEADERS)
    assert bare.status_code == 503
    assert health.status_code == 200
    assert slash.status_code == 307  # the SDK's redirect to /mcp, which is gated


class BrokenReadiness(FakeVerifier):
    def ready(self) -> bool:
        raise RuntimeError(SECRET)


@pytest.mark.anyio
async def test_a_failing_readiness_check_is_not_ready(
    config: Config, caplog: pytest.LogCaptureFixture
) -> None:
    async with serving(config, BrokenReadiness(TOKENS)) as app, http_for(app) as http:
        mcp = await http.post(
            "/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
        )
        readyz = await http.get("/readyz")
    assert (mcp.status_code, readyz.status_code) == (503, 503)
    assert SECRET not in mcp.text + readyz.text + caplog.text
    assert "internal error in readiness check: RuntimeError" in caplog.text


@pytest.mark.anyio
async def test_a_failing_readiness_check_is_logged_once_a_minute(
    config: Config, caplog: pytest.LogCaptureFixture
) -> None:
    """Probes and requests are the sender's to repeat; the log line isn't."""
    async with serving(config, BrokenReadiness(TOKENS)) as app, http_for(app) as http:
        for _ in range(5):
            await http.get("/readyz")
            await http.post("/mcp", json=INIT, headers=JSON_HEADERS)
    assert caplog.text.count("internal error in readiness check") == 1


@pytest.mark.anyio
async def test_gate_is_the_endpoints_under_a_root_path(config: Config) -> None:
    """`ReadyGate` wraps the `/mcp` endpoint, so it sees what the router routes there."""
    verifier = FakeVerifier(TOKENS, ready=False)
    async with serving(config, verifier) as app:
        transport = httpx2.ASGITransport(app=app, root_path="/okta")
        async with httpx2.AsyncClient(transport=transport, base_url="https://mcp.example.com") as h:
            r = await h.post(
                "/okta/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
            )
    assert r.status_code == 503
    assert verifier.calls == 1  # the SDK's auth middleware, before the endpoint


class ReadinessSequence(FakeVerifier):
    """Readiness changes mid-request: `readings` are the successive `ready()` answers (the last
    repeats). Like the real verifier, `verify_token` doesn't read readiness: the gate's two
    readings are the only ones."""

    def __init__(self, tokens: dict[str, AccessToken], readings: list[bool]) -> None:
        super().__init__(tokens)
        self.readings = readings
        self.read = 0

    def ready(self) -> bool:
        self.read += 1
        return self.readings[min(self.read, len(self.readings)) - 1]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("readings", "status"),
    [
        ([False, True], 503),  # keys load during the request
        ([True, False], 503),  # keys expire during the request
        ([False, False], 503),
        ([True, True], 200),
    ],
)
async def test_readiness_changing_mid_request_is_never_a_401(
    config: Config, readings: list[bool], status: int
) -> None:
    """The gate reads readiness before the SDK's auth (snapshot) and at the endpoint; both must
    be true, and nothing else reads it, so a valid token is never 401 for readiness."""
    verifier = ReadinessSequence(TOKENS, readings)
    async with serving(config, verifier) as app, http_for(app) as http:
        r = await http.post(
            "/mcp", json=INIT, headers={**JSON_HEADERS, "authorization": "Bearer reader"}
        )
    assert r.status_code == status
    assert verifier.calls == 1
    assert verifier.read == (2 if readings[0] else 1)
