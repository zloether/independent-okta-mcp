"""The Cognito reference embedder (`examples/cognito/`, docs/embedding-cognito.md): token
verification, group roles, discovery, and the pre token generation Lambda."""

import importlib.util
import json
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import anyio
import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from test_embed import (  # pyright: ignore[reportMissingImports]
    BASE,
    URL,
    Okta,
    client_for,
    env,
    envelope,
    http_for,
    serving,
)

pytestmark = pytest.mark.usefixtures("load_once")

HERE = Path(__file__).parent.parent / "examples" / "cognito"
ISSUER = "https://cognito-idp.example.com/us-east-2_Example"
DOMAIN = "https://signin.example.com"
CLIENT = "example-client"
SCOPE = URL + "/access"
READERS = "mcp-okta-readers"
APPROVED = "00g1approved00000000"


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, module)
    spec.loader.exec_module(module)
    return module


example = load("cognito_example")
pre_token = load("pre_token")

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwks() -> dict[str, Any]:
    public = json.loads(RSAAlgorithm.to_jwk(KEY.public_key()))
    return {"keys": [{**public, "kid": "k1", "alg": "RS256", "use": "sig"}]}


class Cognito:
    def __init__(self) -> None:
        self.fetches = 0

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        assert str(request.url) == f"{ISSUER}/.well-known/jwks.json"
        self.fetches += 1
        return httpx2.Response(200, json=jwks())


def settings(**roles: list[str]) -> Any:
    granted = roles or {READERS: ["groups get"]}
    return example.Settings(
        public_url=URL,
        issuer=ISSUER,
        domain=DOMAIN,
        client_ids=frozenset({CLIENT}),
        roles=example.parse_roles(json.dumps(granted)),
    )


def token(key: Any = KEY, kid: str = "k1", alg: str = "RS256", **claims: Any) -> str:
    now = int(time.time())
    body = {
        "iss": ISSUER,
        "sub": "sub-alice",
        "token_use": "access",
        "client_id": CLIENT,
        "scope": SCOPE,
        "iat": now,
        "exp": now + 3600,
        "okta_groups": [READERS],
        "okta_login": "alice@example.com",
    }
    body.update(claims)
    body = {k: v for k, v in body.items() if v is not None}
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid})


def verifier(cognito: Cognito | None = None) -> Any:
    http = httpx2.AsyncClient(transport=httpx2.MockTransport(cognito or Cognito()))
    return example.CognitoVerifier(http, settings())


# --- the example imports only the supported interface ------------------------------------


@pytest.mark.parametrize("name", ["cognito_example", "pre_token"])
def test_imports_only_the_supported_interface(name: str) -> None:
    source = (HERE / f"{name}.py").read_text(encoding="utf-8")
    imported = {
        line.split()[1] for line in source.splitlines() if line.startswith(("import ", "from "))
    }
    assert {m for m in imported if m.startswith("okta_mcp")} <= {"okta_mcp.embed"}


# --- tokens ---------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_good_token_verifies() -> None:
    verified = await verifier().verify(token())
    assert verified.sub == "sub-alice"
    assert verified.name == "alice@example.com"
    assert verified.groups == frozenset({READERS})


@pytest.mark.anyio
async def test_aud_naming_this_server_passes() -> None:
    assert (await verifier().verify(token(aud=URL))).sub == "sub-alice"


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"iss": "https://cognito-idp.example.com/us-east-2_Other"}, "invalid"),
        ({"token_use": "id"}, "token_use"),
        ({"client_id": "other-client"}, "client_id"),
        ({"scope": "openid"}, "scope"),
        ({"scope": None}, "invalid"),
        ({"aud": "https://other.example.com/mcp"}, "aud"),
        ({"aud": [URL, "https://other.example.com/mcp"]}, "aud"),
        ({"exp": int(time.time()) - 120}, "invalid"),
        ({"iat": int(time.time()) - 7200}, "iat"),
        ({"okta_groups": "mcp-okta-readers"}, "groups"),
    ],
)
async def test_a_bad_claim_is_refused(claims: dict[str, Any], reason: str) -> None:
    with pytest.raises(example.TokenError, match=rf"^{reason}$"):
        await verifier().verify(token(**claims))


@pytest.mark.anyio
async def test_a_token_signed_by_another_key_or_alg_is_refused() -> None:
    with pytest.raises(example.TokenError, match=r"^invalid$"):
        await verifier().verify(token(key=OTHER_KEY))
    with pytest.raises(example.TokenError, match=r"^alg$"):
        await verifier().verify(token(key="x" * 32, alg="HS256"))


@pytest.mark.anyio
async def test_unknown_kids_refetch_at_most_once_a_minute() -> None:
    cognito = Cognito()
    check = verifier(cognito)
    for _ in range(3):
        with pytest.raises(example.TokenError, match=r"^unknown kid$"):
            await check.verify(token(kid="made-up"))
    assert cognito.fetches == 1


@pytest.mark.anyio
async def test_a_hanging_jwks_neither_refuses_a_held_key_nor_lifts_the_retry_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fetches = 0

    async def hang(_request: httpx2.Request) -> httpx2.Response:
        nonlocal fetches
        fetches += 1
        await anyio.sleep_forever()
        raise AssertionError

    check = verifier()
    await check.verify(token())
    check.http = httpx2.AsyncClient(transport=httpx2.MockTransport(hang))
    check._fetched = check._tried = -float("inf")
    monkeypatch.setattr(example, "JWKS_TIMEOUT", 0.05)
    assert (await check.verify(token())).sub == "sub-alice"
    assert fetches == 1
    check._tried = -float("inf")
    monkeypatch.setattr(example, "JWKS_TIMEOUT", 60)
    with anyio.move_on_after(0.05):  # as `build_app`'s provider timeout does
        await check.verify(token())
    assert (await check.verify(token())).sub == "sub-alice"
    assert fetches == 2


@pytest.mark.anyio
async def test_a_failed_first_fetch_is_retried_after_seconds_not_a_minute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1000.0
    monkeypatch.setattr(example.time, "monotonic", lambda: now)
    source = Cognito()
    down = True

    def answer(request: httpx2.Request) -> httpx2.Response:
        good = source(request)
        return httpx2.Response(503) if down else good

    check = verifier()
    check.http = httpx2.AsyncClient(transport=httpx2.MockTransport(answer))
    for _ in range(2):
        with pytest.raises(example.TokenError, match=r"^unknown kid$"):
            await check.verify(token())
    assert source.fetches == 1
    down = False
    now += example.JWKS_RETRY_FAILED
    assert (await check.verify(token())).sub == "sub-alice"
    assert source.fetches == 2
    now += example.JWKS_RETRY_FAILED
    with pytest.raises(example.TokenError, match=r"^unknown kid$"):
        await check.verify(token(kid="made-up"))
    assert source.fetches == 2  # the last fetch worked: back to once a minute


@pytest.mark.anyio
async def test_a_malformed_key_does_not_cost_the_good_one() -> None:
    def answer(request: httpx2.Request) -> httpx2.Response:
        keys = Cognito()(request).json()["keys"]
        bad = [{"kty": "RSA", "kid": "b"}, {"kty": "RSA", "kid": "c", "n": 7, "e": "AQAB"}]
        return httpx2.Response(200, json={"keys": [*bad, *keys]})

    check = verifier()
    check.http = httpx2.AsyncClient(transport=httpx2.MockTransport(answer))
    assert (await check.verify(token())).sub == "sub-alice"


@pytest.mark.anyio
@pytest.mark.parametrize("bad_first", [True, False])
async def test_a_malformed_duplicate_does_not_bring_back_a_replaced_key(bad_first: bool) -> None:
    replaced = {**json.loads(RSAAlgorithm.to_jwk(OTHER_KEY.public_key())), "kid": "k1"}
    listed: list[dict[str, Any]] = [replaced, {"kty": "RSA", "kid": "k1"}]
    if bad_first:
        listed.reverse()
    check = verifier()
    await check.verify(token())
    check.http = httpx2.AsyncClient(
        transport=httpx2.MockTransport(lambda _r: httpx2.Response(200, json={"keys": listed}))
    )
    await check.refresh()
    await check.verify(token(key=OTHER_KEY))
    with pytest.raises(example.TokenError, match=r"^invalid$"):
        await check.verify(token())


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "body", "kept"),
    [
        (200, {"keys": []}, False),
        (200, {"keys": [{"kty": "EC", "kid": "k1"}]}, False),
        (200, {"error": "starting"}, True),
        (200, [], True),
        (503, {"keys": []}, True),
    ],
)
async def test_an_empty_jwks_withdraws_held_keys_but_a_failed_fetch_does_not(
    status: int, body: object, kept: bool
) -> None:
    check = verifier()
    await check.verify(token())
    check.http = httpx2.AsyncClient(
        transport=httpx2.MockTransport(lambda _r: httpx2.Response(status, json=body))
    )
    check._fetched = check._tried = -float("inf")
    if kept:
        assert (await check.verify(token())).sub == "sub-alice"
    else:
        with pytest.raises(example.TokenError, match=r"^unknown kid$"):
            await check.verify(token())
    assert check._failed is True


@pytest.mark.anyio
async def test_a_held_key_survives_its_entry_turning_malformed_but_not_its_removal() -> None:
    other = {**json.loads(RSAAlgorithm.to_jwk(OTHER_KEY.public_key())), "kid": "k2"}
    listed: list[dict[str, Any]] = [{"kty": "RSA", "kid": "k1"}, other]

    check = verifier()
    await check.verify(token())
    check.http = httpx2.AsyncClient(
        transport=httpx2.MockTransport(lambda _r: httpx2.Response(200, json={"keys": listed}))
    )
    await check.refresh()
    assert (await check.verify(token())).sub == "sub-alice"
    listed.pop(0)
    await check.refresh()
    with pytest.raises(example.TokenError, match=r"^unknown kid$"):
        await check.verify(token())


# --- served: discovery, identity, permissions ---------------------------------------------


def app_for(tmp_path: Path, okta: Okta, **roles: list[str]) -> Any:
    http = httpx2.AsyncClient(transport=httpx2.MockTransport(Cognito()))
    return example.build(
        settings(**roles), http, env(tmp_path), okta_transport=httpx2.MockTransport(okta)
    )


@pytest.mark.anyio
async def test_discovery_points_clients_at_cognito(tmp_path: Path) -> None:
    app = app_for(tmp_path, Okta())
    async with serving(app.inner), http_for(app) as http:
        prm = (await http.get("/.well-known/oauth-protected-resource/mcp")).json()
        server = (await http.get("/.well-known/oauth-authorization-server")).json()
        refused = await http.post("/.well-known/oauth-authorization-server")
        unauthenticated = await http.post(URL, json={})
    assert prm["authorization_servers"] == [BASE]
    assert prm["scopes_supported"] == [SCOPE]
    assert server["issuer"] == BASE
    assert server["authorization_endpoint"] == f"{DOMAIN}/oauth2/authorize"
    assert server["token_endpoint_auth_methods_supported"] == ["none"]
    assert "openid" not in server["scopes_supported"]
    assert refused.status_code == 405
    assert unauthenticated.status_code == 401
    assert unauthenticated.headers["www-authenticate"] == (
        f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource/mcp", '
        f'scope="{SCOPE}"'
    )


@pytest.mark.anyio
async def test_a_role_group_grants_its_commands_with_labels_and_basis(tmp_path: Path) -> None:
    okta = Okta()
    app = app_for(tmp_path, okta)
    async with (
        serving(app.inner),
        client_for(app, authorization=f"Bearer {token()}") as client,
    ):
        tools = await client.list_tools()
        status = envelope(await client.call_tool("okta_status", {}))
        allowed = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
        denied = await client.call_tool("okta_groups", {"command": "list", "args": {}})
    assert [t.name for t in tools.tools] == ["okta_groups", "okta_help", "okta_status"]
    assert status["roles"] == [READERS]
    assert status["tools"]["okta_groups"]["commands"] == ["get"]
    assert allowed.is_error is False
    assert denied.is_error is True
    audit = [json.loads(line) for line in (tmp_path / "audit.log").read_text().splitlines()]
    (call,) = [a for a in audit if a.get("command") == "get" and a.get("tool") == "okta_groups"]
    assert call["labels"] == [READERS]
    assert call["basis"] == [f"groups:{READERS}"]


@pytest.mark.anyio
@pytest.mark.parametrize("bad", ["alice@example.com ", "alice\n@example.com", "a" * 257, "", 7])
async def test_a_bad_display_claim_is_dropped_not_refused(tmp_path: Path, bad: object) -> None:
    assert (await verifier().verify(token(okta_login=bad, username="okta_1"))).name == "okta_1"
    app = app_for(tmp_path, Okta())
    good = token(okta_login=bad, username=bad)
    async with serving(app.inner), client_for(app, authorization=f"Bearer {good}") as client:
        assert "okta_groups" in [t.name for t in (await client.list_tools()).tools]


@pytest.mark.anyio
async def test_no_role_group_or_a_bad_token_grants_nothing(tmp_path: Path) -> None:
    okta = Okta()
    app = app_for(tmp_path, okta)
    async with serving(app.inner):
        async with client_for(app, authorization=f"Bearer {token(okta_groups=[])}") as client:
            tools = await client.list_tools()
            denied = await client.call_tool(
                "okta_groups", {"command": "get", "args": {"group": APPROVED}}
            )
        async with http_for(app, authorization=f"Bearer {token(client_id='x')}") as http:
            refused = await http.post(URL, json={})
    assert [t.name for t in tools.tools] == ["okta_status"]
    assert denied.is_error is True
    assert refused.status_code == 401
    assert not [r for r in okta.gets if r.url.path.startswith("/api/")]


# --- settings -------------------------------------------------------------------------------


def test_settings_name_every_problem() -> None:
    with pytest.raises(ValueError) as raised:
        example.load_settings({"COGNITO_PUBLIC_URL": "http://mcp.example.com/mcp"})
    for name in ("COGNITO_PUBLIC_URL", "COGNITO_REGION", "COGNITO_USER_POOL_ID"):
        assert name in str(raised.value)
    for name in ("COGNITO_DOMAIN", "COGNITO_CLIENT_IDS", "COGNITO_ROLES"):
        assert name in str(raised.value)


@pytest.mark.parametrize("name", ["", "mcp-okta-readers ", "mcp\tokta", "m" * 65])
def test_a_role_name_a_label_would_refuse_is_refused(name: str) -> None:
    with pytest.raises(ValueError, match="group names"):
        example.parse_roles(json.dumps({name: ["groups get"]}))


def test_settings_from_the_environment() -> None:
    loaded_settings = example.load_settings(
        {
            "COGNITO_PUBLIC_URL": URL,
            "COGNITO_REGION": "us-east-2",
            "COGNITO_USER_POOL_ID": "us-east-2_Example",
            "COGNITO_DOMAIN": DOMAIN,
            "COGNITO_CLIENT_IDS": f"{CLIENT}, other",
            "COGNITO_ROLES": json.dumps({READERS: ["groups get", "users get"]}),
        }
    )
    assert loaded_settings.scope == SCOPE
    assert loaded_settings.client_ids == frozenset({CLIENT, "other"})
    assert loaded_settings.roles[READERS] == frozenset({("groups", "get"), ("users", "get")})


# --- the pre token generation Lambda --------------------------------------------------------


def event(identities: object, groups: object) -> dict[str, Any]:
    attrs: dict[str, object] = {"email": "alice@example.com", "custom:okta_groups": groups}
    if identities is not None:
        attrs["identities"] = identities
    return {"request": {"userAttributes": attrs}}


def claims_of(result: dict[str, Any]) -> dict[str, Any]:
    return result["response"]["claimsAndScopeOverrideDetails"]["accessTokenGeneration"][
        "claimsToAddOrOverride"
    ]


FEDERATED = json.dumps([{"providerName": "Okta", "providerType": "OIDC"}])


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pre_token, "PROVIDER", "Okta")


@pytest.mark.usefixtures("provider")
@pytest.mark.parametrize(
    "stored", ['["mcp-okta-readers","Everyone"]', "[mcp-okta-readers, Everyone]"]
)
def test_lambda_copies_role_groups_for_a_federated_user(stored: str) -> None:
    claims = claims_of(pre_token.handler(event(FEDERATED, stored), None))
    assert claims == {"okta_groups": [READERS], "okta_login": "alice@example.com"}


@pytest.mark.usefixtures("provider")
@pytest.mark.parametrize("identities", [None, "not json", json.dumps([{"providerName": "Other"}])])
def test_lambda_gives_no_groups_to_anyone_else(identities: object) -> None:
    claims = claims_of(pre_token.handler(event(identities, f'["{READERS}"]'), None))
    assert claims == {"okta_groups": []}


@pytest.mark.usefixtures("provider")
def test_lambda_drops_odd_names_and_too_many_groups() -> None:
    odd = json.dumps([READERS, "mcp-okta-<x>", "mcp-okta-a,b"])
    assert claims_of(pre_token.handler(event(FEDERATED, odd), None))["okta_groups"] == [READERS]
    many = json.dumps([f"mcp-okta-{i}" for i in range(51)])
    assert claims_of(pre_token.handler(event(FEDERATED, many), None))["okta_groups"] == []


def test_lambda_without_a_provider_name_trusts_no_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pre_token, "PROVIDER", "")
    claims = claims_of(pre_token.handler(event(FEDERATED, f'["{READERS}"]'), None))
    assert claims["okta_groups"] == []
