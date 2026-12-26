"""The LiteLLM reference embedder (`examples/litellm/`, docs/embedding-litellm.md): the signer's
tokens, users and roles, and the scope that ties a call to its token."""

import importlib.util
import json
import re
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import anyio
import httpx2
import jwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from test_embed import (  # pyright: ignore[reportMissingImports]
    APPROVED,
    URL,
    Okta,
    client_for,
    env,
    envelope,
    http_for,
    serving,
)

from okta_mcp.exec.executor import tool_name

pytestmark = pytest.mark.usefixtures("load_once")

ROOT = Path(__file__).parent.parent
SOURCE = ROOT / "examples" / "litellm" / "litellm_example.py"
DOC = ROOT / "docs" / "embedding-litellm.md"
ISSUER = "https://litellm.example.com"
JWKS = ISSUER + "/.well-known/jwks.json"
AUDIENCE = "okta-mcp"
CALL = "mcp:tools/call mcp:tools/okta_groups:call"
LIST = "mcp:tools/list"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("litellm_example", SOURCE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("litellm_example", module)
    spec.loader.exec_module(module)
    return module


example = load()

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class LiteLLM:
    def __init__(self, status: int = 200) -> None:
        self.fetches = 0
        self.status = status

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        assert str(request.url) == JWKS
        self.fetches += 1
        public = json.loads(RSAAlgorithm.to_jwk(KEY.public_key()))
        keys = [{**public, "kid": "k1", "alg": "RS256", "use": "sig"}]
        return httpx2.Response(self.status, json={"keys": keys})


def variables(**extra: str) -> dict[str, str]:
    return {
        "LITELLM_ISSUER": ISSUER,
        "LITELLM_JWKS_URL": JWKS,
        "LITELLM_AUDIENCE": AUDIENCE,
        "LITELLM_ROLES": json.dumps({"readers": ["groups get"], "listers": ["groups list"]}),
        "LITELLM_USERS": json.dumps({"alice": ["readers"], "bob": ["listers"], "carol": []}),
        **extra,
    }


def token(key: Any = KEY, kid: str = "k1", alg: str = "RS256", **claims: Any) -> str:
    now = int(time.time())
    body = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "alice",
        "email": "alice@example.com",
        "act": {"sub": "team-security"},
        "scope": CALL,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        **claims,
    }
    body = {k: v for k, v in body.items() if v is not None}
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid})


def verifier(litellm: LiteLLM | None = None) -> Any:
    http = httpx2.AsyncClient(transport=httpx2.MockTransport(litellm or LiteLLM()))
    return example.SignerVerifier(http, example.load_settings(variables()))


def app_for(tmp_path: Path, okta: Okta) -> Any:
    http = httpx2.AsyncClient(transport=httpx2.MockTransport(LiteLLM()))
    return example.build(
        example.load_settings(variables()),
        http,
        env(tmp_path),
        okta_transport=httpx2.MockTransport(okta),
    )


def api_calls(okta: Okta) -> list[str]:
    return [r.url.path for r in okta.gets if r.url.path.startswith("/api/")]


def test_imports_only_the_supported_interface() -> None:
    imported = re.findall(r"^(?:import|from) (okta_mcp\S*)", SOURCE.read_text("utf-8"), re.M)
    assert imported == ["okta_mcp.embed"]


# --- tokens ---------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_good_token_verifies() -> None:
    verified = await verifier().verify(token())
    assert (verified.sub, verified.email, verified.via) == (
        "alice",
        "alice@example.com",
        "team-security",
    )
    assert verified.scopes == frozenset(CALL.split())


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"iss": "https://other.example.com"}, "invalid"),
        ({"aud": "mcp"}, "aud"),
        ({"aud": [AUDIENCE, "mcp"]}, "aud"),
        ({"aud": None}, "invalid"),
        ({"exp": int(time.time()) - 120}, "invalid"),
        ({"iat": int(time.time()) - 3600}, "iat"),
        ({"iat": None}, "invalid"),
        ({"sub": None}, "invalid"),
        ({"sub": ""}, "sub"),
        ({"scope": None}, "invalid"),
        ({"scope": [CALL]}, "scope"),
    ],
)
async def test_a_bad_claim_is_refused(claims: dict[str, Any], reason: str) -> None:
    with pytest.raises(example.TokenError, match=rf"^{reason}$"):
        await verifier().verify(token(**claims))


@pytest.mark.anyio
@pytest.mark.parametrize("bad", ["alice@example.com ", "alice\n@example.com", "a" * 257, "", 7])
async def test_a_bad_display_claim_is_dropped_not_refused(tmp_path: Path, bad: object) -> None:
    app = app_for(tmp_path, Okta())
    good = token(email=bad, act={"sub": bad})
    async with serving(app), client_for(app, authorization=f"Bearer {good}") as client:
        assert "okta_groups" in [t.name for t in (await client.list_tools()).tools]


@pytest.mark.anyio
async def test_a_token_signed_by_another_key_or_alg_is_refused() -> None:
    with pytest.raises(example.TokenError, match=r"^invalid$"):
        await verifier().verify(token(key=OTHER_KEY))
    with pytest.raises(example.TokenError, match=r"^alg$"):
        await verifier().verify(token(key="x" * 32, alg="HS256"))


@pytest.mark.anyio
async def test_unknown_kids_and_failed_fetches_retry_at_most_once_a_minute() -> None:
    for litellm in (LiteLLM(), LiteLLM(status=503)):
        check = verifier(litellm)
        for _ in range(3):
            with pytest.raises(example.TokenError, match=r"^unknown kid$"):
                await check.verify(token(kid="made-up"))
        assert litellm.fetches == 1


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
    assert (await check.verify(token())).sub == "alice"
    assert fetches == 1
    check._tried = -float("inf")
    monkeypatch.setattr(example, "JWKS_TIMEOUT", 60)
    with anyio.move_on_after(0.05):  # as `build_app`'s provider timeout does
        await check.verify(token())
    assert (await check.verify(token())).sub == "alice"
    assert fetches == 2


@pytest.mark.anyio
async def test_a_failed_first_fetch_is_retried_after_seconds_not_a_minute(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 1000.0
    monkeypatch.setattr(example.time, "monotonic", lambda: now)
    source = LiteLLM()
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
    assert (await check.verify(token())).sub == "alice"
    assert source.fetches == 2
    now += example.JWKS_RETRY_FAILED
    with pytest.raises(example.TokenError, match=r"^unknown kid$"):
        await check.verify(token(kid="made-up"))
    assert source.fetches == 2  # the last fetch worked: back to once a minute


@pytest.mark.anyio
async def test_a_malformed_key_does_not_cost_the_good_one() -> None:
    def answer(request: httpx2.Request) -> httpx2.Response:
        keys = LiteLLM()(request).json()["keys"]
        bad = [{"kty": "RSA", "kid": "b"}, {"kty": "RSA", "kid": "c", "n": 7, "e": "AQAB"}]
        return httpx2.Response(200, json={"keys": [*bad, *keys]})

    check = verifier()
    check.http = httpx2.AsyncClient(transport=httpx2.MockTransport(answer))
    assert (await check.verify(token())).sub == "alice"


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
        assert (await check.verify(token())).sub == "alice"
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
    assert (await check.verify(token())).sub == "alice"
    listed.pop(0)
    await check.refresh()
    with pytest.raises(example.TokenError, match=r"^unknown kid$"):
        await check.verify(token())


# --- served: identity, roles, the token's tool ------------------------------------------------


@pytest.mark.anyio
async def test_a_user_gets_their_roles_commands_with_labels_and_basis(tmp_path: Path) -> None:
    okta = Okta()
    app = app_for(tmp_path, okta)
    async with serving(app), client_for(app, authorization=f"Bearer {token()}") as client:
        tools = await client.list_tools()
        status = envelope(await client.call_tool("okta_status", {}))
        allowed = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
        denied = await client.call_tool("okta_groups", {"command": "list", "args": {}})
    assert [t.name for t in tools.tools] == ["okta_groups", "okta_help", "okta_status"]
    assert status["roles"] == ["readers"]
    assert allowed.is_error is False
    assert denied.is_error is True
    assert api_calls(okta) == [f"/api/v1/groups/{APPROVED}"]
    audit = [json.loads(line) for line in (tmp_path / "audit.log").read_text().splitlines()]
    (call,) = [a for a in audit if a.get("command") == "get" and a.get("tool") == "okta_groups"]
    assert (call["uid"], call["sub"], call["client_id"]) == (
        "alice",
        "alice@example.com",
        "team-security",
    )
    assert (call["labels"], call["basis"]) == (["readers"], ["roles:readers"])


@pytest.mark.anyio
@pytest.mark.parametrize(
    "scope", [LIST, "mcp:tools/call", "mcp:tools/call mcp:tools/get_weather:call", CALL + "s"]
)
async def test_a_token_not_signed_for_this_tool_reads_nothing(tmp_path: Path, scope: str) -> None:
    okta = Okta()
    app = app_for(tmp_path, okta)
    async with (
        serving(app),
        client_for(app, authorization=f"Bearer {token(scope=scope)}") as client,
    ):
        tools = await client.list_tools()
        denied = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
    assert "okta_groups" in [t.name for t in tools.tools]
    assert denied.is_error is True
    assert api_calls(okta) == []


@pytest.mark.parametrize("domain", ["groups", "network-zones", "identity-providers"])
def test_the_scope_names_the_tool_the_server_serves(domain: str) -> None:
    assert example.tool_scope(domain) == f"mcp:tools/{tool_name(domain)}:call"


@pytest.mark.anyio
async def test_unlisted_ids_bad_tokens_and_no_token_are_401(tmp_path: Path) -> None:
    okta = Okta()
    app = app_for(tmp_path, okta)
    good = token()
    headers: list[dict[str, str]] = [
        {"authorization": f"Bearer {token(sub='mallory')}"},
        {"authorization": f"Bearer {token(sub='litellm-proxy')}"},
        {"authorization": f"Bearer {token(aud='mcp')}"},
        {"authorization": f"Basic {good}"},
        {"x-user": "alice"},
        {},
    ]
    async with serving(app):
        for header in headers:
            async with http_for(app, **header) as http:
                assert (await http.post(URL, json={})).status_code == 401, header
        async with client_for(app, authorization=f"Bearer {token(sub='carol')}") as client:
            assert [t.name for t in (await client.list_tools()).tools] == ["okta_status"]
    assert api_calls(okta) == []


# --- settings -------------------------------------------------------------------------------


def test_settings_name_every_problem() -> None:
    with pytest.raises(ValueError) as raised:
        example.load_settings({})
    for name in variables():
        assert name in str(raised.value)


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ({"LITELLM_JWKS_URL": "http://litellm.example.com/jwks.json"}, "LITELLM_JWKS_URL"),
        ({"LITELLM_USERS": '{"litellm-proxy": ["readers"]}'}, "not one person"),
        ({"LITELLM_USERS": '{"default_user_id": ["readers"]}'}, "not one person"),
        ({"LITELLM_USERS": '{"alice": ["admins"]}'}, "not in LITELLM_ROLES: admins"),
        ({"LITELLM_USERS": '{"alice": "readers"}'}, "LITELLM_USERS: each entry"),
        ({"LITELLM_ROLES": '{"readers": ["groups"]}'}, "'<domain> <command>'"),
        ({"LITELLM_ROLES": '{"readers ": ["groups get"]}'}, "printable"),
        ({"LITELLM_ROLES": "not json"}, "LITELLM_ROLES: a JSON object"),
    ],
)
def test_a_bad_setting_is_refused(extra: dict[str, str], message: str) -> None:
    with pytest.raises(ValueError, match=re.escape(message)):
        example.load_settings(variables(**extra))


@pytest.mark.parametrize(
    ("url", "proxied"), [("http://127.0.0.1:4000/.well-known/jwks.json", False), (JWKS, True)]
)
def test_a_loopback_jwks_never_goes_through_a_proxy(
    monkeypatch: pytest.MonkeyPatch, url: str, proxied: bool
) -> None:
    clients: list[httpx2.AsyncClient] = []

    def build(_settings: Any, http: httpx2.AsyncClient, _environ: Any) -> None:
        clients.append(http)

    for name, value in variables(LITELLM_JWKS_URL=url).items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(example, "build", build)
    monkeypatch.setattr("uvicorn.run", lambda *_a, **_k: None)  # pyright: ignore[reportUnknownLambdaType, reportUnknownArgumentType]
    example.main()
    assert clients[0].trust_env is proxied


def test_the_gateway_config_in_the_docs_matches_the_example() -> None:
    (block,) = re.findall(r"```yaml\n(.*?)```", DOC.read_text("utf-8"), re.S)
    config = yaml.safe_load(block)
    (guardrail,) = config["guardrails"]
    params = guardrail["litellm_params"]
    assert params["guardrail"] == "mcp_jwt_signer"
    assert params["default_on"] is True
    assert (params["issuer"], params["audience"]) == (ISSUER, AUDIENCE)
    assert params["ttl_seconds"] <= example.MAX_AGE
    assert "allowed_scopes" not in params  # the example needs the scopes LiteLLM generates
