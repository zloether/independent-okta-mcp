"""Embedded mode (`okta_mcp.embed`, docs/embedding.md): custom identity and authorization
around the same validation, Okta client and output path."""

import base64
import importlib.util
import json
import logging
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import anyio
import httpx2
import mcp_types as types
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from starlette.applications import Starlette

from okta_mcp.config import ConfigError, load_config
from okta_mcp.embed import (
    Allow,
    AuthorizationRequest,
    Caller,
    Request,
    build_app,
)
from okta_mcp.exec.executor import FORBIDDEN
from okta_mcp.exec.output import field_limit, limit_fields
from okta_mcp.registry.loader import Registry, load_registry
from okta_mcp.registry.spec import SpecIndex, load_spec
from okta_mcp.tools import NO_GRANTS

ORG = "https://example.okta.com"
BASE = "https://mcp.example.com"
URL = BASE + "/mcp"
APPROVED = "00g1approved00000000"
USER = "00u1alice00000000000"
LOGIN = "alice@example.com"
LOOKALIKE = "00u1lookalike0000000"
OTHER = "00g1other00000000000"
GATEWAY_KEY = "example-gateway-key"
EXAMPLE = Path(__file__).parent.parent / "examples" / "embedded" / "gateway_example.py"


def group(gid: str, name: str) -> dict[str, Any]:
    return {
        "id": gid,
        "type": "OKTA_GROUP",
        "objectClass": ["okta:user_group"],
        "created": "2026-01-01T00:00:00.000Z",
        "profile": {"name": name, "description": "Staff", "secretNote": "hidden"},
        "_links": {"self": {"href": f"{ORG}/api/v1/groups/{gid}"}},
    }


class Okta:
    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []

    @property
    def gets(self) -> list[httpx2.Request]:
        return [r for r in self.requests if r.method == "GET"]

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/oauth2/v1/token":
            return httpx2.Response(
                200, json={"access_token": "svc", "token_type": "Bearer", "expires_in": 3600}
            )
        if path == f"/api/v1/groups/{APPROVED}":
            return httpx2.Response(200, json=group(APPROVED, "Approved"))
        if path == f"/api/v1/groups/{OTHER}":
            return httpx2.Response(200, json=group(OTHER, "Other"))
        if path == f"/api/v1/users/{LOOKALIKE}":
            # Okta answering an ID-shaped value with another user: a login shortname match.
            return httpx2.Response(
                200, json={"id": USER, "status": "ACTIVE", "profile": {"login": LOGIN}}
            )
        if path in (f"/api/v1/users/{LOGIN}", f"/api/v1/users/{USER}"):
            return httpx2.Response(
                200, json={"id": USER, "status": "ACTIVE", "profile": {"login": LOGIN}}
            )
        if path == f"/api/v1/users/{USER}/groups":
            return httpx2.Response(200, json=[group(APPROVED, "Approved"), group(OTHER, "O")])
        if path == "/api/v1/logs":
            return httpx2.Response(200, json=[])
        if path == "/api/v1/groups":
            return httpx2.Response(
                200, json=[group(APPROVED, "Approved"), group(OTHER, "Other"), group(OTHER, "3")]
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
        "MCP_CURSOR_KEY": "A" * 44,
        "MCP_AUDIT_LOG": str(tmp_path / "audit.log"),
        "OKTA_ORG_URL": ORG,
        "OKTA_SCOPES": "okta.groups.read okta.users.read okta.logs.read okta.apps.read",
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


class HeaderIdentity:
    """`X-Test-User` names the caller; anything else is unauthenticated."""

    def __init__(self) -> None:
        self.calls = 0

    async def identify(self, request: Request) -> Caller | None:
        self.calls += 1
        user = request.headers.get("x-test-user")
        return Caller(id=user, name=f"{user}@example.com") if user else None


class Rules:
    """A permission service stand-in: per caller, the commands visible and an `authorize`
    answer (an `Allow`, `None`, or something to raise or sleep on)."""

    def __init__(
        self,
        visible: dict[str, list[tuple[str, str]]],
        decide: Allow | Callable[[AuthorizationRequest], Awaitable[Any]] | None = None,
    ) -> None:
        self.shown = visible
        self.decide = decide
        self.requests: list[AuthorizationRequest] = []

    async def visible(self, caller: Caller) -> Iterable[tuple[str, str]]:
        return self.shown.get(caller.id, [])

    async def authorize(self, request: AuthorizationRequest) -> Allow | None:
        self.requests.append(request)
        if self.decide is None or isinstance(self.decide, Allow):
            return self.decide
        return await self.decide(request)


@asynccontextmanager
async def serving(app: Starlette) -> AsyncIterator[Starlette]:
    async with app.router.lifespan_context(app):
        yield app


def http_for(app: Starlette, **headers: str) -> httpx2.AsyncClient:
    """`headers` by keyword, `_` for `-`."""
    named = {k.replace("_", "-"): v for k, v in headers.items()}
    return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE, headers=named)


@asynccontextmanager
async def client_for(app: Starlette, **headers: str) -> AsyncIterator[Client]:
    async with (
        http_for(app, **headers) as http,
        Client(streamable_http_client(URL, http_client=http)) as client,
    ):
        yield client


def app_for(tmp_path: Path, okta: Okta, rules: Rules, **kwargs: Any) -> Starlette:
    return build_app(
        identity=HeaderIdentity(),
        authorization=rules,
        environ=env(tmp_path),
        okta_transport=httpx2.MockTransport(okta),
        **kwargs,
    )


def envelope(result: types.CallToolResult) -> dict[str, Any]:
    (block,) = result.content
    assert isinstance(block, types.TextContent)
    return json.loads(block.text)


GET = ("groups", "get")
LIST = ("groups", "list")
FIELDS = ("id", "profile.name")


# --- the example: the milestone's acceptance test -----------------------------------------


def load_example() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gateway_example", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("gateway_example", module)
    spec.loader.exec_module(module)
    return module


def test_the_example_imports_only_the_supported_interface() -> None:
    source = EXAMPLE.read_text(encoding="utf-8")
    imported = {
        line.split()[1]
        for line in source.splitlines()
        if line.startswith(("import ", "from ")) or line.strip().startswith("import ")
    }
    assert {m for m in imported if m.startswith("okta_mcp")} == {"okta_mcp.embed"}


@pytest.mark.anyio
async def test_example_one_caller_gets_approved_fields_another_is_refused_before_okta(
    tmp_path: Path,
) -> None:
    example = load_example()
    okta = Okta()
    app = build_app(
        identity=example.ExampleIdentity(GATEWAY_KEY, {"alice": "Alice", "bob": "Bob"}),
        authorization=example.ExamplePermissions(["alice"], APPROVED),
        environ=env(tmp_path),
        okta_transport=httpx2.MockTransport(okta),
    )
    gateway = {"authorization": f"Bearer {GATEWAY_KEY}"}
    async with serving(app):
        async with client_for(app, **gateway, x_example_user="alice") as alice:
            tools = await alice.list_tools()
            allowed = await alice.call_tool(
                "okta_groups", {"command": "get", "args": {"group": APPROVED}, "select": "*"}
            )
        gets_after_alice = len(okta.gets)
        async with client_for(app, **gateway, x_example_user="bob") as bob:
            bob_tools = await bob.list_tools()
            denied = await bob.call_tool(
                "okta_groups", {"command": "get", "args": {"group": APPROVED}}
            )
        async with http_for(app, x_example_user="alice") as no_gateway:
            unauthenticated = await no_gateway.post(URL, json={})
    assert [t.name for t in tools.tools] == ["okta_groups", "okta_help", "okta_status"]
    assert allowed.is_error is False
    assert envelope(allowed)["item"] == {
        "id": APPROVED,
        "profile": {"name": "Approved", "description": "Staff"},
    }
    assert gets_after_alice == 1
    assert [t.name for t in bob_tools.tools] == ["okta_status"]
    assert denied.is_error is True
    assert envelope(denied)["error"]["code"] == "forbidden_by_policy"
    assert len(okta.gets) == gets_after_alice  # bob's call sent nothing to Okta
    assert unauthenticated.status_code == 401


# --- identity -------------------------------------------------------------------------------


class RaisingIdentity:
    async def identify(self, request: Request) -> Caller | None:
        raise RuntimeError("secret detail")


class WrongTypeIdentity:
    async def identify(self, request: Request) -> Any:
        return {"id": "alice"}


class SlowIdentity:
    async def identify(self, request: Request) -> Caller | None:
        await anyio.sleep(10)
        return Caller(id="alice")


@pytest.mark.anyio
@pytest.mark.parametrize("identity", [RaisingIdentity(), WrongTypeIdentity(), SlowIdentity()])
async def test_a_failing_identity_provider_is_401(tmp_path: Path, identity: Any) -> None:
    app = build_app(
        identity=identity,
        authorization=Rules({"alice": [GET]}, Allow()),
        environ=env(tmp_path),
        okta_transport=httpx2.MockTransport(Okta()),
        provider_timeout=0.1,
    )
    async with serving(app), http_for(app) as http:
        response = await http.post(URL, json={})
    assert response.status_code == 401
    assert "secret" not in response.text


@pytest.mark.anyio
async def test_no_caller_is_401_and_health_needs_none(tmp_path: Path) -> None:
    identity = HeaderIdentity()
    app = build_app(
        identity=identity,
        authorization=Rules({}),
        environ=env(tmp_path),
        okta_transport=httpx2.MockTransport(Okta()),
    )
    async with serving(app), http_for(app) as http:
        assert (await http.post(URL, json={})).status_code == 401
        assert (await http.get("/healthz")).status_code == 200
    assert identity.calls == 1  # health never identifies


@pytest.mark.anyio
async def test_disallowed_origin_is_refused_before_identity(tmp_path: Path) -> None:
    identity = HeaderIdentity()
    app = build_app(
        identity=identity,
        authorization=Rules({}),
        environ=env(tmp_path),
        okta_transport=httpx2.MockTransport(Okta()),
    )
    async with serving(app), http_for(app, origin="https://evil.example.com") as http:
        response = await http.post(URL, json={}, headers={"x-test-user": "alice"})
    assert response.status_code == 403
    assert identity.calls == 0


def test_caller_fields_are_checked() -> None:
    for bad in ["", " alice", "a\nb", "x" * 257]:
        with pytest.raises(ValueError, match=r"Caller\.id"):
            Caller(id=bad)
    with pytest.raises(ValueError, match=r"Caller\.name"):
        Caller(id="alice", name="")


@pytest.mark.parametrize(
    "bad",
    [
        ["reader"],  # a list, not a tuple
        "reader",  # a bare string would be one label per character
        ("reader", 1),
        ("",),
        (" reader",),
        ("a\nb",),
        ("x" * 65,),
        tuple(f"r{n}" for n in range(17)),
    ],
)
def test_caller_labels_are_checked(bad: Any) -> None:
    with pytest.raises(ValueError, match=r"Caller\.labels"):
        Caller(id="alice", labels=bad)


def test_caller_labels_take_up_to_the_limit_counting_distinct_labels() -> None:
    assert Caller(id="alice", labels=("x" * 64,)).labels == ("x" * 64,)
    assert len(Caller(id="alice", labels=tuple(f"r{n}" for n in range(16))).labels) == 16
    assert len(Caller(id="alice", labels=tuple(f"r{n % 10}" for n in range(30))).labels) == 30


# --- discovery ------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_visible_narrows_tools_status_and_help(tmp_path: Path) -> None:
    rules = Rules({"alice": [GET, ("groups", "no-such-command"), ("nope", "list")]}, Allow())
    app = app_for(tmp_path, Okta(), rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        tools = await client.list_tools()
        status = await client.call_tool("okta_status", {})
        help_get = await client.call_tool("okta_help", {"tool": "okta_groups", "command": "get"})
        help_list = await client.call_tool("okta_help", {"tool": "okta_groups", "command": "list"})
    (groups,) = [t for t in tools.tools if t.name == "okta_groups"]
    assert groups.input_schema["properties"]["command"]["enum"] == ["get"]
    body = envelope(status)
    assert body["user"] == "alice@example.com"
    assert body["tools"] == {"okta_groups": {"commands": ["get"]}}
    assert help_get.is_error is False
    assert help_list.is_error is True


class BadVisible(Rules):
    async def visible(self, caller: Caller) -> Any:
        return [GET, "groups list"]


class RaisingVisible(Rules):
    async def visible(self, caller: Caller) -> Iterable[tuple[str, str]]:
        raise RuntimeError("down")


class LazyRaisingVisible(Rules):
    async def visible(self, caller: Caller) -> Iterable[tuple[str, str]]:
        def pairs() -> Iterable[tuple[str, str]]:
            yield GET
            raise KeyError("caller data")

        return pairs()


class EndlessVisible(Rules):
    async def visible(self, caller: Caller) -> Iterable[tuple[str, str]]:
        def pairs() -> Iterable[tuple[str, str]]:
            while True:
                yield GET

        return pairs()


@pytest.mark.anyio
@pytest.mark.parametrize("cls", [BadVisible, RaisingVisible, LazyRaisingVisible, EndlessVisible])
async def test_a_failing_visible_shows_nothing_and_permits_nothing(
    tmp_path: Path, cls: type[Rules]
) -> None:
    okta = Okta()
    rules = cls({"alice": [GET]}, Allow())
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        tools = await client.list_tools()
        result = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
    assert [t.name for t in tools.tools] == ["okta_status"]
    assert envelope(result)["error"]["code"] == "forbidden_by_policy"
    assert rules.requests == []  # refused at the first gate: authorize never asked
    assert okta.gets == []


# --- authorization at call time ---------------------------------------------------------


async def _raise(request: AuthorizationRequest) -> Allow | None:
    raise RuntimeError("permission service down")


async def _slow(request: AuthorizationRequest) -> Allow | None:
    await anyio.sleep(10)
    return Allow()


async def _wrong_type(request: AuthorizationRequest) -> Any:
    return True


async def _bad_fields(request: AuthorizationRequest) -> Allow | None:
    return Allow(fields=("*",))


async def _swallows_cancellation(request: AuthorizationRequest) -> Allow | None:
    try:
        await anyio.sleep(10)
    except anyio.get_cancelled_exc_class():
        pass  # a provider that turns cancellation into a fallback answer
    return Allow()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "decide", [None, _raise, _slow, _wrong_type, _bad_fields, _swallows_cancellation]
)
async def test_a_visible_command_is_still_refused_without_an_allow(
    tmp_path: Path, decide: Any
) -> None:
    """A tool list is not a grant: deny, error, timeout or no decision sends nothing."""
    okta = Okta()
    rules = Rules({"alice": [GET]}, decide)
    app = app_for(tmp_path, okta, rules, provider_timeout=0.1)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
    assert envelope(result)["error"] == {
        "code": "forbidden_by_policy",
        "message": FORBIDDEN,
        "request_id": envelope(result)["error"]["request_id"],
    }
    assert len(rules.requests) == 1
    assert okta.gets == []


@pytest.mark.anyio
async def test_authorize_sees_the_validated_target_read_only(tmp_path: Path) -> None:
    seen: list[AuthorizationRequest] = []

    async def decide(request: AuthorizationRequest) -> Allow | None:
        seen.append(request)
        with pytest.raises(TypeError):
            request.args["group"] = OTHER  # type: ignore[index]
        return Allow(fields=FIELDS) if request.args.get("group") == APPROVED else None

    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [GET]}, decide))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        ok = await client.call_tool("okta_groups", {"command": "get", "args": {"group": APPROVED}})
        other = await client.call_tool("okta_groups", {"command": "get", "args": {"group": OTHER}})
        invalid = await client.call_tool("okta_groups", {"command": "get", "args": {"group": "x"}})
    assert envelope(ok)["item"] == {"id": APPROVED, "profile": {"name": "Approved"}}
    assert envelope(other)["error"]["code"] == "forbidden_by_policy"
    # Validation comes first: the provider never sees args the schema refused.
    assert envelope(invalid)["error"]["code"] == "invalid_arguments"
    assert [(r.caller.id, r.domain, r.command, dict(r.args), r.resumed) for r in seen] == [
        ("alice", "groups", "get", {"group": APPROVED}, False),
        ("alice", "groups", "get", {"group": OTHER}, False),
    ]
    assert [r.url.path for r in okta.gets] == [f"/api/v1/groups/{APPROVED}"]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({"select": "*"}, {"id": APPROVED, "profile": {"name": "Approved"}}),
        ({"select": "*", "links": True}, {"id": APPROVED, "profile": {"name": "Approved"}}),
        (
            {"select": "id,profile.secretNote,objectClass,_links.self.href"},
            {
                "id": APPROVED,
                "profile.secretNote": None,
                "objectClass": None,
                "_links.self.href": None,
            },
        ),
        ({}, {"id": APPROVED, "profile": {"name": "Approved"}}),
    ],
)
async def test_select_and_links_never_widen_the_field_limit(
    tmp_path: Path, options: dict[str, Any], expected: dict[str, Any]
) -> None:
    app = app_for(tmp_path, Okta(), Rules({"alice": [GET]}, Allow(fields=FIELDS)))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}, **options}
        )
    assert envelope(result)["item"] == expected


@pytest.mark.anyio
async def test_a_resumed_page_is_authorized_again(tmp_path: Path) -> None:
    allowed = {"value": True}

    async def decide(request: AuthorizationRequest) -> Allow | None:
        return Allow(fields=("id",)) if allowed["value"] else None

    okta = Okta()
    rules = Rules({"alice": [LIST]}, decide)
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        first = await client.call_tool("okta_groups", {"command": "list", "limit": 1})
        cursor = envelope(first)["next_cursor"]
        second = await client.call_tool(
            "okta_groups", {"command": "list", "limit": 1, "cursor": cursor}
        )
        gets = len(okta.gets)
        allowed["value"] = False
        third = await client.call_tool(
            "okta_groups", {"command": "list", "limit": 1, "cursor": cursor}
        )
    assert envelope(first)["rows"] == [[APPROVED, None, None]]
    assert envelope(second)["rows"] == [[OTHER, None, None]]
    assert envelope(third)["error"]["code"] == "forbidden_by_policy"
    assert len(okta.gets) == gets
    assert [r.resumed for r in rules.requests] == [False, True, True]


LIMITED = Allow(fields=("id", "profile.name"))


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("args", "decision", "sent"),
    [
        # An expression may name what the limit returns, and nothing else.
        ({"search": 'profile.name sw "A"'}, LIMITED, True),
        ({"sort_by": "profile.name"}, LIMITED, True),
        ({"search": 'profile.description sw "A"'}, LIMITED, False),
        ({"search": 'profile.name sw "A" and type eq "OKTA_GROUP"'}, LIMITED, False),
        ({"sort_by": "type"}, LIMITED, False),
        # Ignoring case, as Okta reads names: covered, and returned.
        ({"search": 'PROFILE.NAME sw "A"'}, LIMITED, True),
        ({"search": 'profile.name sw "A"'}, Allow(fields=("id", "Profile.Name")), True),
        ({"filter": 'TYPE eq "OKTA_GROUP"'}, Allow(fields=("Type",)), False),  # reviewed
        # A free-text or reviewed match only without a limit.
        ({"q": "App"}, LIMITED, False),
        ({"filter": 'type eq "OKTA_GROUP"'}, LIMITED, False),
        ({"q": "App"}, Allow(), True),
        ({"search": 'profile.description sw "A"'}, Allow(), True),
        # Raising the call to sensitive: never in this mode.
        ({"expand": "stats"}, Allow(), False),
    ],
)
async def test_args_never_read_back_what_the_field_limit_hides(
    tmp_path: Path, args: dict[str, str], decision: Allow, sent: bool
) -> None:
    okta = Okta()
    rules = Rules({"alice": [LIST]}, decision)
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool("okta_groups", {"command": "list", "args": args})
    body = envelope(result)
    if sent:
        assert "error" not in body
        assert len(okta.gets) == 1
    else:
        assert body["error"]["code"] == "forbidden_by_policy"
        assert okta.gets == []


@pytest.mark.anyio
async def test_a_redacted_attribute_is_never_searchable(tmp_path: Path) -> None:
    okta = Okta()
    rules = Rules({"alice": [("users", "list")]}, Allow())
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_users",
            {"command": "list", "args": {"search": 'credentials.password.value sw "a"'}},
        )
    assert envelope(result)["error"]["code"] == "forbidden_by_policy"
    assert rules.requests == []  # the engine's invariant, before the provider
    assert okta.gets == []


GET_GROUPS = ("users", "get-groups")


@pytest.mark.anyio
async def test_a_login_is_decided_again_by_the_id_it_names(tmp_path: Path) -> None:
    """The first decision sees the login; the lookup runs; the second sees the ID, and a
    refusal there sends nothing more."""

    async def by_id(request: AuthorizationRequest) -> Allow | None:
        if not request.resolved:
            return Allow(fields=("id", "profile.name"))
        return Allow(fields=("id",)) if request.resolved.get("user") == USER else None

    okta = Okta()
    rules = Rules({"alice": [GET_GROUPS]}, by_id)
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_users", {"command": "get-groups", "args": {"user": LOGIN}, "limit": 1}
        )
        cursor = envelope(result)["next_cursor"]
        resumed = await client.call_tool(
            "okta_users",
            {"command": "get-groups", "args": {"user": LOGIN}, "limit": 1, "cursor": cursor},
        )
    # The two decisions' limits narrow to what both allow.
    assert envelope(result)["rows"] == [[APPROVED, None, None]]
    assert envelope(resumed)["rows"] == [[OTHER, None, None]]
    assert [(dict(r.resolved), r.resumed) for r in rules.requests] == [
        ({}, False),
        ({"user": USER}, False),
        ({"user": USER}, True),  # from the cursor: one decision, no lookup
    ]
    assert [r.url.path for r in okta.gets] == [
        f"/api/v1/users/{LOGIN}",
        f"/api/v1/users/{USER}/groups",
        f"/api/v1/users/{USER}/groups",
    ]
    # Audit (plan 10.5): one target for both pages; the resumed page names the first call,
    # carried in the sealed cursor.
    first, second = [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]
    assert first["targets"] == second["targets"] == {"user": USER}
    assert second["parent_request_id"] == first["request_id"]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "command", "more"),
    [
        ("okta_users", "get-groups", {}),
        ("okta_diagnostics", "login-failures", {}),
        ("okta_logs", "timeline", {}),
        ("okta_diagnostics", "app-access", {"app": "0oa1payroll000000000"}),
    ],
)
async def test_a_refusal_by_id_sends_nothing_after_the_lookup(
    tmp_path: Path, tool: str, command: str, more: dict[str, str]
) -> None:
    async def login_only(request: AuthorizationRequest) -> Allow | None:
        return None if request.resolved else Allow()

    okta = Okta()
    domain = tool.removeprefix("okta_")
    rules = Rules({"alice": [(domain, command)]}, login_only)
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(tool, {"command": command, "args": {"user": LOGIN, **more}})
        # Answered as a login that doesn't exist, so a refusal by ID can't confirm the login.
        missing = await client.call_tool(
            tool, {"command": command, "args": {"user": "nobody@example.com", **more}}
        )
    refused, absent = envelope(result)["error"], envelope(missing)["error"]
    assert (refused["code"], refused["message"]) == (absent["code"], absent["message"])
    assert refused["code"] == "not_found"
    # Nothing after the refused lookup (the 404 is the missing login's own lookup).
    assert [str(r.url) for r in okta.gets] == [
        f"{ORG}/api/v1/users/{LOGIN}",
        f"{ORG}/api/v1/users/nobody@example.com",
    ]
    assert [dict(r.resolved) for r in rules.requests][:2] == [{}, {"user": USER}]
    lines = [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]
    assert (lines[0]["event"], lines[0]["reason"]) == ("tool_denied", "provider_refused")
    assert lines[1]["event"] == "tool_call"
    # The refusal after the lookup still names whom the caller asked for (plan 10.5 M2); the
    # login nobody has names no one. An app ID is recorded as sent, either way.
    assert lines[0]["targets"] == {"user": USER, **more}
    assert lines[1].get("targets", {}) == more


@pytest.mark.anyio
async def test_app_access_takes_no_label_under_a_per_user_grant(tmp_path: Path) -> None:
    """The authorizer sees the arg as sent: a label would hide an app it refuses by ID."""
    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [("diagnostics", "app-access")]}, Allow()))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_diagnostics", {"command": "app-access", "args": {"user": LOGIN, "app": "Payroll"}}
        )
    assert envelope(result)["error"]["code"] == "invalid_arguments"
    assert not okta.gets


@pytest.mark.anyio
async def test_login_failures_skips_the_shortname_under_a_per_user_grant(tmp_path: Path) -> None:
    """Sign-ins Okta logged under a shared shortname may be a user outside the grant
    (security review, ambiguous_shortname): under a by-ID decision they aren't read."""
    okta = Okta()
    rules = Rules({"alice": [("diagnostics", "login-failures")]}, Allow())
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_diagnostics", {"command": "login-failures", "args": {"user": LOGIN}}
        )
    logs = [r for r in okta.gets if r.url.path == "/api/v1/logs"]
    assert len(logs) == 1
    assert "unknown" not in logs[0].url.params["filter"]
    # Said, so "none found" isn't read into it.
    assert envelope(result)["item"]["skipped"] == [
        {"check": "ambiguous_shortname", "reason": "not read under a per-user grant"}
    ]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("args", "fields", "sent"),
    [
        ({"count_by": "eventType"}, ("eventType",), True),
        ({"count_by": "eventType"}, None, True),
        ({"count_by": "client.ipAddress"}, ("eventType",), False),
        ({"count_by": "eventType", "filter": 'actor.id eq "x"'}, ("eventType",), False),
        ({"count_by": "eventType"}, (), False),
    ],
)
async def test_logs_count_by_a_field_the_grant_hides_is_refused(
    tmp_path: Path, args: dict[str, str], fields: tuple[str, ...] | None, sent: bool
) -> None:
    okta = Okta()
    rules = Rules({"alice": [("logs", "count")]}, Allow(fields=fields))
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool("okta_logs", {"command": "count", "args": args})
    if sent:
        assert envelope(result)["item"]["window"]["complete"] is True
        assert len(okta.gets) == 1
    else:
        assert envelope(result)["error"]["code"] == "forbidden_by_policy"
        assert okta.gets == []


@pytest.mark.anyio
@pytest.mark.parametrize("needed", [True, False])
async def test_a_timeline_takes_the_limit_decided_by_id(tmp_path: Path, needed: bool) -> None:
    """The second decision can narrow the limit after the lookup: columns follow it, and a
    limit that hides what the timeline matches on refuses, reading no event."""
    base = ("actor.id", "target.id", "published")

    async def by_id(request: AuthorizationRequest) -> Allow | None:
        if not request.resolved:
            return Allow()
        return Allow(fields=(*base, "eventType") if needed else ("eventType",))

    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [("logs", "timeline")]}, by_id))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_logs", {"command": "timeline", "args": {"user": LOGIN}}
        )
    if needed:
        item = envelope(result)["item"]
        assert item["cols"] == ["time", "event", "user_was", "on_id", "more_targets"]
        assert "ip" in item["columns_hidden_from_your_role"]
    else:
        assert envelope(result)["error"]["code"] == "not_found"
        assert [r.url.path for r in okta.gets] == [f"/api/v1/users/{LOGIN}"]


@pytest.mark.anyio
async def test_a_limit_decided_by_id_holds_for_leaving_out_token_grants(tmp_path: Path) -> None:
    """Allowed until the lookup, then narrowed to hide what the option matches on."""
    base = ("actor.id", "target.id", "published", "eventType")

    async def by_id(request: AuthorizationRequest) -> Allow | None:
        return Allow(fields=base) if request.resolved else Allow()

    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [("logs", "timeline")]}, by_id))
    args = {"user": LOGIN, "leave_out_token_grants": True}
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool("okta_logs", {"command": "timeline", "args": args})
    assert envelope(result)["error"]["code"] == "not_found"
    assert [r.url.path for r in okta.gets] == [f"/api/v1/users/{LOGIN}"]
    line = json.loads((tmp_path / "audit.log").read_text().splitlines()[0])
    assert (line["event"], line["reason"]) == ("tool_denied", "provider_refused")


@pytest.mark.anyio
async def test_users_get_decides_a_login_by_its_id(tmp_path: Path) -> None:
    async def by_id(request: AuthorizationRequest) -> Allow | None:
        return None if request.resolved.get("user") == USER else Allow(fields=("id",))

    okta = Okta()
    rules = Rules({"alice": [("users", "get")]}, by_id)
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        refused = await client.call_tool("okta_users", {"command": "get", "args": {"user": LOGIN}})
        shortname = await client.call_tool(
            "okta_users", {"command": "get", "args": {"user": "alice"}}
        )
    assert envelope(refused)["error"]["code"] == "not_found"
    assert envelope(shortname)["error"] == {
        **envelope(refused)["error"],
        "request_id": envelope(shortname)["error"]["request_id"],
    }
    # The login lookup only: the record by ID was never fetched.
    assert [r.url.path for r in okta.gets] == [f"/api/v1/users/{LOGIN}", "/api/v1/users/alice"]
    assert [dict(r.resolved) for r in rules.requests] == [{}, {"user": USER}, {}]
    refused_line, shortname_line = [
        json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()
    ]
    assert refused_line["targets"] == {"user": USER}  # the `_by_login` lookup (plan 10.5)
    assert "targets" not in shortname_line  # a shortname isn't an exact login here


@pytest.mark.anyio
async def test_users_get_by_login_is_one_request_once_allowed(tmp_path: Path) -> None:
    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [("users", "get")]}, Allow(fields=("id",))))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool("okta_users", {"command": "get", "args": {"user": LOGIN}})
    assert envelope(result)["item"] == {"id": USER}
    # The lookup's user is the result: one getUser, as without embedding.
    assert [r.url.path for r in okta.gets] == [f"/api/v1/users/{LOGIN}"]


@pytest.mark.anyio
async def test_users_get_answers_an_id_only_with_that_user(tmp_path: Path) -> None:
    """The provider decided on the ID the caller sent; a user Okta returns for it under
    another ID (a login shortname that looks like an ID) is not that user."""
    okta = Okta()
    rules = Rules({"alice": [("users", "get")]}, Allow())
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        other = await client.call_tool(
            "okta_users", {"command": "get", "args": {"user": LOOKALIKE}}
        )
        exact = await client.call_tool("okta_users", {"command": "get", "args": {"user": USER}})
    assert envelope(other)["error"]["code"] == "not_found"
    assert envelope(exact)["item"]["id"] == USER
    assert [dict(r.resolved) for r in rules.requests] == [{}, {}]
    assert [r.url.path for r in okta.gets] == [
        f"/api/v1/users/{LOOKALIKE}",
        f"/api/v1/users/{USER}",
    ]


@pytest.mark.anyio
async def test_an_id_is_not_decided_twice(tmp_path: Path) -> None:
    okta = Okta()
    rules = Rules({"alice": [GET_GROUPS]}, Allow())
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        await client.call_tool("okta_users", {"command": "get-groups", "args": {"user": USER}})
    assert [dict(r.resolved) for r in rules.requests] == [{}]
    # get-groups' endpoint also reads a login shortname: the ID is checked to be a user first.
    assert [r.url.path for r in okta.gets] == [
        f"/api/v1/users/{USER}",
        f"/api/v1/users/{USER}/groups",
    ]


@pytest.mark.anyio
async def test_a_sub_endpoint_answers_an_id_only_for_that_user(tmp_path: Path) -> None:
    """listUserGroups, like getUser, reads an ID-shaped value as a login shortname too: a user
    whose login merely looks like the ID the provider decided on must not answer for it."""
    okta = Okta()
    rules = Rules({"alice": [GET_GROUPS]}, Allow())
    app = app_for(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_users", {"command": "get-groups", "args": {"user": LOOKALIKE}}
        )
    assert envelope(result)["error"]["code"] == "not_found"
    assert [r.url.path for r in okta.gets] == [f"/api/v1/users/{LOOKALIKE}"]


@pytest.mark.anyio
async def test_cursors_are_sealed(tmp_path: Path) -> None:
    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [GET_GROUPS]}, Allow(fields=("profile",))))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_users", {"command": "get-groups", "args": {"user": LOGIN}, "limit": 1}
        )
    body = envelope(result)["next_cursor"].partition(".")[0]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    assert USER.encode() not in raw
    assert b'"p"' not in raw  # not the plain JSON payload


@pytest.mark.anyio
async def test_the_audit_log_names_the_caller(tmp_path: Path) -> None:
    app = app_for(tmp_path, Okta(), Rules({"alice": [GET]}, None))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        await client.call_tool("okta_groups", {"command": "get", "args": {"group": APPROVED}})
    (line,) = [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]
    assert line["uid"] == "alice"
    assert line["sub"] == "alice@example.com"
    assert line["outcome"] == "forbidden_by_policy"
    assert line["reason"] == "provider_refused"
    assert line["roles"] == ["embedded"]
    assert "labels" not in line


class LabelledIdentity:
    """`X-Test-User` names the caller; `X-Test-Labels` (comma-separated) its labels."""

    async def identify(self, request: Request) -> Caller | None:
        user = request.headers.get("x-test-user")
        labels = request.headers.get("x-test-labels", "")
        return Caller(id=user, labels=tuple(x for x in labels.split(",") if x)) if user else None


def labelled_app(tmp_path: Path, okta: Okta, rules: Rules) -> Starlette:
    return build_app(
        identity=LabelledIdentity(),
        authorization=rules,
        environ=env(tmp_path),
        okta_transport=httpx2.MockTransport(okta),
    )


def audit_lines(tmp_path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]


@pytest.mark.anyio
async def test_status_and_audit_show_the_callers_labels(tmp_path: Path) -> None:
    app = labelled_app(tmp_path, Okta(), Rules({"alice": [GET]}, Allow()))
    async with (
        serving(app),
        client_for(app, x_test_user="alice", x_test_labels="reader,auditor,reader") as client,
    ):
        status = envelope(await client.call_tool("okta_status", {}))
        await client.call_tool("okta_groups", {"command": "get", "args": {"group": APPROVED}})
    assert status["roles"] == ["auditor", "reader"]
    assert "note" not in status
    lines = audit_lines(tmp_path)
    assert [line["outcome"] for line in lines] == ["ok", "ok"]
    for line in lines:
        assert line["labels"] == ["auditor", "reader"]
        assert line["roles"] == ["embedded"]  # the policy's role: what the engine checked


@pytest.mark.anyio
async def test_without_labels_status_shows_the_internal_role(tmp_path: Path) -> None:
    app = labelled_app(tmp_path, Okta(), Rules({"alice": [GET]}, Allow()))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        status = envelope(await client.call_tool("okta_status", {}))
    assert status["roles"] == ["embedded"]
    assert "labels" not in audit_lines(tmp_path)[0]


@pytest.mark.anyio
@pytest.mark.parametrize("show", [True, False])
async def test_show_org_url(tmp_path: Path, show: bool) -> None:
    """On by default; `show_org_url=False` leaves the org out of `okta_status` and its
    description, and the org URL appears nowhere in either."""
    app = app_for(tmp_path, Okta(), Rules({"alice": [GET]}, Allow()), show_org_url=show)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        tools = await client.list_tools()
        result = await client.call_tool("okta_status", {})
    (tool,) = [t for t in tools.tools if t.name == "okta_status"]
    status = envelope(result)
    assert ("org_url" in status) is show
    assert ("Okta org" in (tool.description or "")) is show
    if show:
        assert status["org_url"] == ORG
    else:
        assert "example.okta.com" not in json.dumps(status)
    assert status["roles"] == ["embedded"]  # nothing else changes


@pytest.mark.anyio
@pytest.mark.parametrize("labels", ["embedded", "readonly,admin,*", "00g1approved00000000"])
async def test_labels_never_grant_anything(tmp_path: Path, labels: str) -> None:
    """A label equal to the internal role or group, a policy-looking name or a group ID:
    without grants from `visible` the caller sees and can call nothing."""
    okta = Okta()
    rules = Rules({}, Allow())
    app = labelled_app(tmp_path, okta, rules)
    async with serving(app), client_for(app, x_test_user="alice", x_test_labels=labels) as client:
        tools = await client.list_tools()
        status = envelope(await client.call_tool("okta_status", {}))
        result = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
    assert [t.name for t in tools.tools] == ["okta_status"]
    assert status["roles"] == sorted(labels.split(","))
    assert status["tools"] == {}
    assert status["note"] == NO_GRANTS  # follows what is permitted, not the labels
    assert envelope(result)["error"]["code"] == "forbidden_by_policy"
    assert rules.requests == []
    assert okta.gets == []


@pytest.mark.anyio
async def test_the_audit_line_names_each_allowing_basis(tmp_path: Path) -> None:
    """Each allowing decision's basis, in order and once each; a resumed page has its own
    one decision; the caller never sees it."""

    async def decide(request: AuthorizationRequest) -> Allow | None:
        return Allow(basis="by-id:reader" if request.resolved else "by-login:reader")

    rules = Rules({"alice": [GET_GROUPS, GET]}, decide)
    app = app_for(tmp_path, Okta(), rules)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_users", {"command": "get-groups", "args": {"user": LOGIN}, "limit": 1}
        )
        cursor = envelope(result)["next_cursor"]
        resumed = await client.call_tool(
            "okta_users",
            {"command": "get-groups", "args": {"user": LOGIN}, "limit": 1, "cursor": cursor},
        )
        by_id = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
        by_id_again = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
    first, second, third, fourth = audit_lines(tmp_path)
    assert first["basis"] == ["by-login:reader", "by-id:reader"]
    assert second["basis"] == ["by-id:reader"]  # resolved from the cursor: one decision
    assert third["basis"] == fourth["basis"] == ["by-login:reader"]  # an ID: no lookup
    for shown in (result, resumed, by_id, by_id_again):
        assert "reader" not in json.dumps(envelope(shown))


@pytest.mark.anyio
async def test_a_refusal_after_an_allow_keeps_its_basis(tmp_path: Path) -> None:
    async def decide(request: AuthorizationRequest) -> Allow | None:
        return None if request.resolved else Allow(basis="by-login:reader")

    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [GET_GROUPS]}, decide))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        await client.call_tool("okta_users", {"command": "get-groups", "args": {"user": LOGIN}})
    (line,) = audit_lines(tmp_path)
    assert line["event"] == "tool_denied"
    assert line["reason"] == "provider_refused"
    assert line["basis"] == ["by-login:reader"]


@pytest.mark.anyio
async def test_no_basis_no_field(tmp_path: Path) -> None:
    app = app_for(tmp_path, Okta(), Rules({"alice": [GET]}, Allow()))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        await client.call_tool("okta_groups", {"command": "get", "args": {"group": APPROVED}})
    (line,) = audit_lines(tmp_path)
    assert "basis" not in line


@pytest.mark.anyio
async def test_a_basis_after_the_deadline_is_not_logged(tmp_path: Path) -> None:
    """A late answer is a refusal: its basis isn't recorded either."""

    async def late(request: AuthorizationRequest) -> Allow | None:
        try:
            await anyio.sleep(10)
        except anyio.get_cancelled_exc_class():
            pass
        return Allow(basis="late")

    app = app_for(tmp_path, Okta(), Rules({"alice": [GET]}, late), provider_timeout=0.1)
    async with serving(app), client_for(app, x_test_user="alice") as client:
        await client.call_tool("okta_groups", {"command": "get", "args": {"group": APPROVED}})
    (line,) = audit_lines(tmp_path)
    assert line["reason"] == "provider_refused"
    assert "basis" not in line


@pytest.mark.anyio
async def test_concurrent_callers_keep_their_own_grants(tmp_path: Path) -> None:
    async def decide(request: AuthorizationRequest) -> Allow | None:
        await anyio.sleep(0.01)
        return Allow(fields=("id",)) if request.caller.id == "alice" else None

    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [GET], "bob": [GET]}, decide))
    results: dict[str, list[dict[str, Any]]] = {"alice": [], "bob": []}

    async def run(user: str) -> None:
        async with client_for(app, x_test_user=user) as client:
            for _ in range(5):
                result = await client.call_tool(
                    "okta_groups", {"command": "get", "args": {"group": APPROVED}}
                )
                results[user].append(envelope(result))

    async with serving(app), anyio.create_task_group() as tg:
        tg.start_soon(run, "alice")
        tg.start_soon(run, "bob")
    assert all(r == {"untrusted": True, "item": {"id": APPROVED}} for r in results["alice"])
    assert all(r["error"]["code"] == "forbidden_by_policy" for r in results["bob"])
    assert len(okta.gets) == 5


@pytest.mark.anyio
async def test_help_keeps_a_closed_attribute_set_and_notes_the_limit(tmp_path: Path) -> None:
    app = app_for(tmp_path, Okta(), Rules({"alice": [("logs", "list"), LIST]}, Allow()))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        logs = await client.call_tool("okta_help", {"tool": "okta_logs", "command": "list"})
        groups = await client.call_tool("okta_help", {"tool": "okta_groups", "command": "list"})
    (logs_text,), (groups_text,) = logs.content, groups.content
    assert isinstance(logs_text, types.TextContent) and isinstance(groups_text, types.TextContent)
    assert "Search: expressions may name only: eventType" in logs_text.text
    assert "under a field limit, only fields the results return" in logs_text.text
    assert "Search: expressions may name attributes that results don't redact; under a field" in (
        groups_text.text
    )


# --- configuration --------------------------------------------------------------------------


NOT_EMBEDDED = {
    "MCP_POLICY_FILE": str(EXAMPLE),
    "MCP_ISSUER": "https://example.okta.com/oauth2/default",
    "MCP_PUBLIC_URL": "https://mcp.example.com/mcp",
    "MCP_AUDIENCE": "https://mcp.example.com/mcp",
    "MCP_REQUIRED_SCOPE": "okta-mcp",  # its default: refused all the same
    "MCP_ALLOWED_CLIENT_IDS": "0oa1client0000000000",
    "MCP_GROUPS_CLAIM": "groups",
    "MCP_MAX_TOKEN_AGE": "600",
    "MCP_HOST": "127.0.0.1",
    "MCP_PORT": "8080",
    "MCP_TRUST_PROXY": "true",
    "MCP_DEV_MODE": "false",
    "MCP_DEV_PRINCIPAL_FILE": str(EXAMPLE),
}


@pytest.mark.parametrize("name", sorted(NOT_EMBEDDED))
def test_embedded_config_refuses_what_it_replaces(tmp_path: Path, name: str) -> None:
    with pytest.raises(ConfigError) as caught:
        load_config(env(tmp_path, **{name: NOT_EMBEDDED[name]}), embedded=True)
    assert f"{name}: not used when embedded; unset it" in caught.value.errors


def test_standalone_config_still_requires_the_policy_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as caught:
        load_config(
            env(
                tmp_path,
                MCP_ISSUER="https://example.okta.com/oauth2/default",
                MCP_PUBLIC_URL="https://mcp.example.com/mcp",
                MCP_ALLOWED_CLIENT_IDS="0oa1client0000000000",
            )
        )
    assert "MCP_POLICY_FILE: required" in caught.value.errors


def test_embedded_is_not_an_environment_variable(tmp_path: Path) -> None:
    pilot = Path(__file__).parent / "policy" / "fixtures" / "pilot.yaml"
    standalone = env(
        tmp_path,
        MCP_ISSUER="https://example.okta.com/oauth2/default",
        MCP_PUBLIC_URL="https://mcp.example.com/mcp",
        MCP_ALLOWED_CLIENT_IDS="0oa1client0000000000",
        MCP_POLICY_FILE=str(pilot),
        embedded="true",
        EMBEDDED="true",
        MCP_EMBEDDED="true",
    )
    assert load_config(standalone).embedded is False


def test_build_app_checks_the_timeout(tmp_path: Path) -> None:
    for bad in (0, -1, 61, float("nan")):
        with pytest.raises(ValueError, match="provider_timeout"):
            build_app(identity=HeaderIdentity(), authorization=Rules({}), provider_timeout=bad)


# --- field limits ---------------------------------------------------------------------------


def test_limit_fields() -> None:
    item = {
        "id": "1",
        "profile": {"name": "n", "email": "e", "nested": {"a": 1, "b": 2}},
        "list": [{"a": 1, "b": 2}, {"a": 3}, "scalar"],
        "_links": {"self": {"href": "h"}, "other": {"href": "o"}},
        "flat": "x",
    }
    limit = field_limit(("id", "profile.nested.a", "list.a", "_links.self", "flat.deeper"))
    assert limit_fields(item, limit) == {
        "id": "1",
        "profile": {"nested": {"a": 1}},
        "list": [{"a": 1}, {"a": 3}],
        "_links": {"self": {"href": "h"}},
    }
    assert limit_fields(item, ()) == {}
    # Keys ignoring case, as Okta reads attribute names.
    assert limit_fields(item, field_limit(("ID", "Profile.NAME"))) == {
        "id": "1",
        "profile": {"name": "n"},
    }
    # A path into an array of scalars allows nothing in it, and shows nothing of it.
    emails = {"id": "1", "profile": {"emails": ["a@example.com", "b@example.com"]}}
    assert limit_fields(emails, field_limit(("id", "profile.emails.value"))) == {"id": "1"}
    assert limit_fields([item], field_limit(("id",))) == [{"id": "1"}]


@pytest.mark.parametrize("bad", ["*", "a.*", "", "a..b", " a", "a. b"])
def test_field_limits_say_exactly_what_they_allow(bad: str) -> None:
    with pytest.raises(ValueError):
        Allow(fields=(bad,))
    with pytest.raises(ValueError):
        field_limit((bad,))


@pytest.mark.parametrize("bad", ["", " rule", "a\nb", "x" * 129, 1])
def test_allow_basis_is_checked(bad: Any) -> None:
    with pytest.raises(ValueError, match=r"Allow\.basis"):
        Allow(basis=bad)
    assert Allow(basis="x" * 128).basis == "x" * 128


@pytest.mark.anyio
async def test_a_basis_changed_after_construction_is_refused(tmp_path: Path) -> None:
    async def tampered(request: AuthorizationRequest) -> Allow | None:
        allow = Allow(basis="rule")
        object.__setattr__(allow, "basis", "x" * 5000)
        return allow

    okta = Okta()
    app = app_for(tmp_path, okta, Rules({"alice": [GET]}, tampered))
    async with serving(app), client_for(app, x_test_user="alice") as client:
        result = await client.call_tool(
            "okta_groups", {"command": "get", "args": {"group": APPROVED}}
        )
    assert envelope(result)["error"]["code"] == "forbidden_by_policy"
    assert okta.gets == []
    assert "basis" not in audit_lines(tmp_path)[0]


@pytest.mark.anyio
async def test_labels_changed_after_construction_are_401(tmp_path: Path) -> None:
    class Tampered:
        async def identify(self, request: Request) -> Caller | None:
            caller = Caller(id="alice")
            object.__setattr__(caller, "labels", ("x" * 5000,))
            return caller

    app = build_app(
        identity=Tampered(),
        authorization=Rules({"alice": [GET]}, Allow()),
        environ=env(tmp_path),
        okta_transport=httpx2.MockTransport(Okta()),
    )
    async with serving(app), http_for(app) as http:
        assert (await http.post(URL, json={})).status_code == 401


def test_allow_fields_must_be_a_tuple() -> None:
    with pytest.raises(ValueError, match="tuple"):
        Allow(fields=["id"])  # type: ignore[arg-type]


class ValueVisible(Rules):
    value: Any = None

    async def visible(self, caller: Caller) -> Any:
        return self.value


@pytest.mark.anyio
@pytest.mark.parametrize(
    "value",
    [
        "groups get",  # a str is iterable: one grant per character if not refused
        {"groups": "get"},
        [(1, 2)],
        [("groups",)],
        [("groups", "get", "x")],
        [["groups", "get"]],
        42,
    ],
)
async def test_a_malformed_visible_grants_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, value: Any
) -> None:
    okta = Okta()
    rules = ValueVisible({"alice": [GET]}, Allow())
    rules.value = value
    app = app_for(tmp_path, okta, rules)
    with caplog.at_level(logging.WARNING, logger="okta_mcp"):
        async with serving(app), client_for(app, x_test_user="alice") as client:
            tools = await client.list_tools()
    assert [t.name for t in tools.tools] == ["okta_status"]
    assert "visible" in caplog.text


@pytest.mark.anyio
async def test_authorize_refuses_a_principal_that_isn_t_the_caller() -> None:
    """The call-time grant is asked only for the caller the identity gate set; a principal
    that drifted from it (a task started outside the gate) gets no grant, not the caller's."""
    from okta_mcp.auth.principal import Principal
    from okta_mcp.embed import (
        _Authorize,  # pyright: ignore[reportPrivateUsage]
        _Bounded,  # pyright: ignore[reportPrivateUsage]
        _caller,  # pyright: ignore[reportPrivateUsage]
    )

    asked: list[AuthorizationRequest] = []

    class Everything:
        async def authorize(self, request: AuthorizationRequest) -> Allow | None:
            asked.append(request)
            return Allow()

    authorize = _Authorize(cast(Any, Everything()), _Bounded(5))
    principal = Principal(uid=USER, sub=LOGIN, groups=frozenset())
    token = _caller.set(Caller(id="00u1mallory000000000"))
    try:
        refused = await authorize(principal, "groups", "get", {}, resumed=False, resolved={})
    finally:
        _caller.reset(token)
    assert refused is None and asked == []
    token = _caller.set(Caller(id=USER))
    try:
        granted = await authorize(principal, "groups", "get", {}, resumed=False, resolved={})
    finally:
        _caller.reset(token)
    assert granted is not None and len(asked) == 1
