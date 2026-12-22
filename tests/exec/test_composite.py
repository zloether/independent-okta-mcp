"""The handler `Context` and the executor's handler path (design §5.6): only declared
operations, GET only through the one client, the §6.4 path rule, server-owned paging, optional
scopes, and the startup check that every handler command has a handler."""

import copy
import json
import logging
import math
from collections.abc import Mapping
from typing import Any

import anyio
import httpx2
import pytest

from okta_mcp.auth.principal import Principal
from okta_mcp.exec.composite import OUT_OF_TIME, Context, Skipped, Unavailable, cutoff, in_time
from okta_mcp.exec.cursor import Cursors
from okta_mcp.exec.envelope import DEADLINE_HEADROOM
from okta_mcp.exec.executor import INTERNAL, Call, Code, Executor, Failure, Success
from okta_mcp.exec.resolve import UserResolver
from okta_mcp.okta.client import OktaClient, new_http_client
from okta_mcp.okta.token import ServiceToken
from okta_mcp.policy.engine import Engine
from okta_mcp.policy.loader import build_policy
from okta_mcp.registry.loader import Registry, build_registry
from okta_mcp.registry.schema import InvalidArguments
from okta_mcp.registry.spec import SpecIndex, load_spec

LOG = logging.getLogger(__name__)
ORG = "https://example.okta.com"
UID = "00u1alice00000000000"
GROUP = "00g1readers000000000"
SCOPES = frozenset({"okta.users.read"})
DOC: dict[str, Any] = {
    "domain": "users",
    "description": "Users.",
    "commands": {
        "probe": {
            "handler": "probe",
            "summary": "Probe a user",
            "args": {"user": {"required": True, "description": "User ID or login"}},
            "uses": {"required": ["getUser"], "optional": ["listUserGroups", "getApplication"]},
            "data_classes": ["pii", "org-config"],
        },
        # The simple commands that classify the probe's `uses` (registry check: a composite's
        # classes cover theirs).
        "get": {
            "operation": "getUser",
            "summary": "Get a user",
            "args": {"user": {"path_param": "id"}},
            "data_classes": ["pii"],
        },
        "get-groups": {
            "operation": "listUserGroups",
            "summary": "Groups",
            "args": {"user": {"path_param": "id"}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["pii"],
        },
    },
}
APPS: dict[str, Any] = {
    "domain": "apps",
    "description": "Apps.",
    "commands": {
        "get": {
            "operation": "getApplication",
            "summary": "Get an app",
            "args": {"app": {"path_param": "appId"}},
            "data_classes": ["org-config"],
        }
    },
}


class Tokens:
    async def token(self) -> ServiceToken:
        return ServiceToken("fake-token", "Bearer")

    def invalidate(self, token: ServiceToken) -> None:
        pass

    def ready(self) -> bool:
        return True


@pytest.fixture(scope="module")
def spec() -> SpecIndex:
    return load_spec()


@pytest.fixture(scope="module")
def registry(spec: SpecIndex) -> Registry:
    return build_registry(
        {"users.yaml": copy.deepcopy(DOC), "apps.yaml": copy.deepcopy(APPS)}, spec
    )


class Org:
    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []

    async def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        assert request.method == "GET"
        path = request.url.path
        if path == f"/api/v1/users/{UID}":
            return httpx2.Response(200, json={"id": UID, "profile": {"login": "a@example.com"}})
        if path == f"/api/v1/users/{UID}/groups":
            after = request.url.params.get("after")
            if after is None:
                nxt = request.url.copy_merge_params({"after": "2"})
                return httpx2.Response(
                    200, json=[{"id": "g0"}, {"id": "g1"}], headers={"Link": f'<{nxt}>; rel="next"'}
                )
            return httpx2.Response(200, json=[{"id": "g2"}])
        return httpx2.Response(404, json={})


def make(
    registry: Registry,
    spec: SpecIndex,
    org: Org,
    handlers: Mapping[str, Any],
    scopes: frozenset[str] = SCOPES,
    fields: dict[str, Any] | None = None,
) -> Executor:
    client = OktaClient(
        new_http_client(httpx2.MockTransport(org)),
        org_url=ORG,
        tokens=Tokens(),
        dpop=None,
        max_inflight=10,
        rate_limit_max_wait=10,
    )
    roles: dict[str, Any] = {"r": {"groups": [GROUP], "allow": {"users": ["*"]}}}
    if fields is not None:
        roles["r"]["fields"] = fields
    policy = build_policy({"version": 1, "roles": roles}, registry)
    return Executor(
        registry=registry,
        engine=Engine(policy, registry, scopes),
        client=client,
        cursors=Cursors(bytes(range(32))),
        resolver=UserResolver(client, ORG, spec.operations["getUser"]),
        org_url=ORG,
        default_limit=50,
        max_items=1000,
        max_bytes=65536,
        call_timeout=30,
        handlers=handlers,
    )


async def call(ex: Executor) -> Success | Failure:
    who = Principal(uid="00u1caller0000000000", sub="c", groups=frozenset({GROUP}))
    return await ex.execute(Call(who, "users", "probe", args={"user": UID}))


def test_a_handler_command_without_a_handler_fails_startup(
    registry: Registry, spec: SpecIndex
) -> None:
    with pytest.raises(ValueError, match="no handler for users probe"):
        make(registry, spec, Org(), handlers={})


@pytest.mark.anyio
async def test_the_handler_s_result_is_an_untrusted_scrubbed_item(
    registry: Registry, spec: SpecIndex
) -> None:
    async def probe(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
        user = await ctx.user("user", args["user"])
        return {"id": user["id"], "secret": "s3cr3t", "nested": {"client_secret": "x"}}

    out = await call(make(registry, spec, Org(), {"probe": probe}))
    assert isinstance(out, Success)
    body = json.loads(out.text)
    assert body == {
        "untrusted": True,
        "item": {"id": UID, "secret": "[redacted]", "nested": {"client_secret": "[redacted]"}},
    }


@pytest.mark.anyio
async def test_an_undeclared_operation_is_an_internal_error(
    registry: Registry, spec: SpecIndex
) -> None:
    org = Org()

    async def probe(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
        await ctx.get("listUsers")
        return {}

    out = await call(make(registry, spec, org, {"probe": probe}))
    assert isinstance(out, Failure) and out.code is Code.INTERNAL_ERROR
    assert out.message == INTERNAL
    assert org.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize("param", ["after", "nope", "id"])
async def test_server_owned_or_unknown_params_are_refused(
    registry: Registry, spec: SpecIndex, param: str
) -> None:
    org = Org()

    async def probe(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
        await ctx.items("listUserGroups", {"id": UID}, {param: "x"}, mode="link", max_items=5)
        return {}

    out = await call(make(registry, spec, org, {"probe": probe}))
    assert isinstance(out, Failure) and out.code is Code.INTERNAL_ERROR
    assert org.requests == []


@pytest.mark.anyio
async def test_items_follow_next_links_and_stop_at_max(registry: Registry, spec: SpecIndex) -> None:
    seen: dict[str, Any] = {}

    async def probe(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
        seen["all"] = await ctx.items("listUserGroups", {"id": UID}, mode="link", max_items=10)
        seen["cut"] = await ctx.items("listUserGroups", {"id": UID}, mode="link", max_items=2)
        return {}

    org = Org()
    await call(make(registry, spec, org, {"probe": probe}))
    assert seen["all"] == ([{"id": "g0"}, {"id": "g1"}, {"id": "g2"}], False)
    assert seen["cut"] == ([{"id": "g0"}, {"id": "g1"}], True)


@pytest.mark.anyio
async def test_the_path_rule_applies(registry: Registry, spec: SpecIndex) -> None:
    raised: list[type[Exception]] = []
    org = Org()

    async def probe(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
        for value in ("me", "../x", "a/b"):
            try:
                await ctx.get("listUserGroups", {"id": value})
            except InvalidArguments as e:
                raised.append(type(e))
        return {}

    await call(make(registry, spec, org, {"probe": probe}))
    assert raised == [InvalidArguments] * 3
    assert org.requests == []


@pytest.mark.anyio
async def test_an_optional_operation_without_scopes(registry: Registry, spec: SpecIndex) -> None:
    found: dict[str, Any] = {}
    org = Org()

    async def probe(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
        found["available"] = ctx.available("getApplication"), ctx.available("listUserGroups")
        found["needs"] = ctx.needs("getApplication")
        try:
            await ctx.get("getApplication", {"appId": "0oa1app0000000000000"})
        except Unavailable as e:
            found["error"] = str(e)
        return {}

    await call(make(registry, spec, org, {"probe": probe}))
    assert found == {
        "available": (False, True),
        "needs": "okta.apps.read",
        "error": "getApplication needs okta.apps.read",
    }
    assert org.requests == []


def test_a_context_is_only_for_handler_commands(spec: SpecIndex) -> None:
    simple = {
        "domain": "users",
        "description": "Users.",
        "commands": {
            "get": {
                "operation": "getUser",
                "summary": "Get",
                "args": {"user": {"path_param": "id"}},
                "data_classes": ["pii"],
            }
        },
    }
    command = build_registry({"users.yaml": simple}, spec).domains["users"].commands["get"]
    client: Any = None
    with pytest.raises(RuntimeError):
        Context(command=command, client=client, engine=client, resolver=client, org_url=ORG)


@pytest.mark.anyio
async def test_the_roles_field_limit_holds_for_a_handler_s_result(
    registry: Registry, spec: SpecIndex
) -> None:
    async def probe(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
        return {"id": UID, "name": "planted text", "nested": {"keep": 1, "drop": 2}}

    ex = make(
        registry, spec, Org(), {"probe": probe}, fields={"users": {"probe": ["id", "nested.keep"]}}
    )
    out = await call(ex)
    assert isinstance(out, Success)
    assert json.loads(out.text) == {"untrusted": True, "item": {"id": UID, "nested": {"keep": 1}}}


# --- optional lookups in time (plan 9.3) ------------------------------------------------


async def _hangs() -> str:
    await anyio.sleep_forever()
    raise AssertionError("cancelled before this")


async def _answers() -> str:
    return "read"


@pytest.mark.anyio
async def test_in_time_gives_up_before_the_call_s_deadline() -> None:
    with anyio.fail_after(DEADLINE_HEADROOM + 0.1):
        assert await in_time("x", _hangs, LOG) == Skipped(OUT_OF_TIME)
        assert await in_time("x", _answers, LOG, until=anyio.current_time() + 1) == "read"


@pytest.mark.anyio
async def test_a_share_leaves_time_for_the_next_wave() -> None:
    with anyio.fail_after(DEADLINE_HEADROOM + 10):
        now = anyio.current_time()
        assert cutoff(0.5) == pytest.approx(now + 5, abs=0.5)
        assert cutoff() == pytest.approx(now + 10, abs=0.5)
    # Past the headroom: now, never a time before it.
    with anyio.fail_after(DEADLINE_HEADROOM / 2):
        assert cutoff() == pytest.approx(anyio.current_time(), abs=0.1)
    # No deadline: no cutoff.
    assert cutoff(0.5) == math.inf


@pytest.mark.anyio
async def test_in_time_still_raises_a_contract_bug() -> None:
    async def bug() -> None:
        raise RuntimeError("not in the command's uses")

    with pytest.raises(RuntimeError):
        await in_time("x", bug, LOG)
