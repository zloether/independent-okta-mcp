"""`diagnostics app-access` end to end through the executor against a mocked org (plan 9.2):
what grants an app or would, what is never returned (rule expressions), what is never claimed
(a cut or failed list as "no path", an empty rule list as "added by hand")."""

import copy
import json
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, unquote

import anyio
import httpx2
import pytest

from okta_mcp.attribution import collect
from okta_mcp.auth.principal import Principal
from okta_mcp.exec.composite import OUT_OF_TIME
from okta_mcp.exec.cursor import Cursors
from okta_mcp.exec.envelope import DEADLINE_HEADROOM
from okta_mcp.exec.executor import Call, Code, Executor, Failure, Success
from okta_mcp.exec.resolve import NOT_FOUND, UserResolver
from okta_mcp.handlers import app_access as aa
from okta_mcp.okta.client import OktaClient, new_http_client
from okta_mcp.okta.token import ServiceToken
from okta_mcp.policy.engine import Engine
from okta_mcp.policy.loader import build_policy
from okta_mcp.registry.loader import Registry, load_registry
from okta_mcp.registry.spec import SpecIndex, load_spec

ORG = "https://example.okta.com"
UID = "00u1alice00000000000"
APP = "0oa1payroll000000000"
APP2 = "0oa2payroll000000000"
POLICY = "rst1signon0000000000"
WILDCARD = "00g1wildcard00000000"
OTHER = "00g1otherrole0000000"
SCOPES = frozenset({"okta.users.read", "okta.apps.read", "okta.groups.read", "okta.policies.read"})
ROLES: dict[str, Any] = {
    "wildcard": {"groups": [WILDCARD], "allow": {"diagnostics": ["*"]}},
    "other": {"groups": [OTHER], "allow": {"groups": ["*"]}},
}
EXPRESSION = 'user.costCenter=="SECRET-EXPR"'


def gid(n: int) -> str:
    return f"00g{n:017d}"


def group(n: int, kind: str = "OKTA_GROUP", name: str | None = None) -> dict[str, Any]:
    return {"id": gid(n), "type": kind, "profile": {"name": name or f"Group {n}"}}


def rule(n: int, fills: list[int], status: str = "ACTIVE", **people: Any) -> dict[str, Any]:
    return {
        "id": f"0pr{n:017d}",
        "name": f"Rule {n}",
        "status": status,
        "conditions": {"expression": {"value": EXPRESSION}, "people": people},
        "actions": {"assignUserToGroups": {"groupIds": [gid(g) for g in fills]}},
    }


class Tokens:
    async def token(self) -> ServiceToken:
        return ServiceToken("fake-token", "Bearer")

    def invalidate(self, token: ServiceToken) -> None:
        pass

    def ready(self) -> bool:
        return True


class Org:
    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.user: dict[str, Any] = {
            "id": UID,
            "status": "ACTIVE",
            "profile": {"login": "alice@example.com", "costCenter": "SECRET-PROFILE"},
        }
        self.apps: list[dict[str, Any]] = [
            {
                "id": APP,
                "name": "bookmark",
                "label": "Payroll",
                "status": "ACTIVE",
                "signOnMode": "BOOKMARK",
                "_links": {"accessPolicy": {"href": f"{ORG}/api/v1/policies/{POLICY}"}},
            }
        ]
        self.assignment: dict[str, Any] | None = None
        self.user_groups: list[dict[str, Any]] = [group(0, "BUILT_IN", "Everyone")]
        self.app_groups: list[dict[str, Any]] = []
        self.rules: list[dict[str, Any]] = []
        self.managing: dict[str, list[dict[str, Any]]] = {}
        self.slow: str = ""
        self.delay: dict[str, float] = {}
        self.override: Callable[[httpx2.Request], httpx2.Response | None] | None = None

    def assign(self, scope: str, status: str = "ACTIVE") -> None:
        self.assignment = {
            "id": UID,
            "scope": scope,
            "status": status,
            "created": "2026-11-01T00:00:00.000Z",
            "profile": {"salary": "SECRET-APPUSER"},
        }

    @property
    def paths(self) -> list[str]:
        return [unquote(r.url.path).removeprefix("/api/v1") for r in self.requests]

    async def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if self.slow and request.url.path.endswith(self.slow):
            await anyio.sleep(60)
        for path, seconds in self.delay.items():
            if request.url.path.endswith(path):
                await anyio.sleep(seconds)
        assert request.method == "GET"
        if self.override is not None and (response := self.override(request)) is not None:
            return response
        query = parse_qs(request.url.query.decode())
        body: Any = None
        match unquote(request.url.path).split("/")[3:]:
            case ["users", key] if key in (UID, "alice@example.com"):
                body = self.user
            case ["users", key, "groups"] if key == UID:
                body = self.user_groups
            case ["apps"]:
                q = query["q"][0].lower()
                live = query.get("includeNonDeleted") != ["true"]
                body = [
                    a
                    for a in self.apps
                    if (a["status"] == "ACTIVE" or not live)
                    and any(a[k].lower().startswith(q) for k in ("name", "label"))
                ]
            case ["apps", key]:
                body = next((a for a in self.apps if a["id"] == key), None)
            case ["apps", _, "users", key] if key == UID:
                body = self.assignment
            case ["apps", _, "groups"]:
                assert query["expand"] == ["group"]
                body = [{"id": g["id"], "_embedded": {"group": g}} for g in self.app_groups]
            case ["groups", "rules"]:
                body = self.rules
            case ["groups", g, "users", key, "group-rules"] if key == UID:
                body = self.managing.get(g, [])
            case ["policies", key] if key == POLICY:
                body = {"id": POLICY, "name": "Payroll sign-on"}
            case _:
                pass
        if body is None:
            return httpx2.Response(404, json={"errorCode": "E0000007", "errorSummary": "no"})
        return httpx2.Response(200, json=body)


def refuse(part: str, status: int = 403) -> Callable[[httpx2.Request], httpx2.Response | None]:
    def respond(request: httpx2.Request) -> httpx2.Response | None:
        if request.url.path.endswith(part):
            return httpx2.Response(status, json={"errorCode": "E0000006", "errorSummary": "no"})
        return None

    return respond


@pytest.fixture(scope="module")
def spec() -> SpecIndex:
    return load_spec()


@pytest.fixture(scope="module")
def registry(spec: SpecIndex) -> Registry:
    return load_registry(spec)


@pytest.fixture
def org() -> Org:
    return Org()


def make(
    registry: Registry,
    spec: SpecIndex,
    org: Org,
    scopes: frozenset[str] = SCOPES,
    max_bytes: int = 65536,
    call_timeout: float = 30,
) -> Executor:
    client = OktaClient(
        new_http_client(httpx2.MockTransport(org)),
        org_url=ORG,
        tokens=Tokens(),
        dpop=None,
        max_inflight=10,
        rate_limit_max_wait=10,
    )
    return Executor(
        registry=registry,
        engine=Engine(
            build_policy({"version": 1, "roles": copy.deepcopy(ROLES)}, registry), registry, scopes
        ),
        client=client,
        cursors=Cursors(bytes(range(32))),
        resolver=UserResolver(client, ORG, spec.operations["getUser"]),
        org_url=ORG,
        default_limit=50,
        max_items=1000,
        max_bytes=max_bytes,
        call_timeout=call_timeout,
    )


@pytest.fixture
def ex(registry: Registry, spec: SpecIndex, org: Org) -> Executor:
    return make(registry, spec, org)


async def call(ex: Executor, role: str = WILDCARD, user: str = UID, app: str = APP) -> Any:
    who = Principal(uid="00u1caller0000000000", sub="hd@example.com", groups=frozenset({role}))
    out = await ex.execute(Call(who, "diagnostics", "app-access", args={"user": user, "app": app}))
    if isinstance(out, Failure):
        return out
    assert isinstance(out, Success)
    # Whatever the case: no rule expression, user profile or app profile leaves the server.
    assert "SECRET" not in out.text
    return json.loads(out.text)["item"]


def check(out: dict[str, Any], name: str) -> dict[str, Any]:
    (found,) = [c for c in out["checks"] if c["check"] == name]
    return found


# --- gates and arguments -----------------------------------------------------------------


@pytest.mark.anyio
async def test_it_is_normal_so_a_wildcard_reaches_it_and_other_roles_don_t(
    ex: Executor, org: Org, registry: Registry
) -> None:
    assert registry.domains["diagnostics"].commands["app-access"].sensitivity == "normal"
    out = await call(ex, role=OTHER)
    assert isinstance(out, Failure) and out.code is Code.FORBIDDEN_BY_POLICY
    assert org.requests == []
    assert (await call(ex))["access"] == "not_assigned"


@pytest.mark.anyio
async def test_an_unknown_user_answers_before_the_app_is_read(ex: Executor, org: Org) -> None:
    out = await call(ex, user="nobody@example.com")
    assert isinstance(out, Failure)
    assert (out.code, out.message) == (Code.NOT_FOUND, NOT_FOUND)
    assert org.paths == ["/users/nobody@example.com"]


@pytest.mark.anyio
@pytest.mark.parametrize("app", [APP2, "Payrol", "bookmark"], ids=["id", "prefix", "type name"])
async def test_an_app_that_isn_t_named_exactly_is_not_found(ex: Executor, app: str) -> None:
    out = await call(ex, app=app)
    assert isinstance(out, Failure)
    assert (out.code, out.message) == (Code.NOT_FOUND, aa.APP_NOT_FOUND)


@pytest.mark.anyio
async def test_an_app_by_label_and_the_audit_target(ex: Executor, org: Org) -> None:
    org.apps.append({**org.apps[0], "id": APP2, "label": "Payroll (old)"})
    with collect() as stats:
        out = await call(ex, user="alice@example.com", app="payroll")
    assert out["app"]["id"] == APP
    assert stats.targets == {"user": UID, "app": APP}


@pytest.mark.anyio
async def test_a_shared_label_is_refused_with_the_ids(ex: Executor, org: Org) -> None:
    org.apps.append({**org.apps[0], "id": APP2})
    out = await call(ex, app="Payroll")
    assert isinstance(out, Failure) and out.code is Code.INVALID_ARGUMENTS
    assert "2 apps have that label" in out.message
    assert APP in out.message and APP2 in out.message


# --- assigned ----------------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_direct_assignment(ex: Executor, org: Org) -> None:
    org.assign("USER")
    out = await call(ex)
    assert out["headline"] == "Assigned directly to the user."
    assert out["access"] == "assigned" and out["complete"] is True
    assert out["paths"] == [{"via": "direct"}]
    assert out["app"]["sign_on_policy"] == {"id": POLICY, "name": "Payroll sign-on"}
    assert all(c["result"] == "pass" for c in out["checks"])
    assert "/groups/rules" not in org.paths


@pytest.mark.anyio
async def test_each_group_s_membership_is_explained(ex: Executor, org: Org) -> None:
    org.assign("GROUP")
    org.user_groups += [group(1), group(2), group(3, "APP_GROUP"), group(9)]
    org.app_groups = [group(n) for n in (1, 2)] + [group(3, "APP_GROUP"), group(8), group(0)]
    org.managing[gid(1)] = [{"id": "0pr1", "name": "By department", "conditions": EXPRESSION}]
    out = await call(ex)
    assert out["headline"] == "Assigned through 4 groups."
    assert [(p["group"]["id"], p["membership"]) for p in out["paths"]] == [
        (gid(1), "group_rule"),
        (gid(2), "no_rule_found"),
        (gid(3), "imported"),
        (gid(0), "built_in"),
    ]
    assert out["paths"][0]["rules"] == [{"id": "0pr1", "name": "By department"}]
    # Okta's empty answer isn't proof of a manual add, and the result says so.
    assert any("no group rules" in n for n in out["notes"])
    # Rules are looked up only where a rule could manage the membership.
    assert sum(p.endswith("/group-rules") for p in org.paths) == 2


@pytest.mark.anyio
async def test_direct_and_group_says_every_path_counts(ex: Executor, org: Org) -> None:
    org.assign("USER")
    org.user_groups.append(group(1))
    org.app_groups = [group(1)]
    out = await call(ex)
    assert [p["via"] for p in out["paths"]] == ["direct", "group"]
    assert "also in 1 group assigned" in out["headline"]
    assert any("Every path must be removed" in n for n in out["notes"])


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "result"),
    [("SUSPENDED", "fail"), ("STAGED", "undecided"), ("NEW_THING", "undecided")],
)
async def test_an_assignment_that_may_not_work(
    ex: Executor, org: Org, status: str, result: str
) -> None:
    org.assign("USER", status)
    out = await call(ex)
    assert check(out, "assignment_status")["result"] == result
    assert ("Blocked now by: assignment_status" in out["headline"]) is (result == "fail")


@pytest.mark.anyio
async def test_blockers_beside_the_assignment(ex: Executor, org: Org) -> None:
    org.assign("USER")
    org.user["status"] = "SUSPENDED"
    org.apps[0] |= {"status": "INACTIVE", "visibility": {"hide": {"web": True}}}
    out = await call(ex)
    assert "Blocked now by: user_status, app_status" in out["headline"]
    assert check(out, "dashboard_icon")["result"] == "undecided"


@pytest.mark.anyio
async def test_an_inactive_app_is_found_by_label(ex: Executor, org: Org) -> None:
    org.assign("USER")
    org.apps[0]["status"] = "INACTIVE"
    out = await call(ex, app="Payroll")
    assert check(out, "app_status")["result"] == "fail"


@pytest.mark.anyio
async def test_an_unknown_user_status_is_undecided(ex: Executor, org: Org) -> None:
    org.assign("USER")
    org.user["status"] = "ACTIVATING"
    out = await call(ex)
    assert check(out, "user_status")["result"] == "undecided"
    assert out["headline"] == "Assigned directly to the user."


# --- not assigned ------------------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("status", ["DEPROVISIONED", "REVOKED", "UNASSIGNED"])
async def test_a_leftover_record_is_not_an_assignment(ex: Executor, org: Org, status: str) -> None:
    org.assign("USER", status)
    org.app_groups = [group(1)]
    out = await call(ex)
    assert out["access"] == "not_assigned" and "paths" not in out
    assert out["assignment"]["status"] == status
    assert "gives no access" in out["headline"]
    # The missing assignment is the reason, not the old record.
    assert check(out, "assignment_status")["result"] == "undecided"
    assert "Blocked" not in out["headline"]
    assert [w["group"]["id"] for w in out["would_grant"]] == [gid(1)]


@pytest.mark.anyio
async def test_not_assigned_lists_the_groups_that_would_grant_it(ex: Executor, org: Org) -> None:
    org.user_groups.append(group(7))
    org.app_groups = [group(1), group(2), group(3)]
    org.rules = [
        rule(1, [2], "INACTIVE"),
        rule(2, [3, 9], users={"exclude": [UID]}),
        rule(3, [3]),
        rule(4, [9]),
    ]
    out = await call(ex)
    assert out["headline"] == "Not assigned: the user isn't in the app's 3 groups."
    assert out["complete"] is True
    assert "assignment" not in out and "paths" not in out
    # A group an active rule fills comes first.
    assert [w["group"]["id"] for w in out["would_grant"]] == [gid(3), gid(1), gid(2)]
    assert [r.get("excludes_user") for r in out["would_grant"][0]["rules"]] == [True, None]
    assert out["would_grant"][2]["rules"][0]["status"] == "INACTIVE"


@pytest.mark.anyio
async def test_not_assigned_in_a_granting_group(ex: Executor, org: Org) -> None:
    org.user_groups.append(group(1))
    org.app_groups = [group(1)]
    out = await call(ex)
    assert out["headline"].startswith("Not assigned, though the user is in 1 group")
    assert [g["id"] for g in out["in_granting_groups"]] == [gid(1)]
    assert "still be processing" in out["headline"]
    # A deactivated user's assignments are removed: not a provisioning problem.
    org.user["status"] = "DEPROVISIONED"
    out = await call(ex)
    assert "account isn't active" in out["headline"]
    assert "processing" not in out["headline"]


@pytest.mark.anyio
async def test_an_app_without_groups(ex: Executor) -> None:
    out = await call(ex)
    assert (
        out["headline"] == "Not assigned, and the app has no groups: it is assigned user by user."
    )


@pytest.mark.anyio
async def test_implicit_assignment_is_not_read_as_no_access(ex: Executor, org: Org) -> None:
    org.apps[0]["settings"] = {"implicitAssignment": True}
    org.app_groups = [group(1)]
    out = await call(ex)
    # Okta bases it on role or group membership, so it isn't "everyone has it" either.
    assert out["access"] == "implicit"
    assert "can't be told" in out["headline"]
    assert [w["group"]["id"] for w in out["would_grant"]] == [gid(1)]


@pytest.mark.anyio
@pytest.mark.parametrize("name", ["okta_enduser", "saasure"])
async def test_okta_s_own_apps_are_not_read_as_no_access(ex: Executor, org: Org, name: str) -> None:
    # Live: the Okta Dashboard has no assignments and implicitAssignment false.
    org.apps[0] |= {"name": name, "settings": {"implicitAssignment": False}}
    out = await call(ex)
    assert out["access"] == "managed_by_okta"
    assert "can't be told" in out["headline"]
    org.assign("USER")
    out = await call(ex)
    assert out["access"] == "assigned"
    assert any("by admin role" in n for n in out["notes"])


@pytest.mark.anyio
async def test_a_catalog_app_named_like_okta_s_is_assigned_as_any_other(
    ex: Executor, org: Org
) -> None:
    org.apps[0]["name"] = "okta_org2org"
    assert (await call(ex))["access"] == "not_assigned"


@pytest.mark.anyio
async def test_a_service_app_has_no_users(ex: Executor, org: Org) -> None:
    org.apps[0]["settings"] = {"oauthClient": {"application_type": "service"}}
    org.app_groups = [group(1)]
    out = await call(ex)
    assert not any("should give the app" in n for n in out["notes"])
    assert out["access"] == "service_app"
    assert out["headline"].startswith("An API service app")


@pytest.mark.anyio
async def test_a_hidden_icon_matters_only_to_an_assigned_user(ex: Executor, org: Org) -> None:
    org.apps[0]["visibility"] = {"hide": {"web": True}}
    out = await call(ex)
    assert not any(c["check"] == "dashboard_icon" for c in out["checks"])


# --- what couldn't be read ---------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("part", [f"/users/{UID}/groups", f"/apps/{APP}/groups"])
async def test_a_failed_list_is_never_no_path(ex: Executor, org: Org, part: str) -> None:
    org.app_groups = [group(1)]
    org.override = refuse(part)
    out = await call(ex)
    assert out["complete"] is False and out["skipped"]
    assert "couldn't be fully read" in out["headline"]
    # A group the user may already be in is never offered as one to join.
    assert not out.get("would_grant")
    assert ("app_groups" in out) is part.startswith("/users")


@pytest.mark.anyio
async def test_unread_rules_don_t_blur_the_groups(ex: Executor, org: Org) -> None:
    org.app_groups = [group(1)]
    org.override = refuse("/groups/rules")
    out = await call(ex)
    assert out["headline"] == "Not assigned: the user isn't in the app's 1 group."
    assert out["complete"] is False
    assert [w["group"]["id"] for w in out["would_grant"]] == [gid(1)]


@pytest.mark.anyio
async def test_a_failed_list_leaves_the_group_undetermined(ex: Executor, org: Org) -> None:
    org.assign("GROUP")
    org.override = refuse(f"/apps/{APP}/groups")
    out = await call(ex)
    assert "weren't fully read" in out["headline"]


@pytest.mark.anyio
async def test_a_direct_assignment_says_when_group_paths_weren_t_read(
    ex: Executor, org: Org
) -> None:
    org.assign("USER")
    org.override = refuse(f"/users/{UID}/groups")
    out = await call(ex)
    assert out["complete"] is False
    assert "other groups may grant it too" in out["headline"]


@pytest.mark.anyio
@pytest.mark.parametrize("n", [aa._MEMBERSHIPS_CHECKED + 1, aa._GROUPS_SHOWN + 1])  # pyright: ignore[reportPrivateUsage]
async def test_paths_left_out_or_unexplained_aren_t_complete(
    ex: Executor, org: Org, n: int
) -> None:
    org.assign("GROUP")
    org.user_groups = org.app_groups = [group(i) for i in range(1, n + 1)]
    out = await call(ex)
    assert out["complete"] is False
    assert out["headline"] == f"Assigned through {n} groups."
    assert out["skipped"][0]["check"] == "group_membership"


@pytest.mark.anyio
async def test_an_implicit_record_is_not_a_proven_assignment(ex: Executor, org: Org) -> None:
    org.assign("GROUP", "IMPLICIT")
    out = await call(ex)
    assert out["access"] == "implicit" and "paths" not in out
    assert check(out, "assignment_status")["result"] == "undecided"
    assert "no access" not in out["headline"]


@pytest.mark.anyio
async def test_joining_a_group_isn_t_offered_for_an_app_nobody_can_open(
    ex: Executor, org: Org
) -> None:
    org.app_groups = [group(1, "APP_GROUP")]
    assert any("should give the app" in n for n in (await call(ex))["notes"])
    org.apps[0]["status"] = "INACTIVE"
    out = await call(ex)
    assert not any("should give the app" in n for n in out["notes"])
    assert any("source directory" in n for n in out["notes"])


@pytest.mark.anyio
async def test_a_cut_list_is_never_no_path(
    ex: Executor, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aa, "MAX_LIST", 1)
    org.app_groups = [group(1), group(2)]
    out = await call(ex)
    assert out["complete"] is False
    assert {"check": "app_groups", "reason": "only the first 1 were read"} in out["skipped"]


@pytest.mark.anyio
async def test_a_failed_assignment_read_fails_the_call(ex: Executor, org: Org) -> None:
    org.override = refuse(f"/apps/{APP}/users/{UID}")
    out = await call(ex)
    assert isinstance(out, Failure) and out.code is Code.UPSTREAM_ERROR


@pytest.mark.anyio
async def test_optional_scopes_are_skipped(registry: Registry, spec: SpecIndex, org: Org) -> None:
    org.assign("GROUP")
    org.user_groups.append(group(1))
    org.app_groups = [group(1)]
    ex = make(registry, spec, org, scopes=frozenset({"okta.users.read", "okta.apps.read"}))
    out = await call(ex)
    assert out["paths"][0]["membership"] == "unknown"
    assert {s["check"] for s in out["skipped"]} == {"group_membership", "sign_on_policy"}
    assert not any(p.startswith(("/groups", "/policies")) for p in org.paths)


# --- size --------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_large_result_is_capped_and_trimmed_to_fit(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    org.app_groups = [group(n, name="n" * 300) for n in range(1, 100)]
    out = await call(make(registry, spec, org))
    assert len(out["would_grant"]) == 20 and out["would_grant_total"] == 99
    out = await call(make(registry, spec, org, max_bytes=4096))
    assert out["trimmed"] is True and out["complete"] is False
    assert len(out["would_grant"]) < 20
    assert out["would_grant_total"] == 99
    assert out["headline"].startswith("Not assigned")


@pytest.mark.anyio
async def test_cut_lists_say_how_many_there_are(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    org.user_groups = org.app_groups = [group(n) for n in range(1, 31)]
    for size in (65536, 4096):
        out = await call(make(registry, spec, org, max_bytes=size))
        assert out["in_granting_groups_total"] == 30
        assert out["complete"] is False
        assert "in_granting_groups" in [s["check"] for s in out["skipped"]]
    org.assign("USER")
    for size in (65536, 4096):
        out = await call(make(registry, spec, org, max_bytes=size))
        assert out["paths_total"] == 31


@pytest.mark.anyio
async def test_the_verdict_survives_the_smallest_limit(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    def broken(request: httpx2.Request) -> httpx2.Response | None:
        if request.url.path.endswith(("/groups", POLICY)):
            return httpx2.Response(500, json={"errorCode": "E0000009", "errorSummary": "x" * 600})
        return None

    org.assign("USER")
    org.override = broken
    out = await call(make(registry, spec, org, max_bytes=1024))
    assert out["headline"].startswith("Assigned directly") and out["access"] == "assigned"
    assert out["skipped"] == ["app_groups", "sign_on_policy", "user_groups"]
    assert out["trimmed"] is True and out["complete"] is False


@pytest.mark.anyio
async def test_more_groups_than_shown_isn_t_complete(ex: Executor, org: Org) -> None:
    org.app_groups = [group(n) for n in range(1, 31)]
    out = await call(ex)
    assert out["would_grant_total"] == 30 and len(out["would_grant"]) == 20
    assert out["complete"] is False
    assert [s["check"] for s in out["skipped"]] == ["would_grant"]
    assert "the app's 30 groups" in out["headline"]


@pytest.mark.anyio
async def test_joining_another_group_isn_t_the_fix_for_one_that_failed(
    ex: Executor, org: Org
) -> None:
    org.app_groups = [group(1), group(2)]
    assert any("should give the app" in n for n in (await call(ex))["notes"])
    org.user_groups = [group(1)]
    out = await call(ex)
    assert out["would_grant"] and out["in_granting_groups"]
    assert not any("should give the app" in n for n in out["notes"])


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["implicit", "managed_by_okta"])
async def test_a_leftover_record_doesn_t_settle_access_without_assignment(
    ex: Executor, org: Org, kind: str
) -> None:
    if kind == "implicit":
        org.apps[0]["settings"] = {"implicitAssignment": True}
    else:
        org.apps[0]["name"] = "okta_enduser"
    org.assign("USER", "REVOKED")
    out = await call(ex)
    assert out["access"] == kind
    assert "can't be told" in out["headline"]
    assert "no access" not in out["headline"] and "Blocked" not in out["headline"]
    assert {"assignment_status": "undecided"}.items() <= {
        c["check"]: c["result"] for c in out["checks"]
    }.items()


@pytest.mark.anyio
async def test_a_label_that_can_t_be_sent_is_a_bad_argument(ex: Executor, org: Org) -> None:
    out = await call(ex, app="\ud800x")
    assert isinstance(out, Failure) and out.code == Code.INVALID_ARGUMENTS
    assert "/apps" not in org.paths


@pytest.mark.anyio
@pytest.mark.parametrize("user", [UID, "nobody@example.com"])
async def test_a_failed_call_s_audit_line_names_the_app(ex: Executor, user: str) -> None:
    with collect() as stats:
        out = await call(ex, user=user, app=APP2)
    assert isinstance(out, Failure) and out.code == Code.NOT_FOUND
    assert stats.targets["app"] == APP2


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("slow", "scope", "skipped"),
    [
        (f"/users/{UID}/groups", "USER", "user_groups"),
        ("/group-rules", "GROUP", "group_membership"),
        ("/groups/rules", None, "group_rules"),
    ],
)
async def test_a_slow_list_is_skipped_not_a_timeout(
    registry: Registry, spec: SpecIndex, org: Org, slow: str, scope: str | None, skipped: str
) -> None:
    org.app_groups = [group(1)]
    if scope is not None:
        org.assign(scope)
        org.user_groups = [group(1)]
    org.slow = slow
    out = await call(make(registry, spec, org, call_timeout=2 * DEADLINE_HEADROOM))
    assert out["access"] == ("not_assigned" if scope is None else "assigned")
    assert out["complete"] is False
    assert {"check": skipped, "reason": OUT_OF_TIME} in out["skipped"]


@pytest.mark.anyio
@pytest.mark.parametrize("scope", ["GROUP", None])
async def test_a_slow_policy_name_leaves_time_for_the_group_rules(
    registry: Registry, spec: SpecIndex, org: Org, scope: str | None
) -> None:
    org.app_groups = [group(1)]
    org.rules = [rule(1, [1])]
    org.managing = {gid(1): [{"id": f"0pr{1:017d}", "name": "Rule 1"}]}
    if scope is not None:
        org.assign(scope)
        org.user_groups = [group(1)]
    org.slow = f"/policies/{POLICY}"
    out = await call(make(registry, spec, org, call_timeout=3))
    assert {"check": "sign_on_policy", "reason": OUT_OF_TIME} in out["skipped"]
    (row,) = out["would_grant" if scope is None else "paths"]
    assert row["rules"][0]["name"] == "Rule 1"


@pytest.mark.anyio
async def test_the_policy_name_is_asked_for_after_what_matters_more(ex: Executor, org: Org) -> None:
    await call(ex)
    assert org.paths[2:6] == [
        f"/apps/{APP}/users/{UID}",
        f"/users/{UID}/groups",
        f"/apps/{APP}/groups",
        f"/policies/{POLICY}",
    ]


@pytest.mark.anyio
async def test_the_policy_name_may_use_all_the_time(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    org.assign("USER")
    org.delay = {f"/policies/{POLICY}": 1.4}  # of the 2 s left
    out = await call(make(registry, spec, org, call_timeout=3))
    assert out["app"]["sign_on_policy"]["name"] and "skipped" not in out


@pytest.mark.anyio
async def test_a_slow_assignment_is_a_timeout(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    org.slow = f"/apps/{APP}/users/{UID}"
    out = await call(make(registry, spec, org, call_timeout=2 * DEADLINE_HEADROOM))
    assert isinstance(out, Failure) and out.code is Code.TIMEOUT


@pytest.mark.anyio
async def test_a_rule_that_excludes_the_user_is_never_cut(ex: Executor, org: Org) -> None:
    org.app_groups = [group(1)]
    org.rules = [rule(n, [1]) for n in range(1, 8)] + [rule(8, [1], users={"exclude": [UID]})]
    out = await call(ex)
    (row,) = out["would_grant"]
    assert row["rules"][0]["name"] == "Rule 8" and row["rules"][0]["excludes_user"] is True
    assert (len(row["rules"]), row["rules_total"]) == (5, 8)
    assert out["complete"] is False
    assert out["skipped"] == [{"check": "group_rules", "reason": aa.RULES_CUT}]


@pytest.mark.anyio
async def test_a_membership_s_cut_rules_aren_t_complete(ex: Executor, org: Org) -> None:
    org.assign("GROUP")
    org.app_groups = org.user_groups = [group(1)]
    org.managing = {gid(1): [{"id": f"0pr{n:017d}", "name": f"Rule {n}"} for n in range(8)]}
    out = await call(ex)
    assert out["paths"][0]["rules_total"] == 8
    assert out["complete"] is False
    assert out["skipped"] == [{"check": "group_membership", "reason": aa.RULES_CUT}]


@pytest.mark.anyio
async def test_a_failed_assignment_read_doesn_t_wait_for_slow_lists(ex: Executor, org: Org) -> None:
    org.slow = f"/users/{UID}/groups"
    org.override = refuse(f"/apps/{APP}/users/{UID}")
    with anyio.fail_after(5):
        out = await call(ex)
    assert isinstance(out, Failure) and out.code is Code.UPSTREAM_ERROR
