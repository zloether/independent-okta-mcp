"""`logs count` and `logs timeline` end to end through the executor against a mocked org (plan
9.4, 9.5): what is counted, what a cut read is called, and what a role that can't search or see
a field never learns."""

import json
import math
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import unquote

import anyio
import anyio.lowlevel
import httpx2
import pytest

from okta_mcp.auth.principal import Principal
from okta_mcp.exec.cursor import Cursors
from okta_mcp.exec.envelope import DEADLINE_HEADROOM
from okta_mcp.exec.executor import Call, Code, Executor, Failure, Success
from okta_mcp.exec.resolve import UserResolver
from okta_mcp.handlers import log_events, logs_count, logs_timeline
from okta_mcp.handlers.login_failures import TIMESTAMP
from okta_mcp.okta.client import OktaClient, new_http_client
from okta_mcp.okta.token import ServiceToken
from okta_mcp.policy.engine import Engine, Verdict
from okta_mcp.policy.loader import build_policy
from okta_mcp.registry.loader import Registry, load_registry
from okta_mcp.registry.spec import SpecIndex, load_spec

ORG = "https://example.okta.com"
UID = "00u1alice00000000000"
ADMIN = "00u2admin00000000000"
BOB = "00u3bob0000000000000"
APP = "0oa1payroll000000000"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
FULL = "00g1full000000000000"
NARROW = "00g1narrow0000000000"
BY_LIST = "00g1bylist0000000000"
NO_SEARCH = "00g1nosearch00000000"
NO_TYPE = "00g1notype0000000000"
DEPTHS = "00g1depths0000000000"
WILD = "00g1wild000000000000"
NO_RESULT = "00g1noresult00000000"
SCOPES = frozenset({"okta.users.read", "okta.logs.read"})
ALLOW = {"logs": ["list", "count", "timeline"]}
ROLES: dict[str, Any] = {
    "full": {"groups": [FULL], "allow": ALLOW, "search_attributes": ["*"]},
    # Limited on the composites themselves.
    "narrow": {
        "groups": [NARROW],
        "allow": ALLOW,
        "search_attributes": ["*"],
        "fields": {
            "logs": {
                "count": ["eventType", "target.type"],
                "timeline": ["published", "eventType", "actor.id", "target.id"],
            }
        },
    },
    # Limited only on `logs list`: holds for both composites too.
    "by-list": {
        "groups": [BY_LIST],
        "allow": ALLOW,
        "search_attributes": ["*"],
        "fields": {"logs": {"list": ["eventType", "actor.id"]}},
    },
    "no-type": {
        "groups": [NO_TYPE],
        "allow": ALLOW,
        "fields": {
            "logs": {"timeline": ["actor.id", "target.id", "published", "target.displayName"]}
        },
    },
    "depths": {
        "groups": [DEPTHS],
        "allow": ALLOW,
        "search_attributes": ["*"],
        "fields": {
            "logs": {
                "list": ["actor", "target.id", "published"],
                "timeline": ["Actor.ID", "target", "published", "eventType"],
            }
        },
    },
    # Sees event types but not outcomes: may not learn which token grants failed.
    "no-result": {
        "groups": [NO_RESULT],
        "allow": ALLOW,
        "fields": {"logs": {"timeline": ["actor.id", "target.id", "published", "eventType"]}},
    },
    "no-search": {"groups": [NO_SEARCH], "allow": ALLOW, "search_attributes": ["eventType"]},
    "wild": {"groups": [WILD], "allow": {"logs": ["*"], "users": ["*"]}},
}


def ts(minutes_ago: float) -> str:
    return log_events.iso(NOW - timedelta(minutes=minutes_ago))


def ev(
    n: float, *targets: dict[str, Any], actor: str = UID, reason: str | None = "BAD", **more: Any
) -> dict[str, Any]:
    """Event `n`, `n` minutes ago."""
    return {
        "uuid": f"u{n}",
        "published": ts(n),
        "eventType": "user.session.start",
        "outcome": {"result": "FAILURE", "reason": reason},
        "actor": {"id": actor, "type": "User", "alternateId": "TYPED-SECRET"},
        "client": {"ipAddress": "198.51.100.7"},
        "securityContext": {"isProxy": False},
        "target": list(targets) or None,
        "debugContext": {"debugData": {"url": "/x?token=DEBUG-SECRET"}},
    } | more


def target(kind: str, tid: str, name: str = "n", alt: str = "a") -> dict[str, Any]:
    return {"type": kind, "id": tid, "displayName": name, "alternateId": alt}


class Tokens:
    async def token(self) -> ServiceToken:
        return ServiceToken("fake-token", "Bearer")

    def invalidate(self, token: ServiceToken) -> None:
        pass

    def ready(self) -> bool:
        return True


class Org:
    """Events newest first, paged as Okta does. Filters are recorded, not applied."""

    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.events: list[dict[str, Any]] = []
        self.on_page: Callable[[int], httpx2.Response | float | None] = lambda _: None
        """By page number: a response instead, or seconds to stall."""

    @property
    def logs(self) -> list[httpx2.Request]:
        return [r for r in self.requests if r.url.path == "/api/v1/logs"]

    async def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        assert request.method == "GET"
        if request.url.path == "/api/v1/logs":
            params = request.url.params
            start, size = int(params.get("after", "0")), int(params["limit"])
            instead = self.on_page(start // size)
            if isinstance(instead, httpx2.Response):
                return instead
            if instead is not None:
                await anyio.sleep(instead)
            headers = {}
            if start + size < len(self.events):
                nxt = request.url.copy_merge_params({"after": str(start + size)})
                headers["link"] = f'<{nxt}>; rel="next"'
            return httpx2.Response(200, json=self.events[start : start + size], headers=headers)
        if unquote(request.url.path).endswith((f"/users/{UID}", "/users/alice@example.com")):
            return httpx2.Response(
                200, json={"id": UID, "status": "ACTIVE", "profile": {"login": "alice@example.com"}}
            )
        return httpx2.Response(404, json={"errorSummary": "Not found"})


@pytest.fixture(autouse=True)
def fixed_now(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log_events, "now", lambda: NOW)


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
    registry: Registry, spec: SpecIndex, org: Org, *, timeout: float = 30, max_bytes: int = 65536
) -> Executor:
    client = OktaClient(
        new_http_client(httpx2.MockTransport(org)),
        org_url=ORG,
        tokens=Tokens(),
        dpop=None,
        max_inflight=10,
        rate_limit_max_wait=0,
    )
    return Executor(
        registry=registry,
        engine=Engine(build_policy({"version": 1, "roles": ROLES}, registry), registry, SCOPES),
        client=client,
        cursors=Cursors(bytes(range(32))),
        resolver=UserResolver(client, ORG, spec.operations["getUser"]),
        org_url=ORG,
        default_limit=50,
        max_items=1000,
        max_bytes=max_bytes,
        call_timeout=timeout,
    )


@pytest.fixture
def ex(registry: Registry, spec: SpecIndex, org: Org) -> Executor:
    return make(registry, spec, org)


async def run(ex: Executor, command: str, role: str = FULL, **args: Any) -> dict[str, Any]:
    out = await attempt(ex, command, role, **args)
    assert isinstance(out, Success), out
    assert "SECRET" not in out.text
    return json.loads(out.text)["item"]


async def attempt(ex: Executor, command: str, role: str = FULL, **args: Any) -> Success | Failure:
    who = Principal(uid="00u1caller0000000000", sub="sec@example.com", groups=frozenset({role}))
    return await ex.execute(Call(who, "logs", command, args=args))


# --- access --------------------------------------------------------------------------------


def test_both_are_sensitive_and_ask_for_what_list_does(registry: Registry) -> None:
    logs = registry.domains["logs"].commands
    listed = logs["list"].entry.args["filter"].arg_rule
    assert listed is not None and listed.attributes is not None
    for name in ("count", "timeline"):
        assert logs[name].sensitivity == "sensitive"
        assert set(logs[name].entry.data_classes) == set(logs["list"].entry.data_classes)
        assert logs[name].entry.args["since"].pattern == TIMESTAMP
        assert logs[name].entry.args["until"].pattern == TIMESTAMP
    counted = logs["count"].entry.args["filter"].arg_rule
    assert counted is not None and counted.attributes == listed.attributes
    assert "q" not in logs["count"].entry.args


def test_count_by_is_closed_scalar_and_repeats(registry: Registry) -> None:
    by = registry.domains["logs"].commands["count"].entry.args["count_by"].allowed_values
    assert by is not None and len(by) == len(set(by)) == 20  # what okta_help shows in full
    for unique_or_typed in (
        "uuid",
        "published",
        "transaction.id",
        "authenticationContext.externalSessionId",
        "displayMessage",
        "actor.alternateId",
        "actor.displayName",
        "target.alternateId",
        "target.displayName",
        "client.userAgent.rawUserAgent",
    ):
        assert unique_or_typed not in by
    assert not [a for a in by if "debug" in a.lower() or "detail" in a.lower()]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("role", "args"),
    [
        # Counting by an attribute shows its values: it needs what a filter on it needs.
        (NO_SEARCH, {"count_by": "client.ipAddress"}),
        (NO_SEARCH, {"count_by": "eventType", "filter": 'client.ipAddress eq "198.51.100.7"'}),
        (WILD, {"count_by": "eventType"}),
        # Hidden by the role's field limit, on this command or on `logs list`.
        (NARROW, {"count_by": "client.ipAddress"}),
        (NARROW, {"count_by": "eventType", "filter": 'actor.id eq "x"'}),
        (BY_LIST, {"count_by": "outcome.reason"}),
        (BY_LIST, {"count_by": "eventType", "filter": 'outcome.result eq "DENY"'}),
        # `logs list`'s closed filter list holds, for a role that may search by anything.
        (FULL, {"count_by": "eventType", "filter": 'debugContext.debugData.url co "t"'}),
        (FULL, {"count_by": "eventType", "filter": 'target.changeDetails co "t"'}),
        # Not a field in the closed list.
        (FULL, {"count_by": "debugContext.debugData"}),
        (FULL, {"count_by": "actor.alternateId"}),
        (FULL, {"count_by": "eventType or uuid"}),
        (FULL, {"count_by": "eventType", "q": "x"}),
        (FULL, {"count_by": "eventType", "filter": 'eventType eq "\ud800"'}),
        (FULL, {"count_by": "eventType", "filter": 'eventType eq "a" bogus'}),
        (FULL, {}),
    ],
)
async def test_a_refused_count_sends_nothing(
    ex: Executor, org: Org, role: str, args: dict[str, str]
) -> None:
    out = await attempt(ex, "count", role, **args)
    assert isinstance(out, Failure)
    assert out.code in (Code.FORBIDDEN_BY_POLICY, Code.INVALID_ARGUMENTS)
    if role != FULL:
        assert out.code is Code.FORBIDDEN_BY_POLICY
    assert org.requests == []


@pytest.mark.anyio
async def test_a_limit_without_the_match_fields_refuses_the_timeline(
    ex: Executor, org: Org
) -> None:
    out = await attempt(ex, "timeline", BY_LIST, user=UID)
    assert isinstance(out, Failure) and out.code is Code.FORBIDDEN_BY_POLICY
    assert org.requests == []


def test_denying_list_denies_what_is_built_on_it(registry: Registry) -> None:
    """Before these commands, `deny: {logs: [list]}` took away the whole System Log."""
    deny = {"groups": [WILD], "allow": {"users": ["list"]}, "deny": {"logs": ["list"]}}
    doc = {"version": 1, "roles": {"full": ROLES["full"], "no-log": deny}}
    engine = Engine(build_policy(doc, registry), registry, SCOPES)
    who = Principal(uid="u", sub="s", groups=frozenset({FULL, WILD}))
    args = {"count": {"count_by": "eventType"}, "timeline": {"user": UID}, "list": {}}
    for command, sent in args.items():
        assert engine.check(who, "logs", command, sent) is Verdict.FORBIDDEN
    assert not [w for w in build_policy(doc, registry).warnings if "deny" in w]
    only_count = {**ROLES["full"], "allow": {"logs": ["count"]}}
    narrow = build_policy({"version": 1, "roles": {"full": only_count, "no-log": deny}}, registry)
    assert not [w for w in narrow.warnings if "deny" in w]
    # The other way round, only the one named goes.
    deny["deny"] = {"logs": ["count"]}
    engine = Engine(build_policy(doc, registry), registry, SCOPES)
    assert engine.check(who, "logs", "count", args["count"]) is Verdict.FORBIDDEN
    assert engine.check(who, "logs", "timeline", args["timeline"]) is Verdict.ALLOWED


@pytest.mark.anyio
@pytest.mark.parametrize(
    "window",
    [
        {"since": "2026-12-21T00:00:00Z"},
        {"since": "2026-01-01T00:00:00Z"},
        {"until": "2027-01-01T00:00:00Z"},
        {"since": "2026-12-19T00:00:00"},
        {"since": "2026-02-30T00:00:00Z"},
    ],
)
async def test_an_impossible_window_sends_nothing(
    ex: Executor, org: Org, window: dict[str, str]
) -> None:
    for out in (
        await attempt(ex, "count", count_by="eventType", **window),
        await attempt(ex, "timeline", user=UID, **window),
    ):
        assert isinstance(out, Failure) and out.code is Code.INVALID_ARGUMENTS
    assert org.requests == []


# --- counts --------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_whole_count(ex: Executor, org: Org) -> None:
    org.events = [ev(1), ev(2, reason="LOCKED"), ev(3), ev(4, reason=None), ev(5, reason="")]
    out = await run(ex, "count", count_by="outcome.reason", filter='outcome.result eq "FAILURE"')
    assert out == {
        "headline": "All 5 matching events counted by outcome.reason: 2 different values.",
        "events_counted": 5,
        "window": {
            "asked": {"since": "2026-12-13T12:00:00.000Z", "until": "2026-12-20T12:00:00.000Z"},
            "covered": {"since": "2026-12-13T12:00:00.000Z", "until": "2026-12-20T12:00:00.000Z"},
            "complete": True,
        },
        "count_by": "outcome.reason",
        "cols": ["value", "events"],
        "rows": [["BAD", 2], ["LOCKED", 1]],
        "distinct_values": 2,
        "values_left_out": 0,
        "events_without_value": 2,
    }
    (request,) = org.logs
    assert dict(request.url.params) == {
        "since": "2026-12-13T12:00:00.000Z",
        "until": "2026-12-20T12:00:00.000Z",
        "sortOrder": "DESCENDING",
        "limit": "1000",
        "filter": 'outcome.result eq "FAILURE"',
    }


@pytest.mark.anyio
async def test_nothing_found_is_said_only_of_a_whole_read(ex: Executor, org: Org) -> None:
    out = await run(ex, "count", count_by="eventType")
    assert out["headline"] == "No matching events in the window."
    assert out["window"]["complete"] is True
    assert "filter" not in org.logs[0].url.params


@pytest.mark.anyio
async def test_an_event_counts_once_per_different_target_value(ex: Executor, org: Org) -> None:
    app, user = target("AppInstance", APP), target("User", UID)
    org.events = [ev(1, app, user, target("AppInstance", "0oa2")), ev(2, app), ev(3)]
    out = await run(ex, "count", count_by="target.type")
    assert out["rows"] == [["AppInstance", 2], ["User", 1]]
    assert (out["events_counted"], out["events_without_value"]) == (3, 1)
    assert "once for each different value" in out["note"]
    assert "note" not in await run(ex, "count", count_by="eventType")


@pytest.mark.anyio
async def test_a_false_is_a_value(ex: Executor, org: Org) -> None:
    org.events = [ev(1), ev(2, securityContext={"isProxy": True}), ev(3)]
    out = await run(ex, "count", count_by="securityContext.isProxy")
    assert out["rows"] == [[False, 2], [True, 1]]


@pytest.mark.anyio
async def test_an_object_where_a_value_belongs_isn_t_shown(ex: Executor, org: Org) -> None:
    org.events = [
        ev(1, eventType={"token": "SECRET"}),
        ev(2, eventType=["SECRET", {"x": "SECRET"}]),
    ]
    out = await run(ex, "count", NARROW, count_by="target.type")
    assert out["events_without_value"] == 2
    org.events = org.events[:1]
    out = await run(ex, "count", count_by="eventType")
    assert (out["events_without_value"], out["distinct_values"]) == (1, 0)


@pytest.mark.anyio
async def test_a_secret_in_a_counted_string_is_redacted(ex: Executor, org: Org) -> None:
    org.events = [ev(1, reason="failed /cb?token=TOP-SECRET&x=1")]
    out = await run(ex, "count", count_by="outcome.reason")
    assert out["rows"] == [["failed /cb?token=[redacted]&x=1", 1]]


@pytest.mark.anyio
async def test_values_past_the_row_cap_are_said(ex: Executor, org: Org) -> None:
    org.events = [ev(n, reason=f"R{n}") for n in range(60)]
    out = await run(ex, "count", count_by="outcome.reason")
    assert len(out["rows"]) == logs_count.MAX_ROWS
    assert (out["distinct_values"], out["values_left_out"]) == (60, 10)
    assert "Only the 50 most frequent of 60 values" in out["headline"]


@pytest.mark.anyio
async def test_a_cut_count_leads_with_partial(
    ex: Executor, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logs_count, "MAX_EVENTS", 1999)
    org.events = [ev(n) for n in range(2500)]
    out = await run(ex, "count", count_by="eventType")
    assert out["headline"].startswith("PARTIAL COUNT: only the newest 1999 matching events, back")
    assert out["events_counted"] == 1999
    assert out["window"]["complete"] is False
    assert out["window"]["covered"]["since"] == ts(1998)
    assert out["window"]["asked"]["since"] == "2026-12-13T12:00:00.000Z"
    assert "only the newest 1999 are read" in out["window"]["incomplete_because"]
    assert len(org.logs) == 2


def test_the_cap_is_ten_pages() -> None:
    assert logs_count.MAX_EVENTS + 1 == 10 * 1000


@pytest.mark.anyio
async def test_exactly_the_cap_is_whole(
    ex: Executor, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logs_count, "MAX_EVENTS", 1999)
    org.events = [ev(n) for n in range(1999)]
    out = await run(ex, "count", count_by="eventType")
    assert out["window"]["complete"] is True


@pytest.mark.anyio
@pytest.mark.parametrize("status", [429, 500, 403])
async def test_a_page_that_fails_later_makes_it_partial(
    ex: Executor, org: Org, status: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    org.events = [ev(n) for n in range(1500)]
    org.on_page = lambda p: httpx2.Response(status, json={}) if p == 1 else None
    out = await run(ex, "count", count_by="eventType")
    assert out["headline"].startswith("PARTIAL COUNT")
    assert (out["events_counted"], out["window"]["complete"]) == (1000, False)
    assert "reading older events failed" in out["window"]["incomplete_because"]
    # Older events may exist; the server doesn't know.
    assert "there may be older ones, not read" in out["headline"]
    org.events = org.events[:200]
    org.on_page = lambda p: httpx2.Response(status, json={}) if p == 1 else None
    monkeypatch.setattr(log_events, "_PAGE_MAX", 100)
    line = await run(ex, "timeline", user=UID)
    assert (
        "newest 100 events, oldest first; there may be earlier ones, not read" in line["headline"]
    )


@pytest.mark.anyio
@pytest.mark.parametrize(("status", "code"), [(429, Code.RATE_LIMITED), (500, Code.UPSTREAM_ERROR)])
async def test_a_first_page_that_fails_fails_the_call(
    ex: Executor, org: Org, status: int, code: Code
) -> None:
    org.on_page = lambda p: httpx2.Response(status, json={})
    for out in (
        await attempt(ex, "count", count_by="eventType"),
        await attempt(ex, "timeline", user=UID),
    ):
        assert isinstance(out, Failure) and out.code is code


@pytest.mark.anyio
async def test_running_out_of_time(registry: Registry, spec: SpecIndex, org: Org) -> None:
    ex = make(registry, spec, org, timeout=2 * DEADLINE_HEADROOM)
    org.events = [ev(n) for n in range(1500)]
    org.on_page = lambda p: 60 if p == 1 else None
    out = await run(ex, "count", count_by="eventType")
    assert out["headline"].startswith("PARTIAL COUNT")
    assert out["window"]["incomplete_because"] == "the call's time ran out"
    # Nothing read before the deadline is a failure, never a zero.
    org.on_page = lambda p: 60
    failed = await attempt(ex, "count", count_by="eventType")
    assert isinstance(failed, Failure) and failed.code is Code.TIMEOUT


@pytest.mark.anyio
async def test_a_hidden_time_makes_the_covered_range_unknown(
    ex: Executor, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logs_count, "MAX_EVENTS", 3)
    org.events = [ev(n) for n in range(9)]
    out = await run(ex, "count", NARROW, count_by="eventType")
    assert out["window"]["covered"]["since"].startswith("unknown")
    assert ts(2) not in json.dumps(out)


@pytest.mark.anyio
@pytest.mark.parametrize("max_bytes", [1024, 2000, 6000])
async def test_any_budget_gets_an_answer(
    registry: Registry, spec: SpecIndex, org: Org, max_bytes: int
) -> None:
    ex = make(registry, spec, org, max_bytes=max_bytes)
    app = target("AppInstance", APP, "N" * 300, "L" * 300)
    org.events = [ev(n, app, reason=f"{n} " + "é" * 300) for n in range(250)]
    counted = await run(ex, "count", count_by="outcome.reason")
    assert counted["distinct_values"] == 250
    assert counted["values_left_out"] == 250 - len(counted.get("rows", []))
    by_target = await run(ex, "count", count_by="target.type")
    assert by_target["rows"] == [["AppInstance", 250]]
    line = await run(ex, "timeline", user=UID)
    assert line["headline"].startswith("PARTIAL TIMELINE")
    assert line["window"]["complete"] is False
    line = await run(ex, "timeline", user=UID, leave_out_token_grants=True)
    assert line["headline"].startswith("PARTIAL TIMELINE (successful OAuth token grants")


# --- timeline ------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_timeline(ex: Executor, org: Org) -> None:
    org.events = [
        ev(1, target("User", UID, "Alice"), actor=ADMIN, reason=None),
        ev(
            2,
            target("AppUser", "0ua1", "ALICE-SECRET", "alice-SECRET"),
            target("AppInstance", APP, "workday", "Payroll"),
        ),
        ev(3, target("User", BOB, "BOB-SECRET", "bob-SECRET")),
        ev(3.5, target("Device", "guo1", "BOB-SECRET's phone")),
        ev(4, target("UserGroup", "00g1", "Staff", "unknown")),
        ev(5),
    ]
    out = await run(ex, "timeline", user="alice@example.com")
    assert out["headline"] == "All 6 events for this user in the window, oldest first."
    assert out["user_id"] == UID
    assert out["cols"] == [c for c, _ in logs_timeline._COLUMNS]
    t, ip = "user.session.start", "198.51.100.7"
    assert out["rows"] == [
        [ts(5), t, "FAILURE", "BAD", "actor", ip, None, None, None, 0],
        [ts(4), t, "FAILURE", "BAD", "actor", ip, "UserGroup", "00g1", "Staff", 0],
        # Another person is an ID, without a name, and so is what may be named after one.
        [ts(3.5), t, "FAILURE", "BAD", "actor", ip, "Device", "guo1", None, 0],
        [ts(3), t, "FAILURE", "BAD", "actor", ip, "User", BOB, None, 0],
        # The app, whatever its place among the targets, by its label.
        [ts(2), t, "FAILURE", "BAD", "actor", ip, "AppInstance", APP, "Payroll", 1],
        # Someone else's action: neither who nor from where.
        [ts(1), t, "FAILURE", None, "target", None, None, None, None, 0],
    ]
    assert ADMIN not in json.dumps(out)
    (request,) = org.logs
    params = request.url.params
    assert params["filter"] == f'actor.id eq "{UID}" or target.id eq "{UID}"'
    assert (params["since"], params["until"]) == (ts(24 * 60), ts(0))
    assert (params["sortOrder"], params["limit"]) == ("DESCENDING", "201")


@pytest.mark.anyio
async def test_a_long_timeline_keeps_the_newest_and_says_so(ex: Executor, org: Org) -> None:
    org.events = [ev(n) for n in range(300)]
    out = await run(ex, "timeline", user=UID)
    assert len(out["rows"]) == logs_timeline.MAX_EVENTS
    assert out["rows"][-1][0] == ts(0)
    assert out["rows"][0][0] == out["window"]["covered"]["since"] == ts(199)
    assert out["headline"].startswith("PARTIAL TIMELINE")
    # A millisecond past it: another event may share its time.
    past = log_events.iso(NOW - timedelta(minutes=199) + timedelta(milliseconds=1))
    # The window's start is sent again: its default would move with `until` and leave a gap.
    assert f"call again with since {ts(24 * 60)} and until {past};" in out["headline"]
    assert len(org.logs) == 1


def test_a_since_just_past_retention_is_moved_to_it() -> None:
    # A follow-up call repeats the first call's `since`, by then more than 90 days ago.
    first, _ = log_events.window({"until": ts(89.5 * 1440)}, NOW, timedelta(days=7))
    later = NOW + timedelta(minutes=10)
    args = {"since": log_events.iso(first), "until": ts(89.6 * 1440)}
    assert log_events.window(args, later, timedelta(days=7))[0] == later - timedelta(days=90)


@pytest.mark.anyio
async def test_no_retry_is_suggested_that_would_return_the_same_events(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    org.events = [ev(n, published=ts(1)) for n in range(250)]
    out = await run(make(registry, spec, org), "timeline", user=UID)
    assert "call again" not in out["headline"] and "shorter window" in out["headline"]
    org.events = [ev(n, reason="R" * 300) for n in range(9)]
    small = await run(make(registry, spec, org, max_bytes=1024), "timeline", user=UID)
    assert len(small.get("rows", [])) <= 1
    assert "call again" not in small["headline"]


@pytest.mark.anyio
async def test_a_timeline_trimmed_to_size_covers_what_it_shows(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, max_bytes=4000)
    org.events = [ev(n) for n in range(100)]
    out = await run(ex, "timeline", user=UID)
    assert 0 < len(out["rows"]) < 100
    assert out["rows"][-1][0] == ts(0)
    assert out["window"]["covered"]["since"] == out["rows"][0][0]
    assert out["window"]["incomplete_because"] == "the result is at its size limit"


def test_a_whole_result_that_fits_is_never_trimmed() -> None:
    # Trimmed results say more (why, and how to go on), so size doesn't only grow with rows.
    def build(rows: int) -> dict[str, Any]:
        return {"rows": ["x" * 10] * rows} | ({"why": "y" * 200} if rows < 5 else {})

    whole = len(json.dumps(build(5), separators=(",", ":")))
    for budget in range(whole, whole + 200):
        assert log_events.largest(build, 5, math.ceil(budget / 0.85)) == build(5)
    assert len(log_events.largest(build, 5, math.ceil((whole - 1) / 0.85) - 1)["rows"]) == 0


@pytest.mark.anyio
async def test_a_limited_timeline_drops_the_hidden_columns(ex: Executor, org: Org) -> None:
    org.events = [ev(1, target("AppInstance", APP, "workday", "Payroll"))]
    out = await run(ex, "timeline", NARROW, user=UID)
    assert out["cols"] == ["time", "event", "user_was", "on_id", "more_targets"]
    assert out["rows"] == [[ts(1), "user.session.start", "actor", APP, 0]]
    assert out["columns_hidden_from_your_role"] == ["result", "reason", "ip", "on_type", "on_name"]
    assert "Payroll" not in json.dumps(out) and "198.51.100.7" not in json.dumps(out)


@pytest.mark.anyio
async def test_a_name_whose_type_is_hidden_is_a_hidden_column(ex: Executor, org: Org) -> None:
    org.events = [ev(1, target("AppInstance", APP, "workday", "Payroll"))]
    out = await run(ex, "timeline", NO_TYPE, user=UID)
    assert "on_name" not in out["cols"]
    assert "on_name" in out["columns_hidden_from_your_role"]


@pytest.mark.anyio
async def test_limits_at_different_depths_keep_what_both_cover(ex: Executor, org: Org) -> None:
    org.events = [ev(1, target("AppInstance", APP, "workday", "Payroll"))]
    out = await run(ex, "timeline", DEPTHS, user=UID)
    assert out["cols"] == ["time", "user_was", "on_id", "more_targets"]
    assert (await run(ex, "count", DEPTHS, count_by="actor.type"))["rows"] == [["User", 1]]
    refused = await attempt(ex, "count", DEPTHS, count_by="eventType")
    assert isinstance(refused, Failure) and refused.code is Code.FORBIDDEN_BY_POLICY


@pytest.mark.anyio
async def test_a_long_page_lets_other_tasks_run(ex: Executor, org: Org) -> None:
    org.events = [ev(n) for n in range(1000)]
    turns = 0

    async def other() -> None:
        nonlocal turns
        while True:
            turns += 1
            await anyio.lowlevel.checkpoint()

    async with anyio.create_task_group() as tg:
        tg.start_soon(other)
        await run(ex, "count", count_by="eventType")
        tg.cancel_scope.cancel()
    assert turns >= 1000 // 25


@pytest.mark.anyio
async def test_an_unknown_user_is_not_found_and_not_searched_for(ex: Executor, org: Org) -> None:
    out = await attempt(ex, "timeline", user="nobody@example.com")
    assert isinstance(out, Failure) and out.code is Code.NOT_FOUND
    assert org.logs == []


@pytest.mark.anyio
async def test_no_events_is_said_only_of_a_whole_read(ex: Executor, org: Org) -> None:
    out = await run(ex, "timeline", user=UID)
    assert out["headline"] == "No events for this user in the window."


GRANTS_LEFT_OUT = "successful OAuth token grants were left out, as asked"


@pytest.mark.anyio
async def test_token_grants_are_left_out_in_oktas_query(ex: Executor, org: Org) -> None:
    org.events = [ev(1), ev(2)]
    out = await run(ex, "timeline", user=UID, leave_out_token_grants=True)
    types = " or ".join(
        f'eventType eq "app.oauth2.{t}"'
        for t in (
            "token.grant",
            "token.grant.access_token",
            "token.grant.id_token",
            "token.grant.refresh_token",
            "as.token.grant",
            "as.token.grant.access_token",
            "as.token.grant.id_token",
            "as.token.grant.refresh_token",
        )
    )
    (request,) = org.logs
    # Only successes, and only these types: a prefix would hide failed grants, consent, new
    # clients, token reuse and Privileged Access secrets.
    assert request.url.params["filter"] == (
        f'(actor.id eq "{UID}" or target.id eq "{UID}") '
        f'and not (outcome.result eq "SUCCESS" and ({types}))'
    )
    # Every event was read, and the result still never says it is all of them.
    assert out["headline"] == (
        f"NOT ALL EVENTS: {GRANTS_LEFT_OUT}. For this user in the window: "
        "the 2 others, oldest first."
    )
    assert out["window"]["complete"] is False
    assert out["window"]["incomplete_because"] == GRANTS_LEFT_OUT
    assert out["window"]["covered"] == out["window"]["asked"]


@pytest.mark.anyio
async def test_no_other_events_isn_t_no_events(ex: Executor, org: Org) -> None:
    out = await run(ex, "timeline", user=UID, leave_out_token_grants=True)
    assert out["headline"].startswith(f"NOT ALL EVENTS: {GRANTS_LEFT_OUT}.")
    assert out["headline"].endswith("in the window: no others.")
    assert out["window"]["complete"] is False


@pytest.mark.anyio
async def test_token_grants_stay_in_unless_asked(ex: Executor, org: Org) -> None:
    org.events = [ev(1)]
    default = await run(ex, "timeline", user=UID)
    off = await run(ex, "timeline", user=UID, leave_out_token_grants=False)
    assert default == off and default["window"]["complete"] is True
    first, second = org.logs
    assert first.url.params == second.url.params
    refused = await attempt(ex, "timeline", user=UID, leave_out_token_grants="yes")
    assert isinstance(refused, Failure) and refused.code is Code.INVALID_ARGUMENTS


@pytest.mark.anyio
async def test_a_cut_timeline_without_grants_says_both(ex: Executor, org: Org) -> None:
    org.events = [ev(n) for n in range(300)]
    out = await run(ex, "timeline", user=UID, leave_out_token_grants=True)
    assert out["headline"].startswith(
        f"PARTIAL TIMELINE ({GRANTS_LEFT_OUT}): only the user's newest 200 other events"
    )
    # The next call must leave them out too, or its events don't join up with these.
    assert ", and leave_out_token_grants again;" in out["headline"]
    assert out["window"]["incomplete_because"] == f"only the newest 200 are read; {GRANTS_LEFT_OUT}"


@pytest.mark.anyio
@pytest.mark.parametrize("role", [NO_TYPE, NO_RESULT, NARROW])
async def test_a_role_that_can_t_see_what_the_option_matches_on_may_not_use_it(
    ex: Executor, org: Org, role: str
) -> None:
    out = await attempt(ex, "timeline", role, user=UID, leave_out_token_grants=True)
    assert isinstance(out, Failure) and out.code is Code.INVALID_ARGUMENTS
    assert "eventType and outcome.result" in out.message
    assert org.requests == []
    assert isinstance(
        await attempt(ex, "timeline", role, user=UID, leave_out_token_grants=False), Success
    )
