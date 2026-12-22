"""`diagnostics login-failures` end to end through the executor against a mocked org (plan 9.1):
policy and scope gates, argument checks, the log query, cause triage, follow-ups only when a
cause calls for them, optional scopes skipped, and no raw event in the result."""

import copy
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, unquote, unquote_plus

import anyio
import httpx2
import pytest

from okta_mcp.auth.principal import Principal
from okta_mcp.exec.composite import INTERNAL, OUT_OF_TIME
from okta_mcp.exec.cursor import Cursors
from okta_mcp.exec.executor import ARGS_ONLY, FORBIDDEN, Call, Code, Executor, Failure, Success
from okta_mcp.exec.resolve import NOT_FOUND, UserResolver
from okta_mcp.handlers import login_failures as lf
from okta_mcp.okta.client import OktaClient, new_http_client
from okta_mcp.okta.token import ServiceToken
from okta_mcp.policy.engine import Engine
from okta_mcp.policy.loader import build_policy
from okta_mcp.registry.loader import Registry, load_registry
from okta_mcp.registry.spec import SpecIndex, load_spec

ORG = "https://example.okta.com"
UID = "00u1alice00000000000"
OTHER = "00u1admin00000000000"
APP = "0oa1emaKYZTWRYYRRTSK"
HELPDESK = "00g1helpdsk000000000"
WILDCARD_ONLY = "00g1wildcard00000000"
NOW = datetime(2026, 11, 14, 12, 0, tzinfo=UTC)
ALL_SCOPES = frozenset({"okta.users.read", "okta.logs.read", "okta.apps.read"})
ROLES: dict[str, Any] = {
    "helpdesk": {"groups": [HELPDESK], "allow": {"diagnostics": ["login-failures"]}},
    # A wildcard reaches normal commands only; this one is sensitive.
    "wildcard": {"groups": [WILDCARD_ONLY], "allow": {"diagnostics": ["*"], "groups": ["*"]}},
}


class Tokens:
    async def token(self) -> ServiceToken:
        return ServiceToken("fake-token", "Bearer")

    def invalidate(self, token: ServiceToken) -> None:
        pass

    def ready(self) -> bool:
        return True


def event(
    event_type: str,
    result: str = "FAILURE",
    reason: str = "",
    *,
    at: str = "2026-11-14T10:00:00.000Z",
    actor: str = UID,
    targets: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    e: dict[str, Any] = {
        "uuid": "e-" + at,
        "published": at,
        "eventType": event_type,
        "displayMessage": "raw message",
        "actor": {"id": actor, "type": "User", "alternateId": "alice@example.com"},
        "outcome": {"result": result, "reason": reason},
        "client": {
            "ipAddress": "203.0.113.7",
            "zone": "null",
            "userAgent": {"os": "Mac OS X", "browser": "CHROME"},
            "geographicalContext": {"city": "Springfield", "state": "Oregon", "country": "US"},
        },
        "securityContext": {"isProxy": False, "asNumber": 64500, "asOrg": "example isp"},
        "authenticationContext": {"credentialType": "PASSWORD"},
        "debugContext": {"debugData": {"requestUri": "/idp/idx/identify", "secret": "s3cr3t"}},
        "target": targets or [],
    }
    e.update(extra)
    return e


class Org:
    def __init__(self) -> None:
        self.requests: list[httpx2.Request] = []
        self.user: dict[str, Any] = {
            "id": UID,
            "status": "ACTIVE",
            "created": "2026-01-01T00:00:00.000Z",
            "lastUpdated": "2026-10-01T00:00:00.000Z",
            "lastLogin": "2026-11-13T09:00:00.000Z",
            "passwordChanged": "2026-10-01T00:00:00.000Z",
            "profile": {"login": "alice@example.com", "email": "alice@example.com"},
            "credentials": {"provider": {"type": "OKTA", "name": "OKTA"}},
        }
        self.events: list[dict[str, Any]] = []
        # Sign-ins Okta logged under no user (the shortname query).
        self.unknown_events: list[dict[str, Any]] = []
        self.assigned: set[str] = set()
        self.apps: dict[str, dict[str, Any]] = {}
        self.enrollments: list[dict[str, Any]] = [
            {"id": "e1", "key": "okta_verify", "type": "app", "status": "ACTIVE", "name": "OV"}
        ]
        self.blocks: list[dict[str, Any]] = []
        # Slice 2: what the policy evaluation reads.
        self.verify_events: list[dict[str, Any]] = []
        self.membership_events: list[dict[str, Any]] = []
        self.policies: dict[str, dict[str, Any]] = {}
        self.rules: dict[str, list[dict[str, Any]]] = {}
        self.zones: list[dict[str, Any]] = []
        self.groups: list[str] = []
        self.authenticators: list[dict[str, Any]] = []
        self.methods: dict[str, list[dict[str, Any]]] = {}
        # Slice 3.
        self.assurance: dict[str, dict[str, Any]] = {}
        self.posture_checks: list[dict[str, Any]] = []
        self.default_posture_checks: list[dict[str, Any]] = []
        self.override: Callable[[httpx2.Request], httpx2.Response | None] | None = None
        # Requests this accepts hang until they are cancelled.
        self.slow: Callable[[httpx2.Request], bool] | None = None
        # Requests this accepts are answered after so many seconds.
        self.delay: tuple[Callable[[httpx2.Request], bool], float] | None = None

    @property
    def paths(self) -> list[str]:
        return [unquote(r.url.path) for r in self.requests]

    def log_query(self) -> dict[str, list[str]]:
        (request,) = [r for r in self.requests if r.url.path == "/api/v1/logs"][:1]
        return parse_qs(request.url.query.decode())

    async def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        assert request.method == "GET"
        assert request.url.host == "example.okta.com"
        if self.slow is not None and self.slow(request):
            await anyio.sleep_forever()
        if self.delay is not None and self.delay[0](request):
            await anyio.sleep(self.delay[1])
        if self.override is not None and (response := self.override(request)) is not None:
            return response
        parts = [unquote(p) for p in request.url.raw_path.decode().partition("?")[0].split("/")]
        match parts[3:]:
            case ["users", key]:
                if key in (UID, "alice@example.com", "alice"):
                    return httpx2.Response(200, json=self.user)
                return _missing()
            case ["logs"]:
                query = parse_qs(request.url.query.decode())
                filt = query["filter"][0]
                events = (
                    self.unknown_events
                    if 'actor.id eq "unknown"' in filt
                    else self.verify_events
                    if "user.authentication.verify" in filt
                    else self.membership_events
                    if "group.user_membership" in filt
                    else self.events
                )
                size = int(query["limit"][0])
                start = int(query.get("after", ["0"])[0])
                headers = {}
                if start + size < len(events):
                    nxt = request.url.copy_merge_params({"after": str(start + size)})
                    headers["Link"] = f'<{nxt}>; rel="next"'
                return httpx2.Response(200, json=events[start : start + size], headers=headers)
            case ["policies"]:
                kind = parse_qs(request.url.query.decode())["type"][0]
                return httpx2.Response(
                    200, json=[p for p in self.policies.values() if p.get("type") == kind]
                )
            case ["policies", pid]:
                found = self.policies.get(pid)
                return httpx2.Response(200, json=found) if found else _missing()
            case ["policies", pid, "rules"]:
                return httpx2.Response(200, json=self.rules.get(pid, []))
            case ["zones"]:
                return httpx2.Response(200, json=self.zones)
            case ["users", uid, "groups"]:
                assert uid == UID
                return httpx2.Response(200, json=[{"id": g} for g in self.groups])
            case ["device-assurances", aid]:
                found = self.assurance.get(aid)
                return httpx2.Response(200, json=found) if found else _missing()
            case ["device-posture-checks"]:
                return httpx2.Response(200, json=self.posture_checks)
            case ["device-posture-checks", "default"]:
                return httpx2.Response(200, json=self.default_posture_checks)
            case ["authenticators"]:
                return httpx2.Response(200, json=self.authenticators)
            case ["authenticators", aid, "methods"]:
                return httpx2.Response(200, json=self.methods.get(aid, []))
            case ["apps", app]:
                found = self.apps.get(app)
                return httpx2.Response(200, json=found) if found else _missing()
            case ["apps", app, "users", uid]:
                assert uid == UID
                return (
                    httpx2.Response(200, json={"id": uid}) if app in self.assigned else _missing()
                )
            case ["users", uid, "authenticator-enrollments"]:
                assert uid == UID
                return httpx2.Response(200, json=self.enrollments)
            case ["users", uid, "blocks"]:
                assert uid == UID
                return httpx2.Response(200, json=self.blocks)
            case _:
                return _missing()


def _missing() -> httpx2.Response:
    return httpx2.Response(404, json={"errorCode": "E0000007", "errorSummary": "Not found"})


@pytest.fixture(scope="module")
def spec() -> SpecIndex:
    return load_spec()


@pytest.fixture(scope="module")
def registry(spec: SpecIndex) -> Registry:
    return load_registry(spec)


@pytest.fixture(autouse=True)
def frozen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lf, "_now", lambda: NOW)


@pytest.fixture
def org() -> Org:
    return Org()


def make(
    registry: Registry,
    spec: SpecIndex,
    org: Org,
    scopes: frozenset[str] = ALL_SCOPES,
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
    policy = build_policy({"version": 1, "roles": copy.deepcopy(ROLES)}, registry)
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
        call_timeout=call_timeout,
    )


@pytest.fixture
def ex(registry: Registry, spec: SpecIndex, org: Org) -> Executor:
    return make(registry, spec, org)


def helpdesk() -> Principal:
    return Principal(uid="00u1caller0000000000", sub="hd@example.com", groups=frozenset({HELPDESK}))


async def diagnose(ex: Executor, principal: Principal | None = None, **kw: Any) -> Any:
    args = kw.pop("args", {"user": UID})
    out = await ex.execute(
        Call(principal or helpdesk(), "diagnostics", "login-failures", args=args, **kw)
    )
    if isinstance(out, Failure):
        return out
    assert isinstance(out, Success)
    envelope = json.loads(out.text)
    assert envelope["untrusted"] is True
    return envelope["item"]


def failed(out: Any, code: Code) -> Failure:
    assert isinstance(out, Failure), out
    assert out.code is code, out
    return out


def cause(result: dict[str, Any], name: str) -> dict[str, Any]:
    (found,) = [c for c in result["causes"] if c["cause"] == name]
    return found


# --- gates and arguments ---------------------------------------------------------------


@pytest.mark.anyio
async def test_a_wildcard_does_not_reach_it(ex: Executor, org: Org) -> None:
    who = Principal(uid="00u1x000000000000000", sub="x", groups=frozenset({WILDCARD_ONLY}))
    assert failed(await diagnose(ex, who), Code.FORBIDDEN_BY_POLICY).message == FORBIDDEN
    assert org.requests == []


@pytest.mark.anyio
async def test_unavailable_without_a_required_scope(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=frozenset({"okta.users.read"}))
    failed(await diagnose(ex), Code.UNAVAILABLE)
    assert org.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "kw", [{"select": "id"}, {"limit": 5}, {"links": True}], ids=["select", "limit", "links"]
)
async def test_list_options_are_refused(ex: Executor, org: Org, kw: dict[str, Any]) -> None:
    assert failed(await diagnose(ex, **kw), Code.INVALID_ARGUMENTS).message == ARGS_ONLY
    assert org.requests == []


@pytest.mark.anyio
async def test_a_cursor_is_refused(ex: Executor, org: Org) -> None:
    failed(await diagnose(ex, cursor="abc"), Code.INVALID_ARGUMENTS)
    assert org.requests == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("args", "text"),
    [
        ({}, "missing required arg 'user'"),
        ({"user": UID, "since": "yesterday"}, "must match"),
        ({"user": UID, "since": "2026-13-40T00:00:00Z"}, "not a valid UTC timestamp"),
        ({"user": UID, "since": "2026-01-01T00:00:00Z"}, "more than 90 days"),
        ({"user": UID, "until": "2026-11-15T00:00:00Z"}, "in the future"),
        (
            {"user": UID, "since": "2026-11-14T10:00:00Z", "until": "2026-11-14T09:00:00Z"},
            "must be before",
        ),
        ({"user": UID, "app": APP}, "unknown arg"),
        ({"user": "x" * 300}, "arg 'user' is longer than 256 characters"),
    ],
)
async def test_invalid_arguments(ex: Executor, org: Org, args: dict[str, Any], text: str) -> None:
    assert text in failed(await diagnose(ex, args=args), Code.INVALID_ARGUMENTS).message
    assert not any(p == "/api/v1/logs" for p in org.paths)


def unknown_sign_in(login: str, at: str = "2026-11-14T10:00:00.000Z", **kw: Any) -> dict[str, Any]:
    e = event("user.session.start", reason="VERIFICATION_ERROR", at=at, **kw)
    e["actor"] = {"id": "unknown", "type": "User", "alternateId": login}
    return e


@pytest.mark.anyio
async def test_a_shared_shortname_s_failures_are_their_own_cause(ex: Executor, org: Org) -> None:
    # As logged live: a wrong password typed with a shortname another user shares.
    org.user["lastUpdated"] = "2026-11-14T00:00:00.000Z"  # a rename may have set the login
    org.unknown_events = [
        unknown_sign_in("alice", at="2026-11-14T10:00:02.000Z"),
        unknown_sign_in("alice", at="2026-11-14T10:00:01.000Z"),
        # Not counted: another shortname, a full login no user has, a different case, and
        # one from before the user existed (then no user had the shortname).
        unknown_sign_in("alicia"),
        unknown_sign_in("alice@other.example.com"),
        unknown_sign_in("Alice"),
        unknown_sign_in("alice", at="2026-10-31T23:59:59.000Z"),
    ]
    out = await diagnose(ex)
    (found,) = out["causes"]
    assert found["cause"] == "ambiguous_shortname" and found["count"] == 2
    assert "another user shares it" in found["meaning"]
    # Counts, times and reasons only: the events may be another user's (design §5.6).
    assert not {"ips", "user_agents", "apps"} & found.keys()
    assert found["reasons"] == {"VERIFICATION_ERROR": 2}
    assert out["window"]["events_about_user"] == 0
    assert out["window"]["shortname_events"] == 2
    # Searched over less than the window, and said.
    assert out["window"]["shortname_since"] == "2026-11-14T00:00:00.000Z"
    # Not the most likely cause: a note after the user's own headline.
    assert out["headline"].startswith("No failed sign-ins for this user in the window.")
    assert "Also 2 failed sign-ins typed this user's shortname" in out["headline"]
    # Its own query, so it can't take the user's 500 events; no follow-up or policy reads.
    assert org.paths == [f"/api/v1/users/{UID}", "/api/v1/logs", "/api/v1/logs"]
    short = parse_qs(org.requests[2].url.query.decode())
    assert short["filter"][0].startswith(
        'actor.id eq "unknown" and actor.alternateId eq "alice" '
        'and (outcome.result eq "FAILURE" or outcome.result eq "DENY") and (eventType sw '
    )
    assert short["limit"] == [str(lf._SHORT_MAX + 1)]  # pyright: ignore[reportPrivateUsage]
    # Searched only from the user's last change, not the caller's `since` (security review).
    assert short["since"] == ["2026-11-14T00:00:00.000Z"]


@pytest.mark.anyio
@pytest.mark.parametrize("missing", ["created", "lastUpdated"])
async def test_no_change_time_means_no_shortname_search(
    ex: Executor, org: Org, missing: str
) -> None:
    del org.user[missing]
    org.unknown_events = [unknown_sign_in("alice")]
    out = await diagnose(ex)
    assert org.paths.count("/api/v1/logs") == 1  # fail closed: no unbounded search
    assert "causes" not in out
    assert {
        "check": "ambiguous_shortname",
        "reason": "the user has no created or lastUpdated time",
    } in out["skipped"]


@pytest.mark.anyio
async def test_a_user_changed_after_the_window_isn_t_searched(ex: Executor, org: Org) -> None:
    org.user["lastUpdated"] = "2026-11-03T00:00:00.000Z"
    args = {"user": UID, "since": "2026-11-01T00:00:00Z", "until": "2026-11-02T00:00:00Z"}
    out = await diagnose(ex, args=args)
    assert org.paths.count("/api/v1/logs") == 1
    assert out["skipped"] == [
        {"check": "ambiguous_shortname", "reason": "the user changed after the window"}
    ]


@pytest.mark.anyio
async def test_a_failed_shortname_read_keeps_the_user_s_causes(ex: Executor, org: Org) -> None:
    org.events = [event("user.session.start", reason="INVALID_CREDENTIALS")]
    org.override = lambda r: (
        httpx2.Response(429, json={})
        if r.url.path == "/api/v1/logs" and "unknown" in r.url.params["filter"]
        else None
    )
    out = await diagnose(ex)
    assert cause(out, "invalid_credentials")["count"] == 1
    (row,) = [x for x in out["skipped"] if x["check"] == "ambiguous_shortname"]
    assert row["reason"] != INTERNAL and "rate limit" in row["reason"].lower()
    # The cut-free start wasn't later than the window's: no shortname_since.
    assert "shortname_since" not in out["window"]


@pytest.mark.anyio
async def test_a_user_changed_just_now_isn_t_searched(ex: Executor, org: Org) -> None:
    # No `until`, and Okta's clock a little ahead of the server's: no query from the future.
    org.user["lastUpdated"] = "2099-01-01T00:00:00.000Z"
    out = await diagnose(ex)
    assert org.paths.count("/api/v1/logs") == 1
    assert {"check": "ambiguous_shortname", "reason": "the user changed after the window"} in out[
        "skipped"
    ]


@pytest.mark.anyio
async def test_a_shortname_cause_ranks_after_the_user_s_own(ex: Executor, org: Org) -> None:
    org.events = [event("user.session.start", reason="INVALID_CREDENTIALS")]
    many = lf._SHORT_MAX + 5  # pyright: ignore[reportPrivateUsage]
    org.unknown_events = [unknown_sign_in("alice") for _ in range(many)]
    out = await diagnose(ex)
    assert [c["cause"] for c in out["causes"]] == ["invalid_credentials", "ambiguous_shortname"]
    assert "invalid_credentials" in out["headline"] or "password" in out["headline"]
    assert "Also at least 50 failed sign-ins typed" in out["headline"]
    assert out["window"]["shortname_truncated"] is True
    assert out["window"]["events_about_user"] == 1


@pytest.mark.anyio
async def test_a_login_without_a_shortname_isn_t_searched(ex: Executor, org: Org) -> None:
    org.user["profile"]["login"] = "alice"  # an org whose logins aren't addresses
    await diagnose(ex)
    assert org.paths.count("/api/v1/logs") == 1


@pytest.mark.anyio
async def test_a_shortname_that_can_t_be_quoted_isn_t_searched(ex: Executor, org: Org) -> None:
    org.user["profile"]["login"] = 'al"ice@example.com'
    await diagnose(ex)
    assert org.paths.count("/api/v1/logs") == 1


@pytest.mark.anyio
async def test_unknown_user_with_no_failures(ex: Executor, org: Org) -> None:
    out = await diagnose(ex, args={"user": "bob@example.com"})
    assert out["user"] == {"found": False}
    assert "causes" not in out  # an empty list leaves the envelope
    assert out["checks"] == [{"check": "user_exists", "actual": NOT_FOUND, "pass": False}]
    assert out["headline"].startswith("No user has this exact login, and no failed sign-in")
    assert org.paths == ["/api/v1/users/bob@example.com", "/api/v1/logs"]
    filt = org.log_query()["filter"][0]
    assert filt.startswith(
        'actor.id eq "unknown" and actor.alternateId eq "bob@example.com" '
        'and (outcome.result eq "FAILURE" or outcome.result eq "DENY") and (eventType sw '
    )
    # Only sign-in steps, so other events can't take the 500-event read.
    assert all(f'eventType sw "{t}"' in filt for t in lf._SIGN_IN)  # pyright: ignore[reportPrivateUsage]


@pytest.mark.anyio
async def test_unknown_user_failed_sign_ins_are_the_cause(ex: Executor, org: Org) -> None:
    org.unknown_events = [
        unknown_sign_in("bob@example.com", at="2026-11-14T10:00:02.000Z"),
        unknown_sign_in("bob@example.com", at="2026-11-14T10:00:01.000Z"),
        # Not counted, whatever Okta returns: another login or case (Okta's `eq` is
        # case-sensitive), a real user, a success, an admin action.
        unknown_sign_in("bobby@example.com"),
        unknown_sign_in("Bob@Example.com"),
        event("user.session.start", reason="VERIFICATION_ERROR"),
        unknown_sign_in("bob@example.com", result="SUCCESS"),
        {**unknown_sign_in("bob@example.com"), "eventType": "user.lifecycle.create"},
    ]
    out = await diagnose(ex, args={"user": "bob@example.com"})
    (found,) = out["causes"]
    assert found["cause"] == "unknown_user" and found["count"] == 2
    assert found["reasons"] == {"VERIFICATION_ERROR": 2}
    assert found["ips"][0]["ip"] == "203.0.113.7"
    assert (found["first_seen"], found["last_seen"]) == (
        "2026-11-14T10:00:01.000Z",
        "2026-11-14T10:00:02.000Z",
    )
    assert out["headline"].startswith("No user has this exact login: 2 failed sign-ins named it")
    assert out["window"]["events_about_user"] == 2
    # No raw event, and nothing read beyond the lookup and one log query.
    assert "raw message" not in json.dumps(out) and "s3cr3t" not in json.dumps(out)
    assert org.paths == ["/api/v1/users/bob@example.com", "/api/v1/logs"]


@pytest.mark.anyio
async def test_unknown_user_headline_says_at_least_when_cut(
    ex: Executor, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lf, "MAX_EVENTS", 2)
    monkeypatch.setattr(lf, "_PAGE", "3")
    org.unknown_events = [
        unknown_sign_in("bob@example.com", at=f"2026-11-14T10:00:0{i}.000Z") for i in range(4)
    ]
    out = await diagnose(ex, args={"user": "bob@example.com"})
    assert out["window"]["truncated"] is True
    assert out["headline"].startswith("No user has this exact login: at least 2 failed sign-ins")


@pytest.mark.anyio
@pytest.mark.parametrize(
    "login",
    [
        'bob"@example.com',  # the path rule lets a quote through; the filter mustn't
        "00u1nobody0000000000",  # ID-shaped: names a user, not a typed login
        "Summer2026!",  # not email-shaped: may be a password typed as the username
    ],
)
async def test_unknown_user_stays_not_found_when_unsearchable(
    ex: Executor, org: Org, login: str
) -> None:
    out = failed(await diagnose(ex, args={"user": login}), Code.NOT_FOUND)
    assert out.message == NOT_FOUND
    assert "/api/v1/logs" not in org.paths


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("bob@example.com", True),
        ("bob.smith+x@mail.example.com", True),
        ("bob@my-org.example.com.co", True),  # a 2-letter TLD
        ("P@ssw0rd.1", False),  # no letter TLD: likely a password
        ("pass@word.x", False),
        ("a@-bad.example.com", False),
        # Accepted residual: a password shaped like an address.
        ("Welcome@123.abc", True),
        ("ivan@example.com.xn--p1ai", True),  # punycode TLD
        ("ivan@EXAMPLE.COM.XN--P1AI", True),
        ("a@example.com.xn---", False),  # a label doesn't end in a hyphen
        ("bob", False),
        ("Summer2026!", False),
        ("p@ssword", False),
        ('bob"@example.com', False),
        ("bob\\@example.com", False),
        ("bob@example.com\x00", False),
        ("bob@exa\x7fmple.com", False),
        ("bob @example.com", False),
        ("bob@@example.com", False),
        ("", False),
        ("00u1nobody0000000000", False),
        (None, False),
    ],
)
def test_searchable_login(value: object, ok: bool) -> None:
    assert (lf._searchable_login(value) is not None) is ok  # pyright: ignore[reportPrivateUsage]


@pytest.mark.anyio
async def test_a_login_shortname_is_not_the_user(ex: Executor, org: Org) -> None:
    # Okta answers `alice` with the user; the resolver's exact-login rule refuses it. Not
    # email-shaped, so no log search: Okta attributes a shortname's sign-ins to the real user,
    # and "no failures" would mislead.
    failed(await diagnose(ex, args={"user": "alice"}), Code.NOT_FOUND)
    assert "/api/v1/logs" not in org.paths


@pytest.mark.anyio
async def test_me_is_refused_before_any_request(ex: Executor, org: Org) -> None:
    failed(await diagnose(ex, args={"user": "me"}), Code.INVALID_ARGUMENTS)
    assert org.requests == []


# --- the log query ---------------------------------------------------------------------


@pytest.mark.anyio
async def test_the_log_query(ex: Executor, org: Org) -> None:
    out = await diagnose(ex, args={"user": "alice@example.com"})
    query = org.log_query()
    assert query["filter"] == [
        f'(actor.id eq "{UID}" or target.id eq "{UID}") '
        'and (outcome.result eq "FAILURE" '
        'or outcome.result eq "DENY" or eventType sw "user.account.lock" '
        'or eventType sw "user.account.unlock")'
    ]
    assert query["since"] == ["2026-11-13T12:00:00.000Z"]
    assert "until" not in query
    # One more than is read, so a cut shows without a second page.
    assert query["sortOrder"] == ["DESCENDING"] and query["limit"] == ["501"]
    # Nulls and empty lists are pruned from every result (`output.render`).
    assert out["window"] == {
        "since": "2026-11-13T12:00:00.000Z",
        "events_read": 0,
        "events_about_user": 0,
        "truncated": False,
    }
    assert "causes" not in out
    assert out["headline"] == "No failed sign-ins for this user in the window."
    # Nothing failed, so no follow-up: the user, the log and the shortname's query only.
    assert org.paths == ["/api/v1/users/alice@example.com", "/api/v1/logs", "/api/v1/logs"]


@pytest.mark.anyio
async def test_since_and_until_are_sent(ex: Executor, org: Org) -> None:
    args = {"user": UID, "since": "2026-11-01T00:00:00Z", "until": "2026-11-02T00:00:00.5Z"}
    out = await diagnose(ex, args=args)
    query = org.log_query()
    assert query["since"] == ["2026-11-01T00:00:00.000Z"]
    assert query["until"] == ["2026-11-02T00:00:00.500Z"]
    assert out["window"]["until"] == "2026-11-02T00:00:00.500Z"


@pytest.mark.anyio
async def test_at_most_max_events_are_read(ex: Executor, org: Org) -> None:
    org.events = [
        event("user.session.start", reason="INVALID_CREDENTIALS") for _ in range(lf.MAX_EVENTS + 3)
    ]
    out = await diagnose(ex)
    assert out["window"]["events_read"] == lf.MAX_EVENTS
    assert out["window"]["truncated"] is True
    # The cut is seen on the first page: no second log request (code review, 9.1); the
    # other is the shortname's own query.
    assert org.paths.count("/api/v1/logs") == 2
    assert cause(out, "invalid_credentials")["count"] == lf.MAX_EVENTS


# --- triage ----------------------------------------------------------------------------


@pytest.mark.anyio
async def test_a_locked_account(ex: Executor, org: Org) -> None:
    org.user["status"] = "LOCKED_OUT"
    org.blocks = [{"type": "DEVICE_BASED", "appliesTo": "UNKNOWN_DEVICES"}]
    org.events = [
        event(
            "user.account.lock",
            "SUCCESS",
            at="2026-11-14T10:05:00.000Z",
            actor="system",
            targets=[{"id": UID, "type": "User"}],
        ),
        event("user.session.start", reason="INVALID_CREDENTIALS", at="2026-11-14T10:01:00.000Z"),
        event("user.session.start", reason="INVALID_CREDENTIALS", at="2026-11-14T09:00:00.000Z"),
    ]
    out = await diagnose(ex)
    assert out["headline"].startswith("Account is LOCKED_OUT")
    assert [c["cause"] for c in out["causes"]] == ["locked_out", "invalid_credentials"]
    creds = cause(out, "invalid_credentials")
    assert creds["count"] == 2 and creds["followed_by_lock"] == 1
    assert creds["credential_types"] == {"PASSWORD": 2}
    assert creds["ips"] == [
        {
            "ip": "203.0.113.7",
            "count": 2,
            "city": "Springfield",
            "state": "Oregon",
            "country": "US",
            "proxy": False,
            "asn": 64500,
            "as_org": "example isp",
        }
    ]
    # Only what the cause needs: no policy or device fields on a wrong password.
    assert not creds.keys() & {"policies", "devices", "apps", "risk"}
    checks = {c["check"]: c for c in out["checks"]}
    assert checks["user_status"]["pass"] is False
    assert checks["sign_in_blocks"]["pass"] is False
    assert "unknown devices" in checks["sign_in_blocks"]["note"]
    assert "authenticator_enrollment" not in checks  # no MFA cause: not fetched
    assert "/api/v1/users/00u1alice00000000000/authenticator-enrollments" not in org.paths
    # Password causes: the password policy is read; without okta.policies.read it is skipped.
    assert out["password_policy"]["evaluated"] is False
    assert {
        "check": "policy evaluation: PASSWORD policies",
        "reason": "the service app needs okta.policies.read",
    } in out["skipped"]


@pytest.mark.anyio
async def test_unlocked_after_the_last_lock(ex: Executor, org: Org) -> None:
    target = [{"id": UID, "type": "User"}]
    org.events = [
        event(
            "user.account.unlock",
            "SUCCESS",
            at="2026-11-14T11:00:00.000Z",
            actor=OTHER,
            targets=target,
        ),
        event(
            "user.account.lock",
            "SUCCESS",
            at="2026-11-14T10:00:00.000Z",
            actor="system",
            targets=target,
        ),
    ]
    out = await diagnose(ex)
    locked = cause(out, "locked_out")
    assert locked["count"] == 1 and locked["unlocked_after_last_lock"] is True


@pytest.mark.anyio
async def test_a_sign_on_policy_deny(ex: Executor, org: Org) -> None:
    targets = [
        {
            "id": "rul1emaKYZTWRYYRRTSK",
            "type": "Rule",
            "displayName": "Managed devices only",
            "detailEntry": {"policyId": "rst1emaKYZTWRYYRRTSK", "policyName": "Salesforce"},
        },
        {
            "id": "0pr1emaKYZTWRYYRRTSK",
            "type": "Rule",
            "displayName": "Default Rule",
            "detailEntry": {"policyName": "Default Policy"},
        },
        {
            "id": APP,
            "type": "AppInstance",
            "alternateId": "Salesforce",
            "displayName": "SAML 2.0 Application",
            "detailEntry": {"signOnModeEvaluationResult": "FAILURE"},
        },
        {"id": "guo1emaKYZTWRYYRRTSK", "type": "UDDevice", "displayName": "alice-mbp"},
    ]
    deny = event(
        "policy.evaluate_sign_on",
        "DENY",
        "Sign-on policy evaluation resulted in DENY",
        targets=targets,
        device={
            "os_platform": "MACOS",
            "os_version": "15.1",
            "managed": False,
            "registered": True,
            "device_integrator": '{"OSQUERY":{"genericError(timeout)":1}}',
        },
    )
    deny["securityContext"]["risk"] = {"level": "HIGH", "reasons": "Anomalous Location"}
    deny["debugContext"]["debugData"]["behaviors"] = (
        "{New Geo-Location=POSITIVE, New Device=NEGATIVE, New IP=POSITIVE}"
    )
    org.events = [deny, copy.deepcopy(deny)]
    out = await diagnose(ex)
    denied = cause(out, "sign_on_policy_deny")
    assert denied["count"] == 2
    assert denied["policies"] == [
        {
            "rule_id": "rul1emaKYZTWRYYRRTSK",
            "rule_name": "Managed devices only",
            "policy_id": "rst1emaKYZTWRYYRRTSK",
            "policy_name": "Salesforce",
            "policy_kind": "authentication policy (ACCESS_POLICY)",
            "count": 2,
        },
        {
            "rule_id": "0pr1emaKYZTWRYYRRTSK",
            "rule_name": "Default Rule",
            "policy_name": "Default Policy",
            "policy_kind": "global session or authenticator enrollment policy "
            "(OKTA_SIGN_ON or MFA_ENROLL)",
            "count": 2,
        },
    ]
    assert denied["apps"] == [
        {
            "id": APP,
            "name": "Salesforce",
            "type": "SAML 2.0 Application",
            "signOnModeEvaluationResult": "FAILURE",
            "count": 2,
        }
    ]
    assert denied["devices"] == [
        {
            "id": "guo1emaKYZTWRYYRRTSK",
            "name": "alice-mbp",
            "os_platform": "MACOS",
            "os_version": "15.1",
            "managed": False,
            "registered": True,
            "integrator_errors": ["OSQUERY"],
            "count": 2,
        }
    ]
    assert denied["risk"] == {"HIGH": 2}
    assert denied["behaviors"] == {"New Geo-Location": 2, "New IP": 2}
    assert denied["user_agents"] == [{"os": "Mac OS X", "browser": "CHROME", "count": 2}]
    assert "pending" not in out  # slice 2 evaluates the rules (see the policy tests)
    # A policy cause calls for the enrollments (what the rule's authenticators could be).
    checks = {c["check"]: c for c in out["checks"]}
    assert checks["authenticator_enrollment"]["enrolled"] == [
        {"key": "okta_verify", "type": "app", "name": "OV", "status": "ACTIVE"}
    ]
    assert out["headline"].startswith("Most likely: a sign-on or authentication policy denied")


@pytest.mark.anyio
async def test_risk_and_behaviors_on_log_only_security_data(ex: Executor, org: Org) -> None:
    # A live DENY carries behaviors only here, as JSON (plan 9.1 live check).
    deny = event("policy.evaluate_sign_on", "DENY", "Sign-on policy evaluation resulted in DENIED")
    deny["debugContext"]["debugData"]["logOnlySecurityData"] = json.dumps(
        {
            "risk": {"level": "MEDIUM"},
            "behaviors": {"New Device": "POSITIVE", "New IP": "NEGATIVE", "x" * 300: "POSITIVE"},
        }
    )
    broken = event("policy.evaluate_sign_on", "DENY", "x", at="2026-11-14T09:00:00.000Z")
    broken["debugContext"]["debugData"]["logOnlySecurityData"] = '["not", "an object"'
    org.events = [deny, broken]
    out = await diagnose(ex)
    denied = cause(out, "sign_on_policy_deny")
    assert denied["risk"] == {"MEDIUM": 1}
    # Only names shaped like a behavior's pass (as in the `{key=VALUE}` form).
    assert denied["behaviors"] == {"New Device": 1}


@pytest.mark.anyio
async def test_not_assigned_checks_the_assignment_now(ex: Executor, org: Org) -> None:
    # The event records an older label; the check reads the label now.
    app = {
        "id": APP,
        "type": "AppInstance",
        "alternateId": "Salesforce (old)",
        "displayName": "OpenID Connect Client",
    }
    junk = {"id": "../users", "type": "AppInstance", "displayName": "Bad"}
    org.apps[APP] = {"id": APP, "label": "Salesforce", "status": "ACTIVE", "settings": {"x": 1}}
    org.events = [
        event(
            "app.generic.unauth_app_access_attempt",
            reason="User is not assigned to this app",
            targets=[app, junk],
        ),
    ]
    out = await diagnose(ex)
    checks = [c for c in out["checks"] if c["check"] == "app_assignment"]
    assert checks == [
        {
            "check": "app_assignment",
            "app_id": APP,
            "app_name": "Salesforce",
            "pass": False,
            "actual": "not assigned now",
        }
    ]
    # The cause names the app by the label too.
    assert {
        "id": APP,
        "name": "Salesforce",
        "type": "OpenID Connect Client",
        "count": 1,
    } in cause(out, "not_assigned")["apps"]
    # An app ID that isn't one never reaches a path.
    assert [p for p in org.paths if p.startswith("/api/v1/apps")] == [
        f"/api/v1/apps/{APP}",
        f"/api/v1/apps/{APP}/users/{UID}",
    ]
    org.assigned.add(APP)
    out = await diagnose(ex)
    (check,) = [c for c in out["checks"] if c["check"] == "app_assignment"]
    assert check["pass"] is True


@pytest.mark.anyio
async def test_an_assigned_app_that_isn_t_active_fails_the_check(ex: Executor, org: Org) -> None:
    org.apps[APP] = {"id": APP, "label": "Salesforce", "status": "INACTIVE"}
    org.assigned.add(APP)
    org.events = [
        event("app.generic.unauth_app_access_attempt", targets=[{"id": APP, "type": "AppInstance"}])
    ]
    out = await diagnose(ex)
    (check,) = [c for c in out["checks"] if c["check"] == "app_assignment"]
    assert check == {
        "check": "app_assignment",
        "app_id": APP,
        "app_name": "Salesforce",
        "app_status": "INACTIVE",
        "pass": False,
        "actual": "assigned now, but the app isn't active",
    }


@pytest.mark.anyio
@pytest.mark.parametrize("status", [403, 429])  # a 429 without a reset time isn't retried
async def test_a_failed_app_read_still_checks_the_assignment(
    ex: Executor, org: Org, status: int
) -> None:
    app = {
        "id": APP,
        "type": "AppInstance",
        "alternateId": "Salesforce",
        "displayName": "OpenID Connect Client",
    }
    org.events = [event("app.generic.unauth_app_access_attempt", targets=[app])]
    org.override = lambda r: (
        httpx2.Response(status, json={}) if r.url.path == f"/api/v1/apps/{APP}" else None
    )
    out = await diagnose(ex)
    (check,) = [c for c in out["checks"] if c["check"] == "app_assignment"]
    # The label the event recorded.
    assert check["actual"] == "not assigned now" and check["app_name"] == "Salesforce"
    assert check["pass"] is False and "app_unread" not in check
    (skip,) = out["skipped"]
    assert (skip["check"], skip["app_id"]) == ("app_status", APP)
    # Assigned doesn't pass while the app may be inactive.
    org.assigned = {APP}
    (check,) = [c for c in (await diagnose(ex))["checks"] if c["check"] == "app_assignment"]
    assert check["actual"] == "assigned now" and "pass" not in check


@pytest.mark.anyio
async def test_a_password_factor_pairs_only_with_a_password_session_event(
    ex: Executor, org: Org
) -> None:
    # The same sign-in's session event is a network block, not this password attempt.
    session, factor = password_attempt("2026-11-14T10:00:01.000Z", "INVALID_CREDENTIALS", "r1")
    session["outcome"] = {"result": "DENY", "reason": "Request blocked by network zone"}
    org.events = [session, factor]
    out = await diagnose(ex)
    assert cause(out, "invalid_credentials")["count"] == 1
    assert cause(out, "ip_or_threat_block")["count"] == 1


@pytest.mark.anyio
async def test_a_denied_app_is_named_by_the_label_the_event_recorded(
    ex: Executor, org: Org
) -> None:
    # Okta records an app's label in `alternateId` and its type in `displayName`.
    other = "0oa1a5xp2jxQjDQWe698"
    org.events = [
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            targets=[
                {
                    "id": APP,
                    "type": "AppInstance",
                    "alternateId": "Test App [network]",
                    "displayName": "Bookmark App",
                },
                {"id": other, "type": "AppInstance", "displayName": "Bookmark App"},
            ],
        )
    ]
    out = await diagnose(ex)
    apps = {a["id"]: a for a in cause(out, "sign_on_policy_deny")["apps"]}
    assert apps[APP] == {
        "id": APP,
        "name": "Test App [network]",
        "type": "Bookmark App",
        "count": 1,
    }
    # No label recorded: the type is never shown as the name.
    assert apps[other] == {"id": other, "type": "Bookmark App", "count": 1}
    # The labels come from the event: no app is read for them.
    assert not any(p.startswith("/api/v1/apps") for p in org.paths)


@pytest.mark.anyio
async def test_an_unknown_app_label_isn_t_a_name(ex: Executor, org: Org) -> None:
    target = {"id": APP, "type": "AppInstance", "alternateId": "unknown", "displayName": "X"}
    org.events = [event("policy.evaluate_sign_on", "DENY", "x", targets=[target])]
    (app,) = cause(await diagnose(ex), "sign_on_policy_deny")["apps"]
    assert app == {"id": APP, "type": "X", "count": 1}


@pytest.mark.anyio
async def test_an_app_label_from_any_event_names_it(ex: Executor, org: Org) -> None:
    unknown = {"id": APP, "type": "AppInstance", "alternateId": "unknown", "displayName": "X"}
    known = {**unknown, "alternateId": "Salesforce"}
    org.events = [
        catch_all_deny(at="2026-11-14T10:00:02.000Z"),
        catch_all_deny(at="2026-11-14T10:00:01.000Z"),
    ]
    org.events[0]["target"] = [t for t in org.events[0]["target"] if t["type"] != "AppInstance"]
    org.events[0]["target"].append(unknown)
    org.events[1]["target"] = [t for t in org.events[1]["target"] if t["type"] != "AppInstance"]
    org.events[1]["target"].append(known)
    out = await diagnose(ex)
    assert cause(out, "sign_on_policy_deny")["apps"][0]["name"] == "Salesforce"


@pytest.mark.anyio
async def test_an_app_denied_and_not_assigned_is_read_once(ex: Executor, org: Org) -> None:
    org.apps[APP] = {"id": APP, "label": "Salesforce", "status": "ACTIVE"}
    target = {"id": APP, "type": "AppInstance", "displayName": "OpenID Connect Client"}
    org.events = [
        event("app.generic.unauth_app_access_attempt", targets=[target]),
        event("policy.evaluate_sign_on", "DENY", "x", targets=[target]),
    ]
    out = await diagnose(ex)
    assert cause(out, "not_assigned")["apps"][0]["name"] == "Salesforce"
    assert cause(out, "sign_on_policy_deny")["apps"][0]["name"] == "Salesforce"
    assert org.paths.count(f"/api/v1/apps/{APP}") == 1


@pytest.mark.anyio
async def test_an_app_that_no_longer_exists(ex: Executor, org: Org) -> None:
    app = {
        "id": APP,
        "type": "AppInstance",
        "alternateId": "Salesforce",
        "displayName": "OpenID Connect Client",
    }
    org.events = [event("app.generic.unauth_app_access_attempt", targets=[app])]
    out = await diagnose(ex)
    (check,) = [c for c in out["checks"] if c["check"] == "app_assignment"]
    assert check == {
        "check": "app_assignment",
        "app_id": APP,
        "app_name": "Salesforce",
        "pass": False,
        "actual": "the app no longer exists",
    }
    assert [p for p in org.paths if p.startswith("/api/v1/apps")] == [f"/api/v1/apps/{APP}"]


@pytest.mark.anyio
async def test_an_optional_scope_missing_skips_only_that_check(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=frozenset({"okta.users.read", "okta.logs.read"}))
    org.events = [
        event(
            "app.generic.unauth_app_access_attempt",
            reason="not assigned",
            targets=[{"id": APP, "type": "AppInstance"}],
        ),
    ]
    out = await diagnose(ex)
    assert out["skipped"] == [
        {"check": "app_assignment", "reason": "the service app needs okta.apps.read"}
    ]
    assert cause(out, "not_assigned")["apps"] == [{"id": APP, "count": 1}]
    assert not any(p.startswith("/api/v1/apps") for p in org.paths)


@pytest.mark.anyio
async def test_a_failing_follow_up_is_skipped_not_fatal(ex: Executor, org: Org) -> None:
    org.events = [
        event(
            "user.authentication.auth_via_mfa",
            reason="INVALID_CREDENTIALS",
            authenticationContext={"credentialType": "OTP"},
        )
    ]
    org.override = lambda r: (
        httpx2.Response(500, json={}) if r.url.path.endswith("/authenticator-enrollments") else None
    )
    out = await diagnose(ex)
    (skip,) = out["skipped"]
    assert skip["check"] == "authenticator_enrollment"
    assert skip["reason"] == "Okta returned HTTP 500"
    assert cause(out, "mfa_failed")["credential_types"] == {"OTP": 1}


def password_attempt(at: str, session_reason: str, request: str) -> list[dict[str, Any]]:
    """One wrong password as Identity Engine logs it (live check, plan 9.1): an `auth_via_mfa`
    for the password factor, then a `user.session.start`, sharing the sign-in's request ID (every
    retry in one sign-in shares it too). The session event says LOCKED_OUT once locked; the
    factor event still says INVALID_CREDENTIALS."""
    no_credential = {"credentialType": None, "authenticationStep": 0}
    factor = event(
        "user.authentication.auth_via_mfa",
        reason="INVALID_CREDENTIALS",
        at=at,
        targets=[
            {"id": UID, "type": "User", "displayName": "Alice"},
            {
                "id": "pwd1emaKYZTWRYYRRTSK",
                "type": "AuthenticatorEnrollment",
                "displayName": "Password",
                "detailEntry": {"methodTypeUsed": "Password"},
            },
        ],
        authenticationContext=no_credential | {"authenticationProvider": "FACTOR_PROVIDER"},
        debugContext={"debugData": {"authnRequestId": request, "factor": "PASSWORD_AS_FACTOR"}},
    )
    session = event(
        "user.session.start",
        reason=session_reason,
        at=at.replace(".000Z", ".013Z"),
        authenticationContext=no_credential,
        debugContext={"debugData": {"authnRequestId": request}},
    )
    return [session, factor]


@pytest.mark.anyio
async def test_a_wrong_password_counts_once_and_not_as_mfa(ex: Executor, org: Org) -> None:
    lock = event("user.account.lock", "SUCCESS", at="2026-11-14T10:00:03.500Z")
    org.events = [
        # A password-factor failure with no session event of its own still counts.
        *password_attempt("2026-11-14T10:05:00.000Z", "INVALID_CREDENTIALS", "r2")[1:],
        *password_attempt("2026-11-14T10:00:05.000Z", "LOCKED_OUT", "r1"),
        *password_attempt("2026-11-14T10:00:04.000Z", "LOCKED_OUT", "r1"),
        lock,
        *password_attempt("2026-11-14T10:00:03.000Z", "INVALID_CREDENTIALS", "r1"),
        *password_attempt("2026-11-14T10:00:02.000Z", "INVALID_CREDENTIALS", "r1"),
        *password_attempt("2026-11-14T10:00:01.000Z", "INVALID_CREDENTIALS", "r1"),
    ]
    out = await diagnose(ex)
    assert {c["cause"] for c in out["causes"]} == {"locked_out", "invalid_credentials"}
    wrong = cause(out, "invalid_credentials")
    assert wrong["count"] == 4
    assert wrong["event_types"] == {"user.session.start": 3, "user.authentication.auth_via_mfa": 1}
    assert wrong["followed_by_lock"] == 3
    assert cause(out, "locked_out")["count"] == 3
    # No MFA cause, so no enrollment check.
    assert not any(c["check"] == "authenticator_enrollment" for c in out["checks"])


@pytest.mark.anyio
async def test_mfa_failure_names_the_failing_authenticator(ex: Executor, org: Org) -> None:
    org.enrollments = [{"key": "phone_number", "type": "phone", "status": "INACTIVE"}]
    org.events = [
        event(
            "user.authentication.auth_via_mfa",
            reason="VERIFICATION_ERROR",
            authenticationContext={"credentialType": "SMS"},
        )
    ]
    out = await diagnose(ex)
    (check,) = [c for c in out["checks"] if c["check"] == "authenticator_enrollment"]
    assert check["pass"] is False
    assert check["failing_credential_types"] == {"SMS": 1}
    assert "enroll" in check["note"]


@pytest.mark.anyio
async def test_mfa_failures_are_counted_by_authenticator_and_method(ex: Executor, org: Org) -> None:
    # Live 9.1: a FastPass failure has no credentialType, only its enrollment target.
    def verify(method: str, credential: str | None, at: str) -> dict[str, Any]:
        return event(
            "user.authentication.auth_via_mfa",
            reason="INVALID_CREDENTIALS",
            at=at,
            authenticationContext={"credentialType": credential},
            targets=[
                {"id": UID, "type": "User"},
                {
                    "id": "pfd1emaKYZTWRYYRRTSK",
                    "type": "AuthenticatorEnrollment",
                    "alternateId": "unknown",
                    "displayName": "Okta Verify",
                    "detailEntry": {"methodTypeUsed": method},
                },
            ],
        )

    org.events = [
        verify("TOTP", "OTP", "2026-11-14T10:00:03.000Z"),
        verify("FastPass", None, "2026-11-14T10:00:02.000Z"),
        verify("FastPass", None, "2026-11-14T10:00:01.000Z"),
    ]
    two = {"key": "okta_verify", "type": "app", "status": "ACTIVE", "name": "Okta Verify"}
    org.enrollments = [{"id": "e1", **two}, {"id": "e2", **two}]
    out = await diagnose(ex)
    failed_ = cause(out, "mfa_failed")
    assert failed_["authenticators"] == {"Okta Verify FastPass": 2, "Okta Verify TOTP": 1}
    assert failed_["credential_types"] == {"OTP": 1}
    (check,) = [c for c in out["checks"] if c["check"] == "authenticator_enrollment"]
    assert check["enrolled"] == [{**two, "count": 2}]
    assert check["failing_authenticators"] == {"Okta Verify FastPass": 2, "Okta Verify TOTP": 1}


@pytest.mark.anyio
async def test_a_rule_without_a_policy_id_is_named_by_its_policy_kind(
    ex: Executor, org: Org
) -> None:
    rule = {
        "id": "rul1emaKYZTWRYYRRTSK",
        "type": "Rule",
        "alternateId": "User identification policy",
        "displayName": "Catch-all Rule",
        "detailEntry": {"showSignInWithOv": "NEVER"},
    }
    org.events = [
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "Sign-on policy evaluation resulted in DENIED",
            targets=[rule],
        )
    ]
    out = await diagnose(ex)
    (policy,) = cause(out, "sign_on_policy_deny")["policies"]
    assert policy["policy_kind"] == "User identification policy"
    (evaluation,) = out["policy_evaluation"]
    (unresolved,) = evaluation["unresolved"]
    assert "'User identification policy'" in unresolved["reason"]


@pytest.mark.anyio
async def test_a_management_attestation_error_isn_t_an_integrator_error(
    ex: Executor, org: Org
) -> None:
    deny = event(
        "policy.evaluate_sign_on",
        "DENY",
        "Sign-on policy evaluation resulted in DENIED",
        device={
            "os_platform": "OSX",
            "device_integrator": json.dumps(
                {"MANAGEMENT_ATTESTATION": {"errorCode": 100, "error": "Signer Was Not Found"}}
            ),
        },
    )
    org.events = [deny]
    (device,) = cause(await diagnose(ex), "sign_on_policy_deny")["devices"]
    assert "integrator_errors" not in device
    deny["device"]["device_integrator"] = json.dumps(
        {"OSQUERY": {"result": "OSQuery Signal Provider is not supported", "errorCode": -1}}
    )
    (device,) = cause(await diagnose(ex), "sign_on_policy_deny")["devices"]
    assert device["integrator_errors"] == ["OSQUERY"]


@pytest.mark.anyio
async def test_one_device_is_one_row_whatever_changed_between_events(
    ex: Executor, org: Org
) -> None:
    # Found live: the same Mac listed twice, once with an osquery error on one event.
    def deny(at: str, version: str, osquery_error: bool) -> dict[str, Any]:
        device: dict[str, Any] = {"os_platform": "OSX", "os_version": version}
        if osquery_error:
            device["device_integrator"] = json.dumps(
                {"OSQUERY": {"result": "Custom checks disabled", "errorCode": 108}}
            )
        return event(
            "policy.evaluate_sign_on",
            "DENY",
            "Sign-on policy evaluation resulted in DENIED",
            at=at,
            targets=[{"id": "guo1emaKYZTWRYYRRTSK", "type": "UDDevice", "displayName": "mac"}],
            device=device,
        )

    org.events = [
        deny("2026-11-14T10:00:03.000Z", "27.2.1", True),
        deny("2026-11-14T10:00:02.000Z", "27.2.0", False),
        deny("2026-11-14T10:00:01.000Z", "27.2.0", False),
    ]
    (device,) = cause(await diagnose(ex), "sign_on_policy_deny")["devices"]
    assert device == {
        "id": "guo1emaKYZTWRYYRRTSK",
        "name": "mac",
        "os_platform": "OSX",
        "os_version": "27.2.1",  # the newest event's
        "integrator_errors": ["OSQUERY"],
        "count": 3,
        "changed": ["os_version"],
        "integrator_error_events": 1,
    }


@pytest.mark.anyio
async def test_a_device_row_keeps_what_older_events_recorded(ex: Executor, org: Org) -> None:
    target = {"id": "guo1emaKYZTWRYYRRTSK", "type": "UDDevice", "displayName": "mac"}
    org.events = [
        # Out of order on purpose: the newest is decided by `published`.
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            at="2026-11-14T10:00:01.000Z",
            targets=[target],
            device={"os_platform": "OSX", "managed": True},
        ),
        # The newest records no device block: nothing it lacks is "changed".
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            at="2026-11-14T10:00:03.000Z",
            targets=[{**target, "displayName": "Alice's Mac"}],
        ),
        # A target without an ID doesn't hide the device block's ID.
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            at="2026-11-14T10:00:02.000Z",
            targets=[{"type": "UDDevice", "displayName": "mac"}],
            device={"id": "guo1emaKYZTWRYYRRTSK", "os_platform": "OSX"},
        ),
    ]
    (device,) = cause(await diagnose(ex), "sign_on_policy_deny")["devices"]
    assert device == {
        "id": "guo1emaKYZTWRYYRRTSK",
        "name": "Alice's Mac",
        "os_platform": "OSX",
        "managed": True,
        "count": 3,
        "changed": ["name"],
    }


@pytest.mark.anyio
async def test_names_from_different_fields_aren_t_a_rename(ex: Executor, org: Org) -> None:
    did = "guo1emaKYZTWRYYRRTSK"
    org.events = [
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            at="2026-11-14T10:00:02.000Z",
            targets=[{"id": did, "type": "UDDevice", "displayName": "Alice's MacBook Pro"}],
        ),
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            at="2026-11-14T10:00:01.000Z",
            device={"id": did, "name": "Alices-MacBook-Pro", "os_platform": "OSX"},
        ),
    ]
    (device,) = cause(await diagnose(ex), "sign_on_policy_deny")["devices"]
    assert device["name"] == "Alice's MacBook Pro" and "changed" not in device


@pytest.mark.anyio
async def test_a_device_block_name_isn_t_filed_as_the_target_s(ex: Executor, org: Org) -> None:
    did = "guo1emaKYZTWRYYRRTSK"
    org.events = [
        # The first UDDevice target has no displayName: the name is the device block's.
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            at="2026-11-14T10:00:02.000Z",
            targets=[
                {"id": did, "type": "UDDevice"},
                {"id": "guo2emaKYZTWRYYRRTSK", "type": "UDDevice", "displayName": "other"},
            ],
            device={"name": "Alices-MacBook-Pro"},
        ),
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            at="2026-11-14T10:00:01.000Z",
            targets=[{"id": did, "type": "UDDevice", "displayName": "Alice's MacBook Pro"}],
        ),
    ]
    (device,) = cause(await diagnose(ex), "sign_on_policy_deny")["devices"]
    assert "changed" not in device


@pytest.mark.anyio
async def test_devices_without_an_id_keep_their_errors_apart(ex: Executor, org: Org) -> None:
    def errored(provider: str) -> dict[str, Any]:
        integrator = json.dumps({provider: {"result": "x", "errorCode": 1}})
        return event(
            "policy.evaluate_sign_on", "DENY", "x", device={"device_integrator": integrator}
        )

    org.events = [errored("OSQUERY"), errored("CHROME_DTC")]
    devices = cause(await diagnose(ex), "sign_on_policy_deny")["devices"]
    assert sorted(d["integrator_errors"][0] for d in devices) == ["CHROME_DTC", "OSQUERY"]
    assert all(d["count"] == 1 for d in devices)


def test_an_unnamed_integrator_error_sorts_first() -> None:
    order = lf._provider_order(["OSQUERY", "unknown", "CHROME_DTC"])  # pyright: ignore[reportPrivateUsage]
    assert order == ["unknown", "CHROME_DTC", "OSQUERY"]


@pytest.mark.anyio
async def test_devices_without_an_id_are_told_apart_by_their_attributes(
    ex: Executor, org: Org
) -> None:
    org.events = [
        event("policy.evaluate_sign_on", "DENY", "x", device={"os_platform": platform})
        for platform in ("OSX", "WINDOWS", "OSX")
    ]
    devices = cause(await diagnose(ex), "sign_on_policy_deny")["devices"]
    assert devices == [
        {"os_platform": "OSX", "count": 2},
        {"os_platform": "WINDOWS", "count": 1},
    ]


@pytest.mark.anyio
async def test_an_admin_s_failed_action_on_the_user_is_left_out(ex: Executor, org: Org) -> None:
    org.events = [
        event(
            "user.lifecycle.deactivate",
            reason="INSUFFICIENT_PERMISSIONS",
            actor=OTHER,
            targets=[{"id": UID, "type": "User"}],
        ),
    ]
    out = await diagnose(ex)
    assert out["window"]["events_read"] == 1 and out["window"]["events_about_user"] == 0
    assert "causes" not in out


@pytest.mark.anyio
async def test_token_failures_count_but_the_dpop_handshake_does_not(ex: Executor, org: Org) -> None:
    client = "0oa2emaKYZTWRYYRRTSK"
    user = [{"id": UID, "type": "User"}]
    org.events = [
        event("app.oauth2.token.grant", reason="use_dpop_nonce", actor=client, targets=user),
        event("app.oauth2.token.grant", reason="invalid_grant", actor=client, targets=user),
    ]
    for e in org.events:
        e["actor"]["type"] = "PublicClientApp"
    out = await diagnose(ex)
    tokens = cause(out, "oauth_token_error")
    assert tokens["count"] == 1 and tokens["reasons"] == {"invalid_grant": 1}
    assert tokens["clients"] == [{"client_id": client, "count": 1}]


@pytest.mark.anyio
async def test_no_raw_event_and_nothing_secret_in_the_result(ex: Executor, org: Org) -> None:
    org.events = [
        event("policy.evaluate_sign_on", "DENY", "x", targets=[{"id": "r", "type": "Rule"}]),
        event("user.session.start", reason="INVALID_CREDENTIALS"),
        event("something.else", reason="odd"),
    ]
    text = json.dumps(await diagnose(ex))
    for raw in ("raw message", "debugContext", "requestUri", "s3cr3t", "uuid", "alternateId"):
        assert raw not in text


@pytest.mark.anyio
async def test_federated_user_gets_a_provider_note(ex: Executor, org: Org) -> None:
    org.user["credentials"] = {"provider": {"type": "ACTIVE_DIRECTORY"}}
    out = await diagnose(ex)
    (status,) = [c for c in out["checks"] if c["check"] == "user_status"]
    assert status["pass"] is True and "ACTIVE_DIRECTORY" in status["provider_note"]
    assert out["user"]["credentials_provider"] == "ACTIVE_DIRECTORY"


@pytest.mark.anyio
async def test_follow_ups_run_concurrently(ex: Executor, org: Org) -> None:
    # Policy DENY (enrollments) + not assigned (assignment) + locked (blocks): three at once.
    org.user["status"] = "LOCKED_OUT"
    org.events = [
        event("policy.evaluate_sign_on", "DENY", "x"),
        event(
            "app.generic.unauth_app_access_attempt",
            reason="not assigned",
            targets=[{"id": APP, "type": "AppInstance"}],
        ),
    ]
    started: list[str] = []
    gate = anyio.Event()

    async def slow(request: httpx2.Request) -> httpx2.Response:
        if request.url.path in ("/api/v1/users", f"/api/v1/users/{UID}", "/api/v1/logs"):
            return await Org.__call__(org, request)
        started.append(request.url.path)
        if len(started) == 3:
            gate.set()
        with anyio.fail_after(5):
            await gate.wait()  # each waits for the others: only concurrent calls finish
        return await Org.__call__(org, request)

    client = OktaClient(
        new_http_client(httpx2.MockTransport(slow)),
        org_url=ORG,
        tokens=Tokens(),
        dpop=None,
        max_inflight=10,
        rate_limit_max_wait=10,
    )
    ex._client = client  # pyright: ignore[reportPrivateUsage]
    out = await diagnose(ex)
    # The three follow-ups ran at once (the gate opened); the policy lookups come after.
    assert len(started) >= 3
    assert {c["check"] for c in out["checks"]} == {
        "user_status",
        "app_assignment",
        "authenticator_enrollment",
        "sign_in_blocks",
    }


# --- classification --------------------------------------------------------------------


def _e(event_type: str, result: str = "FAILURE", reason: str = "", cred: str = "") -> Any:
    raw = {
        "eventType": event_type,
        "outcome": {"result": result, "reason": reason},
        "authenticationContext": {"credentialType": cred},
    }
    return lf._event(raw)  # pyright: ignore[reportPrivateUsage]


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (
            ("user.session.start", "FAILURE", "INVALID_CREDENTIALS", "PASSWORD"),
            "invalid_credentials",
        ),
        (("user.session.start", "FAILURE", "LOCKED_OUT"), "locked_out"),
        (("user.account.lock", "SUCCESS"), "locked_out"),
        (("user.account.unlock", "SUCCESS"), None),
        (("user.session.start", "FAILURE", "PASSWORD_EXPIRED"), "password_expired"),
        (
            ("policy.evaluate_sign_on", "DENY", "Sign-on policy evaluation resulted in DENY"),
            "sign_on_policy_deny",
        ),
        (("policy.auth_reevaluate.fail", "DENY"), "other_policy_deny"),
        (("user.session.start", "DENY", "Request blocked by network zone"), "ip_or_threat_block"),
        (("user.authentication.auth_via_IDP", "FAILURE"), "idp_failure"),
        (
            ("user.authentication.auth_via_mfa", "FAILURE", "VERIFICATION_ERROR", "OTP"),
            "mfa_failed",
        ),
        (
            ("user.authentication.auth_via_mfa", "FAILURE", "INVALID_CREDENTIALS", "PASSWORD"),
            "invalid_credentials",
        ),
        (("user.authentication.verify", "FAILURE", "INVALID_CREDENTIALS", "OTP"), "mfa_failed"),
        (
            ("user.authentication.verify", "FAILURE", "INVALID_CREDENTIALS", "PASSWORD"),
            "invalid_credentials",
        ),
        (
            ("user.authentication.verify", "FAILURE", "Authenticator method abandoned"),
            "mfa_abandoned",
        ),
        (("app.oauth2.as.token.grant", "FAILURE", "invalid_refresh_token"), "oauth_token_error"),
        (("app.oauth2.token.grant", "FAILURE", "use_dpop_nonce"), None),
        (("system.something", "FAILURE", "odd"), "other"),
    ],
)
def test_cause(args: tuple[str, ...], expected: str | None) -> None:
    assert lf._cause(_e(*args)) == expected  # pyright: ignore[reportPrivateUsage]


def test_every_cause_has_attributes_and_a_rank() -> None:
    assert lf.CAUSES.keys() == lf._ATTRS.keys()  # pyright: ignore[reportPrivateUsage]
    assert len({rank for rank, _ in lf.CAUSES.values()}) == len(lf.CAUSES)


def test_the_registry_pattern_is_the_handler_s(registry: Registry) -> None:
    command = registry.domains["diagnostics"].commands["login-failures"]
    for arg in ("since", "until"):
        assert command.entry.args[arg].pattern == lf.TIMESTAMP


def test_a_helpdesk_principal_sees_only_the_diagnosis(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    from okta_mcp.resources import Resources
    from okta_mcp.tools import Tools

    ex = make(registry, spec, org)
    engine = ex._engine  # pyright: ignore[reportPrivateUsage]
    resources = Resources(registry, engine)
    tools = Tools(
        registry=registry,
        engine=engine,
        executor=ex,
        org_url=ORG,
        max_items=1000,
        guides=resources.guides,
    )
    listed = {t.name: t for t in tools.list_tools(helpdesk())}
    assert set(listed) == {"okta_diagnostics", "okta_help", "okta_status"}
    description = listed["okta_diagnostics"].description or ""
    assert "login-failures <user> [options]" in description
    assert "okta://guide/diagnostics" in description


@pytest.mark.anyio
async def test_until_alone_clamps_the_default_since(ex: Executor, org: Org) -> None:
    # 24 h before `until` would be past retention; the default stops at 90 days.
    await diagnose(ex, args={"user": UID, "until": "2026-08-16T13:00:00Z"})
    assert org.log_query()["since"] == ["2026-08-16T12:00:00.000Z"]
    out = await diagnose(ex, args={"user": UID, "until": "2026-08-01T00:00:00Z"})
    assert "arg 'until' is more than 90 days" in failed(out, Code.INVALID_ARGUMENTS).message


@pytest.mark.anyio
async def test_the_user_s_own_failed_admin_actions_are_left_out(ex: Executor, org: Org) -> None:
    org.events = [
        event("group.user_membership.add", reason="INSUFFICIENT_PERMISSIONS"),
        event("user.session.start", reason="INVALID_CREDENTIALS"),
    ]
    out = await diagnose(ex)
    assert out["window"]["events_about_user"] == 1
    assert [c["cause"] for c in out["causes"]] == ["invalid_credentials"]


@pytest.mark.anyio
async def test_a_bug_in_one_check_costs_only_that_check(
    ex: Executor, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(ctx: Any, uid: str) -> Any:
        async def job() -> dict[str, Any]:
            raise KeyError("boom")

        return job

    monkeypatch.setattr(lf, "_blocks", broken)
    org.user["status"] = "LOCKED_OUT"
    org.events = [event("policy.evaluate_sign_on", "DENY", "x")]
    out = await diagnose(ex)
    follow_ups = [x for x in out["skipped"] if not x["check"].startswith("policy evaluation")]
    assert follow_ups == [{"check": "sign_in_blocks", "reason": INTERNAL}]
    assert [c["check"] for c in out["checks"]] == ["user_status", "authenticator_enrollment"]


@pytest.mark.anyio
async def test_checks_come_in_job_order_whatever_finishes_first(ex: Executor, org: Org) -> None:
    org.user["status"] = "LOCKED_OUT"
    org.events = [
        event("policy.evaluate_sign_on", "DENY", "x"),
        event(
            "app.generic.unauth_app_access_attempt",
            reason="not assigned",
            targets=[{"id": APP, "type": "AppInstance"}],
        ),
    ]
    first = Org.__call__

    async def slow_assignment(self: Org, request: httpx2.Request) -> httpx2.Response:
        if request.url.path.startswith("/api/v1/apps"):
            await anyio.sleep(0.05)  # finishes last
        return await first(self, request)

    Org.__call__ = slow_assignment  # pyright: ignore[reportAttributeAccessIssue]
    try:
        out = await diagnose(ex)
    finally:
        Org.__call__ = first  # pyright: ignore[reportAttributeAccessIssue]
    assert [c["check"] for c in out["checks"]] == [
        "user_status",
        "app_assignment",
        "authenticator_enrollment",
        "sign_in_blocks",
    ]


@pytest.mark.anyio
async def test_many_distinct_rules_are_capped(ex: Executor, org: Org) -> None:
    org.events = [
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            targets=[{"id": f"rul{i:017d}", "type": "Rule", "displayName": "r" * 300}],
        )
        for i in range(50)
    ]
    out = await diagnose(ex)
    policies = cause(out, "sign_on_policy_deny")["policies"]
    assert len(policies) == 10
    assert all(len(p["rule_name"]) == 200 for p in policies)


@pytest.mark.anyio
async def test_a_token_event_never_shows_the_requester_s_ip(ex: Executor, org: Org) -> None:
    user = [{"id": UID, "type": "User"}]
    org.events = [
        event(
            "app.oauth2.token.grant", reason="request blocked by threat", actor=OTHER, targets=user
        ),
    ]
    out = await diagnose(ex)
    tokens = cause(out, "oauth_token_error")
    assert "ips" not in tokens and "clients" not in tokens  # a User actor isn't a client


# --- slice 2: policy evaluation --------------------------------------------------------

POLICY_SCOPES = ALL_SCOPES | {
    "okta.policies.read",
    "okta.networkZones.read",
    "okta.authenticators.read",
}
OFFICE = "nzo1emaKYZTWRYYRRTSK"
VPN = "00g1vpn0000000000000"
STAFF = "00g1staff00000000000"


def access_policy(org: Org) -> None:
    """An app policy: ALLOW from the office for the VPN group with Okta Verify, else DENY."""
    org.policies["rst1emaKYZTWRYYRRTSK"] = {
        "id": "rst1emaKYZTWRYYRRTSK",
        "name": "Salesforce",
        "type": "ACCESS_POLICY",
        "lastUpdated": "2026-11-01T00:00:00.000Z",
    }
    org.rules["rst1emaKYZTWRYYRRTSK"] = [
        {
            "id": "rul1emaKYZTWRYYRRTSK",
            "name": "Office + VPN group",
            "priority": 0,
            "status": "ACTIVE",
            "lastUpdated": "2026-11-14T11:00:00.000Z",  # edited after the denial
            "conditions": {
                "network": {"connection": "ZONE", "include": [OFFICE]},
                "people": {"groups": {"include": [VPN]}},
            },
            "actions": {
                "appSignOn": {
                    "access": "ALLOW",
                    "verificationMethod": {
                        "type": "ASSURANCE",
                        "constraints": [{"possession": {"types": ["app"]}}],
                    },
                }
            },
        },
        {
            "id": "rul9emaKYZTWRYYRRTSK",
            "name": "Catch-all Rule",
            "priority": 1,
            "status": "ACTIVE",
            "system": True,
            "actions": {"appSignOn": {"access": "DENY"}},
        },
    ]
    org.zones = [
        {
            "id": OFFICE,
            "name": "Office",
            "type": "IP",
            "status": "ACTIVE",
            "gateways": [{"type": "CIDR", "value": "10.0.0.0/8"}],
        }
    ]
    org.groups = [STAFF]
    org.authenticators = [{"id": "aut1emaKYZTWRYYRRTSK", "key": "okta_verify", "status": "ACTIVE"}]
    org.methods = {"aut1emaKYZTWRYYRRTSK": [{"type": "push", "status": "ACTIVE"}]}


def catch_all_deny(**extra: Any) -> dict[str, Any]:
    targets = [
        {
            "id": "rul9emaKYZTWRYYRRTSK",
            "type": "Rule",
            "displayName": "Catch-all Rule",
            "detailEntry": {"policyId": "rst1emaKYZTWRYYRRTSK", "policyName": "Salesforce"},
        },
        {
            "id": APP,
            "type": "AppInstance",
            "alternateId": "Salesforce",
            "displayName": "SAML 2.0 Application",
        },
    ]
    return event(
        "policy.evaluate_sign_on",
        "DENY",
        "Sign-on policy evaluation resulted in DENY",
        targets=targets,
        **extra,
    )


@pytest.mark.anyio
async def test_a_catch_all_deny_names_what_the_allow_rule_lacked(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    org.enrollments = [{"id": "e1", "key": "okta_email", "type": "email", "status": "ACTIVE"}]
    org.events = [catch_all_deny()]
    out = await diagnose(ex)
    (evaluation,) = out["policy_evaluation"]
    assert evaluation["rule_ids"] == ["rul9emaKYZTWRYYRRTSK"]
    # Named as the cause names it: the label, and the type apart.
    assert evaluation["app"] == {"id": APP, "name": "Salesforce", "type": "SAML 2.0 Application"}
    assert cause(out, "sign_on_policy_deny")["apps"][0]["name"] == "Salesforce"
    (rule,) = evaluation["rules"]
    assert rule["kind"] == "no_allow_rule_matched"
    assert rule["policy"] == {
        "id": "rst1emaKYZTWRYYRRTSK",
        "name": "Salesforce",
        "type": "ACCESS_POLICY",
    }
    (candidate,) = rule["candidates"]
    assert candidate["rule"]["id"] == "rul1emaKYZTWRYYRRTSK"
    failing = {r["check"]: r for r in candidate["failing"]}
    # Outside the office, not in the VPN group, and no Okta Verify enrolled: all three.
    assert set(failing) == {"network.include", "people.include", "enrolled authenticator"}
    assert failing["network.include"]["required"]["zones"] == ["Office"]
    assert failing["people.include"]["required"]["groups"] == [VPN]
    assert "network.include" in rule["reason"]
    assert out["headline"].endswith(f"Newest denial: {rule['reason']}.")
    assert evaluation["changed_after_event"] == [
        {"type": "rule", "id": "rul1emaKYZTWRYYRRTSK", "last_updated": "2026-11-14T11:00:00.000Z"}
    ]
    assert "skipped" not in out


@pytest.mark.anyio
async def test_groups_are_rewound_to_the_time_of_the_denial(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    org.groups = [STAFF, VPN]  # in the VPN group now ...
    org.membership_events = [
        {
            "published": "2026-11-14T11:00:00.000Z",
            "eventType": "group.user_membership.add",
            "target": [{"type": "UserGroup", "id": VPN}],
        },  # ... but only since after the denial
    ]
    org.events = [catch_all_deny()]
    out = await diagnose(ex)
    (candidate,) = out["policy_evaluation"][0]["rules"][0]["candidates"]
    assert "people.include" in {r["check"] for r in candidate["failing"]}


@pytest.mark.anyio
async def test_without_policy_scopes_the_evaluation_is_skipped_not_fatal(
    ex: Executor, org: Org
) -> None:
    access_policy(org)
    org.events = [catch_all_deny()]
    out = await diagnose(ex)
    (evaluation,) = out["policy_evaluation"]
    assert evaluation["unresolved"][0]["reason"] == "the service app needs okta.policies.read"
    reasons = {s["check"]: s["reason"] for s in out["skipped"]}
    assert reasons["policy evaluation: policy"] == "the service app needs okta.policies.read"
    assert reasons["policy evaluation: network zones"] == (
        "the service app needs okta.networkZones.read"
    )
    assert cause(out, "sign_on_policy_deny")["count"] == 1
    assert not any(p.startswith(("/api/v1/policies", "/api/v1/zones")) for p in org.paths)


@pytest.mark.anyio
async def test_a_rule_without_its_policy_is_found_by_scanning(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    org.policies["00p1emaKYZTWRYYRRTSK"] = {
        "id": "00p1emaKYZTWRYYRRTSK",
        "name": "Default Policy",
        "type": "OKTA_SIGN_ON",
    }
    org.rules["00p1emaKYZTWRYYRRTSK"] = [
        {
            "id": "0pr1emaKYZTWRYYRRTSK",
            "name": "Block abroad",
            "priority": 1,
            "status": "ACTIVE",
            "actions": {"signon": {"access": "DENY"}},
            "conditions": {"network": {"connection": "ZONE", "include": [OFFICE]}},
        },
    ]
    org.zones = [
        {
            "id": OFFICE,
            "name": "Abroad",
            "type": "IP",
            "gateways": [{"type": "CIDR", "value": "203.0.113.0/24"}],
        }
    ]
    org.events = [
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            targets=[
                {
                    "id": "0pr1emaKYZTWRYYRRTSK",
                    "type": "Rule",
                    "displayName": "Block abroad",
                    "detailEntry": {"policyName": "Default Policy"},
                },
            ],
        )
    ]
    out = await diagnose(ex)
    (rule,) = out["policy_evaluation"][0]["rules"]
    assert rule["kind"] == "explicit_deny_rule"
    assert rule["policy"]["type"] == "OKTA_SIGN_ON"
    assert rule["passed"] == 1  # the IP is in the rule's zone: the DENY rule matched


@pytest.mark.anyio
async def test_an_id_from_the_event_that_isn_t_one_never_reaches_a_path(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    org.events = [
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            targets=[
                {"id": "rul1", "type": "Rule", "detailEntry": {"policyId": "../../users/me"}},
                {"id": "rul2", "type": "Rule", "detailEntry": {"policyId": "simulate"}},
            ],
        )
    ]
    out = await diagnose(ex)
    unresolved = out["policy_evaluation"][0]["unresolved"]
    assert len(unresolved) == 2
    assert not any("users/me" in p or p.endswith("/simulate") for p in org.paths)


@pytest.mark.anyio
async def test_verify_events_match_only_the_same_sign_in(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    org.events = [catch_all_deny(transaction={"id": "tx1"})]
    org.verify_events = [
        event("user.authentication.verify", "SUCCESS", transaction={"id": "tx-other"}),
        event("user.authentication.verify", "SUCCESS", transaction={"id": "tx1"}),
    ]
    out = await diagnose(ex)
    assert out["policy_evaluation"][0]["verify_events_matched_by"] == "transaction.id"
    query = parse_qs(
        next(r for r in org.requests if "verify" in r.url.query.decode()).url.query.decode()
    )
    assert query["since"] == ["2026-11-14T09:30:00.000Z"]
    assert query["until"] == ["2026-11-14T10:00:01.000Z"]


@pytest.mark.anyio
async def test_the_password_policy_for_a_lockout(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    org.user["status"] = "LOCKED_OUT"
    org.groups = [STAFF]
    org.policies["00p2emaKYZTWRYYRRTSK"] = {
        "id": "00p2emaKYZTWRYYRRTSK",
        "name": "Staff passwords",
        "type": "PASSWORD",
        "status": "ACTIVE",
        "priority": 1,
        "conditions": {
            "people": {"groups": {"include": [STAFF]}},
            "authProvider": {"provider": "OKTA"},
        },
        "settings": {"password": {"lockout": {"maxAttempts": 3, "autoUnlockMinutes": 30}}},
    }
    target = [{"id": UID, "type": "User"}]
    org.events = [
        event("user.account.lock", "SUCCESS", actor="system", targets=target),
        *[event("user.session.start", reason="INVALID_CREDENTIALS") for _ in range(3)],
    ]
    out = await diagnose(ex)
    password = out["password_policy"]
    assert password["policy"]["name"] == "Staff passwords"
    assert [r["check"] for r in password["failing"]] == ["password.lockout.maxAttempts"]
    assert "30 minutes" in password["undecided"][0]["note"]
    assert "policy_evaluation" not in out  # no DENY, so no rules to evaluate


@pytest.mark.anyio
async def test_a_small_budget_trims_detail_instead_of_failing(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    access_policy(org)
    org.rules["rst1emaKYZTWRYYRRTSK"] = [
        {
            **org.rules["rst1emaKYZTWRYYRRTSK"][0],
            "id": f"rul{i}emaKYZTWRYYRRTSK",
            "priority": i,
            "name": "r" * 150,
        }
        for i in range(5)
    ] + [{**org.rules["rst1emaKYZTWRYYRRTSK"][1], "priority": 9}]
    org.events = [catch_all_deny()]
    small = make(registry, spec, org, scopes=POLICY_SCOPES)
    small._max_bytes = 6000  # pyright: ignore[reportPrivateUsage]
    out = await diagnose(small)
    assert out["trimmed"] is True
    (rule,) = out["policy_evaluation"][0]["rules"]
    assert len(rule["candidates"]) == 1 and rule["candidates_total"] == 5


# --- slice 2 code review regressions --------------------------------------------------


@pytest.mark.anyio
async def test_a_failed_policy_read_with_a_scanned_rule_does_not_crash(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    pid = "00p1emaKYZTWRYYRRTSK"
    org.policies[pid] = {"id": pid, "name": "Default Policy", "type": "OKTA_SIGN_ON"}
    org.rules[pid] = [
        {
            "id": "0pr1emaKYZTWRYYRRTSK",
            "priority": 1,
            "status": "ACTIVE",
            "actions": {"signon": {"access": "DENY"}},
        }
    ]
    org.override = lambda r: (
        httpx2.Response(500, json={}) if r.url.path == f"/api/v1/policies/{pid}" else None
    )
    org.events = [
        event(
            "policy.evaluate_sign_on",
            "DENY",
            "x",
            targets=[
                {"id": "rul1", "type": "Rule", "detailEntry": {"policyId": pid}},
                {
                    "id": "0pr1emaKYZTWRYYRRTSK",
                    "type": "Rule",
                    "detailEntry": {"policyName": "Default Policy"},
                },
            ],
        )
    ]
    out = await diagnose(ex)
    (evaluation,) = out["policy_evaluation"]
    # The listed policy stands in for the failed read: the scanned rule is diagnosed.
    assert [r["rule"]["id"] for r in evaluation["rules"]] == ["0pr1emaKYZTWRYYRRTSK"]


@pytest.mark.anyio
async def test_cut_membership_changes_make_a_group_miss_undecided(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    org.membership_events = [
        {
            "published": "2026-11-14T11:00:00.000Z",
            "eventType": "group.user_membership.add",
            "target": [{"type": "UserGroup", "id": f"00g{i:017d}"}],
        }
        for i in range(250)
    ]
    org.events = [catch_all_deny()]
    out = await diagnose(ex)
    evaluation = out["policy_evaluation"][0]
    assert "more group membership changes" in evaluation["groups_note"]
    (candidate,) = evaluation["rules"][0]["candidates"]
    assert "people.include" in {r["check"] for r in candidate.get("undecided", [])}


@pytest.mark.anyio
async def test_one_verify_query_serves_every_denial(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    other = catch_all_deny(at="2026-11-14T08:00:00.000Z")
    other["target"][1]["id"] = "0oa2emaKYZTWRYYRRTSK"  # another app: another denial group
    org.events = [catch_all_deny(), other]
    out = await diagnose(ex)
    assert len(out["policy_evaluation"]) == 2
    verify = [r for r in org.requests if "user.authentication.verify" in r.url.query.decode()]
    assert len(verify) == 1
    query = parse_qs(verify[0].url.query.decode())
    assert query["since"] == ["2026-11-14T07:30:00.000Z"]


@pytest.mark.anyio
async def test_the_headline_never_borrows_an_older_denial_s_reason(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    older = catch_all_deny(at="2026-11-14T08:00:00.000Z")
    newest = event(
        "policy.evaluate_sign_on",
        "DENY",
        "x",
        targets=[
            {
                "id": "rulXemaKYZTWRYYRRTSK",
                "type": "Rule",
                "detailEntry": {"policyId": "rst1emaKYZTWRYYRRTSK"},
            },  # not in the policy now
        ],
    )
    org.events = [newest, older]
    out = await diagnose(ex)
    assert out["policy_evaluation"][1]["rules"][0].get("reason")
    assert "Newest denial" not in out["headline"]


@pytest.mark.anyio
async def test_wave_one_runs_alongside_the_follow_ups(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    access_policy(org)
    org.events = [catch_all_deny()]
    seen_policy = anyio.Event()
    first = Org.__call__

    async def gated(self: Org, request: httpx2.Request) -> httpx2.Response:
        if request.url.path.startswith("/api/v1/policies"):
            seen_policy.set()
        if request.url.path.endswith("/authenticator-enrollments"):
            with anyio.fail_after(5):
                await seen_policy.wait()  # sequential waves would never get here in time
        return await first(self, request)

    Org.__call__ = gated  # pyright: ignore[reportAttributeAccessIssue]
    try:
        out = await diagnose(make(registry, spec, org, scopes=POLICY_SCOPES))
    finally:
        Org.__call__ = first  # pyright: ignore[reportAttributeAccessIssue]
    assert out["policy_evaluation"][0]["rules"][0]["kind"] == "no_allow_rule_matched"


@pytest.mark.anyio
@pytest.mark.parametrize("max_bytes", [1500, 3000, 6000])
async def test_any_budget_gets_an_answer(
    registry: Registry, spec: SpecIndex, org: Org, max_bytes: int
) -> None:
    access_policy(org)
    org.user["status"] = "LOCKED_OUT"
    org.rules["rst1emaKYZTWRYYRRTSK"] = [
        {
            **org.rules["rst1emaKYZTWRYYRRTSK"][0],
            "id": f"rul{i}emaKYZTWRYYRRTSK",
            "priority": i,
            "name": "r" * 150,
        }
        for i in range(5)
    ] + [{**org.rules["rst1emaKYZTWRYYRRTSK"][1], "priority": 9}]
    org.events = [
        catch_all_deny(),
        *[
            event(
                "user.session.start",
                reason="INVALID_CREDENTIALS",
                at=f"2026-11-14T09:{i:02d}:00.000Z",
            )
            for i in range(20)
        ],
    ]
    small = make(registry, spec, org, scopes=POLICY_SCOPES)
    small._max_bytes = max_bytes  # pyright: ignore[reportPrivateUsage]
    out = await small.execute(Call(helpdesk(), "diagnostics", "login-failures", args={"user": UID}))
    assert isinstance(out, Success), out
    assert json.loads(out.text)["item"]["headline"]


# --- slice 3: device assurance and advanced posture checks ----------------------------

DEVICE_SCOPES = POLICY_SCOPES | {"okta.deviceAssurance.read", "okta.devicePostureChecks.read"}
ASSURANCE = "dae1emaKYZTWRYYRRTSK"


def device_policy(org: Org, *, posture: bool) -> None:
    """The app policy's ALLOW rule needs a compliant Mac, with a firewall posture check."""
    access_policy(org)
    allow = org.rules["rst1emaKYZTWRYYRRTSK"][0]
    allow["conditions"] = {"device": {"registered": True, "assurance": {"include": [ASSURANCE]}}}
    allow["actions"]["appSignOn"].pop("verificationMethod")
    org.assurance[ASSURANCE] = {
        "id": ASSURANCE,
        "name": "Mac baseline",
        "platform": "MACOS",
        "osVersion": {"minimum": "15.0"},
        **(
            {"devicePostureChecks": {"include": [{"variableName": "macOSFirewall", "value": "1"}]}}
            if posture
            else {}
        ),
    }
    org.posture_checks = [
        {
            "id": "dch1emaKYZTWRYYRRTSK",
            "variableName": "macOSFirewall",
            "name": "Firewall on",
            "type": "CUSTOM",
            "query": "SELECT 1;",
            "remediationSettings": {"message": {"customText": "Turn on the firewall"}},
        }
    ]


def mac_deny() -> dict[str, Any]:
    return catch_all_deny(
        device={
            "os_platform": "OSX",
            "os_version": "14.6",
            "registered": True,
            "managed": True,
            "macOSFirewall": "0",
        }
    )


@pytest.mark.anyio
async def test_a_device_failing_assurance_and_a_posture_check(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=DEVICE_SCOPES)
    device_policy(org, posture=True)
    org.events = [mac_deny()]
    out = await diagnose(ex)
    (candidate,) = out["policy_evaluation"][0]["rules"][0]["candidates"]
    failing = {r["check"]: r for r in candidate["failing"]}
    assert set(failing) == {
        "assurance 'Mac baseline': osVersion.minimum",
        "assurance 'Mac baseline': posture check macOSFirewall",
    }
    posture = failing["assurance 'Mac baseline': posture check macOSFirewall"]
    assert posture["required"]["remediation"] == "Turn on the firewall"
    assert posture["actual"] == "0"
    assert candidate["passed"] == 1  # device.registered
    assert org.paths.count(f"/api/v1/device-assurances/{ASSURANCE}") == 1
    assert "/api/v1/device-posture-checks" in org.paths
    assert "skipped" not in out


@pytest.mark.anyio
async def test_no_posture_checks_in_use_means_no_posture_calls_or_scope(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    # The org doesn't use advanced posture checks, and the service app lacks their scope.
    scopes = POLICY_SCOPES | {"okta.deviceAssurance.read"}
    ex = make(registry, spec, org, scopes=scopes)
    device_policy(org, posture=False)
    org.events = [mac_deny()]
    out = await diagnose(ex)
    assert not any(p.startswith("/api/v1/device-posture-checks") for p in org.paths)
    assert "skipped" not in out
    (candidate,) = out["policy_evaluation"][0]["rules"][0]["candidates"]
    assert [r["check"] for r in candidate["failing"]] == [
        "assurance 'Mac baseline': osVersion.minimum"
    ]


@pytest.mark.anyio
async def test_posture_checks_without_their_scope_still_evaluate(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES | {"okta.deviceAssurance.read"})
    device_policy(org, posture=True)
    org.events = [mac_deny()]
    out = await diagnose(ex)
    assert {
        "check": "policy evaluation: device posture checks",
        "reason": "the service app needs okta.devicePostureChecks.read",
    } in out["skipped"]
    (candidate,) = out["policy_evaluation"][0]["rules"][0]["candidates"]
    posture = next(r for r in candidate["failing"] if "posture check" in r["check"])
    assert posture["actual"] == "0" and "remediation" not in posture["required"]


@pytest.mark.anyio
async def test_without_the_assurance_scope_the_assurance_check_is_undecided(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    device_policy(org, posture=True)
    org.events = [mac_deny()]
    out = await diagnose(ex)
    (candidate,) = out["policy_evaluation"][0]["rules"][0]["candidates"]
    assert candidate["status"] == "undetermined"
    assert candidate["undecided"][0]["note"] == "the service app needs okta.deviceAssurance.read"
    assert not any(p.startswith("/api/v1/device") for p in org.paths)


@pytest.mark.anyio
async def test_an_assurance_id_that_isn_t_one_is_never_sent(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=DEVICE_SCOPES)
    device_policy(org, posture=False)
    allow = org.rules["rst1emaKYZTWRYYRRTSK"][0]
    allow["conditions"]["device"]["assurance"]["include"] = ["../users/me"]
    org.events = [mac_deny()]
    await diagnose(ex)
    assert not any(p.startswith("/api/v1/device-assurances") for p in org.paths)


@pytest.mark.anyio
async def test_assurance_of_a_rule_found_by_scanning_is_read(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=DEVICE_SCOPES)
    device_policy(org, posture=False)
    pid = "00p1emaKYZTWRYYRRTSK"
    org.policies[pid] = {"id": pid, "name": "Default Policy", "type": "OKTA_SIGN_ON"}
    org.rules[pid] = [
        {
            "id": "0pr1emaKYZTWRYYRRTSK",
            "priority": 1,
            "status": "ACTIVE",
            "actions": {"signon": {"access": "DENY"}},
            "conditions": {"device": {"assurance": {"include": [ASSURANCE]}}},
        }
    ]
    deny = mac_deny()
    deny["target"] = [
        {
            "id": "0pr1emaKYZTWRYYRRTSK",
            "type": "Rule",
            "detailEntry": {"policyName": "Default Policy"},
        }
    ]
    org.events = [deny]
    out = await diagnose(ex)
    (rule,) = out["policy_evaluation"][0]["rules"]
    assert any("osVersion.minimum" in r["check"] for r in rule["failing"])
    assert f"/api/v1/device-assurances/{ASSURANCE}" in org.paths


def test_policy_evaluation_app_ref_drops_an_unknown_label() -> None:
    from okta_mcp.handlers.policy_fetch import app_ref

    assert app_ref({"id": APP, "alternateId": "unknown", "displayName": "Bookmark App"}) == {
        "id": APP,
        "type": "Bookmark App",
    }
    assert app_ref({"id": APP, "alternateId": "Salesforce", "displayName": "SAML"}) == {
        "id": APP,
        "name": "Salesforce",
        "type": "SAML",
    }


def test_a_denial_group_takes_the_app_label_from_an_older_event() -> None:
    from okta_mcp.handlers.policy_fetch import app_ref, denial_groups

    rule = {"id": "rul1", "type": "Rule"}
    app = {"id": APP, "type": "AppInstance", "displayName": "SAML"}
    newest = {"target": [rule, {**app, "alternateId": "unknown"}]}
    older = {"target": [rule, {**app, "alternateId": "Salesforce"}]}
    newest["target"][1]["displayName"] = "OpenID Connect Client"
    (group,) = denial_groups([newest, older])
    assert group.app is not None
    # The label from the older event; the type stays the evaluated (newest) event's.
    assert app_ref(group.app) == {"id": APP, "name": "Salesforce", "type": "OpenID Connect Client"}
    assert group.event is newest


@pytest.mark.anyio
async def test_an_idp_named_unknown_keeps_its_name(ex: Executor, org: Org) -> None:
    # "unknown" is dropped only as an app label Okta didn't record (code review).
    idp = {"id": "0oa1idp0000000000000", "type": "IdentityProvider", "displayName": "unknown"}
    org.events = [event("user.authentication.auth_via_IDP", reason="x", targets=[idp])]
    out = await diagnose(ex)
    rows = [r for c in out.get("causes", []) for r in c.get("idps", [])]
    assert rows and rows[0]["name"] == "unknown"


@pytest.mark.parametrize("login", ['al"ice', "al\\ice@example.com", "al ice"])
def test_an_unquotable_value_never_reaches_the_filter(login: str) -> None:
    since = datetime(2026, 11, 13, tzinfo=UTC)
    with pytest.raises(RuntimeError):
        lf._unknown_params(login, since, None)  # pyright: ignore[reportPrivateUsage]


@pytest.mark.anyio
async def test_both_log_reads_run_together(ex: Executor, org: Org) -> None:
    # The shortname read costs no extra round trip: each log read waits for the other.
    started: list[str] = []
    gate = anyio.Event()

    async def slow(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/api/v1/logs":
            started.append(request.url.path)
            if len(started) == 2:
                gate.set()
            with anyio.fail_after(5):
                await gate.wait()
        return await Org.__call__(org, request)

    ex._client = OktaClient(  # pyright: ignore[reportPrivateUsage]
        new_http_client(httpx2.MockTransport(slow)),
        org_url=ORG,
        tokens=Tokens(),
        dpop=None,
        max_inflight=10,
        rate_limit_max_wait=10,
    )
    out = await diagnose(ex)
    assert "user" in out and len(started) == 2


@pytest.mark.anyio
async def test_a_bare_app_target_names_no_app(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    org.enrollments = [{"id": "e1", "key": "okta_email", "type": "email", "status": "ACTIVE"}]
    deny = catch_all_deny()
    deny["target"] = [t for t in deny["target"] if t["type"] != "AppInstance"]
    deny["target"].append({"type": "AppInstance"})
    org.events = [deny]
    out = await diagnose(ex)
    # Nothing to name the app by: no empty `app` object (output pruning drops it).
    assert all("app" not in e for e in out.get("policy_evaluation", []))


@pytest.mark.anyio
@pytest.mark.parametrize(("status", "code"), [(429, Code.RATE_LIMITED), (500, Code.UPSTREAM_ERROR)])
async def test_a_failed_user_log_read_keeps_its_error(
    ex: Executor, org: Org, status: int, code: Code
) -> None:
    # The two reads run in a task group; its ExceptionGroup must not hide the error's kind.
    org.override = lambda r: (
        httpx2.Response(status, json={})
        if r.url.path == "/api/v1/logs" and "unknown" not in r.url.params["filter"]
        else None
    )
    out = await diagnose(ex)
    failed(out, code)


def _verify_at(minutes_before_ten: int) -> dict[str, Any]:
    at = datetime(2026, 11, 14, 10, 0, tzinfo=UTC) - timedelta(minutes=minutes_before_ten)
    return {"published": at.isoformat().replace("+00:00", "Z")}


def test_a_cut_verify_read_covers_only_windows_after_its_oldest_event() -> None:
    from okta_mcp.handlers import policy_eval as pe
    from okta_mcp.handlers.policy_fetch import _window

    read = [_verify_at(m) for m in range(50)]  # 10:00 back to 09:11, newest first
    newest = datetime(2026, 11, 14, 10, 0, tzinfo=UTC)
    older = datetime(2026, 11, 14, 8, 0, tzinfo=UTC)
    assert len(_window(read, newest, cut=True)) == 31
    missing = _window(read, older, cut=True)
    assert isinstance(missing, pe.Missing) and "more verify events" in missing.reason
    assert _window(read, older, cut=False) == []
    assert isinstance(_window([], newest, cut=True), pe.Missing)


@pytest.mark.anyio
async def test_older_denials_past_the_verify_cap_say_so(
    registry: Registry, spec: SpecIndex, org: Org, monkeypatch: pytest.MonkeyPatch
) -> None:
    from okta_mcp.handlers import policy_fetch

    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    other = catch_all_deny(at="2026-11-14T08:00:00.000Z")
    other["target"][1]["id"] = "0oa2emaKYZTWRYYRRTSK"
    org.events = [catch_all_deny(), other]
    cap = policy_fetch._VERIFY_EVENTS
    org.verify_events = [
        event("user.authentication.verify", "SUCCESS", at=_verify_at(m)["published"])
        for m in range(cap + 5)
    ]
    seen: list[Any] = []
    real = policy_fetch._match_verify

    def spy(e: Any, found: Any) -> Any:
        seen.append(found)
        return real(e, found)

    monkeypatch.setattr(policy_fetch, "_match_verify", spy)
    await diagnose(ex)
    newest, older = seen
    assert isinstance(newest, list)
    assert "more verify events" in older.reason


@pytest.mark.parametrize("operation", ["getPolicy", "listUserBlocks"])
@pytest.mark.anyio
async def test_a_contract_bug_in_a_best_effort_lookup_fails_the_call(
    registry: Registry, spec: SpecIndex, org: Org, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    # Design §5.6: an operation the command doesn't declare is a bug, never a skipped row.
    from okta_mcp.exec.composite import Context

    real = Context._declared

    def declared(self: Context, operation_id: str) -> Any:
        if operation_id == operation:
            raise RuntimeError(f"{operation_id} is not in the command's uses")
        return real(self, operation_id)

    monkeypatch.setattr(Context, "_declared", declared)
    ex = make(registry, spec, org, scopes=POLICY_SCOPES)
    access_policy(org)
    org.user["status"] = "LOCKED_OUT"
    org.events = [catch_all_deny()]
    failed(await diagnose(ex), Code.INTERNAL_ERROR)


# --- slow lookups (plan 9.3) -----------------------------------------------------------

SLOW_TIMEOUT = 3.0
"""1 s of it is the headroom, so a hung lookup of the first wave is given up after 1 s and
leaves a later wave 0.5 s, ample for a mocked org."""
OUT = OUT_OF_TIME
POLICY = "rst1emaKYZTWRYYRRTSK"
SIGN_ON = "00p1emaKYZTWRYYRRTSK"


def path_is(path: str, text: str = "") -> Callable[[httpx2.Request], bool]:
    return lambda r: (
        unquote(r.url.path) == f"/api/v1{path}" and text in unquote_plus(r.url.query.decode())
    )


def everything(org: Org) -> None:
    """A denial by a device policy, an unassigned app, a lockout and a failed MFA check: every
    stage has something to read."""
    device_policy(org, posture=True)
    org.assigned = {APP}
    org.apps = {APP: {"id": APP, "label": "Salesforce", "status": "ACTIVE"}}
    org.events = [
        mac_deny(),
        event(
            "app.generic.unauth_app_access_attempt",
            reason="not assigned",
            targets=[{"id": APP, "type": "AppInstance"}],
        ),
        event("user.account.lock", reason="LOCKED_OUT"),
    ]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("slow", "check"),
    [
        (path_is("/logs", 'actor.id eq "unknown"'), "ambiguous_shortname"),
        (path_is(f"/apps/{APP}/users/{UID}"), "app_assignment"),
        (path_is(f"/users/{UID}/authenticator-enrollments"), "authenticator_enrollment"),
        (path_is(f"/users/{UID}/blocks"), "sign_in_blocks"),
        (path_is(f"/policies/{POLICY}"), "policy evaluation: policy"),
        (path_is(f"/policies/{POLICY}/rules"), "policy evaluation: policy rules"),
        (path_is("/policies", "type=PASSWORD"), "policy evaluation: PASSWORD policies"),
        (path_is("/zones"), "policy evaluation: network zones"),
        (path_is(f"/users/{UID}/groups"), "policy evaluation: user groups"),
        (path_is("/logs", "group.user_membership"), "policy evaluation: group membership changes"),
        (path_is("/logs", "user.authentication.verify"), "policy evaluation: verify events"),
        (path_is("/authenticators"), "policy evaluation: authenticators"),
        (
            path_is("/authenticators/aut1emaKYZTWRYYRRTSK/methods"),
            "policy evaluation: authenticator methods",
        ),
        (path_is(f"/device-assurances/{ASSURANCE}"), "policy evaluation: device assurance"),
        (path_is("/device-posture-checks"), "policy evaluation: device posture checks"),
    ],
    ids=lambda v: v.replace(" ", "-") if isinstance(v, str) else "",
)
async def test_a_slow_lookup_is_skipped_and_the_answer_stands(
    registry: Registry,
    spec: SpecIndex,
    org: Org,
    slow: Callable[[httpx2.Request], bool],
    check: str,
) -> None:
    everything(org)
    whole = await diagnose(make(registry, spec, org, scopes=DEVICE_SCOPES))
    assert "skipped" not in whole
    org.slow = slow
    ex = make(registry, spec, org, scopes=DEVICE_SCOPES, call_timeout=SLOW_TIMEOUT)
    out = await diagnose(ex)
    # The lookup alone is lost: a hung first wave leaves the later ones time.
    assert out["skipped"] == [{"check": check, "reason": OUT}]
    assert out["causes"] == whole["causes"]
    assert out["headline"].startswith(whole["headline"].partition(" Newest denial")[0])
    # It never adds a pass: no check passes that didn't, no candidate has more passes.
    passed = {c["check"] for c in whole["checks"] if c.get("pass")}
    assert {c["check"] for c in out["checks"] if c.get("pass")} <= passed
    for rule in out["policy_evaluation"][0].get("rules", ()):
        (before,) = whole["policy_evaluation"][0]["rules"]
        assert rule.get("kind") in (before["kind"], "undetermined")
        for candidate in rule.get("candidates", ()):
            assert candidate["passed"] <= before["candidates"][0]["passed"]


@pytest.mark.anyio
async def test_a_slow_app_read_leaves_the_assignment_undecided(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    everything(org)
    org.slow = path_is(f"/apps/{APP}")
    ex = make(registry, spec, org, scopes=DEVICE_SCOPES, call_timeout=SLOW_TIMEOUT)
    out = await diagnose(ex)
    (check,) = [c for c in out["checks"] if c["check"] == "app_assignment"]
    assert check["actual"] == "assigned now" and "pass" not in check
    assert "may be inactive" in check["note"]
    assert out["skipped"] == [{"check": "app_status", "app_id": APP, "reason": OUT}]


@pytest.mark.anyio
@pytest.mark.parametrize("slow", ["list", "rules"])
async def test_a_slow_scan_is_not_a_rule_that_isn_t_there(
    registry: Registry, spec: SpecIndex, org: Org, slow: str
) -> None:
    org.policies[SIGN_ON] = {"id": SIGN_ON, "name": "Default Policy", "type": "OKTA_SIGN_ON"}
    target = {"id": "0pr1emaKYZTWRYYRRTSK", "type": "Rule", "displayName": "Block abroad"}
    org.events = [event("policy.evaluate_sign_on", "DENY", "x", targets=[target])]
    org.slow = (
        path_is("/policies", "type=OKTA_SIGN_ON")
        if slow == "list"
        else path_is(f"/policies/{SIGN_ON}/rules")
    )
    ex = make(registry, spec, org, scopes=POLICY_SCOPES, call_timeout=SLOW_TIMEOUT)
    out = await diagnose(ex)
    (unresolved,) = out["policy_evaluation"][0]["unresolved"]
    assert OUT in unresolved["reason"] and "not found" not in unresolved["reason"]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "slow",
    [path_is(f"/users/{UID}"), path_is("/logs", f'actor.id eq "{UID}" or')],
    ids=["user", "events"],
)
async def test_a_slow_required_read_is_a_timeout(
    registry: Registry, spec: SpecIndex, org: Org, slow: Callable[[httpx2.Request], bool]
) -> None:
    org.slow = slow
    failed(await diagnose(make(registry, spec, org, call_timeout=2)), Code.TIMEOUT)


@pytest.mark.anyio
async def test_a_failed_event_read_doesn_t_wait_for_the_shortname(ex: Executor, org: Org) -> None:
    org.slow = path_is("/logs", 'actor.id eq "unknown"')
    org.override = lambda r: (
        httpx2.Response(403, json={}) if path_is("/logs", f'"{UID}"')(r) else None
    )
    with anyio.fail_after(5):
        failed(await diagnose(ex), Code.UPSTREAM_ERROR)


@pytest.mark.anyio
async def test_an_unread_shortname_is_not_no_failures(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    org.slow = path_is("/logs", 'actor.id eq "unknown"')
    out = await diagnose(make(registry, spec, org, call_timeout=SLOW_TIMEOUT))
    assert "couldn't be read" in out["headline"]


@pytest.mark.anyio
async def test_a_cut_read_is_not_no_failures(ex: Executor, org: Org) -> None:
    # The newest events are an admin's failed actions on the account: none is a sign-in.
    target = {"id": UID, "type": "User"}
    row = event("user.lifecycle.suspend", actor=OTHER, targets=[target])
    org.events = [row] * (lf.MAX_EVENTS + 1)
    out = await diagnose(ex)
    assert out["window"]["truncated"] is True
    assert out["headline"].startswith(f"No failed sign-ins among the newest {lf.MAX_EVENTS}")


@pytest.mark.anyio
async def test_the_last_wave_gets_all_the_time(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    # No denial: nothing follows the password policy, so 1.3 s of the 2 s left isn't too slow.
    org.events = [event("user.session.start", reason="INVALID_CREDENTIALS")]
    org.delay = (path_is("/policies", "type=PASSWORD"), 1.3)
    ex = make(registry, spec, org, scopes=POLICY_SCOPES, call_timeout=SLOW_TIMEOUT)
    assert "skipped" not in await diagnose(ex)


@pytest.mark.anyio
async def test_many_skips_still_fit_the_smallest_size(
    registry: Registry, spec: SpecIndex, org: Org
) -> None:
    everything(org)
    org.events.append(event("user.session.start", reason="INVALID_CREDENTIALS"))
    org.events.append(event("user.authentication.auth_via_mfa", reason="INVALID_CREDENTIALS"))
    ex = make(registry, spec, org, scopes=frozenset({"okta.users.read", "okta.logs.read"}))
    ex._max_bytes = 1024  # pyright: ignore[reportPrivateUsage]
    out = await diagnose(ex)
    assert out["headline"] and out["trimmed"] is True
    assert out.get("skipped") or out["skipped_count"] > 5
