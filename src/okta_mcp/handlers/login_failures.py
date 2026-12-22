"""`diagnostics login-failures`: triage one user's recent sign-in failures (plan 9.1, slice 1).

Order of work, so the cheap answer comes first and later calls are only made when a cause needs
them:

1. The user (`getUser`, through the resolver's rules) and their state: a locked, suspended or
   deprovisioned account explains every failure by itself.
2. One System Log query for the user's FAILURE and DENY events and account lock/unlock events in
   the window, newest first, capped at `MAX_EVENTS`.
3. Each event gets a cause (`_cause`); events are grouped by cause, and each group carries only
   the attributes that matter for that cause (`_ATTRS`): an IP summary for a wrong password, the
   app for a missing assignment, policy and rule IDs, device and risk signals for a policy DENY.
   No raw event leaves the server.
4. Follow-up checks, in parallel and only for the causes found: app assignment now, enrolled
   authenticators, unknown-device sign-in blocks. Each runs only if the service app holds its
   scopes; otherwise it is listed under `skipped`, and the rest of the result stands. The same
   goes for one that is too slow: each wave of optional lookups gets a share of the time left
   (`WAVE_SHARE`), and only the user and their own events can fail the call as `timeout`.
5. Policy causes the server doesn't evaluate yet are listed under `pending` with the policy and
   rule IDs from the events, for a role that can read policies (later slices of plan 9.1).

Everything Okta sends is data: strings are capped, nothing from an event is used as anything but
a value, and Okta-derived IDs are checked against their ID pattern before they go into a path.
"""

import json
import logging
import re
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple, cast

import anyio

from okta_mcp.exec.composite import Context, Skipped, cutoff, in_time
from okta_mcp.exec.resolve import NOT_FOUND, USER_ID, NotFound
from okta_mcp.handlers import device_eval, policy_fetch
from okta_mcp.handlers import policy_eval as pe
from okta_mcp.handlers.eval_model import at as _at
from okta_mcp.handlers.eval_model import iso as _iso
from okta_mcp.handlers.eval_model import str_of as _str
from okta_mcp.handlers.eval_model import targets as _targets
from okta_mcp.handlers.eval_model import time_of as _time
from okta_mcp.okta.client import UpstreamError
from okta_mcp.registry.schema import InvalidArguments

_log = logging.getLogger(__name__)

DEFAULT_WINDOW = timedelta(hours=24)
MAX_LOOKBACK = timedelta(days=90)
"""Okta keeps System Log events for 90 days."""
MAX_EVENTS = 500
"""Newest events read; the result says when there were more."""
_PAGE = str(MAX_EVENTS + 1)
"""One more than is read, so a full window shows it is cut without a second page."""
_TOP = 5
_POLICIES_SHOWN = 10
_ENROLLMENTS_SHOWN = 20
_APPS_CHECKED = 3
_TEXT_MAX = 200
_LOCK_WINDOW = timedelta(minutes=10)
_CLOCK_SKEW = timedelta(minutes=5)
APP_ID = re.compile(r"0oa[A-Za-z0-9]{17}")
TIMESTAMP = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
"""The `since`/`until` arg pattern (the registry entry repeats it): UTC, `Z` suffix."""

_SIGN_IN = (
    "user.session.",
    "user.authentication.",
    "user.account.",
    "user.mfa.",
    "user.risk.",
    "policy.evaluate_sign_on",
    "policy.auth_reevaluate.",
    "policy.entity_risk.",
    "app.oauth2.",
    "app.generic.unauth_app_access_attempt",
    "security.",
)
"""Event types that are a step of signing in (or its outcome) when the user is the actor."""
_NOT_READ = "the user's authenticator enrollments weren't read"
_BUDGET_SHARE = 0.85
"""Of `max_bytes`, what the result may fill before trimming, leaving room for the envelope and
for escaping the executor's JSON may add."""
_VIA_MFA = "user.authentication.auth_via_mfa"
_LOCK = "user.account.lock"
_UNLOCK = "user.account.unlock"

# Cause → (rank, plain-language meaning). Lower rank is listed first: a cause that blocks every
# sign-in by itself before one that a retry could get past.
CAUSES: Mapping[str, tuple[int, str]] = {
    "locked_out": (1, "the account was locked out after failed attempts"),
    "password_expired": (2, "the password expired and must be changed"),
    "not_assigned": (3, "the user is not assigned to the app"),
    "sign_on_policy_deny": (4, "a sign-on or authentication policy denied access"),
    "other_policy_deny": (5, "another policy denied the request"),
    "ip_or_threat_block": (6, "the request's IP or network was blocked"),
    "idp_failure": (7, "sign-in through an external identity provider failed"),
    "mfa_failed": (8, "an authenticator (MFA) verification failed"),
    "mfa_abandoned": (9, "an authenticator challenge was abandoned or not answered"),
    "invalid_credentials": (10, "wrong password or credential"),
    "oauth_token_error": (11, "an app's token request for the user failed"),
    "other": (12, "another failure; see reasons"),
    "ambiguous_shortname": (
        15,
        "sign-ins typed this user's shortname (the login before '@'), and Okta couldn't match "
        "it to one account, usually because another user shares it: they may be this user's "
        "or another's (only those since the user last changed, exact case); signing in with "
        "the full login works",
    ),
    "unknown_user": (
        13,
        "no Okta user has this login: sign-ins named an account that doesn't exist (a typo, "
        "an old or renamed login, or someone guessing)",
    ),
}

# The attributes each cause's group carries ("only the relevant ones").
_ATTRS: Mapping[str, frozenset[str]] = {
    "locked_out": frozenset({"ips"}),
    "password_expired": frozenset(),
    "not_assigned": frozenset({"apps"}),
    "sign_on_policy_deny": frozenset(
        {"policies", "apps", "ips", "devices", "user_agents", "risk", "behaviors"}
    ),
    "other_policy_deny": frozenset({"policies", "apps", "ips", "devices", "risk"}),
    "ip_or_threat_block": frozenset({"ips"}),
    "idp_failure": frozenset({"idps", "apps"}),
    "mfa_failed": frozenset({"credential_types", "authenticators", "ips", "user_agents"}),
    "mfa_abandoned": frozenset({"credential_types", "authenticators", "user_agents"}),
    "invalid_credentials": frozenset({"credential_types", "ips"}),
    "oauth_token_error": frozenset({"clients", "apps"}),
    "other": frozenset({"apps", "ips"}),
    "unknown_user": frozenset({"ips", "user_agents", "apps"}),
    # Counts, times and reasons only: the events may be another user's (design §5.6: never
    # other users' data).
    "ambiguous_shortname": frozenset(),
}

_STATUS_NOTES: Mapping[str, str] = {
    "LOCKED_OUT": "locked out: unlock the account, or wait for the lockout to expire",
    "SUSPENDED": "suspended by an admin: no sign-in until unsuspended",
    "DEPROVISIONED": "deactivated: no sign-in until reactivated",
    "PASSWORD_EXPIRED": "password expired: the user must change it at the next sign-in",
    "RECOVERY": "a password reset is pending: the user must finish it",
    "PROVISIONED": "activation pending: the user hasn't finished activating the account",
    "STAGED": "staged: the account hasn't been activated",
}

# Okta's benign handshake errors on token requests: the client retries; not a failure.
_BENIGN_REASONS = frozenset({"use_dpop_nonce"})

_DEVICE_FIELDS = (
    "os_platform",
    "os_version",
    "managed",
    "registered",
    "disk_encryption_type",
    "screen_lock_type",
    "secure_hardware_present",
    "jailbreak",
)
_BEHAVIOR_NAME = re.compile(r"[A-Za-z][A-Za-z0-9 _-]{0,60}")
_BEHAVIOR = re.compile(rf"({_BEHAVIOR_NAME.pattern})=POSITIVE")
_LEVEL = re.compile(r"[A-Z]+")
_RISK_LEVEL = re.compile(rf"level=({_LEVEL.pattern})")


def _now() -> datetime:
    return datetime.now(UTC)


async def run(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
    now = _now()
    since, until = _window(args, now)
    try:
        user = await ctx.user("user", args["user"])
    except NotFound:
        login = _searchable_login(args["user"])
        if login is None or ctx.users_rechecked:
            raise
        return _fit(await _unknown_user(ctx, login, since, until), ctx.max_bytes)
    uid = user.get("id")
    if not isinstance(uid, str) or not USER_ID.fullmatch(uid):
        raise RuntimeError("the resolver returned a user without a valid ID")
    # The shortname's own small read runs alongside the user's, so another user's (or a
    # spray's) events can't crowd out the user's, and it costs no extra round trip.
    read: dict[str, Any] = {}
    short = _shortname(user)

    # Each task keeps its own exception, raised as is below: a task group would wrap it in an
    # ExceptionGroup, which the executor's error mapping (rate limits, Okta errors) can't see.
    failed: list[Exception] = []

    async def users_own() -> None:
        try:
            read["own"] = await ctx.items(
                "listLogEvents",
                params=_log_params(uid, since, until),
                mode="link",
                max_items=MAX_EVENTS,
            )
        except Exception as e:
            failed.append(e)
            tg.cancel_scope.cancel()  # nothing else is worth waiting for

    async def typed_short(short: str) -> None:
        try:
            read["short"] = await _shortname_events(ctx, user, short, since, until, now)
        except Exception as e:
            failed.append(e)

    async with anyio.create_task_group() as tg:
        tg.start_soon(users_own)
        if short is not None:
            tg.start_soon(typed_short, short)
    if failed:
        raise failed[0]
    events, more = read["own"]
    about = [e for e in (_event(x) for x in events) if e is not None and _about(e, uid)]
    groups = _group(about)
    shortname: dict[str, Any] = {}
    short_skip: list[dict[str, str]] = []
    short_failed = False
    if "short" in read:
        typed, cut, start, why, short_failed = cast(_Short, read["short"])
        if why is not None:
            short_skip.append({"check": "ambiguous_shortname", "reason": why})
        if start is not None and start > since:
            # Searched over less than the window: say so, so none isn't read as none at all.
            shortname["shortname_since"] = _iso(start)
        if typed:
            shortname |= {"shortname_events": len(typed), "shortname_truncated": cut}
            groups["ambiguous_shortname"] = _Group("ambiguous_shortname", typed)
    result: dict[str, Any] = {
        "user": _user(user),
        "window": {
            "since": _iso(since),
            "until": _iso(until) if until else None,
            "events_read": len(events),
            "events_about_user": len(about),
            "truncated": more,
        }
        | shortname,
    }
    checks: list[dict[str, Any]] = [_status_check(user)]
    skipped: list[dict[str, str]] = short_skip
    shared: dict[str, Any] = {"app_labels": {}}
    # Slice 2: the policies behind the denials, and the password policy behind password causes.
    # Its first wave runs alongside the follow-ups; only its second waits for their enrollments.
    denials = [
        e.raw
        for cause in ("sign_on_policy_deny", "other_policy_deny")
        if cause in groups
        for e in groups[cause].events
    ]
    denials.sort(key=lambda raw: _str(raw.get("published")), reverse=True)
    # Only a denial's evaluation reads more after these: without one they may use all the time.
    share = policy_fetch.WAVE_SHARE if denials else 1.0
    followed = anyio.Event()

    async def enrollments() -> Sequence[Mapping[str, Any]] | pe.Missing:
        await followed.wait()
        return shared.get("enrollments", pe.Missing(_NOT_READ))

    async def follow() -> None:
        try:
            await _follow_ups(ctx, uid, user, groups, checks, skipped, shared, share)
        finally:
            followed.set()

    found: dict[str, Any] = {}

    async def policies() -> None:
        found["value"] = await policy_fetch.evaluate(
            ctx,
            user,
            denials,
            {cause: len(g.events) for cause, g in groups.items()},
            enrollments,
            now,
        )

    async with anyio.create_task_group() as tg:
        tg.start_soon(follow)
        tg.start_soon(policies)
    evaluations, password, missing = cast(
        tuple[list[dict[str, Any]], dict[str, Any] | None, dict[str, str]], found["value"]
    )
    result["causes"] = [g.render() for g in sorted(groups.values(), key=_order)]
    # The label an assignment check read now, over the one the event recorded.
    apps = [a for c in result["causes"] for a in c.get("apps", ())]
    apps += [e["app"] for e in evaluations if "app" in e]
    for app in apps:
        if label := shared["app_labels"].get(app.get("id")):
            app["name"] = label
    result["checks"] = checks
    if evaluations:
        result["policy_evaluation"] = evaluations
    if password is not None:
        result["password_policy"] = password
    skipped += [
        {"check": f"policy evaluation: {what}", "reason": why} for what, why in missing.items()
    ]
    if skipped:
        result["skipped"] = skipped
    own = {c: g for c, g in groups.items() if c != "ambiguous_shortname"}
    result["headline"] = _headline(user, own, evaluations, cut=more)
    if short_failed:
        result["headline"] += (
            " Sign-ins that typed only this user's shortname couldn't be read (see skipped)."
        )
    if typed_group := groups.get("ambiguous_shortname"):
        n = len(typed_group.events)
        at_least = "at least " if shortname.get("shortname_truncated") else ""
        result["headline"] += (
            f" Also {at_least}{n} failed sign-in{'s' if n != 1 else ''} typed this user's"
            " shortname, which Okta couldn't match to one account (another user may share"
            " it): they may not be this user's."
        )
    result["notes"] = [
        "Attributes come from the events, as recorded when they happened; checks, policies and "
        "rules are read as they are now (see changed_after_event).",
        "Rows show only what failed (pass false) or couldn't be decided (pass null); passing "
        "checks are counted.",
        "IDs (policy, rule, app, device, zone, group) are for a role that can look them up.",
    ]
    return _fit(result, ctx.max_bytes)


# --- arguments ---------------------------------------------------------------------------


def _parse(arg: str, value: object) -> datetime:
    if not isinstance(value, str):
        raise InvalidArguments(f"arg {arg!r} must be a string")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise InvalidArguments(f"arg {arg!r} is not a valid UTC timestamp") from None


def _window(args: Mapping[str, Any], now: datetime) -> tuple[datetime, datetime | None]:
    until = _parse("until", args["until"]) if "until" in args else None
    if until is not None and until > now + _CLOCK_SKEW:
        raise InvalidArguments("arg 'until' is in the future")
    end = until or now
    oldest = now - MAX_LOOKBACK
    if end <= oldest:
        raise InvalidArguments("arg 'until' is more than 90 days ago (System Log retention)")
    # A default `since` stops at the retention limit rather than failing on an arg not sent.
    since = _parse("since", args["since"]) if "since" in args else max(end - DEFAULT_WINDOW, oldest)
    if since >= end:
        raise InvalidArguments("arg 'since' must be before 'until' (or now)")
    if since < oldest:
        raise InvalidArguments("arg 'since' is more than 90 days ago (System Log retention)")
    return since, until


def _log_params(uid: str, since: datetime, until: datetime | None) -> dict[str, str]:
    # `uid` matched USER_ID, so it can't break out of the quoted value.
    who = f'(actor.id eq "{uid}" or target.id eq "{uid}")'
    what = (
        '(outcome.result eq "FAILURE" or outcome.result eq "DENY" '
        f'or eventType sw "{_LOCK}" or eventType sw "{_UNLOCK}")'
    )
    params = {
        "filter": f"{who} and {what}",
        "since": _iso(since),
        "sortOrder": "DESCENDING",
        "limit": _PAGE,
    }
    if until is not None:
        params["until"] = _iso(until)
    return params


# --- events ------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Event:
    raw: Mapping[str, Any]
    event_type: str
    result: str
    reason: str
    published: datetime | None


def _event(raw: object) -> _Event | None:
    if not isinstance(raw, dict):
        return None
    e = cast(dict[str, Any], raw)
    event_type = _str(e.get("eventType"))
    if not event_type:
        return None
    return _Event(
        e,
        event_type,
        _str(_at(e, "outcome.result")),
        _str(_at(e, "outcome.reason")),
        _time(e.get("published")),
    )


def _about(e: _Event, uid: str) -> bool:
    """The user acted (a sign-in), or is the subject of a token request or of a lock: not an
    admin's failed action on the account, whose IP and device would be the admin's."""
    if _at(e.raw, "actor.id") == uid:
        # The user's own failed sign-in steps, not their failed admin or API actions.
        return e.event_type.startswith(_SIGN_IN)
    targeted = any(t.get("id") == uid and t.get("type") == "User" for t in _targets(e.raw))
    return targeted and (
        e.event_type.startswith("app.oauth2.")
        or e.event_type.startswith(("user.account.lock", _UNLOCK))
    )


def _cause(e: _Event) -> str | None:
    """The cause of one event, or None for an event that is context (lock, unlock) or benign."""
    t, reason, low = e.event_type, e.reason, e.reason.lower()
    if t.startswith(_UNLOCK):
        return None
    if t.startswith("app.oauth2.") and reason in _BENIGN_REASONS:
        return None
    if t.startswith("app.oauth2."):
        # Before the reason-text causes: the actor is the client (or whoever asked), so the
        # event's IP mustn't land in a cause that shows IPs (security review, 9.1).
        return "oauth_token_error"
    if t.startswith(_LOCK) or "LOCKED_OUT" in reason:
        return "locked_out"
    if "PASSWORD_EXPIRED" in reason or "password expired" in low:
        return "password_expired"
    if "not assigned" in low or t == "app.generic.unauth_app_access_attempt":
        return "not_assigned"
    if t == "policy.evaluate_sign_on" and e.result == "DENY":
        return "sign_on_policy_deny"
    if "threat" in low or "blocked" in low or t.startswith("security.threat"):
        return "ip_or_threat_block"
    if t.startswith("policy.") and e.result == "DENY":
        return "other_policy_deny"
    if (
        "auth_via_idp" in t.lower()
        or "auth_via_social" in t
        or t.startswith("user.authentication.auth_via_inbound")
    ):
        return "idp_failure"
    if "abandoned" in low or "unanswered" in low:
        return "mfa_abandoned"
    credential = _str(_at(e.raw, "authenticationContext.credentialType")).upper()
    if _password_factor(e):
        return "invalid_credentials"
    if t == _VIA_MFA or (t == "user.authentication.verify" and credential not in ("", "PASSWORD")):
        return "mfa_failed"
    if "INVALID_CREDENTIALS" in reason or "VERIFICATION_ERROR" in reason:
        return "mfa_failed" if credential not in ("", "PASSWORD") else "invalid_credentials"
    return "other"


def _password_factor(e: _Event) -> bool:
    """Identity Engine logs a password check as an `auth_via_mfa` for the password factor."""
    return e.event_type == _VIA_MFA and (
        _at(e.raw, "debugContext.debugData.factor") == "PASSWORD_AS_FACTOR"
        or _str(_at(e.raw, "authenticationContext.credentialType")).upper() == "PASSWORD"
    )


def _request_id(e: _Event) -> str:
    return _str(_at(e.raw, "debugContext.debugData.authnRequestId"))


def _counted_twice(events: list[_Event]) -> set[int]:
    """Password-factor events whose attempt a `user.session.start` already counts: Okta logs
    both for one wrong password. Every retry in a sign-in shares its request ID, so they are
    paired by count per request ID, not one to one, and only with session events that are a
    password outcome themselves (a block or another failure in the same sign-in isn't)."""
    sessions = Counter(
        rid
        for e in events
        if e.event_type == "user.session.start"
        and (rid := _request_id(e))
        and _cause(e) in ("invalid_credentials", "locked_out")
    )
    twice: set[int] = set()
    for i, e in enumerate(events):
        if _password_factor(e) and sessions[rid := _request_id(e)] > 0:
            sessions[rid] -= 1
            twice.add(i)
    return twice


@dataclass
class _Group:
    cause: str
    events: list[_Event] = field(default_factory=list[_Event])
    locks_after: int = 0
    unlocked_after_last_lock: bool = False

    def render(self) -> dict[str, Any]:
        meaning = CAUSES[self.cause][1]
        times = [e.published for e in self.events if e.published is not None]
        out: dict[str, Any] = {
            "cause": self.cause,
            "meaning": meaning,
            "count": len(self.events),
            "first_seen": _iso(min(times)) if times else None,
            "last_seen": _iso(max(times)) if times else None,
            "event_types": _top(e.event_type for e in self.events),
            "reasons": _top(_cap(e.reason) for e in self.events if e.reason),
        }
        if self.locks_after:
            out["followed_by_lock"] = self.locks_after
        if self.unlocked_after_last_lock:
            out["unlocked_after_last_lock"] = True
        for name in sorted(_ATTRS[self.cause]):
            if value := _EXTRACT[name](self.events):
                out[name] = value
        return out


def _group(events: list[_Event]) -> dict[str, _Group]:
    groups: dict[str, _Group] = {}
    locks = [e.published for e in events if e.event_type.startswith(_LOCK) and e.published]
    unlocks = [e.published for e in events if e.event_type.startswith(_UNLOCK) and e.published]
    twice = _counted_twice(events)
    for i, e in enumerate(events):
        if i in twice:
            continue
        cause = _cause(e)
        if cause is None:
            continue
        group = groups.setdefault(cause, _Group(cause))
        group.events.append(e)
        if cause in ("invalid_credentials", "mfa_failed") and e.published is not None:
            t = e.published
            if any(timedelta(0) <= lock - t <= _LOCK_WINDOW for lock in locks):
                group.locks_after += 1
    if "locked_out" in groups and locks and unlocks and max(unlocks) > max(locks):
        groups["locked_out"].unlocked_after_last_lock = True
    return groups


def _order(g: _Group) -> tuple[int, float]:
    last = max((e.published for e in g.events if e.published), default=None)
    return CAUSES[g.cause][0], -(last.timestamp() if last else 0)


# --- attribute extraction ----------------------------------------------------------------


def _ips(events: list[_Event]) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    first: dict[str, Mapping[str, Any]] = {}
    for e in events:
        ip = _str(_at(e.raw, "client.ipAddress"))
        if ip:
            counts[ip] += 1
            first.setdefault(ip, e.raw)
    out: list[dict[str, Any]] = []
    for ip, n in counts.most_common(_TOP):
        raw = first[ip]
        row: dict[str, Any] = {"ip": _cap(ip), "count": n}
        for key, path in (
            ("city", "client.geographicalContext.city"),
            ("state", "client.geographicalContext.state"),
            ("country", "client.geographicalContext.country"),
            ("zone", "client.zone"),
            ("proxy", "securityContext.isProxy"),
            ("asn", "securityContext.asNumber"),
            ("as_org", "securityContext.asOrg"),
            ("isp", "securityContext.isp"),
        ):
            value = _scalar(_at(raw, path))
            if value not in (None, "", "null"):
                row[key] = value
        out.append(row)
    return out


def _apps(events: list[_Event]) -> list[dict[str, Any]]:
    # Okta records an app's label in `alternateId` and its type in `displayName`.
    return _target_rows(
        events,
        lambda t: t == "AppInstance",
        ("signOnModeEvaluationResult",),
        name="alternateId",
        kind="displayName",
    )


def _idps(events: list[_Event]) -> list[dict[str, Any]]:
    return _target_rows(events, lambda t: "IdentityProvider" in t or t == "IdP", ())


def _policies(events: list[_Event]) -> list[dict[str, Any]]:
    """One row per distinct rule (or policy) named on the events: IDs and names, and the type
    of policy a rule belongs to when the event says (an authentication policy rule carries its
    policy ID; global session and enrollment policy rules don't)."""
    counts: Counter[tuple[str | None, str | None]] = Counter()
    rows: dict[tuple[str | None, str | None], dict[str, Any]] = {}
    for e in events:
        for t in _targets(e.raw):
            kind = _str(t.get("type"))
            if kind != "Rule" and "Policy" not in kind:
                continue
            detail = t.get("detailEntry")
            detail = cast(dict[str, Any], detail) if isinstance(detail, dict) else {}
            if kind == "Rule":
                policy_id = _str(detail.get("policyId")) or None
                key = (policy_id, _str(t.get("id")) or None)
                # The rule's alternateId names its policy's kind ("Authenticator Enrollment
                # Policy", "User identification policy"); live 9.1.
                named = _cap(_str(t.get("alternateId")))
                row = {
                    "rule_id": key[1],
                    "rule_name": _cap(_str(t.get("displayName"))) or None,
                    "policy_id": policy_id,
                    "policy_name": _cap(_str(detail.get("policyName"))) or None,
                    "policy_kind": (
                        "authentication policy (ACCESS_POLICY)"
                        if policy_id
                        else named
                        if named and named != "unknown"
                        else "global session or authenticator enrollment policy "
                        "(OKTA_SIGN_ON or MFA_ENROLL)"
                    ),
                }
            else:
                key = (_str(t.get("id")) or None, None)
                row = {
                    "policy_id": key[0],
                    "policy_name": _cap(_str(t.get("displayName"))) or None,
                    "policy_kind": _cap(kind),
                }
            counts[key] += 1
            rows.setdefault(key, {k: v for k, v in row.items() if v is not None})
    return [rows[k] | {"count": n} for k, n in counts.most_common(_POLICIES_SHOWN)]


_UNKNOWN_PROVIDER = "unknown"
"""An integrator error whose provider isn't named (text that isn't a JSON object)."""
_DEVICE_TRACKED = ("name", *_DEVICE_FIELDS)
"""What a device row reports when it differed between the device's events."""


def _devices(events: list[_Event]) -> list[dict[str, Any]]:
    """One row per device: by its ID, or, when no event names one, by its attributes and
    integrator errors. Each field comes from the newest event that recorded it; `changed`
    names the fields recorded with different values; `integrator_errors` merges the events',
    with `integrator_error_events` when only some of them carried one."""
    newest_first = sorted(
        events,
        key=lambda e: e.published.timestamp() if e.published else float("-inf"),
        reverse=True,
    )
    counts: Counter[str] = Counter()
    rows: dict[str, dict[str, Any]] = {}
    seen: dict[str, dict[str, set[str]]] = {}
    errored: Counter[str] = Counter()
    for e in newest_first:
        row, errors, name_from = _device_row(e)
        if not row and not errors:
            continue
        key = f"id:{row['id']}" if "id" in row else repr((sorted(row.items()), errors))
        counts[key] += 1
        errored[key] += bool(errors)
        out = rows.setdefault(key, {})
        for name, value in row.items():
            out.setdefault(name, value)
        if errors:
            merged = set(out.get("integrator_errors", ())) | set(errors)
            out["integrator_errors"] = _provider_order(merged)[:_TOP]
        values = seen.setdefault(key, {})
        for name in _DEVICE_TRACKED:
            if name in row:
                # A name is compared only with names from the same field: the target's
                # displayName and the device block's name may format one device differently.
                # So a rename seen only across the two fields isn't reported (accepted).
                field = f"name@{name_from}" if name == "name" else name
                values.setdefault(field, set()).add(repr(row[name]))
    result: list[dict[str, Any]] = []
    for key, n in counts.most_common(_TOP):
        row = rows[key] | {"count": n}
        tracked = seen[key]
        changed = [
            f
            for f in _DEVICE_TRACKED
            if any(len(v) > 1 for k, v in tracked.items() if k == f or k.startswith(f"{f}@"))
        ]
        if changed:
            row["changed"] = changed
        if 0 < errored[key] < n:
            row["integrator_error_events"] = errored[key]
        result.append(row)
    return result


def _provider_order(providers: Iterable[str]) -> list[str]:
    """Unnamed first, then by name, so a cap never drops the error with no provider."""
    return sorted(providers, key=lambda p: (p != _UNKNOWN_PROVIDER, p))


def _device_row(e: _Event) -> tuple[dict[str, Any], list[str], str]:
    """The device an event names: its attributes, and the integrators (osquery, EDR) that
    returned an error instead of a signal, which fails the assurance checks that read them; and
    which field the name came from (`target` or `device`)."""
    row: dict[str, Any] = {}
    name_from = "target"
    for t in _targets(e.raw):
        if t.get("type") == "UDDevice":
            for key, source in (("id", "id"), ("name", "displayName")):
                if value := _cap(_str(t.get(source))):
                    row[key] = value
            break
    errors: list[str] = []
    device = e.raw.get("device")
    if isinstance(device, dict):
        d = cast(dict[str, Any], device)
        for key in ("id", "name"):
            if key not in row and (value := _cap(_str(d.get(key)))):
                row[key] = value
                if key == "name":
                    name_from = "device"
        for name in _DEVICE_FIELDS:
            value = _scalar(d.get(name))
            if value is not None:
                row[name] = value
        found = device_eval.provider_errors(d.get("device_integrator"))
        errors = _provider_order(
            {_cap(p) or _UNKNOWN_PROVIDER for p in found.keys() - {device_eval.ATTESTATION}}
        )
    return row, errors, name_from


def _user_agents(events: list[_Event]) -> list[dict[str, Any]]:
    counts: Counter[tuple[str, str]] = Counter()
    for e in events:
        os_ = _cap(_str(_at(e.raw, "client.userAgent.os")))
        browser = _cap(_str(_at(e.raw, "client.userAgent.browser")))
        if os_ or browser:
            counts[(os_, browser)] += 1
    return [
        {k: v for k, v in (("os", o), ("browser", b), ("count", n)) if v}
        for (o, b), n in counts.most_common(_TOP)
    ]


def _credential_types(events: list[_Event]) -> dict[str, int]:
    return _top(
        _cap(c) for e in events if (c := _str(_at(e.raw, "authenticationContext.credentialType")))
    )


def _authenticators(events: list[_Event]) -> dict[str, int]:
    """The authenticator and method each verification used ("Okta Verify FastPass"): a
    FastPass failure has no credentialType (live 9.1)."""
    names: list[str] = []
    for e in events:
        for t in _targets(e.raw):
            if t.get("type") == "AuthenticatorEnrollment":
                name = _str(t.get("displayName"))
                method = _str(_at(t, "detailEntry.methodTypeUsed"))
                if label := " ".join(x for x in (name, method) if x):
                    names.append(_cap(label))
                break
    return _top(names)


def _risk(events: list[_Event]) -> dict[str, int]:
    levels: list[str] = []
    for e in events:
        level = _str(_at(e.raw, "securityContext.risk.level"))
        if not level:
            match = _RISK_LEVEL.search(_str(_at(e.raw, "debugContext.debugData.risk")))
            level = match[1] if match else ""
        if not level:
            logged = _str(_at(_log_only(e), "risk.level"))
            level = logged if _LEVEL.fullmatch(logged) else ""
        if level:
            levels.append(_cap(level))
    return _top(levels)


def _behaviors(events: list[_Event]) -> dict[str, int]:
    """Behavior detections that were positive (`New Device`, `New Geo-Location`, …): a
    `{name=VALUE, …}` string on most events, JSON in `logOnlySecurityData` on a policy one."""
    found: list[str] = []
    for e in events:
        text = _str(_at(e.raw, "debugContext.debugData.behaviors"))
        found.extend(m.strip() for m in _BEHAVIOR.findall(text))
        logged = None if text else _log_only(e).get("behaviors")
        if isinstance(logged, dict):
            found.extend(
                name
                for name, value in cast(dict[str, Any], logged).items()
                if value == "POSITIVE" and _BEHAVIOR_NAME.fullmatch(name)
            )
    return _top(_cap(f) for f in found)


def _log_only(e: _Event) -> dict[str, Any]:
    """`debugData.logOnlySecurityData`: a JSON object as a string, or {} when it isn't one."""
    text = _at(e.raw, "debugContext.debugData.logOnlySecurityData")
    try:
        value = json.loads(text) if isinstance(text, str) else None
    except (ValueError, RecursionError):
        return {}
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _clients(events: list[_Event]) -> list[dict[str, Any]]:
    counts: Counter[tuple[str, str]] = Counter()
    for e in events:
        if e.event_type.startswith("app.oauth2.") and _at(e.raw, "actor.type") != "User":
            key = (_cap(_str(_at(e.raw, "actor.id"))), _cap(_str(_at(e.raw, "actor.displayName"))))
            if any(key):
                counts[key] += 1
    return [
        {k: v for k, v in (("client_id", i), ("name", n), ("count", c)) if v}
        for (i, n), c in counts.most_common(_TOP)
    ]


_EXTRACT: Mapping[str, Callable[[list[_Event]], Any]] = {
    "ips": _ips,
    "apps": _apps,
    "idps": _idps,
    "policies": _policies,
    "devices": _devices,
    "user_agents": _user_agents,
    "credential_types": _credential_types,
    "authenticators": _authenticators,
    "risk": _risk,
    "behaviors": _behaviors,
    "clients": _clients,
}


def _target_rows(
    events: list[_Event],
    of_type: Callable[[str], bool],
    details: tuple[str, ...],
    *,
    name: str = "displayName",
    kind: str | None = None,
) -> list[dict[str, Any]]:
    """Counted targets of the types `of_type` accepts: `name` (and `kind`, as `type`) are the
    target keys their name (and type name) are read from."""
    counts: Counter[str] = Counter()
    rows: dict[str, dict[str, Any]] = {}
    for e in events:
        for t in _targets(e.raw):
            if not of_type(_str(t.get("type"))):
                continue
            target_id = _cap(_str(t.get("id")))
            if not target_id:
                continue
            counts[target_id] += 1
            label = _cap(_str(t.get(name)))
            if name == "alternateId" and label == "unknown":
                label = ""  # Okta's placeholder for an app label it didn't record
            if target_id in rows:
                # The first event may not have recorded the name; another may have.
                found = rows[target_id]
                if label and "name" not in found:
                    found["name"] = label
                type_name = _cap(_str(t.get(kind))) if kind is not None else ""
                if type_name and "type" not in found:
                    found["type"] = type_name
                continue
            row: dict[str, Any] = {"id": target_id}
            if label:
                row["name"] = label
            if kind is not None and (type_name := _cap(_str(t.get(kind)))):
                row["type"] = type_name
            detail = t.get("detailEntry")
            if isinstance(detail, dict):
                for key in details:
                    if value := _cap(_str(cast(dict[str, Any], detail).get(key))):
                        row[key] = value
            rows[target_id] = row
    return [rows[k] | {"count": n} for k, n in counts.most_common(_TOP)]


# --- a login no user has -----------------------------------------------------------------

_UNKNOWN_ACTOR = "unknown"
"""`actor.id` of a sign-in that named a login no user has."""
_LOCAL_PART = r'[^@\s"\\\x00-\x1f\x7f]+'
_DOMAIN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_EMAIL_LOGIN = re.compile(
    rf"{_LOCAL_PART}@(?:{_DOMAIN_LABEL}\.)+(?:[A-Za-z]{{2,}}|[Xx][Nn]--{_DOMAIN_LABEL})"
)
"""An email address: a local part without a quote, backslash, space or control character,
and an ASCII domain of letter, digit and hyphen labels ending in a top-level domain of 2+
letters or a punycode one (`xn--…`); a Unicode domain must be given in punycode.
Passwords that happen to have that shape (`Welcome@123.abc`) still pass: accepted residual."""


def _searchable_login(value: object) -> str | None:
    """`value` if the System Log may be searched for it as a typed login: email-shaped, so a
    password typed into the username box (which Okta logs as the actor's alternateId) can't be
    tested against the log, and a login shortname (`alice`, which Okta attributes to the real
    user) isn't reported as having no failures; and safe inside the filter's quotes (the arg's
    `maxLength` bounds it). Otherwise None, and the call stays `not_found`."""
    if not isinstance(value, str):
        return None
    return value if _EMAIL_LOGIN.fullmatch(value) else None


_SHORTNAME = re.compile(_LOCAL_PART)
"""A login's part before '@' that may go inside the filter's quotes."""


def _shortname(user: Mapping[str, Any]) -> str | None:
    """The user's shortname, the login before '@', which Okta also accepts at sign-in when no
    other user has it; None for a login without '@' or one that can't be quoted safely. It
    comes from the user's own login, never from the caller."""
    login = _at(user, "profile.login")
    if not isinstance(login, str) or "@" not in login:
        return None
    short = login.split("@", 1)[0]
    return short if _SHORTNAME.fullmatch(short) else None


_SHORT_MAX = 50
"""Newest shortname events read: counts and times only, so a few suffice."""
_SHORT_PAGE = str(_SHORT_MAX + 1)


def _short_since(user: Mapping[str, Any], since: datetime) -> datetime | None:
    """Where the shortname search starts: not before the user last changed (`created` or
    `lastUpdated`, the later), or None if either is missing. The login may have been set then:
    a caller who can create or rename a user picks the string, and earlier sign-ins that typed
    it matched no user, so they may be a password typed as a username (security review)."""
    created, updated = _time(user.get("created")), _time(user.get("lastUpdated"))
    if created is None or updated is None:
        return None
    return max(since, created, updated)


class _Short(NamedTuple):
    """The shortname's failed sign-ins, or why they weren't read."""

    events: list[_Event]
    cut: bool = False
    start: datetime | None = None
    """Where the search started."""
    why: str | None = None
    failed: bool = False
    """`why` is a failed or timed-out read, not one that wasn't wanted."""


async def _shortname_events(
    ctx: Context,
    user: Mapping[str, Any],
    short: str,
    since: datetime,
    until: datetime | None,
    now: datetime,
) -> _Short:
    """Its own small read, so another user's (or a spray's) events can't crowd out the user's;
    a failed or slow read leaves the rest of the result standing, but a contract bug
    (`RuntimeError`, design §5.6) still fails it."""
    if ctx.users_rechecked:
        # Embedded mode's per-user grant: the events may be a user outside it.
        return _Short([], why="not read under a per-user grant")
    start = _short_since(user, since)
    if start is None:
        return _Short([], why="the user has no created or lastUpdated time")
    if start >= (until or now):
        return _Short([], start=start, why="the user changed after the window")
    found = await in_time(
        "diagnostics login-failures ambiguous_shortname",
        lambda: ctx.items(
            "listLogEvents",
            params=_unknown_params(short, start, until, page=_SHORT_PAGE),
            mode="link",
            max_items=_SHORT_MAX,
        ),
        _log,
        until=cutoff(policy_fetch.WAVE_SHARE),
    )
    if isinstance(found, Skipped):
        return _Short([], start=start, why=found.reason, failed=True)
    raw, cut = found
    events = [e for e in (_event(x) for x in raw) if e is not None]
    return _Short(_typed(events, short, start), cut, start)


def _typed(events: list[_Event], short: str, start: datetime) -> list[_Event]:
    """Failed sign-ins Okta couldn't match to a user that typed `short`: Okta logs a shortname
    it resolves under the user (with the full login), so these are the ones it couldn't,
    usually because another user shares the shortname (checked live 2026-12-07). Only those
    published from `start` (the query's own bound, checked again; no time, not counted)."""
    typed = [
        e
        for e in events
        if _unknown_about(e, short) and e.published is not None and e.published >= start
    ]
    twice = _counted_twice(typed)
    return [e for i, e in enumerate(typed) if i not in twice]


def _unknown_params(
    login: str, since: datetime, until: datetime | None, *, page: str = _PAGE
) -> dict[str, str]:
    # `login` passed `_searchable_login` or `_SHORTNAME`; checked again here (both refuse a
    # quote and a backslash, which would break out of the quoted value).
    if not (_EMAIL_LOGIN.fullmatch(login) or _SHORTNAME.fullmatch(login)):
        raise RuntimeError("an unquotable login reached the log filter")
    params = {
        "filter": (
            f'actor.id eq "{_UNKNOWN_ACTOR}" and actor.alternateId eq "{login}" '
            'and (outcome.result eq "FAILURE" or outcome.result eq "DENY") '
            f"and ({' or '.join(f'eventType sw "{t}"' for t in _SIGN_IN)})"
        ),
        "since": _iso(since),
        "sortOrder": "DESCENDING",
        "limit": page,
    }
    if until is not None:
        params["until"] = _iso(until)
    return params


def _unknown_about(e: _Event, login: str) -> bool:
    """A failed sign-in step by no user that named `login`, exactly as the filter matched it
    (Okta's `eq` is case-sensitive here), so nothing else Okta returns is counted."""
    return (
        _at(e.raw, "actor.id") == _UNKNOWN_ACTOR
        and _at(e.raw, "actor.alternateId") == login
        and e.result in ("FAILURE", "DENY")
        and e.event_type.startswith(_SIGN_IN)
    )


async def _unknown_user(
    ctx: Context, login: str, since: datetime, until: datetime | None
) -> dict[str, Any]:
    """The answer for a login no user has: the failed sign-ins that named it, if any. Only
    events Okta attributes to no user (`actor.id` "unknown") are read, so a deleted user's own
    history isn't."""
    events, more = await ctx.items(
        "listLogEvents",
        params=_unknown_params(login, since, until),
        mode="link",
        max_items=MAX_EVENTS,
    )
    about = [e for e in (_event(x) for x in events) if e is not None and _unknown_about(e, login)]
    twice = _counted_twice(about)
    about = [e for i, e in enumerate(about) if i not in twice]
    group = _Group("unknown_user", about)
    n = len(about)
    if n:
        headline = (
            f"No user has this exact login: {'at least ' if more else ''}{n} failed "
            f"sign-in{'s' if n != 1 else ''} named it in "
            "the window (a typo, an old or renamed login, or someone guessing)."
        )
    else:
        headline = "No user has this exact login, and no failed sign-in named it in the window."
    return {
        "user": {"found": False},
        "window": {
            "since": _iso(since),
            "until": _iso(until) if until else None,
            "events_read": len(events),
            "events_about_user": n,
            "truncated": more,
        },
        "causes": [group.render()] if about else [],
        "checks": [{"check": "user_exists", "actual": NOT_FOUND, "pass": False}],
        "headline": headline,
        "notes": [
            'Only failed sign-ins Okta attributes to no user are read (actor.id "unknown"); '
            "a deleted user's own history isn't.",
            "Okta matches the login exactly, case included: a sign-in that typed it in another "
            "case isn't counted.",
        ],
    }


# --- user state and follow-ups -----------------------------------------------------------


def _user(user: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"id": user.get("id")}
    for key, path in (
        ("login", "profile.login"),
        ("status", "status"),
        ("last_login", "lastLogin"),
        ("password_changed", "passwordChanged"),
        ("status_changed", "statusChanged"),
        ("credentials_provider", "credentials.provider.type"),
    ):
        value = _at(user, path)
        if isinstance(value, str) and value:
            out[key] = _cap(value)
    return out


def _status_check(user: Mapping[str, Any]) -> dict[str, Any]:
    status = _str(user.get("status"))
    row: dict[str, Any] = {"check": "user_status", "actual": _cap(status) or None}
    row["pass"] = status == "ACTIVE"
    if note := _STATUS_NOTES.get(status):
        row["note"] = note
    provider = _str(_at(user, "credentials.provider.type"))
    if provider and provider != "OKTA":
        row["provider_note"] = (
            f"the password is checked by {_cap(provider)}, not Okta: a wrong-password failure "
            "or an expired password may need fixing there"
        )
    return row


async def _follow_ups(
    ctx: Context,
    uid: str,
    user: Mapping[str, Any],
    groups: Mapping[str, _Group],
    checks: list[dict[str, Any]],
    skipped: list[dict[str, str]],
    shared: dict[str, Any],
    share: float,
) -> None:
    """The checks the causes call for, at the same time. Each job returns its row; rows and
    skips are added in job order, whatever order the jobs finish in. A failure of one job,
    expected or not, is reported in `skipped` and doesn't cancel the others."""
    jobs: list[tuple[str, Callable[[], Awaitable[dict[str, Any]]]]] = []
    for app in _assignment_apps(groups):
        jobs.append(("app_assignment", _assignment(ctx, uid, app, shared["app_labels"])))
    if groups.keys() & {"mfa_failed", "mfa_abandoned", "sign_on_policy_deny", "other_policy_deny"}:
        jobs.append(("authenticator_enrollment", _enrollments(ctx, uid, groups, shared)))
    if "locked_out" in groups or user.get("status") == "LOCKED_OUT":
        jobs.append(("sign_in_blocks", _blocks(ctx, uid)))
    results: list[dict[str, Any] | dict[str, str] | None] = [None] * len(jobs)
    until = cutoff(share)

    async def one(i: int, check: str, job: Callable[[], Awaitable[dict[str, Any]]]) -> None:
        found = await in_time(f"diagnostics login-failures {check}", job, _log, until=until)
        results[i] = (
            {"check": check, "skipped": found.reason} if isinstance(found, Skipped) else found
        )

    async with anyio.create_task_group() as tg:
        for i, (check, job) in enumerate(jobs):
            tg.start_soon(one, i, check, job)
    for row in results:
        if row is None:
            continue
        if "skipped" in row:
            skipped.append({"check": row["check"], "reason": row["skipped"]})
        else:
            if _APP_UNREAD in row:
                app_unread = {"check": "app_status", "app_id": row["app_id"]}
                skipped.append(app_unread | {"reason": row.pop(_APP_UNREAD)})
            checks.append(row)


_APP_UNREAD = "app_unread"
"""Why an assignment row's app wasn't read: moved to `skipped` before the row is returned."""


def _assignment_apps(groups: Mapping[str, _Group]) -> list[dict[str, Any]]:
    """The not-assigned apps whose assignment is checked."""
    if "not_assigned" not in groups:
        return []
    apps = [a for a in _apps(groups["not_assigned"].events) if APP_ID.fullmatch(a["id"])]
    return apps[:_APPS_CHECKED]


def _assignment(
    ctx: Context, uid: str, app: Mapping[str, Any], labels: dict[str, str]
) -> Callable[[], Awaitable[dict[str, Any]]]:
    async def job() -> dict[str, Any]:
        row: dict[str, Any] = {"check": "app_assignment", "app_id": app["id"]}
        if "name" in app:
            row["app_name"] = app["name"]

        # The app first: its label now (the event's may predate a rename), its status, and
        # whether it still exists, which the assignment's 404 doesn't tell. Best effort:
        # another error, or taking over half of this check's time, leaves the assignment to be
        # read, but "assigned now" doesn't pass without knowing the app is active.
        async def read_app() -> Any:
            try:
                return await ctx.get("getApplication", {"appId": app["id"]})
            except UpstreamError as e:
                if e.status == 404:
                    return None
                raise

        now = anyio.current_time()
        half = now + (anyio.current_effective_deadline() - now) / 2
        found = await in_time("diagnostics login-failures app", read_app, _log, until=half)
        if found is None:
            return row | {"pass": False, "actual": "the app no longer exists"}
        unread = isinstance(found, Skipped)
        if unread:
            row[_APP_UNREAD] = found.reason
        label, status = _at(found, "label"), _at(found, "status")
        if isinstance(label, str) and label:
            row["app_name"] = labels[app["id"]] = _cap(label)
        inactive = isinstance(status, str) and status != "ACTIVE"
        if inactive:
            row["app_status"] = _cap(status)
        try:
            await ctx.get("getApplicationUser", {"appId": app["id"], "userId": uid})
        except UpstreamError as e:
            if e.status != 404:
                raise
            row |= {"pass": False, "actual": "not assigned now"}
        else:
            if inactive:
                return row | {"pass": False, "actual": "assigned now, but the app isn't active"}
            if unread:
                return row | {
                    "actual": "assigned now",
                    "note": "undecided: the app wasn't read, so it may be inactive (see skipped)",
                }
            row |= {
                "pass": True,
                "actual": "assigned now",
                "note": "assigned now, so it may have been fixed since the failure",
            }
        return row

    return job


def _enrollments(
    ctx: Context, uid: str, groups: Mapping[str, _Group], shared: dict[str, Any]
) -> Callable[[], Awaitable[dict[str, Any]]]:
    async def job() -> dict[str, Any]:
        body = await ctx.get("listAuthenticatorEnrollments", {"userId": uid})
        items = cast(list[Any], body) if isinstance(body, list) else []
        # The policy evaluation reads them too (the verification gate): one request.
        shared["enrollments"] = [cast(dict[str, Any], x) for x in items if isinstance(x, dict)]
        # Identical rows (Okta Verify on two devices) are one row with a count.
        counts = Counter(
            tuple(
                (k, _cap(v))
                for k in ("key", "type", "name", "status")
                if isinstance(v := i.get(k), str)
            )
            for i in cast(list[dict[str, Any]], [x for x in items if isinstance(x, dict)])
        )
        enrolled = [dict(r) | ({"count": n} if n > 1 else {}) for r, n in counts.items()][
            :_ENROLLMENTS_SHOWN
        ]
        failing = Counter[str]()
        methods = Counter[str]()
        for cause in ("mfa_failed", "mfa_abandoned"):
            if cause in groups:
                failing.update(_credential_types(groups[cause].events))
                methods.update(_authenticators(groups[cause].events))
        row: dict[str, Any] = {"check": "authenticator_enrollment", "enrolled": enrolled}
        active = [e for e in enrolled if e.get("status") == "ACTIVE"]
        row["pass"] = bool(active)
        if not active:
            row["note"] = "no active authenticator enrollment: the user may need to enroll one"
        if failing:
            row["failing_credential_types"] = dict(failing.most_common(_TOP))
        if methods:
            row["failing_authenticators"] = dict(methods.most_common(_TOP))
        return row

    return job


def _blocks(ctx: Context, uid: str) -> Callable[[], Awaitable[dict[str, Any]]]:
    async def job() -> dict[str, Any]:
        body = await ctx.get("listUserBlocks", {"id": uid})
        items = cast(list[Any], body) if isinstance(body, list) else []
        blocks = [
            {k: _cap(v) for k in ("type", "appliesTo") if isinstance(v := i.get(k), str)}
            for i in cast(list[dict[str, Any]], [x for x in items if isinstance(x, dict)])
        ][:_TOP]
        row: dict[str, Any] = {"check": "sign_in_blocks", "pass": not blocks, "actual": blocks}
        if any(b.get("appliesTo") == "UNKNOWN_DEVICES" for b in blocks):
            row["note"] = "blocked from unknown devices only; a known device can still sign in"
        return row

    return job


def _headline(
    user: Mapping[str, Any],
    groups: Mapping[str, _Group],
    evaluations: list[dict[str, Any]],
    *,
    cut: bool,
) -> str:
    status = _str(user.get("status"))
    if status in _STATUS_NOTES and status != "PASSWORD_EXPIRED":
        return f"Account is {status}: {_STATUS_NOTES[status]}."
    if not groups:
        if cut:
            return (
                f"No failed sign-ins among the newest {MAX_EVENTS} events read; the window has "
                "more: narrow since and until."
            )
        return "No failed sign-ins for this user in the window."
    first = min(groups.values(), key=_order)
    count = len(first.events)
    more = len(groups) - 1
    tail = f"; {more} other cause{'s' if more != 1 else ''}" if more else ""
    head = (
        f"Most likely: {CAUSES[first.cause][1]} ({count} event{'s' if count != 1 else ''}){tail}."
    )
    if first.cause in ("sign_on_policy_deny", "other_policy_deny") and evaluations:
        # The newest denial's own reason only, never an older one's.
        reason = next(
            (r["reason"] for r in evaluations[0].get("rules", ()) if r.get("reason")), None
        )
        if reason:
            head += f" Newest denial: {reason}."
    return head


def _fit(result: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    """`result` within `max_bytes` (less a share for the envelope): the policy evaluation is
    the part that can grow, so its detail goes first, least useful first: candidates past the
    closest one, then undecided rows (their counts stay), then older denials."""
    budget = int(max_bytes * _BUDGET_SHARE)

    def size() -> int:
        return len(json.dumps(result, separators=(",", ":")))

    evaluations = cast(list[dict[str, Any]], result.get("policy_evaluation", []))
    rules = [r for e in evaluations for r in cast(list[dict[str, Any]], e.get("rules", []))]
    steps: list[Callable[[], None]] = []

    def one_candidate() -> None:
        for r in rules:
            if len(r.get("candidates", [])) > 1:
                r.setdefault("candidates_total", len(r["candidates"]))
                r["candidates"] = r["candidates"][:1]

    def no_undecided() -> None:
        for holder in [*rules, *(c for r in rules for c in r.get("candidates", []))]:
            if "undecided" in holder:
                holder["undecided_count"] = len(holder.pop("undecided"))

    def newest_only() -> None:
        if len(evaluations) > 1:
            del evaluations[1:]

    def summary_only() -> None:
        # Last resort: the evaluation's verdicts without their rows.
        result["policy_evaluation"] = [
            {k: e[k] for k in ("rule_ids", "count", "last_seen") if k in e}
            | {
                "rules": [
                    {k: r[k] for k in ("policy", "rule", "kind", "reason") if k in r}
                    for r in cast(list[dict[str, Any]], e.get("rules", []))
                ]
            }
            for e in evaluations[:1]
        ]

    def drop_evaluation() -> None:
        result.pop("policy_evaluation", None)
        result["policy_evaluation_omitted"] = "too large for the size limit"

    def fewer_causes() -> None:
        causes = cast(list[dict[str, Any]], result.get("causes", []))
        for c in causes:
            for name in _EXTRACT:
                c.pop(name, None)
        result.pop("password_policy", None)

    def minimal() -> None:
        # Near the smallest MCP_MAX_BYTES: the answer, and what it rests on, in one line each.
        kept = {
            "headline": result.get("headline"),
            "user": {
                k: v
                for k, v in cast(dict[str, Any], result.get("user", {})).items()
                if k in ("id", "status", "found")
            },
            "causes": [
                {k: c[k] for k in ("cause", "count") if k in c}
                for c in cast(list[dict[str, Any]], result.get("causes", []))
            ],
            "note": "most detail was dropped to fit the size limit (MCP_MAX_BYTES)",
        }
        if "skipped" in result:
            kept["skipped"] = sorted({s["check"] for s in result["skipped"]})
        result.clear()
        result.update(kept)

    def count_skipped() -> None:
        if "skipped" in result:
            result["skipped_count"] = len(result.pop("skipped"))

    steps += [
        one_candidate,
        no_undecided,
        newest_only,
        summary_only,
        drop_evaluation,
        fewer_causes,
        minimal,
        count_skipped,
    ]
    for step in steps:
        if size() <= budget:
            return result
        step()
        result["trimmed"] = True
    return result


# --- small helpers -----------------------------------------------------------------------


def _cap(text: str) -> str:
    return text if len(text) <= _TEXT_MAX else text[: _TEXT_MAX - 1] + "…"


def _scalar(value: object) -> str | int | float | bool | None:
    if isinstance(value, str):
        return _cap(value)
    if isinstance(value, bool | int | float):
        return value
    return None


def _top(values: Iterable[str]) -> dict[str, int]:
    return dict(Counter(v for v in values if v).most_common(_TOP))
