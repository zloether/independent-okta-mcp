"""Fetching for the policy evaluation of `diagnostics login-failures` (plan 9.1, slice 2).

Two waves, each of independent requests at once (bounded by the client's in-flight share):

1. the policies and rules the DENY events name by ID, the lists of global session and enrollment
   policies (for rules named without their policy), password policies when a password cause is
   present, network zones, the user's groups, group-membership changes since the oldest denial,
   the org's authenticators, and per denial the user's `user.authentication.verify` events just
   before it;
2. the rules of those listed policies, to find the rules named without a policy, and the
   methods of the authenticators the rules name or the user has enrolled.

Every lookup is optional: a scope the service app lacks, an Okta error or an ID that isn't one
gives `Missing` (its reason in `skipped`), and the checks that needed it are undecided. So does
one that runs out of time: each wave but the last may use `WAVE_SHARE` of the time the call has
left. Only IDs of the expected shape go into a path.
"""

import logging
import math
import re
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, cast

import anyio

from okta_mcp.exec.composite import Context, Skipped, cutoff, in_time
from okta_mcp.handlers import device_eval
from okta_mcp.handlers import policy_eval as pe
from okta_mcp.handlers.eval_model import iso, str_of

_log = logging.getLogger(__name__)

MAX_DENIALS = 3
"""Distinct denials (same rules and app) evaluated, newest first."""
WAVE_SHARE = 0.5
"""Of the time left, what one wave of optional lookups may use when another may follow it."""
_POLICY_ID = re.compile(r"[A-Za-z0-9]{1,64}")
_AUTHENTICATOR_ID = re.compile(r"aut[A-Za-z0-9]{17}")
_POLICIES_PER_TYPE = 50
_RULES_PER_POLICY = 200
_SCANNED_POLICIES = 20
_ZONES = 1000
_GROUPS = 2000
_MEMBERSHIP_EVENTS = 200
_VERIFY_EVENTS = 50
_VERIFY_LOOKBACK = timedelta(minutes=30)
_METHODS = 10
_ASSURANCE_ID = re.compile(r"dae[A-Za-z0-9]{17}")
_ASSURANCE = 20
_POSTURE = 200
_SCANNED_TYPES = ("OKTA_SIGN_ON", "MFA_ENROLL")
_PASSWORD = "PASSWORD"  # noqa: S105  (a policy type)
_PASSWORD_CAUSES = frozenset({"invalid_credentials", "locked_out", "password_expired"})


@dataclass(frozen=True)
class RuleRef:
    rule_id: str | None
    policy_id: str | None
    policy_name: str | None
    kind: str | None = None
    """A rule target's alternateId: its policy's kind ("User identification policy")."""


@dataclass
class DenialGroup:
    events: list[Mapping[str, Any]]
    """Newest first; `events[0]` is the one evaluated."""
    rule_ids: tuple[str, ...]
    app: Mapping[str, Any] | None

    @property
    def event(self) -> Mapping[str, Any]:
        return self.events[0]

    def refs(self) -> list[RuleRef]:
        out: list[RuleRef] = []
        for t in pe.targets(self.event):
            kind = t.get("type")
            detail = pe.as_dict(t.get("detailEntry"))
            if kind == "Rule":
                out.append(
                    RuleRef(
                        str_of(t.get("id")) or None,
                        str_of(detail.get("policyId")) or None,
                        str_of(detail.get("policyName")) or None,
                        str_of(t.get("alternateId")) or None,
                    )
                )
            elif isinstance(kind, str) and "Policy" in kind and str_of(t.get("id")):
                out.append(RuleRef(None, str_of(t.get("id")), str_of(t.get("displayName")) or None))
        return out


def app_ref(target: Mapping[str, Any]) -> dict[str, Any]:
    """An `AppInstance` event target as `id`, `name` and `type`. Okta records the app's label
    in `alternateId` and its type ("Bookmark App", "OpenID Connect Client") in `displayName`."""
    out: dict[str, Any] = {}
    for key, source in (("id", "id"), ("name", "alternateId"), ("type", "displayName")):
        # Okta sometimes records "unknown" for a label it couldn't resolve: no name, not that.
        if (value := str_of(target.get(source))) and not (key == "name" and value == "unknown"):
            out[key] = pe.clip(value)
    return out


def denial_groups(events: Sequence[Mapping[str, Any]]) -> list[DenialGroup]:
    """DENYs grouped by the rules they name and their app, newest group first."""
    groups: dict[tuple[tuple[str, ...], str | None], DenialGroup] = {}
    for e in events:  # newest first
        ts = pe.targets(e)
        rules = tuple(sorted(str_of(t.get("id")) for t in ts if t.get("type") == "Rule"))
        app = next((t for t in ts if t.get("type") == "AppInstance"), None)
        key = (rules, str_of(app.get("id")) if app else None)
        if key not in groups:
            groups[key] = DenialGroup([], rules, app)
        elif (
            app is not None
            and "name" not in app_ref(groups[key].app or {})
            and "name" in app_ref(app)
        ):
            # The newest event may not have recorded the app's label; an older one may have.
            # Only the label is taken: the rest stays the evaluated event's.
            groups[key].app = {**(groups[key].app or {}), "alternateId": app["alternateId"]}
        groups[key].events.append(e)
    return list(groups.values())


@dataclass(frozen=True)
class _Read:
    """A list Okta returned."""

    items: list[dict[str, Any]]
    cut: bool = False
    """It had more than its cap: `items` may be incomplete."""


@dataclass(frozen=True)
class Evaluation:
    denials: list[dict[str, Any]]
    password: dict[str, Any] | None
    """The password policy section; None when no cause calls for it."""
    skipped: dict[str, str]
    """Lookup → why it wasn't made."""


@dataclass(frozen=True)
class _Scan:
    """Where to look for the rules that events name without their policy."""

    policy_ids: list[str] = field(default_factory=list[str])
    """Global session and enrollment policies, those the events name first."""
    unlisted: list[str] = field(default_factory=list[str])
    """Why a list to scan wasn't read: a rule not found in the rest isn't known to be absent."""


_NOT_READ = pe.Missing("not read")


class _Fetch:
    """One evaluation's lookups: each result, `Missing` until it is read, and why any failed."""

    def __init__(self, ctx: Context, uid: str) -> None:
        self._ctx = ctx
        self._uid = uid
        self._until = math.inf
        """When the current wave's lookups are given up."""
        self.skipped: dict[str, str] = {}
        self.policies: dict[str, Mapping[str, Any] | pe.Missing] = {}
        self.rules: dict[str, _Read | pe.Missing] = {}
        """By policy ID."""
        self.listed: dict[str, _Read | pe.Missing] = {}
        """Policies by type."""
        self.zones: _Read | pe.Missing = _NOT_READ
        self.groups: _Read | pe.Missing = _NOT_READ
        self.membership: _Read | pe.Missing = _NOT_READ
        self.authenticators: _Read | pe.Missing = _NOT_READ
        self.verify: _Read | pe.Missing = _NOT_READ
        self.methods: dict[str, _Read | pe.Missing] = {}
        """By authenticator ID."""
        self.assurance: dict[str, Mapping[str, Any] | pe.Missing] = {}
        self.posture: Mapping[str, Mapping[str, Any]] | pe.Missing | None = None
        self.posture_incomplete: str | None = None

    # --- waves ---------------------------------------------------------------------------

    def _wave(self, share: float = WAVE_SHARE) -> None:
        self._until = cutoff(share)

    async def named_by_events(
        self,
        chosen: Sequence[DenialGroup],
        policy_ids: Sequence[str],
        *,
        scan: bool,
        password: bool,
    ) -> None:
        """Wave 1: what the events name and the user's own state. The last one when there is no
        denial to evaluate."""
        self._wave(WAVE_SHARE if chosen else 1.0)
        async with anyio.create_task_group() as tg:
            for pid in policy_ids:
                tg.start_soon(self._get_policy, pid)
                tg.start_soon(self._get_rules, pid)
            if scan:
                for kind in _SCANNED_TYPES:
                    tg.start_soon(self._list_policies, kind)
            if password:
                tg.start_soon(self._list_policies, _PASSWORD)
            if chosen:
                tg.start_soon(self._get_zones)
                tg.start_soon(self._get_membership, chosen)
                tg.start_soon(self._get_authenticators)
                tg.start_soon(self._get_verify, chosen)
            tg.start_soon(self._get_groups)

    def scan(self, names: Collection[str | None]) -> _Scan:
        """The listed policies to search, `names` (what the events call them) first."""
        out = _Scan()
        for kind in _SCANNED_TYPES:
            found = self.listed[kind]
            if isinstance(found, pe.Missing):
                out.unlisted.append(f"the {kind} policies weren't read ({found.reason})")
                continue
            items = sorted(found.items, key=lambda p: p.get("name") not in names)
            out.policy_ids.extend(
                pid for p in items[:_SCANNED_POLICIES] if (pid := str_of(p.get("id")))
            )
            for p in items:
                # A listed policy stands in for a `getPolicy` that failed for the same ID.
                pid = str_of(p.get("id"))
                if isinstance(self.policies.get(pid, _NOT_READ), pe.Missing):
                    self.policies[pid] = p
        return out

    async def named_by_rules(
        self,
        policy_ids: Sequence[str],
        scan: _Scan,
        enrolled: Sequence[Mapping[str, Any]] | pe.Missing,
    ) -> None:
        """Wave 2: the rules of the policies to scan, the methods of the authenticators the
        rules name or the user has enrolled, and the device assurance policies the rules name
        (slice 3), those of the rules this wave reads in a wave of their own."""
        assurance = self._assurance_named(policy_ids)
        self._wave()
        async with anyio.create_task_group() as tg:
            for pid in scan.policy_ids:
                if pid not in self.rules:
                    tg.start_soon(self._get_rules, pid)
            for aid in self._authenticator_ids(policy_ids, enrolled)[:_METHODS]:
                tg.start_soon(self._get_methods, aid)
            for aid in assurance[:_ASSURANCE]:
                tg.start_soon(self._get_assurance, aid)
        more = [a for a in self._assurance_named(scan.policy_ids) if a not in assurance]
        if room := more[: max(0, _ASSURANCE - len(assurance))]:
            self._wave()
            async with anyio.create_task_group() as tg:
                for aid in room:
                    tg.start_soon(self._get_assurance, aid)
        for aid in [*assurance, *more][_ASSURANCE:]:
            self.assurance[aid] = self._missing(
                "device assurance", f"more than {_ASSURANCE} assurance policies"
            )

    async def posture_checks(self) -> None:
        """Wave 3, only when an assurance policy requires advanced posture checks: their
        definitions (custom and built-in), for names and remediation text. An org without
        posture checks makes no request here and needs no scope for them."""
        read = [a for a in self.assurance.values() if not isinstance(a, pe.Missing)]
        if not device_eval.posture_check_names(read):
            return
        found: dict[str, _Read | pe.Missing] = {}

        async def one(key: str, operation: str) -> None:
            found[key] = await self._list("device posture checks", operation, cap=_POSTURE)

        self._wave(1.0)  # the last one
        async with anyio.create_task_group() as tg:
            tg.start_soon(one, "custom", "listDevicePostureChecks")
            tg.start_soon(one, "builtin", "listDefaultDevicePostureChecks")
        partial = sorted(k for k, v in found.items() if isinstance(v, pe.Missing) or v.cut)
        if partial:
            self.posture_incomplete = (
                f"the {' and '.join(partial)} posture check list wasn't fully read"
            )
        custom, builtin = (_index(found[k], "variableName") for k in ("custom", "builtin"))
        if isinstance(custom, pe.Missing):
            self.posture = custom if isinstance(builtin, pe.Missing) else builtin
        else:
            self.posture = custom if isinstance(builtin, pe.Missing) else {**custom, **builtin}

    def _authenticator_ids(
        self, policy_ids: Sequence[str], enrolled: Sequence[Mapping[str, Any]] | pe.Missing
    ) -> list[str]:
        """The authenticators the rules name or the user has enrolled."""
        known = _index(self.authenticators, "key")
        if isinstance(known, pe.Missing):
            return []
        keys: set[str] = set()
        for r in self._rules_of(policy_ids):
            keys |= pe.authenticator_ids_named(r)
        if not isinstance(enrolled, pe.Missing):
            keys |= {str_of(e.get("key")) for e in enrolled if e.get("status") == "ACTIVE"}
        ids = [str_of(known[k].get("id")) for k in sorted(keys) if k in known]
        return [a for a in ids if _AUTHENTICATOR_ID.fullmatch(a)]

    def _assurance_named(self, policy_ids: Sequence[str]) -> list[str]:
        """The device assurance policies those policies' rules name, each once."""
        return sorted({a for r in self._rules_of(policy_ids) for a in pe.assurance_ids_named(r)})

    def _rules_of(self, policy_ids: Sequence[str]) -> list[dict[str, Any]]:
        read = [self.rules.get(pid) for pid in policy_ids]
        return [r for found in read if isinstance(found, _Read) for r in found.items]

    # --- lookups -------------------------------------------------------------------------

    def _missing(self, what: str, reason: str) -> pe.Missing:
        self.skipped.setdefault(what, reason)
        return pe.Missing(reason)

    async def _guard[T](self, what: str, job: Callable[[], Awaitable[T]]) -> T | pe.Missing:
        """`job()`, or `Missing` with the reason any lookup failure gives."""
        found = await in_time(
            f"diagnostics login-failures {what}",
            job,
            _log,
            until=self._until,
            invalid="an ID from the event isn't one this server sends to Okta",
        )
        return self._missing(what, found.reason) if isinstance(found, Skipped) else found

    async def _list(
        self,
        what: str,
        operation: str,
        path: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        *,
        cap: int,
    ) -> _Read | pe.Missing:
        async def job() -> _Read:
            items, more = await self._ctx.items(operation, path, params, mode="link", max_items=cap)
            return _Read([pe.as_dict(x) for x in items], bool(more))

        return await self._guard(what, job)

    async def _get_policy(self, pid: str) -> None:
        if not _POLICY_ID.fullmatch(pid):
            self.policies[pid] = self._missing("policy", "a policy ID on the event isn't one")
            return
        found = await self._guard("policy", lambda: self._ctx.get("getPolicy", {"policyId": pid}))
        if isinstance(found, dict):
            self.policies[pid] = cast(dict[str, Any], found)
        else:
            missing = isinstance(found, pe.Missing)
            self.policies[pid] = found if missing else pe.Missing("policy not read")

    async def _get_rules(self, pid: str) -> None:
        if not _POLICY_ID.fullmatch(pid):
            self.rules[pid] = self._missing("policy rules", "a policy ID on the event isn't one")
            return
        self.rules[pid] = await self._list(
            "policy rules", "listPolicyRules", {"policyId": pid}, cap=_RULES_PER_POLICY
        )

    async def _list_policies(self, kind: str) -> None:
        self.listed[kind] = await self._list(
            f"{kind} policies", "listPolicies", params={"type": kind}, cap=_POLICIES_PER_TYPE
        )

    async def _get_zones(self) -> None:
        self.zones = await self._list("network zones", "listNetworkZones", cap=_ZONES)

    async def _get_groups(self) -> None:
        self.groups = await self._list(
            "user groups", "listUserGroups", {"id": self._uid}, cap=_GROUPS
        )

    async def _get_membership(self, chosen: Sequence[DenialGroup]) -> None:
        """Group changes since the oldest denial."""
        firsts = _times(g.events[-1] for g in chosen)
        if not firsts:
            self.membership = _Read([])
            return
        params = {
            "filter": f'eventType sw "group.user_membership." and target.id eq "{self._uid}"',
            "since": iso(min(firsts)),
            "sortOrder": "DESCENDING",
            "limit": str(_MEMBERSHIP_EVENTS + 1),
        }
        self.membership = await self._list(
            "group membership changes", "listLogEvents", params=params, cap=_MEMBERSHIP_EVENTS
        )

    async def _get_authenticators(self) -> None:
        self.authenticators = await self._list("authenticators", "listAuthenticators", cap=100)

    async def _get_verify(self, chosen: Sequence[DenialGroup]) -> None:
        # One query over every denial's lookback window (the System Log's rate limit is low);
        # each denial takes its own window in memory.
        times = _times(g.event for g in chosen)
        if not times:
            self.verify = pe.Missing("the denials have no timestamp")
            return
        params = {
            "filter": f'eventType eq "user.authentication.verify" and actor.id eq "{self._uid}"',
            "since": iso(min(times) - _VERIFY_LOOKBACK),
            "until": iso(max(times) + timedelta(seconds=1)),
            "sortOrder": "DESCENDING",
            "limit": str(_VERIFY_EVENTS + 1),
        }
        self.verify = await self._list(
            "verify events", "listLogEvents", params=params, cap=_VERIFY_EVENTS
        )

    async def _get_methods(self, aid: str) -> None:
        self.methods[aid] = await self._list(
            "authenticator methods", "listAuthenticatorMethods", {"authenticatorId": aid}, cap=50
        )

    async def _get_assurance(self, aid: str) -> None:
        # IDs from Okta, shape-checked.
        if not _ASSURANCE_ID.fullmatch(aid):
            self.assurance[aid] = self._missing(
                "device assurance", "an assurance ID in a rule isn't one"
            )
            return
        found = await self._guard(
            "device assurance",
            lambda: self._ctx.get("getDeviceAssurancePolicy", {"deviceAssuranceId": aid}),
        )
        self.assurance[aid] = found if isinstance(found, pe.Missing) else pe.as_dict(found)

    # --- what the evaluator reads --------------------------------------------------------

    def groups_now(self) -> frozenset[str] | pe.Missing:
        if isinstance(self.groups, pe.Missing):
            return self.groups
        return frozenset(str_of(g.get("id")) for g in self.groups.items) - {""}

    def facts(
        self, user: Mapping[str, Any], enrolled: Sequence[Mapping[str, Any]] | pe.Missing
    ) -> pe.Facts:
        if isinstance(self.membership, pe.Missing):
            membership: Sequence[Mapping[str, Any]] | pe.Missing = self.membership
        elif self.membership.cut:
            membership = pe.Missing("more group membership changes than were read")
        else:
            membership = self.membership.items
        return pe.Facts(
            user=user,
            zones=_index(self.zones, "id"),
            groups_now=self.groups_now(),
            groups_complete=not _is_cut(self.groups),
            membership_events=membership,
            authenticators=_index(self.authenticators, "key"),
            methods={aid: _index(found, "type") for aid, found in self.methods.items()},
            enrollments=enrolled,
            assurance=self.assurance,
            posture_checks=self.posture,
            posture_incomplete=self.posture_incomplete,
        )


async def evaluate(
    ctx: Context,
    user: Mapping[str, Any],
    deny_events: Sequence[Mapping[str, Any]],
    causes: Mapping[str, int],
    enrollments: Callable[[], Awaitable[Sequence[Mapping[str, Any]] | pe.Missing]],
    now: datetime,
) -> Evaluation:
    """`enrollments` waits for the user's enrollments, which the slice-1 follow-up reads: wave 1
    runs alongside it, and only wave 2 waits."""
    groups = denial_groups(deny_events)
    chosen = groups[:MAX_DENIALS]
    refs = [r for g in chosen for r in g.refs()]
    unplaced = [r for r in refs if r.rule_id and not r.policy_id]
    need_password = (
        bool(causes.keys() & _PASSWORD_CAUSES) or user.get("status") == "PASSWORD_EXPIRED"
    )
    if not chosen and not need_password:
        return Evaluation([], None, {})
    policy_ids = sorted({r.policy_id for r in refs if r.policy_id})

    fetch = _Fetch(ctx, cast(str, user["id"]))
    await fetch.named_by_events(chosen, policy_ids, scan=bool(unplaced), password=need_password)
    enrolled = await enrollments()
    scan = fetch.scan({r.policy_name for r in unplaced}) if unplaced else _Scan()
    await fetch.named_by_rules(policy_ids, scan, enrolled)
    await fetch.posture_checks()

    facts = fetch.facts(user, enrolled)
    out = [_evaluate_group(g, fetch, scan, facts) for g in chosen]
    if len(groups) > MAX_DENIALS:
        out.append({"not_evaluated": len(groups) - MAX_DENIALS, "note": "older distinct denials"})
    password = _password(fetch, user, causes, now) if need_password else None
    return Evaluation(out, password, fetch.skipped)


def _password(
    fetch: _Fetch, user: Mapping[str, Any], causes: Mapping[str, int], now: datetime
) -> dict[str, Any]:
    found = fetch.listed[_PASSWORD]
    if isinstance(found, pe.Missing):
        return {"evaluated": False, "note": found.reason}
    current = fetch.groups_now()
    return pe.password_policy(
        found.items,
        None if isinstance(current, pe.Missing) else current,
        user,
        causes,
        now,
        complete=not _is_cut(fetch.groups) and not found.cut,
    )


def _evaluate_group(
    group: DenialGroup, fetch: _Fetch, scan: _Scan, facts: pe.Facts
) -> dict[str, Any]:
    event = group.event
    t = pe.time_of(event.get("published"))
    verify, by = _match_verify(event, _window(fetch.verify, t))
    denial = pe.Denial(event=event, at=t, verify_events=verify, verify_by=by)
    if isinstance(facts.groups_now, pe.Missing):
        denial.groups_note = facts.groups_now.reason
    elif isinstance(facts.membership_events, pe.Missing):
        denial.groups_at = facts.groups_now
        denial.groups_note = (
            f"group membership as of now ({facts.membership_events.reason}): a group the rule "
            "needs that the user isn't in now is undecided"
        )
        facts = replace(facts, groups_complete=False)
    else:
        denial.groups_at = pe.groups_at(facts.groups_now, facts.membership_events, t)
    resolved: list[tuple[Mapping[str, Any], list[Mapping[str, Any]], Mapping[str, Any]]] = []
    unresolved: list[dict[str, Any]] = []
    for ref in group.refs():
        found = _resolve(ref, fetch, scan)
        if isinstance(found, str):
            unresolved.append(
                {
                    k: v
                    for k, v in (
                        ("rule_id", ref.rule_id),
                        ("policy_id", ref.policy_id),
                        ("policy_name", ref.policy_name),
                        ("reason", found),
                    )
                    if v
                }
            )
        else:
            resolved.append(found)
    denial.mfa_policy = next((p for p, _, _ in resolved if p.get("type") == "MFA_ENROLL"), None)
    out: dict[str, Any] = {
        "rule_ids": pe.clip(list(group.rule_ids)),
        "count": len(group.events),
        "first_seen": group.events[-1].get("published"),
        "last_seen": event.get("published"),
    }
    if group.app is not None:
        out["app"] = app_ref(group.app)
    out["rules"] = [pe.diagnose_rule(p, rs, r, denial, facts) for p, rs, r in resolved]
    if unresolved:
        out["unresolved"] = unresolved
    if denial.groups_note:
        out["groups_note"] = denial.groups_note
    notes = [
        f"policy {pid} has more rules than were read ({_RULES_PER_POLICY}): candidates and the "
        "rule itself may be missing"
        for pid in sorted({str_of(p.get("id")) for p, _, _ in resolved} - {""})
        if _is_cut(fetch.rules.get(pid))
    ]
    if any(_is_cut(found) for found in fetch.listed.values()) and any(
        u.get("reason", "").startswith("rule not found") for u in unresolved
    ):
        notes.append(f"more than {_POLICIES_PER_TYPE} policies of a type: not all were searched")
    if _is_cut(fetch.zones):
        notes.append(f"more than {_ZONES} network zones: a zone not read is undecided")
    if notes:
        out["notes"] = notes
    out["verify_events_matched_by"] = by
    changed: list[dict[str, Any]] = []
    for p, rs, _ in resolved:
        changed += pe.changed_after(t, [p], "policy") + pe.changed_after(t, rs, "rule")
    if not isinstance(facts.zones, pe.Missing):
        named = {
            z
            for _, rs, r in resolved
            for c in (r, *rs)
            for side in ("include", "exclude")
            for z in pe.str_ids(pe.at(c, f"conditions.network.{side}"))
        }
        changed += pe.changed_after(
            t, [facts.zones[z] for z in sorted(named) if z in facts.zones], "zone"
        )
    if changed:
        out["changed_after_event"] = changed[:20]
        out["changed_note"] = (
            "read as of now: these changed after the denial, so may differ from what applied"
        )
    return out


def _resolve(
    ref: RuleRef, fetch: _Fetch, scan: _Scan
) -> tuple[Mapping[str, Any], list[Mapping[str, Any]], Mapping[str, Any]] | str:
    """(policy, its rules in priority order, the rule), or why not."""

    def ordered(pid: str) -> list[Mapping[str, Any]] | str:
        found = fetch.rules.get(pid, _NOT_READ)
        if isinstance(found, pe.Missing):
            return found.reason
        return sorted(found.items, key=_priority)

    if ref.policy_id:
        p = fetch.policies.get(ref.policy_id, _NOT_READ)
        if isinstance(p, pe.Missing):
            return p.reason
        rs = ordered(ref.policy_id)
        if isinstance(rs, str):
            return rs
        if ref.rule_id is None:
            # A policy named without a rule: its context, through its highest-priority rule.
            if not rs:
                return "the policy has no rules"
            return p, rs, rs[0]
        rule = next((r for r in rs if r.get("id") == ref.rule_id), None)
        return (p, rs, rule) if rule else "rule not in its policy now"
    reasons: list[str] = []
    for pid in scan.policy_ids:
        rs = ordered(pid)
        if isinstance(rs, str):
            reasons.append(rs)
            continue
        rule = next((r for r in rs if r.get("id") == ref.rule_id), None)
        if rule is not None:
            found = fetch.policies.get(pid, _NOT_READ)
            if isinstance(found, pe.Missing):
                return "the rule's policy wasn't read"
            return found, rs, rule
    if reasons:
        return reasons[0]
    why = "rule not found in the global session or enrollment policies"
    if scan.unlisted:
        why = f"the rule may exist: {scan.unlisted[0]}"
    if ref.kind and ref.kind != "unknown":
        why += f" (the event names its policy as a {pe.clip(ref.kind)!r})"
    return why


def _priority(rule: Mapping[str, Any]) -> int:
    value = rule.get("priority")
    return value if isinstance(value, int) else 10**9


def _match_verify(
    event: Mapping[str, Any], found: list[dict[str, Any]] | pe.Missing
) -> tuple[list[dict[str, Any]] | pe.Missing, str | None]:
    """Only verify events of the same sign-in count: same transaction, else same root session."""
    if isinstance(found, pe.Missing):
        return found, None
    for by, path in (
        ("transaction.id", "transaction.id"),
        ("rootSessionId", "authenticationContext.rootSessionId"),
    ):
        want = pe.at(event, path)
        if not want:
            continue
        matched = [e for e in found if pe.at(e, path) == want]
        if matched:
            return matched, by
    return [], None


def _window(found: _Read | pe.Missing, t: datetime | None) -> list[dict[str, Any]] | pe.Missing:
    """The verify events in one denial's lookback window. When the read stopped at its cap,
    newest first, a window reaching back past the oldest event read may be missing some."""
    if isinstance(found, pe.Missing):
        return found
    if t is None:
        return pe.Missing("the denial has no timestamp")
    if found.cut:
        read = _times(found.items)
        if not read or t - _VERIFY_LOOKBACK <= min(read):
            return pe.Missing(
                f"the user has more verify events than were read ({_VERIFY_EVENTS}); "
                "this denial's may be among those not read"
            )
    out: list[dict[str, Any]] = []
    for e in found.items:
        published = pe.time_of(e.get("published"))
        if published is not None and t - _VERIFY_LOOKBACK <= published <= t + timedelta(seconds=1):
            out.append(e)
    return out


def _index(found: _Read | pe.Missing, key: str) -> dict[str, dict[str, Any]] | pe.Missing:
    """The items by their `key`, those without one left out."""
    if isinstance(found, pe.Missing):
        return found
    return {k: x for x in found.items if (k := str_of(x.get(key)))}


def _is_cut(found: _Read | pe.Missing | None) -> bool:
    return isinstance(found, _Read) and found.cut


def _times(events: Iterable[Mapping[str, Any]]) -> list[datetime]:
    return [t for e in events if (t := pe.time_of(e.get("published"))) is not None]
