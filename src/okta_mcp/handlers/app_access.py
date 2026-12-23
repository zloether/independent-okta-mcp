"""`diagnostics app-access`: why one user has one app, or doesn't (plan 9.2).

Order of work:

1. The user (`getUser`, through the resolver's rules), then the app, by ID or exact label. One
   after the other, so a user the caller may not ask about answers before the app is read.
2. At the same time: the user's assignment, the user's groups and the app's groups. The name of
   the app's sign-on policy is read alongside this and 3, so a slow one holds up neither.
3. Assigned: the groups in both lists are what grants the app, and each one's membership is
   explained by its type or by the rules that manage it. Not assigned: the app's groups, each
   with the group rules that fill it.

What it doesn't claim: a rule's expression is never evaluated (Okta's evaluator can't be copied
faithfully), so a rule the user doesn't match is only named; and an empty answer from
`listGroupRulesForUserInGroup` isn't "added by hand", since an org without group rules gets the
same one. A list that failed or was cut is said to be, and "no path" is stated only when every
list was read whole. Only the assignment's own failure fails the call.
"""

import json
import logging
import re
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, cast

import anyio

from okta_mcp.attribution import record_target
from okta_mcp.exec.composite import Context, Skipped, in_time
from okta_mcp.exec.resolve import USER_ID, NotFound
from okta_mcp.handlers.eval_model import as_dict, as_list, at, clip, str_ids, str_of
from okta_mcp.okta.client import UpstreamError
from okta_mcp.registry.schema import InvalidArguments

_log = logging.getLogger(__name__)

APP_ID = re.compile(r"0oa[A-Za-z0-9]{17}")
GROUP_ID = re.compile(r"00g[A-Za-z0-9]{17}")
_POLICY_LINK = re.compile(r"/api/v1/policies/([A-Za-z0-9]{1,64})/?")
APP_NOT_FOUND = "no app has that ID or exact label"
APP_ID_ONLY = "arg 'app' must be an app ID (0oa…) here, not a label"
MAX_LIST = 1000
"""Groups and rules read from each list; the result says when there were more."""
_PAGE = "200"
_LABEL_MATCHES = 200
"""Apps whose name or label starts with the label given, looked through for the exact one."""
_SAME_LABEL_SHOWN = 5
_GROUPS_SHOWN = 20
_RULES_SHOWN = 5
_MEMBERSHIPS_CHECKED = 10
"""Granting groups whose rules are looked up: one request each."""
_BUDGET_SHARE = 0.85
"""Of `max_bytes`, what the result may fill, leaving room for the envelope and escaping."""

RULES_CUT = f"only {_RULES_SHOWN} of a group's rules are shown"

_OKTA_APPS = frozenset(
    {
        "flow",
        "okta_browser_plugin",
        "okta_enduser",
        "okta_flow_sso",
        "okta_iga_reviewer",
        "okta_oin_submission_tester_app",
        "saasure",
    }
)
"""Type names of Okta's own apps (`saasure` is the Admin Console), as seen live. Okta decides who
has them (everyone the dashboard, admins the Admin Console), and nothing on the app says so:
`implicitAssignment` is false and there may be no assignments. Listed by name, since catalog apps
that are assigned as any other also start with `okta_` (`okta_org2org`)."""

_CANT_TELL = frozenset({"implicit", "managed_by_okta"})
"""`access` values where the user may have the app without an assignment."""

_USER_OK = frozenset({"ACTIVE", "PASSWORD_EXPIRED", "RECOVERY"})
"""User statuses that don't take an app away (signing in may need a password change first)."""
_USER_NOTES: Mapping[str, str] = {
    "STAGED": "the account hasn't been activated",
    "PROVISIONED": "the user hasn't finished activating the account",
    "LOCKED_OUT": "locked out: no sign-in until unlocked",
    "SUSPENDED": "suspended by an admin: no sign-in until unsuspended",
    "DEPROVISIONED": "deactivated: Okta removes a deactivated user's app assignments",
}
_NO_ACCESS = frozenset({"DEPROVISIONED", "REVOKED", "UNASSIGNED"})
"""App user records left by a removal or an unmatched import: not an assignment, and nothing that
blocks a new one, so never a failing check."""
# App user status → (usable, meaning). None: can't be told from the status alone.
_ASSIGNMENT: Mapping[str, tuple[bool | None, str]] = {
    "ACTIVE": (True, ""),
    "PROVISIONED": (True, ""),
    "IMPLICIT": (None, "moved to implicit app assignment: whether it covers the user isn't told"),
    "STAGED": (None, "provisioning to the app is queued or hasn't succeeded"),
    "APPROVED": (None, "assigned but not provisioned; an admin may need to acknowledge it"),
    "IMPORTED": (None, "created by an import from the app"),
    "MATCHED": (None, "an imported account matched to this user; may need confirming"),
    "PENDING": (False, "provisioning is pending: the user can't use the app yet"),
    "UNASSIGNED": (None, "imported from the app, but not matched to the user"),
    "SUSPENDED": (False, "suspended in the app"),
    "INACTIVE": (False, "not enabled to use the app"),
    "REVOKED": (None, "disabled, waiting for deprovisioning to be acknowledged"),
    "DEPROVISIONED": (None, "removed from the app by provisioning"),
}


async def run(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
    if ctx.users_rechecked and not APP_ID.fullmatch(str(args["app"])):
        # Embedded mode's authorizer sees the arg as sent and is asked again only about the
        # user, so a label would hide which app it is deciding on.
        raise InvalidArguments(APP_ID_ONLY)
    if APP_ID.fullmatch(str(args["app"])):
        # Before any lookup, so the audit line of a call that fails from here on names it.
        record_target("app", str(args["app"]))
    user = await ctx.user("user", args["user"])
    uid = user.get("id")
    if not isinstance(uid, str) or not USER_ID.fullmatch(uid):
        raise RuntimeError("the resolver returned a user without a valid ID")
    app = await _app(ctx, args["app"])
    record_target("app", cast(str, app["id"]))
    policy_id = _policy_id(app)
    named = anyio.Event()
    policy: list[Any] = []

    async def name_policy(pid: str) -> None:
        policy.append(
            await _in_time("sign_on_policy", lambda: ctx.get("getPolicy", {"policyId": pid}))
        )
        named.set()

    def start_name() -> None:
        if policy_id is not None:
            tg.start_soon(name_policy, policy_id)

    async def app_row(skipped: list[dict[str, str]]) -> dict[str, Any]:
        if policy_id is not None:
            await named.wait()
        return _app_row(app, policy_id, policy[0] if policy else None, skipped)

    result: dict[str, Any] = {}
    # Raised as is after the task group, as in `_diagnose`.
    failed: list[Exception] = []
    async with anyio.create_task_group() as tg:
        try:
            result = await _diagnose(ctx, user, app, start_name, app_row)
        except Exception as e:
            failed.append(e)
            tg.cancel_scope.cancel()
    if failed:
        raise failed[0]
    return result


async def _diagnose(
    ctx: Context,
    user: Mapping[str, Any],
    app: Mapping[str, Any],
    start_name: Callable[[], None],
    app_row: Callable[[list[dict[str, str]]], Awaitable[dict[str, Any]]],
) -> dict[str, Any]:
    """The result, with the app's row from `app_row`, asked for once everything else is read.
    `start_name` starts the read of its policy's name, in the caller's task group."""
    uid, app_id = cast(str, user["id"]), cast(str, app["id"])
    skipped: list[dict[str, str]] = []
    read: dict[str, Any] = {}
    # Raised as is after the task group, which would wrap it in an ExceptionGroup that the
    # executor's error mapping can't see.
    failed: list[Exception] = []

    async def assignment() -> None:
        try:
            read["assignment"] = await _assignment(ctx, app_id, uid)
        except Exception as e:
            failed.append(e)
            tg.cancel_scope.cancel()  # nothing else is worth waiting for

    async def optional(name: str, job: Callable[[], Awaitable[Any]]) -> None:
        read[name] = await _in_time(name, job)

    async with anyio.create_task_group() as tg:
        tg.start_soon(assignment)
        tg.start_soon(optional, "user_groups", lambda: _user_groups(ctx, uid))
        tg.start_soon(optional, "app_groups", lambda: _app_groups(ctx, app_id))
        # Last: near a rate limit, the least useful read is the one to go without.
        start_name()
    if failed:
        raise failed[0]

    record = cast(dict[str, Any] | None, read["assignment"])
    status = None if record is None else record.get("status")
    implicit = status == "IMPLICIT" or at(app, "settings.implicitAssignment") is True
    assigned = None if status in _NO_ACCESS or status == "IMPLICIT" else record
    unread: set[str] = set()
    lists: dict[str, dict[str, dict[str, Any]]] = {}
    for name in ("user_groups", "app_groups"):
        found = read[name]
        if isinstance(found, Skipped):
            skipped.append({"check": name, "reason": found.reason})
            lists[name] = {}
            unread.add(name)
            continue
        lists[name], cut = cast(tuple[dict[str, dict[str, Any]], bool], found)
        if cut:
            skipped.append({"check": name, "reason": f"only the first {MAX_LIST} were read"})
            unread.add(name)
    mine, granting = lists["user_groups"], lists["app_groups"]
    common = [g for g in granting if g in mine]

    result: dict[str, Any] = {
        "headline": "",
        "user": _user(user),
        "app": {},  # last: its policy's name may still be on its way
    }
    if record is not None:
        result["assignment"] = _assignment_row(record)
    if assigned is not None:
        result["access"] = "assigned"
        # The user's own copy of a group carries its name and type whatever the other embeds.
        result["paths"], whole = await _paths(
            ctx, uid, assigned, [mine[g] for g in common], skipped
        )
        if not whole:
            unread.add("group_membership")
        if len(common) > _GROUPS_SHOWN:
            result["paths_total"] = len(result["paths"]) - _GROUPS_SHOWN + len(common)
    else:
        result["access"] = _unassigned(app, implicit)
        if common:
            result["in_granting_groups"] = [_group(mine[g]) for g in common[:_GROUPS_SHOWN]]
            if len(common) > _GROUPS_SHOWN:
                result["in_granting_groups_total"] = len(common)
        others = [granting[g] for g in granting if g not in mine]
        # Without the user's whole group list, a group not in it may still be the user's.
        name = "app_groups" if "user_groups" in unread else "would_grant"
        if not await _would_grant(ctx, uid, others, name, result, skipped):
            unread.add("group_rules")
        for name in ("in_granting_groups", "would_grant", "app_groups"):
            if f"{name}_total" in result:
                reason = f"only {_GROUPS_SHOWN} are shown"
                skipped.append({"check": name, "reason": reason})
                unread.add("groups_shown")
    result["app"] = await app_row(skipped)
    result["checks"] = _checks(user, app, record)
    if skipped:
        result["skipped"] = skipped
    result["complete"] = not unread
    groups_read = not unread & {"user_groups", "app_groups"}
    result["headline"] = _headline(result, assigned, common, len(granting), groups_read=groups_read)
    result["notes"] = _notes(result)
    return _fit(result, ctx.max_bytes)


# --- reads -------------------------------------------------------------------------------


async def _in_time[T](name: str, job: Callable[[], Awaitable[T]]) -> T | Skipped:
    return await in_time(f"diagnostics app-access {name}", job, _log)


async def _app(ctx: Context, value: object) -> dict[str, Any]:
    """The app `value` names: an ID, or the exact label (case-insensitive) of one app. Labels
    aren't unique, so several matches are refused with their IDs rather than picked from."""
    if not isinstance(value, str):
        raise InvalidArguments("arg 'app' must be a string")
    if APP_ID.fullmatch(value):
        try:
            app = as_dict(await ctx.get("getApplication", {"appId": value}))
        except UpstreamError as e:
            if e.status != 404:
                raise
            app = {}
        if app.get("id") != value:
            raise NotFound(APP_NOT_FOUND)
        return app
    if not value.strip():
        raise InvalidArguments("arg 'app' must not be empty")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidArguments("arg 'app' must be valid Unicode text") from None
    rows, more = await ctx.items(
        "listApplications",
        # Inactive apps too: left out by default, and "the app is inactive" is an answer.
        params={"q": value, "limit": _PAGE, "includeNonDeleted": "true"},
        mode="link",
        max_items=_LABEL_MATCHES,
    )
    found = {
        cast(str, a["id"]): a
        for a in map(as_dict, rows)
        if str_of(a.get("label")).lower() == value.lower() and APP_ID.fullmatch(str_of(a.get("id")))
    }
    if len(found) > 1:
        shown = ", ".join(list(found)[:_SAME_LABEL_SHOWN])
        raise InvalidArguments(f"{len(found)} apps have that label; pass one's ID: {shown}")
    if more:
        # An app past the cut may be the one, or share the label: neither can be ruled out.
        raise InvalidArguments("too many apps start with that label; pass the app's ID")
    if not found:
        raise NotFound(APP_NOT_FOUND)
    return next(iter(found.values()))


async def _assignment(ctx: Context, app_id: str, uid: str) -> dict[str, Any] | None:
    try:
        found = as_dict(await ctx.get("getApplicationUser", {"appId": app_id, "userId": uid}))
    except UpstreamError as e:
        if e.status == 404:
            return None
        raise
    if found.get("id") != uid:
        raise UpstreamError(200, "Okta's response is not the user's app assignment")
    return found


async def _user_groups(ctx: Context, uid: str) -> tuple[dict[str, dict[str, Any]], bool]:
    rows, more = await ctx.items("listUserGroups", {"id": uid}, mode="link", max_items=MAX_LIST)
    return _by_id(rows), more


async def _app_groups(ctx: Context, app_id: str) -> tuple[dict[str, dict[str, Any]], bool]:
    """The app's groups by ID, in Okta's order, each as the group `expand` embeds."""
    rows, more = await ctx.items(
        "listApplicationGroupAssignments",
        {"appId": app_id},
        {"limit": _PAGE, "expand": "group"},
        mode="link",
        max_items=MAX_LIST,
    )
    return {i: as_dict(at(r, "_embedded.group")) | {"id": i} for i, r in _by_id(rows).items()}, more


def _by_id(rows: list[Any]) -> dict[str, dict[str, Any]]:
    return {
        cast(str, r["id"]): r for r in map(as_dict, rows) if GROUP_ID.fullmatch(str_of(r.get("id")))
    }


# --- assigned: what grants it ------------------------------------------------------------


async def _paths(
    ctx: Context,
    uid: str,
    assigned: Mapping[str, Any],
    groups: list[dict[str, Any]],
    skipped: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], bool]:
    """Every path that grants the app, and whether each one is shown and explained."""
    paths: list[dict[str, Any]] = []
    if assigned.get("scope") == "USER":
        paths.append({"via": "direct"})
    rows: list[dict[str, Any]] = [
        {"via": "group", "group": _group(g)} for g in groups[:_GROUPS_SHOWN]
    ]
    looked_up = [i for i, g in enumerate(groups[:_GROUPS_SHOWN]) if g.get("type") == "OKTA_GROUP"]
    reasons: set[str] = set()

    async def explain(i: int) -> None:
        path = {"groupId": cast(str, groups[i]["id"]), "userId": uid}
        found = await _in_time("membership", lambda: ctx.get("listGroupRulesForUserInGroup", path))
        if isinstance(found, Skipped):
            reasons.add(found.reason)
            rows[i]["membership"] = "unknown"
            return
        rules = [_rule(r) for r in map(as_dict, as_list(found))]
        rows[i]["membership"] = "group_rule" if rules else "no_rule_found"
        if rules:
            rows[i]["rules"] = rules[:_RULES_SHOWN]
            if len(rules) > _RULES_SHOWN:
                rows[i]["rules_total"] = len(rules)

    for i, g in enumerate(groups[:_GROUPS_SHOWN]):
        kind = {"APP_GROUP": "imported", "BUILT_IN": "built_in"}.get(str_of(g.get("type")))
        rows[i]["membership"] = kind or "not_checked"
    async with anyio.create_task_group() as tg:
        for i in looked_up[:_MEMBERSHIPS_CHECKED]:
            tg.start_soon(explain, i)
    skipped += [{"check": "group_membership", "reason": r} for r in sorted(reasons)]
    if len(looked_up) > _MEMBERSHIPS_CHECKED:
        reason = f"only the first {_MEMBERSHIPS_CHECKED} groups' rules were looked up"
        skipped.append({"check": "group_membership", "reason": reason})
    if any("rules_total" in r for r in rows):
        reasons.add(RULES_CUT)
        skipped.append({"check": "group_membership", "reason": RULES_CUT})
    whole = not reasons and len(looked_up) <= _MEMBERSHIPS_CHECKED and len(groups) <= _GROUPS_SHOWN
    return paths + rows, whole


# --- not assigned: what would grant it ---------------------------------------------------


async def _would_grant(
    ctx: Context,
    uid: str,
    groups: list[dict[str, Any]],
    name: str,
    result: dict[str, Any],
    skipped: list[dict[str, str]],
) -> bool:
    """Adds, as `name`, the app's groups the user wasn't seen in, those an active rule fills
    first. Returns whether every group rule was read."""
    if not groups:
        return True
    found = await _in_time(
        "group_rules",
        lambda: ctx.items(
            "listGroupRules", params={"limit": _PAGE}, mode="link", max_items=MAX_LIST
        ),
    )
    rules: dict[str, list[dict[str, Any]]] = {}
    whole = False
    if isinstance(found, Skipped):
        skipped.append({"check": "group_rules", "reason": found.reason})
    else:
        whole = not found[1]
        if not whole:
            skipped.append(
                {"check": "group_rules", "reason": f"only the first {MAX_LIST} were read"}
            )
        for raw in map(as_dict, found[0]):
            row = _rule(raw)
            if uid in str_ids(at(raw, "conditions.people.users.exclude")):
                # Not `people.groups.exclude`: the spec says Okta doesn't support it yet.
                row["excludes_user"] = True
            for g in dict.fromkeys(str_ids(at(raw, "actions.assignUserToGroups.groupIds"))):
                rules.setdefault(g, []).append(row)

    def active(g: Mapping[str, Any]) -> int:
        return sum(r.get("status") == "ACTIVE" for r in rules.get(g["id"], ()))

    rows: list[dict[str, Any]] = []
    for g in sorted(groups, key=lambda g: -min(active(g), 1))[:_GROUPS_SHOWN]:
        row: dict[str, Any] = {"group": _group(g)}
        if mine := sorted(rules.get(g["id"], ()), key=_rule_order):
            row["rules"] = mine[:_RULES_SHOWN]
            if len(mine) > _RULES_SHOWN:
                row["rules_total"] = len(mine)
        rows.append(row)
    result[name] = rows
    if len(groups) > len(rows):
        result[f"{name}_total"] = len(groups)
    if any("rules_total" in r for r in rows):
        skipped.append({"check": "group_rules", "reason": RULES_CUT})
        whole = False
    return whole


def _rule_order(r: Mapping[str, Any]) -> tuple[bool, bool]:
    """Active rules first, and of those the ones that leave the user out: they are the answer."""
    return r.get("status") != "ACTIVE", "excludes_user" not in r


# --- rows --------------------------------------------------------------------------------


def _user(user: Mapping[str, Any]) -> dict[str, Any]:
    return _present({"id": user["id"], "login": at(user, "profile.login")}) | _present(
        {"status": user.get("status")}
    )


def _app_row(
    app: Mapping[str, Any], policy_id: str | None, policy: Any, skipped: list[dict[str, str]]
) -> dict[str, Any]:
    row = _present(
        {
            "id": app["id"],
            "label": app.get("label"),
            "type": app.get("name"),
            "sign_on_mode": app.get("signOnMode"),
            "status": app.get("status"),
        }
    )
    if policy_id is not None:
        row["sign_on_policy"] = _present({"id": policy_id, "name": at(policy, "name")})
        if isinstance(policy, Skipped):
            skipped.append({"check": "sign_on_policy", "reason": policy.reason})
    return row


def _group(g: Mapping[str, Any]) -> dict[str, Any]:
    return _present({"id": g["id"], "name": at(g, "profile.name"), "type": g.get("type")})


def _rule(r: Mapping[str, Any]) -> dict[str, Any]:
    """ID, name and status only: the expression can name profile attributes and values."""
    return _present({k: r.get(k) for k in ("id", "name", "status")})


def _assignment_row(a: Mapping[str, Any]) -> dict[str, Any]:
    return _present(
        {
            "scope": a.get("scope"),
            "status": a.get("status"),
            "assigned": a.get("created"),
            "status_changed": a.get("statusChanged"),
        }
    )


def _present(row: Mapping[str, Any]) -> dict[str, Any]:
    return {k: clip(v) for k, v in row.items() if isinstance(v, str) and v}


def _policy_id(app: Mapping[str, Any]) -> str | None:
    href = str_of(at(app, "_links.accessPolicy.href"))
    found = _POLICY_LINK.search(href)
    return found[1] if found and href.endswith(found[0]) else None


def _checks(
    user: Mapping[str, Any], app: Mapping[str, Any], assigned: Mapping[str, Any] | None
) -> list[dict[str, Any]]:
    status = str_of(user.get("status"))
    if status in _USER_OK:
        rows = [_check("user_status", status, True, None)]
    elif status in _USER_NOTES:
        rows = [_check("user_status", status, False, _USER_NOTES[status])]
    else:
        rows = [_check("user_status", status, None, "a status this server doesn't know")]
    status = str_of(app.get("status"))
    note = None if status == "ACTIVE" else "the app isn't active: nobody can open it"
    rows.append(_check("app_status", status, status == "ACTIVE", note))
    if assigned is not None:
        status = str_of(assigned.get("status"))
        ok, meaning = _ASSIGNMENT.get(status, (None, "a status this server doesn't know"))
        rows.append(_check("assignment_status", status, ok, meaning))
    if assigned is not None and at(app, "visibility.hide.web") is True:
        rows.append(
            _check(
                "dashboard_icon",
                "hidden",
                None,
                "the app's icon is hidden on the Okta dashboard, so the user won't see it there",
            )
        )
    return rows


def _check(name: str, actual: str, ok: bool | None, note: str | None) -> dict[str, Any]:
    # A string, not a tri-state boolean: the envelope prunes nulls.
    verdict = "undecided" if ok is None else "pass" if ok else "fail"
    row: dict[str, Any] = {"check": name, "actual": clip(actual) or "none", "result": verdict}
    return row | ({"note": note} if note else {})


def _unassigned(app: Mapping[str, Any], implicit: bool) -> str:
    """`access` for a user with no assignment: `not_assigned` only where that means no access."""
    if at(app, "settings.oauthClient.application_type") == "service":
        return "service_app"
    if app.get("name") in _OKTA_APPS:
        return "managed_by_okta"
    return "implicit" if implicit else "not_assigned"


def _headline(
    result: Mapping[str, Any],
    assigned: Mapping[str, Any] | None,
    common: list[str],
    app_groups: int,
    *,
    groups_read: bool,
) -> str:
    """The server's own words and counts only: no name an admin or user chose."""
    n = len(common)
    groups = f"{n} group{'s' if n != 1 else ''}"
    if assigned is not None:
        if assigned.get("scope") == "USER":
            head = "Assigned directly to the user"
            if n:
                head += f", who is also in {groups} assigned to the app"
        elif n:
            head = f"Assigned through {groups}"
        elif groups_read:
            head = "Assigned through a group, but the user is in none of the app's groups now"
        else:
            head = "Assigned through a group"
        if not groups_read:
            head += "; the group lists weren't fully read, so other groups may grant it too"
    elif result["access"] == "service_app":
        head = "An API service app: it has no user sign-in, so users don't get access to it"
    elif result["access"] == "managed_by_okta":
        head = (
            "Not assigned, but this is one of Okta's own apps, which Okta can open to users "
            "without an assignment: whether it does for this user can't be told"
        )
    elif result["access"] == "implicit":
        head = (
            "Not assigned, but the app uses implicit assignment, which Okta bases on role or "
            "group membership: whether it covers this user can't be told"
        )
    elif n and at(result, "user.status") in ("DEPROVISIONED", "STAGED"):
        head = (
            f"Not assigned: the user is in {groups} assigned to the app, but the account isn't "
            "active"
        )
    elif n:
        head = (
            f"Not assigned, though the user is in {groups} assigned to the app: the assignment "
            "may still be processing or have failed"
        )
    elif not groups_read:
        head = "Not assigned; whether a group should grant it couldn't be fully read"
    elif app_groups:
        s = "s" if app_groups != 1 else ""
        head = f"Not assigned: the user isn't in the app's {app_groups} group{s}"
    else:
        head = "Not assigned, and the app has no groups: it is assigned user by user"
    if at(result, "assignment.status") in _NO_ACCESS:
        head += ". Okta still has a record of the user in the app"
        head += "" if result["access"] in _CANT_TELL else ", but it gives no access"
    failing = [c for c in result["checks"] if c["result"] == "fail"]
    if failing:
        head += ". Blocked now by: " + ", ".join(c["check"] for c in failing)
    return head + "."


def _notes(result: Mapping[str, Any]) -> list[str]:
    notes = ["Read as things are now, not as they were when access changed."]
    paths = cast(list[dict[str, Any]], result.get("paths", []))
    if any(p.get("membership") == "no_rule_found" for p in paths):
        notes.append(
            "no_rule_found: no group rule manages the membership, so it was probably added by "
            "hand or through the API; Okta answers the same when the org has no group rules."
        )
    if at(result, "app.type") in _OKTA_APPS:
        notes.append(
            "Okta manages who has its own apps, such as the Admin Console by admin role: look "
            "there, not only at assignments, to change it."
        )
    if len(paths) > 1:
        notes.append("Every path must be removed to take the app away.")
    if result.get("would_grant"):
        notes.append(
            "Why a rule didn't add the user isn't evaluated: compare the rule's condition with "
            "the user's profile. An APP_GROUP's members are changed in its source directory or "
            "app, not in Okta."
        )
        blocked = {c["check"] for c in result["checks"] if c["result"] == "fail"}
        if (
            result["access"] != "service_app"
            # Already in a group that should have given it: another one isn't the fix.
            and "in_granting_groups" not in result
            and not blocked & {"user_status", "app_status"}
        ):
            notes.append("Joining any would_grant group should give the app.")
    if "app_groups" in result:
        notes.append(
            "app_groups are the app's groups; the user may already be in some, since the user's "
            "group list wasn't fully read."
        )
    if result["access"] not in ("not_assigned", "service_app"):
        notes.append(
            "Assigned doesn't mean sign-in is allowed: the sign-on policy decides that. For "
            "failed sign-ins use login-failures."
        )
    return notes


def _fit(result: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    """`result` within its share of `max_bytes`: the lists are halved until it fits, then
    dropped, and last everything but the verdict: the call can't be narrowed with `select`."""
    budget = int(max_bytes * _BUDGET_SHARE)

    def fits() -> bool:
        return len(json.dumps(result, separators=(",", ":"))) <= budget

    names = [k for k in ("would_grant", "app_groups", "in_granting_groups", "paths") if k in result]
    totals = {k: len(result[k]) for k in names}
    while not fits() and any(result[k] for k in names):
        longest = max(names, key=lambda k: len(result[k]))
        result[longest] = result[longest][: len(result[longest]) // 2]
        result["trimmed"], result["complete"] = True, False
        result.setdefault(f"{longest}_total", totals[longest])
    if not fits():
        kept = {
            "headline": result["headline"],
            "access": result["access"],
            "user": {k: v for k, v in result["user"].items() if k in ("id", "status")},
            "app": {k: v for k, v in result["app"].items() if k in ("id", "status")},
            "checks": [{k: c[k] for k in ("check", "result")} for c in result["checks"]],
        }
        if "skipped" in result:
            kept["skipped"] = sorted({s["check"] for s in result["skipped"]})
        result.clear()
        result.update(kept | {"trimmed": True, "complete": False})
    return result
