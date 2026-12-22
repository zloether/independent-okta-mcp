"""`logs timeline`: one user's System Log events in time order, one short row each (plan 9.5).

Events come scrubbed and cut to the caller's field limit (`exec.composite.Context`); a column
whose fields are all hidden is left out and named. Matching events to the user reads `actor.id`
and `target.id`, so a limit without those refuses the command (`needs_fields`).

Another person is never named: someone else's action shows neither who nor their IP, and only
target types in `_NAMED` have their names shown.

`leave_out_token_grants` leaves successful OAuth token grants out in Okta's own query, so they
don't use up `MAX_EVENTS`; the result then never calls itself complete."""

from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from okta_mcp.exec.authorize import Refused, covered
from okta_mcp.exec.composite import Context
from okta_mcp.exec.resolve import NOT_FOUND, USER_ID
from okta_mcp.handlers import log_events
from okta_mcp.handlers.eval_model import at, clip, iso, str_of, targets, time_of
from okta_mcp.registry.schema import InvalidArguments

DEFAULT_WINDOW = timedelta(hours=24)
MAX_EVENTS = 200
_NAMED = frozenset(
    {"AppInstance", "UserGroup", "Rule", "PolicyEntity", "PolicyRule", "AuthenticatorMethod"}
)
"""Target types whose names admins or Okta choose. Any other type is shown by ID only: its name
could be a person's (a user, or a device named after its owner)."""

_COLUMNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("time", ("published",)),
    ("event", ("eventType",)),
    ("result", ("outcome.result",)),
    ("reason", ("outcome.reason",)),
    ("user_was", ("actor.id", "target.id")),
    ("ip", ("client.ipAddress",)),
    ("on_type", ("target.type",)),
    ("on_id", ("target.id",)),
    ("on_name", ("target.alternateId", "target.displayName")),
    ("more_targets", ("target.id",)),
)
"""Column → the event fields it reads; hidden when a field limit covers none of them."""
_ALSO_NEEDS = {"on_name": "target.type"}
"""Column → a field it can't be shown without: a name whose type is hidden could be a person's."""

_TOKEN_GRANTS = tuple(
    f"app.oauth2.{server}token.grant{kind}"
    for server in ("", "as.")
    for kind in ("", ".access_token", ".id_token", ".refresh_token")
)
"""What `leave_out_token_grants` leaves out, when it succeeded: the grants every sign-in and
refresh makes. A closed list, not the prefix `app.oauth2`, which also covers new clients, secrets
read, consent and token reuse, nor `…token.grant`, which covers Privileged Access secrets. A type
Okta adds stays in."""
_GRANT_FIELDS = ("eventType", "outcome.result")
"""What that filter matches on. With either hidden, comparing calls with and without it would
tell which events were token grants, or which failed."""
_LEFT_OUT = "successful OAuth token grants were left out, as asked"


def _sees_grants(ctx: Context) -> bool:
    limit = ctx.fields
    return limit is None or all(covered(f, limit) for f in _GRANT_FIELDS)


async def run(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
    now = log_events.now()
    since, until = log_events.window(args, now, DEFAULT_WINDOW)
    no_grants = args.get("leave_out_token_grants") is True
    if no_grants and not _sees_grants(ctx):
        raise InvalidArguments(
            "arg 'leave_out_token_grants' needs a role that can see eventType and outcome.result"
        )
    user = await ctx.user("user", args["user"])
    uid = user.get("id")
    if not isinstance(uid, str) or not USER_ID.fullmatch(uid):
        raise RuntimeError("the resolver returned a user without a valid ID")
    # After the lookup, which can narrow the limit.
    if no_grants and not _sees_grants(ctx):
        # As the executor's own refusal after a lookup: like a login nobody has.
        raise Refused(NOT_FOUND)
    limit = ctx.fields
    shown = [
        i
        for i, (name, paths) in enumerate(_COLUMNS)
        if limit is None
        or (
            any(covered(p, limit) for p in paths)
            and (name not in _ALSO_NEEDS or covered(_ALSO_NEEDS[name], limit))
        )
    ]
    events: list[list[Any]] = []
    """Newest first."""

    def row(event: dict[str, Any]) -> None:
        cells = _cells(event, uid)
        events.append([cells[i] for i in shown])

    # `uid` matched USER_ID, so it can't break out of the quoted value.
    mine = f'actor.id eq "{uid}" or target.id eq "{uid}"'
    if no_grants:
        types = " or ".join(f'eventType eq "{t}"' for t in _TOKEN_GRANTS)
        # Only `SUCCESS`: a failed or denied grant, or one with no result, stays in.
        mine = f'({mine}) and not (outcome.result eq "SUCCESS" and ({types}))'
    read = await log_events.newest(ctx, mine, since, until or now, MAX_EVENTS, row)
    hidden = [name for i, (name, _) in enumerate(_COLUMNS) if i not in shown]

    def result(rows: int) -> dict[str, Any]:
        span = read
        if rows < len(events):
            # Trimmed to fit: what is shown starts at its own oldest event.
            span = log_events.Read(
                read.since, read.until, rows, None, "the result is at its size limit", more=True
            )
            span.oldest = time_of(events[rows - 1][0]) if rows else read.until
        window = span.window()
        if no_grants:
            why = [span.cut] if span.cut is not None else []
            window |= {"complete": False, "incomplete_because": "; ".join([*why, _LEFT_OUT])}
        out: dict[str, Any] = {
            "headline": _headline(span, time_of(events[0][0]) if rows else None, no_grants),
            "user_id": uid,
            "window": window,
            "cols": [_COLUMNS[i][0] for i in shown],
            "rows": events[:rows][::-1],
        }
        if hidden:
            out["columns_hidden_from_your_role"] = hidden
        return out

    return log_events.largest(result, len(events), ctx.max_bytes)


def _cells(event: Mapping[str, Any], uid: str) -> list[Any]:
    """One event's row, a cell per `_COLUMNS` entry."""
    acted = at(event, "actor.id") == uid
    others = [t for t in targets(event) if t.get("id") != uid]
    # The app first: what a sign-in or an assignment was about.
    on = next((t for t in others if t.get("type") == "AppInstance"), others[0] if others else {})
    kind = str_of(on.get("type"))
    # An app's label is its alternateId; its displayName is the integration's name.
    name = ""
    if kind in _NAMED:
        by = ("alternateId", "displayName") if kind == "AppInstance" else ("displayName",)
        name = next((str_of(on.get(k)) for k in by if str_of(on.get(k))), "")
    cells: list[Any] = [
        event.get("published"),
        event.get("eventType"),
        at(event, "outcome.result"),
        at(event, "outcome.reason"),
        "actor" if acted else "target",
        # Someone else's action comes from their address, not the user's.
        at(event, "client.ipAddress") if acted else None,
        kind or None,
        on.get("id"),
        name or None,
        max(len(others) - 1, 0),
    ]
    return [clip(c) if isinstance(c, str | int) else None for c in cells]


def _next_window(read: log_events.Read, newest: datetime | None, no_grants: bool) -> str:
    """How to read the earlier events. `until` is just past the oldest event shown: others can
    share its millisecond, and Okta doesn't say whether `until` includes its own. `since` is
    sent again, or its default would move with `until` and skip events unsaid."""
    until = None if read.oldest is None else read.oldest + timedelta(milliseconds=1)
    if until is None or newest is None or until > newest:
        # Asking again would bring the same events back.
        return "To see those, use a shorter window (since, until)."
    return (
        f"For those, call again with since {iso(read.since)} and until {iso(until)}"
        f"{', and leave_out_token_grants again' if no_grants else ''}; events at the boundary "
        "may repeat."
    )


def _headline(read: log_events.Read, newest: datetime | None, no_grants: bool) -> str:
    """The server's own words only: no value from an event."""
    if read.cut is None:
        if no_grants:
            found = f"the {read.events} others, oldest first" if read.events else "no others"
            return f"NOT ALL EVENTS: {_LEFT_OUT}. For this user in the window: {found}."
        if read.events == 0:
            return "No events for this user in the window."
        return f"All {read.events} events for this user in the window, oldest first."
    earlier = "there are earlier ones" if read.more else "there may be earlier ones, not read"
    partial = f"PARTIAL TIMELINE ({_LEFT_OUT})" if no_grants else "PARTIAL TIMELINE"
    return (
        f"{partial}: only the user's newest {read.events}{' other' if no_grants else ''} events, "
        f"oldest first; {earlier}. {_next_window(read, newest, no_grants)}"
    )
