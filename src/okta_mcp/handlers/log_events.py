"""What the System Log composites share (`logs count`, `logs timeline`, plan 9.4 and 9.5): the
time window, and a capped read of the newest matching events that says how far it got.

A read that stops early is never passed off as the whole: `Read.cut` says why, and `since` how
far back it reached. One that got no event at all before failing raises instead, so "nothing
read" can't look like "nothing there"."""

import json
import logging
from collections.abc import Callable, Mapping
from contextlib import aclosing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio

from okta_mcp.exec.composite import Context, Skipped, best_effort
from okta_mcp.exec.envelope import DEADLINE_HEADROOM
from okta_mcp.handlers.eval_model import as_dict, iso, time_of
from okta_mcp.registry.schema import InvalidArguments

_log = logging.getLogger(__name__)

MAX_LOOKBACK = timedelta(days=90)
"""Okta keeps System Log events for 90 days."""
_CLOCK_SKEW = timedelta(minutes=5)
_RETENTION_GRACE = timedelta(hours=1)
"""A `since` this far past the limit is moved to it: a follow-up call repeats an earlier call's
`since`, and the limit moves with the clock."""
_PAGE_MAX = 1000
"""Okta's largest System Log page."""
_BUDGET_SHARE = 0.85
"""Of `max_bytes`, what a result may fill, leaving room for the envelope and for escaping."""


def now() -> datetime:
    return datetime.now(UTC)


def _parse(arg: str, value: object) -> datetime:
    if not isinstance(value, str):
        raise InvalidArguments(f"arg {arg!r} must be a string")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise InvalidArguments(f"arg {arg!r} is not a valid UTC timestamp") from None


def window(
    args: Mapping[str, Any], now: datetime, default: timedelta
) -> tuple[datetime, datetime | None]:
    """The call's `since` (default: `default` before the end) and `until` (None: not given).
    Raises `InvalidArguments` for one Okta's retention or the calendar rules out."""
    until = _parse("until", args["until"]) if "until" in args else None
    if until is not None and until > now + _CLOCK_SKEW:
        raise InvalidArguments("arg 'until' is in the future")
    end = until or now
    oldest = now - MAX_LOOKBACK
    if end <= oldest:
        raise InvalidArguments("arg 'until' is more than 90 days ago (System Log retention)")
    # A default `since` stops at the retention limit rather than failing on an arg not sent.
    since = _parse("since", args["since"]) if "since" in args else max(end - default, oldest)
    if since >= end:
        raise InvalidArguments("arg 'since' must be before 'until' (or now)")
    if since < oldest - _RETENTION_GRACE:
        raise InvalidArguments("arg 'since' is more than 90 days ago (System Log retention)")
    return max(since, oldest), until


@dataclass
class Read:
    """How far a read got."""

    since: datetime
    """The window asked for."""
    until: datetime
    events: int = 0
    oldest: datetime | None = None
    """The last event read; None before one is, or when the caller may not see event times."""
    cut: str | None = None
    """Why the read stopped early; None when all matching events were read."""
    more: bool = False
    """With `cut`: older matching events are known to exist, not only possible."""

    @property
    def from_time(self) -> str | None:
        """The start of what the read covers; None when it was cut and can't be known."""
        if self.cut is None:
            return iso(self.since)
        return None if self.oldest is None else iso(self.oldest)

    def window(self) -> dict[str, Any]:
        """For a result: what was asked for, what was covered, and whether that is all of it."""
        out: dict[str, Any] = {
            "asked": {"since": iso(self.since), "until": iso(self.until)},
            "covered": {
                "since": self.from_time or "unknown: your role can't see event times",
                "until": iso(self.until),
            },
            "complete": self.cut is None,
        }
        if self.cut is not None:
            out["incomplete_because"] = self.cut
        return out


async def newest(
    ctx: Context,
    expression: str | None,
    since: datetime,
    until: datetime,
    max_events: int,
    each: Callable[[dict[str, Any]], None],
) -> Read:
    """Calls `each` with the newest `max_events` events matching `expression` (checked by the
    policy engine, or built by the caller), newest first. Stops early, and says so, at
    `max_events`, near the call's deadline, or when Okta fails after the first event. A failure
    or the deadline before any event is raised."""
    read = Read(since, until)
    params = {
        # Always bounded: without `until` Okta treats the query as polling and may add events
        # while it is paged.
        "since": iso(since),
        "until": iso(until),
        "sortOrder": "DESCENDING",
        # One more than is used, so a full read shows it is cut without another page.
        "limit": str(min(max_events + 1, _PAGE_MAX)),
    }
    if expression is not None:
        params["filter"] = expression
    failure: list[Exception] = []

    async def pages() -> None:
        try:
            async with aclosing(ctx.stream("listLogEvents", params=params, mode="link")) as items:
                async for item in items:
                    if read.events == max_events:
                        read.cut = f"only the newest {max_events} are read"
                        read.more = True
                        return
                    event = as_dict(item)
                    each(event)
                    read.events += 1
                    read.oldest = time_of(event.get("published")) or read.oldest
        except Exception as e:
            failure.append(e)
            raise

    with anyio.move_on_at(anyio.current_effective_deadline() - DEADLINE_HEADROOM) as scope:
        outcome = await best_effort("logs", pages, _log)
        if isinstance(outcome, Skipped):
            if read.events == 0:
                raise failure[0]
            read.cut = f"reading older events failed: {outcome.reason}"
    if scope.cancelled_caught:
        if read.events == 0:
            raise TimeoutError
        read.cut = "the call's time ran out"
    return read


def largest(build: Callable[[int], dict[str, Any]], rows: int, max_bytes: int) -> dict[str, Any]:
    """`build(n)` for the most rows `n` (at most `rows`) that fits `max_bytes`, less a share for
    the envelope; `build(0)` when none does."""
    budget = int(max_bytes * _BUDGET_SHARE)

    def fits(n: int) -> bool:
        return len(json.dumps(build(n), separators=(",", ":"))) <= budget

    # First, since a trimmed result also says why: it can be larger than the whole one.
    if fits(rows):
        return build(rows)
    low, high = 0, rows - 1
    while low < high:
        n = (low + high + 1) // 2
        if fits(n):
            low = n
        else:
            high = n - 1
    return build(low)
