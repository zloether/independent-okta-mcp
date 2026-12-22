"""`logs count`: how many System Log events have each value of one attribute (plan 9.4).

The events themselves stay on the server. Counting by an attribute shows its values, so the
policy engine treats `count_by` as naming that attribute (`arg_rule`: the role's
`search_attributes`, its field limit and the redaction rules), and the events arrive already
scrubbed and cut to the field limit (`exec.composite.Context`)."""

from collections import Counter
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, cast

from okta_mcp.exec.composite import Context
from okta_mcp.exec.output import pick
from okta_mcp.handlers import log_events
from okta_mcp.handlers.eval_model import clip

DEFAULT_WINDOW = timedelta(days=7)
MAX_EVENTS = 9_999
"""With the one that shows there are more, ten full pages."""
MAX_ROWS = 50
_TARGETS = (
    "An event can have several targets: it counts once for each different value among them, so "
    "the counts can add up to more than events_counted."
)

type _Value = str | bool | int | float


def _values(event: Mapping[str, Any], path: str) -> set[_Value]:
    """The attribute's values in one event: several only under `target`, an array."""
    found = pick(event, path)
    values = cast(list[Any], found) if isinstance(found, list) else [found]
    return {v for v in values if isinstance(v, str | bool | int | float) and v != ""}


async def run(ctx: Context, args: Mapping[str, Any]) -> dict[str, Any]:
    now = log_events.now()
    since, until = log_events.window(args, now, DEFAULT_WINDOW)
    by = cast(str, args["count_by"])
    counts: Counter[_Value] = Counter()
    without = 0

    def count(event: dict[str, Any]) -> None:
        nonlocal without
        values = _values(event, by)
        counts.update(values)
        without += not values

    read = await log_events.newest(ctx, args.get("filter"), since, until or now, MAX_EVENTS, count)
    ranked = sorted(counts.items(), key=lambda c: (-c[1], str(c[0])))

    def result(rows: int) -> dict[str, Any]:
        out: dict[str, Any] = {
            "headline": _headline(read, by, len(ranked), rows),
            "events_counted": read.events,
            "window": read.window(),
            "count_by": by,
            "cols": ["value", "events"],
            "rows": [[clip(value), n] for value, n in ranked[:rows]],
            "distinct_values": len(ranked),
            "values_left_out": len(ranked) - rows,
            "events_without_value": without,
        }
        if by.startswith("target."):
            out["note"] = _TARGETS
        return out

    return log_events.largest(result, min(len(ranked), MAX_ROWS), ctx.max_bytes)


def _headline(read: log_events.Read, by: str, distinct: int, rows: int) -> str:
    """The server's own words only: no value from an event."""
    events = f"{read.events} matching event{'' if read.events == 1 else 's'}"
    if read.cut is None:
        text = f"All {events} counted by {by}: {distinct} different values."
        if read.events == 0:
            text = "No matching events in the window."
    else:
        back = f", back to {read.from_time}" if read.from_time else ""
        older = (
            "older ones aren't counted" if read.more else f"there may be older ones ({read.cut})"
        )
        text = (
            f"PARTIAL COUNT: only the newest {events}{back}, by {by}; {older}, so these aren't "
            "totals."
        )
    if rows < distinct:
        text += f" Only the {rows} most frequent of {distinct} values are listed."
    return text
