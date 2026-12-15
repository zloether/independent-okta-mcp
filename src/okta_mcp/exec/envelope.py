"""Response envelopes and output budgets (design §7.1, §7.2, T1 §3).

A list is consumed one item at a time, each rendered by `output.render`, and stops at the first
of: `limit` items, the next item not fitting `max_bytes`, or the deadline near (resumable commands
only). The result is one compact JSON text whose size, envelope included, never exceeds
`max_bytes`. Envelope fields other than `untrusted` appear only when they differ from the default.
A cut resumable list carries `next_cursor`, which points at the last item delivered.
"""

import json
import logging
import math
from collections.abc import AsyncGenerator, Callable, Sequence
from contextlib import aclosing
from typing import Any, Literal, cast, get_args

import anyio

from okta_mcp.exec.output import FieldLimit, ScrubRules, render
from okta_mcp.logs import event
from okta_mcp.okta.client import UpstreamError
from okta_mcp.okta.paginate import PaginationError
from okta_mcp.okta.ratelimit import RateLimited

log = logging.getLogger(__name__)

Truncated = Literal["max_items", "max_bytes", "deadline", "upstream_error", "non_resumable"]

DEADLINE_HEADROOM = 1.0
"""Time left before the call's deadline when a resumable list stops, to build the response.
The executor refuses a call timeout under twice this."""
_LONGEST_REASON = cast(Truncated, max(get_args(Truncated), key=len))
UNPAGED_WARNING = "Okta doesn't page this query and returned a full page; narrow it to see the rest"
"""For `warnings` when an unpaged query (`unpaged_args`) may have been cut by Okta."""
UNFOLLOWED_WARNING = (
    "Okta returned a next page this command doesn't read (the pinned spec doesn't page it); "
    "the list is incomplete"
)
"""For `warnings` when a `paginate: none` list came with a next link anyway."""
PAGE_FAILED_WARNING = "a later page failed; resume with next_cursor to retry it"
"""Starts the warning of a resumable list cut by a page that failed (`upstream_error`)."""
_FAILURE_MAX = 300
"""The failed-page warning at its longest. Not reserved in the budget: when a page fails, rows are
dropped from the end until the result, warning included, fits `max_bytes`."""


class ResultTooLarge(Exception):
    """The result can't fit `max_bytes`. The message is safe to return to the caller."""

    def __init__(self, max_bytes: int) -> None:
        super().__init__(f"result is over {max_bytes} bytes; use select to choose fewer fields")


def _plain(text: str) -> str:
    """`text` as printable ASCII without quotes or backslashes, at most `_FAILURE_MAX`
    characters, so its JSON is exactly two characters longer."""
    out = "".join(c if " " <= c <= "~" and c not in '"\\' else "?" for c in text)
    return out[:_FAILURE_MAX]


def dumps(value: Any) -> str:
    """Compact JSON. ASCII-only, so its length is its size in bytes and a lone surrogate from
    Okta can't fail the encoding later."""
    return json.dumps(value, separators=(",", ":"))


def item_result(
    body: Any,
    rules: ScrubRules,
    *,
    links: bool,
    cols: tuple[str, ...] | None,
    max_bytes: int,
    fields: FieldLimit | None = None,
) -> str:
    """A single resource: `{"untrusted":true,"item":…}`. With `cols`, the item maps each dotted
    path to its value. `fields` as for `render`. Raises `ResultTooLarge`."""
    out = render(body, rules, links=links, cols=cols, fields=fields)
    if cols is not None:
        out = dict(zip(cols, out, strict=True))
    text = dumps({"untrusted": True, "item": out})
    if len(text) > max_bytes:
        raise ResultTooLarge(max_bytes)
    return text


def _head(count: int, cols: tuple[str, ...] | None) -> str:
    head = {"untrusted": True, "count": count} | ({} if cols is None else {"cols": list(cols)})
    return dumps(head)[:-1] + (',"items":[' if cols is None else ',"rows":[')


def _cursor_field(cursor: str) -> str:
    return ',"next_cursor":' + dumps(cursor)


def _tail(truncated: Truncated | None, cursor: str | None, warnings: Sequence[str]) -> str:
    fields: dict[str, Any] = {} if truncated is None else {"truncated": truncated}
    if warnings:
        fields["warnings"] = list(warnings)
    tail = "]" if cursor is None or truncated is None else "]" + _cursor_field(cursor)
    return tail + ("," + dumps(fields)[1:] if fields else "}")


def list_budget(
    *, cols: tuple[str, ...] | None, limit: int, max_bytes: int, warnings: Sequence[str]
) -> int:
    """Bytes left for rows once the envelope is reserved at its largest (count = `limit`, the
    longest `truncated` reason, `warnings`). Raises `ResultTooLarge` if the envelope alone
    doesn't fit, which a long `select` can cause: callers check this before any Okta request."""
    budget = max_bytes - len(_head(limit, cols)) - len(_tail(_LONGEST_REASON, None, warnings))
    if budget < 0:
        raise ResultTooLarge(max_bytes)
    return budget


async def list_result(
    items: AsyncGenerator[tuple[Any, str, int]],
    rules: ScrubRules,
    *,
    links: bool,
    cols: tuple[str, ...] | None,
    limit: int,
    max_bytes: int,
    next_cursor: Callable[[str, int], str] | None,
    warnings: Sequence[str] = (),
    cut_by_okta: bool = False,
    fields: FieldLimit | None = None,
    on_row: Callable[[Any], None] | None = None,
) -> str:
    """A list from `paginate`'s `items`: `rows` of `cols` cells, or with `cols` `None` whole
    `items`. One item past `limit` is read to tell whether the list is complete, which can cost
    a page fetch when `limit` ends a page; if that read fails or runs into the deadline, the list
    is reported cut at `max_items`.

    The list is resumable if `next_cursor` is given: called with an item's page and index, it
    returns the cursor that resumes after that item (`Cursors.issue`). A cut list then carries
    the last delivered item's cursor as `next_cursor`, and every row is charged for its cursor,
    so a list that only just fits may be cut where it would have been complete. A non-resumable
    list is never cut by the deadline (the call times out instead) and reports any other cut as
    `non_resumable`. `warnings` are added as given.

    `cut_by_okta` says Okta's list is itself known to be cut (an unpaged query, `unpaged_args`,
    that filled its page, or a `paginate: none` list with a next link; the call must not be
    resumable): the result is reported `non_resumable` with `UNPAGED_WARNING`, or the warning
    the caller passes in `warnings` if it is `UNFOLLOWED_WARNING`, however much of it was
    delivered.

    `fields` limits every item as for `render`. `on_row` gets each item in the returned result,
    as Okta returned it, once the result is final (for the audit log's `result_ids`); a call that
    raises reports none.

    Raises `ResultTooLarge` if not even the first item fits, `TimeoutError` if the deadline
    comes before it, and whatever `items` raises."""
    resumable = next_cursor is not None
    if resumable and cut_by_okta:
        raise ValueError("a list Okta cut can't be resumable")
    if cut_by_okta and UNFOLLOWED_WARNING not in warnings:
        warnings = (*warnings, UNPAGED_WARNING)
    # Reserve the envelope at its largest, so the final text fits whatever count and reason.
    budget = list_budget(cols=cols, limit=limit, max_bytes=max_bytes, warnings=warnings)
    rows: list[str] = []
    used = 0
    cursor: str | None = None
    truncated: Truncated | None = None
    failure: str | None = None
    error: Exception | None = None
    row_cursors: list[str | None] = []
    delivered: list[Any] = []
    deadline = anyio.current_effective_deadline() - DEADLINE_HEADROOM if resumable else math.inf
    async with aclosing(items):
        with anyio.CancelScope(deadline=deadline) as scope:
            while truncated is None and len(rows) < limit:
                try:
                    item, page, index = await anext(items)
                except StopAsyncIteration:
                    break
                except (UpstreamError, RateLimited) as e:
                    # A later page failed (Okta, the network, a rate limit past its wait). With
                    # rows in hand and a cursor to go on from, they are returned, cut, rather
                    # than lost; the message is safe to return. A `PaginationError` (a next
                    # link off the operation's path, a page that isn't a list) still fails.
                    if not (resumable and rows and cursor is not None):
                        raise
                    truncated = "upstream_error"
                    failure = f"{PAGE_FAILED_WARNING}: {e}"
                    error = e
                    break
                row = dumps(render(item, rules, links=links, cols=cols, fields=fields))
                size = len(row) + (1 if rows else 0)
                here = None if next_cursor is None else next_cursor(page, index)
                if used + size + (0 if here is None else len(_cursor_field(here))) > budget:
                    if not rows:
                        raise ResultTooLarge(max_bytes)
                    truncated = "max_bytes"
                else:
                    rows.append(row)
                    row_cursors.append(here)
                    delivered.append(item)
                    used += size
                    cursor = here
            if truncated is None and len(rows) == limit:
                truncated = "max_items"
                try:
                    await anext(items)
                except StopAsyncIteration:
                    truncated = None
                except (UpstreamError, RateLimited, PaginationError):
                    pass  # The rows asked for are in hand; a resume meets the error itself.
        if scope.cancelled_caught and truncated is None:
            # An empty cut page would resume at the same item forever.
            if not rows:
                raise TimeoutError("deadline reached before the first item")
            truncated = "deadline"
    if cut_by_okta or (truncated is not None and not resumable):
        truncated = "non_resumable"
    if failure is not None:
        warnings = (*warnings, _plain(failure))
        # The budget didn't reserve this warning: drop rows from the end until it fits; the
        # cursor then resumes after the last row kept.
        while len(rows) > 1 and len(_text(rows, cols, truncated, cursor, warnings)) > max_bytes:
            rows.pop()
            row_cursors.pop()
            delivered.pop()
            cursor = row_cursors[-1]
        if len(_text(rows, cols, truncated, cursor, warnings)) > max_bytes:
            raise cast(Exception, error)
    if truncated is not None:
        log.info(
            "list truncated (%s) after %d items",
            truncated,
            len(rows),
            extra=event("result_truncated", reason=truncated, items=len(rows)),
        )
    if on_row is not None:
        for item in delivered:
            on_row(item)
    return _text(rows, cols, truncated, cursor, warnings)


def _text(
    rows: Sequence[str],
    cols: tuple[str, ...] | None,
    truncated: Truncated | None,
    cursor: str | None,
    warnings: Sequence[str],
) -> str:
    return _head(len(rows), cols) + ",".join(rows) + _tail(truncated, cursor, warnings)
