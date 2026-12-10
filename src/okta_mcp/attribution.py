"""What one tool call touched, for its audit line (design §12.3, plan 10.5).

The audit log writes one line per call from what the call returned, but some of what an
investigation needs is known only inside it: how many Okta requests went out and Okta's request
IDs for them (`okta.client.OktaClient`), the record IDs a lookup resolved to and the IDs of the
items it returned (`exec.executor`, `exec.composite`), and the first call a resumed page
continues (`exec.cursor`), and in embedded mode the `Allow.basis` each allowing decision gave
(`okta_mcp.embed`). Those parts record into the `CallStats` of the call in progress,
which `collect` opens around it; outside a call (no `collect`) every `record_*` does nothing.

This module imports nothing of the server's, so the client and the executor can use it without
importing the audit log, which imports them.

Never a result body: only counts, statuses, IDs and request IDs.
"""

import contextvars
import re
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field

OKTA_REQUEST_IDS_MAX = 10
"""Okta request IDs a line carries; past it, `okta_request_ids_truncated`."""
BASIS_MAX = 4
"""Distinct `Allow.basis` values a line carries; past it, `basis_truncated`. With
`embed`'s 128-character cap, at most about 0.5 KB of a line."""
RESULT_ID_MAX = 40
"""Longest result ID recorded: Okta object IDs are 20 characters; a longer `id` (a URL-shaped
schema ID) is left out and flagged, so `MCP_AUDIT_RESULT_IDS_MAX` bounds a line in `full` mode
too."""
_OKTA_REQUEST_ID = re.compile(r"[\x21-\x7e]{1,64}")
"""What an `X-Okta-Request-Id` looks like: printable ASCII, no space, bounded. Anything else
isn't recorded (it is a response header, not ours to trust)."""


@dataclass
class CallStats:
    """One call's attribution. The audit log reads it once the call is over."""

    okta_requests: int = 0
    status: int | None = None
    """The last Okta response's status; None if none came back."""
    okta_request_ids: list[str] = field(default_factory=list[str])
    """The first `OKTA_REQUEST_IDS_MAX` `X-Okta-Request-Id`s, in order."""
    okta_request_ids_truncated: bool = False
    targets: dict[str, str] = field(default_factory=dict[str, str])
    """Arg name → the ID the call's request named for it: a user given as a login is its user
    ID. Recorded as soon as it is known, so a call refused after a lookup has it too."""
    result_ids: list[str] | None = None
    """IDs of the items the call returned, when `MCP_AUDIT_RESULT_IDS` is on; None when it is
    off or the call returned no items."""
    result_ids_truncated: bool = False
    parent_request_id: str | None = None
    """On a resumed page: the `request_id` of the call the cursor chain started from."""
    basis: list[str] = field(default_factory=list[str])
    """Embedded mode: the distinct `Allow.basis` of each decision that allowed the call, in
    the order decided (the first `BASIS_MAX`)."""
    basis_truncated: bool = False


_stats: contextvars.ContextVar[CallStats | None] = contextvars.ContextVar(
    "okta_mcp_call_stats", default=None
)


@contextmanager
def collect() -> Generator[CallStats]:
    """Record what the call inside the block touches."""
    stats = CallStats()
    token = _stats.set(stats)
    try:
        yield stats
    finally:
        _stats.reset(token)


def record_sent(status: int | None) -> None:
    """`OktaClient`'s `on_sent`: one request sent, and its response's status (None for a
    transport error)."""
    stats = _stats.get()
    if stats is not None:
        stats.okta_requests += 1
        if status is not None:
            stats.status = status


def record_okta_request_id(value: str) -> None:
    """`OktaClient`'s `on_request_id`: a response's `X-Okta-Request-Id`."""
    stats = _stats.get()
    if stats is None or not _OKTA_REQUEST_ID.fullmatch(value):
        return
    if len(stats.okta_request_ids) < OKTA_REQUEST_IDS_MAX:
        stats.okta_request_ids.append(value)
    else:
        stats.okta_request_ids_truncated = True


def record_target(arg: str, value: str) -> None:
    """The ID the call names for `arg`; a later value (the resolved one) replaces an earlier."""
    stats = _stats.get()
    if stats is not None:
        stats.targets[arg] = value


def record_result_id(value: str, cap: int) -> None:
    """One returned item's ID; past `cap`, only `result_ids_truncated`."""
    stats = _stats.get()
    if stats is None:
        return
    if stats.result_ids is None:
        stats.result_ids = []
    if len(stats.result_ids) < cap:
        stats.result_ids.append(value)
    else:
        stats.result_ids_truncated = True


def mark_result_ids_truncated() -> None:
    """Some returned item's ID was left out (`RESULT_ID_MAX`)."""
    stats = _stats.get()
    if stats is not None:
        if stats.result_ids is None:
            stats.result_ids = []
        stats.result_ids_truncated = True


def record_basis(value: str) -> None:
    """An allowing decision's `Allow.basis` (embedded mode); a repeat is recorded once."""
    stats = _stats.get()
    if stats is None or value in stats.basis:
        return
    if len(stats.basis) < BASIS_MAX:
        stats.basis.append(value)
    else:
        stats.basis_truncated = True


def record_parent(request_id: str) -> None:
    stats = _stats.get()
    if stats is not None and request_id:
        stats.parent_request_id = request_id
