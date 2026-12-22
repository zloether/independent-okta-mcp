"""Composite command handlers (design §5.6): registry `handler:` name → coroutine.

A handler reaches Okta only through its `exec.composite.Context`, which allows the operations its
registry entry `uses`. The executor checks at startup that every handler command has an entry
here.
"""

from collections.abc import Mapping
from types import MappingProxyType

from okta_mcp.exec.composite import Handler
from okta_mcp.handlers import app_access, login_failures, logs_count, logs_timeline

HANDLERS: Mapping[str, Handler] = MappingProxyType(
    {
        "app-access": app_access.run,
        "login-failures": login_failures.run,
        "logs-count": logs_count.run,
        "logs-timeline": logs_timeline.run,
    }
)
