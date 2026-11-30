"""The executor's second, call-time authorization step (embedded mode, `okta_mcp.embed`).

`Engine.check` decides from the roles and the request's grant snapshot; an `Authorizer`, when
the executor has one, then decides on the validated call itself, before any Okta request. Only
a `Granted` lets the call go on: anything else it returns is a refusal, and it must not raise
(the embed adapter turns a provider's exception or timeout into `None`).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from okta_mcp.auth.principal import Principal
from okta_mcp.exec.output import FieldLimit


@dataclass(frozen=True)
class Granted:
    fields: FieldLimit | None = None
    """Only these fields of each result item leave the server; `None`: no limit."""


class Authorizer(Protocol):
    async def __call__(
        self,
        principal: Principal,
        domain: str,
        command: str,
        args: Mapping[str, Any],
        *,
        resumed: bool,
    ) -> Granted | None:
        """`args` are the validated args as the caller sent them, before any user lookup;
        `resumed` is true for a call with a cursor."""
        ...
