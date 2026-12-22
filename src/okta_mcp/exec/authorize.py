"""The executor's call-time authorization step (embedded mode, `okta_mcp.embed`).

`Engine.check` decides from the roles and the request's grant snapshot; an `Authorizer`, when
the executor has one, then decides on the validated call itself, before any Okta request, and
again once a user arg given as a login has been looked up, before the call's own request. Only
a `Granted` lets the call go on: anything else it returns is a refusal, and it must not raise
(the embed adapter turns a provider's exception or timeout into `None`).

Under a field limit the call's own args must not read back what the limit hides
(`within_limit`): an expression may name only returned fields, and a `reviewed` arg (`q`,
some `filter`s), whose review assumed everything it matches on is returned, is refused.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from okta_mcp.auth.principal import Principal
from okta_mcp.exec.output import FieldLimit
from okta_mcp.policy.expression import ExpressionError, named
from okta_mcp.registry.loader import Command


class Refused(Exception):
    """The authorizer refused the call (audit reason `provider_refused`). Raised only before
    the request it guards is sent. `not_found` is set for a refusal after a login lookup: the
    caller gets that `not_found` message, the same as for a login that doesn't exist, so a
    refusal by ID can't tell them the login exists."""

    def __init__(self, not_found: str | None = None) -> None:
        super().__init__()
        self.not_found = not_found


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
        resolved: Mapping[str, str],
    ) -> Granted | None:
        """`args` are the validated args as the caller sent them; `resumed` is true for a call
        with a cursor; `resolved` maps each user arg given as a login to the user ID it names
        (empty until one has been looked up; from the cursor on a resumed call)."""
        ...


def narrower(first: FieldLimit | None, second: FieldLimit | None) -> FieldLimit | None:
    """The limit both grants allow: `None` is no limit, and two limits keep the paths both
    name, ignoring case (a path only one names, even under the other's, is dropped)."""
    if first is None:
        return second
    if second is None:
        return first
    kept = {tuple(k.lower() for k in p) for p in second}
    return tuple(p for p in first if tuple(k.lower() for k in p) in kept)


def covered(name: str, fields: FieldLimit) -> bool:
    """Whether attribute `name` is one of `fields` or under one."""
    # Ignoring case, as Okta reads attribute names and as `limit_fields` matches keys.
    keys = tuple(name.lower().split("."))
    return any(keys[: len(f)] == tuple(k.lower() for k in f) for f in fields)


def within_limit(command: Command, args: Mapping[str, Any], fields: FieldLimit | None) -> bool:
    """Whether `args` (validated, and passed by `Engine.check`) read nothing `fields` hides.
    Without a limit, always. With one: every attribute an expression names must be a returned
    field or under one (ignoring case, as Okta and `limit_fields` do), and no `reviewed` arg
    may be given; nor may the command match on a hidden field itself (`needs_fields`). Args
    without a rule (time windows, status filters) are the authorizer's to vet: it sees them, and
    they are not checked here. An arg rule of another kind is refused: the engine has refused it
    already, so reaching here is a bug."""
    if fields is None:
        return True
    if not all(covered(f, fields) for f in command.entry.needs_fields):
        return False
    for name, value in args.items():
        arg = command.entry.args.get(name)
        rule = None if arg is None else arg.arg_rule
        if arg is None or rule is None:
            continue
        if rule.reviewed is not None or not rule.attribute_expression:
            return False
        try:
            if not isinstance(value, str):
                return False
            attributes = named(arg, value)
        except ExpressionError:
            return False
        if not all(covered(a, fields) for a in attributes):
            return False
    return True
