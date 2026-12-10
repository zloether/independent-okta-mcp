"""The authenticated caller (design §8.5)."""

from dataclasses import dataclass
from typing import Self, cast

from mcp.server.auth.provider import AccessToken
from pydantic import ConfigDict, model_validator


@dataclass(frozen=True)
class Principal:
    """Built by the token verifier (4.3) or, over stdio, from the dev principal file (4.1)."""

    uid: str
    """Okta user ID (`00u…`), the stable identity; audit, limiter and cursors key on it."""
    sub: str
    """Login. Mutable, so for display only."""
    groups: frozenset[str]
    """Okta group IDs from the groups claim. The policy maps them to roles."""
    client_id: str | None = None
    exp: int | None = None
    """Token expiry, seconds since the epoch. Dev mode has neither."""
    grants: frozenset[tuple[str, str]] | None = None
    """Embedded mode only (`okta_mcp.embed`): the (domain, command) pairs the embedder's
    authorization provider made visible for this request. The engine intersects what the
    roles allow with it; `None` (token and dev-mode callers) leaves the roles alone. A
    narrowing only: it can never add a command the roles don't allow."""
    labels: frozenset[str] | None = None
    """Embedded mode only: the embedder's names for the caller's access (`Caller.labels`),
    shown by `okta_status` in place of the roles and logged as the audit line's `labels`.
    Display only: never read by the policy engine, so a label can grant nothing. `None`:
    no labels (always, outside embedded mode)."""

    def __post_init__(self) -> None:
        # A claim arrives as a JSON array, or a bare string for one group. Neither may reach
        # the policy engine as is: a string is a set of characters to `&`.
        groups = cast(object, self.groups)
        if not isinstance(groups, frozenset) or not all(
            isinstance(g, str) for g in cast(frozenset[object], groups)
        ):
            raise TypeError("Principal.groups must be a frozenset of strings")
        grants = cast(object, self.grants)
        if grants is not None and not (
            isinstance(grants, frozenset)
            and all(
                isinstance(g, tuple)
                and len(cast(tuple[object, ...], g)) == 2
                and all(isinstance(x, str) for x in cast(tuple[object, ...], g))
                for g in cast(frozenset[object], grants)
            )
        ):
            raise TypeError("Principal.grants must be None or a frozenset of (str, str)")
        labels = cast(object, self.labels)
        if labels is not None and not (
            isinstance(labels, frozenset)
            and labels
            and all(isinstance(x, str) for x in cast(frozenset[object], labels))
        ):
            raise TypeError("Principal.labels must be None or a non-empty frozenset of strings")


class VerifiedToken(AccessToken):
    """What the HTTP token verifier (4.3) returns: the SDK's `AccessToken`, which its auth
    middleware checks and puts in the request context, plus the `Principal` built from the
    same token. The HTTP app reads only `principal`; any other `AccessToken` in the context is
    refused (`okta_mcp.app.http_principal`)."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    principal: Principal

    @model_validator(mode="after")
    def _same_caller(self) -> Self:
        # The SDK keys its own per-caller state on (client_id, iss, subject); they must name
        # the same caller as `principal`, or two users of one client would look alike to it.
        p = self.principal
        if self.subject != p.uid or (p.client_id is not None and self.client_id != p.client_id):
            raise ValueError("VerifiedToken subject and client_id must match its principal")
        iss = (self.claims or {}).get("iss")
        if not isinstance(iss, str) or not iss:
            raise ValueError("VerifiedToken claims must hold the token's iss")
        return self
