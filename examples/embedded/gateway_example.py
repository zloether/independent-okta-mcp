"""A vendor-neutral example of `okta_mcp.embed` (docs/embedding.md): a stand-in gateway
identity and a stand-in permission service, exposing one command, `groups get`, for one
approved group with a fixed set of fields.

Both providers are toys. Replace `ExampleIdentity` with verification of your gateway's real
credential (a signature, mTLS, a token your gateway issues) and of the identity of the person
it acts for; replace `ExamplePermissions` with calls to your permission service.

Run it (with the Okta variables from docs/runbook.md, but no MCP_POLICY_FILE, MCP_ISSUER,
MCP_PUBLIC_URL or MCP_ALLOWED_CLIENT_IDS):

    EXAMPLE_GATEWAY_KEY=... EXAMPLE_GROUP_ID=00g... \
        uv run python examples/embedded/gateway_example.py

Imports only the supported interface, `okta_mcp.embed`.
"""

import hmac
import os
from collections.abc import Iterable, Mapping

from okta_mcp.embed import (
    Allow,
    AuthorizationProvider,
    AuthorizationRequest,
    Caller,
    IdentityProvider,
    Request,
    build_app,
)

GROUPS_GET = ("groups", "get")
APPROVED_FIELDS = ("id", "profile.name", "profile.description")


class ExampleIdentity(IdentityProvider):
    """The gateway's credential (`Authorization: Bearer <key>`) and, separately, the person it
    acts for (`X-Example-User`, one of `users`). A real gateway would sign the user assertion."""

    def __init__(self, gateway_key: str, users: Mapping[str, str]) -> None:
        self.gateway_key = gateway_key.encode()
        self.users = users
        """User ID → display name."""

    async def identify(self, request: Request) -> Caller | None:
        given = request.headers.get("authorization", "")
        if not given.startswith("Bearer "):
            return None
        if not hmac.compare_digest(given.removeprefix("Bearer ").encode(), self.gateway_key):
            return None
        user = request.headers.get("x-example-user")
        if user is None or user not in self.users:
            return None
        return Caller(id=user, name=self.users[user], client_id="example-gateway")


class ExamplePermissions(AuthorizationProvider):
    """`groups get`, for `approved` users, on one group, with `APPROVED_FIELDS`."""

    def __init__(self, approved: Iterable[str], group: str) -> None:
        self.approved = frozenset(approved)
        self.group = group

    async def visible(self, caller: Caller) -> Iterable[tuple[str, str]]:
        return [GROUPS_GET] if caller.id in self.approved else []

    async def authorize(self, request: AuthorizationRequest) -> Allow | None:
        if request.caller.id not in self.approved:
            return None
        if (request.domain, request.command) != GROUPS_GET:
            return None
        if request.args.get("group") != self.group:
            return None
        return Allow(fields=APPROVED_FIELDS)


def main() -> None:
    import uvicorn

    users = {"alice": "Alice Example", "bob": "Bob Example"}
    app = build_app(
        identity=ExampleIdentity(os.environ["EXAMPLE_GATEWAY_KEY"], users),
        authorization=ExamplePermissions(["alice"], os.environ["EXAMPLE_GROUP_ID"]),
    )
    uvicorn.run(app, host="127.0.0.1", port=8080, lifespan="on")


if __name__ == "__main__":
    main()
