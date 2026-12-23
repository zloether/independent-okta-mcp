"""A mocked Okta behind the real client and executor, for tests that call commands end to end."""

import copy
from collections.abc import Callable, Coroutine, Mapping
from typing import Any

import httpx2

from okta_mcp.exec.authorize import Authorizer
from okta_mcp.exec.cursor import Cursors
from okta_mcp.exec.executor import Executor
from okta_mcp.exec.resolve import UserResolver
from okta_mcp.handlers import HANDLERS
from okta_mcp.okta.client import OktaClient, new_http_client
from okta_mcp.okta.token import ServiceToken
from okta_mcp.policy.engine import Engine
from okta_mcp.policy.loader import build_policy
from okta_mcp.registry.loader import Registry
from okta_mcp.registry.spec import Operation

ORG = "https://example.okta.com"
CURSOR_KEY = bytes(range(32))


class FakeTokenProvider:
    """A `TokenProvider`: a fixed token, with a call count and the tokens invalidated."""

    def __init__(self, token: ServiceToken | None = None) -> None:
        self._token = token or ServiceToken("fake-token", "Bearer")
        self.calls = 0
        self.invalidated: list[ServiceToken] = []

    async def token(self) -> ServiceToken:
        self.calls += 1
        return self._token

    def invalidate(self, token: ServiceToken) -> None:
        self.invalidated.append(token)

    def ready(self) -> bool:
        return True


def okta_client(
    okta: Callable[[httpx2.Request], Coroutine[None, None, httpx2.Response]],
    *,
    tokens: Any = None,
    max_inflight: int = 10,
    max_wait: float = 10,
    on_request: Callable[[], None] | None = None,
) -> OktaClient:
    """The real client, its requests answered by `okta`."""
    return OktaClient(
        new_http_client(httpx2.MockTransport(okta)),
        org_url=ORG,
        tokens=tokens or FakeTokenProvider(),
        dpop=None,
        max_inflight=max_inflight,
        rate_limit_max_wait=max_wait,
        on_request=on_request,
    )


def make_engine(registry: Registry, roles: Mapping[str, Any], scopes: frozenset[str]) -> Engine:
    policy = build_policy({"version": 1, "roles": copy.deepcopy(dict(roles))}, registry)
    return Engine(policy, registry, scopes)


def make_executor(
    registry: Registry,
    engine: Engine,
    client: OktaClient,
    *,
    get_user: Operation | None = None,
    org_url: str = ORG,
    default_limit: int = 50,
    max_items: int = 1000,
    max_bytes: int = 65536,
    call_timeout: float = 30,
    authorizer: Authorizer | None = None,
    handlers: Mapping[str, Any] = HANDLERS,
) -> Executor:
    """An executor with the server's default limits. It has a user resolver if `get_user`, the
    spec's `getUser` operation, is given."""
    return Executor(
        registry=registry,
        engine=engine,
        client=client,
        cursors=Cursors(CURSOR_KEY),
        resolver=None if get_user is None else UserResolver(client, org_url, get_user),
        org_url=org_url,
        default_limit=default_limit,
        max_items=max_items,
        max_bytes=max_bytes,
        call_timeout=call_timeout,
        authorizer=authorizer,
        handlers=handlers,
    )
