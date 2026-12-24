"""The real server over stdio for one eval run, with only Okta mocked (`world.World`):

    python evals/server.py <helpdesk|security-analyst|platform-admin> <eager|names>

Roles and their groups are the shipped example policy's (`docker/policy.example.yaml`). `eager` is
the tool list as shipped; `names` leaves out the per-command lines (T1's option C: the command
names stay in the enum and `okta_help` has the rest). Nothing else differs.
"""

import base64
import sys
import tempfile
from pathlib import Path

import anyio
import httpx2
import mcp_types as types
from mcp.server.stdio import stdio_server
from world import ORG, World

from okta_mcp.auth.devmode import dev_principal
from okta_mcp.auth.principal import Principal
from okta_mcp.config import Config
from okta_mcp.okta.client import new_http_client
from okta_mcp.policy.loader import load_policy
from okta_mcp.registry.loader import load_registry
from okta_mcp.registry.spec import load_spec
from okta_mcp.server import Runtime, build_runtime, mcp_server

POLICY = Path(__file__).parents[1] / "docker" / "policy.example.yaml"
SURFACES = ("eager", "names")


def config(role: str, folder: Path) -> Config:
    """Dev mode as `role`, with every scope the registry can use, so the full list is offered."""
    registry = load_registry(load_spec())
    policy = load_policy(POLICY, registry)
    principal = folder / "principal.yaml"
    group = sorted(policy.roles[role].groups)[0]
    principal.write_text(f"uid: 00u1evaluator0000000\nsub: eval@example.com\ngroups: [{group}]\n")
    scopes = {
        s
        for d in registry.domains.values()
        for c in d.commands.values()
        for one in c.scope_sets
        for s in one
    }
    return Config.model_validate(
        {
            "MCP_DEV_MODE": True,
            "MCP_DEV_PRINCIPAL_FILE": principal,
            "MCP_POLICY_FILE": POLICY,
            "MCP_CURSOR_KEY": base64.b64encode(bytes(range(32))).decode(),
            "MCP_LOG_LEVEL": "ERROR",
            "OKTA_ORG_URL": ORG,
            "OKTA_API_TOKEN": "not-a-token",
            "OKTA_SCOPES": " ".join(sorted(scopes)),
        }
    )


def names_only(tools: list[types.Tool]) -> list[types.Tool]:
    """`tools` without the lines that describe each command."""
    out: list[types.Tool] = []
    for tool in tools:
        lines = (tool.description or "").split("\n")
        if "Commands:" in lines:
            lines = [x for x in lines if x != "Commands:" and not x.startswith("  ")]
            tool = tool.model_copy(update={"description": "\n".join(lines)})
        out.append(tool)
    return out


def runtime(role: str, surface: str, http: httpx2.AsyncClient) -> tuple[Runtime, Principal]:
    with tempfile.TemporaryDirectory() as folder:
        settings = config(role, Path(folder))
        caller = dev_principal(settings)
        built = build_runtime(settings, http, stdio=True)
    if surface == "names":
        listed = built.tools.list_tools
        built.tools.list_tools = lambda principal: names_only(listed(principal))
    return built, caller


async def serve(role: str, surface: str) -> None:
    world = World()
    async with new_http_client(httpx2.MockTransport(world)) as http:
        built, caller = runtime(role, surface, http)
        server = mcp_server(built, lambda: caller)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    role, surface = sys.argv[1:]
    if surface not in SURFACES:
        sys.exit(f"surface is one of {', '.join(SURFACES)}")
    anyio.run(serve, role, surface)
