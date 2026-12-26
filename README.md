# independent-okta-mcp

A self-hosted, read-only [MCP](https://modelcontextprotocol.io) server for the Okta Management API. Users sign in with Okta OAuth; their groups map to roles in a version-controlled policy that decides what each may call. Runs as one stateless container.

An independent project: not affiliated with, endorsed by or supported by Okta, Inc.

## Status

**Beta.** Suitable for initial production use; read the no-warranty terms below and the [runbook](https://github.com/zloether/independent-okta-mcp/blob/main/docs/runbook.md) first. Before `1.0` a minor version can rename commands or change the policy file format and environment variables; read the [changelog](https://github.com/zloether/independent-okta-mcp/blob/main/CHANGELOG.md) before upgrading.

**No warranty.** The software is provided "as is", with no guarantee or warranty of any kind, express or implied, including fitness for a particular purpose. To the fullest extent the law allows, the author and contributors are not liable for any damage or loss from using it, including to your Okta org or its data. Anyone who uses it assumes all risk. Nothing in this repository's documentation, its tests or its reviews changes that; the binding terms are sections 7 and 8 of the [LICENSE](https://github.com/zloether/independent-okta-mcp/blob/main/LICENSE).

| | |
|---|---|
| Done | The server, policy engine, 26 command domains, container and setup tools, tested against mocked Okta in CI |
| Checked against an Okta dev org | The setup script and a [runbook](https://github.com/zloether/independent-okta-mcp/blob/main/docs/runbook.md) deployment on a clean machine; most commands; OAuth sign-in and tool calls from Claude Code, the claude.ai connector and ChatGPT, with and without refresh tokens; access ending on group removal and token revocation; 429 handling; `diagnostics login-failures` on real sign-in failures; the Kubernetes example on a local cluster. Details per client: [compatibility matrix](https://github.com/zloether/independent-okta-mcp/blob/main/docs/compatibility-matrix.md) |
| Checked nightly in CI against an Okta org | The service token with DPoP; every registry command but eight the CI org can't serve; each example role's allowed and refused calls; paging; path routing; `diagnostics login-failures` on four sign-in failures the job causes ([plan 8.2.1](https://github.com/zloether/independent-okta-mcp/blob/main/docs/implementation-plan.md)) |
| Not yet done | `diagnostics login-failures` on IdP and threat events; commands whose scopes or features none of the available orgs offer |
| Review | Written and reviewed with AI assistance (Claude Code), directed by the maintainer; security reviews by AI models from more than one vendor. **No independent human security review** ([SECURITY.md](https://github.com/zloether/independent-okta-mcp/blob/main/SECURITY.md#review-status)) |

What is left is tracked in the [plan](https://github.com/zloether/independent-okta-mcp/blob/main/docs/implementation-plan.md).

## Read more

- [Compared with Okta's MCP servers](https://github.com/zloether/independent-okta-mcp/blob/main/docs/comparison.md): when to use Okta's open-source or managed server instead, and how they differ
- [Okta setup](https://github.com/zloether/independent-okta-mcp/blob/main/docs/okta-setup.md): prerequisites (API Access Management), clients, service app
- [Deployment scenarios](https://github.com/zloether/independent-okta-mcp/blob/main/docs/deployment-scenarios.md): where to host it, internal or internet-facing, one host or replicated
- [Runbook](https://github.com/zloether/independent-okta-mcp/blob/main/docs/runbook.md): deploy, operate, rotate, kill switch
- [Clients](https://github.com/zloether/independent-okta-mcp/blob/main/docs/compatibility-matrix.md): how an MCP client connects, and which have been tried
- [Embedding](https://github.com/zloether/independent-okta-mcp/blob/main/docs/embedding.md): run it inside your own Python app, behind your own identity provider
- [Versioning](https://github.com/zloether/independent-okta-mcp/blob/main/docs/versioning.md) · [Changelog](https://github.com/zloether/independent-okta-mcp/blob/main/CHANGELOG.md): what a release may change, and what each did
- [Security policy](https://github.com/zloether/independent-okta-mcp/blob/main/SECURITY.md) · [Contributing](https://github.com/zloether/independent-okta-mcp/blob/main/CONTRIBUTING.md) · [Code of conduct](https://github.com/zloether/independent-okta-mcp/blob/main/CODE_OF_CONDUCT.md)
- [Design](https://github.com/zloether/independent-okta-mcp/blob/main/docs/design/mcp-server.md): how it works and why. The [plan](https://github.com/zloether/independent-okta-mcp/blob/main/docs/implementation-plan.md) and [decisions log](https://github.com/zloether/independent-okta-mcp/blob/main/docs/decisions-log.md) are the development history, written for the people and agents building it

## Install

From a [release](https://github.com/zloether/independent-okta-mcp/releases): the container image from GHCR, pinned by the digest in its release notes (the supported way; `linux/amd64` and `linux/arm64` from `0.1.1`), or the package installed from the release's hashed `requirements.lock` and wheel ([runbook §3.6](https://github.com/zloether/independent-okta-mcp/blob/main/docs/runbook.md#36-build-your-own-image-or-install-without-a-container)). To put the server on your own base image, build this repo's `Dockerfile` with `BASE_IMAGE` ([same section](https://github.com/zloether/independent-okta-mcp/blob/main/docs/runbook.md#36-build-your-own-image-or-install-without-a-container)). A plain `pip install independent-okta-mcp` from PyPI resolves unpinned dependency versions and is not supported for production. The license is not OSI-approved (see License below), which some company dependency policies block.

## Usage

An operator deploys the server ([runbook](https://github.com/zloether/independent-okta-mcp/blob/main/docs/runbook.md)) and gives users its URL and the client app's ID. With Claude Code:

```sh
claude mcp add --transport http okta https://mcp.example.com/mcp \
  --client-id 0oa1client0000000000 --callback-port 8765
```

In a session, run `/mcp`, pick `okta` and sign in with Okta in the browser. The server then lists only the tools you can call: `okta_status` always, and `okta_help` plus one `okta_<domain>` tool per domain your role allows (for a helpdesk role, say, `okta_users` and `okta_groups`). Ask for `okta_status` first: it says who you are to the server, your roles, the commands each tool lets you run, and any your role allows that are hidden because the service app lacks the Okta scopes for them. Every call is read-only and checked against your role; try `okta_groups list`. Other clients: [compatibility matrix](https://github.com/zloether/independent-okta-mcp/blob/main/docs/compatibility-matrix.md).

## Local dev mode (stdio)

Try it against a dev org from a local MCP client. No authentication: the caller is the principal in a file, checked by the normal policy. Refused when `MCP_ENV=production`.

```yaml
# principal.yaml: who you are to the policy
uid: 00u1abcdEFGH2ijkl345        # your Okta user ID
sub: you@example.com
groups: [00g1readers000000000]   # group IDs your policy maps to roles
```

```
MCP_DEV_MODE=1 MCP_DEV_PRINCIPAL_FILE=principal.yaml \
MCP_POLICY_FILE=tests/policy/fixtures/pilot.yaml \
MCP_CURSOR_KEY="$(openssl rand -base64 32)" \
OKTA_ORG_URL=https://your-org.okta.com OKTA_SCOPES="okta.groups.read okta.networkZones.read" \
OKTA_API_TOKEN_FILE=okta-token.txt \
uv run okta-mcp --stdio
```

Add `--check` to validate the configuration and policy without serving (exit `0` or `2`).

Use a read-only admin's API token, or the service app (`OKTA_CLIENT_ID`, `OKTA_PRIVATE_KEY_FILE`). In a client config, pass the same variables as the server's environment, with a fixed `MCP_CURSOR_KEY` (cursors break on each restart otherwise).

## License

Apache-2.0 with the Commons Clause: free to use and modify, not to sell. See [LICENSE](https://github.com/zloether/independent-okta-mcp/blob/main/LICENSE). The Commons Clause makes it source-available, not open source: it isn't an OSI-approved license. The licensor may relicense later; contributions are accepted only under terms that allow that ([CONTRIBUTING](https://github.com/zloether/independent-okta-mcp/blob/main/CONTRIBUTING.md#license-of-contributions)). The vendored Okta OpenAPI specification is Okta's, under Apache-2.0 ([NOTICE](https://github.com/zloether/independent-okta-mcp/blob/main/NOTICE)).
