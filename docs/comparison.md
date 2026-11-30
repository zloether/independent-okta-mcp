# Compared with Okta's MCP server

Okta publishes its own MCP server, [okta/okta-mcp-server](https://github.com/okta/okta-mcp-server). This page says how the two differ, so you can pick the one that fits. What it says about Okta's server comes from its README and CHANGELOG as of `v1.1.8` (read 2026-11-29); check them for anything newer. independent-okta-mcp is not affiliated with or endorsed by Okta.

## Choose Okta's server when

- **You want a supported product.** Okta maintains it and calls it Generally Available. independent-okta-mcp is an independent project with no support and no warranty, and has had no independent human security review ([SECURITY.md](../SECURITY.md#review-status)).
- **You need to change Okta.** It creates, updates and deletes users, groups, apps, policies and more, and asks for confirmation (MCP elicitation) before destructive actions. independent-okta-mcp only reads.
- **One admin uses it from their own machine.** It runs as a local process started by the MCP client, with no server to host.
- **You don't have API Access Management.** It uses an org app's Okta API scopes. independent-okta-mcp needs a custom authorization server, which in production orgs is the API Access Management add-on ([prerequisites](okta-setup.md#prerequisites)).
- **You need an OSI-approved license.** It is Apache-2.0; independent-okta-mcp is Apache-2.0 with the Commons Clause, which is source-available, not open source.
- **You need branding, email templates or domains.** It manages them; independent-okta-mcp doesn't cover them.

## Choose independent-okta-mcp when

- **Several people with different jobs share it.** Okta groups map to roles in a version-controlled policy file ([design §9](design/mcp-server.md#9-authorization-okta-groups--roles--tools)); each user sees only their role's tools and commands, and every call is checked against the policy. Okta's server gives everyone the same tools: those its configured scopes allow.
- **Users shouldn't hold Okta API credentials.** Users sign in to the MCP server with OAuth and get a token only for it. The server calls Okta with one service app (`private_key_jwt` and DPoP, `.read` scopes only), whose key stays on the server. With Okta's server each user's machine holds an Okta API credential: a token from a native OIDC app with its granted Okta API scopes (users are assigned to the app; per Okta's documentation, the signed-in user's admin permissions also limit what such a token can do), or a service app's private key, with that app's scopes and admin roles. Its setup turns DPoP off.
- **You want hosted clients.** It runs as one HTTP server that many users reach, so clients that can't start a local process (the Claude connector, ChatGPT) can use it ([clients](compatibility-matrix.md)). Okta's server is stdio-only.
- **Reads must be safe by construction.** The server has no code path that writes to Okta, so a prompt-injected or mistaken request can't change the org.

## Other differences

| | independent-okta-mcp | Okta's MCP server |
|---|---|---|
| Commands | Built from Okta's pinned OpenAPI spec through a registry: 24 read-only domains | Hand-written against the Okta Python SDK: about 113 tools, reads and writes |
| Tools the model sees | One per domain (`okta_users`), with a `command` argument, plus `okta_help` and `okta_status`: a smaller tool list in context | One per operation |
| Sensitive data | Every command is classified by the data it returns, its sensitivity derived from that; results are redacted by key name (`scrub.yaml`) | Not described |
| Audit | A log line for every call: who, which role, which command, the outcome | Log level and log file settings |
| Rate limits | 429s retried once, then reported; the runbook caps the service app's share | The README warns that it uses rate limits |
| Paging | Signed cursors bound to the caller and command | Not described |
| Model guidance | Per-domain guides as MCP resources; results marked as data, not instructions; composite commands such as `diagnostics login-failures` | Not described |
| Releases | Signed, attested multi-platform container images with SBOMs; PyPI | PyPI, a Dockerfile |
| Python | 3.12 or later | 3.13 or later |
