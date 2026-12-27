# Compared with Okta's MCP servers

Okta offers two MCP servers of its own:

- **Okta's open-source server**, [okta/okta-mcp-server](https://github.com/okta/okta-mcp-server). You run it yourself, over stdio. What this page says about it comes from its README and CHANGELOG as of `v1.1.8` (read 2026-11-29).
- **Okta Managed MCP Server**, hosted by Okta at `https://<your Okta domain>/mcp` ([Okta's docs](https://help.okta.com/mcp/en-us/content/topics/mcpserver/mcpserver.htm)). What this page says about it comes from those help pages (read 2026-12-13; tools, scopes and confirmation 2026-12-27). They give no tool-level detail beyond each tool's scopes, no release notes and no data-residency statement.

This page says how independent-okta-mcp differs from each, so you can pick the one that fits. Check Okta's sources for anything newer. independent-okta-mcp is not affiliated with or endorsed by Okta.

## The combination

Each of Okta's servers has some of these properties. independent-okta-mcp is built to have all of them at once: one read-only Okta server that a team with different jobs shares, on your own infrastructure, without giving anyone an Okta admin role to use it.

| | independent-okta-mcp | Okta's open-source server | Okta Managed MCP Server |
|---|---|---|---|
| Self-hosted | Yes | Yes, one copy per user | No: Okta's cloud |
| Several roles on one deployment | Yes: Okta groups map to roles in a policy file | No: what a user can do is the client's scopes | One OIDC app per user type |
| Users need no Okta admin role | Yes: only the server's service app has one (Read-only Administrator for most scopes) | No | No, per Okta's rule for user tokens with Okta API scopes (the managed server's pages don't say) |
| HTTP, one server for many users | Yes | No: stdio | Yes |
| Behind your own MCP gateway | Yes: embedded mode, with your identity and permission code | No | Only Okta's Agent Gateway |
| Okta API coverage | 243 read operations in 27 domains | About 113 tools, reads and writes | 7 Identity Management tool areas, plus Identity Governance |
| Read-only | By construction: no code path writes | Only if granted only `.read` scopes | Only if granted only `.read` scopes |

If you need only one or two of these, one of Okta's servers is probably the simpler choice. The sections below say when.

## Choose one of Okta's servers when

- **You want a supported product.** Okta maintains both. It calls the open-source server Generally Available; the managed server is Early Access, turned on by your Okta account team. independent-okta-mcp is an independent project with no support and no warranty, and has had no independent human security review ([SECURITY.md](../SECURITY.md#review-status)).
- **You need to change Okta.** Both create, update and delete users, groups, apps, policies, branding and more. Both ask for confirmation first: the open-source server before destructive actions (MCP elicitation), the managed server before sensitive ones such as deletions, deactivations and policy changes (elicitation, or a typed `confirm` in clients without it). Clients on MCP protocol 2025-11-25 get no confirmation from the managed server. independent-okta-mcp only reads.
- **You want nothing to run (managed).** Okta hosts, patches and scales the managed server; clients connect over HTTPS. independent-okta-mcp is a server you deploy and keep up to date ([runbook](runbook.md)).
- **One admin uses it from their own machine (open source).** It runs as a local process started by the MCP client, with no server to host.
- **You don't have API Access Management and don't want to run your own identity layer.** Both use an org app's Okta API scopes. independent-okta-mcp's standalone mode needs a custom authorization server, which in production orgs is the API Access Management add-on ([prerequisites](okta-setup.md#prerequisites)). Without it you embed the server behind another OAuth server, such as Amazon Cognito federated to Okta ([embedding-cognito.md](embedding-cognito.md)), which you build and run.
- **You need Identity Governance (managed).** It covers access requests, certifications, entitlements and other OIG features, if your org has OIG. independent-okta-mcp doesn't.
- **You need an OSI-approved license (open source).** It is Apache-2.0; independent-okta-mcp is Apache-2.0 with the Commons Clause, which is source-available, not open source.

## Choose independent-okta-mcp when

You want the combination above. In detail:

- **Several people with different jobs share it.** Okta groups map to roles in a version-controlled policy file ([design §9](design/mcp-server.md#9-authorization-okta-groups--roles--tools)); each user sees only their role's tools and commands, and every call is checked against the policy. Okta's servers decide what a user can do by the scopes granted to the client app. The managed server's docs suggest a separate OIDC app per user type to give each type different access.
- **Users shouldn't hold Okta admin access.** Users sign in to the MCP server with OAuth and get a token only for it. They need no Okta admin role. The server calls Okta with one service app (`private_key_jwt` and DPoP, `.read` scopes only), whose key stays on the server. With either of Okta's servers each user holds a token for the Okta API itself, with the app's granted Okta API scopes. Per Okta's documentation for such tokens, the signed-in user's own admin permissions also limit what the token can do, so users need an admin role that covers the tasks; the managed server's pages don't say otherwise. The open-source server can instead use a service app's private key on the user's machine, with that app's scopes and admin roles; its setup turns DPoP off.
- **You want hosted clients without Okta's managed server.** It runs as one HTTP server that many users reach, so clients that can't start a local process (the Claude connector, ChatGPT) can use it ([clients](compatibility-matrix.md)). Okta's open-source server is stdio-only. Okta's managed server is also HTTP, but its docs name only VS Code with GitHub Copilot as a client and say that dynamic client registration isn't supported. The client must accept a client ID you enter, as with independent-okta-mcp. It also needs MCP protocol version 2025-11-25.
- **Company policy says MCP traffic goes through your own gateway.** In embedded mode ([embedding.md](embedding.md)) the server is a Python dependency behind your MCP gateway. Your code decides who the caller is from the request, and your permission system decides each call, including which fields of the result come back. It needs no Okta OAuth in front of it: any OAuth server, or none, can identify the caller. Okta's managed server takes only Okta-issued tokens, and its gateway option is Okta's own Agent Gateway (the Okta for AI Agents license). Okta's open-source server runs over stdio on the user's machine with the user's own Okta credential.
- **Company policy says it must be self-hosted.** It runs on your infrastructure, in your network, under your logs; Okta result data passes only through your server (and your model provider). Okta's managed server runs in Okta's cloud, and its pages state no data-residency or retention terms. Okta's open-source server is self-hosted too, but one copy per user.
- **Reads must be safe by construction.** The server has no code path that writes to Okta, so a prompt-injected or mistaken request can't change the org. Okta's servers are read-only only if every app is granted only `.read` scopes.
- **Your org is on a government cell.** The managed server isn't offered on Okta for Government Moderate or High, or Okta for US Military. independent-okta-mcp is untested there; it needs only the Okta Management API and a custom authorization server (standalone) or your own identity layer (embedded).

## Other differences

| | independent-okta-mcp | Okta's open-source server | Okta Managed MCP Server |
|---|---|---|---|
| Runs | Your server, over HTTP, alone or embedded behind your gateway | The user's machine, over stdio | Okta's cloud, over HTTPS |
| Commands | Built from Okta's pinned OpenAPI spec through a registry: 27 read-only domains | Hand-written against the Okta Python SDK: about 113 tools, reads and writes | Users, groups, apps, policies, System Log (read only), devices, customization, OIG; reads and writes |
| Tools the model sees | One per domain (`okta_users`), with a `command` argument, plus `okta_help` and `okta_status`: a smaller tool list in context | One per operation | Two per area, one to read and one to change (`read_user`, `manage_user`), loaded by the token's scopes |
| Sensitive data | Every command is classified by the data it returns, its sensitivity derived from that; results are redacted by key name (`scrub.yaml`) | Not described | "Removes extra response fields" to save tokens; no redaction described |
| Audit | A log line for every call: who, which role, which command, the outcome | Log level and log file settings | Not described |
| Rate limits | 429s retried once, then reported; the runbook caps the service app's share | The README warns that it uses rate limits | 100 requests per minute per org, plus Okta's API limits |
| Paging | Signed cursors bound to the caller and command | Not described | Not described |
| Model guidance | Per-domain guides as MCP resources; results marked as data, not instructions; composite commands such as `diagnostics login-failures` and `logs count` | Not described | Not described |
| Releases | Signed, attested multi-platform container images with SBOMs; PyPI | PyPI, a Dockerfile | Okta-managed; Early Access |
| Needs | Python 3.12 or later, or the container image; a custom authorization server (standalone) or your own identity and permission code (embedded) | Python 3.13 or later | An Okta product subscription for the core tools; OIG for governance tools; Okta for AI Agents only to use it through Okta's Agent Gateway |
