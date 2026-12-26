# MCP clients

How an MCP client connects to independent-okta-mcp, and which clients have been tried. The Okta side is in [`okta-setup.md`](okta-setup.md); the evidence behind each rule is in [`design/spike-findings.md`](design/spike-findings.md).

## What a client must support

independent-okta-mcp is an OAuth resource server; Okta is the authorization server (design §8.3). A client connects if it can do all of these:

- **Streamable HTTP** to `MCP_PUBLIC_URL`, with `Authorization: Bearer`. The token must be a plain bearer token: one bound to the client (a `cnf` claim, as DPoP gives) is refused with 401, since the server doesn't check the proof (design §8.5).
- **Discovery from the 401.** The server answers an unauthenticated request with `WWW-Authenticate: Bearer resource_metadata=…`; the client reads that document, then Okta's metadata (OIDC discovery or RFC 8414; Okta serves both).
- **Authorization code with PKCE (S256)**, as a public client.
- **A client ID you set.** Okta has no open dynamic client registration, so each client is an app an admin registered (`clients:` in the setup config), and the client must let you enter that app's client ID.
- **A fixed redirect URI.** Okta matches the redirect URI exactly, host and port included: `localhost` is not `127.0.0.1`, and a client that picks a new loopback port for each sign-in can't connect.

The client's requested scopes must be allowed by the authorization server's rule. The setup tools allow `openid profile email offline_access okta-mcp`.

## Claude Code

Register `http://localhost:8765/callback` as the client app's redirect URI (the host is not configurable in Claude Code; the port is), then:

```sh
claude mcp add --transport http okta https://mcp.example.com/mcp \
  --client-id 0oa1client0000000000 --callback-port 8765
```

Start sign-in from `/mcp` in a session. Claude Code requests `okta-mcp offline_access`, so the rule must allow `offline_access` even without refresh tokens (the setup tools do this). With refresh tokens on ([option B](okta-setup.md#refresh-tokens-option-a-or-b)), keep access tokens well above 5 minutes: Claude Code refreshes a token that is close to expiry.

## Claude connector (claude.ai)

Claude's servers make the connection, so `MCP_PUBLIC_URL` must be reachable from the internet with a public TLS certificate. Register both `https://claude.ai/api/mcp/auth_callback` and `https://claude.com/api/mcp/auth_callback` (Anthropic says the callback may move to `claude.com`) on the client app, then in claude.ai: Settings → Connectors → Add custom connector, the server's URL, and under Advanced settings the app's client ID, with no client secret. Claude Code signed in to the same claude.ai account lists it as `claude.ai <name>`.

It requests `okta-mcp offline_access`. Under [option A](okta-setup.md#refresh-tokens-option-a-or-b) Okta grants only `okta-mcp`, so when the access token expires the connector shows `needs authentication` and the user reconnects. After reconnecting as a different user, the client may keep the previous user's tool list (see the matrix).

## ChatGPT (developer mode)

Like the Claude connector, it connects from the vendor's servers, so `MCP_PUBLIC_URL` must be public with a public TLS certificate. Turn on developer mode, then add a custom MCP server: the server's URL and **OAuth**. Under **Advanced OAuth settings** ChatGPT shows what it discovered; change these:

- **Registration method:** User-Defined OAuth Client. Ignore the discovered registration URL: it is Okta's admin client API, not open registration.
- **Callback URL:** ChatGPT shows one per connector (`https://chatgpt.com/connector/oauth/<id>`). Register it on the client app before signing in; use a separate client app for ChatGPT.
- **OAuth client ID:** the app's client ID, with no secret.
- **Token endpoint auth method:** `none`. It defaults to `client_secret_jwt`, which a public client can't use.
- **Scopes:** default scope `okta-mcp` (discovered); base scopes `offline_access` is optional (granted only under [option B](okta-setup.md#refresh-tokens-option-a-or-b)). With OIDC on (the default) it also requests `openid email`, which the setup tools' rule allows.

## Rolling out to many users

An admin can hand every user the server's settings, so nobody types a URL or client ID. Each user still signs in to Okta as themselves, and still needs a role group: the settings grant nothing, and the client ID is not a secret. These steps come from the vendor's documentation (read 2026-12-26) and haven't been run against this server.

**Claude Code:** the [`managedMcpServers`](https://code.claude.com/docs/en/managed-mcp#provide-servers-through-managed-settings) managed setting (Claude Code 2.1.259 or later) adds the server for everyone and leaves users' own servers alone. It takes the same values as the `claude mcp add` command above:

```json
{
  "managedMcpServers": {
    "okta": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "oauth": { "clientId": "0oa1client0000000000", "callbackPort": 8765 }
    }
  }
}
```

To allow only the servers you choose, deploy a `managed-mcp.json` with the same entry under `mcpServers` instead; its [effect on users' other servers and connectors](https://code.claude.com/docs/en/managed-mcp#exclusive-control-with-managed-mcp-json) is on that page.

**Claude connector (claude.ai):** on Team and Enterprise plans an Owner [adds the connector for the organization](https://claude.com/docs/connectors/custom/remote-mcp), under Organization settings → Connectors, with your own OAuth client: the app's client ID and no secret. Each member then connects with their own account.

**ChatGPT and other clients:** not looked at.

These settings decide what a managed client offers, not who can reach the server. That is still `MCP_ALLOWED_CLIENT_IDS`, the role groups and your network. If a central gateway sits in between, see [deployment scenarios, D](deployment-scenarios.md#d-behind-a-central-mcp-gateway).

## Matrix

| Client | Version | Discovery used | Client ID | Redirect URI | Scopes requested | Result | Tested against |
|---|---|---|---|---|---|---|---|
| Claude Code | 2.1.311 | The 401, then the path-specific metadata URL (`/.well-known/oauth-protected-resource/mcp`); never the root URL. Okta's metadata fetched directly | `--client-id` | `http://localhost:8765/callback` (`--callback-port`) | `okta-mcp offline_access` | ✅ Both test users signed in with the right `uid` and group ID; silent refresh works under option B | The spike check server, 2026-11-04. This server over loopback `http`, 2026-11-15: both users signed in, each saw only its role's tools; refresh token granted (refresh against this server: the 2.1.326 row). Behind Caddy with a public TLS certificate, 2026-11-16 (a Claude Code cloud session; its version wasn't recorded, so `2.1.311` covers only the runs before it): the helpdesk user signed in and ran commands from each of its four tools |
| Claude Code | 2.1.326 | As above | `--client-id` | `http://localhost:8765/callback` (`--callback-port`) | `okta-mcp offline_access` | ✅ Signed in, each user saw only its role's callable tools, and a call after the access token's lifetime refreshed with no new sign-in (option B; Claude Code most likely refreshed before expiry, so refresh after a 401 is untested). Under option B with 5-minute tokens, role changes and group removal took effect at the next refresh with no browser, a refused refresh surfaced Okta's "User is not assigned to the client application", and token revocation signed it out (plan 8.2) | This server's `0.1.1` image behind Caddy on `localhost` with its local CA (`NODE_EXTRA_CA_CERTS`), deployed from the runbook on a clean Mac, 2026-11-28 (plan 7.3, 4.6, 8.2) |
| Claude connector (claude.ai), used from Claude Code | Not shown (2026-11-29) | The 401 and the server's metadata; not logged (the server logs no requests) | Advanced settings, no secret | `https://claude.ai/api/mcp/auth_callback` | `okta-mcp offline_access` (granted `okta-mcp` under option A), PKCE S256, `resource`, `prompt=consent` | ✅ Signed in; `okta_status` showed only the user's role's tools; `okta_groups list` returned groups and a cursor. Under option A an expired token shows `needs authentication`, and reconnecting works. ⚠ Signing in again as another user within the same Claude Code session kept the first user's tool list (seen twice, including after clearing authentication and refreshing the tool list by hand; claude.ai refreshes it on a schedule, not at reconnect), though `okta_status` showed the new user's role; the server still refuses what the new role can't call. Start a new session after switching users | This server at `10bd02b` (`main` after `0.1.1`) behind Caddy with a public TLS certificate on a cloud host, 2026-11-29 (plan 0.6, 4.6) |
| ChatGPT (developer mode, web) | Not shown (2026-11-29) | The server's metadata (resource, authorization server) and Okta's metadata, shown under Advanced OAuth settings | User-Defined OAuth Client, no secret, token endpoint auth `none` (default `client_secret_jwt` changed) | `https://chatgpt.com/connector/oauth/<id>`, one per connector | `openid email offline_access okta-mcp` (OIDC on, the default, adds `openid email`); granted `okta-mcp email openid` under option A. PKCE S256, `resource` | ✅ The helpdesk user signed in and called tools | As the Claude connector row, same day, through the Claude connector's client app (a separate app, as advised above, wasn't tried) (plan 0.6, 4.6) |

No other client has been tried. A row is added when one is ([plan](implementation-plan.md) steps 0.6, 4.6 and 8.2); if you try one, an issue with the result is welcome.

## TLS

With the TLS 1.3 settings in [runbook §3.3](runbook.md#33-proxy-and-exposure) (X25519MLKEM768, then X25519). Run in front of this server on 2026-12-07 (Caddy 2.11.9): the claude.ai and ChatGPT connectors connect; X25519MLKEM768 is negotiated by Node 24 (Claude Code), curl on Ubuntu 26.04 and `openssl s_client` 3.5 (OpenSSL 3.5); X25519 by Node 20 and curl on OpenSSL 3.0 (Ubuntu 24.04); Python 3.12 and 3.13 (official images, OpenSSL 3.5) and Node 22 connect too. TLS 1.2 and P-256-only clients are refused. macOS's built-in curl (LibreSSL) is untested.
