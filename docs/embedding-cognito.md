# Embedding with Amazon Cognito

A reference for [embedded mode](embedding.md): Amazon Cognito as the MCP authorization server, federated to your Okta org, so an org **without API Access Management** (no custom authorization server) can still give each person their own sign-in and role. The code is [`examples/cognito/`](../examples/cognito/): an embedder that imports only `okta_mcp.embed`, and the Cognito Lambda it relies on. `tests/test_cognito_example.py` runs both.

The pattern was tested end to end through the claude.ai connector (2026-12-12), with the same verifier, Lambda and discovery but a permission service of its own: sign-in through Cognito and Okta, roles from Okta groups in `okta_status`, and `labels` and `basis` in the audit log. The example's `GroupPermissions` is covered by `tests/test_cognito_example.py` only.

## How it fits together

```
MCP client ──► /mcp (401 + WWW-Authenticate)
           ──► /.well-known/oauth-protected-resource/mcp     (served by the example)
           ──► /.well-known/oauth-authorization-server       (served by the example: Cognito's endpoints)
           ──► Cognito Managed Login ──► Okta (org authorization server, OIDC) ──► back to Cognito
                  └─ pre token Lambda: Okta role groups → access token claim okta_groups
           ──► /mcp with the Cognito access token
                  └─ CognitoIdentity verifies it; GroupPermissions maps okta_groups to commands
```

- **Okta** signs people in and sends their role group *names* in a `groups` claim. The org authorization server can't put group IDs in a claim.
- **Cognito** maps that claim to the user attribute `custom:okta_groups` at each Okta sign-in. The [`pre_token.py`](../examples/cognito/pre_token.py) Lambda copies it into the access token as `okta_groups`, but only for users who came through the Okta provider.
- **The example** ([`cognito_example.py`](../examples/cognito/cognito_example.py)):
  - verifies the token;
  - names the caller by Cognito's `sub`, with the role groups they hold as `labels`;
  - grants each role group's commands, with the allowing groups as `basis`;
  - serves the discovery documents MCP clients need.

The roles are a toy permission service: a JSON map of group name to commands (`COGNITO_ROLES`). Replace `GroupPermissions` with your own. Calls are still checked against the server's redaction rules, budgets and read-only client.

## Setup

1. **Okta app** (in your org):
   - Type: OIDC **web** app, grant type authorization code.
   - Sign-in redirect URI: `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/idpresponse`.
   - Groups claim (Sign On → OpenID Connect ID Token): type **Filter**, name `groups`, **Starts with** your role-group prefix, such as `mcp-okta-`. Set this **before anyone signs in**: see [Groups missing after setup](#troubleshooting).
   - Assign the app only to the role groups, never to users directly. Then someone removed from every role group can't sign in at all.
   - Keep its client secret for step 3, and out of any infrastructure state.
2. **Cognito user pool:**
   - **Essentials tier** or higher: access token customization needs it.
   - Admin-created users only, so nobody can sign up directly.
   - A custom attribute `okta_groups`: string, mutable, up to 2048 characters.
   - A **Managed Login** domain (version 2, not the classic Hosted UI), and a branding record for each app client (Cognito's default look is fine).
   - A **resource server** whose identifier is the server's public URL, `https://<host>/mcp`, with one scope, `access`. The full scope is then `https://<host>/mcp/access`.
   - **App clients** per MCP client:
     - public (no secret), authorization code flow;
     - scopes `openid` and the resource server's scope;
     - read and write attributes `email` and `custom:okta_groups`;
     - callback URLs, which must match exactly:
       - claude.ai: `https://claude.ai/api/mcp/auth_callback` and `https://claude.com/api/mcp/auth_callback`;
       - Claude Code: `http://localhost:<fixed port>/callback`.
     - Never give a client the `aws.cognito.signin.user.admin` scope: with it, a user's own access token could set their `custom:okta_groups`.
3. **OIDC identity provider** in the pool, named for example `Okta`:
   - issuer: your Okta org URL (`https://<org>.okta.com`, the org authorization server);
   - the Okta app's client ID and secret;
   - scopes `openid email profile groups`;
   - attribute mapping: `username` ← `sub`, `email` ← `email`, `custom:okta_groups` ← `groups`.

   Create it with the AWS CLI or console rather than infrastructure as code, so the client secret never lands in state. Enable it as each app client's only identity provider.
4. **Pre token generation trigger:** deploy `pre_token.py` as a Python Lambda with event version **V2**, and set:
   - `OKTA_PROVIDER_NAME`: the provider's name from step 3;
   - `GROUP_PREFIX`: the Okta filter's prefix.

   It needs no permissions beyond writing its own logs, and uses only the standard library.
5. **The server:** set the [standard environment](runbook.md), less the OAuth variables `build_app` refuses ([Configuration](embedding.md#configuration)), plus:

   | Variable | Value |
   |---|---|
   | `COGNITO_PUBLIC_URL` | `https://<host>/mcp`, the resource server's identifier |
   | `COGNITO_REGION`, `COGNITO_USER_POOL_ID` | The pool, e.g. `us-east-2`, `us-east-2_AbC123` |
   | `COGNITO_DOMAIN` | `https://<prefix>.auth.<region>.amazoncognito.com` |
   | `COGNITO_CLIENT_IDS` | The app clients whose tokens are accepted, comma-separated |
   | `COGNITO_ROLES` | `{"mcp-okta-readers": ["users get", "groups get"], …}` |

   Set `MCP_ENV=production` yourself: only the published image sets it for you.

   Run `uv run python examples/cognito/cognito_example.py` (it serves on `127.0.0.1:8080`), with TLS in front as for the standalone server.
6. **Clients:** give each one its app client ID and no secret.
   - claude.ai: add a custom connector with the URL and the client ID.
   - Claude Code [not yet tested]: `claude mcp add --transport http --client-id <id> --callback-port <fixed port> <name> https://<host>/mcp`. Check the flags with `claude mcp add --help` in your version.

   There's no dynamic client registration, so clients must be given an ID.

## What the example checks, and why

- **The token** must pass every one of these checks:
  - signed with RS256 by a key in the pool's JWKS;
  - `iss` is the pool, and `token_use` is `access`;
  - `client_id` is listed;
  - `scope` holds `https://<host>/mcp/access`;
  - `aud`, *if present*, is exactly this server's URL;
  - `iat` is at most 65 minutes old.

  The scope is what binds a token to this server. Cognito access tokens carry `aud` only under resource binding, when the client sent `resource` (RFC 8707) to a Managed Login domain.

  The JWKS is fetched hourly. An unknown `kid` triggers a refetch at most once a minute, so made-up `kid`s can't flood Cognito with requests, or after five seconds if the last fetch failed.
- **Groups come from the verified token, never from `Caller.labels`.** Labels are display only, the caller can see them, and they are capped at 16. `identify` keeps the verified token for the request, and `visible` and `authorize` check that it belongs to the same caller.
- **The Lambda trusts `custom:okta_groups` only for users federated through Okta.** Anyone else gets `okta_groups: []`. So do names outside the prefix or the plain alphabet (letters, digits, space, `.`, `_`, `-`), and so does a list of more than 50 groups. The Lambda always sets the claim, so no other source can supply it.
- **Discovery is served by this origin.** Cognito publishes OpenID discovery but not RFC 8414 metadata. So the protected resource metadata names this server's own origin as the authorization server, and the example serves that origin's metadata, pointing at the pool's endpoints. It lists public clients with PKCE, and no `openid` scope: an ID token's `iss` is the pool, which would fail an OIDC client's issuer check.

## Know before you rely on it

- **Revocation lags.** Okta group changes and deactivations reach Cognito only at the user's next *Okta* sign-in, and reconnecting a client isn't always one: while the user's Managed Login session lasts (about an hour [Likely]), Cognito issues a new code without asking Okta. Refresh tokens also keep the stored groups until they expire. To cut someone off at once:
  1. run `aws cognito-idp admin-user-global-sign-out`, which revokes their refresh tokens;
  2. run `aws cognito-idp admin-delete-user`, which forces a real Okta sign-in next time;
  3. wait out the 60-minute access token, which the server checks by signature, not with Cognito.

  A federated user's Cognito username is `<provider>_<Okta user ID>`.
- **Group names, not IDs.** The filter and the roles match by name. A role group renamed in Okta stops matching, and its members lose the role until the roles are updated: the example fails closed. A group with a role name that comes from a connected directory (AD, LDAP) or an app also matches. If your org has such integrations, make sure only Okta admins can create groups with the role prefix there.
- **RFC 9207 `iss` in the sign-in redirect.** Clients that check it, such as the MCP Python SDK, expect this server's origin. AWS documents only `code` and `state` in Cognito's redirect, so today there's nothing to check. If Cognito ever adds `iss`, it will name the pool, and those clients will stop at sign-in.
- **Sensitivity-raising arguments** are refused, as for any embedder ([Limits](embedding.md#limits-of-this-milestone)).
- **Cost.** Users who sign in through OIDC federation have their own Cognito free tier: 50 monthly active users, then $0.015 each, on top of the Essentials tier (AWS pricing page, read 2026-12-10).

## Troubleshooting

- **Groups missing after setup.** If the groups claim filter was set after a user's first sign-in, their stored groups can stay empty however often they reconnect, because of the Managed Login session above. Signs: `okta_status` shows only the role `embedded` and no commands, and `aws cognito-idp list-users --filter 'email = "<email>"'` shows no `custom:okta_groups`. Delete the Cognito user and sign in again.
- **Commands missing after access is granted.** A client that listed tools while it was granted nothing keeps only `okta_status` until it lists them again. The stateless server can't announce the change, so reconnect the client.
- **`invalid_grant` at the token exchange.** The domain is on the classic Hosted UI: only Managed Login accepts the `resource` parameter MCP clients send.
