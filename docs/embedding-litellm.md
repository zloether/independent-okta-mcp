# Embedding behind LiteLLM

A reference for [embedded mode](embedding.md) behind a [LiteLLM](https://docs.litellm.ai/docs/mcp) gateway. Users sign in to LiteLLM as they already do. LiteLLM signs each request with the user's identity (its [MCP JWT signer](https://docs.litellm.ai/docs/mcp_zero_trust)), and the example verifies it. Users need no Okta token, and the org needs no API Access Management.

The code is [`examples/litellm/litellm_example.py`](../examples/litellm/litellm_example.py), an embedder that imports only `okta_mcp.embed`. `tests/test_litellm_example.py` runs it.

> Run on 2026-12-26 with LiteLLM 1.115.1 and a mocked Okta: users with LiteLLM keys, and a script as the client. Not tried: LiteLLM sign-in through a company identity provider, a real MCP client, a real org.

## How it works

1. The user's MCP client connects to LiteLLM with the user's own LiteLLM credential.
2. For each tool list or tool call, LiteLLM sends this server a token valid for five minutes, naming the user (`sub`, `email`) and the one tool being called (`scope`).
3. The example verifies the token, looks the user up in its own list, and allows the commands their roles grant.

The user list and roles are a toy permission service, read at startup. Replace `UserPermissions` with your own, and keep its scope check.

## Setup

1. **LiteLLM:** add the server and the signer. `default_on` matters: without it, requests aren't signed and this server refuses them.

   ```yaml
   mcp_servers:
     okta:
       url: "https://okta-mcp.example.com/mcp"
       transport: http
       allow_all_keys: true  # or grant it to teams and keys
   guardrails:
     - guardrail_name: mcp-jwt-signer
       litellm_params:
         guardrail: mcp_jwt_signer
         mode: pre_mcp_call
         default_on: true
         issuer: "https://litellm.example.com"
         audience: "okta-mcp"
         ttl_seconds: 300
   ```

   - Set `MCP_JWT_SIGNING_KEY` to a 2048-bit or larger RSA private key (PEM, or `file:///path`), the same on every LiteLLM replica. Without it, each start makes a new key. Protect it like the service key: whoever has it can be any user here.
   - Leave `allowed_scopes` unset: the example needs the scope LiteLLM makes for each call.
   - LiteLLM has one signer, so every MCP server behind it gets the same `issuer` and `audience`. If you already run it, keep your values and use them below.
2. **This server:** set the [standard environment](runbook.md), less the OAuth variables `build_app` refuses ([Configuration](embedding.md#configuration)), plus:

   | Variable | Value |
   |---|---|
   | `LITELLM_ISSUER`, `LITELLM_AUDIENCE` | The signer's `issuer` and `audience`, exactly |
   | `LITELLM_JWKS_URL` | `https://<LiteLLM host>/.well-known/jwks.json` |
   | `LITELLM_ROLES` | `{"readers": ["users get", "groups get"], …}` |
   | `LITELLM_USERS` | LiteLLM user ID to roles: `{"alice": ["readers"], …}` |

   Set `MCP_ENV=production` yourself: only the published image sets it for you.

   Run `uv run python examples/litellm/litellm_example.py` (it serves on `127.0.0.1:8080`), with TLS in front as for the standalone server.
3. **Users:** each needs a LiteLLM user of their own, and every key they use must belong to it.
4. **Check** as [scenario D](deployment-scenarios.md#check-it-before-rollout) says: two people in different roles see different tools, and the audit log names each.

## What the example checks, and why

- **The token:** RS256 by a key in LiteLLM's JWKS; `iss` and `aud` exactly yours; not expired, and at most five minutes old. If you raise `ttl_seconds`, raise `MAX_AGE` too.
- **The user is listed.** LiteLLM signs for callers it can't name, too: a key with no user gets `apikey:<hash>`, and the master key gets `default_user_id`. Anyone holding such a key would share one identity. Unlisted IDs get 401, and the example won't start if you list `default_user_id` or `litellm-proxy`. List an `apikey:` ID only for a key that one workload alone uses.
- **The token was signed for this tool.** Every MCP server behind LiteLLM is sent tokens with the same audience, so another one could send a user's token here. The example reads Okta only through the tool the token's scope names. Any valid token can still list the user's tools and call `okta_status`, which shows their roles and the Okta org URL (hide it with `show_org_url=False` in `build`). A token can also be reused for that tool until it expires, and an MCP server whose own tool has the same name (`okta_groups`) gets tokens that work here, so don't put one you trust less behind the same LiteLLM.

## Know before you rely on it

- **`sub` depends on how users sign in.** With LiteLLM keys it is the LiteLLM user ID. If LiteLLM accepts your identity provider's tokens, the signer's default takes their `sub` first. Keep `end_user_claim_sources` to an ID that is never reassigned, not an email, and list that ID in `LITELLM_USERS`.
- **`client_id` in the audit log** is the LiteLLM team or organization of the key, or `litellm-proxy` if it has none. Which MCP client was used is only in LiteLLM's logs.
- **If LiteLLM's signing key leaks,** replace or remove it in LiteLLM, then restart this server: it keeps the keys it has for up to an hour, and for as long as LiteLLM's key list can't be fetched.
- **Changing access** in `LITELLM_USERS` or `LITELLM_ROLES` needs a restart.
- **An unlisted user sees no tools, not a sign-in prompt:** LiteLLM accepted them, so it shows an empty list, and a call fails with "upstream authentication required (HTTP 401)".
- **The server's guides can't be read.** LiteLLM 1.115.1 signs only tool lists and tool calls. Reading or listing resources (`okta://guide/…`, which some tool descriptions point to) and listing prompts reach this server with no token and get 401; LiteLLM shows the lists as empty. Tools and `okta_help` work, but the model goes without most of the guides' advice on interpreting results: only the warnings that mattered most in the [evals](../evals/README.md) are also in tool descriptions and results. Expect these 401s in the server's log.
- **MCP versions:** LiteLLM 1.115.1 speaks 2025-11-25 and older.
