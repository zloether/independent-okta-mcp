# Embedding the server

For running the server behind your own MCP gateway and permission system, as a Python dependency, instead of `okta-mcp` with Okta OAuth and `policy.yaml`. Everything else is the same code: command validation, the read-only Okta client, pagination, redaction, budgets and the audit log.

Users need no Okta token in this mode: any credential your code can verify will do, such as a statement the gateway signs. If your gateway can send each user's own Okta token for this server, the standard server may be enough. [Deployment scenarios, D](deployment-scenarios.md#d-behind-a-central-mcp-gateway) compares them and lists gateways tried.

Status: first milestone (plan 10.4), **provisional until `1.0`**, when it joins the stable interface; see [What you can rely on](#what-you-can-rely-on).

## How it works

```python
from okta_mcp.embed import Allow, Caller, build_app

app = build_app(identity=MyIdentity(), authorization=MyPermissions())
# serve `app` with any ASGI server, lifespan on: uvicorn.run(app, lifespan="on")
```

You supply two objects:

| | Method | Called | Fail closed |
|---|---|---|---|
| `IdentityProvider` | `identify(request) -> Caller \| None` | Every request to `/mcp` | Raises, times out or returns anything but a `Caller`: 401 |
| `AuthorizationProvider` | `visible(caller) -> Iterable[(domain, command)]` | Every request to `/mcp`, after `identify` | Raises, times out or returns a malformed list: nothing visible, every call refused |
| | `authorize(request) -> Allow \| None` | Every tool call that passed `visible` and validation, a resumed page included, before any Okta request; again after a login is looked up | Raises, times out, `None` or anything but an `Allow`: `forbidden_by_policy` (`not_found` if it was the decision after a login lookup), no further Okta request |

- **`identify`** gets the Starlette request: headers, client address, URL. The body is not readable there. Verify every credential you rely on, for example the gateway's own and, separately, the identity of the person it acts for. `Caller.id` must be stable and never reused for someone else: cursors, the per-user rate limit and the audit log key on it. Set `Caller.name` to something a person recognizes (an email or login) if `id` is opaque: `okta_status` and the audit log's `sub` show it.
- **`Caller.labels`** (optional, up to 16 distinct of up to 64 characters; a bad one raises `ValueError`, so `identify` answers 401) are your names for the caller's access, such as the role names your permission service returned. `okta_status` shows them as `roles`, and each audit line logs them as `labels` (never hashed, like `roles`); without them, `okta_status` shows `embedded`. They are display only: nothing reads them for authorization, so a label can't grant or narrow anything, and they don't say which rule allowed a given call (`authorize` decides that per call: see `Allow.basis`). The caller sees them: don't put anything there they shouldn't read.
- **`visible`** drives tool lists, `okta_help`, `okta_status` and the first check of each call. It is fetched again on every request, so a tool list a client cached grants nothing. Cache in your provider if your permission service needs it.
- **`authorize`** gets an `AuthorizationRequest`: the caller, the domain and command (`groups`, `get`), and the validated args, read-only, named as `okta_help` names them. A target such as `user` is as the caller wrote it. If it is a login, it is looked up in Okta only after you allow the call, and `authorize` is then asked again with `resolved` (`{"user": "00u…"}`) before the call's own request; decide by that ID if your policy is by ID. A refusal at that point answers `not_found`, the same as for a login that doesn't exist, so it can't tell the caller the login exists (the audit log records it as `provider_refused`). A resumed call gets `resolved` from its cursor in its one decision. `users get`, whose Okta endpoint also takes a login shortname, does the same in this mode: an exact login is looked up and decided again by its ID; a shortname is `not_found`. A value shaped like a user ID is answered only with the user that has exactly that ID (as in standalone mode), so a login that merely looks like an ID can't answer for it. When two decisions both allow, the result keeps only the fields both `Allow`s name.
- **`Allow(fields=...)`** limits each returned item to those dotted paths (`id`, `profile.name`; keys matched ignoring case, as Okta reads attribute names), after redaction and before `select` or `links` read it, so `select: "*"` can't widen it. `fields=None` is no limit; `()` returns empty items.
- **`Allow(basis=...)`** (optional) says why you allowed the call, such as the rule or role your permission service matched. It goes to the audit log only, never to the caller: each line's `basis` lists the distinct values the call's allowing decisions gave, in order (up to 4, then `basis_truncated`), never hashed. A call decided again after a login lookup can have two. One refused after an allow (at its second decision, or by the field-limit check) keeps the first, so a `tool_denied` line can show what allowed it before the refusal. A late answer is a refusal and records nothing. Up to 128 printable characters.

Each provider call, and reading what it returns, is bounded by `provider_timeout` (default 5 s); once that fires the answer is refused, even if the provider then returns. Keep `visible` cheap and non-blocking: a synchronous iterable it returns is read on the event loop.

## Configuration

`build_app` reads the environment as `okta-mcp` does ([runbook](runbook.md), design §11.3), or the `environ` mapping you pass. The Okta variables, `MCP_CURSOR_KEY`, the limits, the `MCP_AUDIT_*` variables and `MCP_ALLOWED_ORIGINS` apply as documented. These are refused if set at all, since your providers or your ASGI server replace them: `MCP_POLICY_FILE`, `MCP_PUBLIC_URL`, `MCP_ISSUER`, `MCP_AUDIENCE`, `MCP_REQUIRED_SCOPE`, `MCP_ALLOWED_CLIENT_IDS`, `MCP_GROUPS_CLAIM`, `MCP_MAX_TOKEN_AGE`, `MCP_HOST`, `MCP_PORT`, `MCP_TRUST_PROXY`, `MCP_DEV_MODE`, `MCP_DEV_PRINCIPAL_FILE`. Set `MCP_ENV=production` in production: it defaults to `development`, which accepts an `OKTA_API_TOKEN` and `http` origins (the container image sets it; your app doesn't get that). A bad configuration raises `ConfigError` (its `errors` lists every problem) from `build_app`, before anything is served.

`okta_status` shows callers `org_url`, the `OKTA_ORG_URL` the server reads. Pass `show_org_url=False` to `build_app` to leave it out of `okta_status` and its tool description. Only those two change: the org's URL can still reach a caller in results, such as in `_links` with `links: true` or in a link column, unless your `Allow(fields=...)` leaves those out.

The app serves `/mcp`, `/healthz` and `/readyz` (ready once the service token is in hand). Put TLS in front of it, as for the standalone server.

## Searches under a field limit

A search can read back a field without returning it (`search: profile.email sw "a"`, then `"ab"`, …), so with `Allow(fields=...)`:

- A search, filter or sort **expression** (`search`, `sort_by`, a `filter` that takes one) may name only attributes the limit returns, or that sit under one it returns, ignoring case. Anything else is refused.
- A free-text or fixed-set match (`q`, the `filter`s whose matched fields can't be read from the expression) is refused.
- Without a limit (`fields=None`) both work as for the standalone server, short of redacted attributes, which are never searchable.
- `logs count` and `logs timeline` build their results from System Log events, so for them `fields` names **event** fields (`outcome.reason`), not result fields. `count_by` is checked like an attribute in an expression, and `logs timeline` is refused unless the limit returns `actor.id`, `target.id` and `published` (its `leave_out_token_grants` also needs `eventType` and `outcome.result`). Your limit on `logs list` doesn't carry over: return it for each of the three.
- The `policies` history and branch commands return the live policy and rules too (`get-branch-rules` what `get-rules` does). A refusal or a limit on `get`, `get-rules` or `get-rule` doesn't carry over in embedded mode: decide the same for them. In `get-history` and `list-history` the policy's fields are under `policy`.

**Other args are yours to vet.** An arg without a search rule can still select on a field: `since`/`until` on `logs list` narrow to an event's hidden `published` time, a `status` filter reveals a hidden status. `authorize` sees every arg; under a field limit, refuse any that filters on a field you hide.

**`diagnostics app-access` takes only an app ID in this mode**, not a label, so `authorize` always sees which app it decides on.

**Expressions can name other objects.** Without a field limit, an expression is checked only against redaction, as for the standalone server: `apps list` with `filter: user.id eq "00u…"` (or `group.id`) returns that user's or group's app assignments, and the ID is in the expression, never in `resolved`. If your policy is by user or group ID, read `filter` on `apps list`, or set a field limit (under one, `user.id` is refused: an app has no such field to return). `okta_help`'s search line doesn't know your field limit, so it may list attributes a call will be refused for.

## Limits of this milestone

- **No argument that raises a call to sensitive** (for example `groups list` with `expand: stats`): the interface has no way yet to grant one.
- The audit log's `roles` is `["embedded"]` for every caller, the policy role the engine checked; `uid`, `sub`, `client_id` and `labels` (when set) are the `Caller`'s, and `basis` (when set) the `Allow`s'. A call `authorize` (or the field-limit check) refused logs `event: tool_denied`, `reason: provider_refused`, also when the caller was answered `not_found` after a login lookup; one `visible` didn't list logs the standalone reasons. A provider failure is also logged as the operational event `embed_provider_failed` (`provider`, `reason`: `error`, `timeout` or `invalid`; at most once a minute per provider method).
- Cursors are encrypted (AES-GCM under a key derived from `MCP_CURSOR_KEY`), so they show nothing a field limit hides. The standalone server seals its cursors the same way.
- The `not_found` after a refused lookup hides whether a login exists in its text, not its timing: it answers after one more `authorize` round trip than a login that doesn't exist. If that matters, make a refusal by ID take about as long as your permission service's other answers, or refuse logins outright on the first decision and require IDs.
- As for the standalone server, the per-user rate limit is per process, and replicas need the same `MCP_CURSOR_KEY` for a cursor from one to work on another.

## Example

[`examples/embedded/gateway_example.py`](../examples/embedded/gateway_example.py) imports only `okta_mcp.embed`, verifies a stand-in gateway key and user header, and exposes `groups get` for one approved group with a fixed set of fields. `tests/test_embed.py` runs it: an approved caller gets only those fields; another is refused before any Okta request.

For a complete one, with Amazon Cognito as the MCP authorization server federated to Okta (no API Access Management needed), see [Embedding with Amazon Cognito](embedding-cognito.md). For one behind a LiteLLM gateway that signs each user's identity, see [Embedding behind LiteLLM](embedding-litellm.md).

## What you can rely on

The supported interface is `okta_mcp.embed`'s `__all__`: `build_app`, `Caller`, `Allow`, `AuthorizationRequest`, `IdentityProvider`, `AuthorizationProvider`, `ConfigError` and `Request` (Starlette's, re-exported), with the behavior this page describes. Every other module under `okta_mcp` is private and may change in any release.

It is **provisional until `1.0`**: before then a minor release may change it, as for the rest of the interface, with each break marked **Breaking:** in the [changelog](../CHANGELOG.md). From `1.0` it is covered like the rest: breaking changes only in a major release, after a deprecation. Until `1.0`, pin the minor version (`independent-okta-mcp~=0.7.0`).
