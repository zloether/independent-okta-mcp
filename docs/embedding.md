# Embedding the server

For running the server behind your own MCP gateway and permission system, as a Python dependency, instead of `okta-mcp` with Okta OAuth and `policy.yaml`. Everything else is the same code: command validation, the read-only Okta client, pagination, redaction, budgets and the audit log.

Status: first milestone (plan 10.4). The interface below is the supported one; see [What you can rely on](#what-you-can-rely-on).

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
| | `authorize(request) -> Allow \| None` | Every tool call that passed `visible` and validation, a resumed page included, before any Okta request | Raises, times out, `None` or anything but an `Allow`: `forbidden_by_policy`, no Okta request |

- **`identify`** gets the Starlette request: headers, client address, URL. The body is not readable there. Verify every credential you rely on, for example the gateway's own and, separately, the identity of the person it acts for. `Caller.id` must be stable and never reused for someone else: cursors, the per-user rate limit and the audit log key on it.
- **`visible`** drives tool lists, `okta_help`, `okta_status` and the first check of each call. It is fetched again on every request, so a tool list a client cached grants nothing. Cache in your provider if your permission service needs it.
- **`authorize`** gets an `AuthorizationRequest`: the caller, the domain and command (`groups`, `get`), and the validated args, read-only, named as `okta_help` names them. A target such as `user` is as the caller wrote it: a login is looked up in Okta only after you allow the call. If your policy is by ID, refuse anything that isn't one.
- **`Allow(fields=...)`** limits each returned item to those dotted paths (`id`, `profile.name`), after redaction and before `select` or `links` read it, so `select: "*"` can't widen it. `fields=None` is no limit; `()` returns empty items.

Each provider call, and reading what it returns, is bounded by `provider_timeout` (default 5 s); once that fires the answer is refused, even if the provider then returns. Keep `visible` cheap and non-blocking: a synchronous iterable it returns is read on the event loop.

## Configuration

`build_app` reads the environment as `okta-mcp` does ([runbook](runbook.md), design §11.3), or the `environ` mapping you pass. The Okta variables, `MCP_CURSOR_KEY`, the limits, `MCP_AUDIT_LOG` and `MCP_ALLOWED_ORIGINS` apply as documented. These are refused if set at all, since your providers or your ASGI server replace them: `MCP_POLICY_FILE`, `MCP_PUBLIC_URL`, `MCP_ISSUER`, `MCP_AUDIENCE`, `MCP_REQUIRED_SCOPE`, `MCP_ALLOWED_CLIENT_IDS`, `MCP_GROUPS_CLAIM`, `MCP_MAX_TOKEN_AGE`, `MCP_HOST`, `MCP_PORT`, `MCP_TRUST_PROXY`, `MCP_DEV_MODE`, `MCP_DEV_PRINCIPAL_FILE`. A bad configuration raises `ConfigError` (its `errors` lists every problem) from `build_app`, before anything is served.

The app serves `/mcp`, `/healthz` and `/readyz` (ready once the service token is in hand). Put TLS in front of it, as for the standalone server.

## Limits of this milestone

- **No search, filter, sort or `q` arguments (any argument with an `arg_rule`), and no argument that raises a call to sensitive** (for example `groups list` with `expand: stats`). They are refused for every caller: an expression can read back a field a field limit hides, one character at a time, and the provider interface has no way yet to say which attributes a caller may name.
- The audit log's `roles` is `["embedded"]` for every caller; `uid`, `sub` and `client_id` are the `Caller`'s. A refused call's `reason` doesn't say which check refused it; a provider failure is logged as the operational event `embed_provider_failed` (`provider`, `reason`: `error`, `timeout` or `invalid`; at most once a minute per provider method).
- A list's `next_cursor` is signed, not encrypted: it carries the next page's query (often the last item's ID) and any user ID a login resolved to. If an ID is a field you hide, refuse list commands or resumption for that caller.
- As for the standalone server, the per-user rate limit is per process, and replicas need the same `MCP_CURSOR_KEY` for a cursor from one to work on another.

## Example

[`examples/embedded/gateway_example.py`](../examples/embedded/gateway_example.py) imports only `okta_mcp.embed`, verifies a stand-in gateway key and user header, and exposes `groups get` for one approved group with a fixed set of fields. `tests/test_embed.py` runs it: an approved caller gets only those fields; another is refused before any Okta request.

## What you can rely on

The supported interface is `okta_mcp.embed`'s `__all__`: `build_app`, `Caller`, `Allow`, `AuthorizationRequest`, `IdentityProvider`, `AuthorizationProvider`, `ConfigError` and `Request` (Starlette's, re-exported), with the behavior this page describes. Every other module under `okta_mcp` is private and may change in any release. Changes to the interface follow [versioning](versioning.md) and are listed in the [changelog](../CHANGELOG.md).
