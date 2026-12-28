# Implementation Plan

Companion to [`design/mcp-server.md`](design/mcp-server.md) (r5). The design says *what* and *why*; this file says *in what order* and *how we know each step is done*. Work top to bottom; tick boxes as you go.

## How to work a step

1. Read the step's **Design** refs. If the step changes the design, update the design doc in the same PR.
2. Branch: `step/<id>-<slug>` (e.g. `step/2.6-url-builder`).
3. Write tests first (or alongside). Every step has a **Verify** block; it must pass locally and in CI.
4. Standard checks before calling a step done:
   ```
   uv run ruff check . && uv run ruff format --check . && uv run pyright && uv run pytest
   ```
5. Run `/code-review` before opening a PR, on every step; fix the findings or say why not. Steps marked **🔒 trust boundary** (design §12.2) must also pass `/security-review` before merge. Neither replaces the other. Both outcomes go in the pull request description; a declined finding or accepted risk also gets a [decisions log](decisions-log.md) row.
6. Record decisions, and anything learned that changes later steps, in the [decisions log](decisions-log.md). Resolve **Open questions** when their blocking step arrives.
7. Update the step's status in the table below.

Status key: ☐ todo · ◐ in progress · ☑ done · ⏸ blocked

## Status

| Phase | Steps | Status |
|---|---|---|
| 0. Bootstrap & spikes | 0.1–0.6 | ☑ |
| 1. Spec & registry core | 1.1–1.6 | ☑ |
| 2. Okta client & executor | 2.1–2.10 | ☑ |
| 3. Policy & tool surface | 3.1–3.4 | ☑ |
| 4. MCP server & auth | 4.1–4.6 | ☑ |
| 5. Registry authoring (all domains) | 5.0–5.11 (5.11 blocked on a live check) | ◐ |
| 6. Audit, limits, logging | 6.1–6.2 | ☑ |
| 7. Packaging & deployment | 7.1–7.4 | ☑ |
| 8. Hardening & release | 8.1–8.7 (Beta since `0.2.0`, current `0.8.0`; 8.7 whole-repo review fixes released in `0.6.0`; next 8.6 Stable) | ◐ |
| 9. Composite commands (9.1 before 8.4) | 9.1–9.5 | ☑ |
| 10. Post-v1 enhancements (not release-blocking) | 10.1–10.6 (10.4's first milestone released in `0.3.0`, `Caller.labels`, `Allow.basis` and the Cognito reference in `0.5.0`; 10.5 and 10.6 released in `0.4.0`) | ◐ |

**Ordering note vs design §15:** the MCP server (Phase 4) comes *before* bulk registry authoring (Phase 5), so two pilot domains run end to end early and every later registry entry can be smoke-tested through the real server.

**Critical path:** 0.1 → 1.x → 2.x → 3.x → 4.x. The Okta dev-org spike (0.5) runs in parallel; only live checks (2.2 live item, 4.1 manual, 4.6) wait on it.

**Thin slice first (2026-11-03).** The pilot domains run in a real client over stdio before the rest of Phase 2 is built, so the T1 tool surface is tried on a model early. Slice order:

> 2.1 → 2.2 → 2.3 → 2.6 → 2.5 (`link` only) → 2.7 → 2.8 (no cursor) → 3.1 → 3.2 → 2.10 (no resolver) → 3.3 → **4.1**

Then: 2.4, the rest of 2.5 (`body_links`, `link_or_body`), 2.9, cursor resume in 2.8, the resolver in 2.10, 3.4, 4.2 onward. Slice parts of a step are marked **(slice)**; the step is ☑ only when all of it is done. 🔒 reviews run on each slice part as it merges, not deferred.

---

## Phase 0 — Bootstrap & spikes

### 0.1 Package skeleton ☑
Design: §4.1, §11.1 · Depends: —
- [x] `pyproject.toml`: `[project]` (name `okta-mcp`, `requires-python = ">=3.12"`, `license = { file = "LICENSE" }`, `readme = "README.md"`), console script `okta-mcp`, `dev` dependency group (`pytest`, `respx`, `ruff`, `pyright`, `pip-audit`); async tests via anyio's bundled pytest plugin
- [x] Runtime deps: `httpx`, `anyio`, `PyJWT[crypto]`, `pydantic`, `PyYAML`, `jsonschema`, `uvicorn`. `mcp` is added in 0.4 once the v2 version is chosen (exact pin)
- [x] `src/okta_mcp/__init__.py`, `__main__.py` (prints version, exits 0); `src/okta_mcp/data/` included as package data
- [x] Ruff, pyright (strict on `src/`), pytest config in `pyproject.toml`
- [x] `uv lock`; commit `uv.lock`
- [x] `tests/test_smoke.py` imports the package

Verify:
```
uv sync && uv run okta-mcp && uv run pytest && uv lock --check
```
Done when: standard checks pass on a clean clone.

### 0.2 AGENTS.md, CLAUDE.md, README ☑
Design: §12.2 · Depends: 0.1
- [x] `AGENTS.md`: purpose, layout, commands (sync/test/lint), conventions (read-only invariant, registry-first, tests with every change), **trust boundaries** list from design §12.2 with the `/security-review` rule, pointer to this plan, note that `okta-skills` is reference-only
- [x] `CLAUDE.md`: single line `@AGENTS.md`
- [x] `README.md`: one-paragraph description, status (pre-alpha), links to design + plan, license note

Verify: open a new Claude Code session and confirm AGENTS.md content is loaded (ask it for the trust boundaries).

### 0.3 CI ☑
Design: §14 (Hygiene row) · Depends: 0.1
- [x] `.github/workflows/ci.yml`: Python 3.12 + 3.13 + 3.14 + 3.15 matrix (3.15 added 2026-11-23); `uv sync --frozen`; ruff check + format check; pyright; pytest; `uv lock --check`; `pip-audit`
- [x] Pin action versions by SHA

Verify: push the branch; workflow green on every Python version in the matrix.

### 0.3.1 Dependabot ☑
Design: §12.1 (Supply chain row) · Depends: 0.3
- [x] `.github/dependabot.yml`: `uv` and `github-actions` ecosystems, weekly, 14-day cooldown, minor+patch grouped per ecosystem (majors separate)
- [x] Repo settings: Dependabot alerts and security updates on (user)

Verify: GitHub shows the config parsed without errors (Insights → Dependency graph → Dependabot); `gh api repos/zloether/independent-okta-mcp/vulnerability-alerts` returns 204; `…/automated-security-fixes` reports `enabled: true`.

### 0.4 SDK spike (V5) ☑
Design: §5.2, §8.1, §16 V5 · Depends: 0.1
Throwaway code under `spikes/sdk/` (deleted in 4.2; its tests live on in `tests/test_app.py`).
- [x] Choose and exact-pin `mcp` v2; confirm current protocol revision (2026-07-28 expected) and 2025-11-25 back-compat
- [x] Add a Dependabot `ignore` for `mcp` in `.github/dependabot.yml` (removed in 4.5; `mcp` now gets its own PR, outside the grouped one)
- [x] Low-level server (`on_*` handlers) over stateless Streamable HTTP
- [x] Per-request principal from a fake `Authorization` header (SDK auth hooks or ASGI middleware + contextvar)
- [x] `tools/list` returns different tools for two fake principals, with `cacheScope: "private"` and `ttlMs`
- [x] Return `structuredContent` + text fallback; tool `annotations`
- [x] Evaluate the SDK's resource-server helpers (`token_verifier`/`auth`, `get_access_token()`): do they cover PRM at both URLs and the design §8.5 checks?
- [x] Decide `httpx` vs `httpx2` for the Okta client, and the matching HTTP mock for tests (`respx` mocks `httpx` only)

Verify: SDK client (both revisions) shows different tool lists for the two principals. Findings and choices recorded in the [decisions log](decisions-log.md).

### 0.5 Okta dev-org spike — Path A and service app ☑
Design: §8.2–8.5, §10, Appendix C · Depends: — · **Needs: Okta dev org admin access (user-driven)**
Helpers were under `spikes/okta/`; deleted 2026-11-23 (8.3.1). Its service-app probe lives on as [`scripts/okta-probe.py`](../scripts/okta-probe.py), rebuilt on the server's token, DPoP and client code; the rest is in [spike findings](design/spike-findings.md).
- [x] Create dedicated custom AS, scope `okta-mcp`, `groups` access-token claim emitting **IDs** of Okta-mastered `mcp-okta-*` groups, two test groups, two test users
- [x] `scripts/okta-setup.py` (`check`/`apply`) for admins, from the setup used here, and the equivalent `terraform/okta/` module; guide in `docs/okta-setup.md`
- [x] Register a public OIDC client (PKCE); obtain a token via a real MCP client or a local PKCE script
- [x] Record: claims present (`uid`, `sub`, `groups` as IDs, `cid`, `scp`) — **V1, V13**
- [x] Test `resource` param on authorize/token — **V9**
- [x] Test metadata discovery (OIDC discovery vs RFC 8414-only) and loopback redirect ports — **V10, V11**. Per-client discovery moved to the 4.6 compatibility matrix (needs the server)
- [x] Create API Services app with `private_key_jwt`; record whether "Require DPoP" is on by default and Okta's nonce behavior — **V15**; grant `okta.users.read okta.groups.read`, assign Read-only Admin; fetch a token and call `GET /api/v1/users?limit=1`
- [x] Write `docs/design/spike-findings.md` (one section per V-item: result, evidence, design impact)

Verify: findings doc complete for V1, V9, V10, V11, V13, V15; design doc updated where results differ.

### 0.6 Client OAuth check (V3) ☑
Design: §8.3, §16 V3 · Depends: 0.4, 0.5 · **Needs: real MCP clients and dev-org admin access (user-driven)**
Pulled forward from 4.6: if a target client can't sign in with a pre-registered `client_id` and a fixed redirect URI (V11), Path A doesn't work for it, and that is cheaper to learn before Phases 2–4. The check server `spikes/oauth/client_check.py` (401 + PRM at both URLs, real token validation, one `whoami` tool) was deleted 2026-11-23 (8.3.1): the server itself does all of that since 4.4, and its verifier tests cover the check server's cases. The open client checks below run against the server, as 4.6 does.
- [x] Check server and tests (mock JWKS: valid token, wrong `aud`/`iss`, expired, missing `uid`, disallowed `cid`, missing scope → 403, `HS256`/`none`)
- [x] For each target client: register its redirect URI on the public client, connect to the server (4.6), sign in as each test user, call a pilot command (Claude Code done; the Claude connector with both users, ChatGPT with the helpdesk user, closed as done by user decision, 2026-11-29)
- [x] Refresh tokens tested both ways (A: none; B: rotating); both supported by `scripts/okta-setup.py` and `terraform/okta/` via `refresh_tokens`, A the default; `offline_access` added to the rule in both
- [x] Fill the [compatibility matrix](compatibility-matrix.md) (discovery URLs from the server log, client-ID and redirect configuration, scopes requested, result). The server logs no requests, so the Claude connector's discovery URLs aren't recorded and ChatGPT's come from its own settings page (2026-11-29)

Verify: at least Claude Code completes sign-in and `whoami` shows the user's `uid` and group ID; every target client has a matrix row. A client that can't connect is a design decision (drop it, or revisit §8.3), recorded in the [decisions log](decisions-log.md).

---

## Phase 1 — Spec & registry core

### 1.1 Pin Okta spec ☑
Design: §6.1 · Depends: 0.1
- [x] `scripts/update-spec.py`: download management-minimal spec, write `specs/PINNED.json` (source URL, version, sha256, fetched date), print added/removed/changed GET operations vs. previous pin
- [x] Commit initial spec under `src/okta_mcp/data/specs/`
- [x] `tests/test_spec_pin.py`: file hashes to `PINNED.json`

Verify: `uv run python scripts/update-spec.py --check` is a no-op on a clean tree; hash test passes.

### 1.2 Spec index ☑
Design: §6.1, §6.2 (checks 1–3, 9) · Depends: 1.1
- [x] `registry/spec.py`: load with `yaml.CSafeLoader`; index **GET** operations by `operationId` → path template, path/query params (with schema, enum, pattern), `security.oauth2` scopes, tags, success response schema (list vs wrapped object, `_links`)
- [x] Tests: known operations resolve (`getUser`, `listUserGroups`, `listAuthenticatorEnrollments`); non-GET ops absent; scopes extracted; operations without `oauth2` security report empty scopes; load time under 2s

Verify: `uv run pytest tests/registry/test_spec.py`

### 1.3 Registry model & loader ☑
Design: §6.2, [T1](design/t1-tool-surface.md) D3, D5 · Depends: 1.2
- [x] Spec index follow-up (T1 D5): `Response.fields` / `item_fields` hold the response's dotted property paths, base schema only for polymorphic items
- [x] `registry/model.py`: pydantic models for domain file, command (simple/resolved; `handler` reserved for post-v1, used since 9.1), args (`path_param`, `query`, `resolve: user_id`, `pattern`, `allowed_values`, `arg_rule`, `type`, `maxItems`), `paginate` (`link | body_links | link_or_body | none`), `items_key`, `page_size`, `view`, `data_classes`, `resumable`, `okta_scopes_override`, `response_override`
- [x] Data-class → sensitivity table (reviewed config); sensitivity derived, never declared
- [x] `registry/loader.py`: load all `registry/*.yaml`, resolve against spec index, run **checks 1–6, 8–10** from design §6.2 (no derived scope set is an error without override; check 7 is 3.4's guide test), produce immutable `Registry`
- [x] Tests: one fixture registry per failure mode (non-GET op, missing path param, unknown query, no scope set without override, missing/unknown data class, same-operationId sensitivity mismatch, widening arg without rule, unknown operation, `items_key` not an array-of-objects property of the response, list without view, view path not in the (base) schema, duplicate classification on one operation)
- [x] `/security-review` (classification fields and the sensitivity table are a trust boundary)

Verify: `uv run pytest tests/registry/`; every check has a failing fixture.

### 1.4 Argument schemas & synopsis ☑
Design: §5.3, §6.3, [T1](design/t1-tool-surface.md) D1, D11 · Depends: 1.3
- [x] Build JSON Schema per command from spec param schemas + registry overlays (`one_of_required`, `maxItems`, `pattern`, renames, `allowed_values`); validate with `jsonschema`
- [x] Synopsis line generator (`get-groups <user>`, `list [filter] [search]`), capped at 60 characters with the summary (T1 D1)
- [x] Text help renderer for `okta_help` (T1 D11)
- [x] Validation function returning `invalid_arguments` details naming valid keys/values
- [x] Tests: snapshot schemas for pilot commands; error messages list valid options

Verify: `uv run pytest tests/registry/test_schema.py`

### 1.5 Coverage inventory ☑
Design: §5.6 · Depends: 1.2
- [x] Build the okta-skills command catalogue (minus ai-agents) by hand or one-off script run **outside** this repo's code paths (reference only); save as `docs/coverage/catalogue.yaml`: domain, command, operationId(s), kind (simple/resolved/composite/excluded), pagination style and `items_key`, notes on gotchas, exclusion reason (e.g. `getAerialConsent`, `listSupportedSecurityQuestions`)
- [x] `scripts/coverage-report.py`: catalogue vs registry vs spec GET ops → `docs/coverage/report.md`. First move the importlib loader for hyphenated scripts, now copied in `tests/scripts/test_okta_setup.py` and `test_update_spec.py`, into a `load_script(name)` helper in `tests/scripts/conftest.py`, so this script's tests don't add a third copy. Also have `scripts/update-spec.py` reuse `SpecError` and `$ref` resolution from `okta_mcp.registry.spec` instead of its own copies (1.2 review)
- [x] Count commands per kind; **re-estimate M3** in design §15 from the counts and the share of gotcha endpoints that need recorded fixtures

Verify: report generated; every catalogue entry has a kind; the [decisions log](decisions-log.md) records the counts and the new estimate.

### 1.6 Pilot registries ☑
Design: §6.2 · Depends: 1.3, 1.4
- [x] `registry/network-zones.yaml` and `registry/groups.yaml`, fully classified, `pattern` on every ID path param
- [x] Loader + schema tests pass with real files

Verify: `uv run pytest`; coverage report shows both domains complete.

---

## Phase 2 — Okta client & executor

### 2.1 Configuration ☑
Design: §11.3 · Depends: 0.1
- [x] `config.py`: a pydantic model populated from `os.environ` for every variable in §11.3; `_FILE` variants; fail-fast messages; `MCP_ENV` handling (no `pydantic-settings` dependency)
- [x] Tests: missing required vars, bad URLs, `*` client IDs warning, SSWS and dev mode refused in production, short cursor key rejected

Verify: `uv run pytest tests/test_config.py`

### 2.2 Token providers & DPoP 🔒 ☑
Design: §6.5, §10 · Depends: 2.1
- [x] `okta/token.py`: `TokenProvider` interface; `private_key_jwt` provider (RS256, `kid`, 5-min, `jti`), client-credentials request, in-memory cache, refresh under `anyio.Lock` at <60s; SSWS provider (stdio dev mode only); a fake provider for tests
- [x] `okta/dpop.py`: ephemeral EC P-256 key; proof builder (`jti`, `htm`, `htu` without query/fragment, `iat`, `ath`); nonce capture for `use_dpop_nonce` / `DPoP-Nonce`; `OKTA_DPOP=false` path
- [x] Tests (mocked HTTP): assertion claims, refresh once under 20 concurrent callers, DPoP proof claims and nonce retry at the token endpoint, error mapping, key never logged
- [x] Live check after 0.5: fetch a real token against the dev org (DPoP on and off as the app allows)

Verify: `uv run pytest tests/okta/test_token.py tests/okta/test_dpop.py`; `/security-review`.

### 2.3 HTTP client core ☑
Design: §6.5 · Depends: 2.2 (interface and fake only)
- [x] `okta/client.py`: async HTTP client (`httpx2`, per 0.4; tests use `httpx2.MockTransport`), GET-only public API, global in-flight semaphore, timeouts, origin assertion on every request, per-request DPoP proof + nonce retry at the resource server, request counter hook (principal contextvar), error → `upstream_error` mapping with sanitized 401/403 text
- [x] Tests: semaphore caps concurrency, non-origin URL refused, fresh DPoP `jti` per request, deadline cancellation aborts in-flight request

Verify: `uv run pytest tests/okta/test_client.py`

### 2.4 Rate limiting ☑
Design: §6.5 · Depends: 2.3
- [x] `okta/ratelimit.py`: on 429, wait = `x-rate-limit-reset` − `Date` header (local clock if absent) + jitter; retry once if ≤ `OKTA_RATE_LIMIT_MAX_WAIT` and within the deadline, else `rate_limited`; per-principal Okta-request limiter (`MCP_REQUESTS_PER_MINUTE`)
- [x] Tests: skewed local clock doesn't change the wait; wait over cap raises; retry once only; limiter window

Verify: `uv run pytest tests/okta/test_ratelimit.py tests/okta/test_client.py`

### 2.5 Pagination 🔒 ☑
Design: §6.5, §7.2 · Depends: 2.3
- [x] **(slice)** `okta/paginate.py`: async generator yielding `(item, page_state, index_in_page)`; mode `link`; next link must match origin **and** expanded path after RFC 3986 normalisation
- [x] Modes `body_links`, `link_or_body`; `items_key`
- [x] Tests: multi-page fixtures for each mode and a wrapped response; cross-origin / cross-path / encoding-variant next link raises; empty page stops; each hop goes through `client.get` (fresh DPoP proof) with no `params`, so the next link is sent unchanged (`client.get` re-encodes an existing query when `params` is non-empty; 2.3 review)

Verify: `uv run pytest tests/okta/test_paginate.py`; `/security-review`.

### 2.6 URL builder & path-injection controls 🔒 ☑
Design: §6.4 · Depends: 1.4, 2.3
- [x] `exec/params.py`: map validated args → path params (reject empty, `.`, `..`, >256 chars, and any `/ \ % ? #`, whitespace or control character; enforce registry/spec `pattern`; then encode all but sub-delims, `:` and `@`, per the 5.1 dev-org fix) and query params mapping
- [x] Trailing newline: the schema rejects an ID plus `\n` since 1.6 (`$` checked with ECMA-262 semantics); `params.py`'s whitespace/control-character rejection must catch it too, independently of `pattern`
- [x] Injection regression suite generated over **every path param of every registry command** with the design §6.4 payload set (incl. `a/../b`, `a%2F..%2Fb`, `a\..\b`, a valid ID plus trailing `\n`)
- [x] Assert rejected payloads produce `invalid_arguments` and **no recorded request**; accepted values produce a URL whose origin == `OKTA_ORG_URL` and whose path matches the template

Verify: `uv run pytest tests/exec/test_params.py`; `/security-review`.

### 2.7 Output options & scrubbing ☑
Design: §9.2, §7.2, [T1](design/t1-tool-surface.md) D4–D6 · Depends: 0.1
- [x] `scrub.yaml` initial paths (design §9.2); `exec/output.py`: scrub → `links` (T1 D4) → `select`/view or prune (D5, D6), per item
- [x] Tests: fixture per scrub path; `select` dotted paths and arrays; `_links` stripped nested; `"[redacted]"` survives pruning

Verify: `uv run pytest tests/exec/test_output.py`

### 2.8 Envelope & budgets ☑
Design: §7.1, §7.2, [T1](design/t1-tool-surface.md) D7, D8 · Depends: 2.5, 2.7
- [x] **(slice)** `exec/envelope.py`: consume paginator item-by-item; stop on items / post-select bytes / deadline; `truncated` (holds the reason, T1 D8), `untrusted: true`; table encoding and sparse envelope; single-resource shape; `result_too_large`. No `next_cursor` until 2.9
- [x] **(slice)** Tests: cap mid-page, byte cap, deadline, non-list oversize
- [x] Cursor resume: emit `next_cursor` (page state + in-page index of the last delivered item) and reserve its size in the byte budget; `warnings` on resumed responses (with 2.9)

Verify: `uv run pytest tests/exec/test_envelope.py`

### 2.9 Cursors 🔒 ☑
Design: §7.3 · Depends: 2.8
- [x] `exec/cursor.py`: compact HMAC-signed payload (T1 D10; single key, 128-bit tag), `u`/`t`/`c`/`a` (caller, tool, command, hash of the original args) binding, resolved path params `p`, the page's query string `q` only (first page = initial request's query), 15-min expiry; resume requires resent args matching the hash and re-derives the URL from the template and `p`. No path is stored, so the 2.5 review's "compare with `normalise_path`" item no longer applies: an equivalent-encoding next link's path is dropped and the template's is used
- [x] Tests: tamper, wrong uid, wrong args, expired, wrong key, absolute URL in payload rejected, first-page truncation, **resume yields every item exactly once on an unchanged list** across item and byte caps

Verify: `uv run pytest tests/exec/test_cursor.py`; `/security-review`.

### 2.10 Executor & resolver 🔒 ☑
Design: §5.5, §5.6 · Depends: 2.4, 2.6, 2.9
- [x] **(slice)** `exec/executor.py`: (principal, tool, command, args, select, links, limit, cursor) → envelope or structured error; policy check (incl. `arg_rules`) before any resolver or Okta request; deadline wrapper; maps exceptions to §5.5 codes
- [x] Order with the 3.2 engine: `(domain, command) in engine.permitted(principal)` first (else `forbidden_by_policy`, before schema validation, so a forbidden command's arg names don't leak through `invalid_arguments`), then validate args, then `engine.check(...)` on the validated args → `FORBIDDEN` / `INVALID` (→ `invalid_arguments`; an unreadable search or sort expression must never reach Okta) / `UNAVAILABLE` / `ALLOWED`. Proceed only on `ALLOWED`: match on it, don't treat "not refused" as allowed. `check` returns `FORBIDDEN` for an unknown arg name, so calling it before validation would turn a typo into `forbidden_by_policy`
- [x] Cursor wiring (2.9 built the parts; `call` in `tests/exec/test_cursor.py` shows the order): one `Cursors(config.cursor_key)` at startup; `resumable(command, args)` decides whether `list_result` gets `next_cursor`; with a cursor: validate the resent args, `Cursors.open`, **policy check on those args**, then `resume_url` → `paginate(client, url)` with no `params` → `after(items, skip)`, `warnings=(RESUMED_WARNING,)`, and no resolver call (the cursor's `p` is already resolved); a cursor on a non-list or non-resumable call and `CursorError` → `invalid_arguments`; `Cursors.issuer(...)` once per call with `cursor.path_params(command, resolved_args)`. Test that a role change between pages is enforced on the resumed call
- [x] `exec/resolve.py`: `user_id` only — `00u…` ID short-circuit, else exact `getUser` lookup, `not_found` otherwise; cached per call
- [x] `groups list` with `q`: Okta doesn't page `q`, so the forced `limit=200` (`page_size`) cuts results with no next link and no sign of truncation (1.6 review). Don't send `limit` when `q` is passed (or mark the result truncated); needs a registry field or executor rule, test with a mocked 250-item response
- [x] The resolver refuses `me`: `/api/v1/users/me` is Okta's alias for the token's own user (the SSWS token's owner in dev mode), and it is not a spec path, so `Operation.reserved` doesn't list it (2026-11-10 review)
- [x] Map `RuntimeError` from `OktaClient.get` (DPoP token with no DPoP key on the client) to `internal_error` (2.3)
- [x] One origin check shared by `okta/client.py`, `okta/paginate.py`, `exec/params.build_url` and `exec/cursor.resume_url` (four forms today; 2.6 and 2.9 reviews)
- [x] Tests: pilot commands end to end against mocked Okta; each error code reachable; forbidden call records no Okta request (no resolver oracle)
- [x] Dev-org check (2026-11-13, see [decisions log](decisions-log.md)): how Okta routes `/api/v1/users/me.json`, `/api/v1/users/me;x`, `/api/v1/groups/rules.json` and the like. **Matrix parameters are stripped** (`me;x` routes to `me`, `00u…;x` returns that user), so the `;` refusal is load-bearing; **suffixes are not** (`me.json`, `00u….json` are looked up as literals, `rules.json` is `E0000008`), so the `.` rule could be narrowed so logins such as `me.smith@…` resolve again (not done: a 🔒 change of its own)
Verify: `uv run pytest tests/exec/`; `/security-review` (resolver).
- **`users get` ID fix** (fixed 2026-11-30, found in 10.4's reviews; shipped in `0.3.0`; [decisions log](decisions-log.md)): an ID-shaped value answers only with the user that has that ID, or `not_found`. Released by run `46573878326` on `2333563`, index `sha256:bb8e…92ce` (10.4 below).

---

## Phase 3 — Policy & tool surface

### 3.1 Policy model & loader 🔒 ☑
Design: §9.3 · Depends: 1.3
- [x] `policy/model.py`, `policy/loader.py`: schema, load-time validations (group entries must be `00g…` IDs; domains/commands exist; no empty roles; duplicates), warnings
- [x] `tests/policy/fixtures/pilot.yaml`: example policy restricted to the pilot domains (network-zones, groups); test that it loads clean. The full `docker/policy.example.yaml` lands in 5.7
- [x] Tests: each validation failure

Verify: `uv run pytest tests/policy/test_loader.py`; `/security-review`.

### 3.2 Policy engine 🔒 ☑
Design: §9.1, §9.4 · Depends: 3.1
- [x] `policy/engine.py`: `permitted(principal) -> frozenset[(domain, command)]`, memoized by matched-role set, from the compiled `Role.allow`/`deny` sets (3.1; the loader already applied wildcard-vs-sensitive, so the engine must not re-expand patterns); a call whose args raise it to sensitive needs the grant in a matched role's `allow_raised`; wildcard excludes sensitive unless `include_sensitive`; deny wins; per-call check applies `arg_rules`; capability gate vs `OKTA_SCOPES` (V4: no `.manage ⇒ .read` table, see [decisions log](decisions-log.md))
- [x] Free-form `filter`/`search`/`q` rule, in three parts (2026-11-11, user decision on the last): `{reviewed: "<reason>"}` for filters over a closed set of returned fields (four pilot filters); `raises_sensitivity_to` where a filter adds rows (`get-owners filter`); `{attribute_expression: true}` for profile `search` and `sortBy`, checked per call against `scrub.yaml` (no role) and the role's `search_attributes` in the policy file
- [x] `policy/expression.py`: attribute names in a filter expression, failing closed; `scrubbed(attribute, rules)`
- [x] Dev-org check (2026-11-13, see [decisions log](decisions-log.md)): nothing the tokenizer accepts makes Okta match on an attribute it didn't list. Okta takes operators in any case and **folds attribute-name case** (`PROFILE.LOGIN` searches `profile.login`); the allowlist compares exactly (refuses the variant) and the redaction test lower-cases, so both fail closed. `TRUE` is a literal to Okta; an attribute on the right of a comparison, `eq null` and `not (…)` are 400s

Verify: `uv run pytest tests/policy/test_engine.py`; `/security-review`.

### 3.3 Tool definitions ☑
Design: §5.1–5.3 · Depends: 1.4, 3.2
- [x] `tools.py`: per-principal tool list (filtered enum + synopsis), `okta_help`, `okta_status`; annotations
- [x] Tests: two principals → different tools; `okta_help` on forbidden command → `forbidden_by_policy`; `okta_status` reveals nothing about other users/roles

Verify: `uv run pytest tests/test_tools.py`

### 3.4 Resources ☑
Design: §5.4, §3 · Depends: 3.2
- [x] `resources/filters.md`, `resources/expression-language.md`, guides for the two pilot domains (original text: okta-skills was not available, so nothing is copied and no attribution is needed)
- [x] `resources.py`: visibility per principal
- [x] Test: every command named in a guide exists in the registry

Verify: `uv run pytest tests/test_resources.py`

---

## Phase 4 — MCP server & auth

### 4.1 Dev mode over stdio 🔒 ✅
Design: §8.6 · Depends: 2.10, 3.3, 0.4
- [x] `auth/devmode.py`: `MCP_DEV_MODE` + principal file; refuse when `MCP_ENV=production`
- [x] `okta-mcp --stdio` entrypoint wiring executor + tools + policy; HTTP entrypoint refuses to start when `MCP_DEV_MODE` is set (`server.py` holds the wiring and the SDK handlers, for 4.2 to reuse)
- [x] Manual (after 0.5): connect Claude Code (or Inspector) to the dev org; run every pilot command (SDK stdio client, both role principals, 2026-11-12; `get-owners` not available on the org, see [decisions log](decisions-log.md))
- [x] `okta/client.py` drops the service token on every 401 that isn't a nonce challenge, but Okta's `E0000015` (feature not enabled, e.g. `get-owners` on an org without group owners) is a 401 too: each such call discarded a good token and cost a token request the limiter doesn't charge. The token is now kept for `E0000015` (see [decisions log](decisions-log.md))
- [x] Map `E0000015` to its own message ("this Okta feature isn't enabled on the org") instead of "contact the MCP administrator"; the `errorCode` is a fixed Okta code, not result data
- [x] T1 check (2026-11-12, recorded in [T1 §0](design/t1-tool-surface.md); D1–D11 unchanged): give the model a few real helpdesk-style tasks on the pilot domains; record tokens per call and whether it reads tables, uses `okta_help` and `select` correctly; revise T1 decisions in the [decisions log](decisions-log.md) before Phase 5 builds on them (2.9 was built first, 2026-11-10: if the check changes D8 or D10, `exec/cursor.py` and the envelope's `next_cursor`/`warnings` fields change with it)

Verify: refusal tests pass; pilot commands return real data from the dev org; T1 check recorded; `/security-review`.

### 4.2 HTTP app ☑
Design: §4, §5.2, §11.4 · Depends: 4.1, 0.4
- [x] `app.py`: stateless Streamable HTTP at `/mcp`, `/healthz`, `/readyz`; per-principal list results with `cacheScope: "private"` + `ttlMs`; `Origin` validation (reject a present `Origin` not in `MCP_ALLOWED_ORIGINS`); `MCP_TRUST_PROXY`
- [x] Delete `spikes/sdk/`; `spikes/oauth/` kept (0.6 is still open and `client_check.py` is the only 401 + PRM server until 4.4; see [decisions log](decisions-log.md))
- [x] Tests: health endpoints; bad Origin rejected, missing Origin allowed; `cacheScope` present

Verify: `uv run pytest tests/test_app.py`

### 4.3 Token verifier 🔒 ☑
Design: §8.5 · Depends: 4.2
- [x] `auth/verifier.py` (on top of SDK auth helpers where 0.4 found them sufficient): JWKS discovery + cache + rate-limited refetch; all §8.5 checks; returns `VerifiedToken` (4.2: `subject` = `uid`, `client_id` = the principal's, `claims["iss"]` set; all enforced), which `app.http_principal` reads; JWKS not loaded → 503 and `/readyz` not ready, with background retry (startup does not require the issuer)
- [x] 4.2 carry-overs ([decisions log](decisions-log.md), final 4.2 pass): gate readiness at the SDK's `/mcp` endpoint instead of by path; `ready()` errors logged once or rate-limited; `okta-setup.py` URL messages fixed and tested; §11.3 wording
- [x] `Verifier.ready()` false until the JWKS loads: 4.2's `ReadyGate` already answers `/mcp` with 503 + `Retry-After` from it, before the SDK's auth; the verifier itself returns `None` for any bad token and never raises (`app._FailClosed` logs a raise at ERROR, as a bug)
- [x] `/readyz` also reports the service token (§11.4: obtained within the last refresh cycle, read from state, not fetched per probe); 4.2's `/readyz` asks only `Verifier.ready()`
- [x] Tests with a local signing key: forged sig, `alg=none`, HS256, wrong iss/aud, expired, nbf, missing scope, cid not allowed, missing `uid`, malformed groups, unknown kid refetch limit, issuer down at startup

Verify: `uv run pytest tests/auth/test_verifier.py`; `/security-review`.

### 4.4 Protected Resource Metadata & challenges 🔒 ☑
Design: §8.1 · Depends: 4.3
- [x] `auth/metadata.py` (only what the SDK doesn't provide): PRM at path-specific and root URLs; `401` with `resource_metadata`; `403 insufficient_scope`; header-only bearer (see [decisions log](decisions-log.md))
- [x] `/code-review`, `/security-review` (see [decisions log](decisions-log.md))

Verify: `uv run pytest tests/auth/test_metadata.py`; `/security-review`.

### 4.5 Integration tests ☑
Design: §14 (Integration, Protocol) · Depends: 4.4
- [x] Full ASGI app + mock AS (local JWKS) + mocked Okta: 401 → token → per-principal `tools/list` → call → denial
- [x] SDK-client protocol smoke over Streamable HTTP at 2026-07-28 and 2025-11-25; `structuredContent` + annotations present
- [x] Remove the Dependabot `ignore` for `mcp` (0.4)

Verify: `uv run pytest tests/integration/`

### 4.6 Real-client check (Path A) ☑
Design: §8.3 · Depends: 4.5, 0.5, 0.6
- [x] Run locally behind a TLS proxy (e.g. Caddy) or tunnel; connect each target MCP client via Path A (auth is always on, so exposure is safe). This also covers 0.6's open per-client checks, since `spikes/oauth/` is gone. Done over loopback `http` (2026-11-15); behind Caddy with a public TLS certificate for Claude Code (2026-11-16, see the [decisions log](decisions-log.md)); the Claude connector from a cloud host with a public URL (2026-11-29) and ChatGPT (2026-11-29)
- [x] Move the 0.6 matrix from `design/spike-findings.md` to [`docs/compatibility-matrix.md`](compatibility-matrix.md), with how a client connects (done early, 8.3.1)
- [x] Re-run each client in the matrix against the real server and update its "Tested against" column (Claude Code, 2026-11-15)
- [x] Under option B, the server accepts refreshed tokens with no new sign-in (Claude Code). Okta grants the refresh token (2026-11-15). Done 2026-11-28 on the 7.3 deploy (Caddy on `localhost`), access tokens cut to 5 minutes for the test: a call about 6.5 minutes after sign-in opened no browser, Okta's System Log shows a refresh-token grant issuing a new access and refresh token, and the server's audit line for the call is `outcome: ok` for the same principal and role, with no 401 or `token_*` line (see the [decisions log](decisions-log.md)). The authorize request still carried `scope=okta-mcp offline_access` and `resource`
- [x] 4.4 added `scope="okta-mcp"` to every challenge, and MCP clients prefer it over `scopes_supported`. Re-check that Claude Code still asks for `offline_access` (0.6 saw `okta-mcp offline_access` without the challenge scope); if it doesn't, option B loses its refresh token, and the `scope` parameter comes out of the 401

Verify: at least one real client completes OAuth and calls a pilot command; matrix moved and re-run.

---

## Phase 5 — Registry authoring (all domains)

### 5.0 Fixture tooling ☑
Design: §14 (Fixtures) · Depends: 1.3
- [x] `scripts/gen-fixtures.py`: default per-command fixture from the spec's response schema/examples (realistic IDs, `example.com` emails, `example.okta.com` links)
- [x] `scripts/sanitize-fixture.py`: rewrite recorded dev-org responses (org hostname, emails, names, IDs consistently remapped)
- [x] `tests/test_fixture_hygiene.py`: fails on non-`example.com` email domains or org hostnames other than `example.okta.com` under `tests/fixtures/`
- [x] `tests/fixtures/test_fixtures.py`: every registry command has a fixture of the command's shape; generated ones match `gen-fixtures.py --check`. Pilot fixtures (groups, network-zones) committed

Each domain batch below runs `uv run python scripts/gen-fixtures.py` and commits `tests/fixtures/<domain>/`; gotcha endpoints are recorded and passed through `sanitize-fixture.py` instead.

Verify: `uv run pytest tests/test_fixture_hygiene.py`; a sanitized real recording passes, an unsanitized one fails.

### Domain batches

Each batch: write registry entries, classify (`data_classes`, `arg_rules`, `pattern`), extend `scrub.yaml`, generate fixtures (record + sanitize only for endpoints with known gotchas), write the domain guide in `resources/`, and smoke-test through the stdio dev-mode server.

Verify (every batch):
```
uv run pytest tests/registry tests/fixtures && uv run python scripts/coverage-report.py
```
plus manual dev-org smoke of each new command; V14 review (does any "normal" command return secrets?) noted in the [decisions log](decisions-log.md).

| Step | Domains | Notes | Status |
|---|---|---|---|
| 5.1 | users, apps | Largest; `user_id` resolver; `get-factors`/`get-enrollments` simple; `expand` rules. Registry, fixtures, guides done; dev-org smoke and V14 done (2026-11-14; user subscriptions excluded); `apps list-jwks` added 2026-12-27; **open:** V6 role for `okta.userRisk.read` (not offered by the trial org or the CI integrator org, 2026-11-22; the other new scopes are in `SCOPE_ROLES`, 2026-11-13), DPoP `htu` for logins with non-ASCII or other percent-encoded characters (unverified live), live checks needing org features the trial lacks (`get-role-governance`, `list-cwo-connections`: E0000015; `list-role-targets` on a custom role) | ◐ |
| 5.2 | policies, authenticators, network-zones (done in 1.6), behaviors, attack-protection | Security-analyst role coverage. Registry, fixtures, guides done; dev-org smoke and V14 done (2026-11-14; attack-protection settings are objects); **open:** whether Okta pages policies `q` and policy rules (the trial org has too few to show it) | ◐ |
| 5.3 | logs (simple commands only), sessions, security | Mostly `sensitive`; free-form `filter` rules; SSF stream secret. Registry, fixtures, guides done; SSF stream commands excluded; dev-org smoke and V14 done (2026-11-14; `debugData.url` query strings accepted unscrubbed); `sessions get` fails only with DPoP (Okta rejects the proof's `htu`; works with Bearer, 2026-11-14), so it's kept and documented as an operator trade-off; `okta.sessions.read` is `READ_ONLY_ADMIN` (V6, 2026-11-14); **open:** V6 role for `okta.botProtection.read` (not offered by the trial org), whether session IDs are ever under 20 characters | ◐ |
| 5.4 | iam, oauth-client-roles, api-tokens, authorization-servers | Admin roles / credential material; wrapped lists (`items_key`, `link_or_body`). Registry, fixtures, guides done; `response_override: wrapped` for `list-resource-server-keys`; dev-org smoke and V14 done (2026-11-14; `list-associated` `trusted` now required); `list-resource-server-keys` and `get-resource-server-key` checked live 2026-12-15 (one `enc` RSA key on a test server: the `{"keys": …}` wrapper and the view's `id`, `kid`, `status` confirmed); **open:** `list-scopes` and `list-bundles` page sizes (200 and 20, no spec maximum), whether `list-tokens` is empty for a missing permission | ◐ |
| 5.5 | identity-providers, schemas, org-settings, realms | IdP `client_secret` scrub. Registry, fixtures, guides done; dev-org smoke and V14 done (2026-11-14; no IdPs, YubiKeys or linked objects in the trial org); **open:** V6 role for `okta.realms.read`, `okta.realmAssignments.read` (not offered by the trial org or the CI integrator org, 2026-11-22), `list-support-cases`'s role and item fields (the `{"supportCases": [...]}` wrapper the registry reads seen by the user on an org with a support contract, 2026-12-15, empty; 403 on the trial org), whether realm `search` takes more than `profile.name co`, whether Read-only Admin reads YubiKey tokens (`okta.users.read`, already in `SCOPE_ROLES`), a view path for fields the spec omits (`list-log-stream-schemas` items carry `$id`, so its view lost `id`, 2026-11-13) | ◐ |
| 5.6 | devices, device-assurance, device-posture, device-integrations | Registry, fixtures, guides done; dev-org smoke and V14 done (2026-11-14; `get-os-accounts`: E0000015); `devices` `get-enrollments`, `get-capabilities`, `get-os-account-capabilities` added 2026-12-27; **open:** V6 role for `okta.deviceIntegrations.read` (not offered by the trial org), the ID prefixes taken from spec examples (`guo`, `dao`, `dae`, `din`), whether Okta pages the six lists the spec declares unpaged (assurance, integrations, posture `list`, `devices get-users`, `get-os-accounts`; posture `list-defaults` does, at 50, 2026-11-13, and now follows next links), a recorded `list-defaults` fixture in place of the spec-generated one (whose built-in check has an `id`), `listDeviceSessions` (not built: the trial org answers `E0000015`), OS accounts and their capabilities with real data (the trial org has none; the feature is on since 2026-12-27), whether Read-only Admin is enough for those, `get-enrollments`, `get-capabilities` and `apps list-jwks` (seen under a broader role only) | ◐ |

### 5.8 Coverage gaps: hooks, agents, origins, features, policy history, log streams 🔒 ◐
Design: §5.1, §6.2, §9.2 · Depends: 5.1–5.6 · Not release-blocking

- [x] 29 GETs of the pinned spec: new domains `hooks` and `agent-pools`; more commands in `policies`, `security`, `org-settings`, `apps` and `logs`. Two operations excluded in the catalogue (integration secrets, branch promotion preview)
- [x] Secrets: `scrub.yaml` `urls`, `channel.config.authScheme.value`; registry `redact` for integration `properties`; the Splunk token
- [x] Fixtures, guides, catalogue, coverage report, okta-setup, changelog
- [x] `/code-review` and `/security-review` (decisions log)
- [x] A role's `deny` and field limit on `policies get`, `get-rules` and `get-rule` hold for the history and branch commands (`same_data_as`, 2026-12-23)
- [x] **V6** (deploy org, 2026-12-27): Read-only Admin is enough for `okta.trustedOrigins.read`, `okta.eventHooks.read`, `okta.inlineHooks.read` and `okta.agentPools.read` (pools: an empty list only); `okta.oauthIntegrations.read` and `okta.features.read` need Super Admin
- [ ] **V6, open:** any role for `okta.breachedCredentialProtection.read`, which stays out. The nightly sweep (8.2.1) can't settle it: its service app is a Super Admin
- [x] **Nightly coverage** (2026-12-22; first live run 2026-12-23, run 51382903385, green): the sweep runs the six scopes' commands, with a seeded trusted origin, event hook, inline hook and hook key to read. 15 of their 19 commands ran and were answered; the other 4 need an agent pool or an API service integration, which the CI org doesn't have
- [x] **Check 3's canary had a blind spot** (found 2026-12-22, fixed 2026-12-24 in `tests/live/_drift.py`): it counted every key under an object the spec names as known, and never looked inside arrays, so a new secret-like key inside, say, a hook's `channel.config` or a JWK was neither failed nor reported. It now walks each item beside its schema, every variant of a polymorphic one included. Offline triage over every fixture: no secret-like key to fail on. First live run (2026-12-24, run 51648603232, on #154's merge): green, no secret-like key
- [ ] **Open, live:** `okta.breachedCredentialProtection.read` isn't offered by the deploy org (2026-12-22), so its command can't be checked there; policy history and branches need an Early Access feature that is off there; `agent-pools` `list-updates`, `get-update` and `get-update-settings`, and whether Okta sends a next link when `limitPerPoolType` cuts the list (no agents there); V14 on real integrations, trusted origins and log streams (none there). Hooks and features are done (decisions log)

**Verify:** the batch checks above, plus `uv run pytest tests/registry/test_hooks_agents_features.py tests/exec/test_output.py`. No secret put in a hook's URL, header, authentication value or client secret, in an integration's `properties` or in a Splunk `token` leaves the server.

### 5.9 A hint on Okta's 500 for `hooks get-public-key` ☑
Design: §5.5 (`upstream_error`) · Depends: 5.8 · Not release-blocking

- [x] Registry `hint_500`, for simple single-resource commands, added to the error on HTTP 500 only; same code, no extra request

**Verify:** `uv run pytest tests/exec/test_executor.py tests/registry/test_loader.py -k "hint"`.

### 5.10 Customization: brands, pages, templates, domains 🔒 ◐
Design: §5.1, §6.2, §9.2 · Depends: 5.8 · Not release-blocking

Read parity with the Okta Managed MCP Server's `read_customization` tool.

- [x] 19 GETs of the pinned spec in a new domain, `customization`, all `org-config`; fixtures, guide, catalogue, okta-setup, comparison, changelog, an eval question
- [x] **V6** (deploy org, 2026-12-27): Read-only Admin is enough for all four scopes (email domains: an empty list only)
- [x] **First live run** (deploy org, 2026-12-27; it has only Okta's defaults): all 19 called. 11 returned data; `list-custom-emails` and `list-email-domains` were empty; a brand without a custom sign-in or error page answers 404; `get-email-domain` gave 404 for an unknown ID; `get-well-known`, `get-email-settings` and `get-custom-email` were refused (decisions log)
- [ ] **Open, live:** V14 and the view fields on a real sign-in page, error page, customized email, email domain and custom domain; `get-well-known` on a custom brand; `get-email-settings` and `get-custom-email` on an org whose plan allows them; whether `list-domains` leaves out unverified domains, as the spec says (its `caveat`). Each needs an object made by hand in the deploy org
- [x] **Nightly coverage** (first live run 2026-12-27, run 52160604766, green): 16 of the 19 commands ran, 13 were answered and 3 got an Okta error that doesn't fail the sweep. Not run: `get-email-settings` (`_NOT_RUN`), `get-custom-email` and `get-email-domain` (nothing to read there). A scope lost later fails the sweep
- [ ] Evals before and after the added tool (`evals/README.md`): not run

**Verify:** the batch checks above, plus `uv run pytest tests/registry/test_customization.py`.

### 5.11 Identity Governance: certifications, requests, entitlements 🔒 ⏸
Design: [governance spike](design/governance-spike.md), §5.1, §6.1, §6.2, §6.5, §9.2, §10 · Depends: 5.10 · Not release-blocking

Read parity with the Okta Managed MCP Server's `read_governance_*` tools: 58 GETs from a second pinned spec. The desk spike (2026-12-27) found no hard no. **Blocked on licensing (user decision, 2026-12-27):** Identity Governance is a paid add-on that free developer orgs don't include (reported by the user), so the gate can't be run. Resume with a licensed or trial org, or when someone who has one runs the probe. Write no code before the gate passes.

- [x] Spike: spec source, roles, loader design, classification, scope
- [ ] **Gate (needs an org with Identity Governance):** run the probe in [the spike's §2](design/governance-spike.md#2-service-app-with-dpop-and-read-scopes-unanswered) under each role, and the client-secrets check. Apply that section's table: stop if all three reads are refused under Super Admin or DPoP is refused; drop the batch of a single refused one. Record the answers in the decisions log
- [ ] **User decisions:** the tool-list budget (10.1 or a higher limit; batches 1 to 3 pass 50 KB), and whether to ship with no nightly live coverage

Then, one PR each:

- [ ] **Foundation, no commands:** second spec and pin, scheme name per source, operations keyed by source, `oneOf` lists; `next` links re-sent to the org's origin 🔒; the `free-text` class 🔒; roles as a set in `okta-setup.py` and Terraform 🔒
- [ ] **Batch 1, certifications** (4): campaigns, reviews
- [ ] **Batch 2, requests** (17): requests v1 and v2, request types, teams, conditions, sequences, settings, catalog
- [ ] **Batch 3, entitlements** (14): entitlements, values, bundles, grants, principal access and entitlements
- [ ] **Batch 4** (14): collections v2, labels, resource owners, delegates
- [ ] **Batch 5** (9): security access reviews. Documented for Super Admin only

**Verify:** gate: the probe's output. Foundation: tests that a `next` link on the `-admin` host is followed on the org's own origin, that one with another path is refused, and that no request leaves that origin; that the first call's `filter` is still sent on page 2 when the link lacks it; that both `getOrgSettings` load; that `CUSTOM` doesn't satisfy a certifications, requests or entitlements scope. Batches: the batch checks above.

### 5.7 Full example policy ☑
Design: §9.3 · Depends: 5.1–5.6
- [x] `docker/policy.example.yaml` = design §9.3 example; test that it loads clean against the full registry

Done when (phase): coverage report shows every simple/resolved catalogue entry implemented; V6 (Read-only Admin sufficiency) recorded per domain; example policy loads.

---

## Phase 6 — Audit, limits, logging

### 6.1 Audit log ☑
Design: §12.3 · Depends: 4.5
- [x] `audit.py`: one JSON line per call/denial; `MCP_AUDIT_ARGS=hash`; arg redaction; never result bodies
- [x] Tests: fields present; hash mode; no secrets/tokens in output

### 6.2 Limiter & operational logs ☑
Design: §6.5, §13 · Depends: 2.4, 4.5
- [x] Per-principal Okta-request limiter enforced in the HTTP path; `rate_limited` errors
- [x] Per-principal share of the in-flight slots (e.g. at most half of `MCP_OKTA_MAX_INFLIGHT`): ten slow System Log calls from one user fit inside `MCP_REQUESTS_PER_MINUTE` and hold every slot (2026-11-10 review)
- [x] Back off after a failed service-token request (a few seconds, served from the stored error): today every tool call during an outage or a bad key sends its own token POST, and those aren't charged to the per-principal limiter
- [x] Log Okta's `errorCode` on an upstream 401/403 (a fixed Okta string, not result data), so an operator can tell a missing admin role (`E0000006`) from a missing feature (`E0000015`); today every 403 gets one fixed message and no code (2026-11-13 V6 sweep)
- [x] V16: cap the service app's rate-limit share in the dev org and confirm 429s arrive at the cap; record the value for the runbook. Done 2026-11-23: 10% (100% → `X-Rate-Limit-Limit: 500`, 10% → `50`, 429 from request #51; see the [decisions log](decisions-log.md))
- [x] Structured operational logs with `request_id`; 429/retry/limiter/truncation/JWKS events
- [x] Tests: integration test trips the limiter; log events emitted

Verify (phase): `uv run pytest tests/test_audit.py tests/integration/test_limits.py`

---

## Phase 7 — Packaging & deployment

### 7.1 Container 🔒 ☑
Design: §11.2 · Depends: 4.5
- [x] `Dockerfile`, `.dockerignore` per design (allow-list includes `LICENSE`, `README.md`; `uv sync --no-editable`); non-root; `MCP_ENV=production`
- [x] CI job: build image, run container tests (non-root, read-only FS, health endpoints, no tests/docs/keys in image), image scan
- [x] `BASE_IMAGE` build argument for both stages, digest-pinned only (user request, 2026-11-20; decisions log)

Verify: `docker build . && docker run --read-only …` health checks pass; CI container job green; `/security-review`.

### 7.2 Compose example 🔒 ☑
Design: §11.4 · Depends: 7.1
- [x] `docker/compose.example.yaml`: secrets as files, read-only policy file mount, read-only root FS, `cap_drop: [ALL]`, `no-new-privileges`, loopback port binding (or no published port, proxy on a shared network), with a comment saying why: `MCP_TRUST_PROXY` trusts any peer (design §11.4)
- [x] `tests/test_compose_example.py`: hardening, loopback-only ports, no inline secrets, no `MCP_ENV`/dev-mode override, read-only policy mount that must exist, example values pass `load_config`
- [x] CI brings the example up with the built image: `tests/container/test_compose.py` in the `container` job
- [x] Bring-up with dev-org values: done 2026-11-23, `compose.example.yaml` unchanged plus a private override of its `CHANGE` values only, to a healthy container and `/readyz` 200 (see the [decisions log](decisions-log.md)). `MCP_PUBLIC_URL` was a placeholder, so no `/mcp` call with a real token went through this container; that path ran on 2026-11-16's private deployment and is 4.6's

Verify: `docker compose -f docker/compose.example.yaml config` validates; bring-up with dev-org values works.

### 7.3 Runbook ☑
Design: §11.4, Appendix C · Depends: 7.2, 0.5
- [x] `docs/runbook.md`: Okta setup (from spike findings), exposure decision (only the proxy reaches the port; check with a request from another host before turning on `MCP_TRUST_PROXY`), deploy, policy changes (restart), key rotation, kill switch, audit log handling
- [x] Okta-side controls the server can't check (design §8.2, §10, R7): who can manage membership of each role group (resource sets, group rules) with a System Log alert on `group.user_membership.add` for the role-group IDs; an MFA authentication policy on the client apps; the service app's rate-limit share (V16)
- [x] Audit log handling (6.1): restrict read access (the file is created 0600), retention, SIEM shipping; rotate a file sink with `copytruncate`, since the server doesn't reopen it
- [x] Refresh tokens and user removal (spike 0.6): choosing A or B (link [`okta-setup.md`](okta-setup.md#refresh-tokens-option-a-or-b)); removing a user is group removal under A, plus clearing sessions with `oauthTokens=true` (or deactivating the user) under B; under B the Global Session Policy doesn't bound refresh chains, so `lifetime_minutes` is the re-sign-in and MFA interval; failed refreshes have no `User` target in the System Log, so find them by client ID
- [x] Clean-machine walkthrough to a working `/readyz` (needs the dev org; the Verify below). Done 2026-11-28 on a Mac with Docker Desktop and a local Caddy: `/readyz` 200 through the proxy, Claude Code signed in and called `okta_groups list`; 16 runbook findings fixed in the same PR (see the [decisions log](decisions-log.md))
- [x] Settle the runbook's **unverified** items against the dev org. Settled 2026-11-28 (see the [decisions log](decisions-log.md)): the console keeps a pasted JWK's `kid`; `okta-setup.py check` needs Super Administrator (Read-only, 2026-11-23, and Org Administrator stop at the service app's grants); deactivating the service app ends service tokens already issued, and removes its scope grants. Settled before: the rate-limit share (V16, 2026-11-23) and the §3.3 Caddyfile (2026-11-16). Left unverified, with the reason: `check` under a custom admin role (none set up; not marked in the runbook). Settled 2026-11-29 (user, decisions log): the Reports → Rate Limits menu path in §4.9, and the gap-free Terraform key rotation in §4.4 (the module applied to the dev org under throwaway names)
- [x] `okta-mcp --check`: load config, registry, scrub rules and policy, print warnings, exit 0 or 2 without serving, so a policy change can be checked before the restart that would otherwise be an outage (runbook §4.2)

Verify: someone (or a fresh Claude session) follows the runbook on a clean machine to a working `/readyz`.

### 7.4 Replicated policy rollout ☑
Design: §11.4 · Depends: 7.3 · From the deployment-model review, 2026-11-20 (decisions log)
- [x] `docs/deployment-scenarios.md` C: a rolling update runs two policies until it finishes (minutes), which the page now calls two sets of access. Say so, and when it matters: for a change that removes access, replace every replica at once (blue/green, or scale the old set to zero before the new one takes traffic) rather than rolling
- [x] Kubernetes: mount the policy from a ConfigMap (or Secret) whose name carries a hash of its content, so a policy edit is a new rollout; an in-place update changes nothing until pods restart (no hot reload) and leaves pods on different files. Note the same for `fsGroup` or `defaultMode` so the mounted secrets and policy are readable by uid 10001. Done 2026-11-23 as [policy rollout](deployment-scenarios.md#policy-rollout-across-replicas); `tests/test_docs_drift.py` pins it to the Dockerfile's user and `Config`'s variables. Run on a local cluster 2026-11-23 (Docker Desktop Kubernetes): file modes, security context and the policy-edit rollout as the page says; see the [decisions log](decisions-log.md)
- [x] Runbook §4.2 links the replicated variant instead of repeating it

Verify: the page's C section covers both; `/code-review`.

---

## Phase 8 — Hardening & release

### 8.1 Security review sweep ☑
- [x] `/security-review` over all 🔒 paths together (cross-cutting issues): four parallel reviewers by theme (identity → authorization, request building and URL following, data egress, credentials and deployment), 2026-11-14
- [x] Resolve or ticket every finding (see the [decisions log](decisions-log.md))
- [x] Second sweep, whole codebase by hand (2026-11-15): no high or medium finding; four low ones fixed (existing role groups with members in `okta-setup.py`, check 6 for every query argument, `MCP_MAX_TOKEN_AGE` default, a concurrent-callers test), two informational ones left open (decisions log) 🔒
- [x] Narrow the `.` half of the reserved-literal rule in `exec/params.py` so logins such as `me.smith@…` resolve again: Okta doesn't strip suffixes (`me.json` is a literal), but does strip matrix parameters, so `;` stays refused (2.10 dev-org check, 2026-11-13) 🔒

### 8.2 Compatibility matrix & E2E ☑
- [x] Complete `docs/compatibility-matrix.md` for all target clients (Path A). Only Claude Code is installed on the maintainer's machine (2026-11-28); ChatGPT and the Claude connector connect from their vendors' servers, so they need a deployment with a public URL. The Claude connector done 2026-11-29 (a cloud host at `10bd02b`, option A; see the matrix and the decisions log); ChatGPT done the same day (same deploy)
- [x] `scripts/okta-setup.py check` against a real org that has a role group with members (from the 8.1 second sweep, 2026-11-15; after that change merges and before the public release, user decision): the existing-group check reads `GET /api/v1/groups/{id}/users?limit=200` and the `status` of the managed server, policy and rule, all tested against the in-memory fake only. Confirm a populated group not yet in the rule is reported `manual` with its ID, creation date and member count; that listing its ID under `reviewed_groups` clears it; and that a group already in the rule stays `ok` with members (all three on the dev org, 2026-11-21, see the [decisions log](decisions-log.md))
- [x] E2E checklist: groups claim; per-role tool lists; revocation (A: group removal takes effect within one access-token lifetime; B: group removal and role changes at the next refresh, token revocation ends the chain, an expired Okta session doesn't); 429 behavior under load. Done 2026-11-28 for option B (the 7.3 deploy, Claude Code, access tokens cut to 5 minutes): a user in an unmapped role group gets a token and only `okta_status`; a role added or removed, and a group removed, take effect at the next refresh with no browser; revoking tokens ends the chain; signing out of Okta doesn't; the server's per-user limit and Okta's 429 at a 5% share both return `rate_limited` (see the [decisions log](decisions-log.md)). Done 2026-11-28 for the rest (user, see the [decisions log](decisions-log.md)): under option A a group removal takes effect when the user's current token is next renewed, not before; under option B refresh tokens outlive the user's interactive Okta session and expire as the authorization server's policy sets

### 8.2.1 Live-org CI 🔒 ☑
Design: §14, §6.4, §12.1 · Depends: 5.x, 7.2, 0.5 · Decided 2026-11-14 (see the [decisions log](decisions-log.md))

Live checks of what only Okta decides: the service token, routing, response shapes, roles and paging. The user side stays on the local test issuer: automating a real Okta sign-in needs a user that gets tokens unattended (password grant, or MFA off), which weakens the org being tested.

- [x] **Org and service app:** the infra repo's integrator org, accepted as the permanent CI org (user decision, 2026-11-29: it doesn't expire, and no paid org is expected); it lacks some features and scopes (see Checks), and what it can't serve stays untested live; a CI-only service app made by `scripts/okta-setup.py` (DPoP on, its own key, the roles `SCOPE_ROLES` requires). **Org URL, client ID, key ID, scopes and key:** all `okta-dev` **Environment** secrets, not variables (GitHub prints variables in every log; the org URL and client ID stay private, user decision 2026-11-22), scoped to the steps that use them, not a repository secret, with the Environment's deployment branches limited to `main`: a repository secret is readable by a workflow pushed on any branch by anyone with write access. The job writes it to a `0600` file under `$RUNNER_TEMP` and never echoes it. Rotate it on a schedule (runbook, 7.3) and whenever a collaborator with admin on the repo leaves
- [x] **Seed data** by Terraform or the setup script, never by CI (2026-11-16; tests find objects by name from a prefix): a known user, group, app and policy, a group large enough to page, and (5.8, 2026-12-22) a trusted origin, two inactive hooks and a hook key. Tests find IDs by name or from a checked-in map of non-secret IDs
- [x] **Workflow** `live.yml` (written 2026-11-16; first green run 2026-11-22, run 20 after #75–#80: the key secret's name, the Okta settings moved to secrets, token error detail; the job stops by name on an empty or non-PEM key): `schedule` (nightly; weekly while the repository was private, back to nightly 2026-11-23), `workflow_dispatch`, `push` to `main` (only when `src/`, `tests/live/`, the example policy, `pyproject.toml`, `uv.lock` or the workflow changes, 2026-11-22); **never `pull_request`**. Environment `okta-dev`, `concurrency: okta-live`, `permissions: contents: read`, a low `MCP_REQUESTS_PER_MINUTE`. A failure opens an issue; it does not gate merges (Okta releases and org drift fail it as often as code does)
- [x] **Output hygiene:** `tests/live/` asserts only on derived values (status codes, error codes, key sets, lengths), never on body values, since pytest prints both sides of a failed `assert`; run with `--tb=line`. A test fails if a known secret-like value appears in captured output
- [x] **Checks** (written 2026-11-16 in `tests/live/`; all pass against the CI org since 2026-11-22, see the [decisions log](decisions-log.md); check 5 runs in process, not in the image). Check 2 doesn't run eight commands on this org, by name with the reason: `org-settings list-support-cases` (no support contract), `device-integrations list`, `realms list`/`list-assignments`/`list-operations`, `security get-bot-protection-config`, `users get-risk` (scopes the org doesn't offer), and `security get-breached-credential-config` (a scope with no recorded role, so Terraform can't grant it; 5.8); it reports, not fails, commands Okta answers with `E0000015` and commands with no object to read. Live coverage of those is out of scope while no org offers them (user decision, 2026-11-29):
  1. Service token: nonce retry, `DPoP` token type (a `Bearer` downgrade fails), second call served from the cache
  2. Every registry command once through the executor: no `E0000006` (keeps V6 current), every view field present, paged lists follow `next`
  3. Schema drift and secret canary: live keys vs the pinned spec's schema; at any depth, inside arrays and free-form objects too: fail on a new key that looks secret- or credential-like and isn't redacted (keeps V14 current); report other new keys
  4. Path-routing probes from the 2.10 dev-org check (`me;x`, `.json` suffixes, `groups/rules`), plus what the 8.1 change allowed or still refuses untested: `me.smith@<a test login domain>`, other reserved names with a suffix (`apps/export.csv`, `policies/simulate.json`: if Okta routes them as literals, `_SUFFIX_IS_LITERAL` in `exec/params.py` can become a rule for all names), a trailing dot (`me.`, `groups/rules.`), and a leading dot on `users get` (`/users/.json`; 8.1 sweep). The 8.1 change merged before these ran (user decision, 2026-11-14). **Seen live 2026-11-22:** all of these are 404 (`E0000007`; `policies/simulate.json` `E0000008`), none routed as a list. Whether to widen `_SUFFIX_IS_LITERAL` from that is a separate decision, not made here
  5. The image with the live service app and a policy, user tokens from the local test issuer: one `tools/call` per role
- [x] **Login-failure checks (9.1):** written 2026-11-22; first real run 2026-11-23 (run 24, job re-run 137454102366): 4/4 cases passed. The test user stays locked for 15 minutes after each run, so a second manual run inside that window fails by design. The `signin` job in `live.yml` (after `live`, nightly and on demand only, never on push or a cancelled run: two runs inside the auto-unlock time would find the user locked; passes with a notice until `OKTA_LIVE_SIGNIN_PASSWORD` exists) runs `tests/live/test_signin.py`. It signs the test user in through the IDX API (`tests/live/_signin.py`, unit-tested offline in `tests/test_live_signin.py`) to fail on purpose, then polls `diagnostics login-failures` over each case's own window (whole seconds, not overlapping) and asserts on cause names, plus the lockout case's wrong-password count being at most the number sent:
  Added 2026-12-07, not yet run in CI, before case 1: a random wrong password typed with the user's shortname, shared by a second seeded user (`<prefix>-signin@shortname.<domain>`, activated by hand without a password: PROVISIONED) → `ambiguous_shortname`, diagnosed straight away, before the lockout case moves the user's `lastUpdated` (where its search starts); skipped, nothing sent, unless exactly those two users share it and the sharer is PROVISIONED (otherwise the shortname may resolve to the user and count toward its lockout). Then a random wrong password for `<prefix>-nobody@<domain>`, a login no user has → `unknown_user` on that login. The `not_assigned` and `sign_on_policy_deny` cases also check the app is named by its seeded label, not Okta's type. A `SigninError` now fails its own case only
  1. an app the user isn't assigned to → `not_assigned`
  2. an app whose authentication policy has a DENY rule for the user's group → `sign_on_policy_deny` (a DENY rule, not a network zone: GitHub's runner ranges are too wide and change; user decision)
  3. the right password, then a random wrong TOTP code → `mfa_failed` (no TOTP seed held: about a one-in-a-million chance per run of a correct guess, which fails the case; user decision)
  4. wrong passwords up to the policy's threshold, last → `invalid_credentials` and `locked_out`. No unlock call and no write credential in CI: the seeded password policy unlocks the user by itself (user decision). The test refuses to run if that policy has no auto-unlock or a threshold above 10, and stops if the user isn't `ACTIVE` at the start (its message says to unlock by hand when Okta has stopped auto-unlocking)

  Added 2026-12-12, first run 2026-12-13 (run 49125073953, 6/6 passed) (issue #110: Okta stops auto-unlocking after 10 lockouts in a row with no successful sign-in, and no case completes one, so the user locked for good on the tenth nightly run): just before case 4, outside every case's window, one real sign-in to `<prefix>-signin-ok` (password alone) that stops at `successWithInteractionCode` and never redeems the code, in its own HTTP client so its session cookie doesn't reach case 4. If it doesn't reach success, case 4 isn't sent and fails; a missing `-ok` app stops the run. Confirmed 2026-12-13 on that run (maintainer): the System Log shows the test user's successful sign-in event before the lockout, and the user unlocked by itself afterwards. Seeds: the infra repo, applied before the app change merged

  Constraints:
  - The sign-ins live in `tests/live/`, never in `src/`, and use the test user's own password and the seeded apps' public client IDs, never the server's service app. The password is the only new secret (`OKTA_LIVE_SIGNIN_PASSWORD` on `okta-dev`), and `no_secrets` fails a test that prints it. Nothing printed holds an event value, a password, a code or an IDX handle: remediation names and Okta's message keys only.
  - Its user, apps and policies apply only to that user and the seeded apps, so the rest of the org isn't weakened (the reason sign-in was left out above).
  - **Seeds, in the infra repo's Terraform** (written 2026-11-22; that repo has the setup, including the password and a global session policy for the group so an org-wide MFA-at-sign-in rule doesn't stop every case): user `<prefix>-signin@<domain>` (ACTIVE, with a password) in its own group; OIDC apps with the Interaction Code grant and redirect URI `http://localhost:8080/login/callback`: `<prefix>-signin-mfa` (assigned to the group; authentication policy: password + another factor), `<prefix>-signin-unassigned` (not assigned), `<prefix>-signin-deny` (assigned; authentication policy with a DENY rule for the group), `<prefix>-signin-ok` (assigned; authentication policy: password alone; added 2026-12-12); password policy `<prefix>-signin-password` for the group only, with a lockout threshold of 1 to 10 and auto-unlock. **By hand, once:** enroll the user in Google Authenticator. Interaction Code must be enabled for the org authorization server.

  Still manual, on a local machine: device assurance and posture (a managed Mac with Okta Verify from the Admin Console and the osquery profile), FastPass and passkey prompts. IdP and threat events stay untested live (see 9.1)
- [x] **Not in CI:** 429 behavior and V16 (a shared bucket), Okta sign-in / MFA / refresh (4.6, 8.2 manual), anything that writes. A scope statement, not a task: each was checked by hand instead (V16 in 6.2, sign-in and refresh in 4.6 and 8.2), and writes are out of scope (read-only invariant). Closed 2026-11-30

Verify: a manual `workflow_dispatch` run is green (done 2026-11-22, run 21; a `push` run was green before it); a planted failure (a command whose role is removed, a view naming a missing field) fails it with no response body in the log (done 2026-11-23, run 27: the CI app's Super Admin swapped for Read Only Admin; a view field can't be planted, the loader rejects it first); `/security-review` of the workflow and `tests/live/`.

### 8.3 Documentation pass ☑
- [x] README usage, AGENTS.md current, design doc reflects what was built (bump revision if changed). 8.3.1 fixed the design's header, domain and tool counts, V5 and the §17 row; §15's milestones and the "post-v1" wording were brought up to date on 2026-11-16 (a status column, the composite milestone M8, §7.2's composite resumability). The last check of AGENTS.md and the design against what ships was done 2026-11-23 (design r5; the drift a test can catch is in `tests/test_docs_drift.py`: §11.3 variables, §13 events, §5.1 tools and counts, the §4.1 tree, trust boundaries, doc links; see the [decisions log](decisions-log.md)). README usage written from the 7.3 walkthrough, and §15 statuses and §16 V-items re-checked, 2026-11-28 (§15's M7 row fixed; decisions log)

### 8.3.1 Public readiness ☑
Review of 2026-11-15 before making the repository public (see the [decisions log](decisions-log.md)): docs, design, history and repo hygiene; not a code review.
- [x] History and tree scanned for secrets, real org hostnames and real email domains: none
- [x] `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `NOTICE` (Okta spec attribution, non-affiliation); README status says what has and hasn't run live, and that there is no independent audit
- [x] `docs/compatibility-matrix.md` with how a client connects; runbook: what redaction doesn't cover (custom profile attributes, System Log string values), a proxy example and limits; design §12.1 and R8 for the same; request body limit pinned by a test
- [x] Pull request text read before publication (62 pull requests: bodies, comments, reviews, review comments; delegated, spot-checked; see the decisions log): no secrets, org identifiers, real IDs, personal data or pasted responses. Repeated 2026-11-23 for #63–#84 and issues #68 and #85 (bodies, comments, reviews, review comments; none had a comment or review besides the issues' bot links): clean. #86 and #87 read 2026-11-23: clean. Final read before the visibility change (2026-11-23): #88, #82's post-merge body edit, and the edit history of every pull request, issue, comment and review: clean
- [x] **Repository settings, right after it is public (user):** done 2026-11-23, public the same day, each setting checked through the API within the hour (see the [decisions log](decisions-log.md)): private vulnerability reporting, secret scanning with push protection, first-time-contributor approval for fork workflows; a `main` ruleset (no deletion or force push; a pull request with one code-owner approval, `.github/CODEOWNERS`; the five CI checks required; admins bypass only through a pull request) and a `v*` tag ruleset; the maintainer as `release`'s required reviewer; also SHA-pinned actions required, CodeQL default setup, the read-only deploy key deleted; the automation account keeps write (user decision). The private-period trims are back in the same pull request: `ci.yml`'s full matrix (3.12–3.15) and no `paths` filter (`tests/test_ci_workflow.py` deleted), `live.yml` nightly, the README's "Checked nightly" row, AGENTS.md's "Push less often" note removed. Before the change, live runs 18–27 were deleted (15–17 checked, their logs hold only `***` and no Okta IDs; 1–14's logs were already deleted; see the decisions log)
- [x] **Independent security review: not a release gate** (user decision, 2026-11-29: an independent human review isn't expected to happen). The README and `SECURITY.md` keep saying there has been none, for as long as that is true. History: 2026-11-28: an adversarial review of `c998b36` by another vendor's model (4 findings, all fixed; see the decisions log). User decision: model reviews don't close this item; the README and `SECURITY.md` say there have been security reviews by models from more than one vendor and no independent human review
- [x] Relicensing (user decision, 2026-11-15: the license must stay changeable): `CONTRIBUTING.md` has contributors grant the licensor the right to relicense their contribution. It is a statement in a file, not a signed CLA; if outside contributions become frequent, a CLA check on pull requests makes the agreement explicit per contributor
- [x] Delete `spikes/` (2026-11-23, ahead of 0.6 and 4.6, whose client checks now run against the server): the service probe kept as `scripts/okta-probe.py` with tests, the rest dropped (see the [decisions log](decisions-log.md))
- [x] The live checks the README lists as not yet done are 9.1's live items, accepted as untested (user decision, 2026-11-29; 8.2's, 7.3's and 4.6's closed the same day); the README's status table changes as they close (7.2, V16 and the 7.4 manifest moved to its checked row 2026-11-23; 9.1's sign-in failures too, the same day, leaving its IdP and threat events)

Verify: the settings item is done within the hour after the visibility change; README status matches this plan.

### 8.3.2 Release pipeline and distribution 🔒 ☑
Design: §11.1, §11.2 · Depends: 7.1 · From the PyPI review, 2026-11-20 (decisions log). The image is the primary artifact; PyPI is secondary, for operators who build their own image or install another way. The risk on PyPI is installs that drop `uv.lock`, more than publishing itself.
- [x] **Distribution name** (user decision, 2026-11-20): `independent-okta-mcp` in `pyproject.toml` and `uv.lock`, not `okta-mcp`, which reads as Okta's own (Okta publishes `okta-mcp-server`, design §17) and is the weaker case under PEP 541's trademark clause (use "not covered by nominal or fair use"). The import package (`okta_mcp`, pinned by `[tool.uv.build-backend] module-name`) and console script (`okta-mcp`) are unchanged. The name was free on PyPI on 2026-11-20; the first upload claims it, so do it from the pipeline below, not by hand
- [x] **Release workflow**, separate from `ci.yml`: runs only on a signed tag on `main` (tag protection rules); a protected `release` environment with a required reviewer; least-privilege `permissions` per job; no long-lived registry or PyPI tokens anywhere. **Ran end to end 2026-11-23** as `v0.1.0rc1` (all six jobs green, see the [decisions log](decisions-log.md)); written 2026-11-23 (`release.yml`, `scripts/release-verify.py`, `.github/allowed_signers`, design §11.5, [`docs/releasing.md`](releasing.md)): SSH-signed tags, the maintainer the only key and the only reviewer (user decisions). The repository is public and the environment's reviewer and the tag ruleset are set (2026-11-23); every `gh attestation verify` (the workflow's `image-test`, the release notes, `docs/releasing.md`, runbook §3.6) also pins `--signer-workflow …/release.yml`, `--source-ref` the tag and `--deny-self-hosted-runners` (pinned by `tests/test_release_workflow.py`), since `--repo` alone accepts an attestation from any workflow on any branch. First release candidate prepared 2026-11-23: version `0.1.0rc1` (user decision: rc tags test the pipeline; the first release is `0.1.0`, 8.4), `uv.lock`, the changelog; `image-test` now stays logged in to GHCR through `gh attestation verify oci://`, which reads the still-private new package with Docker's credentials. TestPyPI's pending publisher was added before the rc; PyPI's is needed before `v0.1.0` (maintainer, `docs/releasing.md`)
- [x] **PyPI** via Trusted Publishing (OIDC) from that environment, sdist and wheel built once and uploaded with PEP 740 attestations: `0.1.0rc1` on TestPyPI with provenance naming `release.yml` and the `release` environment (2026-11-23); PyPI's first upload is 8.4's `v0.1.0`
- [x] **Image** to GHCR only (Docker Hub skipped for now, user decision 2026-11-23: it would need a stored push token), built once from the tag with the `Dockerfile`, signed (keyless, GitHub artifact attestations or cosign), with an SBOM and build provenance; the release notes give the digest, and the runbook and compose example switch from `build:` to `image: …@sha256:…`. Done for `0.1.0rc1`; the switch done 2026-11-24 for `0.1.0`'s digest (`sha256:9e78…4108`): the compose example runs `ghcr.io/zloether/independent-okta-mcp:0.1.0@sha256:…` with no `build:`, runbook §1, §3 and §4 pull and verify it (`tests/test_compose_example.py` pins a digest-pinned release tag and that runbook §1 names the same one). `0.1.0` is `linux/amd64` only (nobody set `platforms:`; see the [decisions log](decisions-log.md)); multi-arch is 8.4.1
- [x] **Hashed lock as a release asset:** `uv export --frozen --no-dev --no-emit-project --format requirements-txt` (hashes are uv's default; in `release.yml`). Install docs (2026-11-23): [runbook §3.6](runbook.md#36-build-your-own-image-or-install-without-a-container) gives `pip install --require-hashes --no-deps -r requirements.lock`, then the wheel with `--no-deps` after `SHA256SUMS` and `gh attestation verify` (or `uv sync --frozen --no-dev` from the tag); the README's install section and the runbook say a plain `pip install independent-okta-mcp` is unsupported for production, since the wheel carries ranges, not the lock. Run 2026-11-23 against `0.1.0rc1`'s assets in a clean `python:3.12-slim` container (maintainer's machine): `SHA256SUMS`, both installs and `okta-mcp --help` passed
- [x] **Package metadata:** a summary and README opening that say the project is not affiliated with or endorsed by Okta (nominative use, as `NOTICE` already says); classifiers matching the README's status (`Development Status :: 2 - Pre-Alpha` while the README says "Under active development", until a first release is published; user decisions 2026-11-23; `3 - Alpha` with the first release), project URLs, and the license stated so a reader sees it is Apache-2.0 with the Commons Clause, not OSI-approved (an SPDX `LicenseRef-` expression); some company dependency policies block non-OSI packages, so the README's install section says so too. Done 2026-11-23 (`tests/test_package_metadata.py`): summary, keywords, classifiers, URLs, the README install section. License (user decision, 2026-11-23): `LicenseRef-Commons-Clause-Apache-2.0` with `license-files = ["LICENSE", "NOTICE"]`, checked in a built wheel; the spec stays vendored
- [x] `SECURITY.md`'s support statement (fixes only in new releases, latest supported) holds for both artifacts; the changelog's **Security** entries say what to check after upgrading. Done 2026-11-24: `SECURITY.md` names both artifacts and says third-party fixes (base OS packages, locked dependencies) go into the next release, with no release made just for them (user decision); 0.1.0's **Security** entry says which roles to check

Verify: a release-candidate tag runs the workflow end to end to TestPyPI and a GHCR test tag; `gh attestation verify` (or `cosign verify`) passes on the image and the wheel; installing from the hashed lock in a clean container works and the image passes `tests/container/`; an unsigned tag, or a tag not on `main`, doesn't publish; `/security-review` of the workflow. Done 2026-11-23 with `v0.1.0rc1` but the refused tags, which `tests/scripts/test_release_verify.py` covers and were not pushed live (that needs pushing and deleting tags with the ruleset bypass); the workflow's `/security-review` ran with each change to it.

### 8.4 First release (v0.1.0) ☑
Depends: 8.3.2 · The first release is `0.1.0`; `rcN` tags before it only test the pipeline (user decision, 2026-11-23). It ships with the open items the README's status lists (4.6/0.6, 7.3, 8.2, the independent security review, 8.3's README usage) once `0.1.0rc1` checked out (user decision, 2026-11-23)
- [x] Tag, build and publish image and package through 8.3.2's pipeline, changelog. Prepared 2026-11-23: version `0.1.0`, `uv.lock`, the changelog's rc section folded into `0.1.0`. Released 2026-11-23: release run `45314432308` on #91's merge commit `ef68c97`, all six jobs green; GitHub release, GHCR image and PyPI checked 2026-11-23 (see Verify and the [decisions log](decisions-log.md))
- [x] In the same version bump: classifier `Development Status :: 3 - Alpha` and the README's status and install wording (no longer "Under active development", "no release"; `tests/test_package_metadata.py` pins the pair, and that `SECURITY.md` and `CONTRIBUTING.md` say neither). The README's links are absolute repository URLs: PyPI shows it as the project description, where relative links 404

Verify: every release-blocking item ☑ (the open ones above are not); CI green on tag; the `v0.1.0` run green, the PyPI page and its provenance checked as for the rc. **Done 2026-11-23** (maintainer and an agent):
- **CI** run 195 (`45313854441`, `ci.yml` on the push of `ef68c97` to `main`) green; looked up 2026-11-24, since `release.yml` doesn't check it.
- **Run** `45314432308`: verify, build, image, image-test, pypi, github-release green on `ef68c97`; the tag is SSH-signed and points at it (`release-verify: v0.1.0 ok`); image-test 34 passed, scan 0 vulnerabilities (Debian and Python packages); no warnings or errors, and no tokens or keys, in any job log.
- **GitHub release** `v0.1.0`: a full release; wheel, sdist, `requirements.lock`, `SHA256SUMS`, the three files matching it; `gh attestation verify` (the pinned flags) passes on the wheel and the sdist.
- **Image** `ghcr.io/zloether/independent-okta-mcp:0.1.0@sha256:9e78…4108`: the tag resolves to the release notes' digest; `gh attestation verify oci://…` passes (SLSA provenance v1); the SPDX SBOM and BuildKit provenance are on the image index (`docker buildx imagetools inspect`; not GitHub attestations, so `--predicate-type` SPDX or CycloneDX returns 1, as expected); the package is public (anonymous pull by digest). `linux/amd64` only: an arm64 pull fails with `no matching manifest`, `--platform linux/amd64` works (8.4.1).
- **PyPI** `0.1.0`: Alpha classifier, `LicenseRef-Commons-Clause-Apache-2.0`, `>=3.12`, five project URLs; both files match `SHA256SUMS`, not yanked, one PEP 740 bundle each naming `release.yml` and environment `release`; the README renders with the Alpha line and no relative links.
- **Clean install** in `python:3.12-slim` from the hashed lock and the wheel: `okta-mcp --version` prints `okta-mcp 0.1.0`.

The user-accepted open items (4.6/0.6, 7.3, 8.2, the independent review, 8.3's README usage) carry to 8.5 and 8.6, not 8.4.

Status moves pair the classifier, the README's status and `tests/test_package_metadata.py` in one version bump, as 8.4 did (gates: user decision, 2026-11-23). The independent review is no longer a gate for 8.5 or 8.6 (user decision, 2026-11-29). **Decided for 8.5's version bump** (user decision, 2026-11-29): the README's "Don't point it at a production org" and `SECURITY.md`'s "Treat the server accordingly until one has" go; the no-independent-review disclosure stays.

### 8.4.1 Multi-arch image (`0.1.1`) 🔒 ☑
Design: §11.1, §11.2, §11.5 · Depends: the 0.1.0 follow-up (compose and runbook on `0.1.0`'s digest) · `0.1.0` is `linux/amd64` only because `release.yml` never set `platforms:` (decisions log, 2026-11-24). Ship `linux/amd64` + `linux/arm64` as `0.1.1`; `0.1.0`'s digest can't change (user decision). `0.1.1` prepared 2026-11-24 (version, `uv.lock`, changelog), released the same day (run `45387537988`); the compose example and runbook run its digest.
- [x] Check that the Dockerfile's digest-pinned `FROM`s (`ghcr.io/astral-sh/uv:0.13.7@sha256:96f4…`, `python:3.12-slim@sha256:5e2b…`) are multi-platform index digests, not single-platform manifests, with `docker buildx imagetools inspect`. Re-pin to the index if not. Done 2026-11-24: both are OCI indexes with `linux/arm64` (and Trivy's `0.76.0` digest, which the arm64 scan runs); no re-pin
- [x] Check that every locked dependency has an arm64 wheel (`uv export` / `requirements.lock`: cryptography, pydantic-core, rpds-py, …), so the image builds without compilers. Done 2026-11-24: of 31 packages, 25 pure Python; `cffi`, `cryptography` (abi3), `pydantic-core`, `pyyaml`, `rpds-py` have `manylinux` aarch64 wheels for CPython 3.12; `pywin32` is `win32` only, never installed. An arm64 build under QEMU here built with no compiler
- [x] `release.yml` `image`: build both platforms into one index. Either `platforms: linux/amd64,linux/arm64` with `docker/setup-qemu-action` (pinned by SHA like the other actions), or one job per platform with a native arm64 runner (`ubuntu-24.04-arm`) merged by digest. Weigh build time and cache complexity against emulation's slower, less faithful builds, and log the choice. The SBOM, provenance and `attest-build-provenance` must still cover the index digest. Done 2026-11-24: native runners, built unprivileged (`image-build`, OCI layouts as artifacts) and pushed as one index by the approved `image` (design §11.5, [decisions log](decisions-log.md)); `tests/test_release_workflow.py` pins it
- [x] `image-test`: pull and run the image by digest on an arm64 runner too, with the same checks and scan as on amd64. Without that, arm64 ships untested. Done 2026-11-24: a matrix on `ubuntu-latest` and `ubuntu-24.04-arm`, each also checking it runs its own architecture
- [x] CI: build and test the image on arm64 as well (a matrix on `ubuntu-24.04-arm`), so a break shows up before a release. Done 2026-11-24: the `container` job's amd64 leg keeps the check name `container`; the arm64 leg is `container (arm64)`, which the `main` ruleset requires (maintainer, 2026-11-24)
- [x] Release `0.1.1` per [`docs/releasing.md`](releasing.md). Then switch the compose example and runbook to `0.1.1`'s digest and drop the `platform: linux/amd64` note and the amd64-only wording in the README and deployment scenarios (`test_single_platform_notes_name_the_pinned_tag` fails on a stale one; delete it with the last note). Released 2026-11-24 (run `45387537988` on #93's merge commit `40ff0b6`); the switch done the same day, the test deleted with the last note

Reviews: `/code-review` and `/security-review` (`release.yml`, the Dockerfile and the compose example are trust boundaries).

Verify: `docker buildx imagetools inspect` on the `0.1.1` digest lists both platforms; `gh attestation verify` passes on the index; an anonymous pull on arm64 runs `okta-mcp --version` natively; `image-test` green on both runners. **Done 2026-11-24** (see the [decisions log](decisions-log.md)):
- **Run** `45387537988` (`v0.1.1`): verify, build, image-build (amd64, arm64), image, image-test (amd64, arm64), pypi, github-release green on `40ff0b6`. An earlier `v0.1.1rc1` tag on the same commit (run `45387422598`) was refused by `verify` (`doesn't match pyproject's version`) and published nothing: the first live refused tag.
- **Index** `ghcr.io/zloether/independent-okta-mcp:0.1.1@sha256:3a4d…296b` (the release notes' digest): `imagetools inspect` lists `linux/amd64` and `linux/arm64`, each with an attestation manifest holding an SPDX 2.3 SBOM and BuildKit SLSA provenance. Pulled anonymously here (amd64): `okta-mcp --version` prints `okta-mcp 0.1.1`, `tests/container/` 34 passed.
- **arm64** `image-test` leg: the platform check matched `aarch64`, `gh attestation verify` (the pinned flags) passed, `tests/container/` 34 passed, and the `docker save` + Trivy step scanned the arm64 image: 0 vulnerabilities (Debian 13.8 and Python packages). No warnings, errors, tokens or keys in either `image-test` log.
- **Anonymous arm64 pull** (here, logged out): the index's `linux/arm64` manifest (`sha256:41ae…b7a5`) pulls and inspects as `linux/arm64`; this host has no arm64 CPU or QEMU, so it doesn't run (`exec format error`). The native run is the `image-test` leg's, which pulls logged in: the two together cover the anonymous-pull-runs-natively item.
- **Maintainer's own checks** (the attestation on the index from a workstation, a native arm64 pull on their machine): not reported in this step's hand-off, so not recorded.
- **arm64 runner label:** `ubuntu-24.04-arm` above became `ubuntu-26.04-arm` on 2026-11-30 (`ci.yml`, `release.yml`, `tests/test_release_workflow.py`; decisions log).
- **The `v0.1.1` tag's** `docker/compose.example.yaml` still pins `0.1.0`, since the switch landed after the tag: runbook §1 and the file's header say to take the `0.1.1` files from `main`; the next release's tag carries them.

### 8.5 Beta (`Development Status :: 4 - Beta`, a `0.x` release) ☑
Depends: 8.4 · Beta tells operators the interface is safe to write policies and config against; it is that promise, more than a quality claim.
- [x] Live checks closed: 4.6/0.6 (closed 2026-11-29: refresh under option B with Claude Code; the Claude connector and ChatGPT) (8.2's closed 2026-11-29). Not gating (user decisions, 2026-11-29): scopes and features none of the available orgs offer (V6's unverified roles, 8.2.1 check 2's skipped commands), and 9.1's IdP and threat events (no second org or social IdP to test with); they stay listed as untested. The README's "Not yet done" row empty, or holding only items accepted as out of scope (user decision, logged)
- [x] 7.3: a deployment from the runbook on a clean machine (2026-11-28)
- [x] 7.3: no runbook step marked **unverified** (2026-11-29: §4.4's Terraform rotation and §4.9's menu path checked)
- [x] No planned renames of commands, policy file format or environment variables (checked 2026-11-29: none in `src/`, the design, runbook, setup guide, backlog or changelog; decisions log)
- [x] 8.3's README usage written (2026-11-28)
- [x] In the version bump (`0.2.0`, user decision 2026-11-29): classifier `Development Status :: 4 - Beta`; the README's status line says Beta, suitable for initial production use, and drops "Don't point it at a production org"; `SECURITY.md`'s review status drops "Treat the server accordingly until one has" (both keep the no-independent-review disclosure and the no-warranty text); `tests/test_package_metadata.py` pins the new pair

Verify: the README's status table matches; CI green on the tag. **Done 2026-11-30** (see the [decisions log](decisions-log.md)):
- **Run** `46338852467` (`v0.2.0`, `release.yml`) green on #101's merge commit `9e38e35`; the release published 2026-11-30.
- **Index** `ghcr.io/zloether/independent-okta-mcp:0.2.0@sha256:6bdb…7d0e`: `docker buildx imagetools inspect` on the tag shows that digest, the release notes' digest, with `linux/amd64` and `linux/arm64`, each with an attestation manifest. The compose example and runbook §1 pin it.
- **The `v0.2.0` tag's** `docker/compose.example.yaml` still pins `0.1.1`, since the pin landed after the tag: runbook §1 and the file's header say to take the `0.2.0` files from `main`, as for `0.1.1`.

### 8.6 Stable (`Development Status :: 5 - Production/Stable`, `1.0`) ☐
Depends: 8.5
- [x] ~~8.3.1's independent security review of the 🔒 paths~~: dropped as a gate (user decision, 2026-11-29); the README and `SECURITY.md` keep the no-independent-review disclosure
- [x] A written compatibility policy (deprecate before removing; breaking changes only in a major version); `SECURITY.md`'s support statement re-checked against how releases have gone. Done 2026-11-30: [`versioning.md`](versioning.md); the changelog marks breaking entries from the release after `0.2.0` (`tests/test_docs_drift.py`); `SECURITY.md` now says a pre-`1.0` security fix may come with breaking changes, since only the latest release is supported and releases are tagged from `main`
- [x] ~~Time against a real org without a breaking fix (a few `0.x` Beta patch releases)~~: replaced by the next two items (user decisions, 2026-12-15), since `0.x` minors may break freely and **Breaking:** labels measure that, and any length of time is arbitrary
- [ ] **No known change needs a major:** every open item in this plan, its open questions and the post-v1 backlog that touches the interface (commands, arguments, results, error codes, policy file, config, `okta_mcp.embed`, Okta-side requirements) is classified as additive or breaking by [`versioning.md`](versioning.md)'s "From `1.0`" rules; each breaking one is resolved, or the way `1.0` will handle it is written down. First pass 2026-12-15 (decisions log): none breaking, after `list-resource-server-keys` (5.4) and the `list-support-cases` wrapper (5.5) were confirmed. Re-run at the `1.0` version bump, which ticks this
- [ ] **Run against an org with real users and traffic:** the maintainer's judgment, since the repository can't show it; log the dates and the kind of org (no org names or URLs) when ticking
- [x] `okta_mcp.embed` (10.4) joins the `1.0` interface (user decision, 2026-11-30); provisional until then
- [ ] At the `1.0` release: drop "provisional" from `versioning.md` and `embedding.md`, and say in the changelog that `okta_mcp.embed` is now covered like the rest of the interface

Verify: CI green on the tag.

### 8.7 Whole-repo review fixes 🔒 ☑
Depends: 8.5 · Design: §5.5, §5.6, §7.1, §7.2, §8.5, §9.2, §11.3 · A review of the whole repository by seven parallel read-only reviewers (security of auth, of policy and exec, of credentials and supply chain; logic; architecture and performance; docs; tests and CI), each finding checked by hand before it was fixed ([decisions log](decisions-log.md)).
- [x] `diagnostics login-failures`: an ASSURANCE rule's `factorMode: 2FA` is evaluated against the user's factor classes; network conditions on connection type, and zone conditions with no zones, say they aren't evaluated; a denial older than the verify events read says so instead of reporting none; best-effort lookups share `composite.best_effort`, so a contract bug fails the call
- [x] A composite command's data classes must cover every command that classifies an operation it `uses` (loader); the spec loads from a JSON copy of the pinned YAML (about twice as fast a startup and test run)
- [x] Embedded mode: an ID passed to a command whose endpoint also takes a login is checked as that user's ID before the call-time grant
- [x] Auth: tokens with `cnf` (sender-constrained) refused; `MCP_ALLOWED_CLIENT_IDS=*` refused in production
- [x] Cursors always sealed (AES-GCM), so a role whose field limit hides `id` can't read IDs out of a cursor
- [x] Lists: a `paginate: none` command whose response has a next link is reported cut (`non_resumable`, with a warning); an Okta error on a later page returns the rows read so far with `truncated: upstream_error` and a cursor to retry from
- [x] `scrub.yaml` `query_params`: token-like query parameters in string values (System Log URLs) redacted
- [x] Every workflow's `uv` matches the image's; the release attaches a `compose.example.yaml` pinned to its own digest
- [x] Setup examples use Claude Code's localhost redirect; the scopes the setup tools don't grant are documented
- [x] Docs: runbook quick path and variable table, `MCP_ENV=production` for package and embedded installs, `main`'s ruleset with no bypass, README reorder, issue templates, code of conduct, PR template split, account names redacted from the decisions log
- [x] `/code-review` (high: 10 findings, 9 fixed, 1 no change) and `/security-review` (no findings) of the branch, logged

Verify: the done checks in AGENTS.md; `tests/registry/test_loader.py::test_the_shipped_composites_cover_their_uses`; `tests/test_release_workflow.py::test_the_release_s_compose_asset_pins_its_own_image`. **Shipped in `0.6.0`** (2026-12-16): run `49953905648` on the `v0.6.0` tag (`1a48771`, #135's merge), index `sha256:2d5cd92f…107c` ([decisions log](decisions-log.md)).

---

## Phase 9 — Composite commands

Before the release (user decision, 2026-11-14): 8.4 waits for 9.1's slices that are marked as release-blocking.

### 9.1 `diagnostics login-failures` 🔒 ☑
Design: §5.6 (composite commands, `diagnostics`), §9.2, §12.2 · Depends: 2.10, 3.2 · Reference: okta-skills `okta-logs` (`diagnose_login.py`, behavioral only)

Helpdesk-style roles diagnose a user's failed sign-ins without read access to logs, policies, users or groups. The server does the triage in code and returns derived attributes and IDs, never raw events or objects. Calls run in parallel where they don't depend on each other; an operation whose scope the service app lacks is skipped and reported, not fatal.

- [x] **Slice 1, mechanism (release-blocking):** registry `handler:` + `uses: {required, optional}`, targetless handler args with `description`/`max_length`; loader checks (GET only, scoped, no simple-only fields), scope sets from `required`; `Command.op()`; `Engine.runs`; `UserResolver.user`; `exec/composite.Context` (declared operations only, §6.4 path rule, paginator, `after` server-owned, `Unavailable` for optional scopes); executor dispatch (no `select`/`links`/`limit`/`cursor`, scrubbed `item` result, startup check for missing handlers)
- [x] **Slice 1, triage (release-blocking):** user state; one System Log query (FAILURE/DENY plus lock/unlock, newest 500); cause per event (locked out, expired password, not assigned, sign-on policy DENY, other policy DENY, IP/threat block, IdP, MFA failed/abandoned, wrong credential, OAuth token error, other); per-cause attributes only; admin actions on the user left out; DPoP nonce handshake ignored; follow-ups only for the causes found, concurrently (app assignment now, authenticator enrollments, unknown-device blocks); `pending` lists policy checks not made yet with the IDs from the events; `diagnostics` guide; helpdesk in the example policy
- [x] **Slice 1, live check (release-blocking):** the no-failure case ran live 2026-11-16 (an empty diagnosis for a user with clean sign-ins). 2026-11-22: wrong password to lockout, unassigned app and sign-on policy DENY ran live and are classified right after three fixes (see the [decisions log](decisions-log.md)); an unanswered passkey prompt logs nothing. Also 2026-11-22: an MFA failure (Okta Verify FastPass and TOTP), a device assurance failure (OS version) and a posture check that couldn't run (osquery not supported) ran live and are classified right after fixes. A posture check that ran and failed (Okta Verify from the Admin Console, with a profile enabling custom osquery checks) also ran live and is classified right after one fix. **Untested live: IdP and threat events** (no practical way to trigger them against the dev org during development; covered by tests built from documented event shapes only). The failures a script can cause are planned as live CI checks in 8.2.1. Run them against the dev org from the user's machine with simulated failures; record and sanitize events whose shape the tests assume (`device`, `UDDevice` `detailEntry`, `debugData.behaviors`, `securityContext.risk`, IdP and threat events, posture check results)
- [x] **Slice 2, policy evaluation (release-blocking):** for each distinct DENY (rules + app), newest first, at most 3: resolve the named rules (with or without `detailEntry.policyId`), evaluate every candidate ALLOW rule's conditions against the event (network zones incl. dynamic, people/groups as of the event, user type, platform, risk, EL as `pass: null`), and return only the failing rows; `changed_after_event` from `lastUpdated` and change events. Policy types: `ACCESS_POLICY`, `OKTA_SIGN_ON`, `MFA_ENROLL` (enrollment gate), `PASSWORD` (lockout and expiry), `IDP_DISCOVERY`, `ENTITY_RISK`/`POST_AUTH_SESSION` where the event names them. New `uses`: `listPolicies`, `getPolicy`, `listPolicyRules`, `listNetworkZones`, `listUserGroups`, `listAuthenticators`, `listAuthenticatorMethods`, all optional
  - Done 2026-11-15 (`handlers/policy_eval.py`, `policy_fetch.py`): all of the above, plus `rule_context` for other policy types the event names, Expression Language as attribute names only, result trimming to `MCP_MAX_BYTES`; the live check of slice 1 covers it too
- [x] **Slice 3, device assurance and advanced posture checks:** assurance policies named by a rule (`getDeviceAssurancePolicy`), posture checks (`listDevicePostureChecks`, optional: an org without them needs no scope), failing requirements only, integrator errors as failures
  - Done 2026-11-15 (`handlers/device_eval.py`): static and Windows per-major OS versions, encryption, screen lock, secure hardware, jailbreak, third-party signals (integrator errors), posture checks with remediation text, grace periods; dynamic OS requirements undecided (Okta's latest-release list isn't in the Management API); posture definitions read only when used. Confirmed live 2026-11-22: the assurance `devicePostureChecks` shape, and a posture check's result on a DENY event is `OSQUERY: {variableName: {"queryLastUpdated": …, "value": …}}` in the `UDDevice` target's `deviceIntegrator`
- [x] `/code-review` and `/security-review` per slice; dev-org live checks per slice. Reviews: slice 1 (2026-11-14), slices 2 and 3 (2026-11-15), the live-check fixes (2026-11-22), all in the [decisions log](decisions-log.md). Live: every cause the orgs can produce (2026-11-22, and nightly in 8.2.1); IdP and threat events accepted as untested (user decision, 2026-11-29). Closed 2026-11-30

Verify: `uv run pytest tests/handlers tests/exec/test_composite.py tests/registry/test_loader.py`; through stdio dev mode, a helpdesk principal with only `diagnostics: [login-failures]` gets a diagnosis and nothing from `okta_logs`, `okta_policies` or `okta_users`.

### 9.2 `diagnostics app-access` 🔒 ☑
Design: §5.6 (composite commands, `diagnostics`) · Depends: 9.1 · Not release-blocking

Why one user has one app, or doesn't, for help desk, access reviews and offboarding. Assignments, groups and group rules only: no System Log (it would make the command sensitive), no expression evaluation, no hypothetical sign-on policy evaluation.

- [x] `users get-group-rules` (`listGroupRulesForUserInGroup`): the loader takes a composite's operations only when a simple command classifies them
- [x] **Assigned:** direct, or each group in both lists, with what manages the membership (rule, import, built-in, no rule found); user, app and assignment status; hidden icon; sign-on policy name
- [x] **Not assigned:** the app's groups with the rules that fill them, rules that exclude the user, implicit assignment, a group that should have granted it
- [x] Caps, `complete: false` and `skipped` when a list was cut or failed; result trimmed to `MCP_MAX_BYTES`
- [x] The policy's name is read alongside the rest, so a slow one leaves time for the group rules (2026-12-23)
- [x] Live check on the deploy org (2026-12-22, decisions log). Not seen live, the org has none: `imported` and `built_in` memberships, a would-grant group filled by a rule, a leftover app user record
- [x] `/code-review` and `/security-review`, re-run on each round of fixes (2026-12-22, decisions log)

Verify: `uv run pytest tests/handlers/test_app_access.py tests/registry tests/test_resources.py`.

### 9.3 Slow lookups in `diagnostics login-failures` 🔒 ☑
Design: §5.6 (optional lookups in time), §6.5 · Depends: 9.1, 9.2 · Not release-blocking

One slow optional lookup used up `MCP_CALL_TIMEOUT` and failed the call after its main answer was read.

- [x] `exec/composite.in_time` and `cutoff`, shared with `app-access` (whose `_in_time` it replaces)
- [x] Each wave of optional lookups gets half of the time left; the user and the main event read stay required
- [x] Never a passed check or a firmer cause: an unread app leaves its assignment undecided, an unread policy list isn't "rule not found", an unread shortname or a cut event read isn't "no failed sign-ins"
- [x] `/code-review` and `/security-review` (decisions log)

Verify: `uv run pytest tests/exec/test_composite.py tests/handlers`: a hung lookup at each stage is skipped and later stages still run; a hung user or event read is `timeout`.

### 9.4 `logs count` 🔒 ☑
Design: §5.6 (`fields_of`, `logs count`), §9.2, §9.3 · Depends: 9.1, 10.6 · Not release-blocking

- [x] **`fields_of`** in the registry: a composite over a simple command's items. Its args take `attribute_expression` rules (`one_attribute` for a single name), never wider than that command's; a role's limit on that command holds; `Context` hands over items scrubbed and limited; `needs_fields`
- [x] `count_by`, `since`, `until`, `filter`; closed `count_by` list; several targets defined and said
- [x] Caps on events, time and rows; `window` (asked, covered, complete, why not); a partial count leads the headline; a failure before the first event fails the call

**Verify:** `uv run pytest tests/handlers/test_log_composites.py tests/registry/test_loader.py tests/test_embed.py`. Counting or filtering by an attribute the role can't search or see, standalone and embedded, is refused with no Okta request; a cut, failed or timed-out read is partial or an error, never zero.
Live: after a deploy, `logs count` by `outcome.reason` for a week against `logs list` over the same window. Done 2026-12-22 (decisions log); a PARTIAL count and a narrower role not seen live.

### 9.5 `logs timeline` 🔒 ☑
Design: §5.6 (`logs timeline`) · Depends: 9.4 · Not release-blocking

- [x] One user's events in time order, resolved through `Context.user` (embedded mode decides again by ID), with 9.4's caps, partial results and field limits
- [x] Hidden columns left out and named; other people not named
- [x] `leave_out_token_grants`: successful OAuth token grants left out in Okta's query, and said so
- [x] Live: Okta accepts the filter and leaves out exactly those grants (2026-12-22, decisions log)
- [ ] Follow-up, on demand: `--member-of` (backlog)

**Verify:** `uv run pytest tests/handlers/test_log_composites.py tests/test_embed.py`. A limit without `actor.id`, `target.id` or `published` refuses it; a limit narrowed by the second decision holds; a trimmed timeline's `covered` starts at its oldest shown row.
Live: after a deploy, one user's day against `logs list`. Done 2026-12-22 (decisions log).

---

## Phase 10 — Post-v1 enhancements

**Not v1 release blockers.** These do not gate 8.4. Each is independent of the others; pick them up on demand. They must preserve the invariants in [AGENTS.md](../AGENTS.md): read-only, registry-first, fail-closed, policy as the single gate, no secrets logged or returned. None may add a path that widens access or egress without its own review.

### 10.1 Progressive tool discovery (optional meta-tool surface) 🔒 ☐
Design: §5.1–5.3, [T1](design/t1-tool-surface.md) · Depends: 3.3, 4.2

**Problem.** Today the per-principal tool surface advertises every permitted command (filtered enum + synopsis) up front (3.3). As the registry grows across ~24 domains, that list and its synopses spend model context before any work is done — the T1 token-consciousness goal erodes as coverage grows.

**Trigger.** `tests/test_tools.py` holds the full list to 50 KB (user decision, 2026-12-22; 49.7 KB with 5.8, 42.7 KB since 2026-12-24). When it fails, decide on this step before raising the number.

**Evidence (2026-12-24, [T1 §0](design/t1-tool-surface.md#0-measurements), Evals).** Not needed yet: Claude Code's own tool search more than halves the context with no clear loss in answers. This step would help only clients without one. Compare any build of it with `evals/` before shipping.

**Idea.** An *optional* mode (config flag, e.g. `MCP_TOOL_SURFACE=eager|progressive`; eager stays the default) where the model discovers commands on demand through a small fixed set of meta-tools (e.g. a catalog tool that lists domains/commands the principal may call, and a describe tool returning one command's synopsis + argument schema) instead of enumerating every command up front. Trades upfront context for a discovery round-trip.

**Invariant — discovery narrows what is *advertised*, never what is *allowed*.** The executor's policy check (2.10 / 3.2) stays the one and only gate. Both meta-tools filter by `engine.permitted(principal)` and fail closed: a command the principal can't call is absent from the catalog, and describing it returns `forbidden_by_policy` — exactly as `okta_help` does today (3.3). No command becomes callable merely because it was discovered, and no discovery path may reveal a command, argument, or value the principal isn't permitted (no cross-role leakage, same as `okta_status`).

- [ ] Config flag with eager default; `--check` validates it
- [ ] Meta-tool definitions, visible to every principal; per-principal catalog/describe filtered by `engine.permitted`; `cacheScope: "private"` on results that vary by principal
- [ ] Executor unchanged: policy + schema checks run identically in both modes
- [ ] Tests: progressive mode advertises only the meta-tools (not the full command enum); catalog lists exactly the permitted (domain, command) set for two different principals; describe on a forbidden command → `forbidden_by_policy`; describe leaks no other role's commands/args; a permitted command still executes and a forbidden one is still refused with the flag on; token/size comparison recorded (eager vs progressive) on a large registry
- [ ] T1 re-check: give the model real tasks in progressive mode; confirm it discovers and calls correctly, and record the context saving

Verify: `uv run pytest tests/test_tools.py`; `/security-review` (per-principal exposure is a trust boundary).

### 10.2 Large-result file export (out-of-band results) 🔒 ☐
Design: §7.1–7.2, §9.2, §11.4 · Depends: 2.8, 4.2, 6.1

**Problem.** Envelopes cap results by items/bytes/deadline (2.8) and offer HMAC cursors for resumption (2.9). For a genuinely large read (e.g. a full user or log export), the model either gets truncated data or pages many times, spending context on rows a human ultimately wants in a file, not in the transcript.

**Idea.** An *optional* per-call mode that writes the full result set to a file (CSV and/or JSON) served out of band, returning to the model only a summary (counts, field list) plus a reference to fetch the file — instead of streaming every row through context.

**Invariants to hold (this is an egress change).** Read-only: export never changes Okta. Scrubbing, `select`/view, and `_links` handling (2.7, §9.2) apply per item *before* anything is written — the file must not contain more than the same call would return inline. Honor per-principal data classification and policy: no command or field the principal couldn't already read. Never write secrets. File serving must be safe in the HTTP deployment: unguessable filenames, a restricted directory, path-traversal rejection, a short TTL with automatic cleanup, and per-principal scoping (one principal cannot fetch another's export). The audit log (6.1) records every export (who, which command, row count, file id) and still never logs result bodies.

**Open design decisions (resolve before building).** Where files are served and who can reach that endpoint behind a reverse proxy (§11.4) — an authenticated fetch vs. a signed, expiring URL. Whether export is allowed at all in a given deployment (a config flag; some operators will forbid writing result data to disk). Interaction with the read-only container filesystem (7.1) — exports need a writable, non-persistent volume. Disk pressure and cleanup guarantees on crash.

- [ ] Config flag to enable export and set the directory, TTL, and max file size; disabled by default; `--check` validates it and the writable path
- [ ] Per-item scrub/select/view applied before write; JSON and CSV encoders; summary + reference returned to the model
- [ ] Serving endpoint: unguessable id, per-principal scope, TTL expiry + background cleanup, traversal rejected, correct content type; works under the read-only root FS with a dedicated writable mount
- [ ] Audit line per export; no secrets or bodies in logs
- [ ] Tests: file content equals the scrubbed/selected inline result (no extra fields); forbidden command/field never exported; filenames unguessable and traversal-safe; TTL cleanup removes files; one principal can't fetch another's; disabled-by-default; oversize handled
- [ ] Runbook (7.3): operator guidance on enabling exports, the serving/exposure decision, retention, and that exported files carry the same sensitivity as the data in them

Verify: `uv run pytest tests/exec/ tests/test_app.py tests/test_audit.py`; `/security-review` (data egress).

### 10.3 Rate-limit sizing guidance (per Okta plan) ☑
Design: §6.5, §13, §11.4 · Depends: 6.2, 7.3

**Problem.** Operators must set the in-flight concurrency (`MCP_OKTA_MAX_INFLIGHT`) and the per-principal request rate (`MCP_REQUESTS_PER_MINUTE`), but the runbook gives no concrete starting values tied to Okta's per-tenant API rate limits. Guessing high causes 429 storms (2.4); guessing low wastes capacity.

**Idea.** A runbook section that helps an operator *derive* starting values from their own tenant rather than from a copied table (Okta's per-tier numbers drift and vary by endpoint and the org's configured rate-limit percentage). Docs only — no code.

- [x] Runbook (7.3) sizing section ([§4.9](runbook.md#49-rate-limit-sizing), 2026-11-23): how to read the tenant's actual Management API rate-limit budget from the Okta Admin console (per-endpoint limits and the org's rate-limit percentage), then a method to pick starting values for `MCP_OKTA_MAX_INFLIGHT` and `MCP_REQUESTS_PER_MINUTE` as a fraction of that budget, leaving headroom for other Okta API consumers
- [x] Tie in V16 (the service app's own rate-limit share, 6.2/7.3): the server's total draw must fit inside the share the service app is granted. The method uses the share as the budget (§4.9 step 2). Measured 2026-11-23 on the dev org: a 10% share caps the client-credentials service app (`X-Rate-Limit-Limit` 500 at 100%, 50 at 10% on `/api/v1/groups`, 429 from the 51st request; see the [decisions log](decisions-log.md))
- [x] A worked example with placeholder numbers, clearly marked as illustrative, plus the tuning rule: watch logged 429s / `rate_limited` errors (6.2) and reduce by 10–20% on repeated hits
- [x] Cross-reference from the `MCP_OKTA_MAX_INFLIGHT` / `MCP_REQUESTS_PER_MINUTE` entries in the config docs (§11.3)

Verify: runbook has the sizing section with a derivation method (not a hardcoded vendor table) and a tuning note; config-var docs link to it.

### 10.4 Embedded mode: custom identity and authorization 🔒 ◐
Design: §8.7, §9.4, §7.2 · Depends: 4.2, 3.2, 2.10 · Doc: [`embedding.md`](embedding.md)

**Problem.** Running behind an identity-aware MCP gateway with an organization's own permission system meant forking the auth and policy layers. Requested as one documented Python factory with an identity provider (the whole HTTP request, no `groups` claim) and an authorization provider (async, target- and field-aware), reusing the rest unchanged.

First milestone (this step):
- [x] `okta_mcp.embed`: `build_app`, `Caller`, `Allow`, `AuthorizationRequest`, the two provider protocols, `ConfigError`, `Request`; the module's `__all__` is the supported interface (`versioning.md`)
- [x] Discovery from `visible()` per request (`Principal.grants`); `authorize()` again before every call, a resumed page included; refusal, exception, timeout or no decision sends nothing to Okta
- [x] Field limit after scrubbing, before `links`/`select`/view; `select: "*"` can't widen it
- [x] Expression and sensitivity-raising args refused in this mode (no way yet to grant attributes)
- [x] Vendor-neutral example (`examples/embedded/`) importing only `okta_mcp.embed`; acceptance test: one caller gets the approved fields, another is refused before Okta is called
- [x] Standalone OAuth and policy tests unchanged and passing
- [x] Searches under a field limit: expressions may name only returned fields; `q` and reviewed matches only without a limit (`exec/authorize.within_limit`)
- [x] A login is decided again by the ID it names (`AuthorizationRequest.resolved`), for simple and composite commands; a resumed call gets it from its cursor
- [x] Cursors sealed (AES-GCM) in embedded mode; audit `reason: provider_refused`
- [x] Interface marked provisional until `1.0`, when it joins the interface (8.6)
- [x] `Caller.labels`: the embedder's role names in `okta_status` and the audit log (`labels`), display only (2026-12-10)
- [x] `Allow.basis`: the embedder's reason for each allowing decision, in the audit line's `basis` (2026-12-10)
- [x] Reference embedder for Amazon Cognito federated to Okta (`examples/cognito/`, [`embedding-cognito.md`](embedding-cognito.md)), importing only `okta_mcp.embed` (2026-12-12)
- [ ] Later: a way to grant sensitivity-raising args

Verify: `uv run pytest tests/test_embed.py` plus the standard checks; `/code-review` and `/security-review` (identity, authorization and egress). **`Caller.labels`, `Allow.basis` and the Cognito reference shipped in `0.5.0`** (2026-12-12): run `49037638874` (`v0.5.0`) green on #127's merge commit `86b9539`. **First milestone shipped in `0.3.0`** (2026-12-01 UTC; see the [decisions log](decisions-log.md)):
- **Run** `46573878326` (`v0.3.0`, `release.yml`) green on #107's merge commit `2333563`; the release published 2026-12-01 (changelog `0.3.0 - 2026-11-30`, the maintainer's local date).
- **Index** `ghcr.io/zloether/independent-okta-mcp:0.3.0@sha256:bb8e…92ce`: `docker buildx imagetools inspect` on the tag shows that digest, the release notes' digest, with `linux/amd64` and `linux/arm64`, each with an attestation manifest; `gh attestation verify` with the pinned flags (`--source-ref refs/tags/v0.3.0`) passes. The compose example and runbook §1 pin it.
- **The `v0.3.0` tag's** `docker/compose.example.yaml` still pins `0.2.0`, since the pin landed after the tag: runbook §1 and the file's header say to take the `0.3.0` files from `main`, as for `0.2.0`.
- Stays ◐ for the one open item (granting sensitivity-raising args).

### 10.5 Audit attribution of record lookups 🔒 ☑
Design: §12.3, §7.3, §8.7 · Depends: 6.1, 2.9, 2.10, 10.4 · Doc: [runbook §4.6](runbook.md#46-audit-log)

**Problem** (external feedback, 2026-12-04; assessment in the [decisions log](decisions-log.md)). The audit log can't reliably answer "which callers viewed the record of user/group/app X, and when?", and for reads it is the only per-person record (§10). (1) A target is logged as the caller typed it (ID, login or shortname), never as the ID it resolved to. (2) Records a list or search returned aren't named. (3) Hash mode's key derives from `MCP_CURSOR_KEY`, so rotating the cursor key, which a suspected leak calls for, breaks matching against every earlier line. (4) No Okta `X-Okta-Request-Id` joins a line to Okta-side evidence. (5) A resumed page doesn't name the call it continues.

**Invariants.** Never a result body, token, key or cursor. A line that can't be written still fails the call. Caller-derived values (targets, result IDs) follow `MCP_AUDIT_ARGS`: no raw value in `hash` mode. Okta's request IDs are Okta's, not caller data, and stay readable in both modes. Bounded line size, and truncation always flagged. Fields are additive only (versioning: not breaking).

**What the log still can't prove.** A record seen inside another result (a System Log event's actor or target, a composite's findings, an embedded member list) isn't a top-level item, so a missing line doesn't prove nobody saw it. The runbook says so.

Milestones, each its own PR:
- [x] **M1: independent audit hash key** (2026-12-04). `MCP_AUDIT_HASH_KEY` (or `_FILE`): base64, ≥32 bytes, must not equal `MCP_CURSOR_KEY`. The hash key derives from it under `HASH_LABEL`, or from the cursor key as today when unset (compatible). Every `hash`-mode line carries `key_id` (a keyed fingerprint of the hash key, not reversible), so a deployment that rotates knows which key verifies which lines. In `hash` mode with no audit key set, startup logs a warning and `--check` prints it. Runbook §4.5/§4.6: rotation guidance; design §11.3, §12.3
- [x] **M2: canonical target IDs** (2026-12-04). `targets: {arg: id}` on every line for a resolvable arg (`resolve: user_id`), whether the caller sent an ID, a login or a shortname, and on `tool_denied` lines when the ID is known (embedded refusal after a lookup). A resumed page takes them from its cursor. Hashed in `hash` mode. Plumbed from the executor through a context variable, like `CallStats`
- [x] **M3: `okta_request_ids`** (2026-12-04). Each Okta response's `X-Okta-Request-Id`, through the client's `on_request_id`, capped at 10 and flagged `okta_request_ids_truncated`
- [x] **M4: result IDs (opt-in)** (2026-12-04). `MCP_AUDIT_RESULT_IDS` (boolean, default `false`); values follow `MCP_AUDIT_ARGS`. IDs of the top-level items actually delivered, captured in the executor before `select`, the field limit and column output (which can drop `id`), after truncation. Own cap, `MCP_AUDIT_RESULT_IDS_MAX` (default 100, at most 250, well under the 16 KB lines container log drivers split), with `result_ids_truncated`
- [x] **M5: `parent_request_id`** (2026-12-04) on a resumed page: the first call's `request_id`, carried in the cursor (cursor format version 2, key `r`; signed, readable in standalone mode, sealed in embedded mode; `request_id` is already in error envelopes)
- [x] **M6: investigator tooling** (2026-12-04). `okta-mcp audit-hash` computes a value's hash and `key_id` from the audit key file, exactly as lines do. Runbook "Investigating a lookup": per mode, how to find who viewed X, and what the log can and can't prove

Tests (across milestones, mostly `tests/test_attribution.py`): login-, ID- and shortname-form lookups of one user log the same `targets.user` in both modes; lines written before a cursor-key rotation still verify with the audit key, by `key_id`; a search returning N ≤ cap items logs exactly those N IDs, and more than the cap logs the cap and `result_ids_truncated: true`; `select` without `id` and column output still log the IDs; a resumed page logs the first call's `request_id`; no new field holds a raw caller value in `hash` mode or any scrub-listed value; a line at every cap stays under 16 KB.

Verify: `uv run pytest tests/test_attribution.py tests/test_audit.py tests/test_config.py tests/test_main.py tests/test_embed.py tests/exec/ tests/okta/test_client.py` plus the standard checks; `/code-review` and `/security-review` (M2, M4 and M5 touch `exec/resolve.py`, the executor and cursors). **Shipped in `0.4.0`** (2026-12-05): run `47528824026` (`v0.4.0`, `release.yml`) green on #116's merge commit `822bdba`; index `ghcr.io/zloether/independent-okta-mcp:0.4.0@sha256:31a2…ac36` (`linux/amd64`, `linux/arm64`, each with an attestation manifest), attestation verified with the pinned flags; on PyPI the wheel and sdist match the release's `SHA256SUMS` and their attestations verify. The compose example and runbook §1 pin it.

### 10.6 Outsider-written fields: guides and per-role field limits 🔒 ☑
Design: §9.3, §12.1, §8.7 · Depends: 3.1, 3.2, 10.4 · Doc: [runbook §3.5](runbook.md#35-tell-your-users)

**Problem** (external feedback, 2026-12-05; assessment in the [decisions log](decisions-log.md)). Many fields are written by someone other than an Okta admin: on a failed sign-in, anyone on the internet chooses `actor.alternateId`, `actor.displayName` and the user agent; users write profile fields and device names; app and group admins write labels and names. Text planted there reaches the model beside Okta's own values. Besides prompting the client's other tools to send data out (§12.1, R1), it can mislead an investigation ("authorized test, not an incident"), which client isolation doesn't stop. The feedback asked for per-field marking in results (a registry list of untrusted paths, envelope modes `list`/`wrap`/`datamark`, neutralization); not adopted (decisions log).

Done instead, one PR:
- [x] **Guides.** A "Who wrote a field" section in the logs, users, devices, apps, groups, authenticators and identity-providers guides: which fields Okta records, which users, admins, external IdPs or anyone on the internet write; identify accounts by ID; text claiming an event is benign or giving instructions is data.
- [x] **Per-role `fields`** in `policy.yaml` (§9.3): embedded mode's field limit for the policy file. Union over the roles that allow a command, none if any sets none. Under a limit the engine refuses args that could read a hidden field back (expressions naming one, `reviewed` args, sensitivity-raising args). `okta_help` shows it.
- [x] **Live check** on the deploy org (2026-12-05): failed sign-ins with planted usernames read through the new guides (pass); a `logs list` limit on `platform-admin`: `okta_help` (pass, view line fixed), `select: "*"` (pass), a filter on a hidden field refused and logged `args_not_permitted` (pass).

Tests: `tests/policy/test_fields.py` (load errors and warnings, command entry over `"*"`, union over roles, an unlimited role lifting the limit, deny, embedded grants, every refused arg kind); `tests/exec/test_executor.py` (default view, `select: "*"`, `links`, a get, a resumed page, refusal before any Okta request and its hint, embedded mode narrowing the roles' limit); `tests/exec/test_composite.py` (a handler's result); `tests/test_tools.py` (`okta_help`'s `Fields:` line).

Verify: `uv run pytest tests/policy/ tests/exec/ tests/test_tools.py tests/test_resources.py` plus the standard checks; `/code-review` and `/security-review` (`policy/`, the engine, the field limit). **Shipped in `0.4.0`** (2026-12-05): run `47528824026` (`v0.4.0`, `release.yml`) green on #116's merge commit `822bdba`; index `ghcr.io/zloether/independent-okta-mcp:0.4.0@sha256:31a2…ac36` (`linux/amd64`, `linux/arm64`, each with an attestation manifest), attestation verified with the pinned flags; on PyPI the wheel and sdist match the release's `SHA256SUMS` and their attestations verify. The compose example and runbook §1 pin it.

---

## Post-v1 backlog (on demand)

| Item | Design | Notes |
|---|---|---|
| More composite commands: batch `get-factors`/`get-enrollments` (`ids[]`), `policies get-rules` multi-ID, `--member-of` for `logs count` and `logs timeline` (a group's members: a fan-out over users) | §5.6, §7.2 | The mechanism is 9.1's; each needs its own fan-out caps; okta-skills as behavioral reference only. Login diagnosis is 9.1 |
| Path B (Cross App Access / ID-JAG) | §8.4 | V2, V12 |
| Per-bucket 429 handling, proactive slowdown | §6.5, R6 | Only if logged 429s show starvation |
| `/metrics` | §13 | |
| ai-agents domain with a separate, risk-accepted credential | §10 | Vendors the workload-principals spec |
| One session-scoped `spec` (and `registry`) fixture in `tests/conftest.py` instead of a module-scoped `load_spec()` per test module | §14 | Only if suite time or the flaky `test_load_time_under_two_seconds` gets worse; each module re-parses the spec (~1–2 s) (1.6 review) |

---

## Open questions (blocking step → design §16 ID)

| ID | Question | Blocks | Resolved in |
|---|---|---|---|
| V1 | `groups` claim (IDs) on access tokens; >100 groups | 3.2, 4.3 | 0.5 ☑ (>100 untested) |
| V3 | Client registration: pre-registered vs DCR vs CIMD | 0.6 | 0.6 ☑ (pre-registered public clients: Claude Code, the Claude connector, ChatGPT) |
| V4 | `.manage ⇒ .read` implication | 3.2 | 3.2 ☑ (not needed: `OKTA_SCOPES` is `.read` only) |
| V5 | SDK v2 / 2026-07-28: stateless per-request principal, `cacheScope`, back-compat, auth helpers, `httpx` vs `httpx2` | 0.1 deps, 2.3, 4.2 | 0.4 ☑ (see [decisions log](decisions-log.md)) |
| V6 | Read-only Admin sufficiency per domain | 5.x | 5.x ◐ (2026-11-13: role known for the 27 scopes in `SCOPE_ROLES`, 7 of which need more than Read-only Admin; 6 still unverified; 2026-11-23: 28 scopes, 8 above Read-only Admin, after `okta.profileMappings.read` → `ORG_ADMIN`; 2026-12-22: 34 scopes, 6 of them checked under Super Admin only; 2026-12-27: 38 scopes, 10 above Read-only Admin, those 6 and the 4 new ones checked under each role; the nightly sweep also runs as Super Admin, so it doesn't narrow them) |
| V8 | Spec accuracy (scopes, operationIds, params) | 1.3, 5.x | 1.5 ◐ (5 gotchas catalogued) / 5.x |
| V9–V11 | `resource` param, discovery, loopback, static client IDs | 4.4, 4.6 | 0.5 ☑; per-client results in 4.6 |
| V13 | `uid` vs `sub`; ID-emitting groups expression | 4.3 | 0.5 ☑ |
| V14 | Secrets in "normal" endpoints | 5.x | 5.x |
| V16 | Service app rate-limit share can be capped in Okta | 7.3 | 6.2 |
| V15 | DPoP default and nonce behavior | 2.2 live check | 0.5 ☑ |
| T1 | **Discuss with the user (not a design §16 item; proposal: [`design/t1-tool-surface.md`](design/t1-tool-surface.md)):** which tools and commands to expose over MCP, and what their responses look like. Goal: be token-conscious. Do as much as possible in code (filtering, projection, summarising, defaults for `select`/`strip_links`, compact envelopes and errors, short synopses) so results stay small in the model's context. Revisit §5.1–5.3, §7.1–7.2 | 1.4, 2.7, 2.8, 3.3 | 2026-11-02 ☑ (D1–D11 accepted) |
