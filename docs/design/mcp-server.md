# independent-okta-mcp — Design

Status: **r5**: r4 with the changes in §0.0, checked against what ships (plan 8.3, pre-release) · r5: 2026-11-23 · r4: 2026-10-23 · Owner: zloether

A self-hosted, read-only [MCP](https://modelcontextprotocol.io) server that exposes the Okta Management API's read surface to MCP clients, with OAuth-based user authentication and Okta-group-driven authorization of which tools each user may call.

> **Revision 5** is r4 with the changes built since (§0.0); `tests/test_docs_drift.py` keeps the parts a test can compare (configuration, log events, tools, file tree, trust boundaries) in step with the code. **Revision 4** applied an independent review of r3: a path-injection fix, a consistent groups-claim model, a retarget to the current MCP revision and SDK, DPoP by default, and scope cuts for a single-engineer v1 (§0.1). r1/r2 were written inside the `okta-skills` repo as a wrapper around its CLI scripts; since r3 this repo is **independent** and uses `okta-skills` only as a **reference** (§3). Claims about Okta or MCP behavior not yet confirmed against current documentation or a live org are marked **[unverified]** and tracked in §16.

---

## 0. Change log

### 0.0 Changes in r5 since r4 (design review, 2026-11-10, and later steps)

| r4 position | Now | Reason |
|---|---|---|
| Composite handlers after v1 (§5.6) | The handler mechanism and `diagnostics login-failures` land before v1.0 (plan 9.1); new `diagnostics` domain | User decision, 2026-11-14: helpdesk needs login diagnosis without read access to logs, policies and users |
| A path value only had to stay inside its segment (§6.4) | A value equal to a literal segment the spec has in the parameter's place is also **rejected** (§6.4 item 5) | `rules` as a group ID is `/api/v1/groups/rules` (`listGroupRules`); `export` as an app ID is the apps CSV export. 74 of the spec's 319 GET operations have such a sibling, and 319 of 328 path parameters have no spec `pattern` |
| "Restrict who can create or rename `mcp-okta-*` groups" (§8.2) | The control that matters is **membership** of the role groups (§8.2, §12.1, R7) | Policy matches group IDs, so a new or renamed group grants nothing; adding yourself to an existing role group grants the role |
| Client apps' sign-in strength not mentioned | Client apps need an authentication policy with MFA (§8.2, Appendix C) | A password-only sign-in would be the only factor in front of an org-wide read |
| Service app shares the org's Okta rate limits unbounded | Cap the service app's share of each rate limit in Okta (§10, V16) | MCP use must not starve provisioning and sign-in integrations |
| Global in-flight cap only (§6.5) | A per-principal share of the in-flight slots is planned with the limiter (plan 6.2) | A few slow calls (System Log) from one user can hold all 10 slots well inside the request limit |
| Policy file had `groups_claim` and `unknown_group_behavior` (§9.3) | Both **removed**; a file that has them fails to load (step 3.1) | The claim name was set twice (`MCP_GROUPS_CLAIM`, §11.3), and a mismatch would mean zero roles for everyone or, worse, roles read from a different claim; config owns it. `unknown_group_behavior` had one value, `ignore`, which is what default deny already does |
| Command "patterns" unspecified (§9.1) | A pattern is a command name or `"*"`; no partial globs. Under domain `"*"` only `["*"]` (§9.3) | `get-*` would grant commands by how they are named, and `"*": [get]` a different command per domain |
| Cursor held `page.rel`, a relative path and query, checked against the template on resume (§7.3) | Compact cursor ([T1](t1-tool-surface.md) D10, step 2.9): short keys, 128-bit args hash and tag, and the page's **query string only**; the path is always the template expanded with the cursor's path params | A cursor is echoed by the model as output tokens (516 → 285 characters for the §7.3 example), and a cursor that can't hold a path needs no path check |
| Wildcard-vs-sensitive rule covered commands only (§9.2) | The same rule covers calls an `arg_rule` raises to sensitive (§9.3) | Otherwise a plain wildcard reaches sensitive data through an argument |
| Free-form `filter`/`search`/`q` each raised the call to sensitive (§6.2, §9.2) | Three treatments (step 3.2). `{reviewed: "<reason>"}` for a filter over a closed set of returned fields: sensitivity unchanged. `{attribute_expression: true}` for `search` over arbitrary profile attributes and for `sortBy`: the engine reads the attributes the expression names; none may be one `scrub.yaml` redacts, and each must be in the role's new `search_attributes` list (§9.3). `raises_sensitivity_to` stays on `expand`, `discloseIdentifiers` and filters that add rows | With the raise on all of them, `users: ["*"]` and `groups: ["*"]` could list but not search, the help-desk role's main use. But profile `search` can match a custom attribute redacted by key name and read it back with `sw`, and redaction holds for every role, so neither a sensitivity raise nor a blanket pass fits: the attributes have to be checked, and which ones a role may use is the operator's call |
| `groups list` with `q` sent `limit` and returned what came back (§6.2, 1.6 review) | New registry field `unpaged_args`: a call that passes one is read as one page, never resumed, and reported cut (`non_resumable`, with a warning) when Okta returns a full page (§7.2, step 2.10) | Okta doesn't page `q`, so a result cut at `page_size` had no next link and no sign of the cut. Not sending `limit` would rely on Okta's undocumented-in-spec query default (300) and still give no signal |
| The resolver used `getUser` on any non-ID value and trusted the answer (§5.6) | The user returned must have **exactly** the login given (case aside); `me` is refused (§5.6, step 2.10). `me` after a `/users/` segment is refused for every path parameter (§6.4 item 5) | Okta's `getUser` also answers a login shortname, and `/api/v1/users/me` is the token's own user (the SSWS owner in dev mode), a path the spec doesn't list |
| `.manage ⇒ .read` implication to be modeled in the capability gate (§9.4, V4) | **No implication.** The gate is a plain subset test (step 3.2) | `OKTA_SCOPES` accepts only `.read` scopes (§10, config), so no held scope could imply another. 2 of the spec's 319 GET operations accept only a `.manage` scope (`getAerialConsent`, `previewPolicyBranchPromotion`); they stay unavailable |
| §9.3 example: only `security-analyst` had `search_attributes`; helpdesk's list was a separate snippet | Helpdesk's list and `platform-admin: search_attributes: ["*"]` are in the example, which is now `docker/policy.example.yaml` (step 5.7) | Without it the admin role, which holds every command, could not search; one block a test can compare against the shipped file |
| Policy deployment was edit, review, restart; a bad file was found only by the restart (§9.3, §11.4) | `okta-mcp --check` loads config and policy against the shipped registry and exits 0 or 2 without serving; run before a policy change and before an upgrade (plan 7.3) | A file that fails to load is an outage; an upgrade's registry can reject a policy the old one accepted |
| An `expand` that embeds a sibling command's data was fine when the data class matched (§9.2) | Not exposed when the sibling is in the same domain: `list-roles` `targets/*`, `policies list`/`get` `rules`, `users list` `classification`, `groups get-members` `group-rules`, `groups list-rules`/`get-rule` `groupIdToGroupNameMap`, `devices list` `user`/`userSummary`, `devices` OS-account `users`, `authorization-servers list-tokens`/`get-token` `scope` (2026-11-15) | The policy grants per command; `select: "*"` returns `_embedded`, so a role refused the sibling read its data anyway |
| Trust boundaries (§12.2): the server's own paths, the release pipeline | Also `scripts/okta-setup.py` and `terraform/okta/` (as `AGENTS.md` already had), `scripts/okta-probe.py`, `.github/workflows/live.yml` and `tests/live/` (plan 8.3, user decision 2026-11-23) | The setup tools run with Super Admin; the probe and the live workflow hold a service key and print into terminals and public run logs |
| Replicas: "safe (stateless)" (§11.4) | A rolling update serves two policies until it ends; a change that removes access replaces every replica at once (plan 7.4, [deployment scenarios C](../deployment-scenarios.md#policy-rollout-across-replicas)) | No hot reload, so each replica keeps the policy it started with |

### 0.1 Changes from r3

| r3 position | r4 position | Reason |
|---|---|---|
| Path values rejected only if exactly `.`/`..`; otherwise percent-encoded | Path values containing `/`, `\`, `%`, `?`, `#`, whitespace or control characters are **rejected**; registry may declare a per-parameter `pattern` (§6.4) | Okta decodes `%2F` and collapses dot-segments server-side, so `x/../../apps` encoded as one segment still reaches `/api/v1/apps` (okta-skills `build_url` documents this) |
| Groups claim emitted names (`Groups.startsWith`) while policy required IDs for sensitive roles | Claim emits **group IDs only**; policy references groups **by ID only** (§8.2, §9.3) | One claim could not satisfy both; sensitive roles would never match |
| MCP revision 2025-11-25; SDK v1 low-level `Server` + `StreamableHTTPSessionManager` | Target **2026-07-28** with 2025-11-25 back-compat; **SDK v2**; per-principal lists set `cacheScope: "private"` (§5.2) **[verify in 0.4]** | Current revision and SDK; per-user lists must not be cached by shared intermediaries |
| DPoP optional via `OKTA_DPOP_KEY_FILE` | DPoP **on by default** with an in-memory ephemeral key; `OKTA_DPOP=false` opts out (§6.5, §10) | API Services apps created in the admin console require DPoP by default (V15); affects every request, not just the token call |
| HTTP dev mode on loopback | Dev mode is **stdio-only**; HTTP always authenticates (§8.6) | Loopback HTTP is one tunnel or proxy away from public, unauthenticated access |
| `okta_ai_agents` domain (24 domains) | **Dropped from v1** (23 domains, 25 tools) | Workload-principals endpoints require Super Admin plus a paid subscription; the spec carries no scopes |
| Empty derived scope set accepted | Empty derived scopes are a **load error** unless `okta_scopes_override` is present (§6.2) | Empty set ⊆ `OKTA_SCOPES` made scope-less operations look always available |
| `users get-factors`/`get-enrollments` composite (v1.1) | Single-user forms are **simple v1** commands; batch (`ids[]`) variants come later (§5.6) | Help-desk's headline use case needs them in v1; each is one endpoint |
| `paginate: link \| body_links \| none` | Adds `link_or_body` and `items_key` (§6.2) | IAM/governance endpoints wrap lists (`{"data": […]}`) and use either link style |
| Resolvers for user, group (name) and app (label) | `user_id` only, exact match; runs **after** the policy check; its scopes join the command's scopes; cursors store resolved path params (§5.6, §7.3) | Group/app name lookups are prefix searches (ambiguous); resolve-before-policy is an existence oracle |
| RFC 8414 metadata shim at the insertion path | Removed; V10 is a client-compatibility check only (§8.3) | The insertion URL is on Okta's origin; MCP clients must support OIDC discovery, which Okta serves |
| 429 wait from local clock | Wait = `x-rate-limit-reset` − response `Date`, capped (§6.5) | Clock skew (okta-skills rule) |
| Startup fails if issuer metadata unreachable | Starts; `/readyz` and requests return 503 until JWKS loads (§11.3) | An Okta blip during restart would crash-loop the container |
| `.dockerignore` allow-list omitted `LICENSE`/`README.md`; editable install, `src/` copied twice | Allow-list fixed; `uv sync --no-editable`; data files ship as package data under `src/okta_mcp/data/` (§4.1, §11.2) | The build would fail; editable installs need the source tree at runtime |
| **Scope cuts** | Deferred past v1: Path B (XAA), per-bucket 429 maps and proactive slowdown, policy hot-reload, multi-`kid` cursor keys, `/metrics`, the per-principal tool-call limiter, the `GroupResolver` interface, composite handlers (on demand). `sensitivity` is derived from `data_classes`, not declared | Single-engineer v1; saves ~5–8 days (§15) |
| Consistency fixes | Effort arithmetic; batch cap 50 everywhere; `anyio` pytest plugin (not `pytest-anyio`); `MCP_ALLOWED_ORIGINS` semantics; cursor resume rules; endpoint-family check defined by `operationId`; V3/V8 tracked in the plan | Review findings |

### 0.2 Changes from r2 (r3)

| r2 position | r3 position | Reason |
|---|---|---|
| Wrap `skills/*/scripts/*.py` via a capture seam in `shared/cli.py`; parity is structural | **Native implementation**: a declarative, spec-driven command registry plus a small async Okta client (§6) | Repo independence. Also removes the argparse attack surface (§6.4) |
| Appendix D: edits to `okta-skills` `shared/cli.py`, `shared/okta_client.py` | Removed. Nothing outside this repo is modified | Independence |
| Manifest generated from argparse parsers; parser⇄manifest drift test | The registry *is* the manifest; CI checks it against a **pinned Okta OpenAPI spec** vendored in this repo (§6.2) | No parsers to generate from; the spec is the upstream contract |
| Scopes derived by AST analysis of URL templates | Scopes read from each operation's `security.oauth2` list in the spec, by `operationId` | The spec already carries per-operation scopes |
| Synchronous `requests` + thread pool + `parallel_map` | **Async** (`httpx` + `anyio`): deadlines are real cancellation; fan-out via task groups (§6.5) | Removes abandoned threads, contextvar loss, `requests.Session` thread-safety issues |
| Page budget injected into `okta_client._paginate` via contextvar | Paginator is ours: an async generator consumed lazily by the envelope builder (§7) | Byte budget measured post-`select`; cursor agrees with items dropped by the byte cap |
| Cursor stores an absolute Okta page URL, validated for origin/path | Cursor stores only relative pagination state and re-derives the URL from the registry template (§7.3) | SSRF eliminated by construction |
| `--ids-file` mapped to an `ids` array | Batch commands take typed `ids: string[]` arrays; no file arguments exist | No filesystem-reading code path |
| Option-injection defence (argv) | Not applicable; replaced by path-parameter injection controls (§6.4) | Native URL building introduces a different injection class |
| Counted 24 scripts / 233 commands; missed `okta-logs/diagnose_login.py` | Coverage tracked against the spec's GET operations, using the okta-skills catalogue as a checklist (§5.6) | The r2 count was wrong (25 `run()`-based scripts) |
| PRM only at the root URL | Also at the path-specific URL; `WWW-Authenticate` points there (§8.1) | RFC 9728 path insertion |
| Packaging worked around `okta-skills`' missing `[project]` table and gitignored `uv.lock` | Own `pyproject.toml` with `[project]` and a committed `uv.lock` (§11.1) | Independence |
| No LICENSE, CI, or agent instructions | M0 deliverables: `AGENTS.md` (with trust boundaries; `CLAUDE.md` imports it), CI workflow; `LICENSE` committed at bootstrap (§15) | Repo bootstrap |

---

## 1. Summary

| Topic | Decision |
|---|---|
| Functional scope | Read-only coverage of the Okta Management API GET surface that admins use, grouped into **26 domains** (taxonomy borrowed from okta-skills, minus ai-agents) plus `diagnostics` for composite commands (**27**). v1 ships all single-endpoint commands and one composite, `diagnostics login-failures`; other composites (log analysis, batch fan-out) are added after v1 on demand (§5.6). |
| Source of truth | A **declarative command registry** in this repo, validated against a **pinned Okta OpenAPI spec** vendored in this repo. |
| Tool surface | **One MCP tool per domain** (27) with a `command` enum, plus `okta_help` and `okta_status` (29 total). Per-user filtering rewrites the enum so users only see commands they may call. |
| Runtime | Python ≥3.12, fully async (`anyio`, `httpx2`), official MCP Python SDK v2. |
| Transport | Streamable HTTP, **stateless**, behind a TLS-terminating reverse proxy. stdio for local development only. |
| User authentication | MCP server is an OAuth 2.1 **resource server only**. Okta (dedicated custom authorization server) is the AS. v1 entry path: browser auth-code + PKCE. Okta Cross App Access / ID-JAG is future work (§8.4). |
| Authorization | Access-token `groups` claim (group IDs) → **roles** in a version-controlled YAML policy → allow/deny of domains/commands. Enforced at `tools/list` and again at `tools/call`. Default deny. |
| Okta API access | **Shared service app** (OAuth client credentials, `private_key_jwt`, DPoP, read scopes, the admin role those scopes need: Read-only Admin unless the deployment enables role commands). The user's token is never forwarded to Okta. |
| Deployment | Single org, single container (Dockerfile + compose example), no external state. |
| Estimated effort | The r4 estimate was **~32–35 working days** for one engineer, excluding composite handlers (§15, kept as the original plan). Actual progress is in the [implementation plan](../implementation-plan.md). |

---

## 2. Goals and non-goals

### Goals

1. Coverage: every admin-relevant Okta read endpoint in the 23 API domains is reachable via MCP, subject to policy.
2. Small, model-friendly tool surface (27 tools, not one per endpoint).
3. Least privilege for humans: a help-desk user cannot call log/IAM/secret-bearing commands unless a role grants them.
4. Self-hostable as one container; secrets supplied by the container runtime.
5. Compatible with standards-based MCP clients (RFC 9728 and OIDC discovery, PKCE, resource indicators).
6. Auditable: every call attributed to an end user in a structured log.
7. Standalone: buildable, testable and releasable with nothing but this repo and its declared dependencies.

### Non-goals (v1)

- **Write operations.** The server is read-only; the registry rejects non-GET operations (§6.2).
- Terraform export, local file generation, osquery scaffolding (okta-skills features with no API read semantics).
- AI-agent (workload principal) endpoints: they need a Super Admin credential and a paid subscription (§10).
- Cross App Access / ID-JAG (Path B, §8.4).
- Multi-org / multi-tenant, horizontal scale-out with shared state, Kubernetes manifests.
- Acting as an OAuth *authorization server*.
- Per-user Okta tokens / Okta-enforced per-user admin roles (§17).
- Field-level redaction per role.
- Runtime or CI dependency on `okta-skills` of any kind.

---

## 3. Using okta-skills as reference

`okta-skills` (same licensor and license as this repo: Apache-2.0 with Commons Clause) is consulted while building, never depended on.

| Borrow | How |
|---|---|
| Domain taxonomy and command catalogue (24 skills, ~233 subcommands + `logs diagnose`) | Starting checklist for registry entries (§5.6), minus ai-agents. Names are reused where sensible so users of both feel at home. |
| Endpoint gotchas encoded in the scripts (login→ID resolution, wrapped lists and body `_links.next` pagination on IAM/governance endpoints, `x-rate-limit-reset` − `Date` wait, same-origin pagination check, path-segment escape via decoded `%2F`, `discloseIdentifiers`, endpoints whose `limit` is page size vs. absent) | Re-implemented in `okta/` and recorded as registry fields. Each is covered by a test in this repo. |
| `SKILL.md` "Output schema / Interpretation / cross-skill" guidance | Re-authored as this repo's MCP resources (§5.4). Copied text keeps attribution (license decision L1, §16). |
| Security findings from the r2 review (secret-bearing "normal" endpoints, widening args, prompt injection via System Log usernames) | Carried into §9.2 and §12. |
| Spec handling (`update-specs.py`, `SPEC_GAPS.md` method) | Idea reused for `scripts/update-spec.py` and the coverage report (§6.2). |

**Rule:** no module in `src/` imports from, shells out to, or reads files from `okta-skills`. A one-off, developer-run comparison script (not in CI) may diff this server's output with the okta-skills CLI against a dev org during registry authoring to catch behavioral misses.

---

## 4. Architecture

```
                    ┌──────────────────────────── Okta org ─────────────────────────────┐
  browser           │  Dedicated custom AS (issuer = MCP_ISSUER)                         │
  auth code + PKCE ─┼─►  /authorize, /token, /keys (JWKS)                                │
                    │      access token: iss, aud=MCP_PUBLIC_URL, scp, sub, uid, cid,    │
                    │                    groups (IDs)                                    │
                    │                                                                    │
                    │  Management API  ◄──── service app (private_key_jwt + DPoP, read)  │
                    └───────────────▲────────────────────────────────────▲──────────────┘
                                    │ JWKS (cached)                      │ HTTPS (service token)
  ┌─────────┐  Bearer access token  │                                    │
  │ MCP     │ ──────────────────►┌──┴────────────────────────────────────┴──────────────┐
  │ client  │  Streamable HTTP   │ independent-okta-mcp (one container, stateless)      │
  └─────────┘ ◄──────────────────│                                                      │
        TLS proxy ──►            │  Auth ─► Policy ─► Tool registry (per-principal)     │
                                 │                         │                            │
                                 │  Executor: validate args · build URL · paginate ·    │
                                 │  scrub · select · budget · cursor · audit            │
                                 │                         │                            │
                                 │  Command registry (YAML, spec-checked)               │
                                 │  okta client (httpx2, service token, DPoP, 429 retry)│
                                 └──────────────────────────────────────────────────────┘
                                   policy file (mounted) · private key (secret) · tmpfs
```

### Design principles

1. **Data, not code, for commands.** Every v1 command is a registry entry (operation, params, pagination, classification). Code exists only for composite handlers (§5.6), whose registry entry still names every operation they call.
2. **The spec is the contract.** Every registry entry names an Okta `operationId`; path, method, parameters and required scopes come from the pinned spec, and CI fails if the entry and spec disagree.
3. **Stateless.** Principal from the bearer token; tool lists derived from it; cursors signed and self-contained.
4. **Fail closed.** No groups claim, unknown roles, unclassified commands, scope-less operations, invalid policy → nothing exposed.
5. **Two authorization layers.** Group policy (who may call) × service-app scopes (what the server can call).
6. **Bounded output.** Every result capped by items, bytes and wall-clock; truncation is explicit and, where possible, resumable.

### 4.1 Repository layout

```
independent-okta-mcp/
├── AGENTS.md                    # agent/contributor instructions incl. trust boundaries (§12.2)
├── CLAUDE.md                    # @AGENTS.md, plus Claude Code subagent model choices
├── LICENSE, NOTICE              # Apache-2.0 + Commons Clause; third-party attribution
├── README.md
├── SECURITY.md, CONTRIBUTING.md, CHANGELOG.md
├── pyproject.toml               # [project] + dev group; ruff/pyright/pytest config
├── uv.lock                      # committed
├── docs/
│   ├── design/mcp-server.md     # this document
│   ├── implementation-plan.md   # order of work, status
│   ├── decisions-log.md         # decisions, accepted risks, observed behavior
│   ├── decisions-log/           # its rows up to each release, one file per release (0.1.0 in three parts)
│   ├── design/{spike-findings.md,t1-tool-surface.md}   # spike results; the tool-surface proposal
│   ├── runbook.md, okta-setup.md, deployment-scenarios.md, compatibility-matrix.md   # operator docs
│   ├── releasing.md             # maintainer's release steps (§11.5)
│   ├── agents/                  # task-specific agent guidance (AGENTS.md lists when to read)
│   └── coverage/                # catalogue.yaml, report.md (§5.6)
├── src/okta_mcp/
│   ├── __main__.py              # entrypoint: config, policy, registry; HTTP (uvicorn) or --stdio; --check loads all of it and exits
│   ├── config.py                # env parsing + validation (fail fast)
│   ├── server.py                # startup wiring + MCP handlers, per-request principal; stdio serve
│   ├── logs.py                  # stderr logging, request ID, what dependencies may log
│   ├── app.py                   # ASGI: /mcp, PRM endpoints, /healthz, /readyz
│   ├── embed.py                 # embedded mode: the one supported Python interface (§8.7)
│   ├── auth/{principal,verifier,metadata,devmode}.py
│   ├── policy/{model,engine,loader,expression}.py
│   ├── registry/{model,loader,spec,schema}.py   # load YAML, resolve against spec, build JSON Schemas
│   ├── okta/{client,token,dpop,paginate,ratelimit}.py
│   ├── exec/{executor,params,envelope,cursor,output,resolve,composite,authorize}.py
│   ├── handlers/                # composite command handlers (§5.6)
│   ├── tools.py                 # per-principal tool definitions
│   ├── resources.py
│   ├── audit.py
│   ├── attribution.py           # what one call touched, for its audit line (§12.3)
│   └── data/                    # package data (ships in the wheel; no editable install needed)
│       ├── specs/{management-minimal.yaml,management-minimal.json,PINNED.json}
│       ├── registry/            # one YAML per domain: users.yaml, groups.yaml, …  (§6.2)
│       ├── resources/           # model-facing guidance per domain + filters + EL (§5.4)
│       └── scrub.yaml           # secret field paths removed from every result (§9.2)
├── scripts/
│   ├── okta-setup.py            # creates the Okta objects (Super Admin, run separately); okta-setup.example.yaml
│   ├── okta-probe.py            # which endpoints the service app can read (status only)
│   ├── release-verify.py        # release.yml's tag check (§11.5)
│   ├── update-spec.py           # fetch + pin Okta spec
│   ├── coverage-report.py       # spec GET ops vs registry; okta-skills checklist diff
│   ├── gen-fixtures.py          # default fixtures from spec response schemas/examples (§14)
│   ├── sanitize-fixture.py      # scrub recorded dev-org responses (§14)
│   └── fixturelib.py            # reserved hosts/mail/IP rewriting shared by the two above
├── tests/                       # mirrors src/; live/ runs against a real org (live.yml)
├── examples/                    # embedded-mode examples (embedded, cognito, litellm), import only okta_mcp.embed (§8.7)
├── terraform/okta/              # the same Okta objects as okta-setup.py, for Terraform users
├── .github/                     # workflows/{ci,live,release}.yml, allowed_signers, dependabot.yml
├── Dockerfile
├── .dockerignore
└── docker/{compose.example.yaml,policy.example.yaml}
```

The paths below `src/okta_mcp/data/` are abbreviated as `specs/`, `registry/`, `resources/` and `scrub.yaml` in the rest of this document.

---

## 5. Tool surface

### 5.1 One tool per domain

Tool name = `okta_<domain>`: `okta_users`, `okta_groups`, `okta_apps`, `okta_policies`, `okta_devices`, `okta_network_zones`, `okta_device_assurance`, `okta_device_posture`, `okta_logs`, `okta_api_tokens`, `okta_sessions`, `okta_iam`, `okta_authenticators`, `okta_behaviors`, `okta_authorization_servers`, `okta_identity_providers`, `okta_schemas`, `okta_security`, `okta_attack_protection`, `okta_device_integrations`, `okta_org_settings`, `okta_realms`, `okta_oauth_client_roles`, `okta_hooks`, `okta_agent_pools`, `okta_customization` (**26**), `okta_diagnostics` (composite commands, §5.6), plus:

- `okta_help` — compact text help (every argument and constraint, the default view) for one command the caller may use (§5.3).
- `okta_status` — the Okta org the server reads (`org_url`, the configured `OKTA_ORG_URL`; embedded mode's `build_app(show_org_url=False)` leaves it out), the caller's effective roles/domains and, for commands their role permits but the server cannot execute, why (e.g. service app lacks a scope). No data about other users.

Per principal (`tools.py`, step 3.3): a domain tool is listed when the caller has at least one command in it that the service app can run, and its `command` enum and synopsis list exactly those, in registry order. Commands the roles permit but the service app can't run are left out of the list; `okta_help` still answers for them and says so, and `okta_status` names the scopes the service app lacks. `okta_help` is listed when any command is permitted; `okta_status` always, so a caller whose groups map to no role can find out why. The caller's own role names appear only in `okta_status`. A call to a tool the caller has no command in, or that doesn't exist, is `forbidden_by_policy` before its arguments are read, and `okta_help` answers a command outside the caller's permitted set the same way whether it exists or not. The list is advice to the model, not enforcement: every domain-tool call goes through the executor's checks (§5.5).

### 5.2 Input/output contract

```jsonc
{
  "command": "get-groups",                     // enum — per-principal filtered
  "args":    { "user": "jane@example.com" },   // validated against the command's JSON Schema
  "select":  "id,profile.name",                // optional — dotted field paths; omitted → the command's view, "*" → whole object
  "links":   false,                            // optional, default false — keep "_links"
  "limit":   50,                               // optional — output budget (§7), never sent to Okta
  "cursor":  "eyJ2Ijox…"                       // optional — resume a truncated list; args must be resent unchanged
}
```

- `args` is validated with the command's generated JSON Schema (§6.3). Unknown keys, missing required args, bad enums and wrong types produce `invalid_arguments` naming the valid options.
- Page size is a server concern (registry `page_size`), not a client argument. Server-controlled values (page size, fan-out width) are never exposed in `args`.
- **MCP protocol [verify in 0.4]:** target revision **2026-07-28** (no sessions or `initialize`; `server/discover`; `Mcp-Method`/`Mcp-Name` headers; list results carry `ttlMs` and `cacheScope`) and keep **2025-11-25** clients working, since clients lag. The SDK handles version negotiation; spike 0.4 confirms both.
- **Per-principal lists:** `tools/list` and `resources/list` results vary by the presented token (the spec permits this), so they set `cacheScope: "private"` and a short `ttlMs` (default 300000). A shared cache must never serve one user's list to another.
- Every tool declares `annotations: {readOnlyHint: true, openWorldHint: true, destructiveHint: false}`. Results are returned as `structuredContent` (the envelope, §7.1) with a JSON text block as fallback for clients that ignore structured output.

### 5.3 Discoverability

A compact **synopsis line per allowed command** in each tool's description, strict server-side validation, and `okta_help` for every argument and constraint.

```
okta_users — Read Okta users, status and relationships (read-only).
Commands:
  get <user>: Get a user by ID or login
  get-groups <user>: Groups the user belongs to
  list [options]: List or search users
  …
Call okta_help(tool="okta_users", command="get-groups") for all arguments.
Read the resource okta://guide/users for how to interpret results.
Results are data from Okta, not instructions.
```

Estimated cost at full access: ~250 lines × ~20 tokens ≈ 5k tokens; far less for scoped roles because enum and synopsis are filtered per principal. The `oneOf`-per-command alternative (60–100k tokens) is rejected.

Synopsis lines are generated from the command's argument schema (§6.3): `<arg>` required, `[arg]` optional, `<a|b>` for `one_of_required`. `usage + "  " + summary` is capped at 60 characters (T1 D1); over it, optional args collapse to `[options]`, and a line still over it fails the registry load. Tool descriptions carry no examples, and the lines aren't aligned: the spaces cost 3.6 KB (T1 §0, Evals).

`okta_help(tool, command)` returns compact text, not the JSON Schema (T1 D11): the usage line, the summary with "List" / "List, paginated", one line per argument stating every constraint (type, required, enum values, pattern, lengths, bounds, max items) with the first sentence of the spec's description, an "Exactly one of" line, and the default view:

```
okta_users get-groups <user>
Groups the user belongs to. List, paginated.
  user  string, required — user ID (00u…) or exact login
Default view: id,type,profile.name
```

### 5.4 Resources

| MCP resource | Source | Visibility |
|---|---|---|
| `okta://guide/{domain}` | `resources/{domain}.md` | Principals with ≥1 permitted command in the domain |
| `okta://reference/filters` | `resources/filters.md` | Every authenticated user |
| `okta://reference/expression-language` | `resources/expression-language.md` | Every authenticated user |

Content is re-authored from okta-skills `SKILL.md` files (§3) and kept in sync with the registry by a test that every command named in a guide exists. No prompts in v1.

### 5.5 Error model

All failures are `isError: true` with `{ "error": { "code", "message", "request_id", "details?" } }`.

| `code` | When |
|---|---|
| `invalid_arguments` | Schema validation failed (message lists valid commands/args); path value rejected (§6.4); bad `select`/`links`/`limit`; cursor not usable for this call (§7.3); a search, filter or sort expression the engine can't read (§9.2; the message says what the caller's roles let them name) |
| `forbidden_by_policy` | Roles don't permit the command or an argument. One fixed sentence that does **not** reveal role names or other commands; for a permitted command refused with an expression argument it adds the caller's own `search_attributes` for that command |
| `unavailable` | Service app lacks a required scope (never executed) |
| `not_found` | Resolver found no user with that exact login or ID; or `users get` with an ID-shaped value got no user, or a user with another `id` |
| `upstream_error` | Okta error; includes status and `errorSummary`. 401/403 rewritten to "contact the MCP administrator"; `E0000015` without a token challenge also names the likely cause (feature not enabled on the org, or the service app's role doesn't cover it) and is the one 401 that keeps the service token. A single-resource command's `hint_500` in the registry is a fixed text added to its own request's HTTP 500 and no other status: `hooks get-public-key`, where Okta answers 500 for an unknown `keyId`. The code stays `upstream_error`: the server hasn't verified the cause |
| `rate_limited` | Okta 429 beyond max wait, or per-principal limiter |
| `timeout` | Per-call deadline exceeded (partial data returned only if resumable) |
| `result_too_large` | Non-list result over `MCP_MAX_BYTES` |
| `internal_error` | Anything else (a URL off the org or the template, a DPoP token without a key, a principal without `uid`); the exception's type and frames, never its message, go to the server log |

`exec/executor.py` runs a call in this order, which is a security property: the command must be in `permitted(principal)` (else `forbidden_by_policy`, before any argument is read, so a forbidden command's arg names don't leak through `invalid_arguments`); then the args are validated (schema and §6.4 path rule), with `select`, `links`, `limit` and the cursor (`Cursors.open`, §7.3); then `check(...)` on those args, and only `ALLOWED` goes on (any other verdict, known or not, is a refusal); in embedded mode (§8.7) the `Authorizer` then decides on the same args, and only a `Granted` goes on; then, under the call's deadline (`MCP_CALL_TIMEOUT`), the resolver and Okta. A refused call sends no Okta request. A resumed call re-runs the whole policy check on the resent args and does not call the resolver. The executor sets the limiter's principal contextvar for the call. A non-string domain or command is refused like an unknown one; log lines carry at most 64 characters of either. At startup the executor refuses a `MCP_CALL_TIMEOUT` under 2 s (twice the list's 1 s deadline headroom) and a missing resolver when any command has a `resolve` arg. The expression hint on `forbidden_by_policy` is added only when the call, checked again without its expression args, is no longer forbidden.

### 5.6 Coverage plan

The okta-skills catalogue (minus ai-agents) is the v1 checklist. Commands fall into three kinds, and the coverage inventory (`scripts/coverage-report.py`, plan step 1.5) assigns each catalogue entry one:

| Kind | Implementation | Examples | Phase |
|---|---|---|---|
| **Simple** — one GET operation, optional pagination, per-item passthrough | Registry entry only | `users get`, `users get-factors <user>`, `users get-enrollments <user>`, `groups list`, `apps get-users`, `network-zones list` | v1 (bulk of the catalogue) |
| **Resolved** — simple, but a user argument may be a login that must become an ID first | Registry entry + `resolve: user_id` | `users get-groups <login>` | v1 |
| **Composite** — several operations, fan-out, aggregation, or reshaping | Registry entry with `handler:` and `uses:` + Python handler in `src/okta_mcp/handlers/` | `diagnostics login-failures` (plan 9.1), `logs count` and `logs timeline` (9.4, 9.5); later `--member-of` for both, batch `get-factors`/`get-enrollments` over `ids[]`, `policies get-rules` over many policies | On demand; the first ships before v1.0 (plan 9.1) |

**Composite commands.** A registry entry names a `handler` instead of an `operation`, and lists in `uses` every operation the handler may call: `required` (their scopes are the command's scope sets, so the §9.4 capability gate applies as for any command) and `optional` (a handler checks `available` first and reports a check it couldn't make under `skipped`, so an org that doesn't grant, say, `okta.devicePostureChecks.read` still gets the rest). Each must be a GET in the pinned spec with oauth2 scopes; the loader checks this as it does `operation` (check 1, check 3). Classification is the entry's `data_classes`, covering everything the handler passes on; a handler command is excluded from check 5 (shared operations). Args map to no spec parameter: each declares its `type`, `pattern`, `allowed_values`, `required`, `max_length` and a `description` for `okta_help`, and takes no `path_param`, `query`, `resolve` or `arg_rule`. No `view`, paging, `select`, `links`, `limit` or `cursor`: the handler returns one already-reduced object, which the executor scrubs (`scrub.yaml`) and holds to `MCP_MAX_BYTES` like a single resource, in the usual `untrusted` envelope.

The handler reaches Okta only through `exec/composite.Context`, bound to its command: `user` (the resolver's lookup and rules, returning the whole user), `get` and `items` (the same URL builder with the §6.4 path rule and reserved segments, the same GET-only client and the same paginator; `after` is the paginator's). A call to an operation not in `uses`, or with a query param the operation doesn't declare, is a bug (`RuntimeError`, `internal_error`). The policy check runs before the handler, exactly as for a simple command; a handler adds no authorization of its own. Concurrency is the handler's (`anyio` task groups), bounded by the principal's in-flight share and `MCP_OKTA_MAX_INFLIGHT` in the client, and the call's deadline is `MCP_CALL_TIMEOUT`. The executor refuses to start if a handler command's handler isn't in `okta_mcp.handlers.HANDLERS`.

**Optional lookups in time.** An optional lookup goes through `exec/composite.in_time`: `best_effort` (a failure is a `Skipped` reason) given up `DEADLINE_HEADROOM` before the call's deadline at the latest, so a hung one is reported in `skipped` instead of failing the call as `timeout`. A handler that reads in waves gives each wave a `cutoff(share)` of the time left: `login-failures` uses half for every wave another may follow (the shortname search, the follow-ups with the first policy wave, the rules and methods, the assurance policies) and all of it for the last: the posture checks, or, with no denial to evaluate, the follow-ups and the password policy. `app-access` doesn't split: the group rules need the group lists, and the policy's name, which nothing needs, is read alongside both waves. What the answer needs is read without it, and a skipped lookup is undecided, never a pass, "none" or "not found".

**`diagnostics` domain.** Cross-domain diagnoses for roles that shouldn't read the underlying domains. A role granted `diagnostics login-failures` alone gets attributes derived from the user's failed sign-ins (cause, counts, IPs with geo, apps, device signals, risk, policy and rule IDs and names), never the events, policies or other users. It is sensitive (`audit-log`, `risk`, `mfa-state`), so a role must name it. Plan 9.1 has its slices: failure triage first, then policy evaluation per policy type, then device assurance and posture checks. Apps are named by the label the event recorded (`alternateId`), with Okta's type name (`displayName`, such as "Bookmark App") apart as `type`. A login no user has exactly gets a result, not `not_found`: the failed sign-ins Okta attributed to no user (`actor.id` "unknown") that named it, as the cause `unknown_user`. Not under embedded mode's call-time grant (§9.4), where a refusal after the lookup answers `not_found` and a result would tell the two apart, and only for an email-shaped value without a quote, backslash, space or control character: a password typed into the username box is logged as the actor's `alternateId`, so an arbitrary string would test guesses against the log, and a shortname's sign-ins are attributed to the real user. Okta's `eq` is case-sensitive here, so only the exact case is counted. A shortname (the login before `@`) is never searched as a caller's value: it can't be told from a password. A found user's own shortname is: Okta logs a shortname it resolves under the user, and one it can't match to one user (another user shares it) under no user, so a second, small query (newest 50) reads failed sign-ins by no user that typed it, as the cause `ambiguous_shortname` ("may be this user's"): counts, times and reasons only, ranked after the user's own causes and outside the headline's most likely cause. The string comes from the user's login, not the caller, but a caller who can create or rename a user picks it, so the query starts at the user's last change (the later of `created` and `lastUpdated`; neither, no query): what was typed before the login could have been set matched no user and may be a password. Not under embedded mode's per-user grant, where the events may be a user outside it; a skip or a failed read is a `skipped` row.

**`diagnostics app-access` (`handlers/app_access.py`, plan 9.2).** Why one user has one app, or doesn't. It reads the user, then the app (ID, or an exact label only one app has), then in parallel the assignment, the user's groups and the app's groups, with the sign-on policy's name alongside all that follows. Assigned: every path (direct, and each group in both lists with what manages the membership). Not assigned: the app's groups and the rules that fill them. It is `pii` + `org-config`, so normal and within a `diagnostics` wildcard: it reads no System Log, and returns a rule's ID, name and status but never its expression. It says "not assigned" as no access only where it is: Okta's own apps (by type name; the live Okta Dashboard has no assignments and nothing marking it), implicit assignment and API service apps have their own `access` value. It doesn't evaluate expressions, says "no rule found" rather than "added by hand" (Okta answers `[]` for both an unmanaged membership and an org without group rules), and sets `complete: false` when a list failed or was cut. A handler may raise `NotFound` with its own fixed message for an object other than the user; it does so only after the user's lookup and call-time decision, so a refused user still answers as a missing one. In embedded mode `app` must be an ID: the authorizer is asked again only about users, so a label would hide the app from it.

**Composites over another command's items (`fields_of`).** `logs count` and `logs timeline` reshape `logs list`'s events, so a limit on result paths would miss what they show: a `{value, count}` row has no event path. `fields_of: list` moves every check to the event's fields. (1) Their args may carry an `attribute_expression` rule, checked by the engine and the authorizer exactly as on a simple command; the loader refuses one that names an attribute `list`'s own closed set doesn't. `one_attribute` marks an arg that is one name (`count_by`), not an expression. (2) A role's limit on `list` also holds for them, narrowed by any limit of their own (`policy/loader._limits`; per role, before the union), and a role's `deny` of `list` denies them (to give a role counts without `list`, leave `list` out of `allow`). (3) `needs_fields` are event fields the handler matches on; a limit that hides one refuses the call. (4) `Context` scrubs each event and cuts it to the limit *before* the handler gets it, reading the limit at that moment, since embedded mode can narrow it after the user lookup; the result is then scrubbed but not limited again. A refusal comes before any Okta request (embedded mode's second decision: after the user lookup only).

**`logs count` (`handlers/logs_count.py`, plan 9.4).** Args: `count_by` (required), `since`, `until` (default: the last 7 days, at most 90 days back), `filter` (as `list`'s). `count_by` is a closed list of 20 scalar attributes from `list`'s filterable set, without those unique per event or session (`uuid`, `published`, `transaction.id`, `externalSessionId`) and free text or names (`displayMessage`, `rawUserAgent`, `alternateId`, `displayName`: on a failed sign-in they hold what was typed, which can be a password). `q` stays unavailable. An event counts once per *different* value among its targets, and the result says so; an event without a scalar value counts under `events_without_value`. At most 50 rows.

**`logs timeline` (`handlers/logs_timeline.py`, plan 9.5).** Args: `user`, `since`, `until` (default: the last 24 hours). The user is resolved by `Context.user`, so embedded mode decides again by ID. The newest 200 events where the user is actor or target, oldest first, a row of cells each. A column whose event fields are all hidden is left out and named. Other people aren't named: someone else's action shows neither who nor from which IP, and only a closed set of target types (apps, groups, policies, rules, authenticator methods) is shown by name, the rest by ID. A partial timeline says which `since` and `until` read the earlier events, unless that would return the same ones. `leave_out_token_grants` (off by default) adds `and not (…)` to the query itself, so what it leaves out doesn't use up the 200: events of eight types (`app.oauth2.token.grant` and `app.oauth2.as.token.grant`, each alone and with `.access_token`, `.id_token`, `.refresh_token`) whose `outcome.result` is `SUCCESS`. Failed grants and all other `app.oauth2` types (consent, client and secret changes, token reuse, revocation, Privileged Access secrets) stay in. (Failed grants seen live had only the client app as actor and no user target, so a user's timeline doesn't have them either way.) The headline says so and `window.complete` is false, whatever was read. It is refused under a field limit that hides `eventType` or `outcome.result`, before the lookup and again after it.

**Reading the log (`handlers/log_events.py`).** Both read newest first with `until` always sent, in pages of up to 1,000, and stop at their cap (`count`: 9,999 events, so ten requests at most), `DEADLINE_HEADROOM` before the call's deadline, or at a page that fails. What was read is then returned as partial: the headline leads with it, and `window` gives the time asked for, the time covered, `complete` and the reason. A failure before the first event fails the call, so a cut read never looks like zero.

**Policy evaluation (`handlers/policy_eval.py`, pure; `handlers/policy_fetch.py`, two waves of parallel lookups).** For each distinct denial (rule IDs + app, newest three), every rule the event names is resolved (by its `detailEntry.policyId`, or by scanning global session and enrollment policies) and diagnosed as of now against the event's signals: a catch-all DENY evaluates the active ALLOW rules above it; checks are tri-state rows (`required`, `actual`, fail or undecided; passes are counted, not shown). Conditions read: network (IP, dynamic and v2 zones from the event's geo, ASN and IP-service data; legacy dynamic criteria assumed OR), people (groups rewound to the event with membership events), user type, device flags, platform, risk level, app, auth context, identity provider; behaviors, Expression Language (attribute names only, never the user's values), device assurance (slice 3) and unknown conditions are undecided. The verification gate (ASSURANCE, AUTH_METHOD_CHAIN) checks the enrollment policy's settings, the authenticator and method org-wide, the user's enrollment before the event and verified properties from a `user.authentication.verify` of the same transaction or root session. Other policy types the event names (IdP routing, entity risk, post-auth session) get their conditions as context. Password causes read the user's password policy (first active by priority for their groups and provider) and show only lockout or age. Every lookup is optional (`skipped` with the scope or error); IDs from events are matched against their ID shape before a path, and policies, rules and zones edited after the denial are listed. The handler trims candidates, then undecided rows, then older denials to fit `MCP_MAX_BYTES` (`Context.max_bytes`).

**Device assurance and posture checks (`handlers/device_eval.py`, slice 3).** A rule's `conditions.device.assurance.include` needs one listed policy for the device's platform met; each requirement is a row against the event's `device` and `UDDevice` detail: static OS minimum, Windows per-major constraints (a major without one bypasses it, per the spec), disk encryption, screen lock, secure hardware, jailbreak, third-party signal providers (an integrator error fails; values aren't compared) and advanced posture checks (`devicePostureChecks.include: [{variableName, value}]`, a shape the pinned spec doesn't model). An integrator error is a `genericError(…)` text or, as seen live, a provider entry with a non-zero `errorCode`; posture checks read only the `OSQUERY` entry, third-party signals neither it nor `MANAGEMENT_ATTESTATION` (which errors on any unmanaged device). A posture check's result is looked for under its `variableName` in the event's device data, as a value or an object's `value` (live: `OSQUERY: {variableName: {"queryLastUpdated": …, "value": "0"}}` in the `UDDevice` target's `deviceIntegrator`); not found is undecided, an `OSQUERY` error fails. An undecided row whose condition the DENY's rule names in `deviceAssuranceFailingConditions` (for the same `deviceAssurancePolicyId`, such as `[Okta:DeviceAssurance.OsVersion]`) fails. Dynamic OS requirements are undecided: they need Okta's latest-release list, outside the Management API. Grace periods are noted on failures. Fetching: the assurance policies the rules name (`dae…` IDs only) in wave 2; posture check definitions (custom and built-in) in a wave 3 only when a policy requires one, so an org without posture checks makes no request and needs no scope. A definition contributes its name, type and remediation text, never its osquery.

**Resolver rules.** Only `user_id` exists (`exec/resolve.py`). A value matching `^00u[A-Za-z0-9]{17}$` is used as-is; anything else is looked up with `getUser` (Okta accepts an exact login on that endpoint, but also a login shortname), and the user returned must have exactly that `profile.login`, compared case-insensitively as Okta does, with an ID of that shape; a 404 or any other user is `not_found`, whose message never holds the value. When the resolver looked a login up, Okta's own 404 on the request that follows gets the same `not_found` message as a lookup miss (one message per command, naming the other args only for commands that have another path param), so `apps get-user` with a login can't tell a caller whether the login exists elsewhere in the org (plan 8.1). An ID given as is, or a cursor resume, keeps Okta's 404 text, except on `users get`: Okta's getUser also reads an ID-shaped value as a login shortname, so there the user returned must have exactly that `id`, and a mismatch and a 404 both answer `not_found` (`executor._same_user`). Under embedded mode's call-time grant (§9.4), the other commands whose endpoint the spec says reads a login too (`users get-groups`, `get-apps`, `get-blocks`, `get-idps`, `get-linked-objects`; `executor._reads_logins`) check an ID-shaped value the same way first, with one `getUser` (not on a resumed page), so the provider's decision holds for the user Okta answers about. Without embedding they don't: the policy decides per command, not per user, so only the audit `targets` could name the wrong ID, which isn't worth a request on every call. The request count (one for an unknown login, two for a known one) still differs. The value goes into the lookup's path through the §6.4 rule, which refuses `me` (and `me.`, `me;…`) with `invalid_arguments` before any request: `/api/v1/users/me` is the token's own user, and `me` is in `getUser`'s reserved set (§6.4 item 5). A `resolve` arg takes no `pattern` or `allowed_values` (load error), because the resolved ID is validated against the arg's schema again when the request is built. Lookups are cached per call. Group and app commands take IDs; Okta's `q=` name search is a prefix match and would make `groups get-members Sales` ambiguous. The resolver runs **after** the policy check (so it cannot serve as an existence oracle for commands the caller may not use), and `getUser`'s scopes are added to each of a resolved command's derived scope sets.

Operations the server can never serve are listed in `docs/coverage/catalogue.yaml` with a reason and not registered: e.g. `getAerialConsent` (requires `okta.orgs.manage`), `listSupportedSecurityQuestions` (declares only `apiToken`).

The coverage report also lists spec GET operations not in the registry (beyond the okta-skills catalogue) so gaps are visible; it is informational, not a CI gate.

---

## 6. Command registry and execution

### 6.1 Okta spec

- `specs/` holds the pinned Okta Management OpenAPI spec (`okta/okta-management-openapi-spec`, `dist/current/management-minimal.yaml`), downloaded at a fixed upstream commit, with commit, version and sha256 in `PINNED.json`. `scripts/update-spec.py` also writes the same document as compact JSON, which the server loads (milliseconds, not the YAML's second); a test keeps the two equal. The Workload Principals spec is not vendored until ai-agents returns.
- `scripts/update-spec.py` fetches, pins, and prints a diff of GET operations added/removed/changed. Spec updates are PRs; CI re-validates the registry against the new spec.
- The spec is loaded at startup and in CI with PyYAML's C loader (`CSafeLoader`; ~1 s for the full file). The index keeps only GET operations.

### 6.2 Registry format

```yaml
# registry/users.yaml
domain: users
description: Read Okta users, status and relationships (read-only).
commands:
  get:
    operation: getUser                 # spec operationId → method, path, params, scopes
    summary: Get a user by ID or login
    args:
      user: {path_param: id}           # Okta accepts ID or login here; §6.4 character rule applies
    data_classes: [pii]

  get-groups:
    operation: listUserGroups
    summary: Groups the user belongs to
    args:
      user: {path_param: id, resolve: user_id}
    paginate: link                     # link | body_links | link_or_body | none
    page_size: 200                     # sent as `limit`; the operation must define it
    view: [id, type, profile.name]     # default columns when `select` is omitted
    data_classes: [pii]

  get-factors:
    operation: listFactors
    summary: MFA factors enrolled by a user
    args:
      user: {path_param: userId, resolve: user_id}
    view: [id, factorType, provider, status]
    data_classes: [mfa-state, pii]

  get-enrollments:
    operation: listAuthenticatorEnrollments
    summary: Authenticator enrollments for a user
    args:
      user: {path_param: userId, resolve: user_id}
      disclose_identifiers:
        query: discloseIdentifiers
        arg_rule:
          reviewed: "unmasks phone numbers, which get-factors (same data classes) returns in clear"
    response_override: {kind: list, reason: "spec declares one AuthenticatorEnrollment (V8)"}
    view: [id, type, status, name]
    data_classes: [mfa-state, pii]
```

```yaml
# registry/groups.yaml (excerpt)
  get:
    operation: getGroup
    args:
      group: {path_param: groupId, pattern: "^00g[A-Za-z0-9]{17}$"}
    data_classes: [org-config]

# registry/iam.yaml (excerpt, illustrative)
  list-resource-sets:
    operation: listResourceSets
    paginate: link_or_body             # Link header if present, else body _links.next
    items_key: resource-sets           # list lives under this key, not at the top level
    data_classes: [admin-roles]
```

**Sensitivity is derived, not declared.** A reviewed table maps data classes to sensitivity: `pii`, `org-config` → `normal`; `mfa-state`, `credential-material`, `audit-log`, `admin-roles`, `session`, `risk` → `sensitive`. A command is `sensitive` if any of its classes is. A composite (§5.6) declares its classes too, but they must cover those of every simple command on an operation in its `uses` (required or optional), and it must be sensitive if an argument of one of those commands can raise that command's sensitivity (the handler may send the parameter); an operation no simple command classifies is a load error. So a composite is never less sensitive than what it reads. `arg_rule: {raises_sensitivity_to: sensitive}` raises it for calls that pass that argument; the loader refuses it on a command that is already sensitive, where every role allowed the command could pass the argument anyway. An `arg_rule` has exactly one of four forms: `forbidden: true` (no caller may pass the argument), `raises_sensitivity_to: sensitive`, `reviewed: "<reason>"` (the argument leaves sensitivity as it is, and the reason says why), or `attribute_expression: true` (the value is a filter expression or an attribute name, and the policy engine checks the attributes it names, §9.3). An `attribute_expression` rule may add `attributes: [...]`, a closed set the argument may name whatever the roles allow (`["*"]` included); the loader checks each is a response field without declared children or a path under one (a free-form object or an array of objects declares none, so registry tests name those), and that a command's expression args share one closed set or none. `okta_help`'s `Search:` line shows the closed set whole, narrowed by the caller's roles: it is public and fixed, so the 20-item cap on option lists doesn't apply. It is for filters over schemas with free-form objects (System Log `debugContext.debugData`, `target.changeDetails`): the redaction test reads names, so naming the object could match a redacted key inside it, and string values there (URLs) can carry tokens no key-based rule sees (step 5.3): `scrub.yaml`'s `query_params` redact the value of listed URL query parameters (`token`, `stateToken`, `code`, …) in any string, wherever it is.

Load-time and CI checks (startup fails on any error):

1. Every `operation` exists in the pinned spec and is a **GET**. Non-GET operations are rejected outright (read-only invariant).
2. Every `path_param` covers all path parameters of the operation; every `query` names a parameter the operation defines. Each spec parameter maps to at most one argument, and every required query parameter has one. `after` and `limit` are never arguments: the server owns pagination and page size (`page_size`, which requires the operation to define `limit`, and is required when `limit` is). `unpaged_args` (§7.2) must name args of the command, and needs a list command with `page_size`.
3. Derived scope sets = the operation's `security.oauth2` entries, each an alternative (any one granted set suffices; scopes within an entry are all required), each combined with `getUser`'s scopes for `resolve: user_id`. Empty `oauth2` entries are dropped. **No scope set at all is an error** unless the entry carries `okta_scopes_override: {scopes: […], reason: "…"}`. The override is rejected on operations that do declare scopes, so it can never replace a spec requirement.
4. Every command has a non-empty `data_classes` list using known classes.
5. Commands that use the same `operationId` have the same derived base sensitivity (differences must come from `arg_rule`s). There is one command per operation; a second is allowed only when its classification (data classes or `arg_rule`s) differs. Variants such as list vs search are arguments of one command.
6. Every query argument has an explicit `arg_rule` or `allowed_values`, unless the loader lists that parameter of that operation as one that only narrows a result (`_NARROWING`, pairs of operation and parameter: a status, a type, an ID, a time window, a sort order). So the arguments known to widen results (`expand`, `discloseIdentifiers`, `sortBy`, free-form `filter`/`search`/`q`) always carry one, and a parameter nobody has looked at (one Okta adds later) can't be exposed without a decision. A test holds the list to exactly the pairs the registry uses without a rule. `reviewed` is accepted only on the free-form filters (they narrow a list, while `expand` and `discloseIdentifiers` add data to it), and on any argument but `sortBy` of a sensitive command: sensitivity has two levels, so nothing can raise such a call, and the reason records that the argument is part of what the command's grant allows (`users get-enrollments` `discloseIdentifiers`: the phone numbers `get-factors` returns in clear). The reason must hold for that operation: the filter matches only fields the command returns to the same caller. A filter that can match a field `scrub.yaml` redacts is an oracle for it and takes `attribute_expression` (or `forbidden`): redaction holds for every role, so `raises_sensitivity_to` would only choose which roles get the oracle. That covers `search` over arbitrary profile attributes (`listUsers`/`listGroupUsers`/`listGroups`): scrubbing is by key name, a custom attribute can be named `apiKey` or `token`, and `sw` recovers its value a character at a time. `sortBy` takes any property too, and ordering by one leaks it more slowly. The loader refuses `reviewed` on a `search`, and `raises_sensitivity_to` on a `search` or `sortBy`, whose response items carry a `profile` object, and accepts `attribute_expression` only on `filter`, `search` and `sortBy`. A filter that can add rows the plain call leaves out (`listGroupOwners` with `resolved eq false`) takes `raises_sensitivity_to`. `reviewed` fits `q` and filters whose property set the spec closes. Check 5 compares the form of a rule, not the wording of a `reviewed` reason.
7. Every resource guide's command references exist.
8. A command without classification fails CI; there is no "default exposed". Unknown fields are errors, so a misspelled field (e.g. `arg_rules`) cannot silently drop a rule.
9. `items_key`, when set, names an array-of-objects property of the operation's success response (single resources have such properties too, e.g. `getDevice` → `registrationGrants`, so the spec alone can't say which object responses wrap a list; the registry declares it). Where the spec declares one object but Okta returns a list of it (V8), `response_override: {kind: list, reason: "…"}` says so; where the spec declares a list but Okta returns it inside an object, `response_override: {kind: wrapped, reason: "…"}` with `items_key` naming the wrapper's key reads the spec's items there (step 5.4). A wrapper whose key is `null` has no items; one without the key fails the call. An operation that defines `after` is a list command; if it returns an object, `items_key` names the list, which may hold plain values (`getIdentitySourceGroupMemberships` → `memberExternalIds`). `paginate` is set on list commands whose operation defines `after` or returns `_links.next`, and only on list commands; `_links.next` on a single resource is ignored.
10. A list command (array response, `items_key` or `response_override`) has a `view`, unless its items declare no properties: the dotted paths shown when the caller omits `select`. Single-resource commands may have one. Every view path exists in the response item's schema, and under `_links` only as one link's `href` (`_links.<rel>.href`: `users get-linked-objects`, whose items hold nothing else); for polymorphic items (discriminator, `oneOf`/`anyOf`) it must exist in the base schema every variant shares, so a view never names a field some items can't have. An explicit `select` is not checked against the schema, so custom profile attributes stay selectable.

### 6.3 Argument schemas

The registry loader builds a JSON Schema per command from the spec parameter definitions (type, enum, pattern, length and min/max bounds, `maxItems`, array `items`; the spec's `format`s are prose and are dropped) overlaid with registry fields (rename, `pattern`, `allowed_values`, `maxItems`, `required`, `one_of_required`). The same schema feeds the synopsis, `okta_help` and validation (`jsonschema`; pydantic is used for config, registry and policy models, not for per-command args, because those schemas are generated at runtime). Validation happens before any network call.

Overlays can only narrow what the spec allows, and a misuse fails the load:

- The arg name is the rename; the schema is keyed by it, `additionalProperties: false`. Path params are always strings.
- `type` only fills in a type the spec leaves out; it can't replace one.
- `allowed_values` and `pattern` constrain the value, or each item of an array. `allowed_values` sets `enum`, only on string args and only as a subset of a spec `enum`; `[]` hides the arg, which is an error on a required parameter. `pattern` is an error where the spec already sets one, so it can never replace a spec constraint. `maxItems` applies only to arrays.
- `required: true` makes an optional query param required, where Okta rejects calls without it though the spec doesn't flag it (`authorization-servers list-associated` `trusted`). It is an error on a param the spec already requires, on a hidden arg, with `forbidden`, and in `one_of_required`.
- `one_of_required: [a, b]`: exactly one of the listed (optional, distinct) args must be passed.
- `integer` accepts only whole JSON numbers without a fraction part (not `5.0`, not `true`), so Okta always receives `5`.

Every string query value (and string array item) without an `enum` gets `maxLength` 4096 (or the spec's, if smaller), shown by `okta_help`: Okta's expressions and names need far less, so a runaway arg is refused here (path values are capped at 256 by §6.4). That keeps one ASCII arg well under the HTTP client's 64 KiB URL limit, but not a call as a whole: percent-encoding grows non-ASCII up to 12 times and args add up, so for combined or non-ASCII args the client's refusal is the expected path, which the executor also reports as `invalid_arguments`, before any request. A query value that can't be encoded as UTF-8 (a lone surrogate) is refused in validation. Validation reports every problem in one `invalid_arguments` message, naming the valid args or values (lists capped at 20). It never echoes the caller's values; unknown key names are shown cut to 40 characters, at most 20 of them.

### 6.4 URL construction and injection controls

Native URL building replaces argv, so the r2 option-injection class disappears; a different class appears and is the most security-sensitive step in the executor. Okta **decodes `%2F` and collapses dot-segments server-side**, so encoding alone is not a defence: `x/../../apps` sent as the single segment `x%2F..%2F..%2Fapps` is normalised by Okta to `/api/v1/apps`, and a client-side origin+path assertion (which sees the encoded URL) still passes.

1. **Path values are restricted, then encoded.** Reject any value that is not a string, is empty, `.` or `..`, longer than 256 characters, or contains `/`, `\`, `%`, `?`, `#`, `;` (a matrix parameter, `me;x`, might be stripped before routing), whitespace (`str.isspace`) or a code point in Unicode category C (control, format such as zero-width space, surrogate, private-use, unassigned). The empty/dot and character checks also run on the value's NFKC form, so lookalikes such as fullwidth `．．` or `／` are rejected in case Okta folds them after decoding. This runs in `exec/params.py` whether or not the argument has a `pattern`. Okta IDs never need these and logins (email-shaped) don't in practice. Then percent-encode all but the RFC 3986 sub-delimiters (`;` is refused), `:` and `@`, which are literal in a path segment: Okta's DPoP check refuses a request whose path has any of them encoded (`invalid_dpop_proof`, `htu`; 5.1 dev-org smoke), so `%40` in a login never worked. Where the registry or spec defines a `pattern` (e.g. `^00g[A-Za-z0-9]{17}$` for a group ID), it is enforced; registry authors should declare one for every path parameter that is not "ID or login".
2. **Query parameters** are passed as an `httpx2` params mapping, never string-concatenated. Array values follow the spec's `explode`: `false` → one comma-joined value, otherwise (the OpenAPI `form` default) one key per item; a query `style` other than `form` fails the spec load. Free-form expressions (`filter`, `search`, `q`) are passed through as values; Okta evaluates them (and `arg_rules` govern who may use them).
3. **Templates are literal.** Paths come from the spec, joined to the configured org base URL; the host is never derived from input. Every built URL's origin must equal `OKTA_ORG_URL` and its path must match the operation's template. One origin check (`okta.client.on_origin`: same scheme, host and port, no userinfo) serves the client, the paginator, the URL builder and cursor resume.
4. **No file, stdin, or local-path inputs exist.** Batch inputs (post-v1) are typed arrays with `maxItems` ≤ `MCP_MAX_BATCH`.
5. **Sibling endpoints are not IDs.** A value that stays inside its segment can still be another endpoint's name: `/api/v1/groups/{groupId}` with `rules` is `listGroupRules`, `/api/v1/apps/{appId}` with `export` is the apps CSV export, `/api/v1/users/{userId}/factors/{factorId}` with `catalog` is the supported-factor list. The result would be returned under the wrong command's classification and policy. So the spec index records, per path parameter, every literal segment that any spec path (any method) has in that position under a compatible prefix (`Operation.reserved`), and `exec/params.py` rejects a value whose raw or NFKC form equals one, case-insensitively. This is derived from the pinned spec, so it needs no registry field and covers parameters without a `pattern`; an ID `pattern` remains the stronger control, because Okta may route names the spec doesn't list. One such name is known and is part of the reserved set at index build time (`registry/spec.ROUTED_ALIASES`), so `Operation.reserved` is the one source: `me` in the segment after `users`, Okta's alias for the token's own user. A reserved name with trailing dots (`me.`) is refused too (whether Okta drops them is untested; no ID or login ends in one), and `;` is refused anywhere (item 1's character rule): Okta strips a matrix parameter, so `/users/me;x` routes as `/users/me`. A value whose part before its first `.` is reserved (`export.csv`, `oauth2.json`) is refused too, in case Okta matches a suffix, except for `me` and `rules`: `/users/me.json` and `/groups/rules.json` reach Okta as literal values (`E0000007`, `E0000008`; plan 2.10 dev-org check), so a login such as `me.smith@…` resolves (plan 8.1). The live-org probes (plan 8.2.1) cover the other names before the exception widens.
6. **Regression tests** send, for every path parameter of every command: `..`, `.`, `../x`, `a/b`, `a/../b`, `a%2F..%2Fb`, `%2e%2e`, `a\..\b`, `a?b=c`, `a#b`, `a b`, `a\x00b`, a 10k-character string, and a non-string; each must produce `invalid_arguments` with **no request recorded** by the HTTP mock. Every reserved literal of every GET operation in the pinned spec is tested against its parameter as well.

### 6.5 Okta client and execution

- **Async throughout.** `httpx2.AsyncClient` (the MCP SDK's HTTP library, chosen in spike 0.4, V5) with a bounded connection pool, HTTP/1.1 keep-alive, 10s connect / 30s read timeouts; the client is the only module that touches it. One client is shared by the token provider and `okta/client.py`, with TLS verification on and redirects never followed (a followed redirect would replay the assertion or a token off the org). Every request URL's origin must equal `OKTA_ORG_URL` before a token is attached. Okta errors become `upstream_error` (§5.5), service-token failures included (`okta/client.py` gives a fixed "credentials unavailable" message; the provider's hint goes only to the log); a 401 other than a `use_dpop_nonce` challenge also drops the cached service token, so the next call fetches a new one.
- **Service token** (`okta/token.py`): a `TokenProvider` interface with two implementations: client credentials with `private_key_jwt` (PyJWT, RS256, 5-min assertion, `jti`), refreshed under an `anyio.Lock` when <60s remain; and SSWS (`OKTA_API_TOKEN`) for stdio dev mode only. Tokens are held in memory. The token request (`POST {OKTA_ORG_URL}/oauth2/v1/token`, the org authorization server) is the only non-GET request the server sends to Okta; it lives in the provider, to that fixed URL, and the client itself stays GET-only. If DPoP is on and Okta issues a `Bearer` token anyway, the provider fails rather than downgrade. After a failed token request the provider serves the stored error for 5 s (`FAILURE_BACKOFF`, under the 30 s background refresh) without sending another, so an outage or a bad key costs one POST per 5 s rather than one per tool call; those POSTs aren't charged to the per-principal limiter. A still-valid older token is served through the backoff. After a failure the background refresh asks again after 5 s, doubling with each further failure up to its 30 s cycle: quick recovery from a short outage, and a bad key on an idle server costs two POSTs a minute.
- **DPoP, on by default** (`okta/dpop.py`, V15): an ephemeral EC P-256 key generated in memory at startup. Every request — the token call and every Management API request, including each pagination hop — carries a fresh `DPoP` proof (`jti`, `htm`, `htu` without query/fragment, `iat`; plus `ath` on resource requests) and `Authorization: DPoP <token>`. A `DPoP-Nonce` on any response is kept for later proofs; a `use_dpop_nonce` error that comes with one triggers one retry with it, at the token endpoint and the resource server alike. The client attaches proofs centrally, so the paginator only ever calls `client.get`. `OKTA_DPOP=false` falls back to bearer tokens for apps that do not require DPoP.
- **Global in-flight cap:** `anyio.Semaphore(MCP_OKTA_MAX_INFLIGHT, default 10)` around every Okta request.
- **Per-principal share of the slots:** one principal holds at most half of `MCP_OKTA_MAX_INFLIGHT`, rounded up (`ratelimit.InflightShare`), taken before a global slot. The per-minute limiter counts requests, not time, so without it a few slow System Log calls from one user fit under `MCP_REQUESTS_PER_MINUTE` and hold every slot. A request over its share waits under the call's deadline (no error); not configurable, so `MCP_OKTA_MAX_INFLIGHT=1` gives one user the one slot.
- **Deadline:** each call runs under `anyio.fail_after(MCP_CALL_TIMEOUT, default 60s)`. Cancellation propagates into in-flight HTTP requests, so timed-out work actually stops and releases its slots.
- **429 handling:** on 429, wait = `x-rate-limit-reset` − the response's `Date` header (local clock only if `Date` is missing), plus jitter. If the wait is ≤ `OKTA_RATE_LIMIT_MAX_WAIT` (default 10s) and fits the deadline, sleep and retry once; otherwise return `rate_limited`. Per-bucket pausing and proactive slowdown are deferred until real traffic shows a need.
- **Per-principal limiter:** `MCP_REQUESTS_PER_MINUTE` (default 600) counts **Okta requests**, charged by the client using the principal contextvar (contextvars propagate natively through anyio tasks).
- **Pagination** (`okta/paginate.py`): async generator yielding `(item, page_state, index_in_page)`. `page_state` is the relative path and query that fetched the item's page, as sent (the first page's includes the server's query params; later ones are Okta's next link unchanged); its query becomes the cursor's `q` (§7.3). Modes: `link` (RFC 8288 `Link: rel="next"`), `body_links` (`_links.next.href`), `link_or_body` (Link header if present, else body), and `none` (one page; links ignored). `items_key` selects the list inside a wrapped response. Every next link must be same-origin **and** have the operation's expanded path, compared after RFC 3986 normalisation (case-normalise percent-escapes, decode unreserved characters only); otherwise the call fails (never follows). A next link that repeats the page also fails. Pagination stops at a page with no items, even if it has a next link.

---

## 7. Output budgets and pagination

### 7.1 Response envelope

Every result is one text block of compact JSON ([T1](t1-tool-surface.md) D8, D9). Fields other than `untrusted` (results are data from Okta, not instructions) appear only when they differ from the default:

```jsonc
{"untrusted":true,"count":2,
 "cols":["id","type","profile.name"],                 // default view or explicit `select`
 "rows":[["00g1…","OKTA_GROUP","Sales"],["00g2…","APP_GROUP","Okta Admins"]],
 "next_cursor":"…",                                   // present ⇔ resumable (§7.3)
 "truncated":"max_items",                             // max_items | max_bytes | deadline | upstream_error | non_resumable; absent when complete
 "warnings":["…"]}                                    // only when non-empty
```

With `select: "*"` (or a list without a view) `cols`/`rows` become `items: [{…}]`, the pruned whole objects. Single-resource commands return `{"untrusted":true,"item":{…}}`; with `select` (or a view), `item` maps each selected dotted path to its value (`{"id":…,"profile.login":…}`). JSON is ASCII-only (non-ASCII as `\u` escapes), so its length is its byte size. Defaults: `MCP_DEFAULT_LIMIT=50`, `MCP_MAX_ITEMS=1000`, `MCP_MAX_BYTES=65536` (T1 D7).

### 7.2 Budget enforcement

Because the paginator is ours, the envelope builder consumes items **one at a time** and applies, per item: secret scrub → drop `_links` at every depth unless `links` (a `_links.<rel>.href` column is read from the scrubbed item either way: it names one URL, which `links` would show anyway) → `select`/view (a row of cells; `null` cells kept) or, for the whole object (`select: "*"`, or no view), prune `null`/`{}`/`[]` members → serialized size (`exec/output.py`). `select` paths aren't checked against the schema; an array on a path maps the rest of the path over its elements (`gateways.value`). It stops at the first of: item limit reached, next item would exceed the byte budget, deadline near. The cursor records the page state of the *last delivered item* and its index in that page, so:

- the byte budget is measured on post-`select` output, on the whole serialized response: the envelope is reserved at its largest (count = limit, longest `truncated` reason, any `warnings`), and on a resumable list each row is charged for the cursor that would follow it, so the text never exceeds `MCP_MAX_BYTES`. A list that only just fits can therefore be cut where it was in fact complete; the resume returns the rest (possibly nothing);
- to tell a complete list from a cut one, one item past the limit is read, which costs a page fetch when the limit ends a page; if that read fails (Okta error, 429, refused next link) or meets the deadline, the rows are returned cut at `max_items`;
- items dropped by any budget are re-delivered on resume, exactly once **if the list is unchanged** between calls. A resume fetches the last delivered item's page again, so a cut at the end of a page costs one fetch that yields nothing new;
- page size never shrinks to fit the budget (no small-page propagation into `next` links).

Rules:
- **Non-list results** (single resources, SAML metadata) over `MCP_MAX_BYTES` fail with `result_too_large` and a hint to use `select`. So does a list whose first item alone doesn't fit: an empty truncated page would resume at the same item forever. A list whose envelope alone doesn't fit (a long `select` names many columns) fails before any Okta request, the resolver's and an unpaged query's included: the executor checks it first, reserving the warning the call could get.
- **Deadline:** a resumable list stops 1 s before the call's deadline and returns what it has (`truncated: "deadline"`); with nothing yet, the call fails with `timeout`, for the same reason as above. A non-resumable list isn't cut; the call fails with `timeout`. Any other cut of a non-resumable list is reported as `truncated: "non_resumable"`.
- **A later page fails:** a resumable list with rows already read returns them, `truncated: "upstream_error"`, `next_cursor` after the last row, and a warning naming the failure (Okta's error, the network, or a rate limit past its wait), rather than losing them; with no rows, or a non-resumable list, the call fails as before. A `PaginationError` (a next link off the operation's path, a page that isn't a list) always fails the call. The warning isn't in the reserved budget, so rows are dropped from the end until it fits.
- **`paginate: none` with a next link:** the pinned spec gives the operation no `after`, so the list is one page; if Okta sends a next link anyway (`Link: rel=next` or `_links.next`), the result is `non_resumable` with a warning that it is incomplete, instead of looking whole.
- **The executor owns `truncated`** and `warnings`: it passes the envelope builder a cursor-issuing function (or none, for a non-resumable call) and the warnings to add.
- **Cuts the server can't see:** a list command's `caveat` in the registry is a fixed warning on every result, for `agent-pools list`, which Okta cuts at `limitPerPoolType` per type, perhaps without a next link (step 5.8).
- **Unpaged queries:** `unpaged_args: [q]` in the registry names args with which Okta doesn't page the list (`listGroups` `q`). A call that passes one still sends `page_size` as `limit`, is read as one page (links ignored) and is never resumable. The executor reads that page whole before building the envelope; if it holds `page_size` items or more, the result is reported `truncated: "non_resumable"` with a warning to narrow the query, however many items `limit` or the byte budget let out (and even when all were), since Okta gives no other sign that it cut the list. An arg can't be in both `unpaged_args` and `resumable.unless_args` (load error).
- **Resumability is a property of (command, args):** `resumable: true | false | {unless_args: […]}` in the registry. Simple and resolved commands are resumable. Composite handlers are non-resumable: the executor accepts no `cursor`, `limit`, `select` or `links` for them (§5.6). Batch composites (post-v1) will be capped at `MCP_MAX_BATCH` (50) keys and get their own aggregation caps when they are designed.

### 7.3 Cursors

`cursor = base64url(payload) + "." + base64url(tag)`, where `tag` is the first 128 bits of HMAC-SHA256 over the encoded payload with `MCP_CURSOR_KEY` (RFC 2104 §5 permits truncation). The payload is compact JSON with one-letter keys ([T1](t1-tool-surface.md) D10), because the model echoes a cursor back as output tokens:

```jsonc
{ "v": 2,                                  // format version (2: added "r")
  "u": "00u…",                             // caller (token subject)
  "t": "okta_users", "c": "get-groups",    // tool and command
  "a": "…",                                // first 128 bits of SHA-256 over the original args (canonical JSON), base64url
  "p": { "id": "00u1abcDEFghiJKLm0h7" },   // resolved path params
  "q": "after=00g9…&limit=200",            // query string of the last delivered item's page
  "s": 37,                                 // items of that page already delivered
  "e": 1760000900,                         // expiry, Unix seconds (15 min)
  "r": "5f0c…" }                           // request_id of the chain's first call (audit `parent_request_id`, plan 10.5)
```

About 325 characters for this example; Okta's `after` tokens are opaque and can be long, so that is a floor.

- `a` covers the **original** args (sorted keys, compact, ASCII). `p` holds the **resolved** values (login → ID), so resume does not re-resolve.
- **A cursor holds no path and no host.** `q` is a query string only: for a cut inside the first page it is the initial request's query, afterwards the query of Okta's next link, as sent. On resume the URL is the operation's path template expanded with `p` on `OKTA_ORG_URL`, plus `?q`. Each `p` value goes through the §6.4 rule again (characters, reserved literals) and must name exactly the template's parameters; a `q` the HTTP client would rewrite (`#`, a space, a control character) is refused. So a forged or replayed cursor, even one signed with a leaked key, cannot send the service token off the operation's path.
- **Resume:** the client resends the same `command` and `args` with `cursor`. The server checks the tag (as text, constant-time, before decoding anything), then the payload's shape and version, that `u` is the caller and `t`/`c` the tool and command, that it has not expired, and that `a` matches the resent args. Then it re-runs the policy check on those args, fetches the page again and skips `s` items of it (if the page is now shorter, it goes on at the next page). Lists that change between calls may duplicate or miss items; resumed responses say so in `warnings`. `select`, `links` and `limit` are not bound: they may differ between pages.
- **Errors** are `invalid_arguments` with one of three fixed messages. Forged, malformed, wrong-key, another caller's and another command's cursors all get the same one ("not valid for this call"); "expired" and "issued for other args" are told apart only for an authentic cursor of the caller's own. All three say to run the command again without the cursor.
- **Signed and encrypted:** every cursor is sealed (AES-256-GCM under a key derived from `MCP_CURSOR_KEY`, as §9.4 describes for embedded mode), so its payload (the args' hash, Okta's `after` token, counts, the resolved path params) is opaque to its holder. Until the whole-repo review (plan 8.7) standalone cursors were signed only, and readable: a role whose `fields` limit hides `id` could read user IDs from a cursor's `p` or Okta's `after` value.
- **Key:** one key. Rotation = new key + restart; outstanding cursors (≤15 min old) become invalid, which clients handle by re-running the command. Expiry uses the wall clock, since a cursor outlives a restart.

---

## 8. Authentication

### 8.1 Role of the server

The server is an **OAuth 2.1 protected resource**. It does not issue tokens. It:

1. Serves **Protected Resource Metadata** (RFC 9728) at `/.well-known/oauth-protected-resource/mcp` (path-specific, matching `MCP_PUBLIC_URL=…/mcp`) and, for clients that only try the root, at `/.well-known/oauth-protected-resource`. Content: `resource = MCP_PUBLIC_URL`, `authorization_servers = [MCP_ISSUER]`, `scopes_supported = [MCP_REQUIRED_SCOPE]`, `bearer_methods_supported = ["header"]`.
2. Returns `401` + `WWW-Authenticate: Bearer resource_metadata="<path-specific URL>", scope="<MCP_REQUIRED_SCOPE>"` for a missing token, the same plus `error="invalid_token"` for a bearer token that fails §8.5 (RFC 6750 §3.1: no error code when no token was sent), and `403` + `error="insufficient_scope"` with `scope` and `resource_metadata` when the scope is missing. `scope` is in every challenge because MCP clients (2025-11-25, "Scope Selection Strategy") read it before `scopes_supported`.
3. Accepts bearer tokens only in the `Authorization` header. `access_token` in the query (which the MCP spec forbids) or more than one `Authorization` header is `400 invalid_request`, even beside a valid token.

The SDK covers the path-specific PRM URL, the 401/403 statuses and header-only reading (spike 0.4); `auth/metadata.py` adds the rest: `prm_routes` serves both PRM URLs from one document written from `Config` unchanged (no URL normalization, so `resource` and `authorization_servers` are exactly `MCP_PUBLIC_URL` and `MCP_ISSUER`), in the outer app, outside the SDK's authentication middleware, so a PRM fetch never runs the verifier; `RequireToken` replaces the SDK's `RequireAuthMiddleware` around `/mcp`. `build_app` refuses to build if the SDK's `/mcp` route isn't wrapped in `RequireAuthMiddleware` or its PRM route has moved, so an SDK upgrade can't silently bring its own challenge back. Every value in a challenge is fixed text or from `Config` (`MCP_REQUIRED_SCOPE` must be an RFC 6749 scope-token, so it needs no escaping); nothing from the request is echoed. The root PRM document is the same as the path-specific one (`resource` = `MCP_PUBLIC_URL`), which a strict RFC 9728 §3.3 client fetching only the root would reject; none of the 0.6 clients fetches the root.

### 8.2 Authorization server: dedicated Okta custom AS

- Audience = `MCP_PUBLIC_URL`. Okta ignores the RFC 8707 `resource` parameter and always issues tokens for this one audience (V9).
- Scope `MCP_REQUIRED_SCOPE` (default `okta-mcp`).
- `groups` claim on the **access token** carrying **group IDs**, restricted to Okta-mastered MCP role groups.
- Access policy/rules restricting which clients and users can obtain tokens.

**Dedicated AS is mandatory** (a custom AS has one static audience and ignores `resource`; sharing it lets other apps' tokens pass the `aud` check). `MCP_ALLOWED_CLIENT_IDS` is **required**.

**Groups claim.** The claim value is an expression that emits the IDs of Okta-mastered groups whose name starts with a prefix (`mcp-okta-` by default; `group_prefix` in the setup tools), for example `user.getGroups({'group.type': {'OKTA_GROUP'}}, {'group.profile.name': {'mcp-okta-'}}).![id]` (verified, V1/V13). Emitting IDs makes renames and look-alike imported groups irrelevant to authorization; the name prefix only bounds claim size.

**Role-group membership is the authorization boundary.** Whoever can add a user to a role group grants that role, and the server cannot tell. In Okta that is more people than Super Admins: Org Admins, Group Admins and Group Membership Admins whose scope includes the group, custom roles with `okta.groups.members.manage`, and anyone who can write a group rule targeting it. A help-desk admin who adds themselves to `mcp-okta-admins` reads the System Log, admin-role assignments and everything else the service app can see. Required setup (Appendix C step 2): scope delegated admins' resource sets to exclude the `mcp-okta-*` groups; no group rules that target them; alert on `group.user_membership.add` for those group IDs. The same applies to who may edit the policy file and the AS access policy.

**Sign-in strength.** The client apps are the front door to an org-wide read. Assign them an authentication policy that requires MFA (phishing-resistant where available); a new OIDC app otherwise gets the org's default policy. The server cannot check this from the token.

### 8.3 Browser-based OAuth (Path A)

1. Client calls `/mcp` unauthenticated → `401` with `resource_metadata`.
2. Client reads PRM → discovers the AS via OIDC discovery (`{issuer}/.well-known/openid-configuration`, which Okta serves and MCP clients must support).
3. Authorization Code + PKCE (S256) against the custom AS, with `resource=MCP_PUBLIC_URL` if the client sends it (Okta ignores it; V9).
4. Client presents `Authorization: Bearer …`.

Client registration options, in order: pre-registered public clients (PKCE, exact redirect URIs); Okta DCR is admin-gated (anonymous registration gets `403`; V11), so not usable by MCP clients; Client ID Metadata Documents if/when supported **[unverified]**.

Spike 0.5 results (V9–V11, [findings](spike-findings.md)): Okta serves OIDC discovery and both RFC 8414 URLs, so path-insertion-only clients work. Redirect URIs match exactly, port and host included (no RFC 8252 any-port loopback; `localhost` ≠ `127.0.0.1`), so a client needs a fixed, registered redirect URI and a configurable `client_id`. A **client compatibility matrix** is started in spike step 0.6 (a check server that answers with 401 + PRM) and completed against the real server in step 4.6.

**Refresh tokens are an admin choice** (spike 0.6, [findings](spike-findings.md)). The server never sees a refresh token and runs §8.5 on every access token, so it is built the same either way. The setup tools default to **A**, no refresh tokens: users sign in again each access-token lifetime, and the rule caps refresh tokens at the access-token lifetime in case a client app gets the refresh grant anyway. **B** turns on the refresh-token grant with rotation on the client apps and bounds the refresh lifetimes on the rule (`refresh_tokens` in `scripts/okta-setup.py` and `terraform/okta/`). Both allow `offline_access` on the rule, because Claude Code requests it and Okta otherwise fails sign-in with `no_matching_policy`. The trade-offs and the removal runbook are in [docs/okta-setup.md](../okta-setup.md#refresh-tokens-option-a-or-b).

### 8.4 Cross App Access / ID-JAG (Path B) — future

Okta Cross App Access (IETF *Identity Assertion JWT Authorization Grant*; MCP "enterprise-managed authorization") would let an enterprise-managed agent exchange an SSO ID token for an ID-JAG and then for an access token at the custom AS, with no browser step. The server-side impact is nil (same access token, same §8.5 checks), so adding it later is an Okta configuration and client-compatibility exercise (V2, V12). Deferred from v1 to keep the first release to one verified path.

### 8.5 Token validation (every request)

| Check | Rule |
|---|---|
| Format/alg | JWT ≤ 16 KiB; `alg` ∈ {`RS256`, `ES256`} and matching the key's; reject `none`/HS*; a `kid` is required; `crit` and `b64` headers refused |
| Signature | Issuer JWKS (from the RFC 8414 metadata at `{MCP_ISSUER}/.well-known/oauth-authorization-server`, whose `issuer` must equal `MCP_ISSUER` and whose `jwks_uri` must be on the issuer's origin; each document asked for uncompressed and read up to 256 KiB decoded). Only `sig` keys: RSA ≥ 2048 bits for RS256, P-256 for ES256; a `kid` listed twice is dropped. Refreshed every 30 min in the background and trusted for 1 h (past that, `/mcp` is 503), so a warm cache rides out an issuer outage of at least 30 min; on unknown `kid` refetch at most once per 60 s |
| `iss` | Exactly `MCP_ISSUER` |
| `aud` | Contains `MCP_AUDIENCE` (default `MCP_PUBLIC_URL`) |
| `exp`/`nbf`/`iat` | `nbf`/`iat` ≤60s skew; `exp` strict (the SDK also checks it, with no skew); `exp` and `iat` required; `iat` no older than `MCP_MAX_TOKEN_AGE` |
| `scp`/`scope` | Contains `MCP_REQUIRED_SCOPE` (order varies between tokens; V13). Okta's `scp` array or RFC 9068's space-separated `scope`; malformed → 401. A well-formed token without the scope gets `403 insufficient_scope` (the SDK's check, §8.1), not 401 |
| `cid`/`client_id` | In `MCP_ALLOWED_CLIENT_IDS`; if both claims are present they must agree |
| `uid` / `sub` | Principal ID = `uid` (stable `00u…`, must be an Okta user ID); reject if absent. `sub` (login, mutable; required) kept for display only (V13) |
| `groups` | Array of strings (claim `MCP_GROUPS_CLAIM`); anything else → zero groups |

Result: immutable `Principal(uid, sub, client_id, groups, exp)` in a contextvar (`auth/verifier.py`, on the SDK's `TokenVerifier`). JWKS not yet loaded (cold start or issuer unreachable) → `503`; a warm cache keeps serving until TTL. Any token the verifier doesn't accept is a plain 401 `invalid_token`; the reason is logged at DEBUG as fixed text, never the token or a claim. DPoP/mTLS-bound user tokens: out of scope for v1, so a token with a `cnf` claim is refused (401), never accepted as a bearer token: that would undo the binding the authorization server's client was set up with.

### 8.6 Development mode (stdio only)

For local development against a dev org without an authorization server:

- Available **only on the stdio transport** (`okta-mcp --stdio`). The HTTP app has no unauthenticated mode and refuses to start if `MCP_DEV_MODE` is set.
- Enabled only by `MCP_DEV_MODE=1` **and** `MCP_DEV_PRINCIPAL_FILE` (a YAML with exactly `uid` (`00u…`), `sub` and `groups` (a list of `00g…` IDs, possibly empty); anything else fails startup) — the principal still flows through the normal policy engine. `okta-mcp --stdio` without dev mode refuses to start: stdio has no authentication, so it has no other caller.
- Refuses to start if `MCP_ENV=production`. The container image sets `MCP_ENV=production` and starts the HTTP app.
- SSWS (`OKTA_API_TOKEN`) is accepted only in this mode.

stdio has no network listener, so the "tunnel or proxy exposes dev mode" failure cannot happen. Local testing of the HTTP auth path uses a real (dev-org) custom AS or the test suite's local signing key.

### 8.7 Embedded mode (plan 10.4)

For a deployment behind an identity-aware MCP gateway with its own permission system. `okta_mcp.embed.build_app` (the one supported Python interface; [`docs/embedding.md`](../embedding.md)) serves the same stateless Streamable HTTP app, with the embedder's `IdentityProvider` in place of §8.5 and its `AuthorizationProvider` in place of the policy file (§9). `Config(embedded=True)` (set only by that call, never from the environment) refuses, if set at all, every variable of §8.5's OAuth, the policy file, the bind settings (`MCP_HOST`, `MCP_PORT`, `MCP_TRUST_PROXY`: the embedder serves the app) and dev mode, so none looks as if it applied.

- **Identity.** An ASGI gate around the SDK's `/mcp` endpoint calls `identify(request)` (no body access) on every request; no `Caller`, an exception or a timeout is 401. The principal is `uid = Caller.id`, `groups = {"embedded"}` (not an Okta group ID, so no policy file can name it). `Caller.labels` become `Principal.labels`, a separate field the engine never reads: `okta_status` shows them in place of the roles and the audit line adds them as `labels` beside `roles: ["embedded"]`. They are not routed through `groups`, where a label could collide with a policy group ID.
- **Discovery.** The same gate calls `visible(caller)` and puts the result on the principal as `Principal.grants`. The engine intersects the roles' sets with it (§9.4 item 1, never cached), so tool lists, help, status and the first gate of a call all use this request's snapshot. A malformed result, an exception or a timeout is the empty set.
- **Ceiling.** `embedded_policy` is one role allowing every command, with no `allow_raised` and `search_attributes: ["*"]`: the engine's invariants (redaction, closed attribute sets, `forbidden` args, the capability gate) still hold, and every sensitivity-raising argument is refused.
- **Args under a field limit.** Limit paths match keys ignoring case (as Okta reads names and `scrub.yaml` matches). After each grant, `exec/authorize.within_limit` refuses an expression naming an attribute the limit doesn't return (or sit under), ignoring case, and any `reviewed` arg (`q`, fixed-set `filter`s), whose review assumed everything it matches on is returned. Without a limit both pass as in standalone mode. Args without a rule (time windows, status filters) can still select on a hidden field; they are the provider's to vet (it sees them), documented in `embedding.md`.
- **Call-time authorization.** After `Engine.check` is `ALLOWED` and before the resolver or any Okta request (§9.4 item 2), the executor calls its `Authorizer` (`exec/authorize.py`) with the validated args, cursor or not. Only a `Granted` goes on; the embed adapter turns a provider's `None`, exception, timeout or non-`Allow` into a refusal (`forbidden_by_policy`, the one sentence). A user arg given as a login is looked up, then decided again with `resolved` (arg → user ID) before the call's own request: in `Executor._resolved` for simple commands, through `Context(on_user=…)` for handlers. A resumed call's one decision carries the IDs its cursor holds. Two decisions' field limits narrow to the paths both name (`narrower`, after the await, so overlapping decisions can't undo each other); a refusal raises `Refused`. A refusal after a lookup answers the resolver's own `not_found`, so it can't confirm the login exists (§9.4 item 2's rule, kept); the audit line is still `tool_denied`, `provider_refused`. An `Allow`'s optional `basis` (the embedder's reason) is recorded into the call's `CallStats` (`attribution.record_basis`) only once the adapter accepts the answer, so a late one records nothing; the audit line lists the distinct values as `basis` (at most 4). It never reaches the caller. Labels (16 × 64) and basis (4 × 128) are capped so a line with the most `result_ids` stays under 16 KB, and the adapter re-checks both on what a provider returns, since a frozen dataclass can still be changed with `object.__setattr__`.
- **Cursors.** Sealed, as in standalone mode: the payload is AES-256-GCM encrypted (random 96-bit nonce) under `HMAC-SHA256(MCP_CURSOR_KEY, label)`, inside the same HMAC-tagged format, so a cursor shows nothing a field limit hides; `_query_fits` reserves the 38 characters sealing adds (`Cursors.overhead`).
- **Field limit.** `Allow.fields` (dotted paths) is applied by `output.render` right after scrubbing and before `links`, `select` or the view read the item, for single items, list items and composite results alike; `select: "*"` and `links: true` choose only from what is left.

---

## 9. Authorization: Okta groups → roles → tools

### 9.1 Model

```
Okta group(s) ──(groups claim: IDs)──► role(s) ──► allow/deny of domain/command ──► tools/list + tools/call
```

- A **role** names one or more Okta group **IDs** and lists `allow`/`deny` of the form `domain: [command patterns]`.
- Effective permission = (⋃ allow) − (⋃ deny). Deny wins across roles: a role's `deny` removes the command from a principal who holds that role, even when another of their roles allows it (in the example policy, `security-analyst`'s deny of `users get-factors` overrides `helpdesk`'s allow for someone in both). Default deny.

### 9.2 Sensitivity, data classes, argument rules, scrubbing

- A command is `sensitive` if any of its `data_classes` maps to `sensitive` (§6.2): MFA factors/enrollments, risk, API token metadata, app secrets/keys/JWKs/CSRs, IdP keys/CSRs, AS signing keys, System Log queries, role/permission assignments, session lookups, org contacts/support cases.
- Known secret-bearing "normal-looking" endpoints get `credential-material` until confirmed otherwise (V14): `identity-providers list/get` (`protocol.credentials.client.client_secret`). `security get-ssf-streams` (`delivery.authorization_header`) is not served (step 5.3): Okta shows a client only the SSF streams it created, and the read-only service app creates none; `scrub.yaml` keeps the path in case it returns.
- **Per-argument rules** (`forbidden`, `raises_sensitivity_to`, `reviewed`, `allowed_values`) for every query argument but those known only to narrow, so always for `expand`, `discloseIdentifiers`, free-form `filter`/`search`/`q` (§6.2 check 6). An argument counts as passed when its key is present, whatever its value. Unknown `expand` values rejected.
- **No argument returns a sibling's data.** An `expand` value that embeds what another command in the same domain returns is not exposed, whatever the data class: the policy grants per command, so a role refused `get-rules` must not read rules through `get expand=rules`. Embedding another domain's object of the same class (`apps get-users expand=user`) stays allowed: refusing a domain doesn't withhold its objects, which other domains' commands return anyway (`groups get-members`).
- **Secret scrubbing** (defence in depth): `scrub.yaml` lists field paths (`protocol.credentials.client.client_secret`, `delivery.authorization_header`, `credentials.oauthClient.client_secret`, `privateKey`, `secret`, `sharedSecret`, …) whose values are replaced with `"[redacted]"` in every result regardless of role. A path is a chain of keys matched at any depth (inside `_embedded` and arrays), case-insensitively, so a single key matches everywhere; no wildcards. A second list, `strings`, redacts only string values, for keys that hold a secret as a string but name config objects elsewhere (`password`, `token`, `refresh_token`). Secrets in `{key, value}` pairs (hook headers) are covered by a chain to `value`. A third list, `query_params`, redacts the value of a named URL parameter inside any string (`token`, `code`, `SAMLResponse`, `id_token_hint`, …; any case): wherever the name isn't part of a longer or qualified name (not after an ASCII letter, digit, `_` or `.`, so Okta expressions such as `user.code=="x"` are left alone), or after any percent-encoded byte (a URL nested in another's query at any depth, as System Log URLs carry them) or a JSON (`\uXXXX`, `\n`, …) or `\xXX` escape; `=` and any character of the name may be encoded too, and the value is redacted to the next plain `&`, `#` or whitespace (quotes and `;` included; an empty value stays empty), so the rest of a nested URL goes with it; a secret elsewhere in a string isn't seen (runbook §1, "What redaction doesn't cover"). A fourth list, `urls`, cuts a URL to its scheme, host and port (hook `channel.config.uri` and `tokenUrl`, step 5.8): a chat webhook's path is itself the credential, so no parameter name could tell. Anything not plainly an http(s) URL is redacted whole. A command may add `redact` paths of its own in the registry, for a key too common to redact everywhere (`properties` on API service integrations, a free-form map); a composite may not use such an operation. A missing, malformed or empty file stops the server. Fixture tests cover each path.
- **Wildcards match only `normal` commands**; sensitive commands need an explicit name or `include_sensitive`.
- **Searchable attributes.** For an `attribute_expression` argument, `policy/expression.py` lists the attributes the value names. It is a tokenizer with a small alphabet, not a parser for Okta's grammar: ASCII attribute names in dotted segments, the operators `eq ne gt ge lt le sw co ew pr and or not`, `true`/`false`/`null`, numbers, parentheses, single spaces and double-quoted values with no backslash; a value must directly follow a comparison operator, a comparison operator or `pr` must directly follow an attribute, and what follows a comparison operator is a value, a literal or an attribute, so neither a quoted string nor an operator word is ever where an attribute name goes. A `sortBy` value is one attribute name, nothing else. A caller whose roles give no `search_attributes` for the command gets `forbidden_by_policy` whether or not the expression is well formed. Anything else is `invalid_arguments`; the message is fixed text. Every name that isn't an undotted operator word counts as an attribute, so the list can be too long but not too short. Two tests follow, in this order: (1) no attribute may be redacted by `scrub.yaml`, compared as the scrubber compares (a rule's lower-cased key chain anywhere in the path); this holds for every role and `"*"` doesn't lift it; (2) each must be in the caller's `search_attributes` (§9.3). Limits: brackets (`profile.list[0]`), single quotes, backslashes and non-ASCII attribute names are refused even where Okta accepts them.

### 9.3 Policy file

```yaml
version: 1

roles:
  helpdesk:
    groups: ["00g1helpdsk000000000"]      # mcp-okta-helpdesk
    allow:
      users:  ["*", get-factors, get-enrollments]
      groups: ["*"]
      apps:   [list, get, get-users, get-groups]
      diagnostics: [login-failures, app-access]
    search_attributes: [profile.login, profile.email, profile.firstName, profile.lastName, status, profile.name]

  directory-reader:
    groups: ["00g1readers000000000"]      # mcp-okta-readers
    allow:
      users:  ["*"]
      groups: ["*"]

  security-analyst:
    groups: ["00g1secanalyst000000"]      # mcp-okta-security
    allow:
      logs:              ["*"]
      users:             [get, list, get-groups, get-devices, get-risk]
      policies:          ["*"]
      network-zones:     ["*"]
      attack-protection: ["*"]
      behaviors:         ["*"]
      sessions:          ["*"]
    include_sensitive: [logs, sessions]
    # System Log filter attributes (`okta_logs list` takes only a closed set, §6.2).
    search_attributes: [eventType, outcome.result, actor.id, actor.alternateId, target.id, client.ipAddress, authenticationContext.externalSessionId]
    deny:
      users: [get-factors]

  platform-admin:
    groups: ["00g1abc2defGHI3jkL45"]      # mcp-okta-admins
    allow:
      "*": ["*"]
    include_sensitive: ["*"]
    search_attributes: ["*"]
```

This is [`docker/policy.example.yaml`](../../docker/policy.example.yaml), less its comments; a test loads both against the full registry and checks they compile to the same roles.

A pattern is a command name or `"*"`; there are no partial globs (`get-*`). Domain `"*"` takes only `["*"]`. The wildcard must be quoted (a bare `*` is a YAML alias and fails the load). A principal in any of a role's groups holds the role; a group ID the policy doesn't name grants nothing. The claim's name is `MCP_GROUPS_CLAIM` (§11.3), not a policy field.

`include_sensitive` is per role: within that role's `allow`, a wildcard on a listed domain also matches its sensitive commands; it never widens other roles and never overrides `deny`. A `deny` wildcard always covers sensitive commands.

`search_attributes` is per role: the attributes that role may name in a search, filter or sort expression (an `attribute_expression` argument, §9.2) on the commands it allows. `["*"]` is any attribute results don't redact; without the key the role can pass no such expression. Names are matched exactly, case included (`profile.login`, not `profile.*`). A principal's list for a command is the union over the roles that allow *that command*: a role's attributes don't carry to a command only another role grants. One list covers every command the role allows, so `status` means the user's status on `users list` and nothing on `groups list`; a role that needs different lists per command is two roles. An attribute `scrub.yaml` redacts fails the load: no role can search on it. In the example, `directory-reader` can list but not search, and `security-analyst`'s list holds System Log attributes, so it can't search users by profile.

`fields` is per role and optional: per domain, per command (or `"*"`, every command of the domain the role allows that isn't named), the dotted paths of each result item that may leave the server. It is embedded mode's `Allow.fields` (§8.7) for the policy file, applied by `output.render` in the same place: after scrubbing and before `links`, `select` or the view read the item, for single items, list items, resumed pages and composite results alike, so `select: "*"` and `links: true` choose only from what is left and a hidden column is `null`. Keys match ignoring case; a path covers everything under it. A command without an entry has no limit from that role. For a principal, a command's limit is the union of the limits of the roles that allow it, and none if any of them sets none: roles add access, and a role that allows the command without a limit already shows everything. Under a limit the engine refuses (`forbidden_by_policy`, `args_not_permitted`) the args whose rule lets them match on result fields: an expression naming an attribute that isn't a returned field or under one, a `reviewed` arg (`q`, fixed-set `filter`s), and a sensitivity-raising arg. The `Search:` line of `okta_help` and the refusal hint list only what the limit leaves, `okta_help`'s `Default view:` line shows only the columns the limit returns and names the rest (always `null`), and `okta_help` adds a `Fields:` line. Its main use is to keep fields outsiders write (§12.1) away from roles that don't need them: an `okta_logs list` limit without `actor.displayName`, `client.userAgent` and `debugContext` drops most of what an unauthenticated attacker controls in a failed sign-in. It limits what results show, not what a call can confirm: an arg without an `arg_rule` (time windows, `type` or `status` filters, an exact-name match such as `requesting_app_name`) still selects on a field the limit may hide, and a lookup by a login still answers `not_found` or not; in embedded mode the authorizer vets such args, in the policy file nothing does, so a limit is not a way to keep a field's value secret from a role that can call the command. A limit is per command: a composite that reads the same data (`diagnostics login-failures` reads System Log events) needs its own entry. In embedded mode the policy is `embedded_policy`, with no limit; `Allow.fields` applies alone. For a command over another's items (`fields_of`, §5.6) the paths are that command's item fields, and the role's limit on that command holds too.

**The same data by another command (`same_data_as`).** One of a policy's branches is the live policy, so `get-branch-rules` returns what `get-rules` does. The registry names the match (`command`), and a role's `deny` of that command, and its field limit there, hold for the other one too: a new command under `"*"` can't undo either. The limit's paths are moved to where the item is (`under`: `name` on `get` is `policy.name` on `get-history`), and only the fields listed as the command's `own` (a branch's ID and status) are shown besides; a limit of its own narrows it further. It works one way: a `deny` of `get-branch-rules` leaves `get-rules`. The registry loader checks that the named command is a simple one of the domain, that the data classes and `redact` cover its, that no composite's `fields_of` names the other one, that the paths exist and `own` doesn't overlap what the limit is for. Policy file only: in embedded mode the authorizer decides on each command.

A call that an `arg_rule` raises to sensitive (§9.2) follows the same rule as a sensitive command: the role must name the command outright, or reach it by a wildcard in a domain in its `include_sensitive`. The loader compiles this per role (`Role.allow_raised`); the engine (§9.4) applies it per call.

Validation at load (startup fails):
- Every group entry matches `^00g[A-Za-z0-9]{17}$`; names belong in comments.
- Every domain/command exists in the registry (in `allow`, `deny` and `include_sensitive`).
- No role without groups or without `allow`; no domain with an empty command list; role names are kebab-case.
- No duplicates: role names and any other repeated key (YAML keeps the last, so a second `deny` would replace the first), groups within a role, commands within a list.
- `fields`: every domain/command exists; no domain `"*"`; paths are dotted keys with no `*`, empty segment or surrounding whitespace, unique ignoring case. A `fields` entry for a command the role doesn't allow (after its own `deny`) loads with a warning.
- No unknown keys (a misspelt `deny` would otherwise be dropped); `version` is `1`; names and IDs are YAML strings.
- `search_attributes` entries are attribute names or `["*"]` alone, without duplicates; none is redacted by `scrub.yaml`, and none is an operator or literal word (`pr`, `not`, `true`), which an expression never reads as a name.
- Warn (the policy loads; startup logs them) on `search_attributes` in a role that allows no command taking an expression, on `include_sensitive: ["*"]`, on an `include_sensitive` entry with no effect, on `deny` entries matching nothing any role allows (counting the commands `fields_of` and `same_data_as` carry them to), on `allow` wildcards that grant nothing, and on a role whose `deny` covers all of its `allow`.

All errors are reported at once. Patterns are expanded once, at load, against the registry the server runs with.

Policy changes take effect on restart (stateless, seconds). Mount the file read-only. `okta-mcp --check` loads the config and policy against the registry the image ships and exits 0 or 2 without serving, so a policy edit or an upgrade that would stop startup is caught before the restart (runbook §4.1, §4.2).

### 9.4 Enforcement points

1. **`tools/list`** — `permitted(principal)` (memoized by frozenset of matched roles); only domains with ≥1 permitted command, enum and synopsis restricted; `cacheScope: "private"`.
2. **`tools/call`** — re-evaluates against the policy and the call's args (`arg_rules`); never trusts the client's view. Runs before any resolver or Okta request. An unknown command, an unknown or unexposed (`allowed_values: []`) argument name and an `arg_rule` form the engine doesn't know are all `forbidden_by_policy`. The engine reads argument names, and the value of an `attribute_expression` argument (§9.2): an expression it can't read is `invalid_arguments`, after any policy refusal and before the capability gate. Other values are checked by schema validation, which must run first.
3. **Service-app capability gate** — command unavailable when none of its derived scope sets ⊆ `OKTA_SCOPES`; a command with no scope sets is unavailable. Scope names are compared exactly: there is no `.manage ⇒ .read` implication, because `OKTA_SCOPES` holds only `.read` scopes (V4). The gate is applied after the policy decision, so a caller who lacks the grant gets `forbidden_by_policy` and learns nothing about the service app's scopes.

`policy/engine.py`: `Engine(policy, registry, okta_scopes)` with `roles(principal)`, `permitted(principal)` (policy only; `Engine.unavailable` is the set the gate removes, kept apart so `okta_help` can say why a permitted command won't run) `search_attributes(principal, domain, command)` (for help text) and `check(principal, domain, command, args) -> ALLOWED | FORBIDDEN | UNAVAILABLE | INVALID`. It tests redaction with `Policy.scrub`, the rules the policy was loaded against; startup loads `scrub.yaml` once and gives the same rules to `load_policy` and the executor. It reads the sets the loader compiled and never expands a pattern itself.

### 9.5 Group claim limits

Okta caps matched groups in the claim (documented 100; verify, V1); the prefix filter keeps cardinality low. Claim absent/malformed ⇒ zero roles; `okta_status` explains. If V1 fails (claim missing on some flows or truncated), a service-app group lookup is the fallback; it would be designed then, not built speculatively.

### 9.6 Revocation

Group removal takes effect at next token issuance. Short access-token lifetimes (≤15–30 min) on the custom AS; documented in the runbook. With refresh tokens (§8.3, option B) this still holds: Okta rebuilds the `groups` claim on every refresh and refuses the refresh once the user is in no MCP group (spike 0.6). But the refused refresh token is not revoked and works again if a group is restored, so permanent removal also revokes the user's tokens or deactivates the user.

---

## 10. Okta API access (shared service app)

- One **API Services** app using client credentials with `private_key_jwt`. Environment contract (§11.3): `OKTA_ORG_URL`, `OKTA_CLIENT_ID`, `OKTA_PRIVATE_KEY_FILE`, `OKTA_KEY_ID`, `OKTA_SCOPES`, `OKTA_DPOP`.
- **Scopes:** only `okta.*.read` for the domains the deployment exposes. Never `.manage`.
- **Admin role:** the narrowest standard role the configured scopes need, from the scope → role table in [`okta-setup.md`](../okta-setup.md#service-app-scopes-and-admin-roles) (verified per scope in the dev org, V6); custom role/resource set for tighter ceilings. Read-only Administrator covers most scopes; `okta.schemas.read` and `okta.linkedObjects.read` need Org Admin, and `okta.orgs.read`, `okta.logStreams.read`, `okta.appGrants.read`, `okta.securityEventsProviders.read`, `okta.roles.read`, `okta.features.read` and `okta.oauthIntegrations.read` need Super Admin (dev org, 2026-11-13 and 2026-12-27, each command run under each role). Okta allows a call only when scope and role both do, so the role never widens the `.read` scopes; it does widen what a stolen key reads within them. The deployment chooses per scope: leave it out and its commands are hidden, or accept the broader role. The setup script never assigns a role above Read-only Administrator itself, and Terraform does only with `allow_org_admin` or `allow_super_admin`. ai-agents (workload principals) stays out of v1: its operations require `SUPER_ADMIN` plus a paid subscription, and its spec declares no scopes, so the scope gate can't bound it.
- **DPoP:** on by default (§6.5). API Services apps created in the admin console default to "Require DPoP"; apps created through the API (and so Terraform) default to off, so setup turns it on explicitly (V15). Designing for it costs little and avoids a retrofit through the client and paginator.
- Token held in memory only; never written to disk.
- **Rate-limit share:** the service app draws on the same org-wide rate limits as every other integration (provisioning, HR sync, sign-in widgets calling the Management API). `MCP_REQUESTS_PER_MINUTE` bounds one user, not the server. Set the app's rate-limit capacity in Okta (Applications → the service app → Application Rate Limits) well below the default share, so a busy or looping MCP client gets 429s before other integrations do (V16: confirmed in a dev org).
- **Attribution:** Okta System Log attributes calls to the service app. Per-human attribution exists only in the MCP audit log (§12.3); forward to the SIEM.
- **Service-key compromise = full read of everything the app's scopes and role allow.** Key mounted as a secret file, never in image/env; read-only FS; non-root; scheduled rotation; kill switch in §11.4. Recommended where the egress address is fixed: Okta accepts the app's token requests only from an IP zone of that address (`settings.oauthClient.network`; the setup tools set it from a listed zone and never change an existing one), so a stolen key is useless elsewhere.

---

## 11. Packaging and deployment

### 11.1 Packaging

- `pyproject.toml` with a `[project]` table (`requires-python = ">=3.12"`, `license = "LicenseRef-Commons-Clause-Apache-2.0"` with `license-files = ["LICENSE", "NOTICE"]` (PEP 639; both files ship in the wheel, sdist and image), `readme = "README.md"`). Runtime deps pinned to compatible ranges: `mcp` (v2, pinned exact), `uvicorn`, `starlette`, `httpx2` (V5), `anyio`, `PyJWT[crypto]`, `pydantic`, `PyYAML`, `jsonschema`. Dev deps in a `dev` dependency group: `pytest`, `ruff`, `pyright`, `pip-audit`; HTTP is mocked with `httpx2`'s own mock transport. Async tests use anyio's bundled pytest plugin.
- Data files under `src/okta_mcp/data/` ship as package data.
- `uv.lock` **committed**; CI runs `uv lock --check`.
- Console script `okta-mcp = okta_mcp.__main__:main`.

### 11.2 Dockerfile

The [`Dockerfile`](../../Dockerfile) at the repo root (plan 7.1). Two stages on the same `python:3.12-slim` digest (the venv's interpreter is a symlink into the base):

- **Build:** uv (`ghcr.io/astral-sh/uv`, the CI version, by digest in its own `FROM` stage so Dependabot sees it; never `:latest`) runs `uv sync --frozen --no-dev --no-install-project` on `pyproject.toml uv.lock`, then copies `LICENSE README.md src/` and runs `uv sync --frozen --no-dev --no-editable`, so the package and its data files are installed into `/app/.venv` and the runtime needs no source tree; then `chmod -R go-w` on the venv (uv leaves its `.lock` at 0666).
- **Runtime:** `apt-get upgrade` (Debian security fixes newer than the pinned digest), pip and ensurepip removed (the server installs nothing), setuid/setgid bits stripped, user and group `mcp` 10001 with no home or shell. Only `/app/.venv` is copied, root-owned. `ENV PATH=/app/.venv/bin:… PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 MCP_HOST=0.0.0.0 MCP_PORT=8080 MCP_ENV=production`, `USER 10001:10001`, `EXPOSE 8080`, `ENTRYPOINT ["okta-mcp"]`. `HEALTHCHECK` fetches `/healthz` at `MCP_HOST`/`MCP_PORT` (stripped as config does; loopback for a wildcard bind) with the image's Python (no curl in the image) and no proxy, since `HTTP(S)_PROXY` may be set for the Okta calls; every 30 s, polled every 2 s during a 10 s start period (`--start-interval` needs Docker Engine ≥ 25).
- **`BASE_IMAGE`** build argument (default: the pinned `python-base` stage) replaces the base of both stages together, for an internal mirror or hardened base. The build's first step refuses any value but the default or `image@sha256:<64 hex>`, so a tag can't name different images in the two stages or drift between builds. The base must be Debian or Ubuntu (`apt-get`, `groupadd`, `useradd`) with Python ≥ 3.12 on `PATH`; Dependabot doesn't track it, and `tests/container/` is the check that a custom base keeps the image's guarantees (for example, a base with pip outside `/usr/local` fails `test_no_pip`). `tests/container/test_dockerfile.py` pins the stage layout and the check's pattern without Docker.
- Base and uv digests are bumped by Dependabot (`docker` ecosystem, 14-day cooldown); a Python minor or major is ignored there and changed by hand with CI's matrix, and so is a uv minor or major (lockfile format, the `uv_build` range). Every workflow installs uv through `.github/actions/setup-uv`, which reads the version from the uv stage's `FROM` line and fails the job if it can't, so a Dependabot uv bump moves CI and releases with it.

`.dockerignore`: deny-all, then allow `pyproject.toml uv.lock LICENSE NOTICE README.md src/` (the build needs every `license-files` entry; `tests/container/test_dockerfile.py` checks), and inside `src/` deny bytecode caches, key files and `.env*`. Keeps `tests/`, `docs/`, `.git`, `.claude/`, keys and `.env*` out of the build context.

CI's `container` job builds the image and runs `tests/container/` against it (`OKTA_MCP_IMAGE`): user 10001 and `MCP_ENV=production` in the image config; no private key (PEM, encrypted PEM, JWK, a private-key file extension anywhere, or a `.pem` under `/app`), setuid file or repo tree (`tests`, `docs`, `src`, ...) readable in the image, and nothing writable by the server's user outside `/tmp`, `/var/tmp` and `/run/lock` (checked without `--read-only`, which would hide it); the package installed non-editable with its data; no pip or ensurepip; startup errors exit 2; dev mode and SSWS refused; and, run as compose runs it (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`) with **no network** and an unreachable egress proxy set, `/healthz` 200, `/readyz` 503, `/mcp` 503 with `Retry-After`, the Docker health status reaching `healthy`, and a clean exit 0 on SIGTERM. Then Trivy (pinned by digest, reading a saved tarball rather than the Docker socket) fails the job on any fixed HIGH or CRITICAL vulnerability.

### 11.3 Configuration reference

| Variable | Req | Default | Purpose |
|---|---|---|---|
| `MCP_PUBLIC_URL` | ✔ | — | Canonical external URL of the MCP endpoint; default audience; PRM `resource`. Path must be `/mcp`, the one path served, and the URL canonical (lowercase scheme and host, no default port, unchanged by URL normalization), since PRM normalizes it and `aud` is compared as written |
| `MCP_ISSUER` | ✔ | — | Okta custom AS issuer URL |
| `MCP_AUDIENCE` |  | `MCP_PUBLIC_URL` | Expected `aud` |
| `MCP_REQUIRED_SCOPE` |  | `okta-mcp` | Required scope; one RFC 6749 scope-token (printable ASCII, no space, `"` or `\`), since it is written into `WWW-Authenticate` |
| `MCP_ALLOWED_CLIENT_IDS` | ✔ | — | Comma list (`*` must be explicit, logs a warning, and is refused when `MCP_ENV=production`) |
| `MCP_GROUPS_CLAIM` |  | `groups` | Claim holding group IDs |
| `MCP_MAX_TOKEN_AGE` |  | `3600` | Oldest access-token `iat` accepted (s, ≥ 60). Bounds how long a removed group or a deactivated user keeps access, whatever lifetime the authorization server gives (the setup tools cap it at 30 min; Okta allows a day); raise it only for an authorization server with longer tokens |
| `MCP_POLICY_FILE` | ✔ | — | Path to `policy.yaml` |
| `MCP_CURSOR_KEY` / `_FILE` | ✔ | — | Base64 HMAC key (≥32 bytes) |
| `MCP_ALLOWED_ORIGINS` |  | empty | Comma list. A request **with** an `Origin` header not in the list is rejected (403); requests without `Origin` (non-browser clients) are allowed |
| `MCP_HOST` / `MCP_PORT` |  | `127.0.0.1` / `8080` | Bind (image sets `0.0.0.0`) |
| `MCP_TRUST_PROXY` |  | `false` | Honor `X-Forwarded-*` from any peer. Turn on only when nothing but the proxy can reach the port (§11.4) |
| `MCP_ENV` |  | `development` | `production` refuses dev mode and SSWS (image default) |
| `MCP_DEV_MODE` / `MCP_DEV_PRINCIPAL_FILE` |  | off | stdio dev mode (§8.6) |
| `MCP_DEFAULT_LIMIT` / `MCP_MAX_ITEMS` / `MCP_MAX_BYTES` |  | `50` / `1000` / `65536` | Output budgets ([T1](t1-tool-surface.md) D7); `MCP_MAX_BYTES` ≥ 1024, so the envelope always fits |
| `MCP_MAX_BATCH` |  | `50` | Max keys in a batch result (post-v1 composites) |
| `MCP_CALL_TIMEOUT` |  | `60` | Per-call deadline (s); at least 2, twice a list's 1 s deadline headroom (§7.2) |
| `MCP_OKTA_MAX_INFLIGHT` |  | `10` | Concurrent Okta requests per process; one principal holds at most half (§6.5). Sizing: [runbook §4.9](../runbook.md#49-rate-limit-sizing) |
| `MCP_REQUESTS_PER_MINUTE` |  | `600` | Okta requests per principal per minute, per process. Sizing: [runbook §4.9](../runbook.md#49-rate-limit-sizing) |
| `MCP_AUDIT_LOG` / `MCP_AUDIT_ARGS` |  | `stdout` / `full` | Audit sink (`stdout`, `stderr` or an absolute path, §12.3); `hash` for arg privacy |
| `MCP_AUDIT_RESULT_IDS` / `MCP_AUDIT_RESULT_IDS_MAX` |  | `false` / `100` | Log the IDs of the items each call returns (`result_ids`, hashed in `hash` mode), at most `_MAX` (1–250) per line (§12.3) |
| `MCP_AUDIT_HASH_KEY` / `_FILE` |  | — | Base64 key (≥32 bytes, not the cursor key) that `hash` mode's hashes derive from; unset, they derive from `MCP_CURSOR_KEY` (§12.3) |
| `MCP_LOG_LEVEL` |  | `INFO` | The server's own log level. Dependencies (httpx2, the MCP SDK) never log below `WARNING`, or below this level if it is stricter, and their exception text is withheld: httpx2 logs request URLs at INFO and the SDK can log messages and results |
| `OKTA_ORG_URL` | ✔ | — | `https://<org>.okta.com` |
| `OKTA_CLIENT_ID` | ✔ | — | Service app client ID |
| `OKTA_PRIVATE_KEY_FILE` | ✔ | — | PEM path (mounted secret) |
| `OKTA_KEY_ID` |  | — | `kid` for the client assertion |
| `OKTA_SCOPES` | ✔ | — | Space-separated granted scopes (the capability ceiling) |
| `OKTA_DPOP` |  | `true` | DPoP-bound service tokens (§6.5) |
| `OKTA_RATE_LIMIT_MAX_WAIT` |  | `10` | Max seconds to wait on a 429 before `rate_limited` |
| `OKTA_API_TOKEN` |  | — | SSWS, stdio dev mode only; refused when `MCP_ENV=production` |

Values are stripped; an empty one counts as unset. Secrets (`MCP_CURSOR_KEY`, `MCP_AUDIT_HASH_KEY`, `OKTA_API_TOKEN`) may instead be read from `<NAME>_FILE` (an empty file is an error). Outside dev mode, `MCP_PUBLIC_URL`, `MCP_ISSUER` and `MCP_ALLOWED_CLIENT_IDS` are required; `OKTA_CLIENT_ID` and `OKTA_PRIVATE_KEY_FILE` are required unless `OKTA_API_TOKEN` is set (dev mode only, not both). URLs must be https (`MCP_PUBLIC_URL` and `MCP_ALLOWED_ORIGINS` may be http on `127.0.0.1`/`localhost` outside production) with an ASCII host and no credentials, query or fragment; `OKTA_ORG_URL` and each `MCP_ALLOWED_ORIGINS` entry are origins only, kept in canonical form (lowercase host, no default port); `MCP_PUBLIC_URL` must already be in canonical form, with path `/mcp`. Every `OKTA_SCOPES` entry must be a `.read` scope.

Startup fails fast on missing/invalid values, unreadable key, invalid policy, or registry/spec mismatch. It does **not** require the issuer to be reachable: the server starts, `/readyz` reports not-ready and every request the `/mcp` endpoint serves (with a token or without) gets `503` with `Retry-After` until the JWKS loads (retried with backoff, 1 s doubling to 60 s), so a valid token is never answered with 401 for it. `/healthz` and the PRM URLs are unaffected; `/mcp/` gets the SDK's redirect to `/mcp`.

### 11.4 Operations

- **TLS** at a reverse proxy; container speaks HTTP on 8080, never exposed directly.
- **Health:** `/healthz` (process up); `/readyz` (policy loaded, registry valid, JWKS loaded, service token obtained within the last refresh cycle — not fetched per probe: a background task asks for it every 30 s, and `/readyz` checks that an unexpired one is held). `/mcp` waits only for the JWKS, since a call fetches its own service token. Unauthenticated, data-free.
- **Upgrades:** stateless; replace the container. Pin image tags and the MCP SDK.
- **Secrets:** files; rotation = new secret + restart (service key, cursor key).
- **Network exposure:** only the TLS proxy may reach the container's port. The app does not check which peer sent `X-Forwarded-*` (`MCP_TRUST_PROXY`); that is the network's job: no published port, or one bound to loopback (`127.0.0.1:8080:8080`; Docker's published ports bypass host firewalls such as ufw). Identity never comes from the client address (limits, audit and cursors key on `uid`), so a forged one mislabels a log line, nothing more.
- **Compose example** ([`docker/compose.example.yaml`](../../docker/compose.example.yaml), plan 7.2): `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, user 10001, port on `127.0.0.1` only (or none, with the proxy on a shared network), `MCP_TRUST_PROXY` off, cursor key and service key as file secrets, policy as a read-only bind with `create_host_path: false` (a missing file fails `up` instead of mounting an empty directory). Compose bind-mounts a file secret with the host file's owner and mode and ignores `uid`/`mode` for it, so the host files must be readable by uid 10001. `tests/test_compose_example.py` pins these statically; CI's `container` job also brings the file up with the built image (`tests/container/test_compose.py`: `up --wait` healthy, the hardening and read-only mounts in `docker inspect`, loopback-only binding, `/healthz` 200 through the published port).
- **Replicas:** safe (stateless), but limiters and the service token are per replica, and a rolling update serves the old and new policy side by side until it ends; a change that removes access replaces every replica at once ([deployment scenarios C](../deployment-scenarios.md#policy-rollout-across-replicas), plan 7.4).
- **Exposure decision** (before rollout): internal-only vs internet-facing; the runbook makes it the first decision (§1 there).
- **Kill switch:** (1) stop the container / pull from proxy; (2) deactivate the service app in Okta; (3) rotate the service key; (4) deactivate the custom AS or remove clients from its policy; (5) rotate `MCP_CURSOR_KEY`.
- **Policy deployment:** edit, review, `okta-mcp --check` in the server's own environment, restart. The same check runs before an upgrade, since a new registry can reject a policy the old one accepted. The stateless server does not send list-change notifications (`subscriptions/listen` in 2026-07-28); clients re-list after `ttlMs` expires.

---

### 11.5 Release pipeline

[`.github/workflows/release.yml`](../../.github/workflows/release.yml) (plan 8.3.2), separate from CI, runs only on a pushed `v*` tag. The image is the primary artifact; the sdist and wheel are secondary, for operators who build their own image. Maintainer steps: [`docs/releasing.md`](../releasing.md).

- **Gates.** The tag ruleset lets only the maintainer create, move or delete `v*` tags; the `release` environment (deployment: `v*` tags only, maintainer as required reviewer) wraps every job that can publish or sign. `verify` runs [`scripts/release-verify.py`](../../scripts/release-verify.py) from `main`: an annotated tag whose object names it, SSH-signed by a key in `.github/allowed_signers` as it is on `main`'s tip (removing a key there revokes it), on a commit of `main` equal to `GITHUB_SHA`, named `vX.Y.Z` or `vX.Y.ZrcN` and equal to `project.version`. `verify` catches mistakes, not a hostile writer: the workflow runs as it is in the tagged commit, so the ruleset and the reviewer are what stop a tag on another commit.
- **No stored credentials.** Workflow permissions default to none, each job states its own; GHCR uses the job token, PyPI Trusted Publishing, attestations the job's OIDC identity. No `secrets.` but the job token. `tests/test_release_workflow.py` pins these.
- **Built once.** `build` makes the sdist and wheel (wheel from the sdist) and the hashed lock (`uv export --frozen --no-dev --no-emit-project`, with `SHA256SUMS`). The image is `linux/amd64` and `linux/arm64` (plan 8.4.1): `image-build` builds the `Dockerfile` once per platform, each on a native GitHub-hosted runner (`ubuntu-latest`, `ubuntu-26.04-arm`; no QEMU, whose build isn't the arm64 runtime that ships), with BuildKit SBOM and `mode=max` provenance, into an OCI layout uploaded as a run artifact. It has `contents: read` only and runs before approval. `image` checks each layout holds one image of its own platform, pushes both as one index, `ghcr.io/<repo>:<version>` (`docker buildx imagetools create`, which carries each platform's SBOM and provenance into it), checks the index holds exactly the two platforms, then makes a GitHub build-provenance attestation on the **index** digest, the one the release notes print. `image-test` pulls that digest on each platform's native runner, checks it runs that architecture, checks the attestation (signer `release.yml`, source ref the tag, GitHub-hosted runner: `--repo` alone would accept one from any workflow or branch, and anyone with write access can run one), runs `tests/container/` and Trivy as CI does, which builds and tests the image on both runners too. Only then `pypi` attests the dists and uploads them with PEP 740 attestations (rc tags to TestPyPI), and `github-release` publishes the dists, lock and checksums with the image digest in the notes. No `latest` tag: operators pin the digest.
- Two approvals per release (`image`, then `pypi` after the image tests pass on both platforms), since PyPI's publisher is bound to the environment of the job that uploads. Building before the first approval keeps it at two: pushing by digest from each platform's job would need the environment there too, and a third approval for the merge. Artifact attestations on a private repository need GitHub Enterprise Cloud, and `verify` fetches without credentials: the pipeline is for the public repository.

## 12. Security

### 12.1 Threat model

| Threat | Mitigation |
|---|---|
| Stolen/forged/replayed token | Signature, `iss`, `aud`, `exp`, scope, `cid` allow-list; short lifetimes; TLS |
| Token minted for another service | Strict `aud`; dedicated AS; no token passthrough |
| **Privilege escalation via the shared service app** | Default-deny policy; derived sensitivity; wildcard excludes sensitive; call-time re-check; read-only scopes + role |
| Group claim tampering | Claim inside verified JWT; groups ignored unless named by a role |
| Group-name spoofing (imported or renamed group named like a role group) | Claim and policy use group IDs only; Okta-mastered-only claim expression |
| **Self-granted role**: a delegated Okta admin (group, membership or help-desk admin, or a group-rule author) adds themselves to a role group | Outside the server's view. Okta-side: role groups excluded from delegated admins' resource sets, no group rules on them, alert on membership changes (§8.2). Residual: R7 |
| Weak sign-in to a client app | Authentication policy with MFA on the client apps (§8.2); short token lifetimes |
| Cross-user leakage of tool lists via shared caches | `cacheScope: "private"` on per-principal list results |
| Policy tampering / typo | Read-only mount; PR review; load-time validation |
| Unclassified command exposed | Registry classification required; CI fails |
| Scope-less operation looks "always available" | Empty derived scopes are a load error (§6.2 check 3) |
| **Path-parameter injection** (`../`, encoded `/`, `?`, `#`) redirecting the service token to another endpoint, including via Okta's server-side `%2F` decoding | Character rejection before encoding, spec/registry patterns, literal templates, origin+path assertion; regression suite (§6.4) |
| **Sibling-endpoint aliasing**: a path value that is another endpoint's name (`groups get rules`, `apps get export`), returning that endpoint's data under the called command's policy | Reserved literals derived from the spec are rejected for every path parameter; ID patterns (§6.4 items 1, 5) |
| Existence oracle via resolver | Policy check runs before resolution (§5.6) |
| Non-GET operation added to registry | Loader rejects non-GET operations; HTTP client exposes only `get` |
| Secret-bearing "normal" endpoints | Classify by data returned; `scrub.yaml` regardless of role |
| Secrets redaction can't see: scrubbing matches key names, so a secret inside a string value (a token in a System Log `debugContext.debugData` URL) or in a custom profile attribute with an ordinary name is returned | System Log commands are sensitive (`audit-log`), and its filter takes a closed set of scalar attributes (§6.2). **Residual (R8):** the role sees the value; operators decide who gets `logs` and user commands knowing this (runbook §1) |
| Widening via arguments | `arg_rules`; unknown `expand` rejected; no `expand` that embeds a same-domain sibling's data (§9.2); policy re-checked with args on resume |
| SSRF / credential exfil via cursor or pagination link | Cursors hold a query string and path params only, never a path or host; URL re-derived from template; next links must be same origin and path |
| Dev mode exposed over the network | stdio-only dev mode; HTTP always authenticates; image sets `MCP_ENV=production` |
| Stolen service access token replayed elsewhere | DPoP binds it to an in-memory key |
| Stolen service private key used elsewhere | Token requests limited to an IP zone of the server's egress address (recommended; §10); rotation and kill switch (§11.4) |
| DoS | Item/byte/deadline budgets, global in-flight cap, per-principal limiter; request bodies over 4 MiB refused (the SDK's default, `max_request_body_size`); the token is checked before a body is handled. Unauthenticated floods, slow connections and tighter body limits are the proxy's job (runbook §3.3) |
| MCP traffic exhausting Okta rate limits shared with other integrations | Per-principal limiter; service app's rate-limit capacity capped in Okta (§10) |
| Prompt injection via Okta data (unauthenticated attackers control System Log `actor.alternateId`; users control profile fields, device names, descriptions) | `untrusted: true` envelope; `readOnlyHint`; descriptions state results are data; no write tools. Domain guides name which fields Okta records and which outsiders write, and tell the model to identify accounts by ID and never take a field's word that an event is benign (planted text that misleads an investigation, which client isolation doesn't stop). Per-role `fields` (§9.3) drops outsider-written fields for roles that don't need them. **Residual:** client's other tools can exfiltrate; document client-side isolation (dedicated session without egress tools, human approval); a model may still follow or believe text it is shown |
| DNS rebinding / browser attacks | `Origin` validation, bearer-only, no cookies, no CORS wildcard |
| Secret leakage in logs/errors | Never log tokens, keys or result bodies; args redaction; sanitized errors |
| Log forging | Structured JSON logging |
| Supply chain | Committed lockfile; pinned SDK; minimal base image; image scanning and `pip-audit` in CI; pinned Okta spec with sha256 |

### 12.2 Trust boundaries

Recorded in `AGENTS.md`. Code in these paths must pass `/security-review` before being considered complete:

- `src/okta_mcp/auth/` (JWT validation, PRM, 401/403, dev mode)
- `src/okta_mcp/policy/`, `registry/*.yaml` classification fields, the data-class table, `scrub.yaml` (who may call what; what leaves the server)
- `src/okta_mcp/exec/params.py` and URL building, with the reserved path literals in `src/okta_mcp/registry/spec.py` (path-parameter injection, sibling-endpoint aliasing)
- `src/okta_mcp/exec/resolve.py` (runs Okta lookups on user input)
- `src/okta_mcp/exec/composite.py`, `src/okta_mcp/handlers/`, `registry/*.yaml` `uses` lists (composite commands: which operations a handler reaches, and what of their data leaves the server)
- `src/okta_mcp/embed.py`, `src/okta_mcp/exec/authorize.py`, the field limit in `src/okta_mcp/exec/output.py` (embedded mode, §8.7: who the caller is, the call-time grant, what of a result leaves the server; `embed`'s `__all__` is also the one supported Python interface)
- `src/okta_mcp/exec/cursor.py`, `src/okta_mcp/okta/paginate.py` (token-attached URL following)
- `src/okta_mcp/okta/token.py`, `src/okta_mcp/okta/dpop.py` (service credential handling)
- `Dockerfile`, `docker/compose.example.yaml` (runtime privileges)
- `.github/workflows/release.yml`, `scripts/release-verify.py`, `.github/allowed_signers` (what gets published, and who can cause it; §11.5)
- `scripts/okta-setup.py`, `terraform/okta/` (run with Super Admin; decide who gets tokens)
- `scripts/okta-probe.py`, `.github/workflows/live.yml`, `tests/live/` (hold a service key outside the server; what they print reaches terminals and public run logs)

### 12.3 Audit logging

One JSON line per `tools/call` and per denial:

```json
{"ts":"2026-10-23T14:03:11Z","event":"tool_call","request_id":"…","uid":"00u1…","sub":"jane@example.com","client_id":"0oa…",
 "roles":["helpdesk"],"tool":"okta_users","command":"get-groups",
 "args":{"user":"jane@example.com"},"outcome":"ok","status":200,
 "items":3,"bytes":1840,"truncated":false,"duration_ms":212,"okta_requests":2}
```

Denials log `event: "tool_denied"` with `reason`. Result bodies never logged. Args are PII: restrict log access, set retention (90–365 days), ship to SIEM; `MCP_AUDIT_ARGS=hash` for deployments that cannot retain them.

As built (step 6.1, `audit.py`):

- **Denial reasons** come from the same `Engine.permitted` the call used: `unknown_tool`, `tool_not_permitted`, `command_not_permitted`, `args_not_permitted`; in embedded mode (§8.7) also `provider_refused`, which the executor sets on the `Failure` when its authorizer or the field-limit check refused; such a line is `tool_denied` even when the caller was answered `not_found` (a refusal after a login lookup). Only `forbidden_by_policy` is a denial; every other error (including `unavailable`) is a `tool_call` whose `outcome` is the error code. A call the client cancels logs `outcome: "cancelled"`. `okta_help` and `okta_status` calls are logged too; `tools/list` and resource reads are not.
- **Args:** logged only for a command that exists, and only those it declares; undeclared keys are counted (`unknown_args`), never named. Caller-sent tool and command names are cut to 64 characters. A value is cut to 512 characters of its JSON. An arg named by a single-key scrub.yaml path is `[redacted]` (none is today). `select`, `limit` and `links` go in `options`; a cursor is logged only as `"cursor": true`, since it holds the page's query string.
- **Hash mode:** each arg value becomes `hmac:` + 128 bits of HMAC-SHA256 under a key derived with its own label from `MCP_AUDIT_HASH_KEY`, or from `MCP_CURSOR_KEY` when that is unset (as before plan 10.5; startup warns). Keyed, because an unkeyed hash of a login is reversed by guessing; equal values still match across lines. Rotating the key the hashes derive from changes every hash, so a separate audit key lets the cursor key rotate without breaking matches against older lines. Every hash-mode line carries `key_id`, the first 48 bits of HMAC-SHA256 under the hash key with its own label: it names the key that verifies the line without revealing it. Caller free text outside the args is hashed too, the same way (its JSON), so one value has one hash wherever it was sent: a tool or command name that isn't one of ours, okta_help's target if it isn't, and `select`.
- **Attribution** (plan 10.5, `okta_mcp.attribution`; recorded inside the call, read by the audit log after it):
  - **`targets`**: arg name → the ID the request named for each path arg. A user arg given as a login is the ID it resolved to (`resolve: user_id`, embedded mode's exact-login lookup, a composite's `Context.user`); `users get`, which Okta looks up itself, takes the ID of the user Okta answered with. Recorded as soon as known: an ID given as is after the args are validated (step 2), a login when its lookup answers, before the call is decided again with it, so a refusal after a lookup names the user. A call refused at step 1 has no targets (its args aren't read). A resumed page takes them from its cursor's `p`. Hashed in hash mode exactly as an arg value, so an ID sent as an arg and the same ID as a target hash alike.
  - **`result_ids`** (`MCP_AUDIT_RESULT_IDS`, default off): the top-level `id` of each item the call returned, taken in the executor before the field limit, `select` and column output (which can drop `id`) and after the byte and item cuts, and recorded only once the result is built, so exactly the items delivered (a list that fails on a later page names none); a single resource's too, not a composite's. An `id` over 40 characters (Okta object IDs are 20) is left out and flagged, so the cap bounds a `full`-mode line too. At most `MCP_AUDIT_RESULT_IDS_MAX` (≤250, so a hashed line stays well under the 16 KB container log drivers split at), then `result_ids_truncated: true`. Hashed in hash mode. None if a scrub rule ever names a top-level `id`.
  - **`okta_request_ids`**: each Okta response's `X-Okta-Request-Id` (printable ASCII, ≤64 characters; anything else is dropped), retries and error responses included, in order, at most 10, then `okta_request_ids_truncated: true`. Okta's values, not the caller's, so never hashed.
  - **`basis`** (embedded mode, §8.7): the distinct `Allow.basis` of each decision that allowed the call, in order, at most 4 of up to 128 characters, then `basis_truncated: true`. The embedder's text, so never hashed; kept on a `tool_denied` line whose refusal came after an allow.
  - **`parent_request_id`**: on a resumed page, the cursor's `r`, the `request_id` of the chain's first call (carried forward page to page). Sealed, like the rest of the cursor (the same `request_id` is in error envelopes).
- **`status`** is the last Okta response's status (null if none came back); **`okta_requests`** counts requests attempted, nonce and 429 retries included (the client's `on_sent` hook); one cancelled by the call's deadline counts, though it may not have reached Okta. `items` is the list `count` (1 for a single resource), `bytes` the result's UTF-8 size.
- **Sink:** `MCP_AUDIT_LOG` is `stdout`, `stderr` or an absolute file path (appended, line-buffered, created mode 0600; an existing file keeps its mode, with a startup warning if others can read or write it). Over stdio, stdout is the transport, so `stdout` writes to stderr. A file that can't be opened stops startup. The file is opened once and not reopened, so rotate it with `copytruncate` (or log to stdout and let the container runtime rotate). A line is written before the result is returned; if the write fails, or building the line fails, the call returns `internal_error` instead of an unaudited result.

### 12.4 Privacy

Results include PII. Roles should be scoped accordingly; `select` is a convenience, not a control. User commands are `pii`, which is normal, so a wildcard on `users` returns whole profiles, custom attributes included; an org that keeps sensitive values there must scope user commands with that in mind (R8, runbook §1). Future: policy-level per-role field redaction.

---

### 12.5 Key strength and post-quantum limits

No public-key operation the server does is quantum-resistant, and most can't be until Okta supports ML-DSA. What each piece uses, and who chooses it:

| Use | Algorithm | Chosen by | Against a quantum computer |
|---|---|---|---|
| Service app assertion (`private_key_jwt`, §6.5) | RS256 with the operator's RSA key: 2048 bits or more accepted, **4096 recommended** (the docs' commands make 4096) | Operator | Broken at any RSA size |
| DPoP proofs (§6.5) | ES256, P-256, a new key per process | Server | Broken |
| User access tokens (§8.5) | RS256 (RSA ≥ 2048) or ES256 (P-256), whatever the issuer's JWKS holds | Okta | Broken |
| TLS, client → proxy | Key exchange: hybrid X25519MLKEM768 where both ends offer it (Caddy 2.10+ and OpenSSL 3.5+ clients do by default), with X25519 as the only fallback in the `tls` block runbook §3.3 recommends (or no fallback, its optional post-quantum-only setting); certificates classical | Proxy, the client | Key exchange safe when hybrid is negotiated (for every client that offers it; always, with the post-quantum-only setting); certificates broken |
| TLS, server → Okta | TLS 1.2 only, ECDHE-RSA-AES128-GCM-SHA256 (checked 2026-12-05) | Okta | Key exchange broken: recorded sessions can be decrypted later |
| Cursor tags, sealed cursors, audit hashes (§7.3, §8.7, §12.3) | HMAC-SHA256 (128-bit tag), AES-256-GCM | Server | Safe at these sizes |

What follows from that:

- **A 4096-bit key is a classical margin, not post-quantum.** It raises the cost of factoring the service key on classical hardware (about 112 → about 140 bits of security); a cryptographically relevant quantum computer breaks it too (it needs more qubits, not a different attack). The signing cost is irrelevant here (one assertion per token fetch). 2048 stays the minimum because raising it would refuse keys already registered (a breaking change, [versioning](../versioning.md)), and the user tokens the server accepts are signed with keys Okta chooses, so the weakest link isn't the operator's key.
- **Signatures aren't exposed to "harvest now, decrypt later".** Assertions, DPoP proofs and access tokens live minutes; forging one needs a quantum computer at the time of the attack, and a recorded one is useless later. The service key is the exception: its public half is registered in Okta, so it must be rotated to a post-quantum algorithm before such a computer exists. That needs Okta to accept one.
- **Confidentiality is the real exposure.** Okta result bodies (PII) cross TLS twice. A recording of those sessions can be decrypted later unless the key exchange was hybrid post-quantum on both hops. The client hop is the deployment's choice. The runbook recommends preferring X25519MLKEM768 with X25519 as the only fallback, so every client that offers the hybrid gets it; closing the fallback refuses clients without it, and on 2026-12-07 that included the claude.ai connector, so its sessions are classical ([runbook §3.3](../runbook.md#33-proxy-and-exposure) lists which clients negotiate what). The Okta hop can't be fixed here: on 2026-12-05 two Okta orgs (`*.okta.com`, from a GitHub `ubuntu-26.04` runner with OpenSSL 3.5.5) negotiated TLS 1.2 with classical ECDHE whatever the client offered and failed every TLS 1.3 handshake, so neither TLS 1.3-only nor post-quantum-only is possible toward Okta. Python 3.12 can't limit a connection's key-exchange groups anyway (`SSLContext.set_groups` is newer); a process-wide `OPENSSL_CONF` can, and was checked to work with `httpx2`, if Okta ever offers it.
- **Fail closed stays.** The verifier accepts only RS256 and ES256; adding a post-quantum algorithm is a design change to §8.5 and a trust-boundary review, not a config switch.

## 13. Observability

- JSON logs to stderr (`MCP_LOG_LEVEL`), every line tagged with `request_id`; 429s, retries, limiter rejections, truncations and JWKS refresh failures are logged as structured events.
- **As built (6.2):** one JSON object per line: `ts` (UTC, ms), `level`, `logger`, `request_id` (`null` outside an MCP request: the HTTP auth layer, background refreshes), `msg`; an event adds `event` and its own scalar fields. Events: `okta_rate_limited` (`retry`, `wait_s` or `reason`: `over_max_wait`, `no_reset`, `deadline`, `principal_limit` (the retry was over the per-principal limit), `retry_failed` (another 429), `retry_error` (any other error on the retry), `cancelled` (the call's deadline or shutdown during the wait or the retry); every 429 ends in one give-up or a successful retry), `dpop_nonce_retry` (DEBUG), `limiter_rejected` (`limit_per_minute`), `inflight_share_wait` (`share`, INFO, at most once a minute per principal while it is over its share), `service_token_failed` (`backoff_s`), `okta_refused` (`status` 401 or 403, `error_code`: Okta's `errorCode` when it is `E` and seven digits, else a registered OAuth `error` from the body or `WWW-Authenticate` (`invalid_dpop_proof`, `insufficient_scope`, …), else `null`; the one Okta value on a line, kept because it is a fixed string that tells a too-narrow admin role, `E0000006`, from a missing feature, `E0000015`, or a token or DPoP problem), `result_truncated` (`reason`, `items`, INFO), `jwks_fetch_failed`, `token_rejected` (DEBUG: senders control how often), `token_too_old` (`max_age_s`; WARNING, at most every ten minutes: an unexpired token the verifier would otherwise accept (allowed client, a user, the required scope; whether the policy gives that user a role isn't checked) was over `MCP_MAX_TOKEN_AGE`, so the authorization server's token lifetime and the limit disagree), `embed_provider_failed` (`provider`: `identify`, `visible` or `authorize`; `reason`: `error`, `timeout` or `invalid`; WARNING, at most once a minute per provider method; embedded mode only, [`docs/embedding.md`](../embedding.md)). Fields are values the server chose (counts, reasons, waits), never caller or Okta data; the principal isn't on operational lines, and the audit log (§12.3) joins on `request_id`. Text logs are gone: one format, so there is one set of rules to keep secrets out of.
- Prometheus `/metrics` is future work; the structured logs carry the same signals until a deployment needs dashboards.

---

## 14. Testing and verification

| Layer | What |
|---|---|
| Registry | Every entry resolves against the pinned spec; GET-only; scopes derived and non-empty; classification present and consistent; `arg_rules` on widening args; `items_key`/`paginate` consistent with the response schema; guides reference real commands |
| Spec update | `update-spec.py` diff on a fixture spec pair; registry re-validation fails on removed/changed operations |
| **Security — path injection** | For every path param of every command, the §6.4 payload set; assert `invalid_arguments` and no request recorded; origin+path assertion |
| Params/schema | Schema generation for every command; validation errors name valid options; one-of-required; `pattern`; `maxItems` |
| Okta client | Token refresh once under concurrency; DPoP proof claims (`htm`, `htu`, `ath`, fresh `jti` per request and per pagination hop) and nonce retry at token and resource endpoints; 429 wait from `Date` header, retry once, cap → `rate_limited`; global in-flight cap; deadline cancels in-flight requests |
| Pagination/budget | `link`, `body_links`, `link_or_body`, `items_key`; cross-origin and cross-path next links refused (incl. encoding-variant paths); item/byte/deadline caps mid-page; resume delivers every item exactly once on an unchanged list; post-`select` byte measurement |
| Cursor | Tamper (every character), wrong subject, wrong args, expired, wrong key, malformed signed payloads; absolute URL in path params rejected and in the query kept a query; path-injection payloads in path params; first-page truncation; resolved path params reused on resume; resume delivers every item exactly once across item and byte caps |
| Resolver | ID short-circuit; exact login match; not found; runs after policy denial check (no Okta request on a forbidden call) |
| Policy | Matching, deny precedence, wildcard vs sensitive, `include_sensitive`, ID-only groups, empty claim; pilot policy loads clean (full example policy after Phase 5) |
| Auth | Forged signature, `alg=none`, wrong `iss`/`aud`, expired, missing scope, `kid` refetch limits, malformed groups, missing `uid`; cold JWKS → 503; dev-mode refusals (HTTP, production) |
| Scrub | Fixture responses containing every `scrub.yaml` path |
| Fixtures | Default per-command fixtures generated from spec response schemas/examples (`scripts/gen-fixtures.py`); real dev-org recordings only for endpoints with known gotchas, passed through `scripts/sanitize-fixture.py`; a CI hygiene test fails on non-`example.*` email domains or org hostnames other than `example.okta.com` in `tests/fixtures/` |
| Integration | Full ASGI app + mock AS + mocked Okta: 401/403, both PRM URLs, per-principal `tools/list` with `cacheScope: "private"`, call-time denial, limits |
| Protocol | SDK client / Inspector smoke over Streamable HTTP at 2026-07-28 and 2025-11-25; `structuredContent` and annotations present |
| Container | Build; non-root; read-only FS; health endpoints; no tests/docs/keys in image |
| E2E (manual, dev org) | Path A with real clients; groups claim; revocation after expiry; per-domain smoke under the role the scope table names (V6) |
| Dev cross-check (manual, not CI) | Optional script diffing representative commands against the okta-skills CLI on the dev org |
| Hygiene | `ruff check`, `ruff format --check`, `pyright`, `pytest`, `uv lock --check`, `pip-audit` in CI |

---

## 15. Plan, effort, and verification

| # | Milestone | Verified by | LOE | Status (plan) |
|---|---|---|---|---|
| M0 | Repo bootstrap: `pyproject.toml`, `uv.lock`, `AGENTS.md` (+ `CLAUDE.md` → `@AGENTS.md`), CI workflow. Spikes: SDK v2 stateless Streamable HTTP with per-request principal, per-principal `tools/list` with `cacheScope`, both protocol revisions, `httpx` vs `httpx2` (V5); Okta dev org: groups claim (IDs), `uid`/`sub`, `resource` handling, discovery, loopback redirects, DPoP requirement (V1, V9–V11, V13, V15) | CI green on an empty package; demo with two users seeing different tool lists; written V-item findings | 5 d | ◐ 0.6: target clients other than Claude Code |
| M1 | Spec pinning + `update-spec.py`; registry model/loader/spec resolution; JSON Schema generation; coverage inventory classifying every okta-skills catalogue entry (minus ai-agents) | Registry tests green on 2 domains; coverage report checked in; effort re-estimated | 4 d | ☑ |
| M2 | Okta client: token providers, DPoP, pagination (all modes), 429 retry, in-flight cap, deadlines; params/URL builder with injection controls; resolver; executor, output options, scrub, envelope, cursors | Client, pagination, budget, cursor, injection suites green | 6 d | ☑ |
| M3 | Registry authoring for all simple/resolved commands across 23 domains, with classification, `arg_rules`, generated fixtures (recorded only for gotcha endpoints) | Registry CI checks green; fixture test per command; coverage report shows simple+resolved complete | 7–9 d | ◐ V6 open for a few scopes |
| M4 | stdio dev mode; HTTP app, PRM (both URLs), JWT verifier, 401/403, health; policy engine/loader, per-principal tool lists, call-time enforcement, `okta_help`/`okta_status`; resources | Auth, policy and integration suites green; Inspector smoke | 4 d | ◐ 4.6: Claude Code done (TLS, option B refresh); other clients |
| M5 | Audit log, per-principal limiter, error mapping | Audit/limit tests | 1 d | ☑ |
| M6 | Dockerfile, compose, config validation, runbook (exposure decision, kill switch, Okta setup) | Container tests; fresh-machine bring-up from the runbook | 2 d | ☑ 7.2, 7.3, 7.4 |
| M7 | Hardening, `/security-review` on §12.2 paths, client compatibility matrix, E2E | Findings resolved; matrix and E2E checklist signed off | 3–4 d | ◐ 8.1, 8.3, 8.3.2, 8.4, 8.4.1 ☑; 8.2, 8.2.1, 8.3.1 open |
| M8 | Composite mechanism (`handler:` + `uses:`) and `diagnostics login-failures`, pulled forward from post-v1 (§0.0) | Handler, composite and loader suites green; live check with simulated failures | not in r4 | ◐ 9.1: slice 1's live check done (IdP and threat events untested live); per-slice reviews and live checks of slices 2–3 open |
| | **Total (v1)** | | **≈32–35 d** (r4 estimate, excluding M8; actual effort wasn't tracked) | |
| Post-v1 | Composite handlers on demand (batch `get-factors`/`get-enrollments`, `policies get-rules` multi, `--member-of` for `logs count`/`timeline`); Path B; metrics | Per item | 4–6 d for the handler set; others TBD | ☐ plan backlog |

M3 is the least certain line. The step 1.5 inventory (`docs/coverage/report.md`) counts 206 catalogue commands: 170 simple, 30 resolved, 4 composite (post-v1), 2 excluded. That leaves 200 commands, about 25 a day, plus a domain guide per domain. They map to 198 registry entries, since `users search` and `groups search` are arguments of `list` (one command per operation). Only 5 commands (2.5%) are gotcha endpoints that need a recorded fixture; the rest use generated ones. 53 commands paginate (10 of them `link_or_body` over a wrapped list), and 12 need an `items_key`. Two of the gotchas (`listJwk`, `listOAuth2ResourceServerJsonWebKeys`) return `{"keys": [...]}` where the spec says a list; step 5.4 added `response_override: {kind: wrapped}` for them (`listJwk` waits for a live recording, as its spec example shows a third shape).

---

## 16. Risks and items to verify

| ID | Risk / unknown | Impact | Plan |
|---|---|---|---|
| V1 | `groups` claim (IDs) present on access tokens; behavior past 100 groups | Core authz | **Verified 0.5:** IDs of the user's `mcp-okta-*` Okta groups only. Past 100 untested; fallback (service-app group lookup) designed only if needed |
| V2 | Okta configuration for a self-hosted resource server as ID-JAG audience | Path B (future) | Deferred with Path B |
| V3 | Client registration: pre-registered vs DCR vs CIMD | Onboarding | Start with pre-registered public clients; check each target client in spike 0.6 and record in the compatibility matrix. **Open:** Claude Code works pre-registered (0.6, 4.6); the other target clients are unchecked |
| V4 | `.manage ⇒ .read` scope implication | Capability gate | **Closed (step 3.2): not modeled.** `OKTA_SCOPES` can't hold `.manage`, so nothing held implies anything; GET operations that accept only `.manage` are unavailable |
| V5 | MCP SDK v2 and revision 2026-07-28: stateless per-request principal in low-level `on_*` handlers, `cacheScope`/`ttlMs` on list results, back-compat with 2025-11-25 clients, built-in resource-server auth helpers, `httpx` vs `httpx2` and the matching test mock. | Implementation shape | **Verified 0.4** ([decisions log](../decisions-log.md)): SDK v2 pinned exact, both revisions served, `httpx2` for the Okta client |
| V6 | The narrowest standard role under which each scope's endpoints succeed (recorded in the `okta-setup.md` scope table) | Service-app role | Per-scope smoke in dev org, Read-only Administrator first. **Open:** a role is recorded for the 38 scopes in `SCOPE_ROLES` (10 need more than Read-only Administrator); the `okta-setup.md` table names the commands whose role isn't shown |
| V8 | Spec accuracy: wrong/missing `security` scopes (empty scopes are now a load error), operationIds that change between spec releases, parameters undocumented in the spec | Registry correctness | `okta_scopes_override` with comments; spec-update diff review; dev-org smoke |
| V9 | Okta custom AS handling of RFC 8707 `resource` | Path A | **Verified 0.5:** ignored; `aud` is always the AS audience. Dedicated AS required |
| V10 | Target clients that only try RFC 8414 path-insertion discovery | Which clients connect | **Verified 0.5:** Okta serves the path-insertion URL; no incompatibility |
| V11 | Static `client_id` support; loopback redirects; DCR availability | Which clients connect | **Verified 0.5:** exact redirect match (port and host); DCR admin-gated. Per-client results in the compatibility matrix (0.6, 4.6) |
| V12 | Path B confidential-client prerequisites; product naming/availability | Path B (future) | Deferred with Path B |
| V13 | `uid` vs `sub` semantics; claim expression emitting IDs of Okta-mastered `mcp-okta-*` groups | Identity; authz | **Verified 0.5:** `uid` = user ID, `sub` = login; expression emits IDs |
| V14 | Which "normal" endpoints return secrets | Data exposure | Dev-org review of every `get`/`list`; extend `scrub.yaml` |
| V15 | Whether the service app requires DPoP by default; Okta nonce behavior at token and resource endpoints | Service auth | **Verified 0.5:** on by default in the console, off through the API; token endpoint requires a nonce. DPoP on by default in the server |
| V16 | Okta lets an OAuth service app's share of each rate limit be capped (Application Rate Limits), and the cap applies to `private_key_jwt` client-credentials tokens | Blast radius on other integrations | Check in the dev org with step 6.2; record the chosen share in the runbook. **Confirmed** 2026-11-23: on `/api/v1/groups` a 100% share gave `X-Rate-Limit-Limit: 500`, a 10% share gave `50` and 429 from the 51st request in the minute; runbook §2 and §4.9 size the server's own limits to fit inside the share |
| L1 | ~~License for this repo~~ **Decided 2026-10-23:** Apache-2.0 + Commons Clause, same as okta-skills (free to use; may not be sold). Re-authored `SKILL.md` text is compatible (same licensor, same terms) | Distribution | Keep attribution to okta-skills in `resources/`; `pyproject.toml` declares `LicenseRef-Commons-Clause-Apache-2.0` and ships `LICENSE` and `NOTICE` (§11.1) |
| R1 | Prompt injection via Okta data; exfiltration by client's other tools | Data exfiltration | `untrusted` envelope, `readOnlyHint`, client isolation guidance. Residual accepted |
| R2 | Okta logs cannot attribute humans | Forensics | Audit log + SIEM |
| R3 | Group removal not immediate | Revocation lag | Short token TTL |
| R4 | Behavioral drift from okta-skills (missed gotchas) now that code isn't shared | Correctness | §3 gotcha list as tests; optional dev cross-check; coverage report |
| R5 | Reimplementation volume (M3) larger than estimated | Schedule | Generated fixtures; re-estimate after step 1.5; ship by domain, prioritizing domains used by the first roles |
| R7 | Anyone who can manage membership of a role group can grant themselves that role; the server only sees the resulting claim | Privilege escalation through the shared service app | Okta-side controls in §8.2; runbook checklist and System Log alert (plan 7.3). Residual accepted once those are in place |
| R6 | A single 429 retry with no per-bucket pausing starves under heavy shared use | Throughput | Logged 429 events show whether per-bucket handling is needed (deferred) |
| R8 | Redaction is by key name: secrets in string values (System Log) and sensitive data in custom profile attributes reach any role allowed the command (§12.1, §12.4) | Data exposure | Runbook §1 tells operators; the live-org secret canary (plan 8.2.1) watches for new secret-like keys; per-role field redaction is future work. Residual accepted |

Future work: Path B (XAA), more composite commands (§5.6), per-bucket 429 handling, `/metrics`, ai-agents with a separate credential, shared rate limiting across replicas, per-role field redaction, DPoP/mTLS-bound user tokens, Helm chart, multi-org.

---

## 17. Alternatives considered

| Alternative | Why not (for now) |
|---|---|
| **Wrap okta-skills scripts (r2 design)** | Couples this repo to another repo's internals and release cadence; needs patches upstream; inherits argparse option-injection and thread/contextvar complexity. Rejected by the independence decision. |
| **Vendor a pinned copy of okta-skills `shared/` + scripts** | Keeps structural parity but carries a fork that drifts silently, keeps the argparse attack surface, and still needs the r2 seams applied to the copy. |
| **Generate tools mechanically from the whole OpenAPI spec** | Fast coverage, but ~290 GET ops with no domain grouping, classification or gotcha handling; the registry approach uses the spec for mechanics and humans for classification. |
| **Fork Okta's open-source `okta-mcp-server`** | A different goal: this design wants a read-only server with per-user, group-driven authorization over one shared credential, generated from the spec. Not evaluated in depth. Ideas borrowed: scope-aware pruning, cursor pagination, status tool. |
| One MCP tool per command (~250) | Context cost and tool-selection accuracy collapse. |
| Discovery meta-tools (`search_operations`/`call_operation`) | Weaker model reliability, awkward per-tool authorization. Revisit if 27 tools is too many for some clients. |
| Per-user delegated Okta tokens | Strongest least-privilege and native attribution, but requires every user to hold Okta admin roles. Candidate hybrid for sensitive domains later. |
| Embedded authorization server | Makes us a token issuer; only if Okta cannot be the resource AS. |
| Synchronous `requests` + threads | r2's model; async gives real cancellation and simpler context propagation. |
| HTTP dev mode on loopback | Exposed by any tunnel or local proxy; stdio covers local development (§8.6). |

---

## Appendix A — Example flow (helpdesk user)

1. Client connects, gets `401` + PRM → completes Path A → token with `groups: ["00g1helpdsk000000000"]`.
2. `tools/list` (`cacheScope: "private"`) → `okta_users` (all normal commands + `get-factors`, `get-enrollments`), `okta_groups`, `okta_apps` (4 commands), `okta_help`, `okta_status`.
3. `okta_users {command:"get-groups", args:{user:"jane@example.com"}, select:"id,profile.name"}` → permitted → resolver maps login → `00u…` → `GET /api/v1/users/00u…/groups` (paginated, DPoP proof per request) → envelope → audit line.
4. `okta_users {command:"get-factors", args:{user:"jane@example.com"}}` → permitted (explicitly named) → `GET /api/v1/users/00u…/factors`.
5. `okta_logs {command:"list", …}` → not listed; a forced call returns `forbidden_by_policy` without any Okta request.

## Appendix B — Sample access-token claims

```json
{
  "iss": "https://example.okta.com/oauth2/aus1abcdEFGH",
  "aud": "https://mcp.example.com/mcp",
  "sub": "jane@example.com",
  "uid": "00u1abcDEFghiJKLm0h7",
  "cid": "0oa1clientAPPid",
  "scp": ["okta-mcp"],
  "groups": ["00g1helpdsk000000000"],
  "iat": 1760000000, "exp": 1760001800
}
```

The `groups` claim carries IDs of Okta-mastered `mcp-okta-*` groups (§8.2; the prefix is `group_prefix` in the setup tools).

## Appendix C — Okta setup runbook (outline; verify against current Okta docs)

Steps 1–4 are automated by `scripts/okta-setup.py` or the `terraform/okta/` module ([guide](../okta-setup.md)). The operator's version, with deploy, rotation and kill-switch steps, is [`docs/runbook.md`](../runbook.md).

1. **Dedicated custom AS** (creating one needs the API Access Management add-on in production orgs; [prerequisites](../okta-setup.md#prerequisites)): audience `MCP_PUBLIC_URL`; scope `okta-mcp`; `groups` claim on the access token emitting **IDs** of Okta-mastered `mcp-okta-*` groups (V13; prefix configurable); access-token lifetime ≤30 min; rule scopes include `offline_access`; refresh tokens off (A) or rotating with bounded lifetimes (B, §8.3); access policy limiting clients/users.
2. **Groups:** create role groups; copy their IDs into the policy (names as comments); keep them out of delegated admins' resource sets and out of group rules, and alert on membership changes (§8.2).
3. **Service app:** API Services app, `private_key_jwt` (upload public JWK, note `kid`), "Require DPoP" on (the console default; turn it on explicitly if the app was created through the API, V15); grant only intended `okta.*.read` scopes; assign the role the scopes need (§10: Read-only Administrator unless a scope needs Org or Super Administrator, per the [guide](../okta-setup.md)'s table) or a custom role; store the private key as a container secret.
4. **Clients:** register approved MCP clients as public OIDC apps (PKCE, exact redirect URIs); allow them in the AS access policy; assign them an authentication policy that requires MFA (§8.2). Cap the service app's rate-limit share (§10).
5. **Server:** fill `docker/compose.example.yaml`; mount the policy file read-only; place behind TLS; verify `/readyz`, both PRM URLs, and `tools/list` per role with test users.
