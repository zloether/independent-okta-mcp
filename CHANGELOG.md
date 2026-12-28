# Changelog

Changes an operator or user of the server would notice. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); what counts as breaking, and how it is marked, is in [`docs/versioning.md`](docs/versioning.md). The reasons behind design decisions are in the [decisions log](docs/decisions-log.md).

## Unreleased

## 0.8.0 - 2026-12-28

No breaking change: a policy, configuration or client that works with `0.7.0` works unchanged, and no existing command needs a new scope or a broader admin role.

**Some roles that use `"*"` gain commands on upgrade** ([versioning](docs/versioning.md#new-commands-and-)). Nothing in your policy changes, and `--check` doesn't report it. If a role shouldn't have one of these, list its commands instead of `"*"`, or add a `deny`.

| A role with | Gains |
|---|---|
| `apps: ["*"]`, and `apps` or `"*"` in `include_sensitive` | `list-jwks` (sensitive) |
| `devices: ["*"]`, and `devices` or `"*"` in `include_sensitive` | `get-enrollments`, `get-capabilities`, `get-os-account-capabilities` (all sensitive) |
| `"*": ["*"]` | The `customization` domain, each command once you grant its scope. The four above too, with their domains or `"*"` in `include_sensitive` |

In the example policy, only platform-admin gains commands.

### Added

- `customization`, a new domain (19 normal commands): brands, themes, the custom sign-in, error and sign-out pages, well-known files, email and SMS templates, and custom and email domains.
  - It needs `okta.brands.read`, `okta.templates.read`, `okta.domains.read` and `okta.emailDomains.read`; each command stays hidden until you grant its scope. Read-only Administrator is enough for them ([okta-setup](docs/okta-setup.md#service-app-scopes-and-admin-roles)).
  - Run against a trial org with only Okta's defaults. Not yet seen live: custom pages, well-known files, customized emails, email domains and custom domains. Okta refused `get-email-settings` and `get-custom-email` there with 403, even to a Super Administrator; the org's plan is the likely cause.
  - Unpublished page drafts, Okta's default pages and emails, and rendered email previews aren't included.
- A reference embedder for running behind a LiteLLM gateway, with users signed in to LiteLLM and no Okta user token: [`docs/embedding-litellm.md`](docs/embedding-litellm.md) and [`examples/litellm/`](examples/litellm/). It imports only `okta_mcp.embed`.
- Four sensitive commands that need no new scope.
  - `apps list-jwks`: the public keys registered on an OAuth client.
  - `devices get-enrollments`: the authenticators enrolled on a device. `devices get-capabilities` and `get-os-account-capabilities`: whether a device or OS account is ready for Platform SSO, Device-Bound SSO and other device features. They need an Okta feature, Early Access: turning on Device Visibility enabled them on a trial org ([okta-setup](docs/okta-setup.md#service-app-scopes-and-admin-roles)). `get-os-account-capabilities` hasn't been seen with a real OS account.

### Changed

- `okta.agentPools.read`, `okta.eventHooks.read`, `okta.inlineHooks.read` and `okta.trustedOrigins.read` need only Read-only Administrator, not Super Administrator ([okta-setup](docs/okta-setup.md#service-app-scopes-and-admin-roles)). If they were the only reason your service app has the broader role, `okta-setup.py check` now asks you to remove it, and Terraform assigns the narrower one. `okta.features.read` and `okta.oauthIntegrations.read` do need Super Administrator.
- Four warnings from the MCP guides now reach the model without reading a guide, which clients and gateways that support only tools can't do:
  - `okta_logs`: the name on a failed sign-in is whatever was typed, so it may be no account.
  - `okta_users` and `okta_devices`: users name their own devices, so a display name proves nothing, and other profile values are what the device reported. `users get-devices` now also shows `device.profile.managed` by default.
  - `okta_security`: an error reading a setting doesn't mean it is off.
  - `diagnostics login-failures`, when nothing failed: a new entry in `notes` says that an MFA prompt the user never answers may log no failure.
- The Cognito example (`examples/cognito/cognito_example.py`) no longer refuses valid users when: a key fetch from Cognito is slow (it could also repeat on every request); the first fetch fails (they waited a minute); one key in the list is malformed; or their login has a stray space or other bad character. It also stops trusting its keys when Cognito publishes an empty key list. If you copied it, copy all of `CognitoVerifier`, the new `display` function and the constants at the top again.

## 0.7.0 - 2026-12-24

No breaking change: a policy, configuration or client that works with `0.6.0` works unchanged.

**Roles that use `"*"` gain commands on upgrade.** Nothing in your policy changes, and `--check` doesn't report it. This is how `"*"` is meant to work, and later releases will add more ([versioning](docs/versioning.md#new-commands-and-)). If a role shouldn't have one of these, list its commands instead of `"*"`, or add a `deny`. With only the Okta scopes `0.6.0` could use:

| A role with | Gains |
|---|---|
| `users: ["*"]` | `get-group-rules` |
| `policies: ["*"]` | The seven history and branch commands |
| `diagnostics: ["*"]` | `app-access`: for any user and app, their status, the user's login, the assignment, and the names of the app's groups, group rules and sign-on policy, even if the role has no `users`, `apps`, `groups` or `policies` |
| `logs: ["*"]`, and `logs` or `"*"` in `include_sensitive` | `count`, `timeline`, `list-streams`, `get-stream` (all sensitive) |
| `"*": ["*"]` | All of the above; the `logs` ones only with `logs` or `"*"` in `include_sensitive` |

Other new commands, in `agent-pools`, `hooks`, `security`, `org-settings` and `apps`, stay hidden until you grant their new scopes. The example policy's helpdesk, directory-reader, security-analyst and platform-admin roles all gain commands.

**Not yet run against a live org that has the data:** agent pools, API service integrations, log streams, policy history and branches, and the breached-credential setting. They are tested against a mocked Okta built from its published spec.

### Added

- New commands for parts of Okta the server couldn't read. **Roles with `"*"` for a domain get its new normal commands on upgrade.** Except for `policies`, whose scope you may already grant, and `logs`, each needs a scope that is new to the server and stays hidden until you grant it. The setup tools can grant all but `okta.breachedCredentialProtection.read`, and ask for Super Administrator for the rest, the only role they were checked under ([okta-setup](docs/okta-setup.md#service-app-scopes-and-admin-roles)).
  - `policies` (normal): `list-history`, `get-history`, `get-history-rules`, `list-branches`, `get-branch`, `get-branch-rules`, `get-branch-rule`. They show past, staged and draft versions of app sign-in policies, **and the live one**: a role's `deny` of `get`, `get-rules` or `get-rule`, and its `fields` limit there, hold for the matching ones of these too. In embedded mode your authorizer decides on each, and must set the same limit itself.
  - `security` (normal): `list-trusted-origins`, `get-trusted-origin` (`okta.trustedOrigins.read`), `get-breached-credential-config` (`okta.breachedCredentialProtection.read`).
  - `org-settings` (normal): `list-features`, `get-feature`, `list-feature-dependencies`, `list-feature-dependents` (`okta.features.read`).
  - `agent-pools`, a new domain (normal): on-premises AD, LDAP and other agents and their updates (`okta.agentPools.read`). Only a role with `"*": ["*"]` gets it on upgrade.
  - `logs list-streams`, `get-stream` (sensitive, `okta.logStreams.read`): where the System Log is sent. **A role with `logs: ["*"]` and `logs` in `include_sensitive` gets them on upgrade**, if the service app has the scope.
  - `hooks`, a new domain (sensitive): event hooks, inline hooks and hook keys (`okta.eventHooks.read`, `okta.inlineHooks.read`). Header values are redacted, and endpoint URLs are cut to their host. Okta answers HTTP 500 for a `key_id` it doesn't know, so `get-public-key`'s error says to check it.
  - `apps list-integrations`, `get-integration` (sensitive, `okta.oauthIntegrations.read`): API service integrations and their granted scopes. `properties` are redacted.
- `diagnostics app-access` (normal): why one user has one app, or doesn't. For an assigned user, each path that grants the app (direct, or each group with what manages the membership: a group rule, a directory import, or no rule found); otherwise the app's groups and the rules that fill them. Also flags an inactive user or app and an unfinished or failed provisioning. It needs `okta.users.read` and `okta.apps.read`, and uses `okta.groups.read` and `okta.policies.read` if granted. **A role with `diagnostics: ["*"]` gets it on upgrade**, and with it the names of the app's groups, group rules and sign-on policy, whether or not the role has those domains; rule expressions are never returned. List the commands instead of `"*"`, or add a `deny`, if a role shouldn't have it.
- `users get-group-rules` (normal): the group rules that manage one user's membership in one group; it needs `okta.groups.read`. A role with `users: ["*"]` gets it on upgrade.
- `docker/policy.example.yaml`: the helpdesk role allows `diagnostics app-access`.
- `logs count` (sensitive): how many System Log events have each value of one attribute (`count_by`: `eventType`, `outcome.reason`, `client.ipAddress`, …), in a window (default: 7 days) and optionally under a `filter`, counted on the server from at most the newest 9,999 events. A count that couldn't read them all says so first. `count_by` needs what a filter on that attribute needs: the role's `search_attributes`, and its field limit if it has one.
- `logs timeline` (sensitive): one user's newest events (at most 200; default window: 24 hours) as short rows in time order: event type, outcome, app or other target, and the IP address when the user acted. `leave_out_token_grants` (off by default) leaves out successful OAuth access, ID and refresh token grants, so they don't use up the 200; the result then says they were left out and never calls itself complete. It leaves out no failed grant, but Okta records most of those against the client app, not the user, so look for them with `logs list` or `logs count`.
- **On upgrade, a role with `logs: ["*"]` (or `"*": ["*"]`) and `logs` (or `"*"`) in `include_sensitive` gets both.** Neither shows an event field the role can't see in `logs list`: a `fields` limit on `logs list` holds for both, and a role that denies `logs list` denies both. In embedded mode your authorizer must allow them, and its field limit names event fields for them.

### Changed

- The tool list is about 14% smaller for a caller with every command: shorter descriptions of the parameters all tools share, and no alignment spaces. Tools, commands and arguments are the same.
- `diagnostics login-failures` no longer fails with `timeout` because one optional lookup is slow. Each group of optional lookups may use half of the time left; one that runs out is listed in `skipped` and the rest of the result stands. A slow read of the user or of their events still fails the call.
- `diagnostics login-failures`: `app_assignment` no longer passes when the app itself couldn't be read (it has no `pass`, and `skipped` has `app_status`); a rule isn't reported as "not found" when a policy list couldn't be read; and the headline no longer says there were no failed sign-ins when the event read was cut or the shortname search failed.
- `diagnostics login-failures`: the policy evaluation reads the risk level and behaviors a policy event carries only in `logOnlySecurityData`, as `causes` already did. A risk condition it called undecided ("the event carries no risk level") can now pass or fail, and `detected` lists the behaviors.

## 0.6.0 - 2026-12-16

Four breaking changes. Access tokens carrying `cnf` (such as DPoP-bound) are refused with 401; `MCP_ALLOWED_CLIENT_IDS=*` is refused when `MCP_ENV=production`; cursors are always sealed, so cursors issued before the upgrade are refused (run the command again without one); and an Okta error or 429 on a later page of a list now returns the rows read with `truncated: upstream_error` instead of failing the call. The policy file and the other environment variables are unchanged from `0.5.0`. Also: `scrub.yaml` redacts named URL parameters (`token`, `code`, `SAMLResponse`, …) inside any string; `okta_status` shows the org it reads; a list cut by a stray next link says so; `diagnostics login-failures` evaluation fixes and a guide section on who wrote each field; and the release attaches a digest-pinned `compose.example.yaml`.

### Added

- Lists: `truncated` has a new value, `upstream_error`: an Okta error or 429 on a later page; the rows already read are returned with a `next_cursor` that retries the failed page (see the **Breaking:** entry under Changed).
- The release attaches `compose.example.yaml` pinned to its own image digest. A tag's own copy pins the previous release ([runbook §1](docs/runbook.md#1-before-you-start)).
- `scrub.yaml` gains `query_params`: in any string, the value of a named URL parameter (`token`, `code`, `SAMLResponse`, `id_token_hint`, …), plain or percent-encoded in a nested URL, is redacted up to the next plain `&`, `#` or whitespace, so the rest of a nested URL goes with it (also for `name=value` in prose; a qualified name, as in the Okta expression `user.code=="x"`, is left intact; an empty value stays empty). Secrets elsewhere in a string are still returned ([runbook §1](docs/runbook.md#what-redaction-doesnt-cover)).
- `okta_status` includes `org_url`, the Okta org the server reads (`OKTA_ORG_URL`), so a caller can tell which org a deployment answers for. Embedded mode: `build_app(show_org_url=False)` leaves it out ([`docs/embedding.md`](docs/embedding.md#configuration)).

### Changed

- **Breaking:** access tokens carrying `cnf` (sender-constrained, such as DPoP-bound) are refused with 401. The server doesn't check the proof, so such a token was being used as a bearer token.
- **Breaking:** `MCP_ALLOWED_CLIENT_IDS=*` is refused when `MCP_ENV=production` (`--check` and startup exit `2`). List the MCP client apps' IDs.
- **Breaking:** an Okta error or 429 on a later page of a list no longer fails the call with `upstream_error` or `rate_limited`. The call succeeds with the rows read and `truncated: upstream_error`. A first-page failure, and a next link off the org, still fail as before.
- **Breaking:** cursors are always sealed (AES-256-GCM), not only in embedded mode, so a role whose field limit hides `id` can't read IDs from a cursor. Cursors issued before the upgrade are refused (`invalid_arguments`, "cursor is not valid for this call"); run the command again without one.
- Lists: a command the registry reads whole (`paginate: none`) whose Okta response has a next link anyway is now reported cut (`truncated: non_resumable`, with a warning that the list is incomplete); before, it looked complete.
- `diagnostics login-failures`: an ASSURANCE rule's `factorMode: 2FA` is checked against the user's factor classes, not passed. Network conditions on connection type, and zone conditions that name no zones, are reported as not evaluated instead of matched. A denial older than the user's 50 most recent verify events says so instead of reporting no verify. An Okta failure in an optional lookup is listed as a skipped check, and a bug fails the call instead of being hidden.
- Embedded mode: an ID passed to `users get-groups`, `get-apps`, `get-blocks`, `get-idps` or `get-linked-objects` (endpoints that also take a login) is looked up as a user first, so the call-time grant decides on the user the endpoint will read. One more Okta request per such call.
- Startup loads the pinned spec from a JSON copy of the YAML (`data/specs/management-minimal.json`), checked equal by the tests: about half the load time.
- The `okta://guide/diagnostics` guide has a "Who wrote a field" section, as the logs guide does: which `login-failures` fields the server wrote, which Okta recorded, and which anyone signing in can set (`user_agents`, `unknown_user` and `ambiguous_shortname` failures), so a model doesn't read planted text as the server's verdict.
- Every workflow's `uv` is the image's (`0.13.14`).
- `scripts/okta-setup.example.yaml` and `terraform/okta/terraform.tfvars.example` use Claude Code's `http://localhost:8765/callback` redirect. [`docs/okta-setup.md`](docs/okta-setup.md) lists the scopes the setup tools don't grant (realms, device integrations, user risk, bot protection), whose commands stay hidden until granted by hand.
- Docs: a runbook quick path and a table of the variables to set; `MCP_ENV=production` for package and embedded installs; [`docs/releasing.md`](docs/releasing.md) protects `main` with no bypass; issue templates and a code of conduct.
- [`docs/versioning.md`](docs/versioning.md): the fields inside a composite command's result (today `diagnostics login-failures`) are no longer part of the interface: they may change in a minor release, before and from `1.0`, listed under **Changed** with the old and new paths. Its name, arguments, envelope and error codes stay covered. If a field limit (`fields` in `policy.yaml`, or `Allow(fields=...)`) or code names paths in that result, check them after each upgrade. A security fix may now also change an error code or other interface it needs, still marked **Breaking:**.
- [`docs/versioning.md`](docs/versioning.md): the Okta exception names its reference, the pinned OpenAPI spec's schemas, then Okta's documentation, and also covers Okta answering differently from what it published: the command follows what Okta returns, marked **Breaking:** if that breaks something.

## 0.5.0 - 2026-12-12

One breaking change, in `diagnostics login-failures`: `policy_evaluation` names apps by their label, as `app.name` and `app.type` in place of `app.displayName`, which held Okta's app type. Update anything that reads that field. Cursors, the policy file and the environment variables are unchanged from `0.4.0`. Also: more login-failure causes and better device reporting; restricting the service app's token requests to a network zone; embedded mode's `Caller.labels` and `Allow.basis`, plus a reference embedder for Amazon Cognito federated to Okta; and runbook guidance for post-quantum TLS at the proxy.

### Added

- A reference embedder for Amazon Cognito federated to Okta, for orgs without API Access Management: [`docs/embedding-cognito.md`](docs/embedding-cognito.md) and [`examples/cognito/`](examples/cognito/) (token verification, Okta groups to commands, discovery, and the Cognito Lambda). It imports only `okta_mcp.embed`.
- Embedded mode: `Caller.labels`, the embedder's names for a caller's access (such as its role names). `okta_status` shows them as `roles` instead of `embedded`, and each audit line adds them as `labels`; `roles` there stays `["embedded"]`. Display only: they grant nothing ([`docs/embedding.md`](docs/embedding.md)). `Allow.basis`, the embedder's reason for allowing a call (the rule or role it matched), is logged as the audit line's `basis` list, one entry per distinct allowing decision; the caller never sees it. An embedded caller granted no command now gets an `okta_status` note pointing at the embedding service, not the standalone note about a policy file.
- Restricting the service app's token requests to a network zone of the server's egress address, recommended where that address is fixed, so a stolen service key is useless off the server ([`docs/okta-setup.md`](docs/okta-setup.md#service-app-network-zone-recommended)). `scripts/okta-setup.py` takes the zone IDs in `service_app.network_zones` (it checks each is an active IP zone with usage Policy, sets the restriction only on an app that accepts requests from anywhere, and never changes one already set); the Terraform module takes `service_network_zones` and checks the zones the same way, at `plan` (at `apply` for a zone created in the same configuration). Neither creates the zone. Without zones, `check` prints a `note` for an unrestricted app and still exits `0`. **Terraform users who set the restriction in the admin console:** list its zones in `service_network_zones` before the next `apply`, or the plan shows it as a change to remove.

### Changed

- **Breaking:** `diagnostics login-failures` names apps by their label everywhere. In `policy_evaluation`, `app.displayName` (which held Okta's app type, such as "Bookmark App") is replaced by `app.name` (the label) and `app.type`; apps under `causes` gain `type`, and their `name` is the label an event recorded for every app, not only the first three (no more app reads for it); an app whose events all recorded "unknown" has no `name`.
- `diagnostics login-failures` reads an iPhone (and an iPad that sends a mobile user agent) as iOS when the event has no device data. Okta names its user-agent OS "Mac OS X (iPhone)", which was read as macOS: macOS-only device assurance policies were applied, their requirements shown as undecided, and the real failure (no assurance policy on the rule covers iOS) was missed. An iPad in Safari's default desktop mode still sends a Mac user agent; without the event's device data it is read as macOS. A user agent OS such as "KaiOS" is no longer read as iOS.
- `diagnostics login-failures` lists each device once, by its ID, each field from the newest event that recorded it (it listed one row per distinct set of attributes, so a device whose signals changed between failures appeared several times). New fields: `changed` (the device fields recorded with different values, name included) and `integrator_error_events` (how many of its events carried an integrator error, when not all did).
- `diagnostics login-failures` finds sign-ins that failed because the user's shortname (the login before `@`, which Okta accepts when no other user has it) wasn't unique: a new cause `ambiguous_shortname`, from a second System Log query (newest 50, counted in `window.shortname_events`, `window.shortname_truncated`). Okta logs those under no user, so they were missing; creating any user with the same shortname, even one not yet activated, causes them. They may belong to another user who shares the shortname, so the cause shows only counts, times and reasons (no IPs, user agents or apps), ranks after the user's own causes, and is a note after the headline, not its "most likely" cause. Matched in the exact case typed, and only since the user last changed (the later of `created` and `lastUpdated`, since a rename may have set the login); a user with neither isn't searched, and `window.shortname_since` says where the search started when that's later than `since`. Not read under embedded mode's per-user grant; when not read, `skipped` says why, and a failed read doesn't fail the diagnosis.
- `diagnostics login-failures` with a login no user has exactly returns a diagnosis instead of `not_found`: `user.found: false` and the cause `unknown_user`, the failed sign-ins that named that login. Only for an email address (an ASCII domain ending in a top-level domain of 2+ letters or a punycode one; a Unicode domain must be given in punycode), matched exactly (case included), and only sign-in events; anything else (an unknown user ID, a shortname, a value that may be a password typed as a username) and any call under embedded mode's call-time grant still answer `not_found`.
- Runbook §3.3 recommends a proxy that accepts only TLS 1.3, preferring the post-quantum key exchange X25519MLKEM768 with classical X25519 as the one fallback, and its server Caddyfile example now has the `tls` block that does it (`curves x25519mlkem768 x25519`). Clients that offer X25519MLKEM768 (Claude Code on Node 24, OpenSSL 3.5) get it; TLS 1.2 and other groups are refused. Post-quantum only (no X25519) is an option, not the recommendation: it locks out the claude.ai connector, which connected on 2026-12-05 and not on 2026-12-07. The one-machine trial example is unchanged.
- The key-generation commands in runbook §2 and §4.4 and `docs/okta-setup.md` make a 4096-bit RSA service key (were 2048). Keys of 2048 bits or more are still accepted; an existing key needs no change until its next rotation. Design §12.5 and `SECURITY.md` state what this does and doesn't protect against: it is not post-quantum.

## 0.4.0 - 2026-12-05

No breaking changes. Audit attribution of record lookups (who viewed which user, group or app, by ID whatever form the caller used) and per-role field limits in `policy.yaml`, with domain guides that say which fields outsiders write. No new commands, so no role's `"*"` widens. Cursors issued by `0.3.0` are refused after the upgrade (below): a client runs the command again, as after a cursor key rotation.

### Added

- `MCP_AUDIT_HASH_KEY` (or `MCP_AUDIT_HASH_KEY_FILE`): a key of its own for the audit log's `hash` mode, so rotating `MCP_CURSOR_KEY` no longer changes audit hashes. Unset, hashes are keyed from the cursor key as before, and startup and `--check` warn in `hash` mode. It must not equal the cursor key. Each `hash`-mode audit line has a new field, `key_id`, naming the key that verifies it ([runbook §4.6](docs/runbook.md#46-audit-log)). Setting the key changes hashes from then on, as a rotation does.
- Audit log fields for investigating who viewed a record ([runbook §4.6](docs/runbook.md#investigating-a-lookup)): `targets`, the ID each path argument named, the same whether a user was given by ID, login or shortname (hashed in `hash` mode); `okta_request_ids` (Okta's `X-Okta-Request-Id`s, up to 10, then `okta_request_ids_truncated`); and on a resumed page `parent_request_id`, the first page's `request_id`.
- `MCP_AUDIT_RESULT_IDS` (default `false`) and `MCP_AUDIT_RESULT_IDS_MAX` (default 100, at most 250): log the IDs of the items each call returns as `result_ids`, hashed in `hash` mode, with `result_ids_truncated` past the cap.
- `fields` in `policy.yaml` (optional, per role): per domain and command, the only fields of each result item the role sees, as embedded mode's `Allow.fields`. `select: "*"` and `links` can't widen it. Under a limit the role can't use `q`, a reviewed `filter` (such as `groups list`'s), a sensitivity-raising argument, or a search, filter or sort expression on a field the limit hides; plain arguments such as `type` or `status` filters still work; `okta_help` shows the limit. Use it to keep fields outsiders write, such as a failed sign-in's username and user agent, away from roles that don't need them ([runbook §3.5](docs/runbook.md#35-tell-your-users)). Policies without it behave as before.
- The logs, users, devices, apps, groups, authenticators and identity-providers guides say which fields Okta records and which users, admins or anyone on the internet write, and tell the model to identify accounts by ID and to treat a field that claims an event is benign as data.
- `okta-mcp audit-hash`: prints the hash a `hash`-mode line holds for each value, and the key's `key_id`, from the audit key file, for finding a user's lines without reimplementing the hash.

### Changed

- Cursors carry the first page's request ID (format version 2). Cursors issued before the upgrade are refused as not valid; clients run the command again, as after a cursor key rotation.

## 0.3.0 - 2026-11-30

Embedded mode and a `users get` security fix, with one breaking change (below). The release candidate `0.3.0rc1` (TestPyPI, a GHCR `0.3.0rc1` tag and a GitHub pre-release) only tested the pipeline and had the same entries; use `0.3.0`.

### Added

- Embedded mode, [`docs/embedding.md`](docs/embedding.md): `okta_mcp.embed.build_app` serves the same app behind your own identity provider and permission service, in place of Okta OAuth and `policy.yaml`. The permission service is asked on every request what a caller may see, and again before every call, a resumed page included; a refusal, error or timeout sends nothing to Okta. It can limit the fields each result returns, and `select: "*"` can't widen that. Under a field limit a search may name only returned fields, and `q` is refused. A user given as a login is decided again by the ID it names. Cursors are encrypted in this mode, and the audit log's `reason` is `provider_refused` for a call the permission service refused. `okta_mcp.embed` is the first supported Python interface, provisional until `1.0`, when it joins the stable interface ([versioning](docs/versioning.md)); a vendor-neutral example is in `examples/embedded/`. Standalone OAuth and `policy.yaml` behave as before. In this mode `users get` takes an ID or an exact login, not a login shortname; a refusal by ID after a login lookup answers `not_found`, as for a login that doesn't exist; and field limits match keys ignoring case. New operational event `embed_provider_failed`.
- `docs/versioning.md`: what a release may change before and from `1.0`, what counts as breaking (commands, arguments, results, error codes, policy file, config, endpoints, container, logs, Okta-side requirements), and that a role allowing `"*"` in a domain gets commands a later release adds there. From the next release, breaking entries start with **Breaking:**, and a release with none says so.

### Changed

- CI and the release workflow build and test the arm64 image on `ubuntu-26.04-arm` (was `ubuntu-24.04-arm`), the same Ubuntu release `ubuntu-latest` now gives the amd64 jobs. The next release's arm64 image is the first built there.

### Security

- `users get` with a value shaped like a user ID (`00u` + 17 characters) answers only with the user that has exactly that ID, or `not_found`. Okta's getUser also reads the value as a login shortname, so a user whose login's local part looked like an ID could be returned for it. Nothing to change in policies.
- **Breaking:** `users get` with an ID no user has answers `not_found` ("no user has that ID or exact login"), not `upstream_error` with Okta's 404 text, so it can't be told apart from the case above. A client that read `upstream_error` with a 404 as "no such user" should read `not_found` for this command.

## 0.2.0 - 2026-11-30

Beta: suitable for initial production use, with no warranty (the README and `SECURITY.md` say what has and hasn't been checked). The commands, policy file format and environment variables are the same as `0.1.1`'s. Before `1.0` a minor version can still rename them; the changelog will say so.

### Added

- The compatibility matrix covers the Claude connector (claude.ai) and ChatGPT (developer mode), with how to configure each. Switching users within one Claude Code session can leave the first user's tool list in place; the server still checks every call.
- `docs/comparison.md`, linked from the README: when to use Okta's own MCP server instead, and how the two differ.

### Changed

- The README's status is Beta; it no longer warns against pointing the server at a production org. `SECURITY.md` keeps the no-independent-human-review disclosure and the no-warranty terms.
- Runbook and setup guide: the admin console's menu paths are corrected (Applications → Applications → the app), and key rotation with `terraform/okta/` is checked (no gap; the apply removes the old key).
- `docker/compose.example.yaml` no longer needs `platform: linux/amd64` on ARM hosts (an arm64 Mac, Graviton): the published image runs there natively.
- The runbook, checked by a deployment on a clean machine: commands to fetch the compose and policy files, verify the image's attestation and generate the service key; `okta-setup.py` run from a checkout of the release's tag; Caddy install and run steps, including a single-machine trial on `localhost`; Docker Desktop on macOS; what to do when a client signs in but the server rejects its token. Snippets no longer carry trailing comments, which interactive zsh runs as a command.
- The README has a usage section: connecting Claude Code, signing in, and what a user sees.
- The README and `SECURITY.md` state that the software comes with no warranty and that users assume all risk (the LICENSE's sections 7 and 8 are the binding terms), and that it has had security reviews by AI models from more than one vendor but no independent human security review.
- `okta-setup.py` `check` and `apply` report more drift on the managed policy rule as `manual`, and then add no groups to it: groups other than the configured role groups, scopes beyond `openid profile email offline_access` and the configured scope (a `*` "any scope" rule included), and an inactive policy or rule. An existing service app with extra grants or admin roles is no longer switched to Require DPoP, as the setup guide said. Rules the tool or `terraform/okta/` created pass unchanged.
- With `MCP_AUDIT_ARGS=full`, an object or array passed as an argument value is logged with the `scrub.yaml` redaction results get, at any depth. Plain string values are logged as before; use `hash` if callers may paste secrets.
- Registry: `users get-enrollments` and `get-enrollment` mark `disclose_identifiers` as reviewed instead of a sensitivity raise that did nothing (both commands are sensitive already). Behavior is unchanged: any role allowed either command may unmask phone numbers. The loader now refuses such a raise.
- Runbook §4.3 and the setup guide: the admin console's Clear User Sessions revoked the user's OAuth tokens too, with no option to keep them (seen on one trial org, 2026-11-28); the API call without `oauthTokens=true` leaves refresh tokens working.

### Security

- No third-party fixes in the image: since `0.1.1` only build tools were updated (uv in the build stage, ruff for development), so the image's Python packages and base are `0.1.1`'s, apart from Debian security updates the build installs. Nothing to check after upgrading beyond the `MCP_AUDIT_ARGS=full` and `okta-setup.py` changes above.

## 0.1.1 - 2026-11-24

### Added

- The image is multi-platform: `ghcr.io/zloether/independent-okta-mcp:0.1.1` is one index of `linux/amd64` and `linux/arm64`, so `docker pull` takes the host's own platform and an ARM host (an arm64 Mac, Graviton) runs it natively. Each platform is built and tested (`tests/container/`, the Trivy scan) on a runner of its own architecture, and carries its own SBOM and BuildKit provenance; the release notes' digest, and the GitHub attestation, are the index's. Pin that digest as before: `gh attestation verify` is unchanged.

### Changed

- `docker/compose.example.yaml` and the runbook run the published `0.1.0` image, `ghcr.io/zloether/independent-okta-mcp:0.1.0`, pinned by digest, instead of building from a checkout; upgrades are a tag and digest bump and `docker compose pull`. The `0.1.0` image is `linux/amd64` only: on an ARM host, set `platform: linux/amd64` (emulated) for it, or pin `0.1.1`. The example moves to `0.1.1` once it is published.

### Security

- No third-party fixes: no Dependabot update (locked dependencies, actions, base image digests) has merged since `0.1.0`, so the image's Python packages and base are the same as `0.1.0`'s, apart from Debian security updates the build installs. Nothing to check after upgrading.

## 0.1.0 - 2026-11-23

The first release: alpha, not for production orgs yet. Before `1.0` a minor version can rename commands or change the policy file format and environment variables. The release candidate `0.1.0rc1` (TestPyPI, a GHCR `0.1.0rc1` tag and a GitHub pre-release) only tested the pipeline and had the same entries; use `0.1.0`.

### Security

- An `expand` value could return what a sibling command returns, to a role the policy refused that command: role targets through `groups`/`users list-roles` `expand=targets/…`, policy rules through `policies list`/`get` `expand=rules`, user classification through `users list` `expand=classification`, device users through `devices list` `expand=user`/`userSummary` (and possibly OS-account `expand=users`), scope details through `authorization-servers list-tokens`/`get-token` `expand=scope`, group names through `groups list-rules`/`get-rule` `expand=groupIdToGroupNameMap`, and possibly group rules through `groups get-members` `expand=group-rules`. Those values are gone; use the sibling commands. If a role of yours holds one of these commands without its sibling, its users could read the sibling's data.

### Changed

- `MCP_MAX_TOKEN_AGE` defaults to 3600 (was 86400): a token issued more than an hour ago is refused. Authorization servers set up with `scripts/okta-setup.py` or `terraform/okta` issue tokens of at most 30 minutes and are unaffected; set the variable for one that issues longer ones (the server logs `token_too_old` when it refuses an unexpired token for its age).
- A failed service token request now logs Okta's error code even when Okta puts it in `errorCode` instead of `error`, with the matching hint (for example `HTTP 400 invalid_client (check OKTA_CLIENT_ID, OKTA_PRIVATE_KEY_FILE and OKTA_KEY_ID …)`). A reply with no code says what it looked like (its JSON key names or media type), never its content.
- `okta.profileMappings.read` needs Org Administrator on the service app, not Read-only Administrator: `schemas get-mapping` got HTTP 403 under Read-only Administrator in the CI org. `scripts/okta-setup.py check` now reports the role as missing, and `terraform/okta` needs `allow_org_admin = true` with that scope. To stay at Read-only Administrator, drop the scope (both mapping commands disappear).
- `scripts/okta-setup.py` no longer uses a role group that existed, with members, before the tool first used it: it reports the group as `manual` until its ID is listed under `reviewed_groups` in the config.

### Added

- Read-only MCP server for the Okta Management API: 24 domains as one tool each, plus `okta_help` and `okta_status`.
- OAuth resource server for an Okta custom authorization server; group-to-role policy file; `okta-mcp --check`.
- Service app access with `private_key_jwt` and DPoP; stdio dev mode.
- Audit log, per-user request limits, JSON operational logs.
- Container image definition and Compose example; Okta setup script and Terraform module.
- `diagnostics login-failures`, a composite command for help-desk roles.
- `scripts/okta-probe.py`: one GET per Management API path with the server's own service app settings, printing each status and Okta error code, to find the admin role a scope needs on your org.
- Install docs for a package install from a release's hashed `requirements.lock` (runbook §3.6); a plain `pip install` is not supported for production. Its `gh attestation verify` accepts only an attestation made by `release.yml` for that tag on a GitHub-hosted runner.
- The package states its license as `LicenseRef-Commons-Clause-Apache-2.0` and ships `LICENSE` and `NOTICE` (the vendored Okta spec's attribution) in the wheel, the sdist and the image.
- `BASE_IMAGE` build argument: build the image on your own Debian or Ubuntu Python base, pinned by digest (a tag is refused).
