# Okta setup

`scripts/okta-setup.py` checks, and optionally creates, everything independent-okta-mcp needs on the Okta side (design Appendix C). Run `check` at any time; it only reads. `apply` creates what is missing after showing you the list and asking.

If you manage Okta with Terraform, use [`terraform/okta/`](../terraform/okta/) instead; see [Terraform](#terraform). It creates the same objects. Pick one tool per org.

## Prerequisites

**A custom authorization server, which needs Okta's API Access Management add-on.** Users sign in to independent-okta-mcp through a custom authorization server, because the org authorization server can't issue access tokens with your own audience or the `groups` claim. Both setup tools create a new one (`okta-mcp` by default). Okta says:

- Custom authorization servers are part of API Access Management, an optional add-on in production orgs.
- Since March 2023, an Enterprise or One-App subscription without the add-on includes only the built-in `default` custom authorization server and can't create new ones. Servers created before then keep working.
- Developer and Integrator Free Plan orgs include it.

To check your org: in the Admin Console, go to **Security → API**. No **Authorization Servers** tab means no custom authorization servers at all. A tab listing only `default`, with **Add Authorization Server** refused, means you can't create one. Okta's code for a missing feature is `E0000015`; when `okta-setup.py` gets it (HTTP 401 or 403) from the authorization-server endpoints, it stops with a note naming the add-on. The exact response on such an org hasn't been seen, so another error is possible. Terraform fails at `apply` with the provider's error. To add it, ask your Okta account team for the API Access Management SKU.

Without the add-on there is no supported path today. Pointing the tools at the built-in `default` server (`authorization_server: default`) would mean changing its audience to `mcp_public_url`, which breaks anything else that validates `api://default` tokens; the script never changes an audience and reports it as `manual`. This hasn't been tried. The alternative the design names (the org authorization server plus a server-side group lookup, design §9.5) isn't built.

## What it manages

| Object | Settings |
|---|---|
| Groups | One Okta group per role, named `mcp-okta-*` (the prefix is `group_prefix`; see [Group names](#group-names)) |
| Public clients | One native OIDC app per approved MCP client: authorization code (plus refresh token with rotation under [option B](#refresh-tokens-option-a-or-b)), PKCE required, no client secret, exact redirect URIs, role groups assigned |
| Custom authorization server | Audience = `mcp_public_url` |
| Scope | `okta-mcp`, implicit consent, published in metadata |
| `groups` claim | On the access token, always included; emits the **IDs** of Okta groups whose name starts with the prefix |
| Access policy `okta-mcp clients` | Applies only to the configured clients |
| Policy rule `okta-mcp groups` | Authorization code only, role groups only, scopes `openid profile email offline_access okta-mcp`, access token ≤30 min; refresh tokens no longer than an access token under option A, or as set in `refresh_tokens` under option B |
| Service app | API Services app, `private_key_jwt` with your public key, **Require DPoP on**, the configured `okta.*.read` grants, and the admin role those scopes need (see [the next section](#service-app-scopes-and-admin-roles)); token requests only from the server's network zone, when you list one ([recommended](#service-app-network-zone-recommended)) |

### Group names

The role groups' names start with a prefix, `mcp-okta-` unless you set `group_prefix` (script config or Terraform variable). The `groups` claim emits the IDs of the user's Okta-mastered groups whose names start with it, and the setup tools refuse group names that don't start with it, compared case-sensitively (whether Okta's match ignores case is unchecked; matching the prefix's case exactly is safe either way). Pick a prefix only your MCP role groups use: a broader one puts more of each user's group IDs in every token, toward Okta's cap on the claim (about 100). It doesn't grant anything by itself; the policy matches IDs. Allowed: 4 to 64 characters, a letter or digit first, then letters, digits, space, `_`, `.`, `:` and `-` (the prefix goes inside a quoted Okta expression, so quotes, backslashes and braces are refused). Okta matches it as a prefix only, so a convention that marks groups by a suffix or a middle part (`Helpdesk-OktaMCP`) needs a hand-written claim expression, which the script then reports as `manual`.

Changing the prefix after setup: Terraform updates the claim in place; the script never changes a claim expression, so it reports the old one as `manual` and you edit it in the admin console (Security → API → the authorization server → Claims). Rename or recreate the groups to match first, or users lose their roles until you do.

## Service app scopes and admin roles

Okta answers a service-app request only when the token's scope **and** the app's admin role both allow it. The scopes you grant (`service_app.scopes`, which become the server's `OKTA_SCOPES`) set which commands the server can offer. The server hides any command whose scope isn't configured. Each scope also needs an admin role broad enough for its endpoints:

| Scope | Narrowest standard role | Commands that need it |
|---|---|---|
| `okta.users.read` | `READ_ONLY_ADMIN` | Resolving a login to a user ID (any command with a `user` argument); `org-settings list-yubikey-tokens`, `get-yubikey-token` (role shown for the list only, with none there); `diagnostics login-failures`, `app-access` |
| `okta.groups.read` | `READ_ONLY_ADMIN` | `groups`; `users get-group-rules` |
| `okta.networkZones.read` | `READ_ONLY_ADMIN` | `network-zones` |
| `okta.apps.read` | `READ_ONLY_ADMIN` | `apps`, except the grant and interclient commands (role not checked for `list-jwks`); `diagnostics app-access` |
| `okta.apps.interclientTrust.read` | `READ_ONLY_ADMIN` | `apps list-interclient-allowed`, `list-interclient-targets` |
| `okta.policies.read` | `READ_ONLY_ADMIN` | `policies` (role unverified for the history and branch commands) |
| `okta.authenticators.read` | `READ_ONLY_ADMIN` | `authenticators` |
| `okta.behaviors.read` | `READ_ONLY_ADMIN` | `behaviors` |
| `okta.logs.read` | `READ_ONLY_ADMIN` | `logs` (`timeline` also needs `okta.users.read`); `diagnostics login-failures` |
| `okta.threatInsights.read` | `READ_ONLY_ADMIN` | `security get-threat-insight-config` |
| `okta.apiTokens.read` | `READ_ONLY_ADMIN` | `api-tokens` |
| `okta.authorizationServers.read` | `READ_ONLY_ADMIN` | `authorization-servers` |
| `okta.idps.read` | `READ_ONLY_ADMIN` | `identity-providers` (role shown for `list` and `list-keys` only) |
| `okta.captchas.read` | `READ_ONLY_ADMIN` | `org-settings get-captcha-settings` |
| `okta.userTypes.read` | `READ_ONLY_ADMIN` | `schemas list-user-types`, `get-user-type` |
| `okta.uischemas.read` | `READ_ONLY_ADMIN` | `schemas list-ui-schemas`, `get-ui-schema` |
| `okta.devices.read` | `READ_ONLY_ADMIN` | `devices` (role not checked for `get-os-accounts`, `get-os-account`, `get-enrollments`, `get-capabilities` and `get-os-account-capabilities`) |
| `okta.deviceAssurance.read` | `READ_ONLY_ADMIN` | `device-assurance` |
| `okta.devicePostureChecks.read` | `READ_ONLY_ADMIN` | `device-posture` |
| `okta.sessions.read` | `READ_ONLY_ADMIN` | `sessions`, only with DPoP off (see below) |
| `okta.agentPools.read` | `READ_ONLY_ADMIN` | `agent-pools` (role shown for `list` only, with none there) |
| `okta.brands.read` | `READ_ONLY_ADMIN` | `customization`: the brand, theme, page, widget and well-known file commands |
| `okta.domains.read` | `READ_ONLY_ADMIN` | `customization list-domains`, `get-domain` |
| `okta.emailDomains.read` | `READ_ONLY_ADMIN` | `customization list-email-domains`, `get-email-domain` (role shown for `list-email-domains` only, with none there) |
| `okta.eventHooks.read` | `READ_ONLY_ADMIN` | `hooks list-event-hooks`, `get-event-hook` |
| `okta.inlineHooks.read` | `READ_ONLY_ADMIN` | `hooks list-inline-hooks`, `get-inline-hook`, `list-keys`, `get-key`, `get-public-key` |
| `okta.templates.read` | `READ_ONLY_ADMIN` | `customization`: the email and SMS template commands (`get-email-settings` and `get-custom-email` were refused, see below) |
| `okta.trustedOrigins.read` | `READ_ONLY_ADMIN` | `security list-trusted-origins`, `get-trusted-origin` |
| `okta.schemas.read` | `ORG_ADMIN` | `schemas get-user-schema`, `get-group-schema` (`get-app-user-schema` needs only `READ_ONLY_ADMIN`) |
| `okta.linkedObjects.read` | `ORG_ADMIN` | `schemas list-linked-objects`, `get-linked-object` |
| `okta.profileMappings.read` | `ORG_ADMIN` | `schemas get-mapping` (`list-mappings` needs only `READ_ONLY_ADMIN`; Org Admin inferred, see below) |
| `okta.orgs.read` | `SUPER_ADMIN` | `org-settings get-third-party-admin-setting`, `get-support-settings`, `get-admin-app-setting`, `get-client-privileges`; the rest of `org-settings` and `attack-protection` need only `READ_ONLY_ADMIN` |
| `okta.logStreams.read` | `SUPER_ADMIN` | `schemas list-log-stream-schemas`, `get-log-stream-schema`; `logs list-streams`, `get-stream` (role not shown for `get-stream`) |
| `okta.appGrants.read` | `SUPER_ADMIN` | `apps list-grants`, `get-grant` |
| `okta.securityEventsProviders.read` | `SUPER_ADMIN` | `security list-event-providers`, `get-event-provider` |
| `okta.roles.read` | `SUPER_ADMIN` | `groups list-roles`, `get-role`, `list-role-app-targets`, `list-role-group-targets`; `iam`; `oauth-client-roles` |
| `okta.features.read` | `SUPER_ADMIN` | `org-settings list-features`, `get-feature`, `list-feature-dependencies`, `list-feature-dependents` |
| `okta.oauthIntegrations.read` | `SUPER_ADMIN` | `apps list-integrations`, `get-integration` |

**Scopes the setup tools don't grant.** `okta.realms.read`, `okta.realmAssignments.read`, `okta.deviceIntegrations.read`, `okta.userRisk.read`, `okta.botProtection.read` and `okta.breachedCredentialProtection.read` aren't in `scripts/okta-setup.py` or `terraform/okta/`, because the Okta role each one needs hasn't been checked on a live org. Their commands (`realms *`, `device-integrations *`, `users get-risk`, `security get-bot-protection-config`, `get-breached-credential-config`) stay hidden from every user until you grant the scope and the right role to the service app by hand. Check the role with [`scripts/okta-probe.py`](../scripts/okta-probe.py) first.

`diagnostics` commands read several domains. They need only the scopes in the table rows that name them; the other scopes they can use are optional. Without one, the command still runs and lists the check it skipped (and the scope it would need) in its result. `diagnostics login-failures` also uses `okta.apps.read` (whether the user is assigned to the app that refused them), `okta.policies.read` (the policy rules behind a denial, and the password policy), `okta.networkZones.read` (zone conditions) and `okta.authenticators.read` (which authenticators a rule can accept), `okta.deviceAssurance.read` (device assurance policies a rule requires) and `okta.devicePostureChecks.read` (names and remediation text of advanced posture checks; read only when an assurance policy uses them, so an org without posture checks doesn't need it). `diagnostics app-access` also uses `okta.groups.read` (the rules behind a group membership) and `okta.policies.read` (the name of the app's sign-on policy). Grant the ones whose checks you want.

The table was found in a dev org by running each command under Read-only Administrator, then Org Administrator, then Super Administrator (2026-11-13; the agent pool, hook, feature, integration, trusted origin and `customization` scopes 2026-12-27). One correction since: `schemas get-mapping` passed under Read-only Administrator in the dev org but got HTTP 403 (`E0000006`) in the CI org (2026-11-23), probably because a mapping into the Okta user profile needs the user schema's role; Org Administrator is inferred from `get-user-schema`, not yet seen on `get-mapping`. To check a role on your own org, give the service app that role and run [`scripts/okta-probe.py`](../scripts/okta-probe.py) on the commands' paths. A role is the one every command under the scope needs; where only some of a scope's commands need it, the last column says which.

The service app needs the highest role in the table among its scopes, so each deployment picks its role by picking scopes. Okta allows a call only when the token's scopes and the app's role both do, and every scope here is `.read`, so even a Super Administrator service app can't write. A broader role still lets a stolen service key read more of what its scopes cover, and would let it write if someone later granted the app a `.manage` scope. To stay at Read-only Administrator, leave out the scopes that need more: their commands disappear from every user's tool list. Granting such a scope while keeping the narrower role isn't supported: `check` reports the missing role, Terraform fails the plan, and the commands the last column names get HTTP 403 from Okta.

Some endpoints also need an Okta feature that not every org has, whatever the role: `groups get-owners` and `apps list-cwo-connections` return HTTP 401 (`E0000015`) on orgs without it. So do `devices get-os-accounts`, `get-enrollments`, `get-capabilities` and `get-os-account-capabilities`, which answered on a trial org once the self-service Early Access feature **Device Visibility** was on. `policies list-history`, `list-branches` and the commands under them (Early Access, Identity Engine, `ACCESS_POLICY` only) and `security get-breached-credential-config` (Okta Customer Identity with Identity Threat Protection) need one too. Without it the policy commands also return 401 (`E0000015`); what the last one answers hasn't been seen. `org-settings list-support-cases` returned 403 even under Super Administrator in the dev org, which has no Okta support contract (the likely cause; untested on an org with one). `customization get-email-settings` and `get-custom-email` returned 403 in a trial org to a service app with Super Administrator, and 403 (`E0000006`) to an admin's API token. The cause is probably the org's plan; untested on a paid one. `customization get-well-known` returned 405 for the default brand; Okta offers those files on custom brands only.

**`sessions get` needs DPoP off.** Okta rejects `GET /api/v1/sessions/{id}` from a DPoP-bound token with HTTP 400 `invalid_dpop_proof` ("'htu' claim in the DPoP proof JWT is invalid"), though the proof is built as for every other endpoint. The same call works with a bearer token (dev org, 2026-11-14). This is Okta's bug and may be fixed later, so the command stays. Choose one:

- **DPoP (default, recommended):** leave `okta.sessions.read` out. Every other command works, and a stolen service token is useless without the server's in-memory DPoP key.
- **Sessions:** grant `okta.sessions.read`, turn off Require DPoP on the service app, and set `OKTA_DPOP=false`. The token then works for anyone holding it until it expires. The setup tools always turn Require DPoP on, so turn it off by hand afterwards: `check` then reports it as `todo`. The next script or Terraform `apply` turns it back on, and then every command fails (`service_token_failed`) until you turn it off again.

`check` needs the role the table names for the configured scopes, or a custom role in its place; narrower standard roles held alongside it are allowed. `apply` assigns Read-only Administrator and nothing broader: when the scopes need Org or Super Administrator, `apply` still assigns Read-only Administrator to an app it created, reports the broader role as `manual`, and you assign it in the admin console (Applications > the service app > Admin roles). Until then the commands that need it get 403. A scope not in the table is refused, and so is a role broader than the scopes need.

## Service app network zone (recommended)

By default Okta accepts the service app's token requests from any network, so anyone with a copy of its private key can read your org within the app's scopes from anywhere. DPoP doesn't stop that: the thief binds the token to a key of their own. Restricting the app's token requests to a network zone holding only the server's egress addresses makes a stolen key useless anywhere else.

It needs a fixed egress address. A single host with a static public IP has one; replicas need a NAT gateway with fixed addresses (see [deployment scenarios](deployment-scenarios.md)). Leave it off for anything whose address changes, such as GitHub-hosted runners.

1. **Find the egress address** from the server host (the container goes out through it): `curl -s https://checkip.amazonaws.com`.
2. **Create an IP zone** in the admin console (Security > Networks > Add zone > IP Zone) with that address as its only gateway (`/32`), usage Policy. Neither tool creates zones: a zone is an org-wide object other policies can use. Note its ID (`nzo…`, in the zone's URL or from `network-zones list`).
3. **List it**: `service_app.network_zones` in the script's config, or `service_network_zones` in Terraform. Okta then refuses the app's token requests from anywhere else.

The script sets the restriction only on a service app that accepts requests from anywhere, after checking each zone exists, is an active IP zone with usage Policy and has at least one address. It never changes or removes a restriction that is already there (an include list, or "anywhere except" an exclude list): one set in the admin console is kept (and shown as `ok`) when the config lists no zones, and reported as `manual` when the config lists different ones. Without zones in the config, `check` prints a `note` for an unrestricted app and still exits `0`. Terraform checks the zones the same way, at `plan`; a zone your configuration creates in the same apply (an `okta_network_zone` resource whose ID you pass in) is checked at `apply`, before the app changes. **Change an existing app's zones in the admin console first, then in the config:** in the deploy org (2026-12-05), Okta refused Terraform's update of the service app's zone list with HTTP 403 `E0000006`, from a Super Administrator service app, with or without Super Administrator on the target app, and accepted the same change in the console. With the console and the config matching, `apply` has nothing to send. Changing a zone's addresses is a change to the zone, not the app, and isn't affected. Whether Okta accepts the restriction when an app is created, or from the script's API token, is untested. Terraform owns the setting: with `service_network_zones` empty, the next `plan` shows a restriction set in the console as a change to remove, so list its zones there before applying.

If the server's egress address changes (a new host or static IP), add the new address to the zone **before** moving: otherwise the server can't get a new service token (`service_token_failed`, [runbook §3.2](runbook.md#32-start)), and calls fail once the current one expires.

## Before you start

1. **An admin API token.** `apply` creates an authorization server and assigns an admin role, which needs a **Super Administrator** token. `check` only reads, but those reads include admin-role assignments, so use the same token (a Read-only or Org Administrator token stops at the service app's grants with `403`; [runbook §4.8](runbook.md#48-drift)). The token is used only by this tool. Never give it to the server, and revoke it when you are done.

   Create it under Security > API > Tokens:

   ```sh
   export OKTA_ORG_URL=https://example.okta.com
   export OKTA_SETUP_API_TOKEN=…
   ```

2. **The service app key pair.** The tool reads only the public half. The private key goes to the server as a secret (`OKTA_PRIVATE_KEY_FILE`).

   ```sh
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out okta-mcp-service.pem
   openssl pkey -in okta-mcp-service.pem -pubout -out okta-mcp-service.pub.pem
   ```

3. **A config file.** Copy [`scripts/okta-setup.example.yaml`](../scripts/okta-setup.example.yaml) and edit it, including the [refresh-token choice](#refresh-tokens-option-a-or-b). Invalid configs are rejected before anything is sent to Okta: unknown keys, a `group_prefix` outside its character set, group names without the prefix, scopes other than `okta.*.read`, access-token lifetimes over 30 minutes, and refresh-token lifetimes over 24 hours.

## Refresh tokens: option A or B

The server works the same either way. It never sees a refresh token and checks every access token in full on every call, so this is an Okta setting you choose per deployment.

| | **A: no refresh tokens** (default) | **B: rotating refresh tokens** |
|---|---|---|
| Config | omit `refresh_tokens` | `refresh_tokens: {idle_minutes: 60, lifetime_minutes: 480}` (example values) |
| Client apps | Authorization code grant | Authorization code and refresh token grants, rotation on (30 s leeway) |
| Users sign in | Every `access_token_minutes` | When the session has been idle for `idle_minutes`, or `lifetime_minutes` after the first sign-in |
| A stolen token works for | One access-token lifetime | Until the refresh token goes idle or expires. Rotation narrows this: each refresh token works once (plus the leeway), so the thief and the user can't both keep using the same one. How Okta handles the reuse wasn't tested here |
| Group removed or changed | Takes effect within one access-token lifetime | The same: Okta rebuilds the `groups` claim on every refresh, and refuses the refresh once the user is in no MCP group |
| Cutting someone off for good | Remove them from the `mcp-okta-*` groups | Also revoke their tokens: Clear User Sessions in the admin console (which revoked them with no option to keep them, trial org, 2026-11-28), or `DELETE /api/v1/users/{id}/sessions?oauthTokens=true` (or deactivate the user). Through the API, clearing sessions without `oauthTokens=true` leaves refresh tokens working. Okta keeps a refused refresh token, so it works again if any MCP group is restored before it expires |

Pick A when sign-in every 30 minutes is acceptable, or when the clients run on shared or unmanaged machines. Pick B for day-long interactive use on managed devices. Either way, the rule must allow `offline_access`: Claude Code always requests it, and a rule without it fails sign-in with `no_matching_policy`. Under A, Okta grants the scope but issues no refresh token. As a backstop, the rule's refresh-token lifetime and idle window are set to the access-token lifetime under A, so a client app that gets the refresh token grant by mistake gains nothing beyond one access-token lifetime.

Under B, keep `access_token_minutes` well above 5: Claude Code refreshes tokens that are close to expiry, and with 5-minute tokens it refreshed on almost every call in testing. `idle_minutes` must be at least `access_token_minutes`, or the refresh token goes idle before the access token expires. Both bounds are checked before anything is sent to Okta (and at `terraform plan`).

Under B, `lifetime_minutes` is how often users must sign in again, whatever the Global Session Policy says. Refreshes don't need an Okta session and don't re-run the session or authentication policies, so an MFA requirement every 2 hours doesn't shorten an 8-hour refresh chain. If you want MFA at a set interval, set `lifetime_minutes` no longer than that interval.

`apply` doesn't switch an existing deployment between A and B: it never changes a client's grant types or the rule's token lifetimes. After changing the config, `check` reports what differs as `manual`. Change it in the admin console (Applications > the client > General: Refresh Token grant and rotation; Security > API > the authorization server > Access Policies > the rule), then run `check` again.

## Run

```sh
uv run python scripts/okta-setup.py check --config okta-setup.yaml
uv run python scripts/okta-setup.py apply --config okta-setup.yaml
```

Add `--yes` to `apply` to skip the prompt.

Each line has a status:

| Status | Meaning |
|---|---|
| `ok` | Matches the config |
| `todo` | Missing; `apply` will create or add it |
| `done` | `apply` just created or added it |
| `manual` | Exists but differs in a way the tool will not change; fix it in the admin console |

When nothing is missing, the tool prints the values to give the server (`MCP_ISSUER`, `MCP_ALLOWED_CLIENT_IDS`, `OKTA_CLIENT_ID`, `OKTA_KEY_ID`, `OKTA_SCOPES`, …) and the group IDs to put in `policy.yaml`. Exit status is `0` when everything matches, `1` when `todo` or `manual` items remain, and `2` on errors, so `check` can run in CI or on a schedule to catch drift.

## What `apply` will and won't change

`apply` finds objects by name: the group name, the app label, the authorization server name, and the fixed policy and rule names. It then:

- **creates** missing objects;
- **adds** missing links: app group assignments, configured clients in the access policy, and configured groups in the policy rule, plus the grants and the Read-only Administrator role (when the scopes need no more) on a service app it creates in the same run;
- **turns on** Require DPoP on the service app. Okta leaves it off for apps created through the API;
- **restricts** the service app's token requests to `service_app.network_zones`, on an app that accepts them from anywhere ([above](#service-app-network-zone-recommended)).

It never deletes anything, never removes grants, roles, clients or groups, and never changes audiences, claim expressions, app types, redirect URIs or token lifetimes. Those differences are reported as `manual`. So are settings that widen access: extra grants on the service app or admin roles broader than its scopes need, policies that apply to `ALL_CLIENTS` or `EVERYONE`, individual users in the rule, groups in the rule other than the configured role groups that passed their checks, scopes in the rule other than `openid profile email offline_access` and the configured scope (`*`, any scope, included), imported groups with a role group's name, and an existing role group that already has members (below).

An existing object that fails any check is not trusted, and nothing that depends on it is changed:

- a group: not assigned to clients, added to the rule or listed for `policy.yaml`;
- a client app: not assigned groups, added to the access policy or listed in `MCP_ALLOWED_CLIENT_IDS`;
- the authorization server: no scope, claim, policy or rule is added and `MCP_ISSUER` is not printed;
- the access policy or rule, including one that is inactive (it issues no tokens, so `check` would pass while sign-in fails): no clients or groups are added;
- the service app, or one with grants or admin roles beyond the configured ones: no grants, role or Require DPoP, and its client ID is not printed.

An existing service app that passes every check still gets no new grants or admin role. Its public key is public, so anyone who can create apps could have set one up in advance for a Super Admin to empower. Missing grants or a missing role are reported as `manual`, with the app's ID and creation date. Confirm the app is yours, then grant them in the admin console.

An existing group is treated the same way when it already has members. Group names aren't reserved, so anyone who can create a group could have made `mcp-okta-admins`, with themselves in it, for a Super Admin to turn into a role. Such a group is reported as `manual`, with its ID, creation date and member count (up to 200), and is not used. Check its members, then list its ID under `reviewed_groups` in the config and run again (or empty it first). The entry is an ID because what you checked is that one group, not whichever group has the name later. A group is used without that when the run creates it, when it has no members, or when it is already in the policy rule (of the active `okta-mcp` server and policy), so groups the tool set up earlier stay trusted as you add users, and the `reviewed_groups` entry can go once `check` is clean. If the server, policy or rule is there but inactive (or there are two of the name), the rule can't vouch for any group: the report then names that object too. Fix it if the group is one the tool set up; otherwise review the group as above. If a first `apply` created the groups but stopped before the rule, and you added users in between, the same report appears for your own groups: list their IDs. The check is of members at the time of the run; who can add members later is yours to control (see [After setup](#after-setup)). Terraform always creates its own groups.

The rule must allow the authorization code grant only, so a rule that also lists the refresh token grant is reported; refresh tokens are turned on per client app. A client app's grants must match the config exactly: a refresh token grant under option A, or one without rotation (leeway ≤30 s) under option B, makes the app untrusted. Untrusted only means the tool adds nothing more to it; an app already in the access policy stays there, so remove it from the policy by hand if it shouldn't get tokens. A rule whose refresh tokens last longer, or stay valid while idle longer, than allowed (the access-token lifetime under A, `refresh_tokens` under B) is reported and gets no new groups. A rule without `offline_access` is reported, but still trusted, since it only blocks sign-in. A rule that runs a token inline hook is reported and gets no new groups: a hook can rewrite the `groups` claim after the claim expression has run. Any other ACTIVE access policy on the authorization server, or other ACTIVE rule in the policy, is reported: Okta applies the first match by priority, so it could issue tokens the managed rule doesn't bound. Terraform manages only its own objects and doesn't see these; run `check` after a Terraform apply too, or watch the System Log for policy and rule changes on the authorization server. A service app with a `jwks_uri` is reported. The service app must hold exactly the configured public key, so during a key rotation `check` reports the second key as `manual` until the old one is removed. If two groups, apps or authorization servers share a configured name, the tool stops with an error instead of picking one.

## After setup

- Add users to the `mcp-okta-*` groups. The tool creates the groups but never manages membership.
- To remove a user, take them out of the groups. Under option B, also revoke their tokens (see [the table above](#refresh-tokens-option-a-or-b)).
- **Protect membership of the `mcp-okta-*` groups.** Anyone who can add a user to one grants that role (design §8.2): Org Admins, Group Admins and Group Membership Admins whose scope includes the group, custom roles with `okta.groups.members.manage`, and group rules that target it. Keep these groups out of delegated admins' resource sets, don't target them with group rules, and alert on `group.user_membership.add` for their IDs. A new or renamed `mcp-okta-*` group grants nothing by itself: the server's policy matches group IDs.
- **Require MFA for the client apps.** Assign the public client apps an authentication policy that requires MFA (Applications > Applications > the client > Sign On); a new app gets the org's default policy. Neither tool sets this.
- **Cap the service app's rate-limit share** (Applications > Applications > the service app > Application Rate Limits tab > Edit; the slider moves in 5% steps), so MCP traffic can't use up limits other integrations depend on (design §10; checked on a dev org, [runbook §2](runbook.md#2-okta-setup), V16).
- Re-run `check` after any change in the admin console.

## Terraform

`terraform/okta/` is a root module for the [okta/okta provider](https://registry.terraform.io/providers/okta/okta/latest) (`~> 7.1`) with the same objects, names and checks as the script: inputs that would widen access (group names without the prefix, scopes other than `okta.*.read`, access-token lifetimes over 30 minutes, refresh-token lifetimes over 24 hours, a private or short key) fail at `plan`. The service app gets the role [the table](#service-app-scopes-and-admin-roles) names for `service_scopes`; when that is Org or Super Administrator, `plan` fails unless you set `allow_org_admin = true` or `allow_super_admin = true`. Set `refresh_tokens` for option B; leave it unset for A. Set `service_network_zones` to [restrict the service app's token requests](#service-app-network-zone-recommended). Unlike the script, changing it or `group_prefix` later updates the apps, rule and claim in place.

1. Create the key pair as above, then convert the public half to a JWK. Terraform cannot parse PEM, and needs only the public JWK:

   ```sh
   uv run python -c 'import sys; from jwt.algorithms import RSAAlgorithm as R; print(R.to_jwk(R(R.SHA256).prepare_key(open(sys.argv[1]).read())))' \
     okta-mcp-service.pub.pem > terraform/okta/okta-mcp-service.jwk.json
   ```

2. Copy `terraform/okta/terraform.tfvars.example` to `terraform.tfvars` and edit it. Add a backend to `versions.tf`. State holds IDs and settings but no secrets: the clients have none and the service app holds only the public key.

3. Run with a Super Administrator token, as for the script. The org comes from `okta_org_url` in `terraform.tfvars`:

   ```sh
   export OKTA_API_TOKEN=…
   cd terraform/okta && terraform init && terraform plan
   ```

4. After `apply`, `terraform output server_env` gives the server's environment and `terraform output group_ids` the IDs for `policy.yaml`. `OKTA_KEY_ID` is the RFC 7638 thumbprint, the same value the script computes.

Unlike the script, Terraform owns what it creates: `apply` reverts console changes and `destroy` deletes the objects. `okta_app_group_assignments` owns *all* group assignments of each client app, so assign other groups through `groups`, not the console. Group membership stays outside Terraform. Neither the script nor this module manages the other's objects; to move from the script to Terraform, add `import` blocks for the existing objects (each resource's provider docs give the import ID) and check that `plan` shows no changes.

## Limits

- Only native (loopback or custom-scheme redirect) public clients are created. Register other client types by hand, then add their client IDs to the access policy.
- The script assigns only Read-only Administrator; Org and Super Administrator are assigned by hand (or by Terraform with `allow_org_admin` or `allow_super_admin`). You can assign a narrower custom admin role by hand instead; the tool then accepts it and adds no standard role, but it does not check the custom role's permissions. In Terraform, replace `okta_app_oauth_role_assignment.service` with a `CUSTOM` assignment.