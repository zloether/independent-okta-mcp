# Spike: read side of Okta Identity Governance (plan 5.11)

Desk research on 2026-12-27, plus runs of this repo's own loader and probe code against Okta's published spec. **No request was sent to an Okta org.** Claims without a tag were read in a source below or measured. [Likely] and [Guessing] mark the rest.

## Verdict

**No-go on building today. Go, if the probe in §2 passes.** Nothing found is a hard no, but nobody has shown that a client-credentials token can read these endpoints, and everything else depends on it. The probe is about an hour's work for someone with an Identity Governance (OIG) org.

### What would kill it, most likely first

1. **A service app is refused** (§2). Unanswered.
2. **DPoP is refused.** Okta already rejects valid proofs on `GET /api/v1/sessions/{id}` over `htu` (decisions log, 5.3). Governance builds its links with the `-admin` host, so it may expect that host in `htu` too [Guessing]. Turning DPoP off for the whole service app isn't an acceptable price.
3. **The roles are too broad for the operator** (§3). For certifications, requests and entitlements no read-only role is documented, and Okta says a custom one can't be made.
4. **No org to test on.** OIG needs a paid license; free developer orgs don't include it (reported by the user, 2026-12-27) and the dev org answers `E0000015`. So there would be no nightly sweep, and drift would go unseen.

### What it costs even if it works

- **Pagination needs a trust-boundary change** (§4). As the code is, lists would fail after their first page [Likely for all; seen in recordings of one].
- **The tool list outgrows its 50 KB budget.** It is 45,636 bytes now. `customization` cost about 150 bytes a command, so the 35 commands of the first three batches need about 5 KB and all 58 about 9 KB. Plan 10.1 or a higher limit has to be decided first.
- **Low rate limits:** 50 requests a minute on campaigns, reviews and entitlement bundles, 30 on requests (Okta's recorded responses, preview org).

## 1. Spec: yes

| Source | Pinnable | License | Usable |
|---|---|---|---|
| [`okta/okta-governance-sdk-golang`](https://github.com/okta/okta-governance-sdk-golang), `.generator/governance-production-combined-reference-minimal.yaml` | Yes, by commit | Apache-2.0, in the file's `info.license` and the repo | **Yes.** OpenAPI 3.0.3, 95 GETs, scopes on all of them |
| Docs portal download (`/docs/api/_bundle/iga/openapi/governance-production-reference.yaml`) | No, one unversioned URL | `license: null` | No: 54 GETs, no `security` on any, no access requests |

Checked at commit `aa1b1be` (v2.0.2, 2026-11-20), sha256 `e4c31841…adeb`. The first is the SDK's generator input, not a published spec, so Okta could move it. It also lags: 77 of the 95 GETs changed between v1.1.0 (March 2026) and v2.0.2 (November). It doesn't mark Collections v1 deprecated, though the portal does. A hand-written spec isn't needed. Had it been, the answer would be not to do this: it would put our guesses where the loader expects Okta's word.

## 2. Service app with DPoP and `.read` scopes: unanswered

For it, none of it proof:

- The spec's schema for a requester says `UNKNOWN` is for "requests from a service using client credentials authentication", with an example. That is about creating a request, not reading.
- Okta's governance SDK and Terraform provider accept a private key, and the SDK sends DPoP proofs. Their recordings don't show which credential was used.
- The Management spec's example of a client app's roles is `ACCESS_CERTIFICATIONS_ADMIN`.

Against it: the managed MCP server signs in a user, and the API reference never says a service app may read. (The spec declares only an `authorizationCode` flow, but so does the Management spec, which service apps can use.)

`scripts/okta-probe.py` accepts `/governance/api/…` paths unchanged (checked offline).

**Run this** on an org with OIG, with a throwaway API Services app that has Require DPoP on and these three scopes granted. The entitlement check needs an app with Entitlement Management on: put its ID in `APP`.

```sh
export OKTA_ORG_URL=https://example.okta.com OKTA_CLIENT_ID=… OKTA_PRIVATE_KEY_FILE=… OKTA_DPOP=true
export OKTA_SCOPES="okta.governance.accessCertifications.read okta.accessRequests.request.read okta.governance.entitlements.read"
APP=0oa…
uv run python scripts/okta-probe.py \
  '/governance/api/v1/campaigns?limit=1' \
  '/governance/api/v2/requests?limit=1' \
  "/governance/api/v1/entitlements?limit=1&filter=parent.externalId%20eq%20%22$APP%22%20AND%20parent.type%20eq%20%22APPLICATION%22"
```

Run it once under each role, with only that role assigned. What Okta's docs predict:

| Role | campaigns | requests | entitlements |
|---|---|---|---|
| `SUPER_ADMIN` | `200 object` [Likely] | `200 object` [Likely] | `200 object` [Likely] |
| `ACCESS_CERTIFICATIONS_ADMIN` | `200 object` | refused | refused |
| `ACCESS_REQUESTS_ADMIN` | refused | `200 object` | refused |
| `APP_ADMIN` | refused | refused | `200 object` |
| `READ_ONLY_ADMIN` | refused [Likely] | refused [Likely] | refused [Likely] |

`object` is right for these lists: Okta wraps them in `{"data": […]}`. An empty list also prints it. Reading the rest:

| Answer | Meaning |
|---|---|
| Exit 2, no lines | No token: a scope isn't granted, or the key or client is wrong. Says nothing about governance |
| `403 E0000006` under one role | That role is too narrow. Go on to the next |
| 401 or 403 under `SUPER_ADMIN`, other than `E0000015` | On all three: **hard no**. On one or two: those batches are dropped, the rest can go on |
| `401 E0000015` | The org lacks the feature. Inconclusive: use another org |
| `400 invalid_dpop_proof`, or `400 -` on every path (the probe doesn't read an error sent only in a header) | Probably kill 2. Run again with Require DPoP off and `OKTA_DPOP=false`: if that works, **stop** |

**Then check what a second role adds to scopes the app already has** (§3). With `okta.apps.read` granted and `CONF` an OIDC app with a client secret, compare `READ_ONLY_ADMIN` alone with `READ_ONLY_ADMIN` plus `APP_ADMIN`. The probe prints a count, never the secret, so only a refusal that turns into `200 list of N` is an answer. If both runs answer 200, Okta may still mask the value for one role: assume the wider exposure.

```sh
OKTA_SCOPES=okta.apps.read uv run python scripts/okta-probe.py "/api/v1/apps/$CONF/credentials/secrets"
```

## 3. Roles

The role column is from the spec's `x-okta-iam-admin-roles`. None has been checked live, so none may go in `SCOPE_ROLES` yet.

| Scope | Narrowest documented role | A stolen key could then read |
|---|---|---|
| `okta.governance.accessCertifications.read` | `ACCESS_CERTIFICATIONS_ADMIN` | Who holds which access, who reviews it, each decision and note, separation-of-duty conflicts |
| `okta.accessRequests.request.read`, `.condition.read`, `.catalog.read`, `okta.governance.accessRequests.read` | `ACCESS_REQUESTS_ADMIN` | Every request, its free-text answers and approvers; the rules that decide who approves what |
| `okta.governance.entitlements.read` | `APP_ADMIN` | Every user's entitlements per app, with history, including Okta admin roles held through bundles |
| `okta.governance.collections.read` | `APP_ADMIN`; the two governance roles may do, as both list this permission | Collections and who has them |
| `okta.governance.delegates.read` | Either governance role or `SUPER_ADMIN` | Who acts for whom, and why |
| `okta.governance.labels.read`, `.resourceOwner.read`, `.securityAccessReviews.admin.read` | `SUPER_ADMIN` | Labels; owners; per-user access reviews with anomalies and an AI summary |

- **No narrower role is documented, labels aside.** Okta: governance permissions "are only supported as part of the IAM-based standard roles. You can't use these to create or update custom roles." But the spec's `listLabelResources` describes a custom role with `okta.governance.labels.read` and `okta.apps.read`, so labels may not need `SUPER_ADMIN`. Probe that before batch 4.
- **The roles can write; the token can't.** `ACCESS_REQUESTS_ADMIN` includes `okta.apps.manage`, and `ACCESS_CERTIFICATIONS_ADMIN` includes `accessCertifications.manage`. Okta caps the token at its `.read` scopes, so this matters only if someone later grants a `.manage` scope.
- **A second role widens the scopes already granted.** `okta.apps.read` covers `listOAuth2ClientSecrets`, and Okta's `okta.apps.manage` permission includes reading client credentials. So adding `APP_ADMIN` for entitlements may let a stolen key read OAuth client secrets it couldn't before [Likely]. The last probe in §2 can confirm it, not rule it out.
- A deployment already on `SUPER_ADMIN` needs no new role [Likely]; its stolen key still gains everything in the table.

## 4. Design

**Second spec**

- Keep one index per spec. A registry file names its source with `spec: governance` (default `management`), one source per domain.
- **`operationId`:** one GET collides, `getOrgSettings`, which `org-settings` already uses. Key operations by (source, ID) wherever the loader compares them: shared operations, composite `uses`, coverage, fixtures. The `user_id` resolver's `getUser` stays `management`.
- **Scopes:** this spec names its scheme `OAuth2`, ours `oauth2`. Today's code finds no scopes on any of the 95 GETs, so the loader would refuse them all: it fails closed. Give each source its scheme name; don't match without case.
- **Reserved path literals:** compute them over both specs' paths. Measured, the union adds none, since the prefixes differ. `me` is reserved after `users` but not after `user` (`/catalogs/default/user/{userId}/entries`), so that ID needs a `00u` pattern.
- **Unions:** `listGrants`, `getGrant` and `getRequest` answer with a `oneOf`, which the index reads as `other`, so `listGrants` can't have `items_key`. Accept a list union only when every variant has the same array, and let views use only the fields they share. For one object, `redact` must be able to name a path that any variant has, and a command with free text needs a view that leaves it out: without either, `getRequest` would return the whole object.
- **`update-spec.py`** parses and diffs this file as it is. Add `--spec` over a table of repo, path and file names, and a second pin file, `PINNED-governance.json`, so the first keeps its format. Add the file to `NOTICE`. Cost: 3.6 MB unpacked, about 40 ms at start.

**Pagination 🔒.** Okta's `next` links here name another host: a call to `org.okta.com` returns `https://org-admin.okta.com/governance/…`. Both governance `next` links in Okta's recordings do this (entitlement bundles), as do the `self` links of campaigns and requests; none of 21 Management `next` links does. `paginate` refuses them. Don't allow the second host. For governance commands, require the link's path to equal the operation's, take only its query, and send that to the org's own origin. Start from the first request's parameters and lay the link's over them, as Okta's SDK does: the recorded links come from calls with only `limit`, so nobody has seen whether Okta repeats `filter`, and losing it would return other users' records as matches. The token then never goes to a host a response chose. Cursors already store only the query.

**Roles that aren't a line.** `ROLE_ORDER` can't express this. Replace it with a partial order holding only checked edges (`READ_ONLY_ADMIN` < `ORG_ADMIN` < `SUPER_ADMIN`, and each new role < `SUPER_ADMIN` once probed). The app then needs a *set*: the roles its scopes name, less any that another one covers. Three things change with it:

- `check` accepts exactly that set and what it covers. A broader or unrelated role stays an error.
- `CUSTOM` must stop counting as a stand-in for governance roles, as it can't hold their permissions (labels aside, if the probe shows it can).
- Terraform assigns one role per member of the set, each behind its own opt-in like `allow_org_admin`. The script assigns none of them, as with Org and Super Admin.

## 5. Classification

| Resource | `data_classes` | Sensitive |
|---|---|---|
| Campaigns; request types, teams, conditions, sequences, settings; catalog entries; collections; labels | `org-config` | no |
| Entitlements and their values | `org-config` | no |
| Entitlement bundles | `org-config, admin-roles` | yes |
| Grants, principal entitlements, access and history; collection assignments | `pii, admin-roles` | yes |
| Reviews | `pii, risk, admin-roles, free-text` | yes |
| Requests (v1 and v2) | `pii, risk, admin-roles, free-text` | yes |
| One user's request fields for a catalog entry (carry their separation-of-duty conflicts) | `pii, risk` | yes |
| One user's catalog entries (what they may request) | `pii, org-config` | no |
| Delegates | `pii, free-text` | yes |
| Security access reviews | `pii, risk, admin-roles, free-text` | yes |
| Resource owners; a collection's unassigned users | `pii` | no |

- **Grants are admin roles, not just app access.** Okta's recorded bundle list is its own admin roles on the Admin Console app, "Super Organization Administrator" included. `iam` already classes governance bundles as `admin-roles`.
- **`free-text` is a new, sensitive class.** A request's `requesterFieldValues[].value` (multi-line text) and, in v1, its `subject` and approvers' `approvals[].fieldValues[].value`, a review's `note.note` and a delegate's `note` are whatever a person typed: health or HR reasons, sometimes a password. No key-based scrub rule can catch that. None of the eight classes says so, and picking one only for its sensitivity would mislabel the data.
- **It is also an injection path.** Any employee can write a justification that an administrator's model later reads. Leave these fields out of default views, so they need an explicit `select`, and say in the tool description that they are untrusted text.
- `principalProfile` and `reviewerProfile` carry names and emails on every review, so there is no useful non-`pii` variant.

## 6. Scope

The spec has 95 GETs. Parity needs **58**:

| Managed tool | GETs | Batch |
|---|---|---|
| `read_governance_access_certification` | 4 | 1 |
| `read_governance_access_request` | 17 | 2 |
| `read_governance_entitlement` | 14 | 3 |
| `read_governance_collection` | 8 (v2) | 4 |
| `read_governance_resource` | 5 | 4 |
| `read_governance_organization_setting` | 1 | 4 |
| `read_governance_security_access_review` | 9 | 5 |

Left out:

- **22 end-user `my` endpoints.** None names an admin role, and their scopes cover what is "assigned to them", the end user. A service app is no user. So `reviewer.read`, `principalSettings.read` and `securityAccessReviews.endUser.read` go unused: a deliberate gap in parity.
- **7 Collections v1 GETs:** deprecated in the portal. All have a v2 counterpart, which isn't deprecated. v2 went GA in Production in the 2026 release notes, though the spec still says Beta and that a feature must be turned on.
- **8 GETs whose scopes no managed tool lists:** tasks, risk rules, settings, integrations, operations. Add on demand.

## Sources

Read 2026-12-27: Okta's [scope-to-tool table](https://help.okta.com/mcp/en-us/content/topics/mcpserver/scope-based-tool-loading.htm), [governance API](https://developer.okta.com/docs/api/iga/) and [scopes](https://developer.okta.com/docs/api/iga/oauth2), [roles](https://developer.okta.com/docs/api/openapi/okta-management/guides/roles) (IAM-based standard roles), [permissions](https://developer.okta.com/docs/api/openapi/okta-management/guides/permissions), [2026 governance release notes](https://developer.okta.com/docs/release-notes/2026-okta-identity-governance/); the SDK at `aa1b1be` (`governance/response.go`, `testdata/cassettes`) and [`terraform-provider-okta`](https://github.com/okta/terraform-provider-okta) at `e053dde`.
