# Versioning and compatibility

What a release may change, and how you hear about it. For operators who write policies, config and automation against the server. Which releases get security fixes is in [`SECURITY.md`](../SECURITY.md#supported-versions); how to upgrade is [runbook §4.1](runbook.md#41-upgrade).

## The rules

Versions are `MAJOR.MINOR.PATCH` ([PEP 440](https://peps.python.org/pep-0440/)).

| Release | Before `1.0` (now) | From `1.0` |
|---|---|---|
| Patch (`0.2.0` → `0.2.1`) | No breaking change, no new command | No breaking change, no new command |
| Minor (`0.2` → `0.3`) | May break; each break listed | No breaking change |
| Major (`1` → `2`) | — | May break; only what was deprecated first |

Two exceptions, in any release:

- **Security fixes.** A fix may refuse what was allowed (a command, an argument value or a field a role could reach and shouldn't have, as `0.1.0`'s `expand` fix did), and may change any other part of the interface the fix needs, such as an error code that would otherwise tell a refused case apart (as `0.3.0`'s `users get` fix did: an unknown ID answers `not_found`, like the refused shortname match). It is listed under **Security**, starts with **Breaking:** if it breaks something, and says what to check.
- **Okta.** The server reads Okta's API as Okta publishes it: the schemas of the OpenAPI spec pinned in this repository (not its examples, which sometimes disagree with them), and Okta's documentation where the spec is silent. Not every command can be run against a real org that has the data. When Okta changes or retires an endpoint, a field or an error, or answers differently from what it published, the matching command changes to match what Okta returns, and the changelog says so, marked **Breaking:** if it breaks something.

From `1.0`, anything to be removed or changed in a breaking way is first listed under **Deprecated** in a minor release, and keeps working until the next major release.

## What counts as breaking

The interface is what an operator configures and what a user, client or log pipeline relies on. A change is breaking if a policy, config or client that worked before stops working, or works differently, after the upgrade.

| Surface | Breaking | Not breaking |
|---|---|---|
| Tools and commands: `okta_<domain>`, `okta_help`, `okta_status`, command names | Removing or renaming one | Adding one (but see [New commands and `"*"`](#new-commands-and-)) |
| Arguments | Removing or renaming one; making one required; accepting fewer values or types; changing a default's meaning | Adding an optional one; accepting more values |
| Results ([design §7.1](design/mcp-server.md#71-response-envelope)) | Removing or renaming an envelope field, or a field of a simple command's default view; changing its type | Adding a field; changing result text, ordering or table layout the envelope already describes; changing the fields inside a [composite command's result](#composite-command-results) |
| Error codes ([design §5.5](design/mcp-server.md#55-error-model)) | Removing or renaming a `code`; returning a different `code` for the same failure | A new `code` for a new failure; changing `message` text |
| Policy file ([design §9.3](design/mcp-server.md#93-policy-file)) | A policy that loads today failing to load; the same policy granting less | A new optional key; a new `version` the server also accepts alongside the old one |
| Config ([design §11.3](design/mcp-server.md#113-configuration-reference)): environment variables, CLI flags (`--check`, `--stdio`), exit codes | Removing or renaming one; changing a default so the same config behaves differently | Adding one with a default that keeps today's behavior |
| HTTP: `/mcp`, `/healthz`, `/readyz`, the protected-resource metadata paths; supported MCP protocol revisions | Removing a path or a supported revision; changing what a health check returns for the same state | Supporting a new revision |
| Container: image name, port `8080`, uid/gid `10001`, read-only root filesystem, file paths in the runbook | Any of these changing | A new optional mount |
| Logs: audit log fields ([runbook §4.6](runbook.md#46-audit-log)), operational event names ([runbook §4.7](runbook.md#47-operational-logs-and-alerts)) | Removing or renaming a field or event; changing a field's type | Adding a field or event; changing log message text |
| Python: [`okta_mcp.embed`](embedding.md#what-you-can-rely-on), the one supported module (**provisional until `1.0`**, when it joins the interface on the same terms as the rest) | Removing or renaming a name in its `__all__`, a parameter or a field; a provider method's arguments or the result it must return; refusing a configuration it accepted; a field limit or refusal letting more through is a security fix, not a break | Adding an optional parameter or field; adding a name |
| Okta side: `OKTA_SCOPES`, the service app's admin roles, `okta-setup.py` and `terraform/okta/` inputs | An existing command needing a new scope or a broader role; removing or renaming an input | A new command or domain needing a new scope (it shows as `unavailable` until granted) |

**Not part of the interface:** every Python module but `okta_mcp.embed`, the MCP guides under `okta://guide/`, tool descriptions and help text, log message wording, and byte budgets and truncation points.

## Composite command results

A composite command (a registry entry with a `handler:`; today `diagnostics login-failures` and `app-access`, `logs count` and `timeline`) returns a result the server builds for the model that called it, which reads it afresh on every call. A simple command returns Okta's objects, whose fields Okta decides. So the fields inside a composite's result (its keys, their nesting, what each holds) are not part of the interface, before or from `1.0`:

- They can be renamed, moved or removed in a minor release, never a patch. Each change is listed under **Changed** with the old and new paths, and is not marked **Breaking:**.
- Still covered as everywhere else: the command's name, its arguments, the envelope and the error codes.
- **Check after upgrading** if you rely on those fields outside the model: a field limit (per-role `fields` in `policy.yaml`, embedded mode's `Allow(fields=...)`) that names paths in a composite's result drops a renamed field without an error (it never lets more through; `logs count` and `logs timeline` take a limit on *event* fields instead, which this doesn't affect); code that reads the result's structured content; prompts or instructions that name a field.

## New commands and `"*"`

`"*"` means "everything the server can read here", not "everything it could read when the policy was written". The server's coverage of Okta grows, so **expect later releases to add commands to a role that uses `"*"`**, without a breaking change and without a policy edit. A role that must stay exactly as reviewed should list its commands by name.

Wildcards are expanded against the registry of the version that runs:

- `"*"` as a command (`users: ["*"]`) grants every normal command in the domain, including ones a later release adds.
- `"*"` as a domain (`"*": ["*"]`) does the same in every domain, including a new domain, once `OKTA_SCOPES` has its scope (until then its commands show as `unavailable`).
- A domain in the role's `include_sensitive` (or `include_sensitive: ["*"]`) extends that to new **sensitive** commands there. Without it, a new sensitive command reaches a role only by name.

New commands come only in minor or major releases, never a patch, and each is listed under **Added** with its domain and its sensitivity. Before upgrading, read **Added** for each domain where a role allows `"*"` (every domain, for a role with a `"*"` domain); if a role shouldn't have a new command, list the commands it should have instead of `"*"`, or add a `deny`. Where the registry marks a new command as another way to read what an existing one returns (`logs count` for `logs list`, `policies get-branch-rules` for `get-rules`), a role's `deny` and field limit on the existing one already hold for it.

## How changes are announced

The [changelog](../CHANGELOG.md), per release:

- **Added**, **Changed**, **Deprecated**, **Removed**, **Security** ([Keep a Changelog](https://keepachangelog.com/en/1.1.0/)).
- Every breaking entry starts with **Breaking:** and says what to change.
- A change to a [composite command's result](#composite-command-results) is listed under **Changed** with the old and new paths, unmarked.
- A release with no breaking change says so in its first line.

`okta-mcp --check` against your live policy, with the new image, catches a renamed or removed command, or a policy the new loader refuses, before the new server takes traffic ([runbook §4.1](runbook.md#41-upgrade)). It does not catch a `"*"` widening, a changed default or a changed result.

## Security fixes and breaking changes

Only the latest release gets fixes ([`SECURITY.md`](../SECURITY.md#supported-versions)), and every release is tagged from `main`. Before `1.0`, then, a security fix can arrive in a minor release that also carries breaking changes, and taking the fix means taking those too. To keep that rare, breaking changes are released soon after they merge rather than held on `main`, and a security fix found while breaking changes are unreleased ships in their release, with both listed.
