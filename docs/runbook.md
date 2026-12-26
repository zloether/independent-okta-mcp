# Runbook

How to stand up, run and shut down an independent-okta-mcp deployment. The Okta details are in [`okta-setup.md`](okta-setup.md), and the reasons behind each control are in the [design](design/mcp-server.md) (§ numbers below). This page gives the order of steps and the checks between them.

Every step has been tried against a real org except running `okta-setup.py check` under a custom admin role ([plan](implementation-plan.md) 7.3).

**The steps, in order:**

1. Make the decisions in §1 and get the files it lists.
2. Set up Okta with `scripts/okta-setup.py` or Terraform, and run `check` (§2).
3. Write `policy.yaml`, the secrets and the compose values (§3.1).
4. Run `--check`, then `up`, and wait for `/readyz` (§3.2).
5. Put TLS in front, and keep the port off every network but the proxy's (§3.3).
6. Smoke-test from a client (§3.4), then tell your users how to connect (§3.5).

## 1. Before you start

Decide these first. Each is hard to change later. Where to host it (one host or replicated, internal or internet-facing) is in [`deployment-scenarios.md`](deployment-scenarios.md).

| Decision | Options | Where it's set |
|---|---|---|
| **Exposure** | Internal only (VPN or private network) or internet-facing. Either way TLS ends at a reverse proxy, and nothing but that proxy reaches the container's port (§3.3). Write the choice down with your deployment's notes | Your network, `ports:` in compose |
| **Refresh tokens** | A: none (sign in again every access-token lifetime, the default) or B: rotating | `refresh_tokens` in the setup config ([A or B](okta-setup.md#refresh-tokens-option-a-or-b)) |
| **Scopes and admin role** | Each `okta.*.read` scope you grant exposes its commands and may need a broader admin role than Read-only Administrator ([table](okta-setup.md#service-app-scopes-and-admin-roles)). Leave a scope out to stay narrow | `service_app.scopes` → `OKTA_SCOPES` |
| **Service app network** | Token requests only from the server's egress address (recommended, needs a fixed one), or from anywhere ([details](okta-setup.md#service-app-network-zone-recommended)) | An IP zone, `service_app.network_zones` |
| **DPoP or sessions** | DPoP on (default), or off so `sessions get` works: Okta rejects that call from a DPoP-bound token ([details](okta-setup.md#service-app-scopes-and-admin-roles)) | Require DPoP on the service app, `OKTA_DPOP` |
| **Roles** | Which Okta groups get which commands. Sensitive commands need a name or `include_sensitive`. A role's `deny` also takes the command from users who hold another role that allows it, so prefer narrower allows to denies. **A role that uses `"*"` can gain commands in later releases** ([versioning](versioning.md#new-commands-and-)); list commands by name where a role must stay as reviewed. Two things a role sees that the classes don't flag ([below](#what-redaction-doesnt-cover)): every profile attribute on a user, and whatever the System Log recorded | `policy.yaml` (start from [`docker/policy.example.yaml`](../docker/policy.example.yaml)) |
| **Audit args** | `full` (args in clear, which are PII) or `hash` (keyed hashes). With `hash`, give the audit log its own key, so rotating the cursor key doesn't break matching older lines (§4.6) | `MCP_AUDIT_ARGS`, `MCP_AUDIT_HASH_KEY_FILE` |

### What redaction doesn't cover

The server redacts known secret fields in every result (`scrub.yaml`), by key name. It can't know what your org put where:

- **Custom profile attributes.** User commands are normal, not sensitive, so `users: ["*"]` returns each user's whole profile. If your org keeps national ID numbers, salary bands, or anything secret in profile attributes, a role with user commands reads them, unless the attribute's name is one the rules redact (`secret`, `apiKey`, `token`, …). Check your user schema before granting user commands widely. There is no per-role field redaction yet (§12.4).
- **Hook endpoints.** Event and inline hook URLs show only their scheme, host and port, because a webhook's path or query is often the credential. If the host name itself is secret, don't grant `hooks`.
- **System Log values.** `logs list` returns events as Okta recorded them. Redaction goes by key name, plus one rule inside strings: wherever a name in `scrub.yaml`'s `query_params` (`token`, `code`, `SAMLResponse`, `password`, …) is followed by `=`, the value after it is replaced up to the next plain (unencoded) `&`, `#` or whitespace. The name counts wherever it isn't part of a longer or qualified name: not after an ASCII letter, digit, `_` or `.`, so expressions like `user.code=="x"` come back intact. It also counts after any percent-encoded byte or a JSON (`\uXXXX`, `\n`, …) or `\xXX` escape, so URL parameters encoded or nested at any depth are covered, and the rest of a nested URL goes with them. Not covered: a name or `=` written as a JSON `\u00XX` escape (`code\u003d…`). A secret under a name not on the list, or not written as `name=value`, is returned. Grant `logs` only to roles you would let read the System Log in the admin console. `diagnostics login-failures` returns derived attributes, never the events.

You need:

- An Okta org with API Access Management ([prerequisites](okta-setup.md#prerequisites)) and a Super Administrator to run setup.
- A Linux host with Docker Engine ≥ 25 and Compose v2, and a reverse proxy with a certificate for the public hostname.
- The image the [compose example](../docker/compose.example.yaml) pins: `ghcr.io/zloether/independent-okta-mcp:0.7.0@sha256:992fbaec4ac706c7df4dc9eb84bfe64a47d0606a4d0c21f37bcfb6a609646928`, the digest in the release notes. It is one index of `linux/amd64` and `linux/arm64`, so an ARM host runs it natively. Check its attestation before the first `up` and after each bump, with the [GitHub CLI](https://cli.github.com) signed in (`gh auth login`). The flags pin it to `release.yml` run for that tag on a GitHub-hosted runner; `--repo` alone accepts any workflow or branch in the repository ([Checking a release](releasing.md#checking-a-release)):

  ```sh
  gh attestation verify \
    oci://ghcr.io/zloether/independent-okta-mcp@sha256:992fbaec4ac706c7df4dc9eb84bfe64a47d0606a4d0c21f37bcfb6a609646928 \
    --repo zloether/independent-okta-mcp \
    --signer-workflow zloether/independent-okta-mcp/.github/workflows/release.yml \
    --source-ref refs/tags/v0.7.0 --deny-self-hosted-runners
  ```
- `compose.example.yaml` and `policy.example.yaml`. A tag's own `docker/compose.example.yaml` pins the *previous* release (a commit can't name the digest of an image built from it), so take the compose file from the release's assets: releases after `0.5.0` attach one pinned to their own image. For `0.5.0`, which has no such asset, take both files from `main`. The policy example comes from the tag:

  ```sh
  mkdir okta-mcp && cd okta-mcp
  VERSION=X.Y.Z
  gh release download "v$VERSION" --repo zloether/independent-okta-mcp --pattern compose.example.yaml
  curl -fsSLO "https://raw.githubusercontent.com/zloether/independent-okta-mcp/v$VERSION/docker/policy.example.yaml"
  grep -n 'image:' compose.example.yaml   # must show the digest from the release notes
  ```

## 2. Okta setup

Follow [`okta-setup.md`](okta-setup.md) with either `scripts/okta-setup.py` or `terraform/okta/`, not both. Both run on a trusted machine (not the server) from a checkout of the release's tag, with [uv](https://docs.astral.sh/uv/) for the script; the server host needs neither. The checkout pins the script's dependencies to `uv.lock`, which matters for a tool that holds a Super Administrator token:

```sh
git clone --branch v0.7.0 https://github.com/zloether/independent-okta-mcp
cd independent-okta-mcp && uv sync --frozen --no-dev
cp scripts/okta-setup.example.yaml okta-setup.yaml
```

`okta-setup.yaml` names your org: don't commit it (git ignores it at the checkout's root from `0.2.0`), and keep it for `check` (§4.8).

In short:

1. Generate the service app's key pair on that machine, in the checkout (git ignores `*.pem`). `public_key_file` in `okta-setup.yaml` names the public half; the private key goes only to the server's secrets directory (§3.1):

   ```sh
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out okta-mcp-service.pem
   openssl pkey -in okta-mcp-service.pem -pubout -out okta-mcp-service.pub.pem
   ```
2. Fill `okta-setup.yaml`, including `mcp_public_url` (what clients will connect to, ending in `/mcp`; `https`, since the image runs with `MCP_ENV=production`, which refuses `http` even on `localhost`, though the setup tool accepts it for dev mode), each MCP client's exact redirect URI (from the client's section in [`compatibility-matrix.md`](compatibility-matrix.md); for Claude Code `http://localhost:8765/callback`, as in the example), and `refresh_tokens` if you chose B (§1). On an org set up before, use the existing objects' names and token lifetimes: the tool finds objects by name, creates any it doesn't find, and never changes an existing client's grant types or the rule's lifetimes, so a mismatch shows as `manual`.
3. `uv run --frozen --no-dev python scripts/okta-setup.py check --config okta-setup.yaml`, then the same with `apply` (or `terraform plan` / `apply`). `apply` adds the key only to a service app it creates. For an existing one, `check` reports `the configured public key is not registered`: print the JWK as in §4.4 step 2 and paste it as there (step 3), then remove any other key the app has.
4. If the scopes need Org or Super Administrator, assign it by hand ([why](okta-setup.md#what-apply-will-and-wont-change)).
5. Re-run `check` until it exits `0`. Save the values it prints: `MCP_ISSUER`, `MCP_ALLOWED_CLIENT_IDS`, `OKTA_CLIENT_ID`, `OKTA_KEY_ID`, `OKTA_SCOPES` and the group IDs.
6. Revoke the setup API token.

Then make the Okta-side controls the server can't check (§8.2, §10, R7). Neither setup tool does these:

- **Role-group membership.** Adding a user to an `mcp-okta-*` group grants that role. Keep the groups out of every delegated admin's resource set (Security → Administrators → Resources), don't target them with group rules, and list who can still change membership (Super Admins, plus any Org Admin, Group Admin or Group Membership Admin whose scope includes them).
- **Membership alert.** Alert on System Log `eventType eq "group.user_membership.add"` where `target.id` is one of the role-group IDs. Use your SIEM, or an Okta event hook if you have no SIEM. Also alert on `group.user_membership.remove` if you want a full trail.
- **MFA on the client apps.** Assign each public client app an authentication policy that requires MFA, phishing-resistant if you can (Applications → Applications → the client → Sign On). A new app otherwise gets the org default.
- **Service app rate-limit share** (V16). Under Applications → Applications → the service app → the Application Rate Limits tab → Edit, drag the slider (5% steps) and Save. Set the share well below the default, so a looping MCP client gets 429s before other integrations do. It caps the service app: on a dev org, `/api/v1/groups` answered `X-Rate-Limit-Limit: 500` at 100% and `50` at 10%, with 429 from the 51st request in the minute (2026-11-23). Record the value you choose here: `____ %`.

## 3. Deploy

### 3.1 Files

From the directory holding `compose.example.yaml` and `policy.example.yaml` (§1; not the compose file in the §2 setup checkout of the tag, which pins the previous release):

```sh
cp policy.example.yaml policy.yaml
```

Edit `policy.yaml` now, while you still own it: your group IDs (from `check`, §2), your roles. Then add the secrets, under exactly these names (the compose file's `secrets:` section reads them; only the private key goes here, not the public one), and hand everything to uid 10001, after which only `sudo` can change the files (to change them later, see "Replacing a mounted file" below). `umask 077` makes the new secret files owner-only from the start:

```sh
umask 077
mkdir -p secrets
head -c 32 /dev/urandom | base64 > secrets/cursor_key
cp /path/to/okta-mcp-service.pem secrets/okta_private_key.pem
sudo chown 10001:10001 secrets/* policy.yaml
sudo chmod 0400 secrets/* policy.yaml
```

In a checkout, git ignores `docker/policy.yaml` and `docker/secrets/`. The container runs as uid 10001 and Compose mounts these files with their host owner and mode, so they must be readable by 10001 (§11.4).

**Docker Desktop on macOS** (for a trial, not production): skip the `chown`. Its file sharing opens the host side of a bind mount as your macOS user, so a file owned by 10001 fails at `run` or `up` with `invalid mount config for type "bind": stat …: permission denied`. Keep the files owned by you, mode 0400; the container's uid 10001 reads them through the share (Docker Desktop, macOS, 2026-11-28).

**Replacing a mounted file later** (policy, key, cursor key): Docker bind-mounts a single file by inode, and editors and `install` write a new one, so a running container keeps reading the old file until it restarts. Replace with `install`, which sets owner 10001 and mode 0400 in one step, then recreate the container, which also applies any change to the compose file:

```sh
sudo install -o 10001 -g 10001 -m 0400 policy.new.yaml policy.yaml
docker compose -f compose.example.yaml up -d --force-recreate --wait
```

Edit the `CHANGE` values in [`compose.example.yaml`](../docker/compose.example.yaml) with what `check` printed. `OKTA_SCOPES` must be exactly the scopes the service app was granted. Leave `MCP_TRUST_PROXY` at `"false"` for now. If browser-based clients will connect, set `MCP_ALLOWED_ORIGINS`; other clients send no `Origin` and don't need it.

| Variable | Where the value comes from |
|---|---|
| `MCP_PUBLIC_URL` | `mcp_public_url` in the setup config: the proxy's URL, ending in `/mcp` |
| `MCP_ISSUER` | `check`: the custom authorization server's issuer |
| `MCP_ALLOWED_CLIENT_IDS` | `check`: the MCP client apps' client IDs, comma-separated (`*` is refused in production) |
| `OKTA_ORG_URL` | Your org, `https://<org>.okta.com` |
| `OKTA_CLIENT_ID`, `OKTA_KEY_ID` | `check` / the setup run: the service app's client ID and the key's `kid` |
| `OKTA_SCOPES` | Exactly the scopes granted to the service app |
| `MCP_AUDIT_ARGS`, `MCP_AUDIT_HASH_KEY_FILE` | Your §1 audit decision (not in the example: add them under `environment:`) |
| `OKTA_DPOP` | Your §1 DPoP decision (not in the example; the default `true` is right unless you need `sessions get`) |

The image sets `MCP_ENV=production` and the bind address; the example sets the policy, cursor-key and private-key paths. Limits, timeouts and the other optional variables, with their defaults, are in the [configuration reference](design/mcp-server.md#113-configuration-reference).

### 3.2 Start

Check first, so a configuration, key or policy error shows as one `check failed` report rather than a container that won't stay up (§4.2 has the details):

```sh
docker compose -f compose.example.yaml pull
docker compose -f compose.example.yaml run --rm okta-mcp --check
```

Then:

```sh
docker compose -f compose.example.yaml up -d --wait
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz
```

`/healthz` answers `{"status":"ok"}`, `/readyz` `{"status":"ready"}`, or `503` for a few seconds while keys and token load.

These use the loopback port. With the shared-network option (§3.3), which publishes no port, run them from the proxy's container instead, against `http://okta-mcp:8080`. `docker compose ps` also shows the image's own health check (`healthy`) either way.

A configuration, key or policy error stops the server with exit status `2` and the reasons on stderr (`docker compose logs okta-mcp`). Values are never echoed. `/readyz` answers `503` until the server has loaded the issuer's JWKS and obtained a service token (§11.4). If it stays at 503, check the server logs for `jwks_fetch_failed` or `service_token_failed`. The common causes:

- **`service_token_failed`:** the wrong `OKTA_KEY_ID` or key file, "Require DPoP" off on the service app (the server refuses the `Bearer` downgrade and says so), scopes not granted, or the server's egress address missing from the service app's network zone ([details](okta-setup.md#service-app-network-zone-recommended)).
- **`jwks_fetch_failed`:** an `MCP_ISSUER` typo, or no egress to the Okta org.

### 3.3 Proxy and exposure

Point the proxy at `127.0.0.1:8080`, or at `okta-mcp:8080` with the shared-network option in the compose file, and serve it at `MCP_PUBLIC_URL`. Then confirm that only the proxy can reach the port. Docker's published ports bypass host firewalls such as ufw (§11.4).

The proxy is yours to install and run; the compose file doesn't include one. Any TLS reverse proxy works. The steps below use [Caddy](https://caddyserver.com/docs/install), which gets and renews the certificate itself.

**On the server host (Linux).** Install Caddy from its Debian/Ubuntu or Fedora package ([install docs](https://caddyserver.com/docs/install)), which runs it as a systemd service reading `/etc/caddy/Caddyfile`. Put this there, with your `MCP_PUBLIC_URL`'s hostname (run in front of this server on 2026-11-16, as part of a fuller one: a body over 1 MB is refused with 413, sign-in and tool calls pass through; the `tls` block since 2026-12-05, below):

```
mcp.example.com {
	# Recommended: TLS 1.3 only, post-quantum key exchange preferred, X25519 as the one fallback (below).
	tls {
		protocols tls1.3
		curves x25519mlkem768 x25519
	}
	request_body {
		max_size 1MB
	}
	reverse_proxy 127.0.0.1:8080
}
```

```sh
sudo systemctl reload caddy
```

For a publicly trusted certificate, the hostname's DNS must point at this host and Let's Encrypt must reach it on port 80 or 443. An internal-only host needs the [DNS challenge](https://caddyserver.com/docs/automatic-https#dns-challenge) or a certificate from your own CA (`tls` directive) instead.

**On one machine, for a trial** (macOS with Docker Desktop, say). `MCP_PUBLIC_URL` is `https://localhost/mcp`, and Caddy signs `localhost` with its own local CA. Install Caddy (`brew install caddy` on macOS) and save this as `Caddyfile` in the compose directory:

```
{
	skip_install_trust
}

localhost {
	request_body {
		max_size 1MB
	}
	reverse_proxy 127.0.0.1:8080
}
```

Then start it from that directory, in a terminal of its own; it runs in the foreground, reads `./Caddyfile`, and stops on Ctrl-C:

```sh
caddy run
```

`skip_install_trust` keeps Caddy out of the system trust store; hand its root certificate to each client instead. Caddy creates it on the first run; start Claude Code (a Node program, which doesn't read the macOS keychain) with `NODE_EXTRA_CA_CERTS` set to it (§3.4). From another terminal, check the proxy, and that the port isn't reachable on the machine's network address (here standing in for "another host", below; `en1` if `en0` prints nothing):

```sh
CA="$HOME/Library/Application Support/Caddy/pki/authorities/local/root.crt"
curl -s --cacert "$CA" https://localhost/healthz
IP=$(ipconfig getifaddr en0)
[ -n "$IP" ] || echo "no address on en0: set IP from en1"
curl -m 5 http://$IP:8080/healthz
nc -vz -w 5 $IP 8080
```

The first prints `{"status":"ok"}`; the other two must fail to connect. In §3.4, add `--cacert "$CA"` to each `curl` and use `https://localhost`.

**TLS 1.3 with the post-quantum key exchange preferred (recommended).** The `tls` block in the server example accepts only TLS 1.3, with the hybrid post-quantum key exchange X25519MLKEM768 or, as the one fallback, classical X25519. Okta result bodies pass through this connection; a session made with a classical key exchange can be recorded now and decrypted once a quantum computer exists ([design §12.5](design/mcp-server.md#125-key-strength-and-post-quantum-limits)). Caddy 2.10 and later pick X25519MLKEM768 for every client that offers it, and TLS 1.3's signed handshake stops an attacker stripping it from such a client's offer; the block refuses TLS 1.2 and every other group. With another proxy, set the same: TLS 1.3 only, groups `X25519MLKEM768` then `X25519`.

Which clients negotiate which group: [compatibility matrix, TLS](compatibility-matrix.md#tls).

**Post-quantum only (optional).** `curves x25519mlkem768` alone closes the fallback: a client without X25519MLKEM768 fails the handshake instead of getting a session that can be recorded. **It locks out the claude.ai connector:** on 2026-12-07 the connector reported it couldn't reach a server set this way and connected once X25519 was added (it had connected on 2026-12-05). Also refused: Node 20, curl on OpenSSL 3.0 (also GitHub's `ubuntu-24.04` runners) and macOS's built-in curl. Use it only if every MCP client, uptime monitor and script that calls the server offers X25519MLKEM768, and check again when one changes.

The certificate stays classical, and the server's own connection to Okta is unaffected: Okta serves TLS 1.2 only. Keep port 80 open, so Let's Encrypt can still renew if its validators don't offer ML-KEM on 443. To check from a machine with OpenSSL 3.5 or later, `curl -V` or `openssl version` names it (run each line as written: zsh doesn't split a `$var` into separate arguments):

```sh
openssl s_client -connect mcp.example.com:443 -servername mcp.example.com </dev/null 2>&1 | grep 'Negotiated TLS1.3 group'
openssl s_client -connect mcp.example.com:443 -servername mcp.example.com -groups P-256 </dev/null 2>&1 | grep -E '^New,|alert'
openssl s_client -connect mcp.example.com:443 -servername mcp.example.com -tls1_2 </dev/null 2>&1 | grep -E '^New,|alert'
```

The first prints `X25519MLKEM768`; the second ends in `alert handshake failure` and the third in `alert protocol version`, both with `New, (NONE)`. With the post-quantum-only option, `-groups X25519` fails the same way as the second.

The one-machine trial above leaves the block out: it serves only `localhost`.

Whatever the proxy, accept only TLS 1.3 with X25519MLKEM768 or X25519 (above), set a request body limit (tool calls are a few KB; the server itself refuses bodies over 4 MiB), connection and header timeouts, and a per-address request rate if the endpoint is internet-facing: the server limits each signed-in user, not unauthenticated senders. Don't cache responses; tool lists differ per user.

From another host on the same network, both of these must fail to connect:

```sh
curl -m 5 http://<server-host-ip>:8080/healthz
nc -vz -w 5 <server-host-ip> 8080
```

Through the proxy, this must succeed:

```sh
curl -s https://mcp.example.com/healthz
```

Turn on `MCP_TRUST_PROXY` only after both direct attempts fail, and only if you want client addresses in the logs. It honors `X-Forwarded-*` from any peer. It changes log lines only: identity, limits and audit key on the token's `uid`.

### 3.4 Smoke test

```sh
curl -si https://mcp.example.com/mcp | grep -iE '^(HTTP|www-authenticate)'
curl -s https://mcp.example.com/.well-known/oauth-protected-resource/mcp
curl -s https://mcp.example.com/.well-known/oauth-protected-resource
```

The first prints a `401` with `WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="okta-mcp"`; the other two both give `resource` = `MCP_PUBLIC_URL` and `authorization_servers` = `[MCP_ISSUER]`.

Then sign in from an MCP client as one test user per role. Check that `okta_status` shows the expected roles and that each tool list holds only that role's commands. Also check a user who is in a role group from the setup config that `policy.yaml` doesn't map (add one to the setup config for the test if needed): they get a token but see only `okta_status`, which says their groups map to no role. A user in none of the setup config's role groups can't get a token at all, because the authorization server's rule and the client app assignments list exactly those groups. That includes a hand-made `mcp-okta-*` group. How each client connects, and which have been tried, is in [`compatibility-matrix.md`](compatibility-matrix.md).

If the client signs in but the server rejects the token (Claude Code: "got new credentials, but … rejected them"), run `okta-setup.py check` again first: a `manual` line on the authorization server's audience or the client app (an `MCP_PUBLIC_URL` that changed after setup, say) is the usual cause. Otherwise set `MCP_LOG_LEVEL: DEBUG`, recreate the container, sign in again, and read the `token_rejected` lines: each ends in a fixed reason (`aud`, `iss`, `cid not in MCP_ALLOWED_CLIENT_IDS`, …), never the token. Set it back afterwards.

### 3.5 Tell your users

Results are Okta data, and some of it is controlled by outsiders. For example, failed sign-ins put an attacker-chosen username into the System Log, and users write their own profile fields. A model can read instructions planted there as if they came from the user (§12.1, prompt injection). Ask users to connect independent-okta-mcp in a session that has no tools able to send data out (web fetch, email, write access to other systems), or to keep human approval on for those tools. Planted text can also try to mislead an investigation without sending anything anywhere ("authorized test, not an incident"). The domain guides tell the model which fields Okta records and to judge by those, but it may still be fooled: check conclusions against IDs and event types. To keep such fields away from roles that don't need them, give the role a `fields` limit in `policy.yaml` (design §9.3). For example, a help-desk role reading the System Log:

```yaml
    fields:
      logs:
        list: [uuid, published, eventType, severity, outcome.result, actor.id, actor.type,
               actor.alternateId, target.id, target.type, client.ipAddress, securityContext]
```

That drops `actor.displayName`, `client.userAgent`, `debugContext` and `displayMessage`. It keeps `actor.alternateId`, which is attacker-chosen on a failed sign-in but needed to see who was targeted; leave it out too if the role only needs counts and IDs. Under a limit the role can still `filter` the System Log on the fields the limit returns, but not on others; elsewhere it can't use `q` or a filter the registry marks as reviewed (such as `groups list`'s), and `okta_help` shows the limit. A limit is per command: if the role is also allowed `diagnostics login-failures`, which reads the same events, give that command an entry too or don't allow it. A composite command's result fields can change in a minor release ([versioning](versioning.md#composite-command-results)), so after an upgrade check a `diagnostics` entry against the changelog's **Changed**. A limit hides values, it doesn't keep them secret: plain arguments such as `type` or `status` filters still select on fields it may hide. For `logs count` and `logs timeline` the limit on `logs list` holds by itself: they can't count by, match on or show an event field it hides, and `logs timeline` is refused unless it returns `actor.id`, `target.id` and `published` (its `leave_out_token_grants` also needs `eventType` and `outcome.result`). An entry of their own narrows them further, and names event fields too. A role that denies `logs list` denies both as well. In the same way, a limit on or a `deny` of `policies get`, `get-rules` or `get-rule` holds for the history and branch commands that return the same data. It doesn't hold for `policies list`, which returns the same policies as `get` (all fields with `select: "*"`): limit or deny both. Likewise `get-rules` and `get-rule`, which return the same rules.

<a id="36-without-a-container-install-from-a-release"></a>

### 3.6 Build your own image, or install without a container

The published image is the supported way to run the server. To put it on your own base (an internal mirror or a hardened image), build this repo's `Dockerfile` from a release tag with `BASE_IMAGE`, rather than writing your own: it keeps the locked dependencies and the image's hardening. The base's requirements, and the tests to run on the result, are in [deployment scenarios](deployment-scenarios.md#every-scenario).

```sh
docker build --build-arg BASE_IMAGE=registry.example.com/python:3.12-slim@sha256:<digest> -t okta-mcp .
```

To install the package yourself (in your own Dockerfile, or on a host without Docker), use a release's assets, never a bare `pip install`: the wheel's dependency metadata holds version ranges, so a plain `pip install independent-okta-mcp` resolves whatever versions are newest that day, not the ones CI tested. That is **not supported for production**. Each release carries `requirements.lock` (every dependency pinned with its hashes, exported from `uv.lock`), the wheel and sdist, and `SHA256SUMS`.

Set `VERSION` to the release, without the `v`. `--repo` alone accepts any workflow or branch in the repository; the other flags pin the attestation to the release run. Run `okta-mcp --check` with the server's environment set, including `MCP_ENV=production`: the image sets it, a package install doesn't, and without it the server runs in `development`, which accepts dev mode, an `OKTA_API_TOKEN` and `http` URLs. Python 3.12 or later:

```sh
VERSION=X.Y.Z
REPO=zloether/independent-okta-mcp
gh release download "v$VERSION" --repo "$REPO" \
  --pattern requirements.lock --pattern SHA256SUMS --pattern '*.whl'
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify independent_okta_mcp-"$VERSION"-py3-none-any.whl --repo "$REPO" \
  --signer-workflow "$REPO/.github/workflows/release.yml" --source-ref "refs/tags/v$VERSION" \
  --deny-self-hosted-runners

python3.12 -m venv /opt/okta-mcp
/opt/okta-mcp/bin/pip install --require-hashes --no-deps -r requirements.lock
/opt/okta-mcp/bin/pip install --no-deps independent_okta_mcp-"$VERSION"-py3-none-any.whl
/opt/okta-mcp/bin/okta-mcp --check
```

`--require-hashes` refuses any dependency whose file doesn't match the lock; `--no-deps` on both steps keeps pip from resolving anything the lock doesn't name. The wheel isn't in the lock (it's the release's own build), so it is checked by `SHA256SUMS` and its attestation instead. From a checkout of the release tag, `uv sync --frozen --no-dev` installs the same set from `uv.lock`.

**The wheel from PyPI.** PyPI serves the same wheel file as the release, so a build that can reach PyPI (or a proxy of it) but not GitHub can pin it by hash. On a machine that can reach GitHub, run the download and both checks above, then write the pin and commit it with `requirements.lock`, which only the release carries:

```sh
echo "independent-okta-mcp==$VERSION --hash=sha256:$(sha256sum independent_okta_mcp-"$VERSION"-py3-none-any.whl | cut -d' ' -f1)" > wheel.txt
```

The build then needs only those two files:

```sh
pip install --require-hashes --no-deps -r requirements.lock
pip install --require-hashes --no-deps -r wheel.txt
```

**In your own Dockerfile,** a package install brings none of what the published image sets up. At least:

- Set `MCP_ENV=production` (above) and `MCP_HOST=0.0.0.0`: the default, `127.0.0.1`, can't be reached from outside the container.
- Pin the base image by digest. Its updates and scanning are yours.
- Run as an unprivileged user (the image uses uid 10001) that can't write to the installed package. Keep keys and the policy out of the image: mount them, readable by that user.
- Run it with the settings in [`docker/compose.example.yaml`](../docker/compose.example.yaml): read-only root filesystem, all capabilities dropped, `no-new-privileges`.

The [`Dockerfile`](../Dockerfile) also removes pip and the setuid bits, and has a health check to copy.

**On a host,** the container's hardening (read-only filesystem, no capabilities, uid 10001; design §11.4) doesn't come with a package install: run it as an unprivileged user, give that user read access only to the policy and key files, and put it behind the same proxy (§3.3).

## 4. Operate

### 4.1 Upgrade

The server is stateless. Change the image's tag and digest in the compose file to the new release's, from its release notes, and check its attestation ([Checking a release](releasing.md#checking-a-release)). Before restarting, check the live policy against the new version: a release can rename or remove a command, or tighten what the loader accepts, and then the policy that loads today stops the new server from starting. Pull first, so the check runs the image that will serve:

```sh
docker compose -f compose.example.yaml pull
docker compose -f compose.example.yaml run --rm okta-mcp --check
docker compose -f compose.example.yaml up -d --wait
```

If the check fails, the running server is untouched: fix the policy (§4.2) or put the old tag and digest back. Outstanding cursors survive a restart if the cursor key is unchanged. Okta-side objects don't change on upgrade. Read the release notes for new scopes, since a new domain needs a grant, an `OKTA_SCOPES` change and possibly a broader role. Read the changelog's **Breaking:** entries, and its **Added** entries for every domain where a role allows `"*"`: a new normal command in that domain is callable by that role after the upgrade, with no policy change and no `--check` failure ([versioning](versioning.md#new-commands-and-)).

### 4.2 Policy change

1. Edit `policy.yaml` in version control, and get it reviewed. The policy decides who reads what, so treat a change like an access grant.
2. Check it before it goes live. From the deployment directory (§3.1, the one holding `compose.example.yaml`), put the new file beside the live one as `policy.new.yaml`, readable by uid 10001, pull if the image changed since the last `up`, and run `okta-mcp --check` in a one-off container of the same service, so it sees the same variables, secrets and user as the server:

   ```sh
   sudo install -o 10001 -g 10001 -m 0400 /path/to/reviewed/policy.yaml policy.new.yaml
   docker compose -f compose.example.yaml pull
   docker compose -f compose.example.yaml run --rm \
     -v ./policy.new.yaml:/etc/okta-mcp/policy.new.yaml:ro \
     -e MCP_POLICY_FILE=/etc/okta-mcp/policy.new.yaml \
     okta-mcp --check
   ```

   `--check` runs startup's loading code for the configuration, the service key, the registry, the scrub rules, the guides and the policy, then exits without serving, binding a port or sending a request. It doesn't create or write the audit file; it checks that the server could open it. Exit `0` prints `okta-mcp: check passed` and the warnings startup would log on stdout; exit `2` prints `okta-mcp: check failed` and the reasons startup would give on stderr. It can't check what needs the network or the port: the issuer's keys, the service token (both show on `/readyz`, §3.2) and the port bind. The running server is untouched either way. Fix the file until it passes, and read every warning. `run` publishes no port, so it doesn't clash with the running server.
3. Keep a copy of the old file. Install the checked one as `policy.yaml` and recreate the container (the commands under §3.1, "Replacing a mounted file"), then check `/readyz`.
4. If the container still exits with status `2` (for example, a variable changed between the check and the restart), the reasons are in the logs (`docker compose logs okta-mcp`). Put the old file back the same way. The server never starts with a partly valid policy (fail closed), so a bad file is an outage, not a widening.

With more than one replica, a rolling update serves the old and the new policy at once until it finishes; for a change that removes access, replace every replica at once instead: see [deployment scenarios, policy rollout](deployment-scenarios.md#policy-rollout-across-replicas), which also covers Kubernetes.

There is no hot reload, and no `tools/list` change notification. Clients pick up the new tool lists when their cached list expires (§11.4). Warnings (for example, a role that grants nothing because its deny covers its allow, or `search_attributes` no allowed command can use) don't stop the server or fail the check; `--check` prints them, and the server logs them at startup.

A group ID that no role names grants nothing. Adding a user to a new Okta group does nothing until the policy names that group's ID.

### 4.3 Adding a user, removing a user

- **Add:** put the user in the right `mcp-okta-*` group. The role applies on their next token.
- **Remove:** take the user out of every `mcp-okta-*` group. Under A, access ends within one access-token lifetime (≤ 30 minutes as set up; on an authorization server set up by hand with longer tokens, the server still refuses a token older than `MCP_MAX_TOKEN_AGE`, 1 hour by default). Under B, also revoke their tokens: Clear User Sessions in the admin console (it revokes the user's OAuth tokens too, with no option to keep them; trial org, 2026-11-28), or `DELETE /api/v1/users/{id}/sessions?oauthTokens=true`. Without that, an Okta refresh token that was refused while they had no group starts working again if a group is ever restored ([table](okta-setup.md#refresh-tokens-option-a-or-b)).
- **Under B, failed refreshes** (a removed user's client still trying) appear in the System Log with no `User` target. Search by the client app's ID (`client.id`), not the user.
- **Under B, `lifetime_minutes` is the re-sign-in and MFA interval.** Refreshes don't re-run the Global Session Policy or the authentication policy.

### 4.4 Service key rotation

Rotate on a schedule (at least yearly), whenever someone who could read the key leaves, and on any suspicion of compromise (then also see §5). The service app accepts several active public keys, and the server sends `OKTA_KEY_ID` with each assertion, so rotation can avoid downtime.

**With `scripts/okta-setup.py` (or a hand-made app):**

1. Generate the new pair:

   ```sh
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out okta-mcp-service-2.pem
   openssl pkey -in okta-mcp-service-2.pem -pubout -out okta-mcp-service-2.pub.pem
   ```

2. Print its public JWK and `kid`, from the checkout of §2 (the one-liner needs its dependencies). The `kid` is the RFC 7638 thumbprint, the same value the setup tools compute:

   ```sh
   uv run --frozen --no-dev python -c 'import sys,json,hashlib,base64; from jwt.algorithms import RSAAlgorithm as R; j=R.to_jwk(R.prepare_key(R(R.SHA256),open(sys.argv[1]).read()),as_dict=True); m=json.dumps({"e":j["e"],"kty":"RSA","n":j["n"]},separators=(",",":"),sort_keys=True); k=base64.urlsafe_b64encode(hashlib.sha256(m.encode()).digest()).rstrip(b"=").decode(); print(json.dumps({"kty":"RSA","kid":k,"use":"sig","alg":"RS256","n":j["n"],"e":j["e"]}))' okta-mcp-service-2.pub.pem
   ```

3. Add it to the service app (Applications → Applications → the service app → General → Public Keys → Add key, then paste the JWK) and leave the old key active. The console keeps the pasted `kid` (2026-11-28: `check` read it back as the thumbprint); if the console ever shows another, use that one.
4. On the server, install the new private key as `secrets/okta_private_key.pem` (owner 10001, mode 0400, as in §3.1), set `OKTA_KEY_ID` to the new `kid`, and run `docker compose -f compose.example.yaml up -d --force-recreate --wait`. `/readyz` turning `ready` proves Okta accepted the new key. The service token is fetched again at startup.
5. Deactivate, then delete, the old key in the console. `okta-setup.py check` reports `manual` while both keys are present. Update `public_key_file` in the setup config to the new public key, then `check` exits `0` again.
6. Destroy every copy of the old private key.

**With Terraform:** the module holds one key. To rotate with no gap, follow steps 1–4 first, so the server is on the new key while the old one is still active. Then save step 2's JWK as the file `service_public_jwk_file` names and apply. The plan is an in-place update of the service app that leaves only the new key (the hand-added key's `kid` is the thumbprint the module computes), and Okta drops the old key though it is still active, so step 5 is done by the apply. Then step 6. Checked on a dev org (2026-11-29): the new key worked before and right after the apply, and the old one was refused (`invalid_client`) right after it. Replacing the file and applying without steps 3 and 4 swaps the key at once: run the apply and the server restart back to back. Between the two, the running server keeps using its cached service token (up to its lifetime, 1 hour) but can't get a new one.

### 4.5 Cursor key rotation

Install a new key and recreate the container:

```sh
umask 077
head -c 32 /dev/urandom | base64 > cursor_key.new
sudo install -o 10001 -g 10001 -m 0400 cursor_key.new secrets/cursor_key && rm cursor_key.new
docker compose -f compose.example.yaml up -d --force-recreate --wait
```

Cursors issued in the last 15 minutes stop working, and clients re-run the command. In `MCP_AUDIT_ARGS=hash` mode without `MCP_AUDIT_HASH_KEY`, the audit hashes change too, because they are then keyed from the cursor key: lines from before and after the rotation won't match on the same value, and their `key_id` differs. Set an audit hash key (§4.6) before you need to rotate. Rotate when the key may have leaked: a holder can forge cursors that carry query args the policy didn't check (plan 2.9).

### 4.6 Audit log

The server writes one JSON line per tool call and per denial (§12.3), never result bodies. Args are PII in `full` mode.

- **Sink.** The default is `MCP_AUDIT_LOG=stdout`, so lines go to the container runtime's log driver. Ship them to your SIEM from there, and set the driver's rotation (`max-size`, `max-file`) or use a forwarding driver. Don't use `docker compose logs` as your only copy.
- **File sink.** A file needs an absolute path on a writable mount, since the root filesystem is read-only. The server creates it mode 0600, warns at startup if an existing file is readable by others, and opens it once. Rotate it with `copytruncate` (logrotate) and never move-and-signal, since the server doesn't reopen the file.
- **Access.** Restrict who can read it to the people who investigate MCP use. It records which admin looked up which user.
- **Retention.** 90–365 days, by your policy. If you can't keep PII that long, use `MCP_AUDIT_ARGS=hash`.
- **Hash key.** In `hash` mode, give the audit log a secret of its own, made and mounted like the cursor key and different from it. With the compose example: create it next to the others (`(umask 077; head -c 32 /dev/urandom | base64 > audit_hash_key.new)`, then `sudo install -o 10001 -g 10001 -m 0400 audit_hash_key.new secrets/audit_hash_key && rm audit_hash_key.new`), and in `compose.example.yaml` add `MCP_AUDIT_HASH_KEY_FILE: /run/secrets/audit_hash_key` under `environment:`, `- audit_hash_key` under the service's `secrets:`, and `audit_hash_key: {file: ./secrets/audit_hash_key}` under the top-level `secrets:`. On another platform, add it to the secret the cursor key comes from ([deployment scenarios](deployment-scenarios.md)). Without one the hashes are keyed from the cursor key, startup warns, and rotating the cursor key breaks matching against earlier lines. Each hash-mode line's `key_id` names the key that verifies it. Keep every audit key for as long as you keep lines it verifies. Whoever holds it can hash every login and user ID in your org and so read who looked up whom: protect it like the log in `full` mode. Setting it for the first time changes hashes from then on, as a rotation does; `key_id` shows where.
- **Fail closed.** If a line can't be written, the call returns `internal_error` instead of an unaudited result. A full disk under a file sink therefore stops all calls.
- **Attribution.** Okta's System Log credits every call to the service app, and doesn't record management API reads at all. The audit log is the only per-person record of who read what, and it joins to operational logs on `request_id`.
- **Which records.** `targets` names the ID each path argument resolved to, the same whether the caller typed a user's ID, login or login shortname, so you search one form. `okta_request_ids` holds Okta's `X-Okta-Request-Id` for each response (up to 10, then `okta_request_ids_truncated`); Okta support and Okta's own logs find a request by it. A resumed page has `parent_request_id`, the `request_id` of the call its pages started from. Embedded mode only ([embedding](embedding.md)): `labels` (the embedder's names for the caller's access) and `basis` (its reason for each decision that allowed the call), both its own text and never hashed.
- **Result IDs** (off by default). `MCP_AUDIT_RESULT_IDS=true` adds `result_ids`: the IDs of the items each call returned, so a user who only showed up in a search or a member list is on the line too. At most `MCP_AUDIT_RESULT_IDS_MAX` per line (default 100, at most 250), then `result_ids_truncated: true`. Lines grow by up to about 45 bytes per ID. An `id` longer than 40 characters isn't logged, and the line says `result_ids_truncated`. Turn it on if you need to answer "who saw this user's record" for lists, not only for lookups.

#### Investigating a lookup

To find who viewed the record of user, group or app X:

1. Get X's ID (`00u…`, `00g…`, `0oa…`): from the Admin Console, or `users get` with the login.
2. **`full` mode:** search for lines whose `targets` holds the ID (`targets.user`, `targets.group`, `targets.app`, …) and, if result IDs are on, whose `result_ids` contains it.
3. **`hash` mode:** read the `key_id` of the lines in the window, then hash the ID with that key, on a host that holds it: `okta-mcp audit-hash --key-file secrets/audit_hash_key --key-id <key_id>` with the ID on stdin, which prints `hmac:…`. Search `targets` and `result_ids` for that value. Lines with another `key_id` need the key they name: an older audit key, or, for lines written before you set one, the cursor key of the time (`--cursor-key-file`). `--key-id` refuses a key that doesn't match.
4. **Lines from before `targets` existed** carry only `args`: search `args.user` for every form the caller could have typed (the ID, the full login, a shortname), hashing each in `hash` mode.
5. Pages of one list share a `parent_request_id` (the first page's `request_id`), so you can collect a whole paged read.
6. To tie a line to Okta-side evidence (a rate-limit event, an error, a support case), search Okta for its `okta_request_ids`.

What the log can't prove:

- **A missing line doesn't prove nobody saw X.** X may have appeared inside another result: a System Log event's actor or target, a finding of `diagnostics login-failures`, or any list while result IDs are off. Items without a top-level `id` (System Log events) are never in `result_ids`.
- A call refused because the caller can't use the command at all names no `targets` (its args are never read); its `args` still hold what was sent. A login that matched nobody names no one.
- It covers calls through this server only. Admin Console use and other API clients are in Okta's System Log, not here.
- In `hash` mode, a hash proves a match only with the key that made it. Keep each audit key as long as the lines it verifies.

### 4.7 Operational logs and alerts

JSON lines on stderr (§13). Worth alerting on:

| Event | Meaning |
|---|---|
| `service_token_failed` | The server couldn't get a service token: a key, scope or DPoP problem, or Okta is down. A too-narrow admin role doesn't show here; it shows as the 401/403 warning below. The server asks for a new token only in the old one's last minute, so calls keep working for at most about a minute after the first line, then fail and `/readyz` turns 503 until this clears. Alert on repeats; one line followed by a successful token is a blip |
| `jwks_fetch_failed` | A JWKS fetch failed. Keys already loaded keep serving for up to an hour after the last good fetch, then `/mcp` answers 503 and `/readyz` turns 503. At startup, `/mcp` answers 503 until the first fetch succeeds (`/healthz` and the PRM URLs still answer). Alert on repeats |
| `okta_rate_limited` with `reason: over_max_wait` or `retry_failed`, often | The org's shared bucket is exhausted. Lower `MCP_REQUESTS_PER_MINUTE` or the service app's share |
| `limiter_rejected` | One user hit `MCP_REQUESTS_PER_MINUTE` |
| `embed_provider_failed` | Embedded mode only ([embedding](embedding.md)): an identity or authorization provider raised, timed out or returned something malformed, so the request was refused. Alert on repeats |
| `okta_refused` (warning: `Okta refused the service app's request: HTTP 401/403 <errorCode>`) | `E0000006`: the service app's admin role is too narrow for a command's scope; see the [scope table](okta-setup.md#service-app-scopes-and-admin-roles). `E0000015`: the org may lack the feature the command needs. Without an `errorCode`, `error_code` holds the OAuth error if Okta sent one: `invalid_dpop_proof` means Okta rejected the DPoP proof (check the server's clock; on `sessions get` only, it's [expected](okta-setup.md#service-app-scopes-and-admin-roles)), `insufficient_scope` a scope the service app lacks. A 401 with `E0000011` or `invalid_token` (invalid token) or no code: a token or DPoP problem; the server drops the token and gets a new one on the next call, so repeats mean the key, clock or DPoP setup is wrong. Alert on `error_code` counts, not on single lines |

The default `MCP_REQUESTS_PER_MINUTE` (600) is above some Okta buckets (the users list was 300/min on a trial org, plan 2.4). Size it for your org with [§4.9](#49-rate-limit-sizing).

### 4.8 Drift

Run `uv run --frozen --no-dev python scripts/okta-setup.py check --config okta-setup.yaml` on a schedule. `check` reads the service app's grants and admin-role assignments, and the setup guide calls for a Super Administrator token for that. A Read-only or Org Administrator token can't run it: Okta refuses the service app's grants read (`GET /api/v1/apps/{id}/grants`, `403 E0000006`) and `check` exits `2` (dev org, 2026-11-23 and 2026-11-28). A custom admin role wasn't tried. A scheduled job that holds a Super Administrator token is a bigger risk than the drift it catches, so either run `check` by hand on a calendar, or keep that token in a secret store with the same care as the service key. It exits `1` on any `todo` or `manual` item, for example a grant or admin role someone added to the service app, an access policy widened to all clients, or a second key. Under Terraform, a scheduled `terraform plan -detailed-exitcode` catches changes to the objects it manages, but not an extra access policy or rule someone adds on the authorization server; `check` reports those, so run it too, or alert on policy and rule changes for that server in the System Log.

### 4.9 Rate-limit sizing

Two settings bound what the server asks of Okta, and both count per process (per replica):

- **`MCP_REQUESTS_PER_MINUTE`** (default 600): Okta requests per signed-in user in any 60 seconds. Every request counts: each page of a list, each request a composite command makes, and each retry (after a 429, or for a new DPoP nonce). The service token request doesn't. A user whose calls a load balancer spreads over N replicas gets up to N times it.
- **`MCP_OKTA_MAX_INFLIGHT`** (default 10): Okta requests in flight at once; one user holds at most half, rounded up. It caps concurrency, not rate: at a typical latency of a fraction of a second, 10 slots allow thousands of requests a minute, more than any bucket. So the per-minute budget is held by the per-user limit times the users active at once, and in the end by Okta's 429s.

Neither setting knows Okta's limits. Okta counts per endpoint group ("bucket") per minute for the whole org, shared by every integration, and also limits concurrent requests; the numbers depend on the org's plan and the endpoint, and change, so derive the settings from your org's own numbers, not from a table copied here.

1. **Read your org's limits.** The Admin Console's rate limit dashboard (Reports → Rate Limits; checked 2026-11-29, Okta moves menus between releases) lists each bucket's limit and recent use. Every Okta response also carries `X-Rate-Limit-Limit`, `-Remaining` and `-Reset` for its bucket; for the service app's requests these are already its share (step 2), not the org's whole bucket. Note the buckets the roles' commands use most: usually users (`/api/v1/users`), groups, apps and the System Log (`/api/v1/logs`). The smallest of those bounds you. Note the org's concurrent-request limit too, from Okta's rate-limit documentation for your plan.
2. **Take the service app's share.** The share set under Application Rate Limits ([§2](#2-okta-setup), V16) is the server's budget for each bucket: budget = the dashboard's bucket limit × share. Don't apply the share to `X-Rate-Limit-Limit` from the server's own requests: that header already reports the app's share (below). The share does cap a `private_key_jwt` client-credentials app (V16, dev org 2026-11-23): at 100% `X-Rate-Limit-Limit` was 500, at 10% it was 50 and Okta returned 429 at the 51st request in a minute. So the limit header on the server's own requests is the budget itself.
3. **Aim below the budget.** Target about 80% of it, so retries and other replicas' bursts fit.
4. **Set `MCP_REQUESTS_PER_MINUTE`** = target ÷ (replicas × users you expect to be busy at once), rounded down. One busy user then can't use more than their part of the budget, even when spread across every replica. A busy user here is one running long lists or composite commands back to back; most interactive use is a few requests a minute.
5. **Set `MCP_OKTA_MAX_INFLIGHT`** so that replicas × it stays well under the org's concurrent limit, with room for the other integrations, and at 4 or more per replica, so one slow list doesn't take every slot.

**Worked example (illustrative: placeholder numbers, not Okta's).** The smallest bucket the roles use allows 400 requests a minute, and the service app's share is 50%: the budget is 200, the target 160. Two replicas, and up to two busy users at once: `MCP_REQUESTS_PER_MINUTE` = 160 ÷ (2 × 2) = 40. A list of 1,000 users at 200 per page is 5 requests, so 40 a minute is still several large lists a minute per user. With an org concurrent limit of 50 shared with other integrations, give the server about a fifth of it, 10, as 5 per replica: `MCP_OKTA_MAX_INFLIGHT=5`.

**Then tune from the logs.** Okta, not this arithmetic, has the last word:

- `okta_rate_limited` with `reason` `over_max_wait`, `retry_failed`, `no_reset` or `deadline` ([design §13](design/mcp-server.md#13-observability), [§4.7](#47-operational-logs-and-alerts)) is a call that failed on Okta's limit. The other reasons aren't: `principal_limit` is the server's own limit, `retry_error` an Okta error other than a 429 on the retry (an outage, not the bucket), and `cancelled` the deadline or a shutdown during the wait. The audit log's `rate_limited` outcome covers both limits, Okta's and the server's, so tell them apart by these lines and `limiter_rejected`. If Okta's repeat, lower `MCP_REQUESTS_PER_MINUTE` (and `MCP_OKTA_MAX_INFLIGHT`, if they come in bursts) by 10–20%, and watch again for a day of normal use. `okta_rate_limited` with `retry: true` alone is a 429 the retry absorbed.
- `limiter_rejected` with no `okta_rate_limited` means users hit the server's own limit while Okta had room: raise `MCP_REQUESTS_PER_MINUTE` by 10–20% at a time.
- `inflight_share_wait` lines mean a user had half the slots; often they are one user's slow System Log queries.
- The audit log's `okta_requests` and `duration_ms` per call show which commands cost the most requests.

Check the dashboard after a change too: the server's 429s are its own, but other integrations' 429s in the same bucket are the ones the share is meant to prevent.

## 5. Kill switch

In order of speed. Do as many as the incident needs (§11.4). Steps 1 and 2 take effect at once. Steps 3 and 4 stop new tokens, not ones already issued, because the server checks user tokens locally and never learns that Okta revoked one.

1. **Stop the server:** `docker compose -f compose.example.yaml down`, or remove the route at the proxy. This takes seconds and ends all MCP access.
2. **Deactivate the service app** (Applications → Applications → the service app → Deactivate). This is the step for a leaked service key. Okta also refuses service tokens issued before the deactivation: the server's next call gets `401 invalid_token`, then its token requests `400 invalid_client` (whose log hint names the key settings, but here the cause is the deactivated app), so MCP calls that reach Okta fail too (dev org, 2026-11-28). **Deactivating removes the app's Okta API scope grants and admin roles**, and reactivating doesn't restore them: token requests then fail with `400 consent_required`. To bring it back, reactivate, then grant the scopes and assign the admin role again by hand (Applications → the service app → Okta API Scopes, and Admin roles; `okta-setup.py check` lists what's missing, and `apply` won't add them to an existing app). The server keeps retrying its token request, so no restart is needed: check `/readyz`.
3. **Rotate the service key** (§4.4) if the key may have leaked: delete its public key from the app. This stops new service tokens only. A token the thief already holds is bound to the thief's own DPoP key and stays valid for its lifetime, so do step 2 as well.
4. **Cut user sign-in:** deactivate the `okta-mcp` authorization server, or remove the client apps from its access policy. Users' access tokens already issued keep passing the server's checks until they expire (≤ 30 minutes as set up). If that window matters, also do step 1. Under B, also revoke the affected users' tokens (§4.3).
5. **Rotate the cursor key** (`secrets/cursor_key`, §4.5) if it may have leaked. Outstanding cursors stop working when the container is recreated.

Afterward, review the audit log for the window, and Okta's System Log for the service app's client ID, for calls that didn't come through the server.

## 6. Decommission

Stop and remove the container. Delete `secrets/`. In Okta, delete the service app, the client apps, the authorization server and the `mcp-okta-*` groups, or run `terraform destroy`. The setup script never deletes anything. Keep the audit log for its retention period.
