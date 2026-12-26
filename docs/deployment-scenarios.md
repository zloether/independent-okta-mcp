# Deployment scenarios

Where to run independent-okta-mcp, and how. This page helps you choose; the [runbook](runbook.md) has the steps for each choice.

The server is one stateless process: no database, no disk writes, no session store. Everything it needs is a config, a policy file and two secrets: the service app's private key and the cursor key. So the hosting choice comes down to who can reach the endpoint, how much downtime you can accept, and how much platform you already run. Not to capacity.

## Choose

| | A. One host, internal | B. One host, internet-facing | C. Replicated, behind a load balancer |
|---|---|---|---|
| **For** | A team on one network or VPN, local MCP clients | A small team, or any hosted MCP client | A business service other teams depend on |
| **Runs on** | A VM or on-prem server: Docker Compose and a reverse proxy | The same, plus edge rate limiting | A container platform with 2+ replicas across zones |
| **Reachable from** | The private network only | The internet; auth on every request | The internet or a private load balancer |
| **Hosted clients** (a client that runs in its vendor's cloud) | ✗ Can't reach it | ✓ | ✓ (needs a public or allowlisted endpoint) |
| **Downtime** | A host failure or reboot is an outage until you fix it; restarts take seconds | The same | A replica or zone can fail without one |
| **Ops effort** | Lowest | Low, plus watching the edge | Platform skills: IaC, secrets manager, LB, alarms |
| **Rough cost** | One small VM | One small VM | Load balancer + WAF + 2 small tasks; several times A [rough] |

Rules of thumb:

- **Start with A if you can.** Keeping the endpoint off the internet removes the largest class of risk (unauthenticated traffic and probing) at no cost. It works when every user runs a local MCP client, such as Claude Code, and can reach the network.
- **You need B or C if anyone uses a hosted client.** A client that runs in its vendor's cloud connects from the vendor's network, not the user's. Narrow B or C to that vendor's published egress ranges where it publishes them. [`compatibility-matrix.md`](compatibility-matrix.md) lists which clients have been tried.
- **Choose C when an outage would page someone.** Not for load: one process is enough for most teams (see [Capacity](#capacity)).
- **If your company runs MCP servers behind a central gateway, read [D](#d-behind-a-central-mcp-gateway) as well.** It changes who reaches the server and how users are identified, not where it runs: host it as A, B or C.
- **One deployment per Okta org.** A server reads one org (`OKTA_ORG_URL`). For production and preview, or an acquired company's org, run one each, with its own hostname, authorization server, service app, keys and policy, and give users' clients a name that says which org it is (`okta-prod`, `okta-preview`).

To give the server to every user's client from one place, see [Rolling out to many users](compatibility-matrix.md#rolling-out-to-many-users).

## Every scenario

These hold whatever you pick. The runbook explains each one.

- **TLS ends at a reverse proxy or load balancer, and nothing else reaches the server's port** ([runbook §3.3](runbook.md#33-proxy-and-exposure)). The container speaks plain HTTP. Docker's published ports bypass host firewalls such as ufw.
- **`MCP_TRUST_PROXY` trusts `X-Forwarded-*` from any peer.** Turn it on only once nothing but the proxy can reach the port. It changes log lines only: identity, limits and audit key on the token.
- **Secrets as files** (`OKTA_PRIVATE_KEY_FILE`, `MCP_CURSOR_KEY_FILE`). They never go in environment variables or the image. On a platform, mount them from its secrets manager as files. The policy is a file too (`MCP_POLICY_FILE`), mounted read-only. All three must be readable by uid 10001, the container's user: a root-owned `0600` mount fails at startup.
- **A pinned image.** Run an image tag pinned by digest (`image:tag@sha256:…`), never `:latest`, and bump it deliberately after reading the changelog. From `0.1.1` the published image is one index of `linux/amd64` and `linux/arm64`, so it schedules on either kind of node. To build on your own base image (an internal mirror or a hardened base), pass `--build-arg BASE_IMAGE=<image>@sha256:<digest>`; the build refuses a tag. The base must be Debian or Ubuntu with Python ≥ 3.12, and you own its updates, since Dependabot tracks only the default. Run `tests/container/` against the result before using it (`OKTA_MCP_IMAGE=<tag> uv run pytest tests/container`).
- **The runtime hardening in [`docker/compose.example.yaml`](../docker/compose.example.yaml)**: read-only root filesystem, all capabilities dropped, `no-new-privileges`. Carry it over to any platform, for example Kubernetes' `readOnlyRootFilesystem`, `capabilities.drop: [ALL]`, `allowPrivilegeEscalation: false` and `runAsNonRoot`.
- **Health:** `/healthz` answers while the process runs. `/readyz` turns 503 without a service token or the issuer's signing keys. Both need no token, so keep `/readyz` internal; the proxy needs to route only `/mcp`, the two `/.well-known/oauth-protected-resource` paths (also tokenless, by design), and `/healthz` if an outside uptime check uses it.
- **A request body limit and timeouts at the proxy.** The proxy's timeout for the upstream's response must be above `MCP_CALL_TIMEOUT` (default 60 s), or a long list ends in the proxy's 504 instead of the server's own `timeout` error. nginx's `proxy_read_timeout` defaults to exactly 60 s, so raise it; with Caddy, its server `write` timeout. Don't cache responses: tool lists differ per user.
- **Logs:** the audit log goes to stdout by default, one JSON line per call. Ship it to your log store or SIEM, restrict who can read it, and set a retention period. The default, `MCP_AUDIT_ARGS=full`, keeps tool arguments in clear, and they are personal data (logins, names); set `hash` for keyed hashes instead ([runbook §4.6](runbook.md#46-audit-log)). Alert on the operational events in [runbook §4.7](runbook.md#47-operational-logs-and-alerts).
- **No proxy access log**, or one without request headers: each request carries a bearer token.
- **Okta's side is unchanged by any of this.** The [Okta-side controls](runbook.md#2-okta-setup) apply to every scenario: role-group membership, MFA on the client apps, and the service app's rate-limit share.

## A. One host, internal

The [runbook](runbook.md) as written: the compose example on one Linux host, a reverse proxy on the same host, and the endpoint reachable only from your network or VPN.

- **TLS:** a certificate for an internal name, from your internal CA or a public CA with DNS validation. MCP clients must trust it.
- **Firewall:** at the network edge, not only on the host. Check from another host that the server's own port doesn't answer (runbook §3.3).
- **Patching:** host OS updates, and a rebuild of the image when its base image or dependencies get fixes.
- **Recovery:** everything worth keeping is the config, the policy and the secrets. Keep the first two in version control and the secrets in a secrets manager, and a rebuild is a fresh host plus the runbook.

## B. One host, internet-facing

A, with the endpoint public. `/mcp` answers 401 to a request without a valid token (503 while the server can't yet verify tokens, 403 for a foreign `Origin`), and the health and metadata paths answer without one. Nothing in the server limits unauthenticated senders.

- **Edge rate limiting per client address.** Use the proxy's own (Caddy needs a plugin for this; nginx has `limit_req`), or a CDN or WAF in front. The server limits each signed-in user (`MCP_REQUESTS_PER_MINUTE`), not anonymous traffic.
- **An allowlist where you can:** the egress ranges of your hosted clients, plus your offices or VPN.
- **Expose only the paths clients need** (see [Every scenario](#every-scenario)). Everything else gets a 404 at the proxy.
- **A spending or billing alert** on the host's account. A flood costs bandwidth even when every request is refused.

## C. Replicated, behind a load balancer

Two or more replicas in different zones behind a load balancer: a managed container service (for example ECS on Fargate, Cloud Run or Azure Container Apps) or Kubernetes. The server is stateless, so replicas need no coordination. Five things change:

- **The limits are per process.** Each replica keeps its own counts, so with N replicas:
  - `MCP_REQUESTS_PER_MINUTE` is a cap on Okta requests **per signed-in user, per replica**. A user whose calls the load balancer spreads over N replicas gets up to N times it; it never was a total across users. Set it to the per-user budget you want divided by N, or accept the multiple. The org-wide ceiling is the service app's rate-limit share in Okta, not this setting. [Runbook §4.9](runbook.md#49-rate-limit-sizing) derives both settings from your org's limits.
  - `MCP_OKTA_MAX_INFLIGHT` (default 10) is the replica's concurrent Okta requests; one user may hold at most half of them, rounded up. Keep it at 4 or more per replica, so one slow list doesn't take every slot. Scaling out adds slots; that is usually what you want.
- **Give every replica the same cursor key.** A list's `next_cursor` is signed with `MCP_CURSOR_KEY`, and a resumed call can land on any replica. The audit log's `hash` mode is keyed from it too, unless `MCP_AUDIT_HASH_KEY` is set, so replicas with different keys hash the same argument differently: give them the same audit hash key as well. Rotate it on all of them together ([runbook §4.5](runbook.md#45-cursor-key-rotation)).
- **Give every replica the same policy file and config.** Roll out a policy change as a new deployment, after `okta-mcp --check` passes on it ([runbook §4.2](runbook.md#42-policy-change)). While a rolling update runs, old and new replicas serve two policies at once: see [Policy rollout](#policy-rollout-across-replicas).
- **Expect one service token per replica.** Each replica gets its own service token and its own DPoP key. That's fine, but each one draws on the service app's rate-limit share.
- **Send egress through fixed addresses** (a NAT gateway with static IPs) if you restrict the service app's token requests to a network zone ([recommended](okta-setup.md#service-app-network-zone-recommended)): replicas otherwise go out from addresses that change.

The load balancer does TLS and health checks. **Health-check on `/healthz`, alert on `/readyz`** (a new replica then answers `/mcp` with 503 and `Retry-After` for the seconds until its first JWKS fetch). `/readyz` fails when the service token or the issuer's keys can't be had, and every replica shares the service app and the issuer: an Okta-side failure fails them all at once, and a load balancer checking `/readyz` would then drain every replica and answer clients with its own 502s instead of the server's errors. Put a WAF with per-address rate rules on a public load balancer, or use an internal load balancer if every client is on your network. The [every-scenario](#every-scenario) requirements still apply to the tasks. The secrets come from the platform's secrets manager as files, and the platform's own role reads them, not the containers'.

### Policy rollout across replicas

Each replica reads the policy once, at startup, and never again: there is no hot reload. So a replica serves the policy it started with until it is replaced, and a rolling update runs old and new replicas side by side until it finishes, usually for minutes. **For that window the deployment grants two sets of access.** Which one a call gets depends on the replica the load balancer picks, and a client's cached tool list (kept up to 5 minutes) may come from the other one. The same holds for a config change (`OKTA_SCOPES`, say) and for an upgrade whose registry renames or removes a command.

- **A change that only adds access** (a new role, a command added to a role): roll as usual. Until the rollout finishes, some calls are refused that soon won't be.
- **A change that removes access** (a group taken off a role, a command removed, a `deny` added): **replace every replica at once instead of rolling.** Either blue/green (bring up the new set, check `/readyz` on it, move the load balancer to it, then stop the old set), or scale the old set to zero before the new one takes traffic (a short outage instead of a window of old access; in Kubernetes, `strategy: Recreate`). The old access then ends when the switch does, not when the last old replica drains.
- **Removing one person** needs no rollout: take them out of the role groups in Okta ([runbook §4.3](runbook.md#43-adding-a-user-removing-a-user)). To end all access at once, use the [kill switch](runbook.md#5-kill-switch).

Check the new policy first with `okta-mcp --check`, run once as a one-off task or Job with the same image, variables and mounts as the replicas, the way [runbook §4.2](runbook.md#42-policy-change) does with `docker compose run`.

#### Kubernetes

> **Run on a local cluster** (2026-11-23: Docker Desktop's Kubernetes 1.36, placeholder Okta values), with three additions the excerpt leaves out: `spec.selector` and pod labels (required), and the locally built image with `imagePullPolicy: Never`. Then uid 10001 read the ConfigMap and Secret files (owner root, group 10001, `0440`); the server started with a read-only root filesystem, no capabilities, `no_new_privs` and the RuntimeDefault seccomp filter, and no service account token mounted; a policy edit made a new ConfigMap name and a rollout; `0400` without `fsGroup` failed with exit 2 naming the file. **Not run:** an image from a registry by digest, `Recreate` or blue/green, a Service or load balancer in front, and `/readyz` against a real org.

- **Mount the policy from a ConfigMap whose name carries a hash of its content**, so a policy edit is a new pod template, and so a new rollout. Kustomize's `configMapGenerator` does this: it appends a hash of the content to the name and rewrites the Deployment's reference. Without Kustomize, put the hash in the name yourself (`okta-mcp-policy-<first 10 hex of sha256>`). Old pods keep reading the old ConfigMap until they are gone, and keeping it makes a rollback another rollout. A Secret works the same way; for the service key and cursor key, which come from a secrets manager, follow the key rotation steps instead ([runbook §4.4](runbook.md#44-service-key-rotation), [§4.5](runbook.md#45-cursor-key-rotation)), since they end in a restart too.
- **Don't edit a mounted ConfigMap in place.** The kubelet updates the files in running pods eventually (not at all for a `subPath` mount), but the server read its policy at startup, so nothing changes until pods restart. Then the pods that happen to restart (a crash, an eviction, a scale-up) read the new file while the rest serve the old one: two policies, with no rollout to show it or to finish it.
- **Make the mounted files readable by uid 10001.** ConfigMap and Secret files are owned by root with the volume's `defaultMode` (`0644` if unset). Run the pod as user and group 10001 with `fsGroup: 10001`, which gives the files group 10001, and set `defaultMode: 0440`. With a root-only mode such as `0400` and no `fsGroup`, startup fails with exit 2, the config error naming the unreadable file.
- **Keep the secrets out of `/run/secrets`** (the compose example's path): on Debian-based images `/var/run` is `/run`, where Kubernetes mounts the service account token under `/var/run/secrets/kubernetes.io/`. The server never calls the Kubernetes API, so turn that token off too.

```yaml
# kustomization.yaml
resources: [deployment.yaml]
configMapGenerator:
  - name: okta-mcp-policy          # becomes okta-mcp-policy-<hash>
    files: [policy.yaml]
```

```yaml
# deployment.yaml (excerpt: add selector and labels)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: okta-mcp
spec:
  replicas: 2
  strategy:
    type: RollingUpdate            # Recreate (or blue/green) for a change that removes access
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile: { type: RuntimeDefault }   # Docker applies its default; Kubernetes doesn't
      containers:
        - name: okta-mcp
          image: <registry>/okta-mcp:<tag>@sha256:<digest>
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities: { drop: [ALL] }
          # Kubernetes ignores the image's HEALTHCHECK. Probe /healthz, not /readyz: an Okta
          # outage fails /readyz on every pod at once (see above). The cost: a new pod takes
          # traffic before its first JWKS fetch, and /mcp answers 503 with Retry-After until then
          # (usually seconds), so expect a few 503s in each rollout.
          livenessProbe: { httpGet: { path: /healthz, port: 8080 } }
          readinessProbe: { httpGet: { path: /healthz, port: 8080 } }
          env:
            - { name: MCP_POLICY_FILE, value: /etc/okta-mcp/policy.yaml }
            - { name: MCP_CURSOR_KEY_FILE, value: /etc/okta-mcp-secrets/cursor_key }
            - { name: OKTA_PRIVATE_KEY_FILE, value: /etc/okta-mcp-secrets/okta_private_key }
            # With MCP_AUDIT_ARGS=hash (runbook §4.6):
            # - { name: MCP_AUDIT_HASH_KEY_FILE, value: /etc/okta-mcp-secrets/audit_hash_key }
            # ... the rest as in docker/compose.example.yaml
          volumeMounts:
            - { name: policy, mountPath: /etc/okta-mcp, readOnly: true }
            - { name: secrets, mountPath: /etc/okta-mcp-secrets, readOnly: true }
      volumes:
        - name: policy
          configMap:
            name: okta-mcp-policy  # Kustomize rewrites this to the hashed name
            defaultMode: 0440
        - name: secrets
          secret:
            secretName: okta-mcp-secrets   # keys: cursor_key, okta_private_key (and audit_hash_key)
            defaultMode: 0440
```

## D. Behind a central MCP gateway

> **Pass-through and embedded mode were run locally with two gateways** on 2026-12-26 ([results](#gateways-tried)), with test credentials and a mocked Okta: no browser sign-in, real client or real org. The rest of this section follows from the server's token checks ([design §8.5](design/mcp-server.md#85-token-validation-every-request)) and hasn't been run. Try your gateway with two test users in different roles before rollout ([checks](#check-it-before-rollout)). If you run one, an issue with the result is welcome.

Start from what your approved gateway can send: most can be made to fit. The role, the per-user limit and the audit log's `uid` all come from the credential this server receives, so **each user's calls should carry something that identifies that user.**

| The gateway can send | Use |
|---|---|
| The token the user's client got from Okta for this server, unchanged | The standard server: [pass-through](#pass-through) |
| A token it got from Okta itself, by signing in each user separately | The standard server: [per-user sign-in at the gateway](#per-user-sign-in-at-the-gateway) |
| Anything else that proves who the user is: a statement the gateway signs, a token from your company's identity provider, a key per user | [Embedded mode](#embedded-mode-behind-a-gateway) |
| Only one credential for all users | Either, for access everyone may have: [one shared identity](#one-shared-identity) |

A gateway that exchanges the user's token for a new one can use the standard server only if the new token passes every check in design §8.5, with the user's own `uid` and `groups`. Whether Okta's token exchange gives that hasn't been checked.

### Pass-through

The client signs in to Okta as it would without the gateway, so the gateway's address must be the one the client and the token know.

- **Simplest: give this server its own hostname on the gateway**, and set `MCP_PUBLIC_URL` (and the setup tools' `mcp_public_url`) to it: `https://okta-mcp.example.com/mcp`. The gateway then forwards everything unchanged, including `Authorization`, the 401 with its `WWW-Authenticate` header, and the two `/.well-known/oauth-protected-resource` paths.
- **Under a path** (`https://gateway.example.com/okta/mcp`), this server can't describe itself: `MCP_PUBLIC_URL`'s path must be `/mcp`, and clients expect the metadata's `resource` to match the URL they connect to. It works if the gateway answers the 401 and serves the metadata itself, with its own URL as `resource`. Set `MCP_AUDIENCE` to that URL, `MCP_PUBLIC_URL` to the server's own name as an `https://<host>/mcp` URL (required even if the gateway connects over plain `http`: here it only fills the server's own metadata and 401, which clients never see), and the authorization server's audience in Okta to the gateway's URL. The setup tools only make an audience ending in `/mcp` at the root of a host: after you change it by hand, the script reports the authorization server as `manual` and stops there, and Terraform needs `audiences` changed in `terraform/okta/main.tf`.
- `MCP_ALLOWED_CLIENT_IDS` lists the users' MCP clients, as without a gateway. The server can't tell a call through the gateway from a direct one, so only the network can stop users going around it.

### Per-user sign-in at the gateway

The gateway is the OAuth client: each user connects once, in the browser, and the gateway keeps that user's token.

- **Register the gateway as a client app** with its callback URL. `clients:` in the setup tools covers a public client using PKCE. A gateway that needs a client secret needs an app made by hand, assigned to the role groups and added to the authorization server's access policy: the setup tools create only public clients, and the script refuses to use any other kind. With Terraform, add its client ID to `client_whitelist` in `terraform/okta/main.tf` rather than in the console: the next `apply` removes a client added there, and then nobody can sign in through the gateway.
- **Set `MCP_ALLOWED_CLIENT_IDS` to the gateway's client ID alone** to refuse tokens issued to any other client. The audit log's `client_id` then always names the gateway, so which client the user had is only in the gateway's logs.
- **The gateway now holds every user's token**, and under [option B](okta-setup.md#refresh-tokens-option-a-or-b) their refresh tokens: protect it like the service key. Under option A, users reconnect each time the access token expires.

### Embedded mode behind a gateway

In [embedded mode](embedding.md) users need no Okta token, Okta sign-in or API Access Management: your code verifies whatever the gateway sends and names the caller, and your permission code decides each call. (The server's own calls to Okta still use the service app.) It is a small Python app you build and run, not the published image.

- **Verify, don't trust.** Check a signature, issuer, audience and expiry, or look the key up. A plain header naming the user is only as good as the network rule that stops anyone but the gateway from sending it.
- **Identify people by a stable ID** (`Caller.id`), and refuse any ID you don't know. Gateways may fill in a fallback for a caller they can't name, such as a key with no user, and everyone behind it would share one identity.
- **Clients that sign in through OAuth** need your app to serve the metadata and point its 401 there, at the gateway's URL for this server. [`examples/cognito/`](../examples/cognito/) does this for a gateway that gives the server its own hostname (`https://<host>/mcp`); under a path, change its URL check, metadata paths and 401 to match. Clients that sign in to the gateway itself don't need it.

### One shared identity

Some gateways connect once and use that connection for everyone. The server then sees one user: everyone gets that identity's role, whatever their own groups, they share one rate limit, and the audit log can't say who made a call. It can't detect this, since the token is valid.

If that is all your gateway can do, connect it as a dedicated account whose role holds only what every user of the gateway may read, never as an administrator, and rely on the gateway's own log for who made each call. First check whether it can also send who the user is, even in a second header: then embedded mode gives each person their own access. With the standard server the account must be an Okta user; a client-credentials token has no user ID and gets 401.

### Whichever way

- **Only the gateway should reach the server**, by network rule. Everything in [Every scenario](#every-scenario) still applies, the timeouts included.
- **The gateway must not share cached results or tool lists between users.** Both depend on the caller; the server marks its tool lists private to them.
- **Check what the gateway logs.** Results hold Okta data and requests hold bearer tokens. This server logs neither.
- **An `Origin` header is refused** (403) unless it is in `MCP_ALLOWED_ORIGINS`. Have the gateway drop it, or list it.
- **Keep the policy here.** Gateway rules can narrow what a user reaches, but `policy.yaml` still decides each call, and the server's audit log is still the record of who read what.

### Gateways tried

Two users in different roles, one after the other and then 20 sessions at once, through each gateway to this server (`0.7.0`). In every setup below each user got only their own identity, role and tools, the audit log had the right ID, and bad credentials got no Okta data. What differs is what each needs.

| Gateway | Gateway's setup | This server | What it needs |
|---|---|---|---|
| agentgateway 1.8.1 | Own hostname, as a plain HTTP proxy or with an MCP target, no gateway authentication | Standard | Nothing more |
| agentgateway 1.8.1 | Under a path: `mcpAuthentication` with the authorization server's issuer, keys and the gateway's URL as audience and `resource`, plus `backendAuth: passthrough` | Standard | `MCP_AUDIENCE` set to the gateway's URL (see [pass-through](#pass-through)). Set `jwks` yourself: its docs say it derives the wrong URL for Okta |
| LiteLLM 1.115.1 | [JWT signer](https://docs.litellm.ai/docs/mcp_zero_trust), users signed in to LiteLLM with their own keys | Embedded | [Embedding behind LiteLLM](embedding-litellm.md) has the code and the setup. Give every key a user, and set LiteLLM's signing key yourself. The server's guides (MCP resources) can't be read: LiteLLM doesn't sign those requests |
| LiteLLM 1.115.1 | `auth_type: true_passthrough`, each user sending a company credential of their own | Embedded | The credential must stay the same for a session: LiteLLM ties the session to it, and answers 403 to a new one until the client starts another session |
| LiteLLM 1.115.1 | `auth_type: oauth_delegate` | Standard | Clients also send a LiteLLM key in `x-litellm-api-key`. At `/mcp/<name>` the metadata's `resource` is the parent `/mcp`, which the MCP Python SDK accepts; check your client |
| LiteLLM 1.115.1 | `auth_type: true_passthrough`, with Okta tokens | Standard | A new session after each token refresh, for the reason above. Clients must be told Okta's authorization server directly: the server's 401 points to metadata for `/mcp`, where LiteLLM names itself. Embedded mode can point it to the right path |

All the LiteLLM setups speak MCP 2025-11-25 and older. With both pass-through types, a tool call with an expired token returns a tool error, not a 401, so a client may not sign in again until it lists tools. LiteLLM refuses internal addresses for OAuth discovery unless they are in `user_url_allowed_hosts`.

### Check it before rollout

With two test users in different roles, connected through the gateway one after the other, then at the same time:

1. `okta_status` shows each user their own name and role, and each user's client lists only their role's tools.
2. The audit log has each user's own `uid` on their calls.
3. A command only one role allows is refused for the other user.
4. Take one user out of their role group: once their access token expires, their calls are refused.
5. From a user's machine, the server's own address doesn't answer.

## Capacity

The bottleneck is Okta, not the host. One process serves many users at once: calls are async, and the work per call is token checks and reshaping JSON. Each tool call makes one or more Okta requests:

- a get makes one;
- a paged list makes one per page;
- `diagnostics login-failures` makes several;
- `logs count` makes one per 1,000 events it reads, at most 10.

All of them draw on your org's rate limits, which the service app shares with every other integration. Plan from those limits, and set the service app's rate-limit share in Okta so that independent-okta-mcp gets 429s before your other integrations do. A small VM (1 vCPU, 1 GB) is a reasonable start for a team. Measure under your own load before sizing up: run a load test against a mocked Okta, which costs none of your org's quota.
