# Security policy

independent-okta-mcp holds a service credential that can read an Okta org, so reports about it are welcome and handled first.

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this repository ([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)). Please don't open a public issue or pull request for a suspected vulnerability.

Include what you can of:

- the commit or version, and how the server was run (HTTP or stdio dev mode, DPoP on or off);
- the role or policy involved, and the tool call or request that shows the problem;
- what you expected and what happened.

Never include real tokens, keys, Okta result bodies or your org's hostname. Use `example.okta.com` and `*.example.com`, as the tests do.

This is a personal project maintained in spare time. Expect an acknowledgement within a week; there is no bounty.

## Supported versions

Security fixes ship only in new versions. They are not backported: only the latest release is supported, and getting a fix means upgrading to the release that has it. Each fix is listed under **Security** in the [changelog](CHANGELOG.md), with what an operator should check (for example, a role that held an affected command). Read it before upgrading ([runbook §4.1](docs/runbook.md#41-upgrade)). Before `1.0`, the release with a fix may also carry breaking changes, listed in the changelog; [`docs/versioning.md`](docs/versioning.md#security-fixes-and-breaking-changes) says what may break and how that is kept rare.

This holds for both artifacts, the container image and the PyPI package. A vulnerability in a third-party component (the image's base OS packages, or a dependency pinned in `requirements.lock`) is fixed in the next release, with no release made just for it, and listed under **Security** like any other fix; a published image digest and a release's lock never change.

A release with a known vulnerability stays published: it is not yanked from PyPI or deleted from GHCR, and the changelog names the release that fixes it. Only a release found to be compromised (malicious code in a published file) is taken down, from both, and announced in a GitHub security advisory ([procedure](docs/releasing.md#taking-down-a-compromised-release)).

## What counts

Anything that breaks a property the [design](docs/design/mcp-server.md) claims (§12), for example:

- a caller reaching a command, argument or attribute their roles don't allow, or data from another endpoint (path injection, sibling-endpoint aliasing);
- the server sending anything but a GET to the Okta Management API, or sending its service token off the configured org;
- a secret the scrub rules should redact appearing in a result, a log line or the audit log;
- accepting a token it should refuse (wrong issuer, audience, client, signature, expiry or scope);
- the setup script or Terraform module widening access in Okta beyond what its config states.

## Known limits

These are documented and accepted, not vulnerabilities. Improvements are still welcome as ordinary issues.

- **Prompt injection through Okta data.** Results can hold text an outsider chose (design §12.1, R1; [runbook §3.5](docs/runbook.md#35-tell-your-users)).
- **Role-group membership is the authorization boundary**, and it is managed in Okta, outside the server's view (design §8.2, R7).
- **Redaction is by key name.** A secret inside a string value, or in a custom profile attribute with an ordinary name, is not redacted (design §12.1, §12.4; [runbook §1](docs/runbook.md#1-before-you-start)).
- **User tokens are checked locally**, so revoking one in Okta doesn't end it before it expires (design §9.6; [runbook §5](docs/runbook.md#5-kill-switch)).
- **No post-quantum cryptography.** The service key, DPoP proofs and user tokens use RSA or P-256, which a quantum computer would break at any key size; a 4096-bit service key (the docs' default) adds only classical margin. TLS is post-quantum only where both ends negotiate a hybrid key exchange; Okta serves TLS 1.2 with a classical key exchange only, so traffic to Okta can't be (design §12.5).
- **`MCP_TRUST_PROXY` trusts any peer**, so the port must be reachable only by the proxy (design §11.4).

## Review status

The code and its reviews were produced with AI assistance (Claude Code), directed and checked by the maintainer. Review outcomes are in the pull requests (before 2026-12-26, in the [decisions log](docs/decisions-log.md)'s git history); accepted risks and declined findings are in the decisions log. Security reviews have been run by AI models from more than one vendor: Anthropic's Claude throughout, and Google's Gemini (an adversarial review of the trust boundaries, 2026-11-28, four findings, all fixed). A model from a different vendor is less likely to share the blind spots of the one that wrote the code, but it is still a model: **no independent human security review has been done.** What has and hasn't been checked against a real Okta org is listed in the [README](README.md#status).

## No warranty

independent-okta-mcp is provided "as is", with no guarantee or warranty of any kind, express or implied, including merchantability and fitness for a particular purpose. To the fullest extent the law allows, the author and contributors are not liable for any damage or loss arising from its use, including to your Okta org, its users or its data. Anyone who uses it assumes all risk. Handling reports under this policy, the reviews above and the project's tests are not a promise of security or of fixes. The binding terms are sections 7 (Disclaimer of Warranty) and 8 (Limitation of Liability) of the [LICENSE](LICENSE).
