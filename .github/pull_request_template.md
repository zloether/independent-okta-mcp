<!-- Contributors: fill in "What changed", "Trust boundary", "Checks" and "License", and delete the
     maintainer section. Maintainers and agents: see AGENTS.md "Working a step".
     Don't leave a box unchecked without saying why. -->

## What changed

<!-- A few lines: what and why, and the issue it fixes if there is one. -->

## Trust boundary

<!-- Does this touch a path listed under "Trust boundaries" in AGENTS.md (🔒 steps)? Name the files, or write "None". -->

- [ ] Read-only invariant holds: no new path in `src/` that sends anything but GET to Okta
- [ ] Nothing widens access on error or missing config (fail closed)

## Checks

- [ ] `uv run ruff check . && uv run ruff format --check . && uv run pyright && uv run pytest`
- [ ] `uv lock --check`
- [ ] Tests added or changed with the code (HTTP mocked; only `example.okta.com` and `*.example.com` in fixtures)

## License

- [ ] I agree to [CONTRIBUTING.md](../CONTRIBUTING.md#license-of-contributions) for this contribution (the maintainer's own pull requests: delete this section)

## Not done here

<!-- Live or dev-org checks, manual verification, follow-ups added to the plan. "None" if nothing. -->

## Maintainer

<!-- Plan step ID and title, e.g. "7.3 Runbook". Say if the step stays ◐ and what is left. -->

- [ ] The step's **Verify** block passes, or the parts that can't run here are listed above
- [ ] `/code-review` (level: ), outcome: 
- [ ] `/security-review` (required if a trust boundary is touched, including commits that fix review findings), outcome: 
- [ ] Findings fixed; any declined finding or accepted risk is in the decisions log with the reason
- [ ] Plan step status updated; decisions worth keeping logged; design doc updated if the step changes it
- [ ] Delegated work (subagents): 
