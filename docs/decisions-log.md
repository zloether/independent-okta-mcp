# Decisions log

Append-only record for [`implementation-plan.md`](implementation-plan.md): one row per decision, finding or review outcome, newest last. Rows up to each release are archived in [`decisions-log/`](decisions-log/), one file per release (`<version>.md`; `0.1.0`'s, the largest, in three parts by phase); find a step's rows by searching all of `docs/decisions-log*` for its ID in the Step column. Sections (§) are the [design](design/mcp-server.md)'s.

| Date | Step | Decision | Why |
|---|---|---|---|
| 2026-12-16 | — | **`/code-review` (low) of the `0.6.0` bump (`4b1525e`): no findings.** Version, lockfile version line, changelog and log archive only; no trust-boundary file touched, so no `/security-review` | — |
