# Decisions log

Append-only record for [`implementation-plan.md`](implementation-plan.md): one row per decision, finding or review outcome, newest last. Rows up to each release are archived in [`decisions-log/`](decisions-log/), one file per release (`<version>.md`; `0.1.0`'s, the largest, in three parts by phase); find a step's rows by searching all of `docs/decisions-log*` for its ID in the Step column. Sections (§) are the [design](design/mcp-server.md)'s.

| Date | Step | Decision | Why |
|---|---|---|---|
| 2026-12-12 | — | **`/code-review` (low) of the `0.5.0` bump (`9a6ab95`): 1 nit, fixed in `67c6962`.** `uv.lock`'s `revision` dropped from 5 to 3 because the session's uv (0.11) is older than CI's (0.13.7); restored by hand, so the lockfile changes only by the project's version line, and `uv lock --check` passes. No trust-boundary file touched, so no `/security-review` | — |
