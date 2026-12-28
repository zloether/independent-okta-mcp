# Decisions log

Why things are the way they are, for whoever changes them next: one row per decision, newest last. Search all of `docs/decisions-log*` for a step ID in the Step column; rows up to each release are in [`decisions-log/`](decisions-log/), one file per release (`0.1.0`'s in three parts by phase). Sections (§) are the [design](design/mcp-server.md)'s. A row records its date: where it differs from the code or the design, those are current.

**Log only what would change what someone does later:**

- a choice between real options, with the rejected one and why (say when it was the user's decision)
- a risk or limit accepted, or a review finding declined, with the reason
- behavior of Okta, a client or a dependency that the docs don't say, and how it was seen

**Don't log** clean reviews, findings that were fixed, test counts, CI or release runs, progress, or who did the work: the pull request, commits and tests hold those. Keep a row under about 60 words; longer reasoning goes in the design doc. When a decision is reversed, replace its row.

Pruned to these rules on 2026-12-26. The full earlier log: `git show 612572f:docs/decisions-log.md` (same for the archives).

| Date | Step | Decision | Why |
|---|---|---|---|
