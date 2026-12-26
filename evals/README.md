# Evals

Do models use this server well? The tests prove a command is right; these ask whether a model picks it, calls it correctly and reads the answer.

Plain-language helpdesk and security questions (`tasks.yaml`) go to a fresh Claude session whose only tools are this server's. The server is the real one over stdio, with the shipped example policy's roles; only Okta is mocked (`world.py`), so no org or credential is needed.

```
uv run python evals/run.py --model sonnet --out /tmp/evals            # as shipped, a minute or two
uv run python evals/run.py --model haiku --model sonnet \
  --surface eager --surface names --surface deferred --out /tmp/evals # compare tool lists
uv run python evals/run.py --guides --repeat 5 --out /tmp/evals       # only the guide questions
```

It needs the `claude` CLI, signed in, and spends that account's tokens (cents per question). It doesn't run in CI; `tests/test_evals.py` checks offline that every question is answerable and that the scorer works.

| `--surface` | What the model sees |
|---|---|
| `eager` | The tool list as shipped |
| `names` | The same without the line describing each command; `okta_help` has it |
| `deferred` | `eager` behind Claude Code's own tool search: it loads the tools it asks for |

**A run passes** if the answer has every fact the task lists, none it forbids, and a command that could have shown it succeeded. Facts are matched by pattern, not judged by a model, so read a failure's transcript (`--out`) before believing it: the pattern may be too narrow. One run per question is noisy; use `--repeat` before acting on a small difference.

**Adding a question:** plant the fact in `world.py`, then give the task a reference `solution` and the `evidence` its results must hold. Ask it as a person would, without naming a command.

**Guide questions** (`guide-*`, `held-*`) rest on a fact from an MCP guide, which this harness gives the model no way to read, as in a client that supports only tools. Several plant false text written by an outsider or a user. `guide:` marks a fact only the guide has, `told:` one the model also gets from a tool description or result; the tests check both. `held-*` ask about the same facts in other words and on other data: don't tune wording to them.

**Comparing two versions:** run the same `evals/` against each version's `src/`, such as in a `git worktree`.

Results are in [`docs/design/t1-tool-surface.md`](../docs/design/t1-tool-surface.md).

The patterns are approximate: they are tested on a few right and wrong answers per question, and free prose can still slip past. Before trusting a small difference, read the answers in `--out`.
