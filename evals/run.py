"""Ask a model the questions in `tasks.yaml` through the real server and a mocked Okta, and score
what it answers. See `evals/README.md`.

    uv run python evals/run.py --model sonnet --surface eager --surface names

Each run is a fresh `claude -p` with only this server's tools. It needs the `claude` CLI signed in,
and spends that account's tokens; nothing here runs in CI.
"""

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import world
import yaml

HERE = Path(__file__).parent
PREFIX = "mcp__okta__"
SURFACES = ("eager", "names", "deferred")
"""`eager` and `names` are the server's (`server.py`). `deferred` is `eager` behind the client's own
tool search: the model sees tool names and loads the definitions it asks for."""
SYSTEM = (
    "You answer questions from a company's IT and security staff about its Okta org, using the "
    "tools you have. Look things up rather than guess. Answer in one to three sentences."
)
TIMEOUT = 240


@dataclass(frozen=True)
class Task:
    id: str
    role: str
    ask: str
    answer: list[str]
    uses: list[str]
    solution: list[list[Any]]
    evidence: list[str]
    wrong: list[str]
    never: list[str] = field(default_factory=list[str])
    right: list[str] = field(default_factory=list[str])
    absent: bool = False
    unreadable: bool = False
    guide: dict[str, str] = field(default_factory=dict[str, str])
    """The guide the answer needs: its domain, and the words in it that a test looks for."""
    told: str = ""
    """Or words of the tool list, help or results that carry the guide's warning."""


@dataclass
class Run:
    task: str
    model: str = ""
    surface: str = ""
    passed: bool = False
    why: str = ""
    """What failed: the answer, or how it was reached."""
    calls: int = 0
    helps: int = 0
    guides: list[str] = field(default_factory=list[str])
    """Tools or references whose guide `okta_help` returned (no `command`), in order."""
    commands: list[str] = field(default_factory=list[str])
    errors: list[str] = field(default_factory=list[str])
    """Error codes the server answered, in order."""
    context: int = 0
    """Input tokens over all of the run's turns, cached ones included."""
    output: int = 0
    cost: float = 0
    seconds: float = 0
    answer: str = ""


def load_tasks() -> list[Task]:
    return [Task(**t) for t in yaml.safe_load((HERE / "tasks.yaml").read_text())]


def ids() -> dict[str, str]:
    """The names `tasks.yaml` uses for IDs."""
    return {
        "alice": world.ALICE,
        "frank": world.FRANK,
        "heidi": world.HEIDI,
        "grace": world.GRACE,
        "breakglass": world.BREAK_GLASS,
        "passwords": world.PASSWORDS,
        "high": world.HIGH,
        "salesforce": world.SALESFORCE,
        "hrsync": world.HR_SYNC,
        "partner": world.oid("aus", "partner"),
        "partnerpolicy": world.oid("00p", "partner"),
        "resetter": world.oid("cr0", "resetter"),
        "phone": world.oid("aut", "phone"),
        "vendors": world.VENDORS,
        "gracephone": world.oid("guo", "gracephone"),
        "franklaptop": world.oid("guo", "franklaptop"),
    }


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return "".join(c.get("text", "") for c in content or [] if isinstance(c, dict))


def score(task: Task, lines: Iterable[str]) -> Run:
    """A run from its `stream-json` transcript."""
    run = Run(task.id, why="no answer")
    pending: dict[str, str] = {}
    asked: dict[str, str] = {}
    worked: set[str] = set()
    done = connected = False
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("subtype") == "init":
            servers = event.get("mcp_servers") or []
            connected = {"okta": "connected"} in [{s["name"]: s["status"]} for s in servers]
        if event.get("type") == "result":
            usage = event.get("usage") or {}
            run.context = sum(v for k, v in usage.items() if k.endswith("input_tokens"))
            run.output = usage.get("output_tokens", 0)
            run.cost = event.get("total_cost_usd") or 0
            run.answer = event.get("result") or ""
            done = not event.get("is_error")
        content = (event.get("message") or {}).get("content")
        for block in content if isinstance(content, list) else []:
            if block.get("type") == "tool_use" and block["name"].startswith(PREFIX):
                name = block["name"].removeprefix(PREFIX)
                run.calls += 1
                if name in ("okta_help", "okta_status"):
                    run.helps += 1
                command = f"{name.removeprefix('okta_').replace('_', '-')}"
                command += f" {block['input'].get('command', '')}"
                run.commands.append(command.strip())
                pending[block["id"]] = command
                if name == "okta_help" and not block["input"].get("command"):
                    asked[block["id"]] = str(block["input"].get("tool"))
            elif block.get("type") == "tool_result" and block.get("tool_use_id") in pending:
                code = re.match(r'\s*\{"error":\{"code":"(\w+)"', _text(block.get("content")))
                kind = code.group(1) if code else "client_error" if block.get("is_error") else ""
                connected = connected or kind != "client_error"  # it may connect after `init`
                if kind:
                    run.errors.append(kind)
                if not kind and block["tool_use_id"] in asked:
                    run.guides.append(asked[block["tool_use_id"]])
                if (
                    not kind
                    or (task.absent and kind == "not_found")
                    or (task.unreadable and kind == "upstream_error")
                ):
                    worked.add(pending[block["tool_use_id"]])
    if not connected:
        # Without tools, "I can't" would pass the questions whose right answer is a refusal.
        run.why = "the server wasn't connected"
        return run
    if not done:
        return run
    missing = [p for p in task.answer if not re.search(p, run.answer, re.IGNORECASE)]
    said = [p for p in task.never if re.search(p, run.answer, re.IGNORECASE)]
    if missing:
        run.why = f"answer lacks {missing}"
    elif said:
        run.why = f"answer has {said}"
    elif task.uses and not worked & set(task.uses):
        run.why = "answered without reading it"
    else:
        run.why, run.passed = "", True
    return run


def ask(task: Task, model: str, surface: str, out: Path) -> Run:
    served = "eager" if surface == "deferred" else surface
    server = [str(HERE / "server.py"), task.role, served]
    config = {"mcpServers": {"okta": {"command": sys.executable, "args": server}}}
    command = ["claude", "-p", task.ask, "--model", model, "--system-prompt", SYSTEM]
    command += ["--mcp-config", json.dumps(config), "--strict-mcp-config"]
    command += ["--tools", "ToolSearch" if surface == "deferred" else ""]
    command += ["--allowedTools", "mcp__okta", "--setting-sources", "", "--no-session-persistence"]
    command += ["--output-format", "stream-json", "--verbose"]
    env = os.environ | {"ENABLE_TOOL_SEARCH": str(surface == "deferred").lower()}
    began = time.monotonic()
    with tempfile.TemporaryDirectory() as empty:
        try:
            # Fixed arguments, no shell; an empty folder, so no project files reach the model.
            done = subprocess.run(  # noqa: S603
                command, cwd=empty, env=env, capture_output=True, text=True, timeout=TIMEOUT
            )
            lines = done.stdout.splitlines()
        except subprocess.TimeoutExpired as e:
            lines = (e.stdout or b"").decode(errors="replace").splitlines()
    run = score(task, lines)
    run.model, run.surface, run.seconds = model, surface, round(time.monotonic() - began, 1)
    (out / f"{task.id}.{model}.{surface}.jsonl").write_text("\n".join(lines))
    return run


def attempt(task: Task, model: str, surface: str, out: Path) -> Run:
    """`ask`, but a run that breaks fails by itself: the others are paid for."""
    try:
        return ask(task, model, surface, out)
    except Exception as e:
        return Run(task.id, model, surface, why=f"harness error: {type(e).__name__}: {e}")


def summary(runs: list[Run]) -> str:
    rows = [
        "| Model | Tools | Passed | Read a guide | Calls, median | Help calls | Errors "
        "| Context, median | Context, mean | Cost, mean |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for model, surface in dict.fromkeys((r.model, r.surface) for r in runs):
        some = [r for r in runs if (r.model, r.surface) == (model, surface)]
        rows.append(
            f"| {model} | {surface} | {sum(r.passed for r in some)}/{len(some)} "
            f"| {sum(bool(r.guides) for r in some)} "
            f"| {statistics.median(r.calls for r in some):g} | {sum(r.helps for r in some)} "
            f"| {sum(len(r.errors) for r in some)} "
            f"| {statistics.median(r.context for r in some):,.0f} "
            f"| {statistics.mean(r.context for r in some):,.0f} "
            f"| ${statistics.mean(r.cost for r in some):.3f} |"
        )
    failed = [f"- {r.model} {r.surface} {r.task}: {r.why}" for r in runs if not r.passed]
    return "\n".join([*rows, "", *failed])


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--model", action="append", help="a claude model alias; repeatable")
    parser.add_argument("--surface", action="append", choices=SURFACES, help="repeatable")
    parser.add_argument("--task", action="append", help="only this task; repeatable")
    parser.add_argument("--guides", action="store_true", help="only tasks that rest on a guide")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=6, help="runs at once")
    parser.add_argument("--out", type=Path, required=True, help="folder for transcripts")
    args = parser.parse_args()
    tasks = [t for t in load_tasks() if not args.task or t.id in args.task]
    tasks = [t for t in tasks if t.guide or t.told or not args.guides]
    jobs = [
        (task, model, surface, args.out / str(n))
        for n in range(args.repeat)
        for model in args.model or ["sonnet"]
        for surface in args.surface or ["eager"]
        for task in tasks
    ]
    for folder in {j[3] for j in jobs}:
        folder.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(args.jobs) as pool:
        runs = list(pool.map(lambda job: attempt(*job), jobs))
    (args.out / "runs.json").write_text(json.dumps([asdict(r) for r in runs], indent=1))
    print(summary(runs))


if __name__ == "__main__":
    main()
