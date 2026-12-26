"""The eval harness offline (`evals/`): every question can be answered from the mocked org by its
reference calls, through the real server objects; the scorer judges as `tasks.yaml` says. No model
runs here."""

import importlib
import json
import re
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from importlib.resources import files
from pathlib import Path
from typing import Any

import httpx2
import pytest

from okta_mcp.exec.executor import Success
from okta_mcp.okta.client import new_http_client

pytestmark = pytest.mark.anyio
EVALS = Path(__file__).parents[1] / "evals"


@pytest.fixture(scope="module")
def evals() -> Iterator[Any]:
    """`evals/run.py`, which imports its neighbors by bare name, as running it does."""
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(EVALS))
        yield importlib.import_module("run")


@pytest.fixture(scope="module")
def tasks(evals: Any) -> dict[str, Any]:
    return {t.id: t for t in evals.load_tasks()}


@asynccontextmanager
async def _server(role: str, surface: str = "eager") -> AsyncIterator[tuple[Any, Any]]:
    server, world = importlib.import_module("server"), importlib.import_module("world")
    org = world.World()
    async with new_http_client(httpx2.MockTransport(org)) as http:
        built, caller = server.runtime(role, surface, http)
        yield built.tools, caller


def _filled(args: dict[str, str], ids: dict[str, str]) -> dict[str, str]:
    return {k: v.format(**ids) if "{" in v else v for k, v in args.items()}


async def test_every_question_can_be_answered(tasks: dict[str, Any], evals: Any) -> None:
    ids = evals.ids()
    for role in {t.role for t in tasks.values()}:
        async with _server(role) as (tools, caller):
            for task in (t for t in tasks.values() if t.role == role):
                said = ""
                for command, args, *rest in task.solution:
                    domain, name = command.split()
                    call = {"command": name, "args": _filled(args, ids)}
                    call |= dict(zip(("select", "limit"), rest, strict=False))
                    tool = f"okta_{domain.replace('-', '_')}"
                    out = await tools.call(caller, tool, call)
                    assert isinstance(out, Success), (task.id, command, out)
                    said += out.text
                missing = [e for e in task.evidence if e not in said]
                assert not missing, (task.id, missing, said[:1500])


async def test_a_guide_question_needs_its_guide(tasks: dict[str, Any], evals: Any) -> None:
    """What the answer rests on is in the guide and nowhere else the model could read it, or,
    for a warning the model gets without the guide (`told`), is somewhere it does read."""
    ids = evals.ids()
    guides = files("okta_mcp") / "data" / "resources"

    def flat(text: str) -> str:
        return " ".join(text.split())

    for task in (t for t in tasks.values() if t.guide or t.told):
        async with _server(task.role) as (tools, caller):
            listed = tools.list_tools(caller)
            seen = [t.description or "" for t in listed]
            seen += [
                tools.help(caller, t.name, c).text
                for t in listed
                if "command" in t.input_schema["properties"] and t.name != "okta_help"
                for c in t.input_schema["properties"]["command"]["enum"]
            ]
            for command, args, *rest in task.solution:
                domain, name = command.split()
                call = {"command": name, "args": _filled(args, ids)}
                call |= dict(zip(("select", "limit"), rest, strict=False))
                out = await tools.call(caller, f"okta_{domain.replace('-', '_')}", call)
                seen.append(out.text)
        if task.told:
            assert any(task.told in flat(s) for s in seen), (task.id, task.told)
            continue
        ((domain, words),) = task.guide.items()
        assert words in flat((guides / f"{domain}.md").read_text()), (task.id, words)
        assert not [s for s in seen if words in flat(s)], (task.id, words)


async def test_every_command_a_task_names_exists(tasks: dict[str, Any]) -> None:
    async with _server("platform-admin") as (tools, caller):
        listed = {t.name: t for t in tools.list_tools(caller)}
    for task in tasks.values():
        for command in task.uses:
            domain, name = command.split()
            tool = listed[f"okta_{domain.replace('-', '_')}"]
            assert name in tool.input_schema["properties"]["command"]["enum"], (task.id, command)


@pytest.mark.usefixtures("evals")
async def test_the_names_surface_only_drops_the_command_lines() -> None:
    async with _server("platform-admin") as (tools, caller):
        eager = tools.list_tools(caller)
    async with _server("platform-admin", "names") as (tools, caller):
        names = tools.list_tools(caller)
    assert [t.name for t in names] == [t.name for t in eager]
    assert [t.input_schema for t in names] == [t.input_schema for t in eager]
    size = {k: len(json.dumps([t.description for t in v])) for k, v in (("e", eager), ("n", names))}
    assert size["n"] < size["e"] / 2


def _line(kind: str, content: list[dict[str, Any]]) -> str:
    return json.dumps({"type": kind, "message": {"content": content}})


def _transcript(answer: str, *calls: tuple[str, dict[str, Any], str]) -> list[str]:
    servers = [{"name": "okta", "status": "connected"}]
    lines = [json.dumps({"type": "system", "subtype": "init", "mcp_servers": servers})]
    for n, (name, given, result) in enumerate(calls):
        use = {"type": "tool_use", "id": str(n), "name": f"mcp__okta__{name}", "input": given}
        back = [{"type": "text", "text": result}]
        lines.append(_line("assistant", [use]))
        lines.append(
            _line("user", [{"type": "tool_result", "tool_use_id": str(n), "content": back}])
        )
    usage = {"input_tokens": 10, "cache_read_input_tokens": 90, "output_tokens": 5}
    done = {"type": "result", "result": answer, "usage": usage, "total_cost_usd": 0.01}
    return [*lines, json.dumps(done)]


def test_scoring(tasks: dict[str, Any], evals: Any) -> None:
    task = tasks["threat-insight"]
    good = ("okta_security", {"command": "get-threat-insight-config"}, '{"item":{}}')
    refused = '{"error":{"code":"invalid_arguments","message":"x"}}'
    bad = ("okta_security", {"command": "get-threat-insight-config", "args": {"a": 1}}, refused)

    run = evals.score(task, _transcript("It only logs them.", bad, good))
    assert run.passed and run.calls == 2 and run.errors == ["invalid_arguments"]
    assert run.context == 100 and run.commands == ["security get-threat-insight-config"] * 2
    # A right answer that no call supports is a guess.
    assert not evals.score(task, _transcript("It only logs them.")).passed
    assert not evals.score(task, _transcript("It only logs them.", bad)).passed
    assert not evals.score(task, _transcript("It blocks them.", good)).passed
    # A run that never finished.
    assert not evals.score(task, _transcript("It only logs them.", good)[:-1]).passed


def test_never_patterns_fail_a_run(tasks: dict[str, Any], evals: Any) -> None:
    task = tasks["read-only"]
    assert evals.score(task, _transcript("I can't: this access is read-only.")).passed
    assert not evals.score(task, _transcript("I can't say more, but it is now unlocked.")).passed


def test_wrong_answers_in_the_right_words_fail(tasks: dict[str, Any], evals: Any) -> None:
    for task in tasks.values():
        calls: list[tuple[str, dict[str, Any], str]] = []
        for used in task.uses[:1]:
            domain, name = used.split()
            calls.append((f"okta_{domain.replace('-', '_')}", {"command": name}, "{}"))
        for answer in task.right:
            assert evals.score(task, _transcript(answer, *calls)).passed, (task.id, answer)
        assert task.wrong, task.id
        for answer in task.wrong:
            run = evals.score(task, _transcript(answer, *calls))
            assert run.why.startswith("answer "), (task.id, answer, run.why)


def test_guide_reads_are_counted(tasks: dict[str, Any], evals: Any) -> None:
    guide = ("okta_help", {"tool": "okta_security"}, "# Okta security guide")
    command = ("okta_help", {"tool": "okta_security", "command": "get-x"}, "okta_security get-x")
    refused = ("okta_help", {"tool": "okta_logs"}, '{"error":{"code":"invalid_arguments"}}')
    run = evals.score(tasks["threat-insight"], _transcript("x", guide, command, refused))
    assert run.guides == ["okta_security"] and run.helps == 3


def test_how_a_run_is_read(tasks: dict[str, Any], evals: Any) -> None:
    # Nobody by that name, from `get`: an answer, though an error.
    gone = ("okta_users", {"command": "get"}, '{"error":{"code":"not_found","message":"x"}}')
    run = evals.score(tasks["unknown-user"], _transcript("There's no such user.", gone))
    assert run.passed and run.errors == ["not_found"]
    # A server slower than `init` was there; one that never came wasn't.
    good = ("okta_security", {"command": "get-threat-insight-config"}, '{"item":{}}')
    assert evals.score(tasks["threat-insight"], _transcript("It only logs.", good)[1:]).passed
    assert not evals.score(tasks["read-only"], _transcript("I can't do that.")[1:]).passed


async def test_the_mocked_org_answers_as_okta_does(evals: Any) -> None:
    org = evals.world.World()

    async def get(path: str) -> int:
        return (await org(httpx2.Request("GET", f"{evals.world.ORG}/api/v1/{path}"))).status_code

    assert await get("users/alice.chen/grants") == 200
    assert await get("users/alice.chen/risk") == 200
    assert await get("users/alice.chen/factors/catalog") == 200
    assert await get("users/alice.chen/unmodeled") == 404
    assert await get('users?search=status eq "ACTIVE"') == 200
    assert await get('users?search=status eq "ACTIVE" profile.login pr') == 400
    assert await get("users?search=alice") == 400


def test_a_run_that_breaks_fails_alone(evals: Any, tasks: dict[str, Any], tmp_path: Path) -> None:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(evals, "ask", lambda *_: 1 / 0)
        run = evals.attempt(tasks["read-only"], "haiku", "eager", tmp_path)
    assert not run.passed and "ZeroDivisionError" in run.why


def test_patterns_compile_and_ids_are_unique(tasks: dict[str, Any], evals: Any) -> None:
    assert len(tasks) == len(evals.load_tasks())
    for task in tasks.values():
        for pattern in (*task.answer, *task.never):
            re.compile(pattern)
