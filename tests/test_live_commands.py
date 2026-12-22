"""How the live sweep (`tests/live/test_commands.py`, plan 8.2.1) finds path IDs and sorts
commands into skipped, feature off and failed, offline: a stub stands in for the CI org."""

import importlib
import json
from pathlib import Path
from typing import Any

import pytest
from live._live import Result, Seeds

pytestmark = pytest.mark.anyio

LIVE = Path(__file__).parent / "live"
SEEDS = Seeds(
    user_login="ci-known@example.com",
    user_id="user1",
    group_id="group1",
    paging_group_id="group2",
    rule_id="rule1",
    app_id="app1",
    policy_id="passwordpolicy1",
    origin_id="origin1",
    event_hook_id="eventhook1",
    inline_hook_id="inlinehook1",
    hook_key_id="hookkey1",
    hook_key_key_id="hookkey1-key-id",
)


@pytest.fixture(scope="module")
def sweep() -> Any:
    """The sweep's module. It imports its helpers by bare name, as pytest's collection of
    `tests/live` allows; that folder isn't collected here, so put it on the path."""
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(LIVE))
        return importlib.import_module("live.test_commands")


class Org:
    """Answers `call`: `items` by command, else an empty list; `refused` commands as Okta does
    where a feature is off. Records the args of every call."""

    def __init__(self, refusals: Any, items: dict[str, list[Any]], refused: set[str]) -> None:
        self.refusals = refusals
        self.items = items
        self.refused = refused
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def __call__(self, domain: str, command: str, args: dict[str, Any], **_: Any) -> Result:
        name = f"{domain} {command}"
        self.calls.append((name, args))
        if name in self.refused:
            self.refusals.codes.append("E0000015")
            return Result(False, "upstream_error", {})
        return Result(True, None, {"items": self.items.get(name, [])})


def _org(sweep: Any, items: dict[str, list[Any]] | None = None, *refused: str) -> Org:
    return Org(sweep.Refusals(), items or {}, set(refused))


def _path(sweep: Any, domain: str, command: str) -> str:
    return sweep.REGISTRY.domains[domain].commands[command].op().path


@pytest.mark.parametrize(
    ("domain", "command", "want"),
    [
        ("security", "get-trusted-origin", "origin1"),
        ("hooks", "get-event-hook", "eventhook1"),
        ("hooks", "get-inline-hook", "inlinehook1"),
        ("hooks", "get-key", "hookkey1"),
        # `keyId`, never `id`: Okta answers 500 for a keyId it doesn't know.
        ("hooks", "get-public-key", "hookkey1-key-id"),
    ],
)
async def test_seeded_ids(sweep: Any, domain: str, command: str, want: str) -> None:
    org = _org(sweep)
    assert await sweep.Ids(org, SEEDS).path_values(_path(sweep, domain, command)) == [want]
    assert org.calls == []


@pytest.mark.parametrize(
    ("domain", "command", "lister"),
    [
        ("agent-pools", "list-updates", "agent-pools list"),
        ("agent-pools", "get-update-settings", "agent-pools list"),
        ("apps", "get-integration", "apps list-integrations"),
        ("org-settings", "get-feature", "org-settings list-features"),
        ("org-settings", "list-feature-dependencies", "org-settings list-features"),
        ("org-settings", "list-feature-dependents", "org-settings list-features"),
    ],
)
async def test_listed_ids(sweep: Any, domain: str, command: str, lister: str) -> None:
    path = _path(sweep, domain, command)
    assert await sweep.Ids(_org(sweep, {lister: [{"id": "first1"}]}), SEEDS).path_values(path) == [
        "first1"
    ]
    ids = sweep.Ids(_org(sweep), SEEDS)
    assert await ids.path_values(path) is None
    assert ids.why.startswith("no id under /")


async def test_history_and_branches_ask_for_an_access_policy(sweep: Any) -> None:
    org = _org(
        sweep,
        {
            "policies list": [{"id": "accesspolicy1"}],
            "policies list-branches": [
                {"id": "accesspolicy1", "branchInformation": {"id": "branch1"}}
            ],
        },
    )
    ids = sweep.Ids(org, SEEDS)
    want = {
        "list-history": ["accesspolicy1"],
        "list-branches": ["accesspolicy1"],
        "get-branch-rules": ["accesspolicy1", "branch1"],
        "get": ["passwordpolicy1"],
    }
    for command, values in want.items():
        assert await ids.path_values(_path(sweep, "policies", command)) == values, command
    assert [a for n, a in org.calls if n == "policies list"] == [{"type": "ACCESS_POLICY"}]


async def test_nothing_to_read_and_a_feature_off_are_reported_not_failed(
    sweep: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An org with the seeds, one access policy and nothing else, with policy history off."""
    report = tmp_path / "commands.json"
    monkeypatch.setenv("OKTA_LIVE_REPORT", str(report))
    off = {"policies list-history", "policies list-branches"}
    org = _org(sweep, {"policies list": [{"id": "accesspolicy1"}]}, *off)
    await sweep.test_every_command(org, SEEDS, org.refusals)
    got = json.loads(report.read_text())
    assert got["failed"] == {}
    assert set(got["feature_off"]) == off
    skipped = got["skipped"]
    for name in ("policies get-history", "policies get-branch-rule"):
        assert skipped[name].startswith("no id under /api/v1/policies/{}/")
    for name in ("agent-pools get-update", "apps get-integration", "org-settings get-feature"):
        assert skipped[name].startswith("no id under /")
    assert "hooks get-public-key" in got["ok"]
    assert "breachedCredentialProtection" in skipped["security get-breached-credential-config"]


async def test_a_scope_the_org_does_not_grant_still_fails(sweep: Any) -> None:
    """Only `_NOT_RUN` excuses a command the server hides: a scope dropped from `OKTA_SCOPES`
    must fail the sweep, not disappear from it."""

    class Hidden(Org):
        async def __call__(
            self, domain: str, command: str, args: dict[str, Any], **kw: Any
        ) -> Result:
            if domain == "agent-pools":
                return Result(False, "unavailable", {})
            return await super().__call__(domain, command, args, **kw)

    org = Hidden(sweep.Refusals(), {}, set())
    with pytest.raises(AssertionError, match="agent-pools list"):
        await sweep.test_every_command(org, SEEDS, org.refusals)
