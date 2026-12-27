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
)
# What the new seeds' lists answer: a decoy, then the seed. Rows are [key, name], as `select` asks.
SEEDED = {
    "security list-trusted-origins": ("origin", {"id": "origin1"}),
    "hooks list-event-hooks": ("event-hook", {"id": "eventhook1"}),
    "hooks list-inline-hooks": ("inline-hook", {"id": "inlinehook1"}),
    "hooks list-keys": ("hook-key", {"id": "hookkey1", "keyId": "hookkey1-key-id"}),
}


@pytest.fixture(scope="module")
def sweep() -> Any:
    """The sweep's module. It imports its helpers by bare name, as pytest's collection of
    `tests/live` allows; that folder isn't collected here, so put it on the path."""
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(LIVE))
        return importlib.import_module("live.test_commands")


class Org:
    """Answers `call`: `items` by command, else an empty list; `refused` commands as Okta does
    where a feature is off; a seed lookup from `SEEDED`, unless its command is in `unseeded`
    (no such object) or `broken` (an error). Records the args of every call."""

    unseeded: frozenset[str] = frozenset()
    broken: frozenset[str] = frozenset()

    def __init__(self, refusals: Any, items: dict[str, list[Any]], refused: set[str]) -> None:
        self.refusals = refusals
        self.items = items
        self.refused = refused
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def __call__(self, domain: str, command: str, args: dict[str, Any], **kw: Any) -> Result:
        name = f"{domain} {command}"
        self.calls.append((name, args))
        if name in self.refused:
            self.refusals.codes.append("E0000015")
            return Result(False, "upstream_error", {})
        key, _, named = str(kw.get("select")).partition(",")
        if named == "name":
            if name in self.broken:
                return Result(False, "upstream_error", {})
            rows = [["decoy1", "someone's own object"]]
            if name not in self.unseeded:
                suffix, values = SEEDED[name]
                rows.append([values[key], f"okta-mcp-ci-{suffix}"])
            return Result(True, None, {"rows": rows})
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


async def test_customization_ids(sweep: Any) -> None:
    """The first of each list, and the fixed file name, which no command lists."""
    org = _org(
        sweep,
        {
            "customization list-brands": [{"id": "brand1", "name": "Example"}],
            "customization list-themes": [{"id": "theme1"}],
            "customization list-email-templates": [{"name": "UserActivation"}],
            "customization list-custom-emails": [{"id": "email1"}],
            "customization list-domains": [{"id": "domain1"}],
        },
    )
    ids = sweep.Ids(org, SEEDS)
    want = {
        "get-brand": ["brand1"],
        "get-theme": ["brand1", "theme1"],
        "get-well-known": ["brand1", "webauthn"],
        "get-email-settings": ["brand1", "UserActivation"],
        "get-custom-email": ["brand1", "UserActivation", "email1"],
        "get-domain": ["domain1"],
    }
    for command, values in want.items():
        assert await ids.path_values(_path(sweep, "customization", command)) == values, command
    assert await ids.path_values(_path(sweep, "customization", "get-sms-template")) is None
    args = sweep._args_for(
        sweep.REGISTRY.domains["customization"].commands["get-well-known"], want["get-well-known"]
    )
    assert args == {"brand": "brand1", "file": "webauthn"}


async def test_a_pending_scope_skips_only_its_own_commands_until_granted(
    sweep: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = tmp_path / "commands.json"
    monkeypatch.setenv("OKTA_LIVE_REPORT", str(report))
    refused = "customization get-email-settings"  # by the org, whatever the scopes: `_NOT_RUN`
    commands = {f"customization {n}" for n in sweep.REGISTRY.domains["customization"].commands}
    commands.remove(refused)

    async def run(scopes: str) -> tuple[set[str], dict[str, str]]:
        monkeypatch.setenv("OKTA_SCOPES", scopes)
        org = _org(sweep, {"customization list-brands": [{"id": "brand1"}]})
        await sweep.test_every_command(org, SEEDS, org.refusals)
        got = json.loads(report.read_text())
        return commands & set(got["ran"]), got["skipped"]

    ran, skipped = await run("okta.users.read")
    assert ran == set()
    assert all("not granted" in skipped[c] for c in commands)
    ran, skipped = await run("okta.domains.read okta.emailDomains.read")
    assert ran == {"customization list-domains", "customization list-email-domains"}
    assert "okta.brands.read" in skipped["customization list-brands"]
    ran, skipped = await run(" ".join(sweep._PENDING_SCOPES))
    assert "plan" in skipped[refused]
    assert {"customization get-well-known", "customization list-email-templates"} <= ran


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


async def test_a_missing_seed_fails_the_sweep_by_name_after_the_report(
    sweep: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = tmp_path / "commands.json"
    monkeypatch.setenv("OKTA_LIVE_REPORT", str(report))
    org = _org(sweep)
    org.unseeded = frozenset({"hooks list-event-hooks"})
    with pytest.raises(AssertionError, match="seed event-hook: 0 found, expected 1"):
        await sweep.test_every_command(org, SEEDS, org.refusals)
    got = json.loads(report.read_text())
    assert set(got["failed"]) == {"hooks list-event-hooks"}
    assert "hooks get-event-hook" in got["skipped"]
    assert "hooks get-public-key" in got["ok"]


async def test_a_failed_seed_lookup_fails_the_sweep_though_the_list_command_works(
    sweep: Any,
) -> None:
    org = _org(sweep)
    org.broken = frozenset({"hooks list-keys"})
    with pytest.raises(AssertionError, match=r"seed hook-key: lookup failed \(upstream_error\)"):
        await sweep.test_every_command(org, SEEDS, org.refusals)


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


async def test_a_secret_like_key_under_a_documented_object_fails_without_its_value(
    sweep: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Check 3 end to end: a hook's `channel.config`, whose keys the spec lists."""
    report = tmp_path / "commands.json"
    monkeypatch.setenv("OKTA_LIVE_REPORT", str(report))
    config = {"method": "POST", "signingSecretV2": "planted-value", "retries": 3}
    org = _org(sweep, {"hooks list-event-hooks": [{"id": "x", "channel": {"config": config}}]})
    with pytest.raises(AssertionError, match=r"channel\.config\.signingSecretV2") as failure:
        await sweep.test_every_command(org, SEEDS, org.refusals)
    got = json.loads(report.read_text())
    paths = ["channel.config.retries", "channel.config.signingSecretV2"]
    assert got["new_keys"] == {"hooks list-event-hooks": paths}
    assert got["secret_like"] == {"hooks list-event-hooks": paths[1:]}
    assert "planted-value" not in report.read_text() + str(failure.value)
