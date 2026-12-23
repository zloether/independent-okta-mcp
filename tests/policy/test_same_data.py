"""`same_data_as` against the shipped registry: a role's `deny` of a policy command, and its field
limit there, hold for the history and branch commands that return the same data."""

import json
from pathlib import Path
from typing import Any

import pytest

from okta_mcp.exec.output import limit_fields
from okta_mcp.policy.loader import build_policy
from okta_mcp.policy.model import Policy
from okta_mcp.registry.loader import Registry, load_registry
from okta_mcp.registry.spec import load_spec

FIXTURES = Path(__file__).parents[1] / "fixtures" / "policies"
OF_GET = {"list-history", "get-history", "list-branches", "get-branch"}
OF_RULES = {"get-history-rules", "get-branch-rules"}
OF_RULE = {"get-branch-rule"}


@pytest.fixture(scope="module")
def full() -> Registry:
    return load_registry(load_spec())


def _policy(full: Registry, **role: Any) -> Policy:
    base = {"groups": ["00g1aaaaaaaaaaaaaaaa"], "allow": {"policies": ["*"]}}
    return build_policy({"version": 1, "roles": {"r": base | role}}, full)


def test_every_history_and_branch_command_names_what_it_matches(full: Registry) -> None:
    found = {
        name: c.entry.same_data_as.command if c.entry.same_data_as else None
        for name, c in full.domains["policies"].commands.items()
        if "history" in name or "branch" in name
    }
    assert found == (
        dict.fromkeys(OF_GET, "get")
        | dict.fromkeys(OF_RULES, "get-rules")
        | dict.fromkeys(OF_RULE, "get-rule")
    )


@pytest.mark.parametrize(
    ("denied", "also"), [("get", OF_GET), ("get-rules", OF_RULES), ("get-rule", OF_RULE)]
)
def test_a_deny_holds_for_the_same_data(full: Registry, denied: str, also: set[str]) -> None:
    role = _policy(full, deny={"policies": [denied]}).roles["r"]
    assert {c for _, c in role.deny} == {denied, *also}


def test_a_deny_wins_over_a_named_allow_and_doesn_t_go_the_other_way(full: Registry) -> None:
    named = _policy(
        full, allow={"policies": ["list", "get-branch-rules"]}, deny={"policies": ["get-rules"]}
    )
    role = named.roles["r"]
    assert role.allow - role.deny == {("policies", "list")}
    # It takes something away, so it isn't reported as matching nothing.
    assert not named.warnings
    role = _policy(full, deny={"policies": ["get-branch-rules"]}).roles["r"]
    assert role.deny == {("policies", "get-branch-rules")}


def _shown(policy: Policy, command: str) -> Any:
    body = json.loads((FIXTURES / f"{command}.json").read_text())["body"]
    return limit_fields(body, policy.roles["r"].fields[("policies", command)])


def test_a_field_limit_holds_for_the_same_data(full: Registry) -> None:
    limits = {"get": ["id", "name"], "get-rules": ["name"], "get-rule": ["id"]}
    policy = _policy(full, fields={"policies": limits})
    branch = _shown(policy, "get-branch")
    assert set(branch) == {"id", "name", "branchInformation"}
    assert set(branch["branchInformation"]) == {"id", "status"}  # not its comments
    history = _shown(policy, "get-history")
    # The entry's own ID, which `get-history-rules` needs, and the policy cut as `get` cuts it.
    assert set(history) == {"id", "policy"}
    assert set(history["policy"]) == {"id", "name"}
    for command in ("get-branch-rules", "get-history-rules"):
        assert all(set(r) == {"name"} for r in _shown(policy, command))
    assert set(_shown(policy, "get-branch-rule")) == {"id"}
    assert ("policies", "list") not in policy.roles["r"].fields


def test_its_own_field_limit_only_narrows(full: Registry) -> None:
    limits = {"get": ["name", "status"], "get-branch": ["name", "conditions"]}
    role = _policy(full, fields={"policies": limits}).roles["r"]
    assert role.fields[("policies", "get-branch")] == (("name",),)


def test_a_limit_that_only_reaches_the_same_data_is_not_reported(full: Registry) -> None:
    policy = _policy(
        full,
        allow={"policies": ["get-branch-rules"]},
        fields={"policies": {"get-rules": ["name"]}},
    )
    assert policy.roles["r"].fields == {("policies", "get-branch-rules"): (("name",),)}
    assert not policy.warnings
