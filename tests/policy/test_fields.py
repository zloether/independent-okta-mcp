"""Per-role field limits (`fields`): loading, the union over roles, and the args a limit
refuses. The executor side is in tests/exec/test_executor.py."""

import copy
from typing import Any

import pytest

from okta_mcp.auth.principal import Principal
from okta_mcp.policy.engine import Engine, Verdict
from okta_mcp.policy.loader import PolicyError, build_policy
from okta_mcp.registry.loader import Registry

G1, G2 = "00g1aaaaaaaaaaaaaaaa", "00g2bbbbbbbbbbbbbbbb"
GROUP = "00g1emaKYZTWRYYRRTSK"
SCOPES = frozenset({"okta.groups.read", "okta.roles.read", "okta.networkZones.read"})
ALLOWED, FORBIDDEN, INVALID = Verdict.ALLOWED, Verdict.FORBIDDEN, Verdict.INVALID


def _who(*groups: str) -> Principal:
    return Principal(uid="00u1example000000000", sub="user@example.com", groups=frozenset(groups))


def _doc(**roles: dict[str, Any]) -> dict[str, Any]:
    return {"version": 1, "roles": copy.deepcopy(roles)}


def _engine(registry: Registry, **roles: dict[str, Any]) -> Engine:
    return Engine(build_policy(_doc(**roles), registry), registry, SCOPES)


def _errors(registry: Registry, **roles: dict[str, Any]) -> str:
    with pytest.raises(PolicyError) as e:
        build_policy(_doc(**roles), registry)
    return "\n".join(e.value.errors)


LIMITED = {
    "groups": [G1],
    "allow": {"groups": ["*"], "network-zones": ["*"]},
    "search_attributes": ["*"],
    "fields": {"groups": {"*": ["id", "type"], "get-members": ["id", "status"]}},
}


def test_a_command_entry_wins_over_the_domain_star(pilot: Registry) -> None:
    e = _engine(pilot, limited=LIMITED)
    who = _who(G1)
    assert e.fields(who, "groups", "list") == (("id",), ("type",))
    assert e.fields(who, "groups", "get-members") == (("id",), ("status",))
    # A domain the role's fields doesn't name has no limit.
    assert e.fields(who, "network-zones", "list") is None


def test_a_role_without_fields_has_no_limit(pilot: Registry) -> None:
    e = _engine(pilot, plain={"groups": [G1], "allow": {"groups": ["*"]}})
    assert e.fields(_who(G1), "groups", "list") is None


def test_no_limit_for_a_command_the_caller_may_not_call(pilot: Registry) -> None:
    e = _engine(pilot, limited=LIMITED)
    assert e.fields(_who(G2), "groups", "list") is None
    assert e.check(_who(G2), "groups", "list", {}) is FORBIDDEN


def test_an_unlimited_role_that_allows_the_command_lifts_the_limit(pilot: Registry) -> None:
    # Roles add access: the other role already lets the caller see everything.
    e = _engine(pilot, limited=LIMITED, full={"groups": [G2], "allow": {"groups": ["list"]}})
    both = _who(G1, G2)
    assert e.fields(both, "groups", "list") is None
    # Only for the commands that role allows.
    assert e.fields(both, "groups", "get") == (("id",), ("type",))


def test_limits_of_several_roles_add_up(pilot: Registry) -> None:
    other = {
        "groups": [G2],
        "allow": {"groups": ["list"]},
        "fields": {"groups": {"list": ["type", "profile.name"]}},
    }
    e = _engine(pilot, limited=LIMITED, other=other)
    assert e.fields(_who(G1, G2), "groups", "list") == (("id",), ("type",), ("profile", "name"))


def test_a_role_that_denies_the_command_doesn_t_lift_the_limit(pilot: Registry) -> None:
    deny = {"groups": [G2], "allow": {"network-zones": ["*"]}, "deny": {"groups": ["get"]}}
    e = _engine(pilot, limited=LIMITED, deny=deny)
    assert e.fields(_who(G1, G2), "groups", "list") == (("id",), ("type",))


def test_the_union_keeps_a_path_once_ignoring_case(pilot: Registry) -> None:
    other = {
        "groups": [G2],
        "allow": {"groups": ["list"]},
        "fields": {"groups": {"list": ["ID", "Profile.Name"]}},
    }
    first = {**LIMITED, "fields": {"groups": {"list": ["id", "profile.name"]}}}
    e = _engine(pilot, a=first, b=other)
    assert e.fields(_who(G1, G2), "groups", "list") == (("id",), ("profile", "name"))


def test_an_empty_list_returns_empty_items(pilot: Registry) -> None:
    role = {**LIMITED, "fields": {"groups": {"list": []}}}
    assert _engine(pilot, limited=role).fields(_who(G1), "groups", "list") == ()


def test_embedded_mode_grants_narrow_the_limited_commands(pilot: Registry) -> None:
    e = _engine(pilot, limited=LIMITED)
    who = Principal(
        uid="00u1example000000000",
        sub="user@example.com",
        groups=frozenset({G1}),
        grants=frozenset({("groups", "get")}),
    )
    assert e.fields(who, "groups", "get") == (("id",), ("type",))
    assert e.fields(who, "groups", "list") is None
    assert e.check(who, "groups", "list", {}) is FORBIDDEN


# --- args under a limit ---


@pytest.mark.parametrize(
    ("args", "verdict"),
    [
        ({"search": 'type eq "OKTA_GROUP"'}, ALLOWED),
        ({"search": 'TYPE eq "OKTA_GROUP"'}, ALLOWED),  # keys match ignoring case
        ({"sort_by": "id"}, ALLOWED),
        ({"search": 'profile.name sw "a"'}, FORBIDDEN),
        ({"search": 'type eq "OKTA_GROUP" and profile.name sw "a"'}, FORBIDDEN),
        ({"sort_by": "profile.name"}, FORBIDDEN),
        # Their reviews assumed every field they match on is returned.
        ({"q": "a"}, FORBIDDEN),
        ({"filter": 'type eq "OKTA_GROUP"'}, FORBIDDEN),
        ({"search": 'type eq "a'}, INVALID),
    ],
)
def test_args_may_read_only_returned_fields(
    pilot: Registry, args: dict[str, Any], verdict: Verdict
) -> None:
    e = _engine(pilot, limited=LIMITED)
    assert e.check(_who(G1), "groups", "list", args) is verdict


def test_an_attribute_under_a_returned_field_may_be_named(pilot: Registry) -> None:
    role = {**LIMITED, "fields": {"groups": {"list": ["id", "profile"]}}}
    e = _engine(pilot, limited=role)
    assert e.check(_who(G1), "groups", "list", {"search": 'profile.name sw "a"'}) is ALLOWED


def test_a_sensitivity_raising_arg_is_refused_under_a_limit(pilot: Registry) -> None:
    raising = {**LIMITED, "allow": {"groups": ["list"]}}
    e = _engine(pilot, limited=raising)
    assert e.check(_who(G1), "groups", "list", {"expand": "stats"}) is FORBIDDEN
    unlimited = {"groups": [G1], "allow": {"groups": ["list"]}}
    assert _engine(pilot, r=unlimited).check(_who(G1), "groups", "list", {"expand": "stats"}) is (
        ALLOWED
    )


def test_unlimited_roles_keep_q_and_filter(pilot: Registry) -> None:
    e = _engine(pilot, plain={"groups": [G1], "allow": {"groups": ["*"]}})
    assert e.check(_who(G1), "groups", "list", {"q": "a"}) is ALLOWED
    assert e.check(_who(G1), "groups", "list", {"filter": 'type eq "OKTA_GROUP"'}) is ALLOWED


# --- loading ---


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"nope": {"list": ["id"]}}, "roles.r.fields: unknown domain 'nope'"),
        ({"groups": {"nope": ["id"]}}, "roles.r.fields.groups: unknown command 'nope'"),
        ({"*": {"*": ["id"]}}, 'fields takes a domain name, not "*"'),
        ({"groups": {}}, "'groups' lists no commands"),
        ({"groups": {"list": ["profile.*"]}}, "not a dotted field path: 'profile.*'"),
        ({"groups": {"list": ["profile..name"]}}, "not a dotted field path"),
        ({"groups": {"list": [" id"]}}, "not a dotted field path"),
        ({"groups": {"list": ["id", "ID"]}}, "duplicate path under groups.list 'id'"),
        ({"groups": {"list": [1]}}, "valid string"),
        ({"groups": {"list": "id"}}, "valid tuple"),
        ({"groups": ["id"]}, "valid dictionary"),
    ],
)
def test_invalid_fields_fail_the_load(pilot: Registry, fields: Any, message: str) -> None:
    role = {"groups": [G1], "allow": {"groups": ["*"]}, "fields": fields}
    assert message in _errors(pilot, r=role)


def test_fields_for_a_command_the_role_doesn_t_allow_warn(pilot: Registry) -> None:
    role = {
        "groups": [G1],
        "allow": {"groups": ["list"]},
        "deny": {"groups": ["list"]},
        "fields": {"groups": {"get": ["id"], "list": ["id"]}, "network-zones": {"*": ["id"]}},
    }
    warnings = build_policy(_doc(r=role), pilot).warnings
    assert "roles.r.fields.groups: 'get' has no effect (this role doesn't allow it)" in warnings
    assert "roles.r.fields.groups: 'list' has no effect (this role doesn't allow it)" in warnings
    assert (
        "roles.r.fields.network-zones: '*' has no effect (this role doesn't allow it)" in warnings
    )


def test_fields_that_take_effect_dont_warn(pilot: Registry) -> None:
    warnings = build_policy(_doc(r=LIMITED), pilot).warnings
    assert not [w for w in warnings if ".fields" in w]
