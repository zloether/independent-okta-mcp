import copy
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from okta_mcp.registry import loader
from okta_mcp.registry.loader import RegistryError, build_registry, load_registry
from okta_mcp.registry.model import SENSITIVITY, CommandEntry
from okta_mcp.registry.spec import SpecIndex, build_index, load_spec


@pytest.fixture(scope="module")
def spec() -> SpecIndex:
    return load_spec()


GET = {
    "operation": "getUser",
    "summary": "Get a user",
    "args": {"user": {"path_param": "id"}},
    "data_classes": ["pii"],
}
HANDLER = {
    "handler": "probe",
    "summary": "Probe a user",
    "args": {"user": {"required": True, "description": "User ID or login"}},
    "uses": {"required": ["getUser"], "optional": ["listUserGroups"]},
    "data_classes": ["pii"],
}
GET_GROUPS = {
    "operation": "listUserGroups",
    "summary": "Groups the user belongs to",
    "args": {"user": {"path_param": "id", "resolve": "user_id"}},
    "paginate": "link",
    "page_size": 200,
    "view": ["id", "type", "profile.name"],
    "data_classes": ["pii"],
}


def _doc(**commands: dict[str, Any]) -> dict[str, Any]:
    return {"domain": "users", "description": "Read users.", "commands": commands}


def _build(spec: SpecIndex, **commands: dict[str, Any]):
    return build_registry({"users.yaml": _doc(**commands)}, spec)


def _with(base: dict[str, Any], **changes: Any) -> dict[str, Any]:
    cmd = copy.deepcopy(base)
    for k, v in changes.items():
        if v is None:
            cmd.pop(k, None)
        else:
            cmd[k] = v
    return cmd


def test_valid_registry_loads(spec: SpecIndex) -> None:
    registry = _build(spec, get=GET, **{"get-groups": GET_GROUPS})
    users = registry.domains["users"]
    assert users.description == "Read users."
    get, groups = users.commands["get"], users.commands["get-groups"]
    assert (get.is_list, groups.is_list) == (False, True)
    assert get.op().path == "/api/v1/users/{id}"
    assert get.sensitivity == "normal"
    assert groups.scope_sets == (frozenset({"okta.users.read"}),)


def test_registry_is_immutable(spec: SpecIndex) -> None:
    registry = _build(spec, get=GET)
    with pytest.raises(TypeError):
        registry.domains["x"] = registry.domains["users"]  # type: ignore[index]
    with pytest.raises(AttributeError):
        registry.domains["users"].commands["get"].sensitivity = "sensitive"  # type: ignore[misc]


def test_resolved_command_adds_get_user_scopes_to_each_alternative() -> None:
    def op(security: list[dict[str, list[str]]]) -> dict[str, Any]:
        return {
            "get": {
                "operationId": "",
                "parameters": [{"name": "id", "in": "path", "schema": {"type": "string"}}],
                "security": security,
                "responses": {},
            }
        }

    paths = {
        "/users/{id}": op([{"oauth2": ["u.read"]}]),
        "/x/{id}": op([{"oauth2": ["a"]}, {"oauth2": ["b"]}]),
    }
    paths["/users/{id}"]["get"]["operationId"] = "getUser"
    paths["/x/{id}"]["get"]["operationId"] = "getX"
    index = build_index({"info": {"version": "1"}, "paths": paths})
    cmd = {"operation": "getX", "summary": "X", "data_classes": ["pii"]}
    plain = _with(cmd, args={"x": {"path_param": "id"}})
    resolved = _with(cmd, args={"x": {"path_param": "id", "resolve": "user_id"}})
    commands = (
        build_registry(
            {
                "users.yaml": _doc(
                    plain=plain, resolved=_with(resolved, data_classes=["org-config"])
                )
            },
            index,
        )
        .domains["users"]
        .commands
    )
    assert commands["plain"].scope_sets == (frozenset({"a"}), frozenset({"b"}))
    assert commands["resolved"].scope_sets == (
        frozenset({"a", "u.read"}),
        frozenset({"b", "u.read"}),
    )


def test_sensitivity_is_derived_from_data_classes(spec: SpecIndex) -> None:
    enrollments = {
        "operation": "listAuthenticatorEnrollments",
        "summary": "Authenticator enrollments",
        "args": {
            "user": {"path_param": "userId", "resolve": "user_id"},
            "disclose_identifiers": {
                "query": "discloseIdentifiers",
                "arg_rule": {"reviewed": "the command is sensitive already"},
            },
        },
        "response_override": {"kind": "list", "reason": "spec declares one object (V8)"},
        "view": ["id", "type", "status", "name"],
        "data_classes": ["mfa-state", "pii"],
    }
    cmd = _build(spec, **{"get-enrollments": enrollments}).domains["users"].commands
    assert cmd["get-enrollments"].sensitivity == "sensitive"
    assert cmd["get-enrollments"].is_list


def test_sensitivity_table_covers_known_classes() -> None:
    assert {c for c, s in SENSITIVITY.items() if s == "normal"} == {"pii", "org-config"}


def test_items_key_selects_wrapped_list(spec: SpecIndex) -> None:
    cmd = {
        "operation": "listResourceSets",
        "summary": "Resource sets",
        "paginate": "link_or_body",
        "items_key": "resource-sets",
        "view": ["id", "label"],
        "data_classes": ["admin-roles"],
    }
    registry = build_registry(
        {"iam.yaml": {"domain": "iam", "description": "IAM.", "commands": {"list": cmd}}}, spec
    )
    assert registry.domains["iam"].commands["list"].is_list


JWKS = {
    "operation": "listJwk",
    "summary": "Client JWKs",
    "args": {"app": {"path_param": "appId"}},
    "items_key": "keys",
    "response_override": {"kind": "wrapped", "reason": "Okta wraps the list in keys (V8)"},
    "view": ["id", "kid", "status"],
    "data_classes": ["credential-material"],
}


def test_wrapped_override_reads_the_spec_items_under_items_key(spec: SpecIndex) -> None:
    # The spec declares an array; Okta returns `{"keys": [...]}`.
    assert spec.operations["listJwk"].response.kind == "list"
    cmd = _build(spec, **{"list-jwks": JWKS}).domains["users"].commands["list-jwks"]
    assert cmd.is_list and cmd.entry.items_key == "keys"


def test_items_key_on_paged_value_list(spec: SpecIndex) -> None:
    cmd = {
        "operation": "getIdentitySourceGroupMemberships",
        "summary": "External IDs of a group's members",
        "args": {
            "source": {"path_param": "identitySourceId"},
            "group": {"path_param": "groupOrExternalId"},
        },
        "paginate": "link",
        "items_key": "memberExternalIds",
        "data_classes": ["pii"],
    }
    assert _build(spec, members=cmd).domains["users"].commands["members"].is_list
    with pytest.raises(RegistryError, match="pages with after; set items_key"):
        _build(spec, members=_with(cmd, items_key=None, paginate=None))


def test_links_next_on_single_resource_needs_no_paginate(spec: SpecIndex) -> None:
    cmd = {
        "operation": "getIdentityProviderApplicationUser",
        "summary": "An IdP-linked user",
        "args": {"idp": {"path_param": "idpId"}, "user": {"path_param": "userId"}},
        "data_classes": ["pii"],
    }
    assert not _build(spec, linked=cmd).domains["users"].commands["linked"].is_list


def test_list_without_item_fields_needs_no_view(spec: SpecIndex) -> None:
    cmd = {
        "operation": "listInterclientAllowedApplications",
        "summary": "Allowed interclient apps",
        "args": {"app": {"path_param": "appId"}},
        "paginate": "link",
        "data_classes": ["org-config"],
    }
    assert _build(spec, allowed=cmd).domains["users"].commands["allowed"].is_list


def test_required_limit_needs_page_size() -> None:
    op = {
        "operationId": "listX",
        "parameters": [{"name": "limit", "in": "query", "required": True}],
        "security": [{"oauth2": ["x.read"]}],
        "responses": {},
    }
    index = build_index({"info": {"version": "1"}, "paths": {"/x": {"get": op}}})
    cmd = {"operation": "listX", "summary": "X", "data_classes": ["pii"]}
    with pytest.raises(RegistryError, match="required query param limit has no arg"):
        _build(index, x=cmd)
    _build(index, x=_with(cmd, page_size=20))


def test_polymorphic_view_uses_base_schema(spec: SpecIndex) -> None:
    cmd = {
        "operation": "listApplications",
        "summary": "Apps",
        "paginate": "link",
        "view": ["id", "label", "signOnMode", "status"],
        "data_classes": ["org-config"],
    }
    doc = {"domain": "apps", "description": "Apps.", "commands": {"list": cmd}}
    build_registry({"apps.yaml": doc}, spec)
    # `settings` exists only on some application subtypes.
    doc["commands"]["list"]["view"] = ["id", "settings"]
    with pytest.raises(RegistryError, match="view path settings"):
        build_registry({"apps.yaml": doc}, spec)


def test_scopes_override_for_operation_without_oauth2(spec: SpecIndex) -> None:
    cmd = {
        "operation": "listSupportedSecurityQuestions",
        "summary": "Security questions",
        "args": {"user": {"path_param": "userId"}},
        "view": ["question", "questionText"],
        "data_classes": ["mfa-state"],
        "okta_scopes_override": {"scopes": ["okta.users.read"], "reason": "test"},
    }
    commands = _build(spec, questions=cmd).domains["users"].commands
    assert commands["questions"].scope_sets == (frozenset({"okta.users.read"}),)


def test_shared_operation_allowed_when_classification_differs(spec: SpecIndex) -> None:
    other = _with(GET, data_classes=["pii", "org-config"])
    assert len(_build(spec, get=GET, other=other).domains["users"].commands) == 2


def test_load_registry_from_directory(spec: SpecIndex, tmp_path: Path) -> None:
    (tmp_path / "users.yaml").write_text(
        "domain: users\ndescription: Read users.\ncommands:\n"
        "  get:\n    operation: getUser\n    summary: Get a user\n"
        "    args: {user: {path_param: id}}\n    data_classes: [pii]\n"
    )
    (tmp_path / "README.md").write_text("ignored")
    assert list(load_registry(spec, tmp_path).domains) == ["users"]
    assert load_registry(spec, tmp_path / "missing").domains == {}


_GET_YAML = (
    "domain: users\ndescription: Read users.\ncommands:\n"
    "  get:\n    operation: getUser\n    summary: Get a user\n"
    "    args:\n      user: {path_param: id}\n    data_classes: [mfa-state]\n"
)


@pytest.mark.parametrize(
    ("text", "key"),
    [
        (_GET_YAML + "  get:\n    operation: getUser\n", "'get'"),
        (_GET_YAML + "    data_classes: [pii]\n", "'data_classes'"),
        (_GET_YAML.replace("{path_param: id}\n", "{path_param: id}\n      user: {}\n"), "'user'"),
        (
            _GET_YAML.replace(
                "{path_param: id}", "{path_param: id, arg_rule: {forbidden: true}, arg_rule: {}}"
            ),
            "'arg_rule'",
        ),
    ],
    ids=["command", "data-classes", "arg", "arg-rule"],
)
def test_duplicate_yaml_keys_are_errors(
    spec: SpecIndex, tmp_path: Path, text: str, key: str
) -> None:
    (tmp_path / "users.yaml").write_text(text)
    with pytest.raises(RegistryError, match=f"users.yaml: .*duplicate key {key}"):
        load_registry(spec, tmp_path)


def test_yaml_merge_keys_may_be_overridden(spec: SpecIndex, tmp_path: Path) -> None:
    (tmp_path / "users.yaml").write_text(
        _GET_YAML.replace("  get:\n", "  get: &get\n")
        + "  get-again:\n    <<: *get\n    data_classes: [mfa-state, pii]\n"
    )
    commands = load_registry(spec, tmp_path).domains["users"].commands
    assert commands["get-again"].entry.data_classes == ("mfa-state", "pii")


def test_unhashable_yaml_key_is_a_registry_error(spec: SpecIndex, tmp_path: Path) -> None:
    (tmp_path / "users.yaml").write_text(_GET_YAML + "? [1]\n: x\n")
    with pytest.raises(RegistryError, match=r"(?s)users\.yaml: .*unhashable key"):
        load_registry(spec, tmp_path)


def test_errors_from_every_file_are_reported(spec: SpecIndex, tmp_path: Path) -> None:
    (tmp_path / "apps.yml").write_text("")
    (tmp_path / "groups.yaml").write_text("a: 1\na: 2\n")
    (tmp_path / "users.yaml").write_text(_GET_YAML.replace("getUser", "getNope"))
    with pytest.raises(RegistryError) as e:
        load_registry(spec, tmp_path)
    assert [err.split(":")[0] for err in e.value.errors] == [
        "apps.yml",
        "groups.yaml",
        "users.yaml",
    ]


def test_packaged_registry_loads(spec: SpecIndex) -> None:
    load_registry(spec)


def test_all_errors_are_reported(spec: SpecIndex) -> None:
    with pytest.raises(RegistryError) as e:
        _build(spec, a=_with(GET, operation="nope"), b=_with(GET, operation="deleteUser"))
    assert len(e.value.errors) == 2


_FAILURES: dict[str, tuple[dict[str, Any], str]] = {
    # Check 1
    "non-get-operation": (_with(GET, operation="deleteUser"), "is DELETE; only GET"),
    "unknown-operation": (_with(GET, operation="getNope"), "unknown operation getNope"),
    # Check 2
    "missing-path-param": (_with(GET, args={}), "required path param id has no arg"),
    "unknown-query": (
        _with(GET, args={"user": {"path_param": "id"}, "x": {"query": "nope"}}),
        "has no query param nope",
    ),
    "path-param-is-query": (
        _with(GET_GROUPS, args={"user": {"path_param": "id"}, "a": {"path_param": "after"}}),
        "has no path param after",
    ),
    "two-args-one-param": (
        _with(GET, args={"user": {"path_param": "id"}, "u2": {"path_param": "id"}}),
        "both map to id",
    ),
    "reserved-query": (
        _with(GET_GROUPS, args={"user": {"path_param": "id"}, "after": {"query": "after"}}),
        "is set by the server",
    ),
    "page-size-without-limit": (_with(GET, page_size=10), "has no limit param"),
    "unknown-unless-arg": (_with(GET, resumable={"unless_args": ["x"]}), "unknown arg x"),
    "unknown-unpaged-arg": (_with(GET_GROUPS, unpaged_args=["x"]), "unpaged_args: unknown arg x"),
    "unpaged-without-page-size": (
        _with(GET_GROUPS, unpaged_args=["user"], page_size=None),
        "unpaged_args needs page_size",
    ),
    "unpaged-on-single-resource": (
        _with(GET, unpaged_args=["user"]),
        "unpaged_args set on a single-resource command",
    ),
    "unpaged-and-unless-arg": (
        _with(GET_GROUPS, unpaged_args=["user"], resumable={"unless_args": ["user"]}),
        "unpaged_args are never resumed; drop user from resumable.unless_args",
    ),
    "resolve-with-pattern": (
        _with(
            GET_GROUPS, args={"user": {"path_param": "id", "resolve": "user_id", "pattern": "^a$"}}
        ),
        "resolve: user_id takes no pattern or allowed_values",
    ),
    "resolve-with-allowed-values": (
        _with(
            GET_GROUPS,
            args={"user": {"path_param": "id", "resolve": "user_id", "allowed_values": ["a"]}},
        ),
        "resolve: user_id takes no pattern or allowed_values",
    ),
    "resolve-hidden": (
        _with(
            GET_GROUPS,
            args={"user": {"path_param": "id", "resolve": "user_id", "allowed_values": []}},
        ),
        "is required, so it can't be hidden",
    ),
    "unpaged-duplicates": (
        _with(GET_GROUPS, unpaged_args=["user", "user"]),
        "unpaged_args has duplicates",
    ),
    # Check 3
    "no-scope-set": (
        {
            "operation": "listSupportedSecurityQuestions",
            "summary": "Questions",
            "args": {"user": {"path_param": "userId"}},
            "view": ["question"],
            "data_classes": ["mfa-state"],
        },
        "declares no oauth2 scopes",
    ),
    "override-on-scoped-operation": (
        _with(GET, okta_scopes_override={"scopes": ["okta.users.manage"], "reason": "x"}),
        "only for operations without oauth2 scopes",
    ),
    # Checks 4, 8
    "missing-data-classes": (_with(GET, data_classes=None), "data_classes: Field required"),
    "empty-data-classes": (_with(GET, data_classes=[]), "data_classes"),
    "unknown-data-class": (_with(GET, data_classes=["secrets"]), "data_classes.0"),
    # Check 6
    "widening-arg-without-rule": (
        {
            "operation": "listAuthenticatorEnrollments",
            "summary": "Enrollments",
            "args": {
                "user": {"path_param": "userId"},
                "disclose": {"query": "discloseIdentifiers"},
            },
            "data_classes": ["mfa-state"],
        },
        "discloseIdentifiers needs an arg_rule or allowed_values",
    ),
    # Any query param the loader doesn't know as narrowing, not only the known wideners.
    "unreviewed-query-param-without-rule": (
        {
            "operation": "listApplicationsBySearch",
            "summary": "Search apps",
            "args": {"labels": {"query": "labels"}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["org-config"],
        },
        "labels needs an arg_rule or allowed_values",
    ),
    "expand-without-rule": (
        {
            "operation": "listUsers",
            "summary": "Users",
            "args": {"expand": {"query": "expand"}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["pii"],
        },
        "expand needs an arg_rule or allowed_values",
    ),
    "free-form-filter-without-rule": (
        {
            "operation": "listUsers",
            "summary": "Users",
            "args": {"search": {"query": "search"}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["pii"],
        },
        "search needs an arg_rule",
    ),
    "reviewed-on-expand": (
        {
            "operation": "listUsers",
            "summary": "Users",
            "args": {"expand": {"query": "expand", "arg_rule": {"reviewed": "looked at"}}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["pii"],
        },
        "arg expand: arg_rule reviewed is only for free-form filters (filter, q, search)",
    ),
    "reviewed-on-disclose-identifiers": (
        {
            "operation": "listAuthenticatorEnrollments",
            "summary": "Enrollments",
            "args": {
                "user": {"path_param": "userId"},
                "disclose": {"query": "discloseIdentifiers", "arg_rule": {"reviewed": "x"}},
            },
            # Normal: on a sensitive command `reviewed` is the right form (below).
            "data_classes": ["pii"],
        },
        "arg disclose: arg_rule reviewed is only for free-form filters",
    ),
    "raise-on-sensitive-command": (
        {
            "operation": "listAuthenticatorEnrollments",
            "summary": "Enrollments",
            "args": {
                "user": {"path_param": "userId"},
                "disclose": {
                    "query": "discloseIdentifiers",
                    "arg_rule": {"raises_sensitivity_to": "sensitive"},
                },
            },
            "data_classes": ["mfa-state", "pii"],
        },
        "arg disclose: the command is already sensitive, so raises_sensitivity_to changes nothing",
    ),
    "reviewed-sort-by-on-sensitive-command": (
        {
            "operation": "listUsers",
            "summary": "Users",
            "args": {"sort_by": {"query": "sortBy", "arg_rule": {"reviewed": "x"}}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["pii", "risk"],
        },
        "arg sort_by: arg_rule reviewed is only for free-form filters",
    ),
    "reviewed-on-plain-query": (
        {
            "operation": "listUsers",
            "summary": "Users",
            "args": {"sort_by": {"query": "sortBy", "arg_rule": {"reviewed": "x"}}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["pii"],
        },
        "arg sort_by: arg_rule reviewed is only for free-form filters",
    ),
    "attribute-expression-on-q": (
        {
            "operation": "listUsers",
            "summary": "Users",
            "args": {"q": {"query": "q", "arg_rule": {"attribute_expression": True}}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["pii"],
        },
        "arg q: arg_rule attribute_expression is only for filter, search, sortBy, not q",
    ),
    "attribute-expression-on-expand": (
        {
            "operation": "listUsers",
            "summary": "Users",
            "args": {"expand": {"query": "expand", "arg_rule": {"attribute_expression": True}}},
            "paginate": "link",
            "view": ["id"],
            "data_classes": ["pii"],
        },
        "arg expand: arg_rule attribute_expression is only for",
    ),
    "attribute-expression-on-path-param": (
        _with(GET, args={"user": {"path_param": "id", "arg_rule": {"attribute_expression": True}}}),
        "arg user: arg_rule attribute_expression is only for",
    ),
    "attribute-expression-false-alone": (
        _with(
            GET, args={"user": {"path_param": "id", "arg_rule": {"attribute_expression": False}}}
        ),
        "exactly one of",
    ),
    "attribute-expression-and-reviewed": (
        _with(
            GET,
            args={
                "user": {
                    "path_param": "id",
                    "arg_rule": {"attribute_expression": True, "reviewed": "x"},
                }
            },
        ),
        "exactly one of",
    ),
    "reviewed-on-path-param": (
        _with(GET, args={"user": {"path_param": "id", "arg_rule": {"reviewed": "x"}}}),
        "arg user: arg_rule reviewed is only for free-form filters",
    ),
    "reviewed-empty": (
        _with(GET, args={"user": {"path_param": "id", "arg_rule": {"reviewed": ""}}}),
        "should match pattern",
    ),
    "reviewed-blank": (
        _with(GET, args={"user": {"path_param": "id", "arg_rule": {"reviewed": " \t"}}}),
        "should match pattern",
    ),
    "reviewed-not-a-string": (
        _with(GET, args={"user": {"path_param": "id", "arg_rule": {"reviewed": True}}}),
        "valid string",
    ),
    "arg-rule-forbidden-and-raises": (
        _with(
            GET,
            args={
                "user": {
                    "path_param": "id",
                    "arg_rule": {"forbidden": True, "raises_sensitivity_to": "sensitive"},
                }
            },
        ),
        "exactly one of",
    ),
    "arg-rule-raises-and-reviewed": (
        _with(
            GET,
            args={
                "user": {
                    "path_param": "id",
                    "arg_rule": {"raises_sensitivity_to": "sensitive", "reviewed": "x"},
                }
            },
        ),
        "exactly one of",
    ),
    # Check 9
    "items-key-not-object-array": (_with(GET, items_key="profile"), "items_key profile"),
    "items-key-scalar-array": (
        {
            "operation": "getGroup",
            "summary": "Group",
            "args": {"group": {"path_param": "groupId"}},
            "items_key": "objectClass",
            "view": ["id"],
            "data_classes": ["org-config"],
        },
        "items_key objectClass",
    ),
    "pageable-without-paginate": (_with(GET_GROUPS, paginate="none"), "set paginate"),
    "paginate-on-single-resource": (_with(GET, paginate="link"), "single-resource"),
    "response-override-on-list": (
        _with(GET_GROUPS, response_override={"kind": "list", "reason": "x"}),
        "needs an object response",
    ),
    "list-override-with-items-key": (
        _with(JWKS, response_override={"kind": "list", "reason": "x"}),
        "response_override list needs an object response",
    ),
    "wrapped-override-on-object": (
        _with(GET, items_key="keys", response_override={"kind": "wrapped", "reason": "x"}),
        "response_override wrapped needs a list response",
    ),
    "wrapped-override-without-items-key": (
        _with(JWKS, items_key=None),
        "response_override wrapped needs items_key",
    ),
    "wrapped-override-view-outside-items": (
        _with(JWKS, view=["keys"]),
        "view path keys",
    ),
    # T1 D5 views
    "list-without-view": (_with(GET_GROUPS, view=None), "list commands need a view"),
    "view-path-not-in-schema": (_with(GET_GROUPS, view=["id", "nope"]), "view path nope"),
    "view-path-in-links": (
        _with(GET, view=["_links.self"]),
        "the only _links paths in a view are _links.<rel>.href",
    ),
    "view-path-nested-link-href": (
        _with(GET, view=["_links.self.hints.href"]),
        "the only _links paths in a view are _links.<rel>.href",
    ),
    "view-link-href-not-in-schema": (
        _with(GET, view=["_links.nope.href"]),
        "view path _links.nope.href is not in",
    ),
    "view-duplicate-path": (_with(GET_GROUPS, view=["id", "id"]), "duplicate paths"),
    # Model shape
    # Handler (composite) commands, design §5.6
    "operation-and-handler": (_with(GET, handler="x"), "exactly one of operation or handler"),
    "neither-operation-nor-handler": (_with(GET, operation=None), "exactly one of operation"),
    "handler-name-not-kebab": (_with(HANDLER, handler="okta_mcp.x"), "should match pattern"),
    "handler-without-uses": (_with(HANDLER, uses=None), "a handler command needs uses"),
    "uses-on-simple-command": (_with(GET, uses={"required": ["getUser"]}), "only for handler"),
    "uses-twice": (
        _with(HANDLER, uses={"required": ["getUser"], "optional": ["getUser"]}),
        "lists an operation twice",
    ),
    "uses-non-get": (
        _with(HANDLER, uses={"required": ["getUser", "assignUserToApplication"]}),
        "it is POST; only GET is allowed",
    ),
    "uses-unknown": (_with(HANDLER, uses={"required": ["nope"]}), "uses nope: unknown operation"),
    "uses-scopeless": (
        _with(HANDLER, uses={"required": ["getWellknownOrgMetadata"]}),
        "declares no oauth2 scopes",
    ),
    "handler-with-view": (_with(HANDLER, view=["id"]), "view: not for handler commands"),
    "handler-with-paginate": (_with(HANDLER, paginate="link"), "paginate"),
    "handler-resumable": (_with(HANDLER, resumable=False), "never resumable"),
    "handler-arg-with-target": (
        _with(HANDLER, args={"user": {"path_param": "id", "description": "x"}}),
        "take no path_param, query or resolve",
    ),
    "handler-arg-with-rule": (
        _with(HANDLER, args={"q": {"description": "x", "arg_rule": {"forbidden": True}}}),
        "takes only an attribute_expression arg_rule, and only with fields_of",
    ),
    "one-attribute-without-expression": (
        _with(
            HANDLER,
            args={
                "q": {"description": "x", "arg_rule": {"reviewed": "x" * 30, "one_attribute": True}}
            },
        ),
        "one_attribute needs attribute_expression",
    ),
    "one-attribute-on-a-simple-command": (
        _with(
            GET_GROUPS,
            args={
                "user": {"path_param": "id"},
                "after": {
                    "query": "after",
                    "arg_rule": {"attribute_expression": True, "one_attribute": True},
                },
            },
        ),
        "one_attribute is only for handler commands",
    ),
    "fields-of-on-a-simple-command": (
        _with(GET_GROUPS, fields_of="cmd"),
        "only for handler commands",
    ),
    "needs-fields-without-fields-of": (
        _with(HANDLER, needs_fields=["id"]),
        "needs_fields needs fields_of",
    ),
    "fields-of-unknown": (_with(HANDLER, fields_of="nope"), "fields_of nope is not a simple"),
    "fields-of-itself": (_with(HANDLER, fields_of="cmd"), "fields_of cmd is not a simple"),
    "handler-arg-without-description": (
        _with(HANDLER, args={"user": {"required": True}}),
        "need a description",
    ),
    "handler-array-arg": (
        _with(HANDLER, args={"ids": {"type": "array", "description": "x"}}),
        "strings, integers or booleans",
    ),
    "handler-hidden-arg": (
        _with(HANDLER, args={"x": {"allowed_values": [], "description": "x"}}),
        "no hidden args",
    ),
    "simple-arg-without-target": (
        _with(GET, args={"user": {}}),
        "set exactly one of path_param or query",
    ),
    "simple-arg-with-description": (
        _with(GET, args={"user": {"path_param": "id", "description": "x"}}),
        "only for handler commands",
    ),
    "misspelled-field": (_with(GET, arg_rules={}), "arg_rules: Extra inputs"),
    "arg-path-and-query": (
        _with(GET, args={"user": {"path_param": "id", "query": "id"}}),
        "exactly one of path_param or query",
    ),
    "resolve-on-query": (
        _with(
            GET_GROUPS,
            args={"user": {"path_param": "id"}, "a": {"query": "x", "resolve": "user_id"}},
        ),
        "resolve applies only to a path_param",
    ),
    "empty-path-param": (_with(GET, args={"user": {"path_param": ""}}), "path_param"),
    "bad-pattern": (_with(GET, args={"user": {"path_param": "id", "pattern": "("}}), "pattern"),
    # Python reads `]` first in a class as literal; the `$` → `\Z` translation doesn't.
    "pattern-breaks-ecma-translation": (
        _with(GET, args={"user": {"path_param": "id", "pattern": "^[]$]$"}}),
        r"invalid pattern: bad escape \Z",
    ),
    "empty-arg-rule": (
        _with(GET, args={"user": {"path_param": "id", "arg_rule": {}}}),
        "arg_rule must set",
    ),
    "camel-case-arg": (_with(GET, args={"userId": {"path_param": "id"}}), "snake_case"),
}


@pytest.mark.parametrize(("cmd", "message"), _FAILURES.values(), ids=_FAILURES.keys())
def test_failure_modes(spec: SpecIndex, cmd: dict[str, Any], message: str) -> None:
    with pytest.raises(RegistryError) as e:
        _build(spec, cmd=cmd)
    assert message in str(e.value)


def _users(rule: dict[str, Any], arg: str = "search") -> dict[str, Any]:
    """`listUsers` with one arg, named after its query param in lower case."""
    return {
        "operation": "listUsers",
        "summary": "Users",
        "args": {arg.lower(): {"query": arg, "arg_rule": rule}},
        "paginate": "link",
        "view": ["id"],
        "data_classes": ["pii"],
    }


@pytest.mark.parametrize("operation", ["listUsers", "listGroups", "listGroupUsers"])
def test_profile_search_cannot_be_reviewed(spec: SpecIndex, operation: str) -> None:
    cmd = _users({"reviewed": "narrows the list"})
    cmd["operation"] = operation
    if operation == "listGroupUsers":
        cmd["args"]["group"] = {"path_param": "groupId"}
    cmd["page_size"] = 200
    with pytest.raises(RegistryError) as e:
        _build(spec, list=cmd)
    assert e.value.errors == [
        f"users.yaml: list: arg search: search on {operation} matches any profile attribute, "
        "so it can't be reviewed; use attribute_expression"
    ]
    for rule in ({"forbidden": True}, {"attribute_expression": True}):
        cmd["args"]["search"]["arg_rule"] = rule
        _build(spec, list=cmd)


@pytest.mark.parametrize("arg", ["search", "sortBy"])
def test_profile_search_and_sort_cannot_be_gated_by_sensitivity(spec: SpecIndex, arg: str) -> None:
    with pytest.raises(RegistryError) as e:
        _build(spec, list=_users({"raises_sensitivity_to": "sensitive"}, arg))
    assert e.value.errors == [
        f"users.yaml: list: arg {arg.lower()}: {arg} on listUsers can name any profile "
        "attribute, so raises_sensitivity_to doesn't cover it; use attribute_expression"
    ]
    # A filter with a closed property set may still raise.
    _build(spec, list=_users({"raises_sensitivity_to": "sensitive"}, "filter"))


@pytest.mark.parametrize("arg", ["search", "filter", "sortBy"])
def test_attribute_expression_loads_on_expression_params(spec: SpecIndex, arg: str) -> None:
    cmd = _users({"attribute_expression": True}, arg)
    rule = _build(spec, list=cmd).domains["users"].commands["list"].entry
    rule = rule.args[arg.lower()].arg_rule
    assert rule is not None and rule.attribute_expression


def test_sort_by_needs_a_rule(spec: SpecIndex) -> None:
    cmd = _users({}, "sortBy")
    del cmd["args"]["sortby"]["arg_rule"]
    with pytest.raises(RegistryError, match="sortBy needs an arg_rule or allowed_values"):
        _build(spec, list=cmd)


def test_same_operation_differing_only_in_reviewed_reason_is_one_classification(
    spec: SpecIndex,
) -> None:
    a, b = _users({"reviewed": "matches name"}, "q"), _users({"reviewed": "matches the name"}, "q")
    with pytest.raises(RegistryError, match="share a classification"):
        _build(spec, list=a, find=b)
    # A different rule form is a different classification.
    _build(spec, list=a, find=_users({"raises_sensitivity_to": "sensitive"}, "q"))


def test_reviewed_filter_loads_and_satisfies_check_6(spec: SpecIndex) -> None:
    cmd = _users({"reviewed": "matches returned fields"}, "q")
    rule = _build(spec, list=cmd).domains["users"].commands["list"].entry.args["q"].arg_rule
    assert rule is not None
    assert (rule.reviewed, rule.raises_sensitivity_to, rule.forbidden) == (
        "matches returned fields",
        None,
        False,
    )


def test_same_operation_sensitivity_mismatch(spec: SpecIndex) -> None:
    with pytest.raises(RegistryError, match="differ in base sensitivity"):
        _build(spec, get=GET, factors=_with(GET, data_classes=["mfa-state"]))


def test_same_operation_same_classification_across_domains(spec: SpecIndex) -> None:
    other = {"domain": "people", "description": "People.", "commands": {"get": GET}}
    with pytest.raises(RegistryError, match="share a classification"):
        build_registry({"users.yaml": _doc(get=GET), "people.yaml": other}, spec)


def test_domain_must_match_file_name(spec: SpecIndex) -> None:
    with pytest.raises(RegistryError, match="must match the file name"):
        build_registry({"people.yaml": _doc(get=GET)}, spec)


def test_bad_command_name(spec: SpecIndex) -> None:
    with pytest.raises(RegistryError, match="kebab-case"):
        _build(spec, getGroups=GET)


def test_hidden_resolve_arg_gets_only_the_hidden_error(spec: SpecIndex) -> None:
    # `[]` hides an arg; on a resolve arg that is the error, not "no allowed_values".
    cmd = _with(
        GET_GROUPS, args={"user": {"path_param": "id", "resolve": "user_id", "allowed_values": []}}
    )
    with pytest.raises(RegistryError) as e:
        _build(spec, **{"get-groups": cmd})
    assert not any("takes no pattern" in err for err in e.value.errors)


def test_string_args_are_length_bounded(spec: SpecIndex) -> None:
    # R1: every string arg (and string array item) has a maxLength the caller can read in help.
    registry = load_registry(spec)
    for domain in registry.domains.values():
        for command in domain.commands.values():
            for name, s in command.schema["properties"].items():
                target = s["items"] if s.get("type") == "array" else s
                arg = command.entry.args[name]
                if arg.query and target.get("type") == "string" and "enum" not in target:
                    assert 0 < target["maxLength"] <= 4096, (command.name, name)


def test_closed_attribute_set_loads(spec: SpecIndex) -> None:
    attrs = ["status", "profile.login", "credentials.provider.type"]
    cmd = _users({"attribute_expression": True, "attributes": attrs})
    rule = _build(spec, list=cmd).domains["users"].commands["list"].entry.args["search"].arg_rule
    assert rule is not None and rule.attributes == tuple(attrs)


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ({"attribute_expression": True, "attributes": ["status", "nope"]}, "'nope'"),
        # A misspelt name under an object with declared children.
        ({"attribute_expression": True, "attributes": ["profile.lgin"]}, "'profile.lgin'"),
        # An object with declared children could match a redacted key inside it.
        ({"attribute_expression": True, "attributes": ["profile"]}, "'profile'"),
        ({"attribute_expression": True, "attributes": ["credentials"]}, "'credentials'"),
        ({"attribute_expression": True, "attributes": ["status", "a b"]}, "'a b'"),
        ({"attribute_expression": True, "attributes": ["status", "status"]}, "duplicates"),
        ({"attribute_expression": True, "attributes": []}, "at least 1"),
        ({"reviewed": "x", "attributes": ["status"]}, "needs attribute_expression"),
    ],
)
def test_closed_attribute_set_failures(spec: SpecIndex, rule: dict[str, Any], message: str) -> None:
    with pytest.raises(RegistryError, match=message):
        _build(spec, list=_users(rule, "q" if "reviewed" in rule else "search"))


def test_closed_attribute_sets_are_one_per_command(spec: SpecIndex) -> None:
    cmd = _users({"attribute_expression": True, "attributes": ["status"]})
    cmd["args"]["sortby"] = {"query": "sortBy", "arg_rule": {"attribute_expression": True}}
    with pytest.raises(RegistryError, match="needs the same closed set"):
        _build(spec, list=cmd)
    cmd["args"]["sortby"]["arg_rule"]["attributes"] = ["status", "profile.login"]
    with pytest.raises(RegistryError, match="needs the same closed set"):
        _build(spec, list=cmd)
    cmd["args"]["sortby"]["arg_rule"]["attributes"] = ["status"]
    _build(spec, list=cmd)
    # The same set in another order is the same set.
    cmd["args"]["search"]["arg_rule"]["attributes"] = ["status", "profile.login"]
    cmd["args"]["sortby"]["arg_rule"]["attributes"] = ["profile.login", "status"]
    _build(spec, list=cmd)


LOGS = {
    "operation": "listLogEvents",
    "summary": "Logs",
    "args": {},
    "paginate": "link",
    "view": ["uuid"],
    "data_classes": ["audit-log", "pii", "risk"],
}


def test_handler_command(spec: SpecIndex) -> None:
    cmd = (
        _build(spec, probe=HANDLER, get=GET, **{"get-groups": GET_GROUPS})
        .domains["users"]
        .commands["probe"]
    )
    assert cmd.operation is None and cmd.handler == "probe"
    assert set(cmd.uses) == {"getUser", "listUserGroups"}
    assert cmd.optional == {"listUserGroups"}
    # Only the required operations' scopes gate the command.
    assert cmd.scope_sets == (frozenset({"okta.users.read"}),)
    assert not cmd.is_list
    assert cmd.schema["required"] == ["user"]
    assert cmd.schema["properties"]["user"] == {"type": "string", "maxLength": 256}
    with pytest.raises(RuntimeError):
        cmd.op()


def test_handler_scope_sets_cover_every_required_operation(spec: SpecIndex) -> None:
    both = _with(
        HANDLER,
        uses={"required": ["getUser", "listLogEvents"]},
        data_classes=["pii", "audit-log", "risk"],
    )
    cmd = _build(spec, probe=both, get=GET, logs=LOGS).domains["users"].commands["probe"]
    assert cmd.scope_sets == (frozenset({"okta.users.read", "okta.logs.read"}),)


def test_handler_commands_are_left_out_of_the_shared_operation_check(spec: SpecIndex) -> None:
    # Same data classes as `get`, no arg rules: two simple commands so would be an error.
    _build(spec, get=GET, probe=HANDLER, **{"get-groups": GET_GROUPS})


def test_a_handler_s_classes_must_cover_what_its_uses_return(spec: SpecIndex) -> None:
    """Sensitivity is derived, never declared: a composite reading the System Log is sensitive
    because the command on that operation is, whatever classes its own entry lists."""
    reads_logs = _with(HANDLER, uses={"required": ["getUser"], "optional": ["listLogEvents"]})
    with pytest.raises(RegistryError, match=r"uses listLogEvents but lacks data classes "):
        _build(spec, probe=reads_logs, get=GET, logs=LOGS)
    covered = _with(reads_logs, data_classes=["pii", "audit-log", "risk"])
    cmd = _build(spec, probe=covered, get=GET, logs=LOGS).domains["users"].commands["probe"]
    assert cmd.sensitivity == "sensitive"


def test_a_handler_s_optional_uses_count_too(spec: SpecIndex) -> None:
    with pytest.raises(RegistryError, match=r"uses listUserGroups but lacks data classes"):
        _build(
            spec,
            probe=_with(HANDLER, data_classes=["pii"]),
            get=GET,
            **{"get-groups": _with(GET_GROUPS, data_classes=["pii", "mfa-state"])},
        )


OWNERS = {
    "operation": "listGroupOwners",
    "summary": "Owners of a group",
    "args": {
        "group": {"path_param": "groupId", "pattern": "^00g[A-Za-z0-9]{17}$"},
        "filter": {"query": "filter", "arg_rule": {"raises_sensitivity_to": "sensitive"}},
    },
    "paginate": "link",
    "view": ["id"],
    "data_classes": ["pii"],
}


def test_a_handler_on_an_operation_whose_args_raise_sensitivity_must_be_sensitive(
    spec: SpecIndex,
) -> None:
    uses = {"required": ["getUser"], "optional": ["listGroupOwners"]}
    with pytest.raises(
        RegistryError, match=r"where an argument raises sensitivity .*owners filter"
    ):
        _build(spec, probe=_with(HANDLER, uses=uses), get=GET, owners=OWNERS)
    # `mfa-state` makes the handler sensitive: then it loads.
    _build(
        spec,
        probe=_with(HANDLER, uses=uses, data_classes=["pii", "mfa-state"]),
        get=GET,
        owners=OWNERS,
    )


def test_a_handler_may_not_use_an_operation_nothing_classifies(spec: SpecIndex) -> None:
    with pytest.raises(RegistryError, match=r"uses listUserGroups, which no simple command"):
        _build(spec, probe=HANDLER, get=GET)


def test_the_shipped_composites_cover_their_uses(spec: SpecIndex) -> None:
    registry = load_registry(spec)
    login_failures = registry.domains["diagnostics"].commands["login-failures"]
    assert login_failures.sensitivity == "sensitive"


def test_narrowing_pairs_are_the_ones_the_registry_uses_without_a_rule(spec: SpecIndex) -> None:
    """`_NARROWING` is a reviewed list: nothing in it that widens, and nothing unused (an
    entry no command needs is an exemption waiting for a param nobody looked at)."""
    narrowing = loader._NARROWING  # pyright: ignore[reportPrivateUsage]
    widening = {
        "filter",
        "search",
        "q",
        "expand",
        "discloseIdentifiers",
        "sortBy",
        "after",
        "limit",
    }
    assert not {param for _, param in narrowing} & widening
    unruled = {
        (command.op().operation_id, arg.query)
        for domain in load_registry(spec).domains.values()
        for command in domain.commands.values()
        for arg in command.entry.args.values()
        if arg.query is not None and arg.arg_rule is None and arg.allowed_values is None
    }
    assert unruled == narrowing


def test_a_narrowing_param_is_exempt_only_on_its_own_operation(spec: SpecIndex) -> None:
    """`status` needs no rule on the operations it was reviewed on, and one everywhere else."""
    narrowing = loader._NARROWING  # pyright: ignore[reportPrivateUsage]
    assert ("listGroupPushMappings", "status") in narrowing
    assert ("listApplicationsBySearch", "status") not in narrowing
    cmd = {
        "operation": "listApplicationsBySearch",
        "summary": "Search apps",
        "args": {"status": {"query": "status"}},
        "paginate": "link",
        "view": ["id"],
        "data_classes": ["org-config"],
    }
    with pytest.raises(RegistryError, match="status needs an arg_rule or allowed_values"):
        _build(spec, list=cmd)


def test_reviewed_is_the_form_for_an_arg_of_a_sensitive_command(spec: SpecIndex) -> None:
    """Sensitivity has two levels: every role allowed a sensitive command may pass its args,
    so the rule says that (`reviewed`) instead of a raise that changes nothing."""
    cmd = {
        "operation": "listAuthenticatorEnrollments",
        "summary": "Enrollments",
        "args": {
            "user": {"path_param": "userId"},
            "disclose": {"query": "discloseIdentifiers", "arg_rule": {"reviewed": "x"}},
        },
        "response_override": {"kind": "list", "reason": "V8"},
        "view": ["id"],
        "data_classes": ["mfa-state", "pii"],
    }
    registry = _build(spec, enrollments=cmd)
    assert registry.domains["users"].commands["enrollments"].sensitivity == "sensitive"


def test_redact_is_checked_against_the_response(spec: SpecIndex) -> None:
    build = _build(spec, get=_with(GET, redact=["profile", "credentials.provider"]))
    assert build.domains["users"].commands["get"].entry.redact == (
        "profile",
        "credentials.provider",
    )
    # Any of these would load and hide nothing, or not what it says.
    for path in ("profiles", "profile.logn", "Profile"):
        with pytest.raises(RegistryError, match=r"redact path .* is not in the getUser"):
            _build(spec, get=_with(GET, redact=[path]))
    with pytest.raises(RegistryError, match="redact: not for handler commands"):
        _build(spec, get=GET, probe=_with(HANDLER, redact=["profile"]))


def test_redact_holds_for_every_use_of_the_operation(spec: SpecIndex) -> None:
    hidden = _with(GET, redact=["profile"])
    with pytest.raises(RegistryError, match=r"getUser: .* redact different paths"):
        _build(spec, get=hidden, other=_with(GET, data_classes=["session"]))
    with pytest.raises(RegistryError, match="uses getUser, which users get redacts"):
        _build(spec, get=hidden, probe=HANDLER, **{"get-groups": GET_GROUPS})
    searched = _with(GET_GROUPS, redact=["profile"], operation="listUsers", args={
        "search": {"query": "search", "arg_rule": {"attribute_expression": True}}})  # fmt: skip
    with pytest.raises(RegistryError, match="redact: not on a command that takes"):
        _build(spec, list=searched)


SIMPLE_ONLY: dict[str, Any] = {
    "one_of_required": ["a", "b"],
    "paginate": "link",
    "page_size": 5,
    "items_key": "x",
    "view": ["id"],
    "redact": ["profile"],
    "unpaged_args": ["q"],
    "caveat": "x",
    "hint_500": "x",
    "same_data_as": {"command": "get"},
    "okta_scopes_override": {"scopes": ["okta.users.read"], "reason": "x"},
    "response_override": {"kind": "list", "reason": "x"},
}
HANDLER_FIELDS = {
    "handler", "uses", "summary", "args", "data_classes", "fields_of", "needs_fields",
}  # fmt: skip


@pytest.mark.parametrize(
    "name", sorted(CommandEntry.model_fields.keys() - HANDLER_FIELDS - {"operation", "resumable"})
)
def test_a_handler_command_takes_only_the_handler_fields(name: str) -> None:
    """A field added for simple commands fails here until it is in one of the lists above."""
    with pytest.raises(ValidationError, match=f"{name}: not for handler commands"):
        CommandEntry.model_validate(_with(HANDLER, **{name: SIMPLE_ONLY[name]}))


def test_a_handler_command_may_spell_out_a_default() -> None:
    CommandEntry.model_validate(_with(HANDLER, paginate="none", redact=[], view=None))


def test_caveat_is_for_simple_lists(spec: SpecIndex) -> None:
    with pytest.raises(RegistryError, match="caveat set on a single-resource command"):
        _build(spec, get=_with(GET, caveat="May be cut"))
    with pytest.raises(RegistryError, match="caveat: not for handler commands"):
        _build(spec, get=GET, probe=_with(HANDLER, caveat="May be cut"))


def test_hint_500_is_for_simple_single_resources(spec: SpecIndex) -> None:
    build = _build(spec, get=_with(GET, hint_500="Check the ID."))
    assert build.domains["users"].commands["get"].entry.hint_500 == "Check the ID."
    with pytest.raises(RegistryError, match="hint_500: not for handler commands"):
        _build(spec, get=GET, probe=_with(HANDLER, hint_500="Check the ID."))
    with pytest.raises(RegistryError, match="hint_500 set on a list command"):
        _build(spec, get=GET, **{"get-groups": _with(GET_GROUPS, hint_500="Check the ID.")})


SAME = _with(GET_GROUPS, same_data_as={"command": "get"})


@pytest.mark.parametrize(
    ("commands", "message"),
    [
        ({"probe": _with(HANDLER, same_data_as={"command": "get"})}, "not for handler commands"),
        ({"same": _with(SAME, same_data_as={"command": "nope"})}, "nope is not a simple command"),
        ({"same": _with(SAME, same_data_as={"command": "same"})}, "same is not a simple command"),
        (
            {"probe": HANDLER, "same": _with(SAME, same_data_as={"command": "probe"})},
            "not a simple",
        ),
        ({"same": _with(SAME, data_classes=["org-config"])}, "lacks data classes ['pii'] of get"),
        (
            {"same": _with(SAME, same_data_as={"command": "get", "under": "user"})},
            "user.id is not in the listUserGroups response schema",
        ),
        (
            {"same": _with(SAME, same_data_as={"command": "get", "own": ["nope"]})},
            "nope is not in the listUserGroups response schema",
        ),
        # What the other redacts is redacted here too.
        (
            {"get": _with(GET, redact=["profile"]), "same": SAME},
            "doesn't redact ['profile'], as get does",
        ),
        # `own` is shown whatever the limit, so it may not name what the limit is for.
        (
            {"same": _with(SAME, same_data_as={"command": "get", "own": ["id"]})},
            "own id is a field of get's items",
        ),
        (
            {"same": _with(SAME, same_data_as={"command": "get", "own": ["profile"]})},
            "own profile is a field of get's items",
        ),
        (
            {
                "same": _with(
                    SAME, same_data_as={"command": "get", "under": "profile", "own": ["profile"]}
                )
            },
            "own profile is a field of get's items",
        ),
    ],
)
def test_same_data_as_is_checked(
    spec: SpecIndex, commands: dict[str, dict[str, Any]], message: str
) -> None:
    _build(spec, get=GET, same=SAME)
    with pytest.raises(RegistryError) as e:
        _build(spec, **{"get": GET, **commands})
    assert message in str(e.value)


def test_a_composite_isn_t_over_a_command_with_same_data_as(spec: SpecIndex) -> None:
    probe = _with(HANDLER, fields_of="same", uses={"required": ["listUserGroups"]})
    with pytest.raises(RegistryError, match="fields_of same, which has a same_data_as"):
        _build(spec, get=GET, same=SAME, probe=probe)


COUNT: dict[str, Any] = {
    "handler": "probe",
    "fields_of": "list",
    "summary": "Count",
    "args": {
        "by": {
            "description": "x",
            "allowed_values": ["eventType"],
            "arg_rule": {"attribute_expression": True, "one_attribute": True},
        },
        "filter": {
            "description": "x",
            "arg_rule": {"attribute_expression": True, "attributes": ["eventType"]},
        },
    },
    "uses": {"required": ["listLogEvents"]},
    "data_classes": ["audit-log", "pii", "risk"],
}
ONE = {"attribute_expression": True, "one_attribute": True}


def _logs_with(command: dict[str, Any]) -> dict[str, Any]:
    listed = {
        "operation": "listLogEvents",
        "summary": "Events",
        "args": {
            "filter": {
                "query": "filter",
                "arg_rule": {"attribute_expression": True, "attributes": ["eventType", "uuid"]},
            }
        },
        "paginate": "link",
        "view": ["uuid"],
        "data_classes": ["audit-log", "pii", "risk"],
    }
    commands = {"list": listed, "count": command}
    return {"logs.yaml": {"domain": "logs", "description": "Logs.", "commands": commands}}


def test_fields_of_resolves_to_the_operation(spec: SpecIndex) -> None:
    count = build_registry(_logs_with(COUNT), spec).domains["logs"].commands["count"]
    assert count.fields_op == "listLogEvents"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"uses": {"required": ["getUser"]}}, "fields_of list is not a simple command"),
        ({"needs_fields": ["nope"]}, "needs_fields: 'nope' is not a field"),
        ({"needs_fields": ["actor"]}, "needs_fields: 'actor' is not a field"),
        (
            {"args": {"by": {"description": "x", "arg_rule": ONE}}},
            "one_attribute needs allowed_values",
        ),
        # Never wider than what the simple command's own expression may name.
        (
            {"args": {"by": {"description": "x", "allowed_values": ["severity"], "arg_rule": ONE}}},
            "'severity' is not a field list takes",
        ),
        (
            {"args": {"f": {"description": "x", "arg_rule": {"attribute_expression": True}}}},
            "needs list's closed attributes",
        ),
    ],
)
def test_a_composite_opens_nothing_its_simple_command_keeps_closed(
    spec: SpecIndex, changes: dict[str, Any], message: str
) -> None:
    with pytest.raises(RegistryError) as e:
        build_registry(_logs_with({**copy.deepcopy(COUNT), **changes}), spec)
    assert message in str(e.value)
