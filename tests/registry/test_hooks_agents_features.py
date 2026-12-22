"""The coverage-gap registries (plan step 5.8): hooks, agent-pools, and what `security`,
`org-settings`, `apps`, `policies` and `logs` gained with them."""

import copy
import json
from typing import Any

import pytest

from okta_mcp.auth.principal import Principal
from okta_mcp.exec.output import REDACTED, load_scrub, pick, render
from okta_mcp.exec.params import build_request
from okta_mcp.policy.engine import Engine, Verdict
from okta_mcp.policy.loader import build_policy
from okta_mcp.registry.loader import Command, Registry
from okta_mcp.registry.schema import InvalidArguments, validate_args

ORG = "https://example.okta.com"
G1 = "00g1secanalyst000000"
WHO = Principal(uid="00u1example000000000", sub="user@example.com", groups=frozenset({G1}))
RULES = load_scrub()
SECRET = "s3cr3t-value"  # noqa: S105

HOOKS = {
    "list-event-hooks": ("listEventHooks", "okta.eventHooks.read"),
    "get-event-hook": ("getEventHook", "okta.eventHooks.read"),
    "list-inline-hooks": ("listInlineHooks", "okta.inlineHooks.read"),
    "get-inline-hook": ("getInlineHook", "okta.inlineHooks.read"),
    "list-keys": ("listHookKeys", "okta.inlineHooks.read"),
    "get-key": ("getHookKey", "okta.inlineHooks.read"),
    "get-public-key": ("getPublicKey", "okta.inlineHooks.read"),
}
AGENTS = {
    "list": ("listAgentPools", "okta.agentPools.read"),
    "list-updates": ("listAgentPoolsUpdates", "okta.agentPools.read"),
    "get-update": ("getAgentPoolsUpdateInstance", "okta.agentPools.read"),
    "get-update-settings": ("getAgentPoolsUpdateSettings", "okta.agentPools.read"),
}
ADDED = {
    ("security", "get-breached-credential-config"): "okta.breachedCredentialProtection.read",
    ("security", "list-trusted-origins"): "okta.trustedOrigins.read",
    ("security", "get-trusted-origin"): "okta.trustedOrigins.read",
    ("org-settings", "list-features"): "okta.features.read",
    ("org-settings", "get-feature"): "okta.features.read",
    ("org-settings", "list-feature-dependencies"): "okta.features.read",
    ("org-settings", "list-feature-dependents"): "okta.features.read",
    ("policies", "list-history"): "okta.policies.read",
    ("policies", "get-history"): "okta.policies.read",
    ("policies", "get-history-rules"): "okta.policies.read",
    ("policies", "list-branches"): "okta.policies.read",
    ("policies", "get-branch"): "okta.policies.read",
    ("policies", "get-branch-rules"): "okta.policies.read",
    ("policies", "get-branch-rule"): "okta.policies.read",
    ("apps", "list-integrations"): "okta.oauthIntegrations.read",
    ("apps", "get-integration"): "okta.oauthIntegrations.read",
    ("logs", "list-streams"): "okta.logStreams.read",
    ("logs", "get-stream"): "okta.logStreams.read",
}
SENSITIVE = {
    *(("hooks", n) for n in HOOKS),
    ("apps", "list-integrations"),
    ("apps", "get-integration"),
    ("logs", "list-streams"),
    ("logs", "get-stream"),
}


def _new(registry: Registry) -> dict[tuple[str, str], Command]:
    keys = [("hooks", n) for n in HOOKS] + [("agent-pools", n) for n in AGENTS] + list(ADDED)
    return {(d, n): registry.domains[d].commands[n] for d, n in keys}


def test_commands_and_scopes(registry: Registry) -> None:
    for domain, want in (("hooks", HOOKS), ("agent-pools", AGENTS)):
        got = {
            n: (c.op().operation_id, *(s for ss in c.scope_sets for s in ss))
            for n, c in registry.domains[domain].commands.items()
        }
        assert got == want
    for (domain, name), scope in ADDED.items():
        assert registry.domains[domain].commands[name].scope_sets == (frozenset({scope}),), name


def test_sensitivity(registry: Registry) -> None:
    got = {k for k, c in _new(registry).items() if c.sensitivity == "sensitive"}
    assert got == SENSITIVE
    for key, cmd in _new(registry).items():
        if key not in SENSITIVE:
            assert cmd.entry.data_classes == ("org-config",), key


def test_excluded_operations_are_not_served(registry: Registry) -> None:
    ops = {
        o
        for d in registry.domains.values()
        for c in d.commands.values()
        for o in ([c.operation.operation_id] if c.operation else list(c.uses))
    }
    assert not ops & {
        "listApiServiceIntegrationInstanceSecrets",
        "previewPolicyBranchPromotion",
    }


def test_every_path_param_is_constrained(registry: Registry) -> None:
    for key, cmd in _new(registry).items():
        path_args = {n for n, a in cmd.entry.args.items() if a.path_param is not None}
        for name in path_args:
            assert cmd.entry.args[name].pattern, key
            good = dict.fromkeys(path_args, "abc1")
            validate_args(cmd, good)
            for bad in ("../users", "a/b", "a%2Fb", "", "a?x=1", "a\n"):
                with pytest.raises(InvalidArguments):
                    validate_args(cmd, good | {name: bad})


@pytest.mark.parametrize(
    ("domain", "name", "args", "sibling"),
    [
        ("hooks", "get-key", {"key": "public"}, "/api/v1/hook-keys/public/{keyId}"),
        ("agent-pools", "get-update", {"pool": "abc1", "update": "settings"}, "/updates/settings"),
    ],
)
def test_an_id_cannot_name_a_sibling_endpoint(
    registry: Registry, domain: str, name: str, args: dict[str, str], sibling: str
) -> None:
    with pytest.raises(InvalidArguments):
        validate_args(registry.domains[domain].commands[name], args)
        build_request(registry.domains[domain].commands[name], args, ORG)


# --- secrets in hooks -----------------------------------------------------------------------


def _hook(uri: str, **config: Any) -> dict[str, Any]:
    return {
        "id": "who8vt36qfNpCGz9H1e6",
        "name": "hook",
        "status": "ACTIVE",
        "channel": {
            "type": "HTTP",
            "config": {
                "uri": uri,
                "method": "POST",
                "headers": [{"key": "X-Api-Key", "value": SECRET}],
                "authScheme": {"type": "HEADER", "key": "authorization", "value": SECRET},
                **config,
            },
        },
    }


HIDDEN = f"https://hooks.example.com/{REDACTED}"
URIS = [
    (f"https://hooks.example.com/services/T0/{SECRET}", HIDDEN),
    (f"https://hooks.example.com?sig={SECRET}", HIDDEN),
    (f"https://hooks.example.com/#{SECRET}", HIDDEN),
    (f"https://user:{SECRET}@hooks.example.com", HIDDEN),
    (f"https://{SECRET}@hooks.example.com/", HIDDEN),
    (f"https://hooks.example.com:8443/{SECRET}", f"https://hooks.example.com:8443/{REDACTED}"),
    (f"https://hooks.example.com/a\n{SECRET}", HIDDEN),
    # Not plainly a URL: nothing says where its host ends.
    (f"https://hooks.example.com\\{SECRET}", REDACTED),
    (f"https://a@b@{SECRET}", REDACTED),
    (f"https://hooks.example.com:{SECRET}", REDACTED),
    (f" https://hooks.example.com/{SECRET}", REDACTED),
    (f"//{SECRET}", REDACTED),
    (SECRET, REDACTED),
    ("https://hooks.example.com", "https://hooks.example.com"),
    ("https://hooks.example.com/", "https://hooks.example.com/"),
    ("HTTPS://[2001:db8::1]:443", "HTTPS://[2001:db8::1]:443"),
    ("", ""),
]


@pytest.mark.parametrize(("uri", "want"), URIS)
def test_a_hook_url_is_cut_to_its_host(uri: str, want: str) -> None:
    item = _hook(uri, tokenUrl=uri, clientSecret=SECRET, client_secret=SECRET)
    shown = render(item, RULES, links=True, cols=None)
    assert SECRET not in json.dumps(shown)
    assert pick(shown, "channel.config.uri") == want
    assert pick(shown, "channel.config.tokenUrl") == want
    # What identifies the hook's authentication stays.
    assert pick(shown, "channel.config.headers.key") == ["X-Api-Key"]
    assert pick(shown, "channel.config.authScheme.key") == "authorization"
    row = render(item, RULES, links=False, cols=("channel.config.uri", "channel.config.headers"))
    assert SECRET not in json.dumps(row)


@pytest.mark.parametrize("uri", [[SECRET], {"href": SECRET}, 7])
def test_a_hook_url_of_another_type_is_redacted(uri: Any) -> None:
    shown = render(_hook("https://hooks.example.com") | {"channel": {"config": {"uri": uri}}},
                   RULES, links=False, cols=None)  # fmt: skip
    assert pick(shown, "channel.config.uri") == REDACTED


# --- API service integrations, log streams --------------------------------------------------


@pytest.mark.parametrize("name", ["list-integrations", "get-integration"])
def test_integration_properties_are_withheld(registry: Registry, name: str) -> None:
    cmd = registry.domains["apps"].commands[name]
    rules = RULES.adding(cmd.entry.redact)
    item = {
        "id": "000lr2rLjZ6NsGn1P0g3",
        "Properties": {"tenant": {"name": "tenant", "value": SECRET}},
        "grantedScopes": ["okta.logs.read"],
    }
    shown = render(item, rules, links=True, cols=None)
    assert shown == {**item, "Properties": REDACTED}
    # Only here: a schema's `properties` is what other commands are read for.
    assert render({"properties": {"a": 1}}, RULES, links=False, cols=None) == {
        "properties": {"a": 1}
    }


def test_log_stream_token_is_redacted() -> None:
    item = {
        "id": "0oa1orzg0CHSgPcjZ0g4",
        "type": "splunk_cloud_logstreaming",
        "settings": {"edition": "aws", "host": "acme.splunkcloud.example.com", "token": SECRET},
    }
    shown = render(copy.deepcopy(item), RULES, links=True, cols=None)
    assert shown["settings"] == {**item["settings"], "token": REDACTED}  # pyright: ignore[reportGeneralTypeIssues]


def _engine(registry: Registry, role: dict[str, Any]) -> Engine:
    policy = build_policy({"version": 1, "roles": {"r": {"groups": [G1], **role}}}, registry)
    scopes = frozenset(
        s
        for d in registry.domains.values()
        for c in d.commands.values()
        for ss in c.scope_sets
        for s in ss
    )
    return Engine(policy, registry, scopes)


def test_log_stream_filter_takes_only_status_and_type(registry: Registry) -> None:
    e = _engine(registry, {"allow": {"logs": ["list-streams"]}, "search_attributes": ["*"]})

    def check(expression: str) -> Verdict:
        return e.check(WHO, "logs", "list-streams", {"filter": expression})

    assert check('status eq "ACTIVE"') is Verdict.ALLOWED
    assert check('type eq "aws_eventbridge" and status eq "ACTIVE"') is Verdict.ALLOWED
    for refused in ("name", "settings.token", "settings.host", "id"):
        assert check(f'{refused} eq "x"') is Verdict.FORBIDDEN, refused
    bare = _engine(registry, {"allow": {"logs": ["list-streams"]}})
    assert bare.check(WHO, "logs", "list-streams", {}) is Verdict.ALLOWED
    assert bare.check(WHO, "logs", "list-streams", {"filter": 'type eq "x"'}) is Verdict.FORBIDDEN


def test_wildcards_reach_only_the_normal_ones(registry: Registry) -> None:
    e = _engine(registry, {"allow": {"*": ["*"]}})
    for (domain, name), cmd in _new(registry).items():
        args = {n: "abc1" for n, a in cmd.entry.args.items() if a.path_param is not None}
        want = Verdict.FORBIDDEN if (domain, name) in SENSITIVE else Verdict.ALLOWED
        assert e.check(WHO, domain, name, args) is want, (domain, name)


# --- requests -------------------------------------------------------------------------------


def test_requests(registry: Registry) -> None:
    def url(domain: str, name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        got, params = build_request(registry.domains[domain].commands[name], args, ORG)
        return got.removeprefix(ORG), dict(params)

    assert url("policies", "get-branch-rule", {"policy": "p1", "branch": "b1", "rule": "r1"}) == (
        "/api/v1/policies/p1/branches/b1/rules/r1",
        {},
    )
    assert url("policies", "get-history-rules", {"policy": "p1", "branch": "b1"}) == (
        "/api/v1/policies/p1/history/b1/rules",
        {},
    )
    assert url("agent-pools", "list", {"type": "AD", "limit_per_type": 50}) == (
        "/api/v1/agentPools",
        {"poolType": "AD", "limitPerPoolType": "50"},
    )
    assert url("apps", "list-integrations", {"q": "my"}) == (
        "/integrations/api/v1/api-services",
        {"q": "my", "limit": "200"},
    )
    assert url("hooks", "get-public-key", {"key_id": "a-b_1"}) == (
        "/api/v1/hook-keys/public/a-b_1",
        {},
    )
