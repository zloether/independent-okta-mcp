"""The customization registry (plan step 5.10): brands, pages, templates and domains."""

import json
from typing import Any

import pytest

from okta_mcp.auth.principal import Principal
from okta_mcp.exec.output import REDACTED, load_scrub, render
from okta_mcp.exec.params import build_request
from okta_mcp.policy.engine import Engine, Verdict
from okta_mcp.policy.loader import build_policy
from okta_mcp.registry.loader import Command, Registry
from okta_mcp.registry.schema import InvalidArguments, validate_args

ORG = "https://example.okta.com"
G1 = "00g1secanalyst000000"
WHO = Principal(uid="00u1example000000000", sub="user@example.com", groups=frozenset({G1}))
BRANDS, TEMPLATES = "okta.brands.read", "okta.templates.read"
DOMAINS, EMAIL_DOMAINS = "okta.domains.read", "okta.emailDomains.read"

COMMANDS = {
    "list-brands": ("listBrands", BRANDS),
    "get-brand": ("getBrand", BRANDS),
    "list-themes": ("listBrandThemes", BRANDS),
    "get-theme": ("getBrandTheme", BRANDS),
    "get-sign-in-page": ("getCustomizedSignInPage", BRANDS),
    "get-error-page": ("getCustomizedErrorPage", BRANDS),
    "get-sign-out-page": ("getSignOutPageSettings", BRANDS),
    "list-widget-versions": ("listAllSignInWidgetVersions", BRANDS),
    "get-well-known": ("getBrandWellKnownURI", BRANDS),
    "list-email-templates": ("listEmailTemplates", TEMPLATES),
    "get-email-settings": ("getEmailSettings", TEMPLATES),
    "list-custom-emails": ("listEmailCustomizations", TEMPLATES),
    "get-custom-email": ("getEmailCustomization", TEMPLATES),
    "list-sms-templates": ("listSmsTemplates", TEMPLATES),
    "get-sms-template": ("getSmsTemplate", TEMPLATES),
    "list-domains": ("listCustomDomains", DOMAINS),
    "get-domain": ("getCustomDomain", DOMAINS),
    "list-email-domains": ("listEmailDomains", EMAIL_DOMAINS),
    "get-email-domain": ("getEmailDomain", EMAIL_DOMAINS),
}


@pytest.fixture
def commands(registry: Registry) -> dict[str, Command]:
    return dict(registry.domains["customization"].commands)


def test_commands_scopes_and_sensitivity(commands: dict[str, Command]) -> None:
    got = {n: (c.op().operation_id, c.scope_sets) for n, c in commands.items()}
    assert got == {n: (op, (frozenset({scope}),)) for n, (op, scope) in COMMANDS.items()}
    for name, cmd in commands.items():
        assert cmd.entry.data_classes == ("org-config",), name
        assert cmd.sensitivity == "normal", name


def test_every_path_param_is_constrained(commands: dict[str, Command]) -> None:
    for cmd in commands.values():
        path_args = {n for n, a in cmd.entry.args.items() if a.path_param is not None}
        good = dict.fromkeys(path_args, "abc1")
        if "file" in path_args:
            good["file"] = "webauthn"
        validate_args(cmd, good)
        for arg in path_args:
            for bad in ("../users", "a/b", "a%2Fb", "", "a?x=1", "a\n"):
                with pytest.raises(InvalidArguments):
                    validate_args(cmd, good | {arg: bad})
        if "file" in path_args:
            with pytest.raises(InvalidArguments):
                validate_args(cmd, good | {"file": "okta-organization"})


@pytest.mark.parametrize(
    ("name", "args"),
    [
        # Each embeds what another command returns, which a policy may refuse.
        ("list-brands", {"expand": ["domains"]}),
        ("get-brand", {"brand": "b1", "expand": ["emailDomain"]}),
        ("list-email-domains", {"expand": ["brands"]}),
        ("list-email-templates", {"brand": "b1", "expand": ["settings"]}),
    ],
)
def test_expand_cannot_read_around_a_policy(
    commands: dict[str, Command], name: str, args: dict[str, Any]
) -> None:
    with pytest.raises(InvalidArguments):
        validate_args(commands[name], args)


def test_a_wildcard_grants_them_and_a_deny_holds(registry: Registry) -> None:
    role = {
        "groups": [G1],
        "allow": {"customization": ["*"]},
        "deny": {"customization": ["get-domain"]},
    }
    policy = build_policy({"version": 1, "roles": {"r": role}}, registry)
    scopes = frozenset({BRANDS, TEMPLATES, DOMAINS, EMAIL_DOMAINS})
    engine = Engine(policy, registry, scopes)
    assert engine.check(WHO, "customization", "list-domains", {}) is Verdict.ALLOWED
    denied = engine.check(WHO, "customization", "get-domain", {"domain": "d1"})
    assert denied is Verdict.FORBIDDEN


def test_requests(commands: dict[str, Command]) -> None:
    def url(name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        got, params = build_request(commands[name], args, ORG)
        return got.removeprefix(ORG), dict(params)

    page = "/api/v1/brands/b1/pages"
    assert url("get-sign-in-page", {"brand": "b1"}) == (f"{page}/sign-in/customized", {})
    assert url("get-well-known", {"brand": "b1", "file": "assetlinks.json"}) == (
        "/api/v1/brands/b1/well-known-uris/assetlinks.json/customized",
        {},
    )
    assert url("list-email-templates", {"brand": "b1", "expand": ["customizationCount"]}) == (
        "/api/v1/brands/b1/templates/email",
        {"expand": "customizationCount", "limit": "200"},
    )
    assert url("get-custom-email", {"brand": "b1", "template": "UserActivation", "id": "c1"}) == (
        "/api/v1/brands/b1/templates/email/UserActivation/customizations/c1",
        {},
    )


@pytest.mark.parametrize("name", ["get-sign-in-page", "get-error-page"])
def test_a_page_leaves_out_its_html_by_default(commands: dict[str, Command], name: str) -> None:
    view = commands[name].entry.view
    assert view is not None
    assert "pageContent" not in view
    body = {"pageContent": "<html>", "contentSecurityPolicySetting": {"mode": "enforced"}}
    assert "<html>" not in json.dumps(render(body, load_scrub(), links=False, cols=view))


def test_the_default_view_and_caveat_say_what_is_missing(commands: dict[str, Command]) -> None:
    view = commands["get-sign-in-page"].entry.view
    assert view is not None
    # All of the widget's settings but the unbounded two, which are asked for by name: a result
    # over the limit is refused, not cut.
    fields = commands["get-sign-in-page"].op().response.fields
    settings = {f for f in fields if f.startswith("widgetConfiguration.") and f.count(".") == 1}
    left_out = {"widgetConfiguration.i18n", "widgetConfiguration.theme"}
    assert {v for v in view if v.startswith("widgetConfiguration")} == settings - left_out
    assert "widgetCustomizations" in view
    assert "verif" in (commands["list-domains"].entry.caveat or "")


def test_a_token_pasted_in_a_template_link_is_redacted() -> None:
    """With what follows it, up to a space (the guide says so): design §9.2 over-redacts."""
    body = {"body": '<a href="https://app.example.com/start?token=s3cr3t">Start</a> now'}
    shown = render(body, load_scrub(), links=False, cols=None)
    assert shown == {"body": f'<a href="https://app.example.com/start?token={REDACTED} now'}
