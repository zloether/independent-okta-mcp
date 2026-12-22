import json
import re
from pathlib import Path
from typing import Any

import pytest

from okta_mcp.exec.output import (
    REDACTED,
    ScrubError,
    ScrubRules,
    columns,
    load_scrub,
    pick,
    prune,
    render,
    scrub,
    strip_links,
)
from okta_mcp.registry.schema import InvalidArguments

RULES = load_scrub()
SECRET = "s3cr3t-value"  # noqa: S105
# Each shipped entry alone, so an entry another one also covers (`client_secret` covers both
# `…client_secret` chains) is still tested on its own.
ENTRIES = (
    [pytest.param(ScrubRules((p,)), ".".join(p), id=".".join(p)) for p in RULES.paths]
    + [
        pytest.param(ScrubRules((), (p,)), ".".join(p), id="strings:" + ".".join(p))
        for p in RULES.strings
    ]
    + [
        pytest.param(ScrubRules((), (), (p,)), ".".join(p), id="urls:" + ".".join(p))
        for p in RULES.urls
    ]
)


def nest(path: str, value: Any) -> dict[str, Any]:
    out: Any = value
    for key in reversed(path.split(".")):
        out = {key: out}
    return out


def assert_no_secret(item: Any, rules: ScrubRules) -> None:
    for cols in (None, ("_embedded",), tuple(item)):
        for links in (False, True):
            assert SECRET not in json.dumps(render(item, rules, links=links, cols=cols))


@pytest.mark.parametrize(("rules", "path"), ENTRIES)
def test_every_scrub_entry_is_redacted_at_root(rules: ScrubRules, path: str) -> None:
    item = {"id": "0oa1", **nest(path, SECRET)}
    out = render(item, rules, links=False, cols=None)
    assert pick(out, path) == REDACTED
    assert out["id"] == "0oa1"
    assert_no_secret(item, rules)


@pytest.mark.parametrize(("rules", "path"), ENTRIES)
def test_every_scrub_entry_is_redacted_nested_in_embedded_arrays(
    rules: ScrubRules, path: str
) -> None:
    item = {"_embedded": {"apps": [{"id": "0oa1"}, nest(path, SECRET)]}}
    assert_no_secret(item, rules)


@pytest.mark.parametrize(("rules", "path"), ENTRIES)
def test_every_scrub_entry_matches_case_insensitively(rules: ScrubRules, path: str) -> None:
    assert_no_secret(nest(path.upper(), SECRET), rules)


@pytest.mark.parametrize("path", [".".join(p) for p in RULES.paths])
def test_scrub_paths_replace_object_and_array_values(path: str) -> None:
    for value in ({"a": SECRET}, [SECRET], None):
        out = scrub(nest(path, value), RULES)
        assert pick(out, path) == REDACTED


@pytest.mark.parametrize("path", [".".join(p) for p in RULES.strings])
def test_scrub_strings_keep_non_string_values(path: str) -> None:
    for value in ({"rotation_type": "ROTATE"}, [1], None, 30, True):
        assert scrub(nest(path, value), ScrubRules((), RULES.strings)) == nest(path, value)


def test_strings_rule_still_scrubs_inside_a_kept_object() -> None:
    rules = ScrubRules((("secret",),), (("password",),))
    item = {"settings": {"password": {"secret": SECRET, "minLength": 8}}}
    assert scrub(item, rules) == {"settings": {"password": {"secret": REDACTED, "minLength": 8}}}


def test_chained_paths_match_alone() -> None:
    rules = ScrubRules((("a", "b", "c"),))
    assert scrub({"x": {"a": {"b": {"c": SECRET, "d": 1}}}}, rules) == {
        "x": {"a": {"b": {"c": REDACTED, "d": 1}}}
    }
    assert scrub({"a": {"a": {"b": {"c": SECRET}}}}, rules) == {"a": {"a": {"b": {"c": REDACTED}}}}
    assert scrub({"b": {"c": SECRET}, "c": SECRET}, rules) == {"b": {"c": SECRET}, "c": SECRET}


def test_chains_sharing_a_first_key_each_match() -> None:
    rules = ScrubRules((("a", "b"), ("a", "c")), (("a",),))
    assert scrub({"a": {"b": SECRET, "c": SECRET, "d": 1}}, rules) == {
        "a": {"b": REDACTED, "c": REDACTED, "d": 1}
    }
    assert scrub({"a": SECRET, "x": {"A": {"C": SECRET}}}, rules) == {
        "a": REDACTED,
        "x": {"A": {"C": REDACTED}},
    }


def test_design_named_fixtures() -> None:
    idp = {
        "id": "0oa1",
        "protocol": {
            "type": "OIDC",
            "credentials": {"client": {"client_id": "abc", "client_secret": SECRET}},
        },
    }
    stream = {"id": "esc1", "delivery": {"method": "push", "authorization_header": SECRET}}
    app = {
        "id": "0oa2",
        "credentials": {"oauthClient": {"client_id": "abc", "client_secret": SECRET}},
        "settings": {"app": {"sharedSecret": SECRET}},
        "keys": [{"kid": "k1", "privateKey": SECRET}],
    }
    office365 = {
        "id": "0oa3",
        "settings": {"app": {"domain": "example.com", "adminPassword": SECRET}},
    }
    org2org = {
        "id": "0oa4",
        "settings": {"app": {"baseUrl": "https://example.okta.com", "token": SECRET}},
    }
    org2org_encrypted = {"id": "0oa5", "settings": {"app": {"tokenEncrypted": SECRET}}}
    persona = {
        "id": "0oa6",
        "protocol": {"type": "ID_PROOFING", "credentials": {"bearer": {"apiKey": SECRET}}},
    }
    smtp = {"id": "smtp1", "authType": "BASIC_SMTP_AUTH", "username": "a", "password": SECRET}
    hook = {
        "id": "who1",
        "channel": {
            "config": {
                "uri": "https://hooks.example.com",
                "headers": [{"key": "x-api-key", "value": SECRET}],
            }
        },
    }
    for item in (idp, stream, app, office365, org2org, org2org_encrypted, persona, smtp, hook):
        out = render(item, RULES, links=False, cols=None)
        assert SECRET not in json.dumps(out)
        assert out["id"] == item["id"]
    assert pick(render(idp, RULES, links=False, cols=None), "protocol.credentials.client") == {
        "client_id": "abc",
        "client_secret": REDACTED,
    }


def test_select_cannot_reach_under_a_scrubbed_value() -> None:
    item = nest("credentials.oauthClient.client_secret", {"inner": SECRET})
    assert render(
        item, RULES, links=False, cols=("credentials.oauthClient.client_secret.inner",)
    ) == [None]
    assert render(item, RULES, links=False, cols=("credentials",)) == [
        {"oauthClient": {"client_secret": REDACTED}}
    ]


def test_partial_chain_does_not_redact() -> None:
    item = {"delivery": {"method": "push"}, "authorization_header": "keep", "value": "keep"}
    assert scrub(item, RULES) == item


def test_config_objects_named_like_secrets_kept() -> None:
    item = {
        "settings": {
            "oauthClient": {"refresh_token": {"rotation_type": "ROTATE", "leeway": 30}},
            "password": {"complexity": {"minLength": 8}},
        },
        "events": [{"token": {"jti": "oar1"}}],
    }
    assert scrub(item, RULES) == item


def test_chain_breaks_on_an_intermediate_key() -> None:
    rules = ScrubRules((("a", "b"),))
    assert scrub({"a": {"x": {"b": 1}}}, rules) == {"a": {"x": {"b": 1}}}
    assert scrub({"a": [{"b": 1}]}, rules) == {"a": [{"b": REDACTED}]}


def test_scrub_does_not_mutate_input() -> None:
    item = {"secret": SECRET, "x": [{"secret": SECRET}]}
    scrub(item, RULES)
    assert item == {"secret": SECRET, "x": [{"secret": SECRET}]}


def test_redacted_survives_pruning() -> None:
    assert render({"secret": None}, RULES, links=False, cols=None) == {"secret": REDACTED}


def test_strip_links_nested() -> None:
    item = {
        "id": "00g1",
        "_links": {"self": {"href": "https://example.okta.com/api/v1/groups/00g1"}},
        "_embedded": {
            "stats": {"usersCount": 3, "_links": {"self": {}}},
            "apps": [{"id": "0oa1", "_links": {"logo": []}}],
        },
    }
    assert strip_links(item) == {
        "id": "00g1",
        "_embedded": {"stats": {"usersCount": 3}, "apps": [{"id": "0oa1"}]},
    }


def test_links_kept_when_asked() -> None:
    item = {"id": "00g1", "_links": {"self": {"href": "https://example.okta.com/x"}}}
    assert render(item, RULES, links=True, cols=None) == item
    assert render(item, RULES, links=True, cols=("_links.self.href",)) == [
        "https://example.okta.com/x"
    ]
    assert render(item, RULES, links=False, cols=("_links.self",)) == [None]


def test_a_link_href_column_is_kept_without_links() -> None:
    # 5.1: a column naming one link's `href` is an explicit ask (a view or `select`), so
    # `links: false` doesn't blank it; only whole link objects are dropped.
    item = {
        "id": "00u1",
        "_links": {"self": {"href": "https://example.okta.com/api/v1/users/00u2", "hints": {}}},
    }
    cols = ("id", "_links.self.href", "_links.self", "_links.manager.href", "_links")
    assert render(item, RULES, links=False, cols=cols) == [
        "00u1",
        "https://example.okta.com/api/v1/users/00u2",
        None,
        None,
        None,
    ]


def test_a_link_href_column_is_scrubbed() -> None:
    item = {"_links": {"qrcode": {"href": "https://example.okta.com/api/v1/users/00u1/qr?t=x"}}}
    assert render(item, RULES, links=False, cols=("_links.qrcode.href",)) == [None]
    assert render(item, RULES, links=True, cols=("_links.qrcode.href",)) == [None]


def test_prune() -> None:
    item = {
        "a": None,
        "b": {},
        "c": [],
        "d": "",
        "e": {"f": None, "g": {"h": []}},
        "i": [None, {}, {"j": None}, 0],
        "k": False,
        "l": 0,
    }
    assert prune(item) == {"d": "", "i": [None, {}, {}, 0], "k": False, "l": 0}


def test_columns() -> None:
    view = ("id", "profile.name")
    assert columns(None, view) == view
    assert columns(None, None) is None
    assert columns("*", view) is None
    assert columns(" * ", view) is None
    assert columns("id, profile.login ,status", view) == ("id", "profile.login", "status")
    assert columns("status,id, status,id", view) == ("status", "id")


@pytest.mark.parametrize(
    "select", ["", "id,", "id,,x", "*,id", "a..b", ".a", "a.", "profile. login", "profile .login"]
)
def test_bad_select(select: str) -> None:
    with pytest.raises(InvalidArguments, match="select"):
        columns(select, None)


def test_pick_dotted_and_arrays() -> None:
    zone = {
        "id": "nzo1",
        "profile": {"name": "HQ", "custom": {"x": 1}},
        "gateways": [{"type": "CIDR", "value": "192.0.2.0/24"}, {"type": "RANGE"}],
    }
    assert pick(zone, "profile.name") == "HQ"
    assert pick(zone, "profile.custom") == {"x": 1}
    assert pick(zone, "gateways.value") == ["192.0.2.0/24", None]
    assert pick(zone, "gateways") == zone["gateways"]
    assert pick(zone, "missing.path") is None
    assert pick(zone, "id.length") is None


def test_render_row_keeps_null_cells() -> None:
    item = {"id": "00u1", "profile": {"login": "a@example.com"}, "lastLogin": None}
    assert render(item, RULES, links=False, cols=("id", "lastLogin", "profile.login")) == [
        "00u1",
        None,
        "a@example.com",
    ]


def test_render_non_object_items() -> None:
    assert render("<EntityDescriptor/>", RULES, links=False, cols=None) == "<EntityDescriptor/>"
    assert render(["a", None], RULES, links=False, cols=None) == ["a", None]


def scrub_file(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "scrub.yaml"
    p.write_text(text)
    return p


@pytest.mark.parametrize(
    "text",
    [
        "",
        "paths: []\n",
        "paths: secret\n",
        "paths: [a, '']\n",
        "paths: ['*.secret']\n",
        "paths: [a..b]\n",
        "paths: [.a]\n",
        "paths: ['a b']\n",
        'paths: ["a\\n"]\n',
        "paths: [1]\n",
        "paths: [a]\nextra: 1\n",
        "paths: [a]\npaths: [b]\n",
        "paths: [a\n",
        "strings: [a]\n",
        "paths: [a]\nstrings: ['*.b']\n",
        "paths: [a]\nstrings: b\n",
    ],
)
def test_load_scrub_rejects(tmp_path: Path, text: str) -> None:
    with pytest.raises(ScrubError):
        load_scrub(scrub_file(tmp_path, text))


def test_load_scrub_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ScrubError):
        load_scrub(tmp_path / "nope.yaml")


def test_load_scrub_lowercases(tmp_path: Path) -> None:
    text = "paths: [Delivery.Authorization_Header, x]\nstrings: [Password]\n"
    rules = load_scrub(scrub_file(tmp_path, text))
    assert rules.paths == (("delivery", "authorization_header"), ("x",))
    assert rules.strings == (("password",),)


# Every shipped rule, written out: a rule deleted from scrub.yaml would also delete its
# generated case in ENTRIES, so only this list makes the deletion fail a test. Adding a rule
# means adding it here too; removing one needs a reviewed reason (decisions log).
SHIPPED_PATHS = {
    "protocol.credentials.client.client_secret",
    "delivery.authorization_header",
    "credentials.oauthClient.client_secret",
    "client_secret",
    "clientSecret",
    "secret_hash",
    "privateKey",
    "secret",
    "sharedSecret",
    "secretKey",
    "secretValue",
    "device_secret",
    "credentials.password.value",
    "credentials.password.hash",
    "credentials.recovery_question.answer",
    "correctAnswer",
    "qrcode",
    "activationToken",
    "sessionToken",
    "SSWSToken",
    "providerAuthToken",
    "access_token",
    "id_token",
    "adminPassword",
    "tokenEncrypted",
    "apiKey",
    "channel.config.headers.value",
    "channel.config.authScheme.value",
    *("d", "p", "q", "dp", "dq", "qi", "oth", "k"),
}
SHIPPED_URLS = {"channel.config.uri", "channel.config.tokenUrl"}
SHIPPED_STRINGS = {"password", "token", "refresh_token", "recoveryToken"}
SHIPPED_QUERY_PARAMS = {
    "token",
    "stateToken",
    "sessionToken",
    "recoveryToken",
    "activationToken",
    "code",
    "id_token",
    "access_token",
    "refresh_token",
    "client_secret",
    "assertion",
    "client_assertion",
    "SAMLResponse",
    "password",
    "id_token_hint",
    "interaction_code",
    "device_code",
    "code_verifier",
    "otp",
    "passCode",
    "jwt",
}


def test_every_shipped_scrub_rule_is_pinned() -> None:
    def keys(paths: set[str]) -> set[tuple[str, ...]]:
        return {tuple(p.lower().split(".")) for p in paths}

    assert set(RULES.paths) == keys(SHIPPED_PATHS)
    assert set(RULES.strings) == keys(SHIPPED_STRINGS)
    assert set(RULES.urls) == keys(SHIPPED_URLS)
    assert set(RULES.query_params) == {p.lower() for p in SHIPPED_QUERY_PARAMS}


@pytest.mark.parametrize("param", sorted(SHIPPED_QUERY_PARAMS))
def test_a_token_in_a_logged_url_is_redacted(param: str) -> None:
    event = {
        "debugContext": {
            "debugData": {
                "url": f"/login/sessionCookieRedirect?redirectUrl=%2Fapp&{param}={SECRET}&x=1",
                "requestUri": f"/api/v1/authn?{param.upper()}={SECRET}",
            }
        }
    }
    out = scrub(event, RULES)
    data = out["debugContext"]["debugData"]
    assert SECRET not in json.dumps(out)
    assert data["url"] == f"/login/sessionCookieRedirect?redirectUrl=%2Fapp&{param}={REDACTED}&x=1"
    assert data["requestUri"] == f"/api/v1/authn?{param.upper()}={REDACTED}"


@pytest.mark.parametrize(
    ("text", "want"),
    [
        # a fragment's first parameter
        (
            f"https://app.example.com/cb#access_token={SECRET}&x=1",
            "https://app.example.com/cb#access_token=[REDACTED]&x=1",
        ),
        # a URL nested, percent-encoded, in another's query: redacted to the next plain
        # separator, the rest of the nested URL with it
        (
            f"/login?fromURI=https%3A%2F%2Fapp.example.com%2Fcb%3Fcode%3D{SECRET}%26state%3Ds&y=2",
            "/login?fromURI=https%3A%2F%2Fapp.example.com%2Fcb%3Fcode%3D[REDACTED]&y=2",
        ),
        # a nested value holding an encoded & (%2526), and mixed plain/encoded forms
        (
            f"x=https%3A%2F%2Fa.example.com%2Fcb%3Fpassword%3Dab%2526{SECRET}",
            "x=https%3A%2F%2Fa.example.com%2Fcb%3Fpassword%3D[REDACTED]",
        ),
        (f"https://a.example.com/cb%3Fcode={SECRET}", "https://a.example.com/cb%3Fcode=[REDACTED]"),
        (f"https://a.example.com/cb?code%3D{SECRET}", "https://a.example.com/cb?code%3D[REDACTED]"),
        # an unencoded quote inside the value doesn't end it
        (f"/login?password=ab'{SECRET}&x=1", "/login?password=[REDACTED]&x=1"),
        (f'/login?token=ab"{SECRET}', "/login?token=[REDACTED]"),
        # nested three deep; an encoded `_` in the name; a string that starts with the name
        (f"/l?fromURI=%25253Fcode%25253D{SECRET}", "/l?fromURI=%25253Fcode%25253D[REDACTED]"),
        (f"/l?id%5Ftoken={SECRET}&x=1", "/l?id%5Ftoken=[REDACTED]&x=1"),
        (f"code={SECRET}&x=1", "code=[REDACTED]&x=1"),
        # an unencoded `;` inside the value; encoded letters in a name
        (f"/login?password=ab;{SECRET}&x=1", "/login?password=[REDACTED]&x=1"),
        (f"/cb?%63ode={SECRET}", "/cb?%63ode=[REDACTED]"),
        (f"/l?fromURI=%3Fto%256Ben%3D{SECRET}", "/l?fromURI=%3Fto%256Ben%3D[REDACTED]"),
        # an upper-case letter encoded; a name at the start of a later line
        (f"/cb?%43ode={SECRET}", "/cb?%43ode=[REDACTED]"),
        (f"/a?%53AMLResponse={SECRET}&x=1", "/a?%53AMLResponse=[REDACTED]&x=1"),
        (f"/a?state%54oken={SECRET}", "/a?state%54oken=[REDACTED]"),
        (f"x\ncode={SECRET}", "x\ncode=[REDACTED]"),
        # after any line break, whitespace or quote, and in prose
        (f"x\rcode={SECRET}", "x\rcode=[REDACTED]"),
        (f"x\u2028code={SECRET}", "x\u2028code=[REDACTED]"),
        (f"x\x85code={SECRET}", "x\x85code=[REDACTED]"),
        (f"x\tcode={SECRET}", "x\tcode=[REDACTED]"),
        (f"a=1 code={SECRET} b", "a=1 code=[REDACTED] b"),
        (f'"token={SECRET}"', '"token=[REDACTED]'),
        (f"no query, token={SECRET} in prose", "no query, token=[REDACTED] in prose"),
        # JSON-escaped separators; `==` and an encoded `=`
        (f"a\\u0026code={SECRET}&x=1", "a\\u0026code=[REDACTED]&x=1"),
        (f"a\\ncode={SECRET}", "a\\ncode=[REDACTED]"),
        (f"/a?code=={SECRET}", "/a?code=[REDACTED]"),
        (f"%2Etoken={SECRET}", "%2Etoken=[REDACTED]"),
        # after a literal backslash, `\t` read as a tab escape, `\b`, and `==` in prose
        (f"C:\\code={SECRET}", "C:\\code=[REDACTED]"),
        (f"\\token={SECRET}", "\\token=[REDACTED]"),
        (f"a\\bcode={SECRET}", "a\\bcode=[REDACTED]"),
        (f"a\tcode=={SECRET}", "a\tcode=[REDACTED]"),
        (f"a/code=={SECRET}", "a/code=[REDACTED]"),
        # letters that case-fold to ASCII (U+017F, U+0131, U+212A) don't make a longer name
        (f"\u017fcode={SECRET}", "\u017fcode=[REDACTED]"),
        (f"\u0131token={SECRET}", "\u0131token=[REDACTED]"),
        (f"\u212acode={SECRET}", "\u212acode=[REDACTED]"),
        # still not inside a longer name
        (f"/a?mytoken={SECRET}&statetoken_x=1", f"/a?mytoken={SECRET}&statetoken_x=1"),
        # an empty value stays empty
        ("/cb?code=&state=1", "/cb?code=&state=1"),
        (f"/x?r=a%3fSTATETOKEN%3d{SECRET}", "/x?r=a%3fSTATETOKEN%3d[REDACTED]"),
        # a plain parameter's value holding encoded separators is redacted whole
        (f"/login?password=ab%26cd%23{SECRET}&x=1", "/login?password=[REDACTED]&x=1"),
        (f"/r?token=abc%3B{SECRET}", "/r?token=[REDACTED]"),
        # nested twice: an authorize URL inside fromURI
        (
            "/login?fromURI=%2Foauth2%2Fv1%2Fauthorize%3Fredirect_uri%3Dhttps%253A%252F%252F"
            f"a.example.com%252Fcb%253Fcode%253D{SECRET}%2526state%253Ds",
            "/login?fromURI=%2Foauth2%2Fv1%2Fauthorize%3Fredirect_uri%3Dhttps%253A%252F%252F"
            "a.example.com%252Fcb%253Fcode%253D[REDACTED]",
        ),
    ],
)
def test_a_token_in_a_fragment_or_a_nested_url_is_redacted(text: str, want: str) -> None:
    assert scrub(text, RULES) == want.replace("[REDACTED]", REDACTED)


@pytest.mark.parametrize(
    "text",
    [
        # Okta expressions: names are always qualified (`user.`)
        'user.code=="EMEA"',
        'String.substringAfter(user.login, "@") == "x" AND user.token=="y"',
        "isMemberOfGroupName(\"a\") && user.profile.code == 'b'",
        "/app?redirectUrl=%2Fhome&tokenless=1",  # a longer name isn't the parameter
        "https://app.example.com/path",
        "/app?r=a%3Ftokenless%3D1",  # encoded, a longer name still isn't the parameter
        "/app#section",
    ],
)
def test_strings_without_a_listed_parameter_are_unchanged(text: str) -> None:
    assert scrub({"a": [text]}, RULES) == {"a": [text]}


def test_query_params_redact_inside_lists_and_at_the_top() -> None:
    assert scrub(f"/x?token={SECRET}", RULES) == f"/x?token={REDACTED}"
    assert scrub([f"/x;code={SECRET}#frag"], RULES) == [f"/x;code={REDACTED}#frag"]


def test_shipped_scrub_has_design_paths() -> None:
    for path in (
        "protocol.credentials.client.client_secret",
        "delivery.authorization_header",
        "credentials.oauthClient.client_secret",
        "privateKey",
        "secret",
        "sharedSecret",
    ):
        assert tuple(path.lower().split(".")) in RULES.paths


_PRIVATE_JWK = {
    "kty": "RSA",
    "kid": "k1",
    "n": "PUBLIC-n",
    "e": "AQAB",
    **{m: "PRIVATE" for m in ("d", "p", "q", "dp", "dq", "qi")},
    "oth": [{"r": "PRIVATE", "d": "PRIVATE", "t": "PRIVATE"}],
}


@pytest.mark.parametrize(
    "item",
    [
        {"settings": {"oauthClient": {"jwks": {"keys": [_PRIVATE_JWK, _PRIVATE_JWK]}}}},
        {"keys": [_PRIVATE_JWK]},  # apps get-connection-jwks
        _PRIVATE_JWK,  # apps get-jwk
        {"keys": [{"kty": "oct", "kid": "s1", "k": "PRIVATE"}]},
    ],
)
def test_private_jwk_members_are_redacted_in_every_shape(item: dict[str, Any]) -> None:
    out = json.dumps(render(item, RULES, links=False, cols=None))
    assert "PRIVATE" not in out
    assert "PUBLIC-n" in out or '"oct"' in out


def test_query_params_load_lowercased_and_bad_names_are_refused(tmp_path: Path) -> None:
    text = "paths: [x]\nquery_params: [stateToken]\n"
    assert load_scrub(scrub_file(tmp_path, text)).query_params == ("statetoken",)
    for bad in ("a.b", "a b", "a=b", "*"):
        with pytest.raises(ScrubError):
            load_scrub(scrub_file(tmp_path, f"paths: [x]\nquery_params: ['{bad}']\n"))


# The patterns this rule replaced, each with the name form it used: whatever any of them
# redacted, the current one redacts. 7ae2eea's matches after a `.` are the one exception, left
# out on purpose so Okta expressions (`user.code=="x"`) come back intact.
def _plain_names(names: list[str]) -> str:
    return "|".join(re.escape(p) for p in names)


def _underscore_names(names: list[str]) -> str:
    return "|".join(re.escape(p).replace("_", "(?:_|%(?:25)*5F)") for p in names)


def _encoded_names(names: list[str]) -> str:
    return "|".join("".join(rf"(?:{re.escape(c)}|%(?:25)*{ord(c):02X})" for c in p) for p in names)


def _both_case_names(names: list[str]) -> str:
    def char(c: str) -> str:
        codes = "|".join(sorted({f"{ord(c.lower()):02X}", f"{ord(c.upper()):02X}"}))
        return rf"(?:{re.escape(c)}|%(?:25)*(?:{codes}))"

    return "|".join("".join(char(c) for c in p) for p in names)


_EARLIER = [
    (r"(?i)([?&;](?:{n})=)[^&;#\s\"']*", _plain_names, False),
    (
        r"(?i)((?:[?&;#]|%3F|%26|%3B|%23)(?:{n})(?:=|%3D))(?:(?!%26|%3B|%23)[^&;#\s\"'])*",
        _plain_names,
        False,
    ),
    (
        r"(?i)([?&;#](?:{n})=)[^&;#\s\"']*"
        r"|((?:%(?:25)?(?:3F|26|3B|23))(?:{n})%(?:25)?3D)(?:(?!%(?:25)?(?:26|3B|23))[^&;#\s\"'])*",
        _plain_names,
        False,
    ),
    (
        r"(?i)((?:[?&;#]|%(?:25)?(?:3F|26|3B|23))(?:{n})(?:=|%(?:25)?3D))[^&;#\s\"']*",
        _plain_names,
        False,
    ),
    (
        r"(?i)((?:^|[?&;#]|%(?:25)*(?:3F|26|3B|23))(?:{n})(?:=|%(?:25)*3D))[^&;#\s]*",
        _underscore_names,
        False,
    ),
    (
        r"(?i)((?:^|[?&;#]|%(?:25)*(?:3F|26|3B|23))(?:{n})(?:=|%(?:25)*3D))[^&#\s]*",
        _encoded_names,
        False,
    ),
    (
        r"(?im)((?:^|[?&;#]|%(?:25)*(?:3F|26|3B|23))(?:{n})(?:=|%(?:25)*3D))[^&#\s]*",
        _both_case_names,
        False,
    ),
    (
        r"(?i)((?:%(?:25)*[0-9A-F]{{2}}|(?<![A-Za-z0-9_]))(?:{n})(?:=|%(?:25)*3D))[^&#\s]*",
        _both_case_names,
        True,
    ),
    (
        r"(?i)((?:^|(?<=[\r\n\v\f\x85\u2028\u2029])|[?&;#]|%(?:25)*[0-9A-F]{{2}}"
        r"|\\(?:u[0-9A-F]{{4}}|x[0-9A-F]{{2}}|[nrtfv]))(?:{n})(?:=|%(?:25)*3D)"
        r"|(?<![A-Za-z0-9_.?&;#\\])(?:{n})(?:=(?!=)|%(?:25)*3D))[^&#\s]*",
        _both_case_names,
        False,
    ),
]


@pytest.mark.parametrize(
    "text",
    [
        f"/login?password=ab%26cd%23{SECRET}&x=1",
        f"/r?token=abc%3B{SECRET}",
        f"/a?u=https%3A%2F%2Fa.example.com%2Fcb%3Fcode%3D{SECRET}%26s%3D1",
        f"x=https%3A%2F%2Fa.example.com%2Fcb%3Fpassword%3Dab%2526{SECRET}",
        f"https://a.example.com/cb%3Fcode%3D{SECRET}",
        f"https://a.example.com/cb#id_token={SECRET}&state=1",
        f"/x?STATETOKEN={SECRET};y",
        f"/a?r=https%253A%252F%252Fa.example.com%252Fcb%253Fcode%253D{SECRET}%2526s%253D1",
        f"/a?u=cb%3Fpassword%3Dab%2526{SECRET}%26s%3D1",
        f"code={SECRET}&x=1",
        f"/l?id%5Ftoken={SECRET}&x=1",
        f"/cb?%63ode=ab;{SECRET}",
        f"/l?fromURI=%25253Fcode%25253D{SECRET}",
        f"line1\n%43ODE={SECRET}&x=1",
        f"/a?%53AMLResponse={SECRET}",
        f"C:\\code={SECRET}",
        f"a\ttoken=={SECRET}",
        f'"code={SECRET}" (x)',
        f"/p/code={SECRET}",
        f"a\u2028code={SECRET}",
        f"file.?code={SECRET}",
        f"a.\\ncode={SECRET}",
        f"x.%3Fcode={SECRET}",
        f"a.%253Fcode%253D{SECRET}",
    ],
)
def test_the_rule_redacts_at_least_what_earlier_ones_did(text: str) -> None:
    def values(pattern: re.Pattern[str]) -> list[tuple[int, int]]:
        # The value starts where the matched group (name and `=`) ends.
        return [
            (max(m.end(g) for g in range(1, len(m.groups()) + 1)), m.end())
            for m in pattern.finditer(text)
        ]

    current = RULES.query_pattern
    assert current is not None
    names = sorted(RULES.query_params)
    now = values(current)
    assert SECRET not in scrub(text, RULES)
    for earlier, name_form, qualified in _EARLIER:
        for m in re.compile(earlier.format(n=name_form(names))).finditer(text):
            # The deliberate exception (7ae2eea only): a qualified name, matched with no
            # separator consumed; a match that starts with an encoded byte after `.` still counts.
            if (
                qualified
                and m.start() > 0
                and text[m.start() - 1] == "."
                and text[m.start()] != "%"
            ):
                continue
            start, end = max(m.end(g) for g in range(1, len(m.groups()) + 1)), m.end()
            assert any(a <= start and end <= b for a, b in now), (earlier, start, end)
