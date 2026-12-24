"""Check 3's key comparison (`tests/live/_drift.py`, plan 8.2.1), offline: a schema small enough to
read, then every command's fixture against the pinned spec."""

import json
from pathlib import Path
from typing import Any

import pytest
from live._drift import Drift, Schemas, drift, load_schemas

from okta_mcp.exec.output import REDACTED, load_scrub, render
from okta_mcp.registry.loader import Command, load_registry
from okta_mcp.registry.spec import load_spec

FIXTURES = Path(__file__).parent / "fixtures"
REGISTRY = load_registry(load_spec())
COMMANDS = [
    c for d in REGISTRY.domains.values() for c in d.commands.values() if c.operation is not None
]
RULES = load_scrub()
PINNED = load_schemas()
VALUE = "planted-value"

SPEC: dict[str, Any] = {
    "components": {
        "schemas": {
            "Thing": {
                "properties": {
                    "id": {"type": "string"},
                    "apiKey": {"type": "string"},
                    "config": {"properties": {"method": {"type": "string"}}},
                    "headers": {
                        "type": "array",
                        "items": {"properties": {"name": {"type": "string"}}},
                    },
                    "profile": {"type": "object", "additionalProperties": True},
                    "person": {
                        "properties": {"login": {"type": "string"}},
                        "additionalProperties": True,
                    },
                    "credentials": {"properties": {"provider": {"type": "string"}}},
                    "labels": {
                        "type": "object",
                        "additionalProperties": {"properties": {"text": {"type": "string"}}},
                    },
                    "child": {"$ref": "#/components/schemas/Thing"},
                    "settings": {"$ref": "#/components/schemas/Settings"},
                }
            },
            "Settings": {
                "properties": {"kind": {"type": "string"}},
                "discriminator": {
                    "propertyName": "kind",
                    "mapping": {"A": "#/components/schemas/A", "B": "#/components/schemas/B"},
                },
            },
            "A": {
                "allOf": [
                    {"$ref": "#/components/schemas/Settings"},
                    {"properties": {"onlyA": {"type": "string"}}},
                ]
            },
            "B": {"oneOf": [{"properties": {"onlyB": {"type": "string"}}}, {"type": "string"}]},
        }
    }
}


def _drift(item: Any) -> tuple[set[str], set[str]]:
    schemas = Schemas(SPEC)
    found = drift([item], schemas, schemas.variants([{"$ref": "#/components/schemas/Thing"}]))
    return found.new, found.secret_like


@pytest.mark.parametrize(
    ("item", "path"),
    [
        ({"clientSecretV2": VALUE}, "clientSecretV2"),
        # The two blind spots: under an object the spec names, and inside an array.
        ({"config": {"clientSecretV2": VALUE}}, "config.clientSecretV2"),
        ({"headers": [{"name": "a"}, {"privateValue": VALUE}]}, "headers.privateValue"),
        ({"child": {"child": {"config": {"apiKey": VALUE}}}}, "child.child.config.apiKey"),
        ({"clientSecrets": [VALUE]}, "clientSecrets"),
        ({"clientSecret": 12345678}, "clientSecret"),
        ({"config": {"accessToken": VALUE}}, "config.accessToken"),
        ({"config": {"tokenValue": VALUE}}, "config.tokenValue"),
        ({"config": {"accessTokens": [VALUE]}}, "config.accessTokens"),
        ({"config": {"signingKey": VALUE}}, "config.signingKey"),
    ],
)
def test_an_undocumented_secret_like_key_is_new_and_secret(item: Any, path: str) -> None:
    assert _drift(item) == ({path}, {path})


@pytest.mark.parametrize(
    ("item", "path"),
    [
        ({"profile": {"vpnPassword": VALUE}}, "profile.vpnPassword"),
        ({"profile": {"a": [{"b": {"api_key": VALUE}}]}}, "profile.a.b.api_key"),
        ({"person": {"login": "x", "costCode": "x", "vpnPassword": VALUE}}, "person.vpnPassword"),
        # A map's keys are data, whatever they look like.
        ({"labels": {"jsmith": {"text": "x"}, "credentialNote": VALUE}}, "labels.credentialNote"),
        ({"labels": {"jsmith": {"password": VALUE}}}, "labels.<key>.password"),
        ({"_embedded": {"user": {"password": VALUE}}}, "_embedded.user.password"),
    ],
)
def test_a_secret_like_key_in_a_free_form_object_is_found_though_not_new(
    item: Any, path: str
) -> None:
    assert _drift(item) == (set(), {path})


def test_a_new_object_is_reported_once_and_still_searched() -> None:
    item = {"config": {"signing": {"alg": "x", "privateKeyV2": {"value": VALUE, "kid": "k"}}}}
    assert _drift(item) == ({"config.signing"}, {"config.signing.privateKeyV2.value"})


@pytest.mark.parametrize(
    ("secret", "path"),
    [
        ([{"data": VALUE, "kid": "k", "created": "2026"}], "data"),
        ({"current": VALUE}, "current"),
        ({"a": {"b": [{"pem": VALUE}]}}, "a.b.pem"),
        ({"value": 123456}, "value"),
        ({"properties": {"token": {"type": "string", "data": VALUE}}}, "properties.token.data"),
    ],
)
def test_a_string_anywhere_inside_an_undocumented_secret_like_object_counts(
    secret: Any, path: str
) -> None:
    assert _drift({"config": {"clientSecretV2": secret}}) == (
        {"config.clientSecretV2"},
        {f"config.clientSecretV2.{path}"},
    )


def test_a_value_inside_a_documented_secret_like_object_counts() -> None:
    assert _drift({"credentials": {"provider": "x", "value": VALUE, "note": "x"}}) == (
        {"credentials.value", "credentials.note"},
        {"credentials.value"},
    )
    assert _drift({"credentials": {"signing": {"value": VALUE}}}) == (
        {"credentials.signing"},
        {"credentials.signing.value"},
    )


def test_a_new_object_inside_a_documented_secret_like_one_is_judged_whole() -> None:
    assert _drift({"credentials": {"mtls": {"pem": VALUE, "kid": "k"}}}) == (
        {"credentials.mtls"},
        {"credentials.mtls.pem"},
    )
    # A user's addresses, which Okta returns and the spec doesn't have.
    emails = [{"value": "someone@example.com", "status": "VERIFIED", "type": "PRIMARY"}]
    assert _drift({"credentials": {"emails": emails}}) == ({"credentials.emails"}, set())
    planted = {"credentials": {"emails": [{**emails[0], "pem": VALUE}, {"value": VALUE}]}}
    found = {"credentials.emails.pem", "credentials.emails.value"}
    assert _drift(planted) == ({"credentials.emails"}, found)
    for secret in ("P@ssw0rd", "postgres://u:planted@db.example.com"):
        planted = {"credentials": {"emails": [{"value": secret}]}}
        assert _drift(planted)[1] == {"credentials.emails.value"}
    unnamed = {"apiTokens123456": {"credentials": {"emails": [{"value": VALUE}]}}}
    assert _drift({"profile": unnamed})[1] == {"profile.<key>.credentials.emails.value"}
    for above in ("secrets.credentials", "token.credentials", "key.credentials", "app_credentials"):
        hidden: dict[str, Any] = {"emails": [{"value": VALUE}]}
        for name in reversed(above.split(".")):
            hidden = {name: hidden}
        assert _drift({"profile": hidden}) == (set(), {f"profile.{above}.emails.value"})
    assert _drift({"profile": {"secrets": {"emails": {"value": VALUE}}}}) == (
        set(),
        {"profile.secrets.emails.value"},
    )


def test_a_number_counts_only_under_a_name_that_could_hold_a_secret() -> None:
    assert _drift({"profile": {"passwordExpiryDays": 30, "credentialCount": 2}}) == (set(), set())
    assert _drift({"profile": {"passcodes": [123456]}}) == (set(), {"profile.passcodes"})
    bounds = {"config": {"passwordPolicy": {"minValue": 1, "maxValue": 9}}}
    assert _drift(bounds)[1] == set()
    assert _drift({"profile": {"maxTokens": 4096, "MAX_ACCESS_TOKENS": 5}}) == (set(), set())
    times = {"passwordHistory": 4, "passwordExpiry": 30, "credentialExpiresAt": 1767225600}
    assert _drift({"profile": {**times, "password_min_length": 8, "PASSWORD_MIN_LENGTH": 8}}) == (
        set(),
        set(),
    )
    for name in (
        "minioSecretKey",
        "mintedToken",
        "privateAccount",
        "secretMessage",
        "MAX_API_KEY",
        "MIN_PASSCODE",
    ):
        assert _drift({"profile": {name: 123456}}) == (set(), {f"profile.{name}"})
    for name in ("sharedKey", "hmacKey", "pinHash", "keyValue"):
        inside = {"profile": {"secrets": {name: 123456}}}
        assert _drift(inside) == (set(), {f"profile.secrets.{name}"})
    assert _drift({"profile": {"clientSecretV2": 123456}}) == (set(), {"profile.clientSecretV2"})


def test_a_key_that_may_be_an_id_or_a_token_is_not_named() -> None:
    tokens = {"sk_live_9aB3xYz0011223344": "ACTIVE"}
    assert _drift({"profile": {"apiTokens": tokens}}) == (set(), {"profile.apiTokens.<key>"})


def test_an_object_where_the_spec_has_a_secret_string_counts() -> None:
    assert _drift({"apiKey": {"data": VALUE}}) == (set(), {"apiKey.data"})


def test_a_json_schema_that_names_a_secret_field_is_not_one() -> None:
    definition = {"type": "string", "title": "HEC token", "pattern": "x"}
    assert _drift({"profile": {"properties": {"token": definition}}}) == (set(), set())
    assert _drift({"profile": {"properties": {"token": {"value": VALUE}}}}) == (
        set(),
        {"profile.properties.token.value"},
    )
    # `properties` alone proves nothing.
    assert _drift({"profile": {"properties": {"token": {"data": VALUE}}}}) == (
        set(),
        {"profile.properties.token.data"},
    )


def test_settings_inside_a_secret_like_object_are_only_new() -> None:
    assert _drift(
        {"config": {"passwordPolicy": {"minLength": 8, "sizes": [1], "expires": True}}}
    ) == (
        {"config.passwordPolicy"},
        set(),
    )


@pytest.mark.parametrize("value", [None, "", REDACTED, True, False, [], [REDACTED], {}])
def test_a_secret_like_key_that_holds_no_secret_is_only_new(value: Any) -> None:
    assert _drift({"config": {"newPassword": value}}) == ({"config.newPassword"}, set())


def test_names_judged_not_secret_are_only_new() -> None:
    changed = {"passwordChanged": "2026-01-01T00:00:00.000Z"}
    assert _drift({"config": changed}) == ({"config.passwordChanged"}, set())
    assert _drift({"config": {"passwordInfo": changed}}) == ({"config.passwordInfo"}, set())


def test_every_variant_of_a_polymorphic_schema_counts() -> None:
    item = {"apiKey": VALUE, "settings": {"kind": "A", "onlyA": "x", "onlyB": "x", "onlyC": "x"}}
    assert _drift(item) == ({"settings.onlyC"}, set())


def test_links_are_skipped_at_any_depth() -> None:
    links = {"_links": {"resetPassword": {"href": "x"}, "secret": "x"}}
    assert _drift({**links, "config": links, "profile": links}) == (set(), set())


def test_a_key_that_may_be_data_is_not_named() -> None:
    assert _drift(
        {"config": {"someone@example.com": 1}, "profile": {"password of someone": VALUE}}
    ) == ({"config.<key>"}, {"profile.<key>"})


def _items(command: Command) -> list[Any]:
    path = FIXTURES / command.domain / f"{command.name}.json"
    body = json.loads(path.read_text())["body"]
    if command.entry.items_key and isinstance(body, dict):
        body = body[command.entry.items_key]
    rules = RULES.adding(command.entry.redact)
    items = body if isinstance(body, list) else [body]
    return [render(i, rules, links=True, cols=None) for i in items]


def _found(command: Command, items: list[Any]) -> Drift:
    return drift(items, PINNED, PINNED.item(command))


@pytest.mark.parametrize("command", COMMANDS, ids=lambda c: f"{c.domain}-{c.name}")
def test_every_command(command: Command) -> None:
    """Its schema is found; its fixture has no secret-like key to fail on; and a key planted in any
    object of the fixture, however deep, is found."""
    schema = PINNED.item(command)
    if command.op().response.fields:
        assert any(s.get("properties") for s in schema)
    items = _items(command)
    assert _found(command, items).secret_like == set()

    def objects(value: Any) -> list[dict[str, Any]]:
        if isinstance(value, list):
            return [o for v in value for o in objects(v)]
        if not isinstance(value, dict):
            return []
        return [value, *(o for k, v in value.items() if k != "_links" for o in objects(v))]

    for target in objects(items):
        target["plantedSecret"] = VALUE
        (path,) = _found(command, items).secret_like
        assert path.rsplit(".", 1)[-1] in ("plantedSecret", "<key>")
        del target["plantedSecret"]
