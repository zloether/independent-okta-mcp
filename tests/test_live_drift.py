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
    ],
)
def test_an_undocumented_secret_like_key_is_new_and_secret(item: Any, path: str) -> None:
    assert _drift(item) == ({path}, {path})


@pytest.mark.parametrize(
    ("item", "path"),
    [
        ({"profile": {"vpnPassword": VALUE}}, "profile.vpnPassword"),
        ({"profile": {"a": [{"b": {"api_key": VALUE}}]}}, "profile.a.b.api_key"),
        ({"labels": {"credentialNote": VALUE}}, "labels.credentialNote"),
        ({"labels": {"x": {"password": VALUE}}}, "labels.x.password"),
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


@pytest.mark.parametrize("value", [None, "", REDACTED, True, False, [], [REDACTED], {}])
def test_a_secret_like_key_that_holds_no_secret_is_only_new(value: Any) -> None:
    assert _drift({"config": {"newPassword": value}}) == ({"config.newPassword"}, set())


def test_names_judged_not_secret_are_only_new() -> None:
    assert _drift({"config": {"passwordChanged": "2026-01-01T00:00:00.000Z"}}) == (
        {"config.passwordChanged"},
        set(),
    )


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

    def objects(value: Any, path: tuple[str, ...] = ()) -> list[tuple[str, dict[str, Any]]]:
        if isinstance(value, list):
            return [o for v in value for o in objects(v, path)]
        if not isinstance(value, dict):
            return []
        nested = [o for k, v in value.items() if k != "_links" for o in objects(v, (*path, k))]
        return [(".".join((*path, "plantedSecret")), value), *nested]

    spots = objects(items)
    for _, target in spots:
        target["plantedSecret"] = VALUE
    assert len(_found(command, items).secret_like) == len({path for path, _ in spots})
