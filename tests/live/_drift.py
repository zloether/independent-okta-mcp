"""Check 3's key comparison (plan 8.2.1): an item's keys against the pinned spec's schema. Pure,
so `tests/test_live_drift.py` checks it offline.

The item is walked beside its schema, not compared with `Response.fields`: those stop at arrays
and hold only what every variant of a polymorphic schema has, both of which would hide keys here.
Every variant counts (`allOf`, `oneOf`, `anyOf`, a discriminator's mapping), so a key is
undocumented only if no variant has it.
"""

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, cast

from okta_mcp.exec.output import REDACTED
from okta_mcp.registry.loader import Command
from okta_mcp.registry.spec import SPEC_JSON, Resolver

SECRET_LIKE = re.compile(
    r"secret|password|passwd|passcode|private|(api|access|signing|encryption)_?key|credential|^key$"
    r"|tokens?$|token_?value",
    re.IGNORECASE,
)
_VALUE = re.compile(r"value|hash", re.IGNORECASE)
"""Keys that hold the secret itself inside any secret-like object (`credentials: {value: …}`)."""
_METADATA = frozenset(
    {
        "id",
        "kid",
        "name",
        "label",
        "type",
        "status",
        "created",
        "createdBy",
        "lastUpdated",
        "lastUpdatedBy",
        "expiresAt",
        "alg",
        "kty",
        "use",
        "provider",
        "userName",
        "scheme",
        "template",
    }
)
"""Keys that don't hold the secret inside a secret-like object the spec doesn't describe. Any other
string there counts: nothing says which key holds it."""
_ADDRESS = re.compile(r"[^@\s:/]+@[^@\s:/]+\.[^@\s:/.]+")
_NUMERIC = re.compile(r"(key|tokens?|value|hash)$", re.IGNORECASE)
"""Names whose number may be the secret inside a secret-like object; `SECRET_LIKE` names always."""
_SETTING = re.compile(
    r"^((max|min)(?=[A-Z_])|(MAX|MIN)_)(?!.*(?i:key|token|secret|password|passwd|passcode)$)"
    r"|(Days|Hours|Minutes|Seconds|Count|Length|Age|Limit|Size|Attempts|Version|At|Time|Date|Expiry"
    r"|History|Interval|Lifetime|Priority"
    r"|_(?i:days|hours|minutes|seconds|count|length|age|limit|size|attempts|version|at|time|date"
    r"|expiry|history|interval|lifetime|priority))$"
)
"""Secret-like names whose number is a setting or a time (`passwordExpiryDays`). Whole words, so not
`mintedToken` or `privateAccount`."""
_FIELD_TYPES = frozenset({"string", "boolean", "integer", "number", "array", "object"})
_NOT_SECRET = frozenset({"passwordChanged", "passwordField", "passwordSelector"})
"""Secret-like names whose values aren't secrets: a time, and the CSS selectors of a sign-in page's
fields (SWA apps' `settings.app`). The spec documents each under some object, but Okta also returns
them where it doesn't. Exact names only: anything else is judged by a person first. Clears a name
wherever it is found."""
_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$:#-]{0,63}")
"""A key that is a name. Any other (an email, a URL, a sentence) may be data: a map's key."""
_DIGITS = 6
"""A key with this many digits may be an ID or a token, not a name."""
_LINKS = "_links"
"""Skipped at any depth: relation names (`resetPassword`) over URLs, whose secret parameters
`scrub.yaml`'s `query_params` covers."""
_EMBEDDED = "_embedded"
"""Looked into for secrets, but its keys aren't drift: the spec leaves most of it open."""


@dataclass
class Drift:
    """Dotted key paths (arrays leave no mark). Never values."""

    new: set[str] = field(default_factory=set[str])
    """Undocumented keys of an object whose keys the spec lists. Not looked for in a free-form
    object (a map, or a profile open to custom attributes), where the spec promises nothing."""
    secret_like: set[str] = field(default_factory=set[str])
    """Undocumented keys, free-form objects' included, with a secret-like name (or inside an object
    with one) and a value that isn't redacted."""


class Schemas:
    def __init__(self, spec: Mapping[str, Any]) -> None:
        self._spec = spec
        self._resolver = Resolver(spec)

    def item(self, command: Command) -> list[dict[str, Any]]:
        """The schemas of one item `command` returns."""
        op = self._spec["paths"][command.op().path]["get"]
        ok = self._resolver.deref(op["responses"]["200"])
        root = self.variants([ok["content"]["application/json"]["schema"]])
        key = command.entry.items_key
        # Under `response_override: wrapped` the spec has no `items_key`: the root is the item.
        return (self.member(root, key) or root) if key else root

    def variants(self, nodes: Iterable[Any]) -> list[dict[str, Any]]:
        """Every schema an object at one of `nodes` may have, with arrays read as their items (a
        list and its elements are one place in a path)."""
        out: dict[int, dict[str, Any]] = {}
        todo = list(nodes)
        while todo:
            schema = self._resolver.schema(todo.pop())
            if schema is None or id(schema) in out:
                continue
            out[id(schema)] = schema
            for union in ("allOf", "oneOf", "anyOf"):
                todo += schema.get(union, [])
            mapping = schema.get("discriminator", {}).get("mapping", {})
            todo += [{"$ref": ref} for ref in mapping.values()]
            if "items" in schema:
                todo.append(schema["items"])
        return list(out.values())

    def member(self, schemas: Iterable[dict[str, Any]], key: str) -> list[dict[str, Any]]:
        """The schemas of `key`'s value; empty if none of `schemas` names it."""
        return self.variants(
            s["properties"][key] for s in schemas if key in s.get("properties", {})
        )


def load_schemas() -> Schemas:
    return Schemas(json.loads(SPEC_JSON.read_bytes()))


def drift(items: Iterable[Any], schemas: Schemas, item: list[dict[str, Any]]) -> Drift:
    """What `items`, as the server returned them, hold that `item` (`Schemas.item`) doesn't."""
    found = Drift()
    for value in items:
        _walk(value, schemas, item, "", found, report=True, inside=None)
    return found


def _walk(
    value: Any,
    schemas: Schemas,
    here: list[dict[str, Any]],
    path: str,
    found: Drift,
    *,
    report: bool,
    inside: Literal["described", "undescribed"] | None,
) -> None:
    # `inside`: under a secret-like key, at any depth, whose object the spec describes or not. Once
    # undescribed, it stays so.
    if isinstance(value, list):
        for v in cast(list[Any], value):
            _walk(v, schemas, here, path, found, report=report, inside=inside)
        return
    if not isinstance(value, dict):
        return
    listed = any(s.get("properties") for s in here)
    more = [
        s["additionalProperties"] for s in here if s.get("additionalProperties", False) is not False
    ]
    # `additionalProperties` with a schema makes the object a map: its other keys are data.
    values = [m for m in more if isinstance(m, dict) and m]
    for key, v in cast(dict[str, Any], value).items():
        if key == _LINKS:
            continue
        documented = any(key in s.get("properties", {}) for s in here)
        secret = key not in _NOT_SECRET and SECRET_LIKE.search(key) is not None
        # A map's key is data, but one that fails the check has to be named to be judged.
        named = documented or (
            _NAME.fullmatch(key)
            and sum(c.isdigit() for c in key) < _DIGITS
            and (secret or not values)
        )
        name = key if named else "<key>"
        at = f"{path}.{name}" if path else name
        if not documented:
            judged = (
                secret
                or (inside and _VALUE.fullmatch(key))
                or (inside == "undescribed" and key not in _METADATA)
            )
            # Inside a secret-like object, a number under any other name is a setting too.
            numbers = (secret or _NUMERIC.search(key)) and not _SETTING.search(key)
            if judged and key not in _NOT_SECRET and _exposed(v, numbers=numbers):
                found.secret_like.add(at)
            if report and listed and not more and key != _EMBEDDED:
                found.new.add(at)
        members = schemas.member(here, key) if documented else schemas.variants(values)
        if key == "credentials" and inside is None:
            v = _without_addresses(v)
        if inside == "undescribed" or not (secret or inside):
            below = inside
        elif any(s.get("properties") for s in members) or _field_definition(path, v):
            below = "described"
        else:
            below = "undescribed"
        _walk(
            v,
            schemas,
            members,
            at,
            found,
            # An undocumented key is reported once, not again for each key under it.
            report=report and documented and key != _EMBEDDED,
            inside=below,
        )


def _without_addresses(credentials: Any) -> Any:
    """A user's `credentials` less the addresses in `emails` (`value`), which aren't secrets: Okta
    returns them though the spec doesn't have them. Anything else there is judged."""
    if not isinstance(credentials, dict):
        return credentials
    held = cast(dict[str, Any], credentials)
    emails = held.get("emails")
    if not isinstance(emails, list):
        return held
    return held | {"emails": [_without_address(e) for e in cast(list[Any], emails)]}


def _without_address(email: Any) -> Any:
    if not isinstance(email, dict):
        return email
    held = cast(dict[str, Any], email)
    value = held.get("value")
    if isinstance(value, str) and _ADDRESS.fullmatch(value):
        return {k: v for k, v in held.items() if k != "value"}
    return held


def _field_definition(path: str, value: Any) -> bool:
    """`value`, a member of the object at `path`, is a JSON Schema's description of a field
    (`properties: {token: {type: string, title: …}}`), not the field's value."""
    if not isinstance(value, dict) or path.rsplit(".", 1)[-1] != "properties":
        return False
    kind = cast(dict[str, Any], value).get("type")
    return isinstance(kind, str) and kind in _FIELD_TYPES


def _exposed(value: Any, *, numbers: object) -> bool:
    """A value that could be the secret: a non-empty string or (with `numbers`) a number, or a list
    with one. Not a boolean (`passwordChangeRequired`), and not an object, whose own keys are
    judged (`inside`)."""
    if isinstance(value, list):
        return any(_exposed(v, numbers=numbers) for v in cast(list[Any], value))
    if isinstance(value, bool):
        return False
    if isinstance(value, int | float):
        return bool(numbers)
    return isinstance(value, str) and value not in ("", REDACTED)
