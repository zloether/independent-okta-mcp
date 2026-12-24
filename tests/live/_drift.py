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
from typing import Any, cast

from okta_mcp.exec.output import REDACTED
from okta_mcp.registry.loader import Command
from okta_mcp.registry.spec import SPEC_JSON, Resolver

SECRET_LIKE = re.compile(
    r"secret|password|passwd|private|api_?key|credential|^key$|token$|token_?value",
    re.IGNORECASE,
)
_HOLDS_VALUE = re.compile(r"^(value|hash)$", re.IGNORECASE)
"""Undocumented keys that would hold the secret itself inside a secret-like object the spec has
(`credentials: {value: …}`)."""
_METADATA = (
    "id|kid|name|label|type|status|created|createdBy|lastUpdated|lastUpdatedBy|expiresAt|alg|kty"
    "|use|provider|userName|scheme|template"
)
"""Keys that don't hold the secret inside a secret-like object the spec doesn't have. Any other
string there counts: nothing says which key holds it."""
_NOT_METADATA = re.compile(rf"(?!(?:{_METADATA})$)")
_NOT_SECRET = frozenset({"passwordChanged", "passwordField", "passwordSelector"})
"""Secret-like names whose values aren't secrets: a time, and the CSS selectors of a sign-in page's
fields (SWA apps' `settings.app`). The spec documents each under some object, but Okta also returns
them where it doesn't. Exact names only: anything else is judged by a person first."""
_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$:#-]{0,63}")
"""A key that is a name. Any other (an email, a URL, a sentence) may be data: a map's key."""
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
    inside: re.Pattern[str] | None,
) -> None:
    # `inside`: under a secret-like key, the undocumented keys here that would hold the secret.
    if isinstance(value, list):
        for v in cast(list[Any], value):
            _walk(v, schemas, here, path, found, report=report, inside=inside)
        return
    if not isinstance(value, dict):
        return
    parent = path.rsplit(".", 1)[-1]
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
        named = _NAME.fullmatch(key) and (documented or not values)
        name = key if named else "<key>"
        at = f"{path}.{name}" if path else name
        secret = key not in _NOT_SECRET and SECRET_LIKE.search(key) is not None
        if not documented:
            if (secret and _exposed(v)) or (
                inside and inside.match(key) and _exposed(v) and not _number(v)
            ):
                found.secret_like.add(at)
            if report and listed and not more and key != _EMBEDDED:
                found.new.add(at)
        if secret:
            # A JSON Schema's `properties` are field definitions (`token: {title: …}`), not values.
            below = _HOLDS_VALUE if documented or parent == "properties" else _NOT_METADATA
        else:
            # Still inside an undocumented one, however deep; a documented one's own children only.
            below = inside if inside is _NOT_METADATA else None
        _walk(
            v,
            schemas,
            schemas.member(here, key) if documented else schemas.variants(values),
            at,
            found,
            # An undocumented key is reported once, not again for each key under it.
            report=report and documented and key != _EMBEDDED,
            inside=below,
        )


def _number(value: Any) -> bool:
    """A number names a setting inside a secret-like object (`passwordPolicy: {minLength: 8}`)."""
    return isinstance(value, int | float)


def _exposed(value: Any) -> bool:
    """A value that could be the secret: a number or non-empty string, or a list with one. Not a
    boolean (`passwordChangeRequired`), and not an object, whose own keys are judged (`inside`)."""
    if isinstance(value, list):
        return any(_exposed(v) for v in cast(list[Any], value))
    return not isinstance(value, bool | dict) and value not in (None, "", REDACTED)
