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
    r"secret|password|passwd|private|apikey|api_key|credential|^key$|^token$|_token$|token_value",
    re.IGNORECASE,
)
_HOLDS_VALUE = re.compile(r"^(value|hash)$", re.IGNORECASE)
"""Keys that hold the secret itself inside a secret-like object (`privateKey: {value: …}`)."""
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
    object (a custom profile, a map), where the spec promises nothing."""
    secret_like: set[str] = field(default_factory=set[str])
    """Undocumented keys, free-form objects' included, with a secret-like name and a value that
    isn't redacted."""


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
        _walk(value, schemas, item, "", found, report=True, in_secret=False)
    return found


def _walk(
    value: Any,
    schemas: Schemas,
    here: list[dict[str, Any]],
    path: str,
    found: Drift,
    *,
    report: bool,
    in_secret: bool,
) -> None:
    if isinstance(value, list):
        for v in cast(list[Any], value):
            _walk(v, schemas, here, path, found, report=report, in_secret=in_secret)
        return
    if not isinstance(value, dict):
        return
    listed = any(s.get("properties") for s in here)
    # A map: its other keys are data, as `additionalProperties` with a schema says.
    values = [
        s["additionalProperties"] for s in here if isinstance(s.get("additionalProperties"), dict)
    ]
    for key, v in cast(dict[str, Any], value).items():
        if key == _LINKS:
            continue
        name = key if _NAME.fullmatch(key) else "<key>"
        at = f"{path}.{name}" if path else name
        documented = any(key in s.get("properties", {}) for s in here)
        secret = False
        if not documented:
            secret = key not in _NOT_SECRET and SECRET_LIKE.search(key) is not None
            if (secret or (in_secret and _HOLDS_VALUE.match(key))) and _exposed(v):
                found.secret_like.add(at)
            if report and listed and not values and key != _EMBEDDED:
                found.new.add(at)
        _walk(
            v,
            schemas,
            schemas.member(here, key) if documented else schemas.variants(values),
            at,
            found,
            # An undocumented key is reported once, not again for each key under it.
            report=report and documented and key != _EMBEDDED,
            in_secret=secret,
        )


def _exposed(value: Any) -> bool:
    """A value that could be the secret: a number or non-empty string, or a list with one. Not a
    boolean (`passwordChangeRequired`), and not an object, whose own keys are judged."""
    if isinstance(value, list):
        return any(_exposed(v) for v in cast(list[Any], value))
    return not isinstance(value, bool | dict) and value not in (None, "", REDACTED)
