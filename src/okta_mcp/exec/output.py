"""Per-item output options (design §7.2, T1 D4-D6): secret scrub → field limit → `links` →
`select`/view or prune.

Scrubbing always runs first, on the whole item, so no later option can expose a scrubbed field.
The field limit (embedded mode's `Allow.fields`, `okta_mcp.embed`) runs next, for the same
reason: `select`, `"*"` and `links` only ever choose from what is left.
"""

import re
from dataclasses import dataclass, replace
from functools import cached_property
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import Annotated, Any, Literal, cast

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from okta_mcp.registry.loader import UniqueKeyLoader, link_href
from okta_mcp.registry.schema import InvalidArguments

SCRUB = files("okta_mcp") / "data" / "scrub.yaml"
REDACTED = "[redacted]"
WHOLE = "*"
_Kind = Literal["any", "string", "url"]
# Strict, so nothing after the host can be read as part of it (`https://host\\secret`).
_ORIGIN = re.compile(
    r"(?P<scheme>(?i:https?))://(?:(?P<user>[^/?#\\@]*)@)?"
    r"(?P<host>(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?)(?P<rest>(?:[/?#].*)?)",
    re.DOTALL,
)


class ScrubError(Exception):
    pass


# Dotted keys, no wildcards: a `*` segment would be a literal key and silently match nothing.
# `\s` is excluded, so `$` can't let a trailing newline through.
_Path = Annotated[str, Field(pattern=r"^[^.\s*]+(\.[^.\s*]+)*$")]


_Param = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")]


class _ScrubFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    paths: tuple[_Path, ...] = Field(min_length=1)
    strings: tuple[_Path, ...] = ()
    urls: tuple[_Path, ...] = ()
    query_params: tuple[_Param, ...] = ()


@dataclass(frozen=True)
class ScrubRules:
    paths: tuple[tuple[str, ...], ...]
    """Lower-cased key chains; the value is redacted whatever its type."""
    strings: tuple[tuple[str, ...], ...] = ()
    """Lower-cased key chains; the value is redacted only if it is a string."""
    urls: tuple[tuple[str, ...], ...] = ()
    """Lower-cased key chains; the value is a URL that may carry a secret anywhere past its host
    (`url_origin`)."""
    query_params: tuple[str, ...] = ()
    """Lower-cased URL query parameter names whose value is redacted in any string, at any
    key: a URL in a free-form field (System Log `debugData.url`) can carry a one-time token
    no key-based rule sees."""

    @cached_property
    def query_pattern(self) -> re.Pattern[str] | None:
        if not self.query_params:
            return None

        # Any character of a name may arrive percent-encoded (`%63ode`, `id%5Ftoken`), at
        # any depth; names are ASCII identifiers, so each is one byte.
        # Names are lower-cased when loaded, and `(?i)` makes only the hex digits caseless:
        # a letter's upper- and lower-case codes (`%53`, `%73`) both have to be listed.
        def char(c: str) -> str:
            codes = "|".join(sorted({f"{ord(c.lower()):02X}", f"{ord(c.upper()):02X}"}))
            return rf"(?:{re.escape(c)}|%(?:25)*(?:{codes}))"

        names = "|".join("".join(char(c) for c in p) for p in sorted(self.query_params))
        # A name counts where it isn't part of a longer name or a qualified one: not after a
        # plain letter, digit, `_` or `.` (Okta expressions always qualify, as in
        # `user.code=="x"`, so they come back intact), or after any percent-encoded byte (a
        # URL nested in another's query: `%3Fcode%3D…`, `%253Fcode%253D…`) or a backslash
        # escape (`\u0026code=`, `\ncode=` in JSON-escaped text). Then `=`, plain or encoded,
        # and the value up to the next *plain* `&`, `#` or whitespace. Quotes and `;` don't end
        # it: clients send them unencoded, and current URL parsers don't split on `;`. Every
        # earlier rule's separators (`?&;#`, a line start, an encoded separator) still count,
        # so whatever they redacted is redacted at least as far; the cost is over-redaction
        # (the rest of a nested URL, `token=…` in prose up to the next space).
        sep = (
            r"(?:%(?:25)*[0-9A-F]{2}|\\(?:u[0-9A-F]{4}|x[0-9A-F]{2}|[bnrtfv])"
            # ASCII only: under `(?i)` the class would also match U+017F, U+0131 and U+212A.
            r"|(?-i:(?<![A-Za-z0-9_.])))"
        )
        eq = r"(?:=|%(?:25)*3D)"
        return re.compile(rf"(?i)({sep}(?:{names}){eq})[^&#\s]*")

    @cached_property
    def chains(self) -> tuple[tuple[tuple[str, ...], _Kind], ...]:
        """(key chain, kind) for every rule."""
        return (
            *((p, "any") for p in self.paths),
            *((p, "string") for p in self.strings),
            *((p, "url") for p in self.urls),
        )

    def adding(self, paths: tuple[str, ...]) -> "ScrubRules":
        """These rules and `paths`, dotted (one command's own, `CommandEntry.redact`)."""
        if not paths:
            return self
        return replace(self, paths=self.paths + tuple(tuple(p.lower().split(".")) for p in paths))

    @cached_property
    def starts(self) -> dict[str, tuple[int, ...]]:
        """First key → indices into `chains` starting with it, so a key isn't tested against
        every rule."""
        starts: dict[str, list[int]] = {}
        for c, (chain, _) in enumerate(self.chains):
            starts.setdefault(chain[0], []).append(c)
        return {k: tuple(v) for k, v in starts.items()}


def load_scrub(path: Traversable = SCRUB) -> ScrubRules:
    """Raises `ScrubError` on a missing, malformed or empty file: the server must not start."""
    try:
        doc = yaml.load(path.read_bytes(), Loader=UniqueKeyLoader)  # noqa: S506
        parsed = _ScrubFile.model_validate(doc)
    except (OSError, yaml.YAMLError, ValidationError) as e:
        raise ScrubError(f"{path.name}: {e}") from e
    return ScrubRules(
        tuple(tuple(p.lower().split(".")) for p in parsed.paths),
        tuple(tuple(p.lower().split(".")) for p in parsed.strings),
        tuple(tuple(p.lower().split(".")) for p in parsed.urls),
        tuple(p.lower() for p in parsed.query_params),
    )


def url_origin(value: Any) -> Any:
    """A URL cut to its scheme, host and port: the rest (user info, path, query, fragment) can
    be the credential, as in a chat webhook's path. Anything not plainly an http(s) URL is
    redacted whole; `None` and `""` stay, as nothing was sent to hide."""
    if value is None or value == "":
        return value
    found = _ORIGIN.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        return REDACTED
    scheme, host, rest = found.group("scheme", "host", "rest")
    hidden = found.group("user") is not None or rest not in ("", "/")
    return f"{scheme}://{host}" + (f"/{REDACTED}" if hidden else rest)


def scrub(value: Any, rules: ScrubRules) -> Any:
    """A copy of `value` with every value at a `rules` path replaced by `REDACTED`, and the
    value of every `rules.query_params` parameter in a string's URL query."""
    return _scrub(value, rules, ())


def _scrub(value: Any, rules: ScrubRules, partial: tuple[tuple[int, int], ...]) -> Any:
    # `partial` holds (index into `rules.chains`, keys matched so far) for chains that are under
    # way here.
    if isinstance(value, list):
        return [_scrub(v, rules, partial) for v in cast(list[Any], value)]
    if isinstance(value, str):
        pattern = rules.query_pattern
        if pattern is None or ("=" not in value and "%" not in value):
            return value
        # An empty value stays empty: nothing was sent to hide.
        return pattern.sub(lambda m: m.group(1) + (REDACTED if m.end() > m.end(1) else ""), value)
    if not isinstance(value, dict):
        return value
    chains, starts = rules.chains, rules.starts
    out: dict[str, Any] = {}
    for key, v in cast(dict[str, Any], value).items():
        k = key.lower()
        advanced = [(c, n + 1) for c, n in partial if chains[c][0][n] == k]
        advanced += [(c, 1) for c in starts.get(k, ())]
        complete = [chains[c][1] for c, n in advanced if n == len(chains[c][0])]
        if "any" in complete or ("string" in complete and isinstance(v, str)):
            out[key] = REDACTED
        elif "url" in complete:
            out[key] = url_origin(v)
        else:
            out[key] = _scrub(v, rules, tuple((c, n) for c, n in advanced if n < len(chains[c][0])))
    return out


def strip_links(value: Any) -> Any:
    """A copy of `value` without `_links` at any depth. `_embedded` stays: it carries `expand`."""
    if isinstance(value, list):
        return [strip_links(v) for v in cast(list[Any], value)]
    if isinstance(value, dict):
        return {k: strip_links(v) for k, v in cast(dict[str, Any], value).items() if k != "_links"}
    return value


def prune(value: Any) -> Any:
    """A copy of `value` without object members that are `null`, `{}` or `[]` once pruned
    themselves (T1 D6). Empty strings and array elements stay, so `REDACTED` always survives."""
    if isinstance(value, list):
        return [prune(v) for v in cast(list[Any], value)]
    if not isinstance(value, dict):
        return value
    out: dict[str, Any] = {}
    for k, v in cast(dict[str, Any], value).items():
        v = prune(v)
        if v is not None and v != {} and v != []:
            out[k] = v
    return out


def columns(select: str | None, view: tuple[str, ...] | None) -> tuple[str, ...] | None:
    """The dotted paths to output, or `None` for the whole object. An omitted `select` means the
    command's view; `"*"` means the whole object. Paths aren't checked against the schema, so
    custom profile attributes stay selectable (T1 D5). A repeated path is kept once."""
    if select is None:
        return view
    paths = tuple(p.strip() for p in select.split(","))
    if paths == (WHOLE,):
        return None
    if any(p == WHOLE or any(not s or s != s.strip() for s in p.split(".")) for p in paths):
        raise InvalidArguments(
            "select is '*' or comma-separated dotted paths, e.g. 'id,profile.login'"
        )
    return tuple(dict.fromkeys(paths))


def pick(value: Any, path: str) -> Any:
    """The value at dotted `path`, or `None` if absent. An array on the way maps the rest of the
    path over its elements, so `gateways.value` lists every gateway's value."""
    return _pick(value, path.split("."))


def _pick(value: Any, keys: list[str]) -> Any:
    if not keys:
        return value
    if isinstance(value, list):
        return [_pick(v, keys) for v in cast(list[Any], value)]
    if isinstance(value, dict):
        return _pick(cast(dict[str, Any], value).get(keys[0]), keys[1:])
    return None


FieldLimit = tuple[tuple[str, ...], ...]
"""Allowed dotted paths, split into keys (`field_limit`)."""


def field_limit(paths: tuple[str, ...]) -> FieldLimit:
    """`paths` as a `FieldLimit`. Raises `ValueError` for a path with an empty segment, a
    `*`, or whitespace at either end of a segment: a limit must say exactly what it allows."""
    out: list[tuple[str, ...]] = []
    for path in paths:
        if not isinstance(path, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("a field limit holds dotted path strings")
        keys = tuple(path.split("."))
        if any(not k or k != k.strip() or k == WHOLE for k in keys):
            raise ValueError(f"not a dotted field path: {path!r}")
        out.append(keys)
    return tuple(out)


def limit_fields(value: Any, limit: FieldLimit) -> Any:
    """A copy of `value` with only the members at `limit` paths (and everything under them).
    Keys match ignoring case, as Okta reads attribute names in searches and as the redaction
    rules match, so a limit and an expression can't disagree on what a name means. An array on
    the way applies the rest of the path to each object in it, as `pick` reads it; any other
    value on the way is dropped, and so is a member left with nothing (`None`, `[]` or `{}`),
    so a hidden array's length doesn't show. An empty limit leaves an empty object; a value
    that isn't an object or an array is `None`."""
    if isinstance(value, list):
        kept = (limit_fields(v, limit) for v in cast(list[Any], value))
        return [v for v in kept if v is not None]
    if not isinstance(value, dict):
        return None
    out: dict[str, Any] = {}
    for key, v in cast(dict[str, Any], value).items():
        k = key.lower()
        rest = [p[1:] for p in limit if p[0].lower() == k]
        if not rest:
            continue
        if any(not r for r in rest):
            out[key] = v  # the whole member is allowed
        else:
            narrowed = limit_fields(v, tuple(rest))
            if narrowed is not None and narrowed != [] and narrowed != {}:
                out[key] = narrowed
    return out


def render(
    item: Any,
    rules: ScrubRules,
    *,
    links: bool,
    cols: tuple[str, ...] | None,
    fields: FieldLimit | None = None,
) -> Any:
    """`item` as output: a row of `cols` values (cells keep `null`, so columns never shift), or
    with `cols` `None` the pruned whole object. A `link_href` column is read from the scrubbed
    item whatever `links` says: it is an explicit ask for one URL, which `links: true` would
    show anyway (users get-linked-objects returns nothing else). With `fields`, only those
    paths survive, before anything else reads the item (`limit_fields`)."""
    item = scrub(item, rules)
    if fields is not None:
        item = limit_fields(item, fields)
    stripped = item if links else strip_links(item)
    if cols is None:
        return prune(stripped)
    return [pick(item if link_href(c) else stripped, c) for c in cols]
