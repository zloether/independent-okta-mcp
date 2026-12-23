"""Load the policy file and check it against the registry (design §9.3).

Every error is collected and reported at once; any error fails the load, so the server doesn't
start on a policy that is only partly understood. Patterns are expanded here, once, against
the registry the server runs with: a command added to the registry later is granted by an
existing wildcard only if it is `normal`, or its domain is in the role's `include_sensitive`.
"""

import functools
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml
from pydantic import ValidationError

from okta_mcp.exec.authorize import covered
from okta_mcp.exec.output import FieldLimit, ScrubRules, field_limit, load_scrub
from okta_mcp.policy.expression import scrubbed
from okta_mcp.policy.model import (
    WILDCARD,
    FieldPatterns,
    Grant,
    Patterns,
    Policy,
    PolicyFile,
    Role,
    RoleEntry,
)
from okta_mcp.registry.loader import Registry, UniqueKeyLoader
from okta_mcp.registry.model import SameData

_EVERYWHERE = frozenset({WILDCARD})


class PolicyError(Exception):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("\n".join(errors))
        self.errors = errors


def load_policy(path: Path, registry: Registry, scrub: ScrubRules | None = None) -> Policy:
    """Raises `PolicyError` on a missing, unreadable or invalid file."""
    try:
        doc = yaml.load(path.read_bytes(), Loader=UniqueKeyLoader)  # noqa: S506
    except (OSError, yaml.YAMLError) as e:
        raise PolicyError([f"{path.name}: {e}"]) from e
    try:
        return build_policy(doc, registry, scrub)
    except PolicyError as e:
        raise PolicyError([f"{path.name}: {m}" for m in e.errors]) from e


@functools.cache
def _packaged_scrub() -> ScrubRules:
    return load_scrub()


def build_policy(doc: Any, registry: Registry, scrub: ScrubRules | None = None) -> Policy:
    """`doc` is the parsed YAML. `scrub` defaults to the packaged `scrub.yaml`; startup
    passes the rules the executor redacts with."""
    if scrub is None:
        scrub = _packaged_scrub()
    try:
        parsed = PolicyFile.model_validate(doc)
    except ValidationError as e:
        raise PolicyError(
            [f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors()]
        ) from e

    errors: list[str] = []
    for name, entry in parsed.roles.items():
        where = f"roles.{name}"
        errors.extend(_unknown(f"{where}.allow", entry.allow, registry))
        errors.extend(_unknown(f"{where}.deny", entry.deny, registry))
        errors.extend(
            _unknown(f"{where}.fields", {d: tuple(c) for d, c in entry.fields.items()}, registry)
        )
        errors.extend(
            f"{where}.include_sensitive: unknown domain {d!r}"
            for d in entry.include_sensitive
            if d != WILDCARD and d not in registry.domains
        )
        errors.extend(
            f"{where}.search_attributes: {a!r} is redacted in results, so no role can search on it"
            for a in entry.search_attributes
            if a != WILDCARD and scrubbed(a, scrub)
        )
    if errors:
        raise PolicyError(errors)

    roles: dict[str, Role] = {}
    for name, entry in parsed.roles.items():
        allow, allow_raised = _allowed(entry, frozenset(entry.include_sensitive), registry)
        roles[name] = Role(
            name=name,
            groups=frozenset(entry.groups),
            allow=allow,
            allow_raised=allow_raised,
            deny=_with_same_data(_expand(entry.deny, registry, _EVERYWHERE), registry),
            search_attributes=frozenset(entry.search_attributes),
            fields=_limits(entry.fields, allow, registry),
        )
    return Policy(MappingProxyType(roles), tuple(_warnings(parsed, roles, registry)), scrub)


EMBEDDED_ROLE = "embedded"
EMBEDDED_GROUP = "embedded"
"""The one group every embedded-mode principal holds. Not an Okta group ID, so a policy file
can never name it (`RoleEntry` takes IDs only)."""


def embedded_policy(registry: Registry, scrub: ScrubRules) -> Policy:
    """Embedded mode's ceiling (`okta_mcp.embed`): one role that allows every command, which
    each request's grant snapshot (`Principal.grants`) then narrows and the embedder's
    authorizer decides per call. It grants no sensitivity-raising argument, so those are refused
    for every caller. It allows any attribute in an expression that results don't redact (`*`):
    the executor then refuses one that names a field the call's field limit hides
    (`exec.authorize.within_limit`)."""
    every = frozenset(
        (d.name, c.name) for d in registry.domains.values() for c in d.commands.values()
    )
    role = Role(
        name=EMBEDDED_ROLE,
        groups=frozenset({EMBEDDED_GROUP}),
        allow=every,
        allow_raised=frozenset(),
        deny=frozenset(),
        search_attributes=frozenset({WILDCARD}),
        fields=MappingProxyType({}),
    )
    return Policy(roles=MappingProxyType({EMBEDDED_ROLE: role}), warnings=(), scrub=scrub)


def _unknown(where: str, patterns: Patterns, registry: Registry) -> list[str]:
    errors: list[str] = []
    for domain, commands in patterns.items():
        if domain == WILDCARD:
            continue
        if domain not in registry.domains:
            errors.append(f"{where}: unknown domain {domain!r}")
            continue
        known = registry.domains[domain].commands
        errors.extend(
            f"{where}.{domain}: unknown command {c!r}"
            for c in commands
            if c != WILDCARD and c not in known
        )
    return errors


def _both(first: FieldLimit | None, second: FieldLimit | None) -> FieldLimit | None:
    """What both limits return. Paths are compared by what they cover, so `actor` in one and
    `actor.id` in the other leave `actor.id`: one author writes both, at different depths."""
    if first is None or second is None:
        return second if first is None else first
    kept = [p for p in first if covered(".".join(p), second)]
    seen = {tuple(k.lower() for k in p) for p in kept}
    kept += [
        p for p in second if covered(".".join(p), first) and tuple(k.lower() for k in p) not in seen
    ]
    return tuple(kept)


def _moved(limit: FieldLimit | None, same: SameData) -> FieldLimit | None:
    """`limit`, on the items of `same.command`, as paths of the command that has `same`."""
    if limit is None:
        return None
    under = () if same.under is None else tuple(same.under.split("."))
    return (*((*under, *path) for path in limit), *field_limit(same.own))


def _limits(
    fields: FieldPatterns, allow: frozenset[Grant], registry: Registry
) -> MappingProxyType[Grant, FieldLimit]:
    """`Role.fields`: each allowed command's limit, from its own entry or its domain's `*`. A
    composite that reshapes another command's items (`fields_of`), or a command that returns the
    same data another way (`same_data_as`), is also held to the role's limit on that command, so
    a field hidden there can't be read through it."""

    def own(domain: str, command: str) -> FieldLimit | None:
        commands = fields.get(domain, {})
        paths = commands.get(command, commands.get(WILDCARD))
        return None if paths is None else field_limit(paths)

    out: dict[Grant, FieldLimit] = {}
    for domain, command in allow:
        limit = own(domain, command)
        entry = registry.domains[domain].commands[command].entry
        if entry.fields_of is not None:
            limit = _both(limit, own(domain, entry.fields_of))
        if entry.same_data_as is not None:
            limit = _both(
                limit, _moved(own(domain, entry.same_data_as.command), entry.same_data_as)
            )
        if limit is not None:
            out[(domain, command)] = limit
    return MappingProxyType(out)


def _expand(
    patterns: Patterns, registry: Registry, sensitive: frozenset[str], *, plain: bool = True
) -> frozenset[Grant]:
    """A wildcard matches a sensitive command only in the domains in `sensitive` (`*`: all);
    a command named outright is matched whatever its sensitivity. With `plain` false, a
    wildcard matches nothing outside those domains (`Role.allow_raised`)."""
    grants: set[Grant] = set()
    for domain, commands in patterns.items():
        for pattern in commands:
            if pattern != WILDCARD:
                grants.add((domain, pattern))
                continue
            domains = (
                registry.domains.values() if domain == WILDCARD else [registry.domains[domain]]
            )
            grants.update(
                (d.name, c.name)
                for d in domains
                for c in d.commands.values()
                if (plain and c.sensitivity == "normal")
                or WILDCARD in sensitive
                or d.name in sensitive
            )
    return frozenset(grants)


def _with_same_data(grants: frozenset[Grant], registry: Registry) -> frozenset[Grant]:
    """`grants` and every command that reads the items of one of them another way (a composite's
    `fields_of`, a simple command's `same_data_as`): what a `deny` takes away and a `fields`
    entry limits, so neither is undone by that other way."""
    return grants | {
        (domain, c.name)
        for domain in {d for d, _ in grants}
        for c in registry.domains[domain].commands.values()
        if (domain, c.entry.fields_of) in grants
        or (c.entry.same_data_as and (domain, c.entry.same_data_as.command) in grants)
    }


def _allowed(
    entry: RoleEntry, include: frozenset[str], registry: Registry
) -> tuple[frozenset[Grant], frozenset[Grant]]:
    """(`Role.allow`, `Role.allow_raised`) for the role with `include` as its
    `include_sensitive`."""
    return (
        _expand(entry.allow, registry, include),
        _expand(entry.allow, registry, include, plain=False),
    )


def _warnings(parsed: PolicyFile, roles: dict[str, Role], registry: Registry) -> list[str]:
    warnings: list[str] = []
    allowed_by_any = frozenset[Grant]().union(*(r.allow for r in roles.values()))
    for name, entry in parsed.roles.items():
        where = f"roles.{name}"
        role = roles[name]
        include = frozenset(entry.include_sensitive)
        if WILDCARD in include:
            warnings.append(
                f'{where}.include_sensitive: "*" lets this role\'s wildcards match sensitive '
                "commands in every domain"
            )
        warnings.extend(
            f"{where}.include_sensitive: {d!r} has no effect (no wildcard in this role's allow "
            "reaches a command there that isn't granted in full already)"
            for d in entry.include_sensitive
            if _allowed(entry, include - {d}, registry) == (role.allow, role.allow_raised)
        )
        for domain, commands in entry.allow.items():
            if WILDCARD in commands and not _expand({domain: (WILDCARD,)}, registry, include):
                warnings.append(
                    f'{where}.allow.{domain}: "*" grants nothing (every command there is '
                    "sensitive; name them, or add the domain to include_sensitive)"
                )
        for domain, commands in entry.deny.items():
            warnings.extend(
                f"{where}.deny.{domain}: {c!r} matches nothing any role allows"
                for c in commands
                if not _with_same_data(_expand({domain: (c,)}, registry, _EVERYWHERE), registry)
                & allowed_by_any
            )
        if not role.allow - role.deny:
            warnings.append(f"{where}: grants nothing (its deny covers all of its allow)")
        for domain, commands in entry.fields.items():
            warnings.extend(
                f"{where}.fields.{domain}: {c!r} has no effect (this role doesn't allow it)"
                for c in commands
                if not _with_same_data(_expand({domain: (c,)}, registry, _EVERYWHERE), registry)
                & (role.allow - role.deny)
            )
        if role.search_attributes and not any(
            arg.arg_rule is not None and arg.arg_rule.attribute_expression
            for domain, command in role.allow - role.deny
            for arg in registry.domains[domain].commands[command].entry.args.values()
        ):
            warnings.append(
                f"{where}.search_attributes: has no effect (no command this role allows "
                "takes a search, filter or sort expression)"
            )
    return warnings
