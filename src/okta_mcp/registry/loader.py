"""Load `registry/*.yaml` and check it against the spec index (design §6.2 checks 1-6, 8-10).

Every error is collected and reported at once; any error fails the load. Check 7 (resource
guides) lands with the resources in step 3.4.
"""

import itertools
import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from importlib.resources import files
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Any, cast

import yaml
from jsonschema.protocols import Validator
from pydantic import ValidationError

from okta_mcp.registry.model import HANDLER_STRING_MAX, CommandEntry, DomainFile, Sensitivity, Uses
from okta_mcp.registry.schema import build_schema, make_validator, synopsis
from okta_mcp.registry.spec import Operation, SpecIndex

REGISTRY = files("okta_mcp") / "data" / "registry"
# Free-form filters: what they can match decides whether the call reads more than it returns.
_FILTERS = frozenset({"filter", "search", "q"})
# (operationId, query param) pairs reviewed as unable to widen a result: each picks among the
# items the command returns anyway, by a fixed field (a status, a type, an ID, a time window)
# or their order. Every other query param needs an `arg_rule` or `allowed_values` (check 6), so
# one nobody looked at (an `expand` under another name, or a familiar name that means more on
# another operation) can't be exposed without a decision. Before adding a pair, check that the
# param neither adds fields or items (`expand`, `discloseIdentifiers`) nor names an attribute
# (`sortBy`) on that operation.
_NARROWING = frozenset(
    {
        ("getAllCrossAppAccessConnections", "activeAppsOnly"),
        ("getAllCrossAppAccessConnections", "requestingAppId"),
        ("getAllCrossAppAccessConnections", "requestingAppName"),
        ("getAllCrossAppAccessConnections", "resourceAppId"),
        ("getAllCrossAppAccessConnections", "resourceAppName"),
        ("getAllCrossAppAccessConnections", "status"),
        ("getRoleTargetsByUserIdAndRoleId", "assignmentType"),
        ("listAgentPools", "limitPerPoolType"),
        ("listAgentPools", "poolType"),
        ("listAgentPoolsUpdates", "scheduled"),
        ("listApiServiceIntegrationInstances", "type"),
        ("listAssociatedServersByTrustedType", "trusted"),
        ("listEventHooks", "category"),
        ("listEventHooks", "status"),
        ("listGroupPushMappings", "lastUpdated"),
        ("listGroupPushMappings", "sourceGroupId"),
        ("listGroupPushMappings", "status"),
        ("listIdentityProviders", "type"),
        ("listInlineHooks", "type"),
        ("listLogEvents", "since"),
        ("listLogEvents", "until"),
        ("listPolicies", "type"),
        ("listProfileMappings", "sourceId"),
        ("listProfileMappings", "targetId"),
        ("listRealms", "sortOrder"),
        ("listUserGrants", "scopeId"),
        ("listYubikeyOtpTokens", "sortOrder"),
    }
)
# Params whose value names attributes, so `arg_rule: attribute_expression` can check them.
_EXPRESSIONS = frozenset({"filter", "search", "sortBy"})
# Pagination and page size belong to the server (design §7.2), never to the caller.
_RESERVED_QUERY = frozenset({"after", "limit"})
# Dotted ASCII names: `policy/expression.ATTRIBUTE`, which can't be imported here (circular via
# `exec.output`); a test holds the two equal.
_ATTRIBUTE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")


class RegistryError(Exception):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("\n".join(errors))
        self.errors = errors


@dataclass(frozen=True)
class Command:
    domain: str
    name: str
    entry: CommandEntry
    operation: Operation | None
    """None for a handler (composite) command, which has `uses` instead."""
    scope_sets: tuple[frozenset[str], ...]
    """Alternatives, as in `Operation.scope_sets`, with the resolver's scopes added to each. For
    a handler command, the scopes that cover all of its `uses.required` operations."""
    sensitivity: Sensitivity
    """Base sensitivity; `arg_rule`s may raise it per call."""
    is_list: bool
    schema: Mapping[str, Any]
    """JSON Schema for `args` (design §6.3). Nested values are plain dicts: don't change them."""
    synopsis: str
    validator: Validator
    uses: Mapping[str, Operation] = field(default_factory=lambda: MappingProxyType({}))
    """Handler commands: operationId → operation, for every operation the handler may call."""
    fields_op: str | None = None
    """Handler commands with `fields_of`: that command's operationId."""
    optional: frozenset[str] = frozenset()
    """Handler commands: the `uses` it can do without when the service app lacks their scopes."""

    @property
    def handler(self) -> str | None:
        return self.entry.handler

    def op(self) -> Operation:
        """The operation of a simple command. A bug to ask a handler command for one."""
        if self.operation is None:
            raise RuntimeError("a handler command has no single operation")
        return self.operation


@dataclass(frozen=True)
class Domain:
    name: str
    description: str
    commands: Mapping[str, Command]


@dataclass(frozen=True)
class Registry:
    domains: Mapping[str, Domain]


class UniqueKeyLoader(yaml.CSafeLoader):
    """PyYAML keeps the last of duplicate keys; a second `data_classes` or `arg_rule` would
    silently replace the first, so duplicates are errors."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        # Only the keys written here: a merge (`<<: *anchor`) may be overridden, and the base
        # constructor expands it and reports unhashable keys.
        seen: set[Any] = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                continue
            key = cast(Any, self.construct_object(key_node, deep=deep))  # pyright: ignore[reportUnknownMemberType]
            try:
                duplicate = key in seen
            except TypeError:
                continue
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


def link_href(path: str) -> bool:
    """`path` names one top-level link's `href` (`_links.self.href`): the one `_links` path a
    view may hold, and a column `links: false` doesn't blank."""
    keys = path.split(".")
    return len(keys) == 3 and keys[0] == "_links" and keys[2] == "href"


def load_registry(spec: SpecIndex, directory: Traversable = REGISTRY) -> Registry:
    errors: list[str] = []
    docs: dict[str, Any] = {}
    if directory.is_dir():
        for f in sorted(directory.iterdir(), key=lambda f: f.name):
            if f.name.endswith(".yml"):
                errors.append(f"{f.name}: registry files end in .yaml")
            elif f.name.endswith(".yaml"):
                try:
                    docs[f.name] = yaml.load(f.read_bytes(), Loader=UniqueKeyLoader)  # noqa: S506
                except yaml.YAMLError as e:
                    errors.append(f"{f.name}: {e}")
    try:
        registry = build_registry(docs, spec)
    except RegistryError as e:
        raise RegistryError(errors + e.errors) from e
    if errors:
        raise RegistryError(errors)
    return registry


def build_registry(docs: Mapping[str, Any], spec: SpecIndex) -> Registry:
    """`docs` maps file name → parsed YAML."""
    errors: list[str] = []
    domains: dict[str, Domain] = {}
    for filename, doc in docs.items():
        try:
            parsed = DomainFile.model_validate(doc)
        except ValidationError as e:
            for err in e.errors():
                loc = ".".join(str(p) for p in err["loc"])
                errors.append(f"{filename}: {loc}: {err['msg']}")
            continue
        if filename != f"{parsed.domain}.yaml":
            errors.append(f"{filename}: domain {parsed.domain!r} must match the file name")
        if parsed.domain in domains:
            errors.append(f"{filename}: duplicate domain {parsed.domain!r}")
            continue
        commands: dict[str, Command] = {}
        for name, entry in parsed.commands.items():
            where = f"{filename}: {name}"
            cmd_errors: list[str] = []
            command = _command(parsed.domain, name, entry, spec, cmd_errors)
            errors.extend(f"{where}: {e}" for e in cmd_errors)
            if command is not None and not cmd_errors:
                commands[name] = command
        domains[parsed.domain] = Domain(
            parsed.domain, parsed.description, MappingProxyType(commands)
        )
    errors.extend(_check_shared_operations(domains))
    errors.extend(_check_handler_classes(domains))
    errors.extend(_check_fields_of(domains))
    errors.extend(_check_same_data(domains))
    if errors:
        raise RegistryError(errors)
    return Registry(MappingProxyType({n: _with_fields_op(d) for n, d in domains.items()}))


def _command(
    domain: str, name: str, entry: CommandEntry, spec: SpecIndex, errors: list[str]
) -> Command | None:
    if entry.handler is not None:
        return _handler_command(domain, name, entry, spec, errors)
    if entry.operation is None:  # the model requires one of the two
        raise RuntimeError("command without operation or handler")
    # Check 1: the operation exists and is a GET.
    if entry.operation in spec.non_get:
        method = spec.non_get[entry.operation].upper()
        errors.append(f"operation {entry.operation} is {method}; only GET is allowed")
        return None
    op = spec.operations.get(entry.operation)
    if op is None:
        errors.append(f"unknown operation {entry.operation}")
        return None
    _check_args(entry, op, errors)
    scope_sets = _scope_sets(entry, op, spec, errors)
    is_list = _check_shape(entry, op, errors)
    schema = build_schema(entry, op, errors)
    line = synopsis(name, entry.summary, schema, errors)
    return Command(
        domain,
        name,
        entry,
        op,
        scope_sets,
        entry.sensitivity,
        is_list,
        MappingProxyType(schema),
        line,
        make_validator(schema),
    )


def _handler_command(
    domain: str, name: str, entry: CommandEntry, spec: SpecIndex, errors: list[str]
) -> Command | None:
    """A composite command (design §5.6): check 1 (GET only, known) and check 3 (scopes) for
    every operation in `uses`; its schema from the registry args alone."""
    uses = cast(Uses, entry.uses)  # the model requires it with a handler
    ops: dict[str, Operation] = {}
    for op_id in (*uses.required, *uses.optional):
        if op_id in spec.non_get:
            errors.append(f"uses {op_id}: it is {spec.non_get[op_id].upper()}; only GET is allowed")
        elif (op := spec.operations.get(op_id)) is None:
            errors.append(f"uses {op_id}: unknown operation")
        elif not op.scope_sets:
            # No override for handler commands: a scope-less operation exposes nothing.
            errors.append(f"uses {op_id}: declares no oauth2 scopes")
        else:
            ops[op_id] = op
    if len(ops) != len(uses.required) + len(uses.optional):
        return None
    # Any one alternative of each required operation; the union of a choice covers them all.
    choices = itertools.product(*(ops[o].scope_sets for o in uses.required))
    scope_sets = tuple(sorted({frozenset[str]().union(*c) for c in choices}, key=sorted))
    schema = _handler_schema(entry, errors)
    line = synopsis(name, entry.summary, schema, errors)
    return Command(
        domain,
        name,
        entry,
        None,
        scope_sets,
        entry.sensitivity,
        False,
        MappingProxyType(schema),
        line,
        make_validator(schema),
        MappingProxyType(ops),
        optional=frozenset(uses.optional),
    )


def _handler_schema(entry: CommandEntry, errors: list[str]) -> dict[str, Any]:
    props: dict[str, Any] = {}
    required: list[str] = []
    for name, arg in entry.args.items():
        s: dict[str, Any] = {"type": arg.type or "string"}
        if s["type"] == "string":
            if arg.allowed_values:
                s["enum"] = list(arg.allowed_values)
            else:
                s["maxLength"] = arg.max_length or HANDLER_STRING_MAX
            if arg.pattern is not None:
                s["pattern"] = arg.pattern
        elif arg.pattern is not None or arg.allowed_values:
            errors.append(f"arg {name}: pattern and allowed_values are for strings")
        if arg.allowed_values == ():
            errors.append(f"arg {name}: a handler command has no hidden args")
        props[name] = s
        if arg.required:
            required.append(name)
    schema: dict[str, Any] = {"type": "object", "properties": props, "additionalProperties": False}
    if required:
        schema["required"] = required
    return schema


def _check_args(entry: CommandEntry, op: Operation, errors: list[str]) -> None:
    # Check 2: path params covered, query params defined.
    used: dict[str, str] = {}
    for arg_name, arg in entry.args.items():
        param = op.params.get(arg.param)
        location = "path" if arg.path_param is not None else "query"
        if param is None or param.location != location:
            errors.append(f"arg {arg_name}: {op.operation_id} has no {location} param {arg.param}")
            continue
        if arg.param in used:
            errors.append(f"args {used[arg.param]} and {arg_name} both map to {arg.param}")
        used[arg.param] = arg_name
        if location == "query" and arg.param in _RESERVED_QUERY:
            errors.append(f"arg {arg_name}: query param {arg.param} is set by the server")
        # Check 6: a query argument needs a rule, unless it is known only to narrow here.
        if (
            location == "query"
            and (op.operation_id, arg.param) not in _NARROWING
            and arg.arg_rule is None
            and arg.allowed_values is None
        ):
            errors.append(f"arg {arg_name}: {arg.param} needs an arg_rule or allowed_values")
        if arg.arg_rule is not None and arg.arg_rule.one_attribute:
            errors.append(f"arg {arg_name}: one_attribute is only for handler commands")
        sensitive = entry.sensitivity == "sensitive"
        # Sensitivity has two levels, so a raise on a sensitive command is dead: every role
        # that may run it may pass the argument. Say so with `reviewed` (or `forbidden`).
        if sensitive and arg.arg_rule is not None and arg.arg_rule.raises_sensitivity_to:
            errors.append(
                f"arg {arg_name}: the command is already sensitive, so raises_sensitivity_to "
                "changes nothing; use reviewed (anyone who may run it may pass it) or forbidden"
            )
        # `reviewed` records that a filter was looked at; it can't wave through anything else,
        # except on a sensitive command, where nothing could raise the call further. Not on
        # `sortBy` even there: it is an oracle for redacted attributes (attribute_expression).
        if arg.arg_rule is not None and arg.arg_rule.reviewed:
            if arg.query not in _FILTERS and (not sensitive or arg.query in _EXPRESSIONS):
                errors.append(
                    f"arg {arg_name}: arg_rule reviewed is only for free-form filters "
                    f"({', '.join(sorted(_FILTERS))}) or arguments of a sensitive command, "
                    f"not {arg.param}"
                )
            elif arg.query == "search" and _has_profile(op):
                # Okta's `search` on such resources matches any profile attribute, custom
                # ones included, and scrub.yaml redacts by key name: an oracle for those.
                errors.append(
                    f"arg {arg_name}: search on {op.operation_id} matches any profile "
                    "attribute, so it can't be reviewed; use attribute_expression"
                )
        if (
            arg.query in ("search", "sortBy")
            and arg.arg_rule is not None
            and arg.arg_rule.raises_sensitivity_to
            and _has_profile(op)
        ):
            # Redaction holds for every role, so a raise would only pick who gets the oracle.
            errors.append(
                f"arg {arg_name}: {arg.query} on {op.operation_id} can name any profile "
                "attribute, so raises_sensitivity_to doesn't cover it; use attribute_expression"
            )
        if (
            arg.arg_rule is not None
            and arg.arg_rule.attribute_expression
            and arg.query not in _EXPRESSIONS
        ):
            errors.append(
                f"arg {arg_name}: arg_rule attribute_expression is only for "
                f"{', '.join(sorted(_EXPRESSIONS))}, not {arg.param}"
            )
        if arg.arg_rule is not None and arg.arg_rule.attributes is not None:
            for attr in arg.arg_rule.attributes:
                if not _scalar_field(attr, op):
                    errors.append(
                        f"arg {arg_name}: arg_rule attributes: {attr!r} is not a field "
                        "without declared children, or a path under one"
                    )
    # `searchable` and the help text describe one closed set per command, so it's all or none.
    closed = {
        a.arg_rule.attributes and frozenset(a.arg_rule.attributes)
        for a in entry.args.values()
        if a.arg_rule is not None and a.arg_rule.attribute_expression
    }
    if len(closed) > 1:
        errors.append(
            "arg_rule attributes: every attribute_expression arg needs the same closed set, "
            "or none has one"
        )
    for p in op.params.values():
        if p.required and p.name not in used and not (p.name == "limit" and entry.page_size):
            errors.append(f"required {p.location} param {p.name} has no arg")
    if entry.page_size is not None and "limit" not in op.params:
        errors.append(f"page_size set but {op.operation_id} has no limit param")
    for a in entry.unpaged_args:
        if a not in entry.args:
            errors.append(f"unpaged_args: unknown arg {a}")
    if entry.unpaged_args and entry.page_size is None:
        # Without a page size sent, a full page can't be told from a complete one.
        errors.append("unpaged_args needs page_size")
    if len(set(entry.unpaged_args)) != len(entry.unpaged_args):
        errors.append("unpaged_args has duplicates")
    for name, arg in entry.args.items():
        # The resolved value (`00u…`) goes through the arg's schema again when the request is
        # built, so a constraint written for the login would refuse it, after a lookup.
        # `allowed_values: []` hides the arg instead, which the schema refuses on a path param.
        if arg.resolve is not None and (arg.pattern is not None or arg.allowed_values):
            errors.append(f"arg {name}: resolve: user_id takes no pattern or allowed_values")
    if isinstance(entry.resumable, bool):
        return
    for a in entry.resumable.unless_args:
        if a not in entry.args:
            errors.append(f"resumable.unless_args: unknown arg {a}")
        if a in entry.unpaged_args:
            # One rule in one place: `resumable()` already never resumes an unpaged call.
            errors.append(f"unpaged_args are never resumed; drop {a} from resumable.unless_args")


def _scalar_field(attr: str, op: Operation) -> bool:
    """A field of the operation's response without declared children, or a path under one (the
    spec's arrays, such as a log event's `target`, are leaves there). An object with declared
    children isn't, nor is a misspelt name under one. A free-form object or an array of objects
    declares none, so it passes here: the registry's tests name those."""
    fields = op.response.fields
    parents = {f.rsplit(".", 1)[0] for f in fields if "." in f}
    segments = attr.split(".")
    under_leaf = any(
        (p := ".".join(segments[:i])) in fields and p not in parents
        for i in range(1, len(segments))
    )
    leaf = attr in fields and attr not in parents
    return _ATTRIBUTE.fullmatch(attr) is not None and (leaf or under_leaf)


def _has_profile(op: Operation) -> bool:
    """The response, or the items of a list inside it, carry a `profile` object."""
    response = op.response
    return any(
        path.split(".")[0] == "profile"
        for fields in (response.fields, *response.item_fields.values())
        for path in fields
    )


def _scope_sets(
    entry: CommandEntry, op: Operation, spec: SpecIndex, errors: list[str]
) -> tuple[frozenset[str], ...]:
    # Check 3: derived scope sets; none at all is an error without an override.
    override = entry.okta_scopes_override
    if override is None:
        if not op.scope_sets:
            errors.append(f"{op.operation_id} declares no oauth2 scopes; add okta_scopes_override")
            return ()
        sets = op.scope_sets
    else:
        if op.scope_sets:
            errors.append("okta_scopes_override is only for operations without oauth2 scopes")
            return ()
        sets = (frozenset(override.scopes),)
    if any(a.resolve == "user_id" for a in entry.args.values()):
        resolver = spec.operations.get("getUser")
        if resolver is None or not resolver.scope_sets:
            errors.append("resolve: user_id needs getUser with oauth2 scopes in the spec")
            return ()
        sets = tuple(s | r for s in sets for r in resolver.scope_sets)
    return tuple(sorted(set(sets), key=sorted))


def _check_shape(entry: CommandEntry, op: Operation, errors: list[str]) -> bool:
    # Check 9 (items_key, paginate) and T1 D5 (views).
    response = op.response
    override = entry.response_override
    if override is not None and override.kind == "list":
        if response.kind != "object":
            errors.append(f"response_override list needs an object response, not {response.kind}")
            return False
        if entry.items_key is not None:
            errors.append("items_key and response_override list are exclusive")
        item_fields = response.fields
    elif override is not None:
        # The spec's list items are the items; the wrapper key isn't in the spec to check.
        if response.kind != "list":
            errors.append(f"response_override wrapped needs a list response, not {response.kind}")
            return False
        if entry.items_key is None:
            errors.append("response_override wrapped needs items_key, the wrapper's list key")
            return False
        item_fields = response.fields
    elif entry.items_key is not None:
        if entry.items_key in response.item_fields:
            item_fields = response.item_fields[entry.items_key]
        elif entry.items_key in response.scalar_lists and "after" in op.params:
            # A paged list of plain values (getIdentitySourceGroupMemberships).
            item_fields = frozenset[str]()
        else:
            keys = ", ".join(response.list_keys) or "none"
            errors.append(
                f"items_key {entry.items_key} is not an array-of-objects property of the "
                f"{op.operation_id} response (candidates: {keys}); arrays of values only "
                "on operations paged with after"
            )
            return True
    else:
        item_fields = response.fields
    is_list = (
        response.kind == "list"
        or entry.items_key is not None
        or entry.response_override is not None
    )

    # `_links.next` on a single resource is spec noise (getIdentityProviderApplicationUser);
    # `after` is not.
    if not is_list and "after" in op.params:
        errors.append(f"{op.operation_id} pages with after; set items_key")
    elif is_list and ("after" in op.params or response.links_next) and entry.paginate == "none":
        errors.append(f"{op.operation_id} paginates (after or _links.next); set paginate")
    if not is_list and entry.paginate != "none":
        errors.append("paginate set on a single-resource command")
    if not is_list and entry.caveat is not None:
        errors.append("caveat set on a single-resource command")
    if is_list and entry.hint_500 is not None:
        errors.append("hint_500 set on a list command")
    if not is_list and entry.unpaged_args:
        errors.append("unpaged_args set on a single-resource command")

    for path in entry.redact:
        # A path the response doesn't have would hide nothing, silently.
        if not any(f == path or f.startswith(f"{path}.") for f in item_fields):
            errors.append(f"redact path {path} is not in the {op.operation_id} response schema")

    # Items with no declared properties have nothing to view.
    if is_list and entry.view is None and item_fields:
        errors.append("list commands need a view")
    for path in entry.view or ():
        if path.split(".")[0] == "_links" and not link_href(path):
            errors.append(
                f"view path {path}: the only _links paths in a view are _links.<rel>.href"
            )
        elif path not in item_fields:
            errors.append(f"view path {path} is not in the {op.operation_id} response schema")
    if entry.view is not None and len(set(entry.view)) != len(entry.view):
        errors.append("view has duplicate paths")
    return is_list


def _check_shared_operations(domains: Mapping[str, Domain]) -> list[str]:
    # Check 5 and T1 D3: commands on one operation must share base sensitivity and may exist
    # only when their classification (data classes, arg rules) differs.
    by_op: dict[str, list[Command]] = defaultdict(list)
    for d in domains.values():
        for c in d.commands.values():
            if c.operation is not None:  # a handler's `uses` read data its own classes cover
                by_op[c.operation.operation_id].append(c)
    errors: list[str] = []
    for op_id, cmds in by_op.items():
        if len(cmds) < 2:
            continue
        names = ", ".join(f"{c.domain} {c.name}" for c in cmds)
        if len({c.sensitivity for c in cmds}) > 1:
            errors.append(f"{op_id}: {names} differ in base sensitivity")
        if len({frozenset(c.entry.redact) for c in cmds}) > 1:
            errors.append(f"{op_id}: {names} redact different paths")
        classifications = [_classification(c) for c in cmds]
        if len(set(classifications)) < len(classifications):
            errors.append(f"{op_id}: {names} share a classification; make variants arguments")
    return errors


def _check_handler_classes(domains: Mapping[str, Domain]) -> list[str]:
    """A composite's classification is derived from what it reads, not taken as declared: its
    data classes must cover those of every simple command on an operation in its `uses`
    (required or optional), so its sensitivity is never below theirs, and it must be sensitive if
    an argument of one of them can raise that command's sensitivity. An operation no simple
    command classifies has no reviewed classification to derive from, so it is refused."""
    by_op: dict[str, list[Command]] = defaultdict(list)
    for d in domains.values():
        for c in d.commands.values():
            if c.operation is not None:
                by_op[c.operation.operation_id].append(c)
    errors: list[str] = []
    for d in domains.values():
        for c in d.commands.values():
            if c.operation is not None:
                continue
            where = f"{c.domain} {c.name}"
            own = set(c.entry.data_classes)
            for op_id in sorted(c.uses):
                classified = by_op.get(op_id)
                if not classified:
                    errors.append(f"{where}: uses {op_id}, which no simple command classifies")
                    continue
                missing = {k for x in classified for k in x.entry.data_classes} - own
                if missing:
                    names = ", ".join(f"{x.domain} {x.name}" for x in classified)
                    errors.append(
                        f"{where}: uses {op_id} but lacks data classes {sorted(missing)} of {names}"
                    )
                # A handler reads the whole object, so it would pass on what `redact` hides.
                if hiding := [f"{x.domain} {x.name}" for x in classified if x.entry.redact]:
                    errors.append(f"{where}: uses {op_id}, which {', '.join(hiding)} redacts")
                # An argument can raise a simple command's sensitivity, and the handler may send
                # that parameter: a composite on such an operation must be sensitive already.
                raised = sorted(
                    f"{x.domain} {x.name} {name}"
                    for x in classified
                    for name, arg in x.entry.args.items()
                    if arg.arg_rule is not None and arg.arg_rule.raises_sensitivity_to
                )
                if raised and c.entry.sensitivity != "sensitive":
                    errors.append(
                        f"{where}: uses {op_id}, where an argument raises sensitivity "
                        f"({', '.join(raised)}), but isn't sensitive"
                    )
    return errors


def _with_fields_op(d: Domain) -> Domain:
    """`d` with each `fields_of` resolved to its operation (checked by `_check_fields_of`)."""
    commands = {
        c.name: c
        if c.entry.fields_of is None
        else replace(c, fields_op=d.commands[c.entry.fields_of].op().operation_id)
        for c in d.commands.values()
    }
    return replace(d, commands=MappingProxyType(commands))


def _check_fields_of(domains: Mapping[str, Domain]) -> list[str]:
    """`fields_of` names a simple command of the domain, on an operation the handler uses, and
    its args may name no attribute that command's own expression args may not: a composite must
    not match on, or show the values of, what its simple command keeps closed."""
    errors: list[str] = []
    for d in domains.values():
        for c in d.commands.values():
            if c.entry.fields_of is None:
                continue
            where = f"{c.domain} {c.name}"
            of = d.commands.get(c.entry.fields_of)
            if of is None or of.operation is None or of.operation.operation_id not in c.uses:
                errors.append(
                    f"{where}: fields_of {c.entry.fields_of} is not a simple command of the "
                    "domain on an operation in uses"
                )
                continue
            if of.entry.same_data_as is not None:  # the policy loader follows one step
                errors.append(f"{where}: fields_of {of.name}, which has a same_data_as")
            errors.extend(
                f"{where}: needs_fields: {f!r} is not a field of {of.name}'s items"
                for f in c.entry.needs_fields
                if not _scalar_field(f, of.operation)
            )
            rules = [a.arg_rule for a in of.entry.args.values() if a.arg_rule is not None]
            closed = [frozenset(r.attributes) for r in rules if r.attributes is not None]
            for name, arg in c.entry.args.items():
                if arg.arg_rule is None:
                    continue
                named = arg.allowed_values if arg.arg_rule.one_attribute else None
                if arg.arg_rule.one_attribute and not named:
                    errors.append(f"{where}: arg {name}: one_attribute needs allowed_values")
                    continue
                names = named or arg.arg_rule.attributes
                if closed and names is None:
                    errors.append(f"{where}: arg {name}: needs {of.name}'s closed attributes")
                errors.extend(
                    f"{where}: arg {name}: {a!r} is not a field {of.name} takes in an expression"
                    for a in names or ()
                    if not _scalar_field(a, of.operation) or any(a not in s for s in closed)
                )
    return errors


def _check_same_data(domains: Mapping[str, Domain]) -> list[str]:
    """`same_data_as` names a simple command of the domain with no `same_data_as` of its own (the
    policy loader follows one step), whose data classes this one covers, and its paths are in the
    response: a wrong `under` would hide everything under a limit. An `own` path is shown whatever
    the limit, so one that overlaps `under`, or a field the spec gives the other's items, is
    refused. The spec leaves some fields out (a policy's `conditions`): review `own` by hand."""
    errors: list[str] = []
    for d in domains.values():
        for c in d.commands.values():
            same = c.entry.same_data_as
            if same is None or c.operation is None:  # the model refuses it on a handler command
                continue
            where = f"{c.domain} {c.name}: same_data_as"
            of = d.commands.get(same.command)
            if of is None or of.operation is None or of.entry.same_data_as is not None:
                errors.append(
                    f"{where} {same.command} is not a simple command of the domain without a "
                    "same_data_as of its own"
                )
                continue
            if missing := set(of.entry.data_classes) - set(c.entry.data_classes):
                errors.append(f"{where}: lacks data classes {sorted(missing)} of {of.name}")
            prefixed = {r if same.under is None else f"{same.under}.{r}" for r in of.entry.redact}
            if bare := prefixed - set(c.entry.redact):
                errors.append(f"{where}: doesn't redact {sorted(bare)}, as {of.name} does")
            fields = c.operation.response.fields
            prefix = "" if same.under is None else f"{same.under}."
            theirs = of.operation.response.fields if same.under is None else {same.under}
            errors.extend(
                f"{where}: own {path} is a field of {of.name}'s items"
                for path in same.own
                if any(
                    f"{f}.".startswith(f"{path}.") or f"{path}.".startswith(f"{f}.") for f in theirs
                )
            )
            errors.extend(
                f"{where}: {path} is not in the {c.operation.operation_id} response schema"
                for path in (*same.own, *(f"{prefix}{v}" for v in of.entry.view or ("id",)))
                if not any(f == path or f.startswith(f"{path}.") for f in fields)
            )
    return errors


def _classification(c: Command) -> tuple[frozenset[str], frozenset[tuple[str, Any]]]:
    # The rule's form, not the wording of a `reviewed` reason.
    rules = frozenset(
        (a.param, a.arg_rule.model_copy(update={"reviewed": a.arg_rule.reviewed and "-"}))
        for a in c.entry.args.values()
        if a.arg_rule
    )
    return frozenset(c.entry.data_classes), rules
