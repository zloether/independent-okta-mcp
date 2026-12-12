"""Cognito pre token generation trigger (event version V2) for `cognito_example.py`
(docs/embedding-cognito.md): copies the user's Okta role groups into the access token.

Okta's org authorization server sends a `groups` claim in its ID token (the Okta app's groups
claim filter, names starting with `GROUP_PREFIX`); the Cognito identity provider maps it to the
custom attribute `custom:okta_groups` at each Okta sign-in. Here it becomes the access token
claim `okta_groups`, a list of names, plus `okta_login` (the mapped email) for display.

Trusts the attribute only for a user who signed in through the Okta provider (`identities`
names `OKTA_PROVIDER_NAME`): any other user gets no groups. The app clients must not have the
`aws.cognito.signin.user.admin` scope, or a user could set the attribute with their own token.

Fails closed: anything unexpected gives `okta_groups: []`. Always sets the claim, so nothing
else can supply it. Standard library only.
"""

import json
import os
import re
from typing import Any, cast

PROVIDER = os.environ.get("OKTA_PROVIDER_NAME", "")
GROUP_PREFIX = os.environ.get("GROUP_PREFIX", "mcp-okta-")
MAX_GROUPS = 50
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}")
"""Role group names kept to a plain alphabet, so the attribute's list syntax can't hide one."""


def from_provider(identities: object, provider: str) -> bool:
    """Whether `identities` (Cognito's JSON string) names `provider`."""
    if not provider or not isinstance(identities, str):
        return False
    try:
        parsed: object = json.loads(identities)
    except ValueError:
        return False
    return isinstance(parsed, list) and any(
        isinstance(i, dict) and cast(dict[str, object], i).get("providerName") == provider
        for i in cast(list[object], parsed)
    )


def parse_groups(value: object, prefix: str = GROUP_PREFIX) -> list[str]:
    """The role group names in the mapped attribute. Cognito stores an array claim as a string,
    JSON (`["a","b"]`) or bracketed and comma-separated (`[a, b]`); both are read. Sorted,
    deduplicated, filtered to `prefix`; past `MAX_GROUPS`, none (a cut list could drop one)."""
    if not isinstance(value, str) or not value.strip():
        return []
    text = value.strip()
    items: list[object]
    try:
        loaded: object = json.loads(text)
        items = cast(list[object], loaded) if isinstance(loaded, list) else [loaded]
    except ValueError:
        inner = text[1:-1] if text.startswith("[") and text.endswith("]") else text
        items = [part.strip() for part in inner.split(",")]
    names = {
        i.strip()
        for i in items
        if isinstance(i, str) and i.strip().startswith(prefix) and _NAME.fullmatch(i.strip())
    }
    return [] if len(names) > MAX_GROUPS else sorted(names)


def handler(event: dict[str, Any], context: object) -> dict[str, Any]:
    request = cast(dict[str, Any], event.get("request") or {})
    attrs = cast(dict[str, object], request.get("userAttributes") or {})
    groups: list[str] = []
    claims: dict[str, object] = {}
    if from_provider(attrs.get("identities"), PROVIDER):
        groups = parse_groups(attrs.get("custom:okta_groups"))
        email = attrs.get("email")
        if isinstance(email, str) and 0 < len(email) <= 256 and email.isprintable():
            claims["okta_login"] = email
    claims["okta_groups"] = groups
    event.setdefault("response", {})["claimsAndScopeOverrideDetails"] = {
        "accessTokenGeneration": {"claimsToAddOrOverride": claims},
    }
    return event
