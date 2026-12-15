"""Audit attribution of record lookups (plan 10.5 M2-M5), through the real server: which records
a call named and returned, Okta's request IDs, and the call a resumed page continues."""

import base64
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp import Client

from okta_mcp.__main__ import main
from okta_mcp.attribution import (
    BASIS_MAX,
    OKTA_REQUEST_IDS_MAX,
    RESULT_ID_MAX,
    CallStats,
    collect,
    record_basis,
    record_okta_request_id,
    record_result_id,
    record_target,
)
from okta_mcp.audit import hash_key, hash_value
from okta_mcp.auth.principal import Principal
from okta_mcp.config import load_config
from okta_mcp.exec.output import load_scrub
from okta_mcp.okta.client import new_http_client
from okta_mcp.registry.loader import Registry, load_registry
from okta_mcp.registry.spec import SpecIndex, load_spec
from okta_mcp.server import build_runtime, mcp_server

ORG = "https://example.okta.com"
ADMINS = "00g1abc2defGHI3jkL45"
USER = "00u1jdoe000000000000"
LOGIN = "jane.doe@example.com"
SHORT = "jane.doe"
OTHER = "00u2other00000000000"
GROUP = "00g1emaKYZTWRYYRRTSK"
BROKEN = "00g2brokenPAGE000000"
"""Its member list's second page fails."""
LONG = "00g3longIDS000000000"
"""Its members include one whose `id` is longer than any Okta object ID."""
SECRET = "-".join(["profile", "secret"])
"""Only an Okta result holds it: never in the audit log."""
CURSOR_KEY = "A" * 44
AUDIT_KEY = base64.b64encode(b"a" * 32).decode()
POLICY = """version: 1
roles:
  admin:
    groups: ["00g1abc2defGHI3jkL45"]
    allow: {users: [get, get-groups], groups: [list, get-members]}
    include_sensitive: [groups]
    search_attributes: ["*"]
  narrow:
    groups: ["00g1narrow0000000000"]
    allow: {groups: [list, get-members]}
    search_attributes: [profile.login]
"""


def user(uid: str, login: str) -> dict[str, Any]:
    return {"id": uid, "status": "ACTIVE", "profile": {"login": login, "nickName": SECRET}}


GROUPS = [{"id": f"00g{n:017d}", "profile": {"name": SECRET}} for n in range(1, 6)]
MEMBERS = [user(f"00u{n:017d}", f"u{n}@example.com") for n in range(1, 6)]


class Okta:
    """Users, a user's groups, the group list and one group's members, each response with its
    own `X-Okta-Request-Id`."""

    def __init__(self) -> None:
        self.sent = 0

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.sent += 1
        headers = {"X-Okta-Request-Id": f"okta-{self.sent:04d}"}
        path = request.url.path
        if path in (f"/api/v1/users/{USER}", f"/api/v1/users/{LOGIN}", f"/api/v1/users/{SHORT}"):
            return httpx2.Response(200, json=user(USER, LOGIN), headers=headers)
        if path == f"/api/v1/users/{OTHER}":
            return httpx2.Response(200, json=user(OTHER, "o@example.com"), headers=headers)
        if path == f"/api/v1/users/{USER}/groups":
            return httpx2.Response(200, json=GROUPS[:2], headers=headers)
        if path == "/api/v1/groups":
            return httpx2.Response(200, json=GROUPS, headers=headers)
        if path == f"/api/v1/groups/{GROUP}/users":
            return httpx2.Response(200, json=MEMBERS, headers=headers)
        if path == f"/api/v1/groups/{BROKEN}/users":
            if "after" in request.url.params:
                return httpx2.Response(500, json={"errorSummary": "boom"}, headers=headers)
            nxt = f'<{ORG}/api/v1/groups/{BROKEN}/users?after=x&limit=200>; rel="next"'
            return httpx2.Response(200, json=MEMBERS[:2], headers={**headers, "Link": nxt})
        if path == f"/api/v1/groups/{LONG}/users":
            odd = {"id": "x" * (RESULT_ID_MAX + 1), "profile": {"login": "odd@example.com"}}
            return httpx2.Response(200, json=[MEMBERS[0], odd, MEMBERS[1]], headers=headers)
        return httpx2.Response(404, json={"errorSummary": "Not found"}, headers=headers)


def caller(*groups: str) -> Principal:
    return Principal(
        uid="00u1devuser000000000",
        sub="dev@example.com",
        groups=frozenset(groups or (ADMINS,)),
        client_id="0oa1client0000000000",
    )


@pytest.fixture(scope="module")
def loaded() -> tuple[SpecIndex, Registry]:
    spec = load_spec()
    return spec, load_registry(spec)


@pytest.fixture(autouse=True)
def load_once(loaded: tuple[SpecIndex, Registry], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("okta_mcp.server.load_spec", lambda: loaded[0])
    monkeypatch.setattr("okta_mcp.server.load_registry", lambda spec: loaded[1])


def env(tmp_path: Path, **extra: str) -> dict[str, str]:
    principal = tmp_path / "principal.yaml"
    principal.write_text("uid: 00u1devuser000000000\nsub: dev@example.com\ngroups: []\n")
    policy = tmp_path / "policy.yaml"
    policy.write_text(POLICY)
    return {
        "MCP_DEV_MODE": "1",
        "MCP_DEV_PRINCIPAL_FILE": str(principal),
        "MCP_POLICY_FILE": str(policy),
        "MCP_CURSOR_KEY": CURSOR_KEY,
        "MCP_AUDIT_LOG": str(tmp_path / "audit.log"),
        "OKTA_ORG_URL": ORG,
        "OKTA_SCOPES": "okta.users.read okta.groups.read",
        "OKTA_API_TOKEN": "test-ssws-token",
        **extra,
    }


@asynccontextmanager
async def server(
    tmp_path: Path, principal: Principal | None = None, extra: dict[str, str] | None = None
) -> AsyncIterator[Client]:
    config = load_config(env(tmp_path, **(extra or {})))
    async with new_http_client(httpx2.MockTransport(Okta())) as http:
        runtime = build_runtime(config, http)
        async with Client(mcp_server(runtime, lambda: principal or caller())) as client:
            yield client


async def calls(
    tmp_path: Path, sent: list[tuple[str, dict[str, Any]]], **extra: str
) -> list[dict[str, Any]]:
    (tmp_path / "audit.log").unlink(missing_ok=True)
    async with server(tmp_path, extra=extra) as client:
        for tool, arguments in sent:
            await client.call_tool(tool, arguments)
    return lines(tmp_path)


def lines(tmp_path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in (tmp_path / "audit.log").read_text().splitlines()]


def get(value: str) -> tuple[str, dict[str, Any]]:
    return ("okta_users", {"command": "get", "args": {"user": value}})


def groups_of(value: str) -> tuple[str, dict[str, Any]]:
    return ("okta_users", {"command": "get-groups", "args": {"user": value}})


# --- M2: targets ---------------------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["full", "hash"])
async def test_every_form_of_a_user_logs_one_target(tmp_path: Path, mode: str) -> None:
    """ID, login and shortname (`users get`, which Okta looks up itself) and ID and login
    (`users get-groups`, which the resolver looks up) all log the same `targets.user`."""
    got = await calls(
        tmp_path,
        [get(USER), get(LOGIN), get(SHORT), groups_of(USER), groups_of(LOGIN)],
        MCP_AUDIT_ARGS=mode,
    )
    targets = {line["targets"]["user"] for line in got}
    assert len(targets) == 1 and all(line["outcome"] == "ok" for line in got)
    (target,) = targets
    if mode == "full":
        assert target == USER
    else:
        assert target.startswith("hmac:")
        # One canonical hash: the target matches the ID-form call's arg.
        assert target == got[0]["args"]["user"]
        assert LOGIN not in (tmp_path / "audit.log").read_text()
        assert USER not in (tmp_path / "audit.log").read_text()


@pytest.mark.anyio
async def test_targets_on_a_policy_denial(tmp_path: Path) -> None:
    """Refused on its args (step 4, after they are validated): the IDs given are named. Refused
    as a command the caller can't use (step 1): its args aren't read, so no targets; the line's
    `args` still hold what was sent."""
    (tmp_path / "audit.log").unlink(missing_ok=True)
    async with server(tmp_path, caller("00g1narrow0000000000")) as client:
        search = {"group": GROUP, "search": 'profile.lastName eq "Doe"'}
        await client.call_tool("okta_groups", {"command": "get-members", "args": search})
        await client.call_tool(*groups_of(USER))
    by_args, by_command = lines(tmp_path)
    assert by_args["event"] == "tool_denied" and by_args["reason"] == "args_not_permitted"
    assert by_args["targets"] == {"group": GROUP} and by_args["okta_requests"] == 0
    assert by_command["reason"] == "tool_not_permitted" and "targets" not in by_command
    assert by_command["args"] == {"user": USER}


@pytest.mark.anyio
async def test_a_login_nobody_has_logs_no_target(tmp_path: Path) -> None:
    (got,) = await calls(tmp_path, [groups_of("nobody@example.com")])
    assert got["outcome"] == "not_found" and "targets" not in got


@pytest.mark.anyio
async def test_group_and_list_targets(tmp_path: Path) -> None:
    members, listed = await calls(
        tmp_path,
        [
            ("okta_groups", {"command": "get-members", "args": {"group": GROUP}}),
            ("okta_groups", {"command": "list"}),
        ],
    )
    assert members["targets"] == {"group": GROUP}
    assert "targets" not in listed  # no path arg: the list itself names no record


# --- M3: okta_request_ids ------------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["full", "hash"])
async def test_okta_request_ids_are_logged_as_okta_sent_them(tmp_path: Path, mode: str) -> None:
    by_login, by_id = await calls(tmp_path, [groups_of(LOGIN), get(USER)], MCP_AUDIT_ARGS=mode)
    # The lookup and the call's own request, in order; never hashed: they are Okta's.
    assert by_login["okta_request_ids"] == ["okta-0001", "okta-0002"]
    assert by_login["okta_requests"] == 2
    assert by_id["okta_request_ids"] == ["okta-0003"]
    assert "okta_request_ids_truncated" not in by_id


def test_okta_request_ids_are_capped_and_flagged() -> None:
    with collect() as stats:
        for n in range(OKTA_REQUEST_IDS_MAX + 3):
            record_okta_request_id(f"okta-{n}")
        record_okta_request_id("has space")  # not one Okta sends: not recorded
        record_okta_request_id("x" * 65)
    assert stats.okta_request_ids == [f"okta-{n}" for n in range(OKTA_REQUEST_IDS_MAX)]
    assert stats.okta_request_ids_truncated


def test_basis_is_kept_once_each_in_order_capped_and_flagged() -> None:
    with collect() as stats:
        record_basis("b")
        record_basis("a")
        record_basis("b")
        for n in range(BASIS_MAX):
            record_basis(f"r{n}")
    assert stats.basis == ["b", "a", *(f"r{n}" for n in range(BASIS_MAX - 2))]
    assert stats.basis_truncated


def test_outside_a_call_nothing_is_recorded() -> None:
    record_basis("rule")
    record_okta_request_id("okta-1")
    record_target("user", USER)
    record_result_id(USER, 10)
    with collect() as stats:
        pass
    assert stats == CallStats()


# --- M4: result_ids ------------------------------------------------------------------------


@pytest.mark.anyio
async def test_result_ids_are_off_by_default(tmp_path: Path) -> None:
    (got,) = await calls(tmp_path, [("okta_groups", {"command": "list"})])
    assert "result_ids" not in got


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["full", "hash"])
async def test_result_ids_name_exactly_the_items_returned(tmp_path: Path, mode: str) -> None:
    on = {"MCP_AUDIT_RESULT_IDS": "true", "MCP_AUDIT_ARGS": mode}
    listed, limited, item = await calls(
        tmp_path,
        [
            ("okta_groups", {"command": "list"}),
            ("okta_groups", {"command": "list", "limit": 2}),
            get(LOGIN),
        ],
        **on,
    )
    expected = [g["id"] for g in GROUPS]
    if mode == "hash":
        log = (tmp_path / "audit.log").read_text()
        assert all(i not in log for i in expected) and SECRET not in log
        hashed = {i: hash_of(i) for i in [*expected, USER]}
        expected = [hashed[i] for i in expected]
        assert item["result_ids"] == [hashed[USER]] == [item["targets"]["user"]]
    else:
        assert item["result_ids"] == [USER]
    assert listed["result_ids"] == expected and listed["items"] == 5
    assert limited["result_ids"] == expected[:2] and limited["truncated"] == "max_items"
    assert "result_ids_truncated" not in listed


def hash_of(value: str) -> str:
    """The hash a line made under `CURSOR_KEY` (no audit key set) gives a string value."""
    return hash_value(hash_key(base64.b64decode(CURSOR_KEY)), value)


@pytest.mark.anyio
async def test_audit_hash_cli_finds_the_target(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An investigator with the audit key and a login finds the lines that looked the user up:
    `okta-mcp audit-hash` of the user's ID gives the `targets.user` of every form (M6)."""
    key = tmp_path / "audit_hash_key"
    key.write_text(AUDIT_KEY)
    got = await calls(
        tmp_path,
        [get(LOGIN), groups_of(USER)],
        MCP_AUDIT_ARGS="hash",
        MCP_AUDIT_HASH_KEY_FILE=str(key),
    )
    assert main(["audit-hash", "--key-file", str(key), "--key-id", got[0]["key_id"], USER]) == 0
    (printed,) = capsys.readouterr().out.splitlines()
    assert [line["targets"]["user"] for line in got] == [printed, printed]


@pytest.mark.anyio
async def test_result_ids_past_the_cap_are_flagged(tmp_path: Path) -> None:
    (got,) = await calls(
        tmp_path,
        [("okta_groups", {"command": "get-members", "args": {"group": GROUP}})],
        MCP_AUDIT_RESULT_IDS="true",
        MCP_AUDIT_RESULT_IDS_MAX="3",
    )
    assert got["items"] == 5
    assert got["result_ids"] == [m["id"] for m in MEMBERS[:3]]
    assert got["result_ids_truncated"] is True


@pytest.mark.anyio
@pytest.mark.parametrize("select", ["profile.login", "status"])
async def test_result_ids_survive_select_without_id(tmp_path: Path, select: str) -> None:
    """`select` can drop `id`, and column output has no keys: the IDs are taken before."""
    single, rows = await calls(
        tmp_path,
        [
            ("okta_users", {"command": "get", "args": {"user": USER}, "select": select}),
            (
                "okta_groups",
                {"command": "get-members", "args": {"group": GROUP}, "select": select},
            ),
        ],
        MCP_AUDIT_RESULT_IDS="true",
    )
    assert single["result_ids"] == [USER]
    assert rows["result_ids"] == [m["id"] for m in MEMBERS]


@pytest.mark.anyio
async def test_result_ids_name_only_what_reached_the_caller(tmp_path: Path) -> None:
    """A lookup that missed names nothing. A list whose later page failed returns the rows
    already read (cut, with a cursor), so those, and only those, are named."""
    missing, broken = await calls(
        tmp_path,
        [
            get("00u9nobody0000000000"),
            ("okta_groups", {"command": "get-members", "args": {"group": BROKEN}}),
        ],
        MCP_AUDIT_RESULT_IDS="true",
    )
    assert missing["outcome"] == "not_found" and "result_ids" not in missing
    assert broken["outcome"] == "ok" and broken["okta_requests"] == 2
    assert broken["result_ids"] == [m["id"] for m in MEMBERS[:2]]


@pytest.mark.anyio
async def test_an_overlong_result_id_is_left_out_and_flagged(tmp_path: Path) -> None:
    """Keeps a full-mode line bounded by the cap."""
    (got,) = await calls(
        tmp_path,
        [("okta_groups", {"command": "get-members", "args": {"group": LONG}})],
        MCP_AUDIT_RESULT_IDS="true",
    )
    assert got["items"] == 3
    assert got["result_ids"] == [MEMBERS[0]["id"], MEMBERS[1]["id"]]
    assert got["result_ids_truncated"] is True


def test_id_is_not_a_redacted_field() -> None:
    """`result_ids` and `targets` hold `id` values; the executor drops result IDs if a scrub rule
    ever names `id`, so they can't carry a redacted value."""
    assert all(chain != ("id",) for chain, _ in load_scrub().chains)


@pytest.mark.parametrize("value", ["0", "251"])
def test_result_ids_max_is_bounded(tmp_path: Path, value: str) -> None:
    from okta_mcp.config import ConfigError

    with pytest.raises(ConfigError, match="MCP_AUDIT_RESULT_IDS_MAX"):
        load_config(env(tmp_path, MCP_AUDIT_RESULT_IDS_MAX=value))


@pytest.mark.anyio
@pytest.mark.parametrize("mode", ["hash", "full"])
async def test_a_line_at_every_cap_stays_under_16_kb(tmp_path: Path, mode: str) -> None:
    """Container log drivers split longer lines. Either mode at the largest cap with the
    longest result IDs recorded, Okta request IDs at theirs, and long args."""
    import io

    from okta_mcp.attribution import record_parent
    from okta_mcp.audit import AuditLog
    from okta_mcp.exec.executor import Success
    from okta_mcp.policy.engine import Engine
    from okta_mcp.policy.loader import load_policy

    registry = load_registry(load_spec())
    policy = tmp_path / "policy.yaml"
    policy.write_text(POLICY)
    engine = Engine(load_policy(policy, registry, load_scrub()), registry, frozenset())
    out = io.StringIO()
    log = AuditLog(out, registry=registry, engine=engine, args_mode=mode, key=b"k" * 32)  # pyright: ignore[reportArgumentType]
    with collect() as stats:
        for n in range(250 + 1):
            record_result_id(f"{n:0{RESULT_ID_MAX}d}", 250)  # as long as recorded
        for _ in range(OKTA_REQUEST_IDS_MAX + 1):
            record_okta_request_id("Y" * 64)
        record_target("group", GROUP)
        record_parent("f" * 32)
    log.record(
        request_id="f" * 32,
        principal=caller(),
        tool="okta_groups",
        arguments={
            "command": "get-members",
            "args": {"group": GROUP, "search": "x" * 300},
            "select": "z" * 60,
        },
        outcome=Success('{"untrusted":true,"count":250,"items":[]}'),
        started=log.start(),
        stats=stats,
    )
    (line,) = out.getvalue().splitlines()
    assert len(line.encode()) < 16 * 1024
    got = json.loads(line)
    assert len(got["result_ids"]) == 250 and got["result_ids_truncated"] is True
    assert got["okta_request_ids_truncated"] is True


# --- M5: parent_request_id -----------------------------------------------------------------


@pytest.mark.anyio
async def test_resumed_pages_name_the_first_call(tmp_path: Path) -> None:
    """Standalone cursors; embedded mode's are in test_embed. Both are sealed."""
    (tmp_path / "audit.log").unlink(missing_ok=True)
    sent = {"command": "get-members", "args": {"group": GROUP}, "limit": 2}
    async with server(tmp_path) as client:
        first = await client.call_tool("okta_groups", sent)
        assert first.structured_content is not None
        cursor = first.structured_content["next_cursor"]
        second = await client.call_tool("okta_groups", sent | {"cursor": cursor})
        assert second.structured_content is not None
        cursor = second.structured_content["next_cursor"]
        await client.call_tool("okta_groups", sent | {"cursor": cursor})
    one, two, three = lines(tmp_path)
    assert "parent_request_id" not in one
    # Every page names the chain's first call, not the page before it.
    assert two["parent_request_id"] == one["request_id"] == three["parent_request_id"]
    assert two["targets"] == {"group": GROUP}  # from the cursor
    assert all(line["options"]["cursor"] is True for line in (two, three))
    assert cursor not in (tmp_path / "audit.log").read_text()


@pytest.mark.anyio
async def test_resumed_user_list_targets_the_id_its_cursor_holds(tmp_path: Path) -> None:
    sent = {"command": "get-groups", "args": {"user": LOGIN}, "limit": 1}
    (tmp_path / "audit.log").unlink(missing_ok=True)
    async with server(tmp_path) as client:
        first = await client.call_tool("okta_users", sent)
        assert first.structured_content is not None
        cursor = first.structured_content["next_cursor"]
        await client.call_tool("okta_users", sent | {"cursor": cursor})
    # Sealed: the resolved user ID the cursor carries isn't readable to its holder.
    body = cursor.partition(".")[0]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    assert USER.encode() not in raw and b'"p"' not in raw
    one, two = lines(tmp_path)
    assert one["targets"] == two["targets"] == {"user": USER}
    assert two["okta_requests"] == 1  # no lookup on a resumed page
