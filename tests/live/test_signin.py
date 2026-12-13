"""Login-failure checks (plan 8.2.1, 9.1): cause known failures, then `diagnostics
login-failures` must name them.

Runs only when `OKTA_LIVE_SIGNIN_PASSWORD` is set (the `signin` job in `live.yml`). The sign-ins
(`_signin.py`) are the only code in `tests/live/` that changes anything in Okta: they leave
System Log events and lock the test user, which the seeded password policy unlocks by itself.
They use the test user's own password and the seeded apps' public client IDs, never the
service app.

Okta stops unlocking a user by itself after 10 lockouts in a row with no successful sign-in
between them, and none of the cases completes one. So just before the lockout case, outside
every case's window, the run signs in for real to `<prefix>-signin-ok` (password alone) and
stops at Okta's success, never redeeming the code. If it doesn't reach success, the lockout
case isn't sent and fails: a lockout after no success brings the permanent one closer.

Cases, in this order (the shortname first, before this run changes the user, since its search
starts at the user's `lastUpdated`; the lockout last, since it blocks sign-in until the policy
unlocks it):

1. A wrong password typed with the user's shortname, which a second seeded user shares →
   `ambiguous_shortname`, diagnosed straight away (its search starts at the user's
   `lastUpdated`, which the lockout case moves). Nothing is sent unless exactly the two seeds
   share it and the sharer is PROVISIONED (otherwise the shortname may resolve to the user and
   count toward its lockout): skipped without the sharer, failed while it isn't activated
2. A wrong password for a login no user has → `unknown_user` on that login
3. Sign-in to an app the user isn't assigned to → `not_assigned`, named by the app's label
4. Sign-in to an app whose authentication policy denies the user's group →
   `sign_on_policy_deny`, named by the app's label
5. Right password, wrong TOTP code → `mfa_failed`

   Then, not a case and in no case's window: the completed sign-in to `<prefix>-signin-ok`, in
   its own client so its Okta session cookie doesn't carry into the lockout case; after case
   1's diagnosis, so whether it moves the user's `lastUpdated` doesn't matter.

6. Wrong passwords up to the policy's lockout threshold → `invalid_credentials` and `locked_out`

Only random wrong passwords are sent for cases 1 and 2, never the user's (their `Signin` holds
a throwaway one). A sign-in error (`SigninError`, an HTTP error) or the shortname case's
failed diagnosis fails its own case only.

Each case gets its own `since`/`until` window, in whole seconds that don't overlap, so one
case's events can't satisfy another. The System Log lags, so each check polls until its cause
shows up or `POLL_FOR` runs out. Asserts are on cause names, and for the lockout case on the
count of wrong passwords (at most the number sent: 9.1 pairs Okta's two events per attempt).

Seeds (the infra repo's `okta-signin/` module, plus one manual step), by name from
`OKTA_LIVE_SEED_PREFIX`:
user `<prefix>-signin@<domain>`, enrolled in Google Authenticator (by hand, once); user
`<prefix>-signin@shortname.<domain>` (activated by hand without a password, so PROVISIONED;
never signs in: only shares the shortname); OIDC apps
(Interaction Code grant, redirect URI `_signin.REDIRECT_URI`) `<prefix>-signin-mfa` (assigned;
password + TOTP), `<prefix>-signin-unassigned` (not assigned), `<prefix>-signin-deny`
(assigned; its authentication policy denies the user's group), `<prefix>-signin-ok` (assigned;
password alone, the one sign-in that completes); password policy
`<prefix>-signin-password` for the user's group only, with lockout and auto-unlock.
"""

import os
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import httpx2
import pytest
from _live import DOMAIN, PREFIX, Call, remember_token
from _signin import Outcome, Signin, SigninError, message_keys

pytestmark = pytest.mark.anyio

PASSWORD = os.environ.get("OKTA_LIVE_SIGNIN_PASSWORD", "")
if not PASSWORD:
    pytest.skip(
        "OKTA_LIVE_SIGNIN_PASSWORD not set: sign-in checks not configured", allow_module_level=True
    )

LOGIN = f"{PREFIX}-signin@{DOMAIN}"
SHORTNAME = f"{PREFIX}-signin"
SHARER = f"{SHORTNAME}@shortname.{DOMAIN}"
NOBODY = f"{PREFIX}-nobody@{DOMAIN}"
"""A login no user has: its sign-ins are logged under no user, with this as the actor."""
POLL_FOR = 300.0
POLL_EVERY = 20.0
MAX_LOCKOUT_ATTEMPTS = 10
"""A higher seeded threshold is refused: the case would send that many wrong passwords."""


@dataclass
class Case:
    since: str
    until: str
    outcomes: list[Outcome]
    sent: int
    """Wrong credentials this case sent: the most a cause it causes may count."""
    user: str = LOGIN
    """The login diagnosed."""
    error: str | None = None
    """The sign-in's `SigninError`: that case fails, the others still run."""
    found: dict[str, dict[str, Any]] | None = None
    """Causes already diagnosed in the fixture (the shortname case: see `cases`)."""


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


async def _next_second() -> datetime:
    """Wait for the next whole second and return it: a `since` no request of this case is
    before, and (after the previous case's `until`, truncated down) after all of that case's."""
    now = datetime.now(UTC)
    at = now.replace(microsecond=0) + timedelta(seconds=1)
    await anyio.sleep((at - now).total_seconds())
    return at


async def _client_id(call: Call, label: str) -> str:
    found = await call("apps", "list", {"q": label}, select="id,label", limit=200)
    ids = [r[0] for r in found.body.get("rows", []) if len(r) == 2 and r[1] == label]
    if not found.ok or len(ids) != 1:
        pytest.exit(f"seed app {label}: {len(ids)} matches ({found.code})", returncode=2)
    app = await call("apps", "get", {"app": ids[0]}, select="*")
    item: dict[str, Any] = app.body.get("item", {}) if app.ok else {}
    client = item.get("credentials", {}).get("oauthClient", {}).get("client_id")
    if not isinstance(client, str):
        pytest.exit(f"seed app {label}: no OIDC client ID ({app.code})", returncode=2)
    return client


async def _shortname_shared(call: Call) -> str | None:
    """Exactly the test user and its seeded sharer have logins starting with the shortname
    and '@', and the sharer is PROVISIONED (the status Okta was seen to count; a STAGED one
    isn't checked): only then does Okta log a shortname sign-in under no user, so the wrong
    password can't count toward the test user's lockout. None when so, else why not."""
    found = await call(
        "users",
        "list",
        {"search": f'profile.login sw "{SHORTNAME}@"'},
        select="profile.login,status",
    )
    if not found.ok:
        pytest.exit(f"shortname sharer lookup failed ({found.code})", returncode=2)
    users = {r[0]: r[1] for r in found.body.get("rows", []) if len(r) == 2}
    if users.keys() != {LOGIN, SHARER}:
        return f"not exactly the test user and {SHARER} have the shortname ({len(users)} users)"
    if users[SHARER] != "PROVISIONED":
        # Seeded but not activated (infra README): a setup gap, so it fails, not skips.
        return f"FAIL: the sharer is {users[SHARER]}, not PROVISIONED (activate it by hand)"
    return None


async def _lockout_attempts(call: Call) -> int:
    """The seeded policy's lockout threshold, after checking it unlocks by itself: a case that
    locks the user for good would fail every later run until someone unlocks it."""
    listed = await call("policies", "list", {"type": "PASSWORD"}, select="id,name", limit=200)
    name = f"{PREFIX}-signin-password"
    ids = [r[0] for r in listed.body.get("rows", []) if len(r) == 2 and r[1] == name]
    if not listed.ok or len(ids) != 1:
        pytest.exit(f"seed policy {name}: {len(ids)} matches ({listed.code})", returncode=2)
    got = await call("policies", "get", {"policy": ids[0]}, select="*")
    lockout = got.body.get("item", {}).get("settings", {}).get("password", {}).get("lockout", {})
    attempts, unlock = lockout.get("maxAttempts"), lockout.get("autoUnlockMinutes")
    if not (isinstance(unlock, int) and unlock > 0):
        pytest.exit(f"seed policy {name}: no auto-unlock; refusing to lock the user", returncode=2)
    if not (isinstance(attempts, int) and 0 < attempts <= MAX_LOCKOUT_ATTEMPTS):
        pytest.exit(
            f"seed policy {name}: lockout threshold not 1 to {MAX_LOCKOUT_ATTEMPTS}", returncode=2
        )
    return attempts


async def _complete_signin(org_url: str, client_id: str) -> str | None:
    """Sign in to the `-ok` app and stop at Okta's success. None when it got there, else why
    not (remediation names and message keys only). A client of its own: the session cookie
    Okta sets on success is dropped with it, so later sign-ins start unidentified."""
    try:
        async with httpx2.AsyncClient(timeout=30) as http:
            done = await Signin(http, org_url, LOGIN, PASSWORD).succeed(client_id)
    except SigninError as e:
        return str(e)
    except httpx2.HTTPError as e:
        return type(e).__name__  # the class only: an httpx message can hold a URL
    if done.success:
        return None
    return f"offered {done.remediations}, IDX messages {sorted(done.messages)}"


@pytest.fixture(scope="module")
async def cases(call: Call) -> dict[str, Case]:
    remember_token(PASSWORD)
    user = await call("users", "get", {"user": LOGIN}, select="status")
    status = user.body.get("item", {}).get("status") if user.ok else None
    if status != "ACTIVE":
        # LOCKED_OUT: an earlier run's lockout case, still inside the policy's auto-unlock time,
        # or one Okta no longer unlocks (10 lockouts in a row with no successful sign-in).
        hint = (
            ": if a run just ended, wait for the password policy's auto-unlock time; otherwise"
            " unlock it by hand (admin console, Directory > People, or the infra repo's"
            " `scripts/okta-scenarios.py unlock-signin`): Okta stops unlocking it by itself"
            " after 10 lockouts in a row"
            if status == "LOCKED_OUT"
            else ""
        )
        pytest.exit(f"sign-in test user is {status or user.code}, not ACTIVE{hint}", returncode=2)
    mfa = await _client_id(call, f"{PREFIX}-signin-mfa")
    unassigned = await _client_id(call, f"{PREFIX}-signin-unassigned")
    deny = await _client_id(call, f"{PREFIX}-signin-deny")
    ok = await _client_id(call, f"{PREFIX}-signin-ok")
    attempts = await _lockout_attempts(call)
    unshared = await _shortname_shared(call)

    out: dict[str, Case] = {}
    async with httpx2.AsyncClient(timeout=30) as http:
        signin = Signin(http, os.environ["OKTA_ORG_URL"], LOGIN, PASSWORD)

        async def case(
            name: str, sent: int, step: Callable[[], Awaitable[Outcome | list[Outcome]]]
        ) -> None:
            since = await _next_second()
            error = None
            try:
                result = await step()
            except SigninError as e:
                # Its message names IDX forms and keys only (`_signin`), never a value.
                result, error = [], str(e)
            except httpx2.HTTPError as e:
                # The class only: an httpx message can hold a URL.
                result, error = [], type(e).__name__
            outcomes = result if isinstance(result, list) else [result]
            # Then `until`, truncated down: past every request above, and not in the future.
            await anyio.sleep(2)
            out[name] = Case(_iso(since), _iso(datetime.now(UTC)), outcomes, sent, error=error)

        # Never the user's password for another login: these only send random wrong ones.
        throwaway = secrets.token_urlsafe(18)
        if unshared is None:
            typed = Signin(http, os.environ["OKTA_ORG_URL"], SHORTNAME, throwaway)
            await case("ambiguous_shortname", 1, lambda: typed.wrong_passwords(mfa, 1))
            # Diagnosed now: its search starts at the user's `lastUpdated`, which the lockout
            # case below moves, so a later diagnosis would miss it.
            short = out["ambiguous_shortname"]
            if short.error is None:
                try:
                    short.found = await _causes(call, short, {"ambiguous_shortname"})
                except AssertionError as e:  # a failed diagnosis call fails this case only
                    short.error = str(e)
        else:
            out["ambiguous_shortname"] = Case("", "", [], 0, error=unshared)
        nobody = Signin(http, os.environ["OKTA_ORG_URL"], NOBODY, throwaway)
        await case("unknown_user", 1, lambda: nobody.wrong_passwords(mfa, 1))
        out["unknown_user"].user = NOBODY
        await case("not_assigned", 0, lambda: signin.attempt(unassigned))
        await case("sign_on_policy_deny", 0, lambda: signin.attempt(deny))
        await case("mfa_failed", 1, lambda: signin.wrong_totp(mfa))
        # After mfa_failed's `until` and before locked_out's `since`: in no case's window.
        await _next_second()
        failed = await _complete_signin(os.environ["OKTA_ORG_URL"], ok)
        if failed is None:
            await case("locked_out", attempts, lambda: signin.wrong_passwords(mfa, attempts))
        else:
            out["locked_out"] = Case(
                "",
                "",
                [],
                0,
                error=f"FAIL: not sent: the sign-in to {PREFIX}-signin-ok didn't reach success"
                f" ({failed}); with no success between lockouts, Okta stops unlocking the user"
                " after 10",
            )
    return out


async def _causes(call: Call, case: Case, want: set[str]) -> dict[str, dict[str, Any]]:
    """Poll `login-failures` over the case's window until every cause in `want` shows up."""
    found: dict[str, dict[str, Any]] = {}
    with anyio.move_on_after(POLL_FOR):
        while True:
            result = await call(
                "diagnostics",
                "login-failures",
                {"user": case.user, "since": case.since, "until": case.until},
            )
            assert result.ok, f"login-failures failed: {result.code}"
            causes = result.body.get("item", {}).get("causes", [])
            found = {
                c["cause"]: c
                for c in causes
                if isinstance(c, dict) and isinstance(c.get("cause"), str)
            }
            if want <= found.keys():
                break
            await anyio.sleep(POLL_EVERY)
    return found


@pytest.mark.parametrize(
    ("name", "want"),
    [
        ("ambiguous_shortname", {"ambiguous_shortname"}),
        ("unknown_user", {"unknown_user"}),
        ("not_assigned", {"not_assigned"}),
        ("sign_on_policy_deny", {"sign_on_policy_deny"}),
        ("mfa_failed", {"mfa_failed"}),
        ("locked_out", {"locked_out", "invalid_credentials"}),
    ],
)
async def test_cause_named(call: Call, cases: dict[str, Case], name: str, want: set[str]) -> None:
    case = cases[name]
    if case.error is not None and not case.since:
        # The shortname case wasn't sent: a missing seed skips, an unactivated one fails.
        if case.error.startswith("FAIL: "):
            pytest.fail(f"{name}: {case.error.removeprefix('FAIL: ')}")
        pytest.skip(f"{name}: {case.error}")
    assert case.error is None, f"{name}: {case.error}"
    found = case.found if case.found is not None else await _causes(call, case, want)
    counts = {cause: c.get("count") for cause, c in found.items()}
    # Cause names, counts and Okta's message keys: fixed strings, never event values.
    assert want <= counts.keys(), (
        f"{name}: causes {sorted(counts.items())}, IDX messages {message_keys(case.outcomes)}"
    )
    # One wrong password is one count, however many events Okta logs for it (9.1's pairing).
    if name == "locked_out":
        n = counts["invalid_credentials"]
        assert isinstance(n, int), "invalid_credentials has no count"
        assert n <= case.sent, (
            f"invalid_credentials {counts['invalid_credentials']} > {case.sent} sent"
        )
    # Apps named by their label, not Okta's type ("OpenID Connect Client"): for
    # sign_on_policy_deny the label the event recorded; for not_assigned the assignment
    # check's current label replaces it. Only whether it matched is printed, never a value.
    label = {"not_assigned": "unassigned", "sign_on_policy_deny": "deny"}.get(name)
    if label is not None:
        names = [a.get("name") for a in found[name].get("apps", []) if isinstance(a, dict)]
        assert f"{PREFIX}-signin-{label}" in names, f"{name}: app not named by its label"
