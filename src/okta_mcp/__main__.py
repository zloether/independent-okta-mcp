"""The `okta-mcp` console script (design §4.1, §8.6).

`okta-mcp --stdio` serves stdio dev mode: it needs `MCP_DEV_MODE` on (stdio has no
authentication, so a fixed dev principal is the only caller it can have). `okta-mcp` serves
the HTTP app, which always authenticates and refuses to start while `MCP_DEV_MODE` is on.
Startup problems go to stderr, one per line, and the exit status is 2.

`--check` loads everything the chosen transport would (config, private key, spec, registry,
scrub rules, policy, resources) and exits without serving or sending a request: 0 with the
policy's warnings on stdout, or 2 with the same problems serving would print.

`okta-mcp audit-hash` is for investigators (plan 10.5 M6, runbook §4.6): it prints the hash a
`MCP_AUDIT_ARGS=hash` line holds for each value, and the key's `key_id`, from the audit key
alone. It reads no other configuration and serves nothing.
"""

import argparse
import os
import sys
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

import anyio

from okta_mcp import __version__
from okta_mcp.app import check, serve_http
from okta_mcp.audit import hash_key, hash_value, key_id
from okta_mcp.config import Config, ConfigError, decode_key, load_config
from okta_mcp.exec.output import ScrubError
from okta_mcp.logs import configure_logging
from okta_mcp.policy.loader import PolicyError
from okta_mcp.registry.loader import RegistryError
from okta_mcp.resources import ResourceError
from okta_mcp.server import serve_stdio

STARTUP_FAILED = 2
STDIO_NEEDS_DEV_MODE = (
    "--stdio: needs MCP_DEV_MODE=1 and MCP_DEV_PRINCIPAL_FILE; stdio has no authentication, "
    "so it serves only the dev principal"
)
HTTP_REFUSES_DEV_MODE = (
    "MCP_DEV_MODE: refused by the HTTP transport, which always authenticates; dev mode is "
    "okta-mcp --stdio only"
)


CHECK_PASSED = "okta-mcp: check passed"
CHECK_FAILED = "okta-mcp: check failed"
CANNOT_START = "okta-mcp: cannot start"


def _fail(errors: Sequence[str], header: str = CANNOT_START) -> int:
    print(header, file=sys.stderr)
    for line in errors:
        print(f"  {line}", file=sys.stderr)
    return STARTUP_FAILED


def _run(run: Callable[[], Awaitable[int]], header: str) -> int:
    """`run()`'s exit status, or 2 after printing its startup errors under `header`."""
    try:
        return anyio.run(run)
    # The loaders' errors, raised only before the transport opens. Anything else is a bug and
    # keeps its traceback.
    except (ConfigError, PolicyError, RegistryError, ResourceError) as e:
        return _fail(e.errors, header)
    except ScrubError as e:
        return _fail([str(e)], header)


def _serve(serve: Callable[[Config], Awaitable[None]], config: Config) -> int:
    async def run() -> int:
        await serve(config)
        return 0

    return _run(run, CANNOT_START)


def _check(config: Config, *, stdio: bool) -> int:
    async def run() -> int:
        warnings = await check(config, stdio=stdio)
        print(CHECK_PASSED)
        for warning in warnings:
            print(f"  warning: {warning}")
        return 0

    return _run(run, CHECK_FAILED)


def _refusal(config: Config, *, stdio: bool) -> str | None:
    if stdio and not config.dev_mode:
        return STDIO_NEEDS_DEV_MODE
    if not stdio and config.dev_mode:
        return HTTP_REFUSES_DEV_MODE
    return None


AUDIT_HASH = "audit-hash"
AUDIT_HASH_FAILED = "okta-mcp audit-hash: failed"


def _audit_key(args: argparse.Namespace) -> tuple[str, bytes]:
    """(where the key came from, its bytes): `--key-file`, `--cursor-key-file` (lines whose
    key derives from the cursor key), else `MCP_AUDIT_HASH_KEY(_FILE)`. Raises `ValueError`."""
    if args.key_file and args.cursor_key_file:
        raise ValueError("give --key-file or --cursor-key-file, not both")
    if args.key_file or args.cursor_key_file:
        path = args.key_file or args.cursor_key_file
        source = "--key-file" if args.key_file else "--cursor-key-file"
    elif (
        os.environ.get("MCP_AUDIT_HASH_KEY_FILE", "").strip()
        and os.environ.get("MCP_AUDIT_HASH_KEY", "").strip()
    ):
        # As the server refuses it: which one would be meant is a guess. A flag above wins.
        raise ValueError(
            "MCP_AUDIT_HASH_KEY: set MCP_AUDIT_HASH_KEY or MCP_AUDIT_HASH_KEY_FILE, not both"
        )
    elif path := os.environ.get("MCP_AUDIT_HASH_KEY_FILE", "").strip():
        source = "MCP_AUDIT_HASH_KEY_FILE"
    elif value := os.environ.get("MCP_AUDIT_HASH_KEY", "").strip():
        return "MCP_AUDIT_HASH_KEY", decode_key(value)
    else:
        raise ValueError(
            "no key: give --key-file (or --cursor-key-file for lines from before an audit key "
            "was set), or set MCP_AUDIT_HASH_KEY_FILE"
        )
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise ValueError(f"{source}: cannot read {path}") from None
    try:
        return source, decode_key(text.strip())
    except ValueError as e:
        raise ValueError(f"{source}: {e}") from None


def _audit_hash(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog=f"okta-mcp {AUDIT_HASH}",
        description=(
            "Print the hash an MCP_AUDIT_ARGS=hash audit line holds for each value (an arg, or "
            "a target or result ID), one per line, in order; key_id goes to stderr. With no "
            "values, read one per line from stdin, so they stay out of shell history. Put -- "
            "before a value that starts with -."
        ),
    )
    parser.add_argument("values", nargs="*", help="values to hash (default: stdin lines)")
    parser.add_argument("--key-file", help="the audit hash key (MCP_AUDIT_HASH_KEY_FILE)")
    parser.add_argument(
        "--cursor-key-file", help="the cursor key, for lines written without an audit key"
    )
    parser.add_argument(
        "--key-id", help="the lines' key_id: refuse to hash with a key that isn't it"
    )
    args = parser.parse_args(argv)
    try:
        _, secret = _audit_key(args)
    except ValueError as e:
        return _fail([str(e)], AUDIT_HASH_FAILED)
    key = hash_key(secret)
    if args.key_id is not None and args.key_id != key_id(key):
        return _fail(
            [f"the key's key_id is {key_id(key)}, not {args.key_id}: use the key those lines name"],
            AUDIT_HASH_FAILED,
        )
    values = args.values or [v for line in sys.stdin if (v := line.strip())]
    print(f"key_id: {key_id(key)}", file=sys.stderr)
    for value in values:
        print(hash_value(key, value))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == [AUDIT_HASH]:
        return _audit_hash(argv[1:])
    parser = argparse.ArgumentParser(
        prog="okta-mcp",
        description="Read-only MCP server for the Okta Management API.",
        epilog=f"okta-mcp {AUDIT_HASH} --help: hash values as the audit log does (investigators)",
    )
    parser.add_argument("--stdio", action="store_true", help="serve stdio dev mode")
    parser.add_argument(
        "--check",
        action="store_true",
        help="load config, key, registry and policy for the chosen transport, then exit",
    )
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    args = parser.parse_args(argv)
    if args.version:
        print(f"okta-mcp {__version__}")
        return 0
    header = CHECK_FAILED if args.check else CANNOT_START
    try:
        config = load_config()
    except ConfigError as e:
        return _fail(e.errors, header)
    configure_logging(config.log_level)
    refusal = _refusal(config, stdio=args.stdio)
    if refusal is not None:
        return _fail([refusal], header)
    if args.check:
        return _check(config, stdio=args.stdio)
    return _serve(serve_stdio if args.stdio else serve_http, config)


if __name__ == "__main__":
    sys.exit(main())
