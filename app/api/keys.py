"""Key tool: `python -m app.api.keys`.

    generate --principal ID --roles operator,approver [--key-id ID] [--expires DATE]
        Make a key. The token is printed once and never stored; only its
        hash goes in the key file.
    check FILE
        Validate a key file exactly as the API would. Run it before saving
        an edit: an invalid file locks everyone out.
    hash
        Print the sha256 of a token read from standard input.

Rotation: generate a second key for the principal, add its entry, switch the
client over, then set `"disabled": true` on the old entry (or delete it).
"""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from app.api.apikeys import (
    KeyFileError,
    generate_token,
    hash_token,
    parse_key_file,
)
from app.api.auth import ROLES

_PRINCIPAL = re.compile(r"^[A-Za-z0-9._@:-]{1,128}$")
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _parse_expiry(text: str) -> datetime:
    """A date (midnight UTC) or a timestamp with a zone, in the future."""
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            moment = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
        else:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if moment.tzinfo is None:
                raise ValueError
    except ValueError:
        raise argparse.ArgumentTypeError(
            "use YYYY-MM-DD or a timestamp with a zone, such as 2027-03-01T00:00:00Z"
        ) from None
    moment = moment.astimezone(timezone.utc)
    if moment <= datetime.now(timezone.utc):
        raise argparse.ArgumentTypeError("the expiry must be in the future")
    return moment


def _roles(text: str) -> list[str]:
    roles = [part.strip() for part in text.split(",") if part.strip()]
    if not roles or len(set(roles)) != len(roles) or not set(roles) <= ROLES:
        raise argparse.ArgumentTypeError(f"roles are a comma-separated subset of {sorted(ROLES)}")
    return roles


def _principal(text: str) -> str:
    if not _PRINCIPAL.fullmatch(text):
        raise argparse.ArgumentTypeError("a principal id uses letters, digits and . _ @ : -")
    return text


def _key_id(text: str) -> str:
    if not _KEY_ID.fullmatch(text):
        raise argparse.ArgumentTypeError("a key id uses letters, digits and . _ -")
    return text


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.api.keys", description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate", help="make a key")
    generate.add_argument("--principal", required=True, type=_principal)
    generate.add_argument("--roles", required=True, type=_roles)
    generate.add_argument("--key-id", type=_key_id)
    generate.add_argument("--expires", type=_parse_expiry)
    check = commands.add_parser("check", help="validate a key file")
    check.add_argument("file", type=Path)
    commands.add_parser("hash", help="hash a token read from stdin")
    return parser


def _generate(args: argparse.Namespace, out) -> int:
    token = generate_token()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    entry: dict = {
        "key_id": args.key_id or f"{args.principal}-{stamp}-{token[-4:].lower()}",
        "principal": args.principal,
        "sha256": hash_token(token),
    }
    if args.expires:
        entry["expires_at"] = args.expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    print("TOKEN (shown once; put it in the client's secret store, nowhere else):", file=out)
    print(f"  {token}\n", file=out)
    print('Add this to the "keys" list of the key file:', file=out)
    print(json.dumps(entry, indent=2), file=out)
    print(f'\nIf the principal is new, add to "principals":', file=out)
    print(json.dumps({args.principal: {"roles": args.roles}}, indent=2), file=out)
    return 0


def _check(args: argparse.Namespace, out, err) -> int:
    try:
        raw = args.file.read_bytes()
    except OSError:
        print("The file cannot be read.", file=err)
        return 1
    try:
        keyset = parse_key_file(raw)
    except KeyFileError as error:
        where = f" at {error.where}" if error.where else ""
        print(f"INVALID ({error.reason}{where}). The API would refuse everyone.", file=err)
        return 1
    now = datetime.now(timezone.utc)
    active = sum(1 for k in keyset.keys if k.active(now))
    print(
        f"OK: {len(keyset.principals)} principal(s), {len(keyset.keys)} key(s), "
        f"{active} active, {len(keyset.keys) - active} disabled or expired.",
        file=out,
    )
    return 0


def main(argv: Sequence[str] | None = None, stdin=None, out=None, err=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    try:
        args = _build_parser().parse_args(argv)
    except SystemExit as exit_:
        return int(exit_.code or 0)
    if args.command == "generate":
        return _generate(args, out)
    if args.command == "check":
        return _check(args, out, err)
    token = (stdin or sys.stdin).readline().strip()
    print(hash_token(token), file=out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
