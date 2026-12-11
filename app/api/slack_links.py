"""Slack link tool: `python -m app.api.slack_links`.

    check --links FILE --keys FILE [--strict]
        Validate a Slack link file exactly as the API would, then check it
        against the key file the API uses. Run it before saving an edit: an
        invalid links file refuses every Slack approval.

Errors (exit 1): a file that cannot be read or is invalid, and a link to a
principal that the key file does not declare.

Warnings (exit 0, or exit 1 with --strict): a link that is disabled or
expired, and a link whose principal has no active API key or lacks the
approver role. Slack approval would be refused for those links.

The tool only reads. It never writes either file. It prints no key material
and no Slack ids; it names links by position, link id and principal.
"""

import argparse
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from app.api.apikeys import KeyFileError, parse_key_file
from app.api.slack.links import parse_link_file


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.api.slack_links", description=__doc__.split("\n")[0]
    )
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="validate a link file against the key file")
    check.add_argument("--links", required=True, type=Path, help="the Slack link file")
    check.add_argument("--keys", required=True, type=Path, help="the API key file")
    check.add_argument("--strict", action="store_true", help="treat warnings as failures")
    return parser


def _read(path: Path, label: str, err) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        print(f"The {label} file cannot be read.", file=err)
        return None


def _where(error: KeyFileError) -> str:
    return f" at {error.where}" if error.where else ""


def _check(args: argparse.Namespace, out, err, now: datetime) -> int:
    links_raw = _read(args.links, "links", err)
    keys_raw = _read(args.keys, "key", err)
    if links_raw is None or keys_raw is None:
        return 1
    failed = False
    try:
        linkset = parse_link_file(links_raw)
    except KeyFileError as error:
        print(
            f"INVALID LINKS ({error.reason}{_where(error)}). "
            "Slack approvals would be refused for everyone.",
            file=err,
        )
        failed = True
    try:
        keyset = parse_key_file(keys_raw)
    except KeyFileError as error:
        print(
            f"INVALID KEYS ({error.reason}{_where(error)}). "
            "The API would refuse everyone, so no Slack identity could act either.",
            file=err,
        )
        failed = True
    if failed:
        return 1

    declared = dict(keyset.principals)
    errors: list[str] = []
    warnings: list[str] = []
    for index, entry in enumerate(linkset.links):
        label = f"links[{index}] ({entry.link_id} -> {entry.principal})"
        if entry.principal not in declared:
            errors.append(f"{label}: the principal is not in the key file")
            continue
        if entry.disabled:
            warnings.append(f"{label}: the link is disabled")
        if entry.expires_at is not None and now >= entry.expires_at:
            warnings.append(f"{label}: the link has expired")
        if keyset.active_roles(entry.principal, now) is None:
            warnings.append(
                f"{label}: the principal has no active API key, "
                "so Slack approval would be refused"
            )
        if "approver" not in declared[entry.principal]:
            warnings.append(f"{label}: the principal lacks the approver role")

    for line in warnings:
        print(f"WARNING {line}", file=out)
    if errors:
        for line in errors:
            print(f"ERROR {line}", file=err)
        print(
            f"INVALID: {len(errors)} link(s) point at a principal the key file "
            "does not declare. Slack approval would be refused for them.",
            file=err,
        )
        return 1

    active = sum(1 for entry in linkset.links if entry.active(now))
    principals = len({entry.principal for entry in linkset.links})
    print(
        f"OK: {len(linkset.links)} link(s), {active} active, "
        f"{principals} principal(s) linked, {len(warnings)} warning(s).",
        file=out,
    )
    if warnings and args.strict:
        print(f"FAILED (--strict): {len(warnings)} warning(s).", file=err)
        return 1
    return 0


def main(
    argv: Sequence[str] | None = None,
    out=None,
    err=None,
    now: datetime | None = None,
) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    try:
        args = _build_parser().parse_args(argv)
    except SystemExit as exit_:
        return int(exit_.code or 0)
    return _check(args, out, err, now or datetime.now(timezone.utc))


if __name__ == "__main__":
    raise SystemExit(main())
