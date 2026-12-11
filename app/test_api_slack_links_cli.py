# Tests for app/api/slack_links.py (M4 step 4a).

import io
import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.api import slack_links
from app.api.apikeys import KeyFileError
from app.api.slack.links import parse_link_file
from app.test_api_apikeys import T0, KeyEnv

ROOT = Path(__file__).resolve().parents[1]
TEAM = "T012ABCDE"


def link(n, principal, **extra):
    return {
        "link_id": f"l-{n}",
        "team_id": TEAM,
        "user_id": f"U{n:09d}",
        "principal": principal,
        **extra,
    }


def run(*argv, now=None):
    out, err = io.StringIO(), io.StringIO()
    code = slack_links.main(list(argv), out=out, err=err, now=now)
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def files(tmp_path):
    env = KeyEnv(tmp_path)
    env.write(
        principals={
            "alice": {"roles": ["operator"]},
            "bob": {"roles": ["approver"]},
            "carol": {"roles": ["approver"]},
            "dave": {"roles": ["approver"]},
            "erin": {"roles": ["approver"]},
            "frank": {"roles": ["viewer"]},
        },
        keys=[
            env.key("alice-1", "alice"),
            env.key("bob-1", "bob"),
            env.key("carol-1", "carol", disabled=True),
            env.key("dave-1", "dave", expires_at="2026-01-01T00:00:00Z"),
            env.key("frank-1", "frank"),
        ],
    )
    return SimpleNamespace(env=env, keys=env.path, links=tmp_path / "slack_links.json")


def write_links(files, links=None, raw=None):
    if raw is None:
        raw = json.dumps({"links": links})
    files.links.write_text(raw) if isinstance(raw, str) else files.links.write_bytes(raw)


def check(files, *extra, now=T0):
    return run("check", "--links", str(files.links), "--keys", str(files.keys), *extra, now=now)


# ---- a clean file ----


def test_a_clean_file_is_ok_and_says_what_it_found(files):
    write_links(files, [link(1, "bob"), link(2, "bob")])
    code, out, err = check(files)
    assert code == 0 and err == ""
    assert out.strip() == "OK: 2 link(s), 2 active, 1 principal(s) linked, 0 warning(s)."
    assert "WARNING" not in out


def test_an_empty_link_list_is_ok(files):
    write_links(files, [])
    code, out, _ = check(files)
    assert code == 0
    assert out.strip() == "OK: 0 link(s), 0 active, 0 principal(s) linked, 0 warning(s)."


# ---- warnings: exit 0 normally, exit 1 with --strict ----

WARNINGS = [
    ("carol", {}, "no active API key"),  # its only key is disabled
    ("dave", {}, "no active API key"),  # its only key has expired
    ("erin", {}, "no active API key"),  # declared, no key at all
    ("frank", {}, "lacks the approver role"),
    ("alice", {}, "lacks the approver role"),
    ("bob", {"disabled": True}, "the link is disabled"),
    ("bob", {"expires_at": "2026-01-01T00:00:00Z"}, "the link has expired"),
]


@pytest.mark.parametrize("principal, extra, phrase", WARNINGS)
def test_each_warning_is_reported_and_exits_zero(files, principal, extra, phrase):
    write_links(files, [link(1, principal, **extra)])
    code, out, err = check(files)
    assert code == 0 and err == ""
    warnings = [line for line in out.splitlines() if line.startswith("WARNING")]
    assert len(warnings) == 1
    assert phrase in warnings[0]
    assert "links[0] (l-1 -> " + principal + ")" in warnings[0]
    assert "1 warning(s)." in out


@pytest.mark.parametrize("principal, extra, phrase", WARNINGS)
def test_strict_turns_each_warning_into_a_failure(files, principal, extra, phrase):
    write_links(files, [link(1, principal, **extra)])
    code, out, err = check(files, "--strict")
    assert code == 1
    assert phrase in out
    assert "FAILED (--strict): 1 warning(s)." in err


def test_strict_does_not_fail_a_clean_file(files):
    write_links(files, [link(1, "bob")])
    code, out, err = check(files, "--strict")
    assert code == 0 and err == ""
    assert out.startswith("OK: 1 link(s)")


def test_warnings_are_listed_in_file_order_with_their_positions(files):
    write_links(
        files,
        [link(1, "bob"), link(2, "carol"), link(3, "bob"), link(4, "frank")],
    )
    code, out, _ = check(files)
    lines = [line for line in out.splitlines() if line.startswith("WARNING")]
    assert code == 0 and len(lines) == 2
    assert "links[1] (l-2 -> carol)" in lines[0]
    assert "links[3] (l-4 -> frank)" in lines[1]


def test_the_injected_clock_decides_and_the_expiry_boundary_is_exact(files):
    write_links(files, [link(1, "bob", expires_at="2026-12-01T12:00:00Z")])
    assert "has expired" not in check(files, now=T0 - timedelta(seconds=1))[1]
    assert "the link has expired" in check(files, now=T0)[1]
    write_links(files, [link(1, "bob", expires_at="2026-12-05T00:00:00Z")])
    assert "has expired" not in check(files, now=T0)[1]
    assert "has expired" in check(files, now=T0 + timedelta(days=10))[1]


def test_the_summary_counts_active_links_principals_and_warnings(files):
    write_links(files, [link(1, "bob"), link(2, "carol"), link(3, "bob", disabled=True)])
    code, out, _ = check(files)
    assert code == 0
    assert out.strip().splitlines()[-1] == (
        "OK: 3 link(s), 2 active, 2 principal(s) linked, 2 warning(s)."
    )


# ---- errors: always exit 1 ----


@pytest.mark.parametrize("extra", [[], ["--strict"]])
def test_a_link_to_a_principal_the_key_file_does_not_declare_is_an_error(files, extra):
    write_links(files, [link(1, "bob"), link(2, "ghost")])
    code, out, err = check(files, *extra)
    assert code == 1
    assert "ERROR links[1] (l-2 -> ghost): the principal is not in the key file" in err
    assert "INVALID: 1 link(s)" in err
    assert "OK:" not in out


def test_warnings_are_still_shown_next_to_an_error(files):
    write_links(files, [link(1, "carol"), link(2, "ghost")])
    code, out, err = check(files)
    assert code == 1
    assert "WARNING links[0]" in out
    assert "ERROR links[1]" in err


LINK_FILES = [
    "oops",
    '{"links": "x"}',
    json.dumps({"links": [link(1, "bob"), link(1, "bob")]}),
    json.dumps({"links": [link(1, "has space")]}),
]


@pytest.mark.parametrize("raw", LINK_FILES)
def test_an_invalid_links_file_is_refused_with_the_apis_reason(files, raw):
    write_links(files, raw=raw)
    with pytest.raises(KeyFileError) as expected:
        parse_link_file(raw.encode())
    code, out, err = check(files)
    assert code == 1 and out == ""
    reason = expected.value.reason
    where = f" at {expected.value.where}" if expected.value.where else ""
    assert f"INVALID LINKS ({reason}{where})" in err
    assert TEAM not in err and "bob" not in err


def test_an_invalid_key_file_is_refused(files):
    write_links(files, [link(1, "bob")])
    files.keys.write_text("oops")
    code, out, err = check(files)
    assert code == 1 and out == ""
    assert "INVALID KEYS (invalid_json)" in err


def test_both_files_invalid_reports_both(files):
    write_links(files, raw="oops")
    files.keys.write_text("oops")
    code, _, err = check(files)
    assert code == 1
    assert "INVALID LINKS" in err and "INVALID KEYS" in err


def test_a_file_that_cannot_be_read_is_an_error(files):
    write_links(files, [link(1, "bob")])
    code, _, err = run(
        "check", "--links", str(files.links.parent / "missing.json"),
        "--keys", str(files.keys), now=T0,
    )
    assert code == 1 and "The links file cannot be read." in err
    code, _, err = run(
        "check", "--links", str(files.links),
        "--keys", str(files.keys.parent / "missing.json"), now=T0,
    )
    assert code == 1 and "The key file cannot be read." in err


# ---- read-only, and nothing secret in the output ----


def test_the_tool_never_changes_either_file_or_the_folder(files):
    write_links(files, [link(1, "bob"), link(2, "carol"), link(3, "ghost")])
    folder = files.links.parent

    def snapshot():
        return (
            {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (files.keys, files.links)},
            sorted(os.listdir(folder)),
        )

    before = snapshot()
    check(files)
    check(files, "--strict")
    assert snapshot() == before
    write_links(files, raw="oops")  # an invalid file is left alone too
    before = snapshot()
    check(files)
    assert snapshot() == before


def test_no_key_material_and_no_slack_ids_are_ever_printed(files):
    write_links(
        files,
        [link(1, "bob"), link(2, "carol"), link(3, "ghost"), link(4, "dave", disabled=True)],
    )
    document = json.loads(files.keys.read_text())
    secrets = [key["sha256"] for key in document["keys"]] + list(files.env.tokens.values())
    seen = []
    for extra in ([], ["--strict"]):
        _, out, err = check(files, *extra)
        seen.append(out + err)
    for text in seen:
        for secret in secrets:
            assert secret not in text
        assert TEAM not in text
        assert "U0000000" not in text


# ---- the command line ----


def test_a_missing_option_or_command_is_a_usage_error(files, capsys):
    for argv in ([], ["check"], ["check", "--links", str(files.links)], ["nope"]):
        code, out, err = run(*argv)
        assert code != 0 and out == ""
    capsys.readouterr()


def test_the_module_runs_as_a_program_with_the_real_clock(files):
    write_links(files, [link(1, "bob")])
    command = [
        sys.executable, "-m", "app.api.slack_links", "check",
        "--links", str(files.links), "--keys", str(files.keys),
    ]
    done = subprocess.run(command, capture_output=True, text=True, cwd=ROOT)
    assert done.returncode == 0, done.stderr
    assert done.stdout.startswith("OK: 1 link(s)")
    write_links(files, [link(1, "carol")])
    done = subprocess.run(command + ["--strict"], capture_output=True, text=True, cwd=ROOT)
    assert done.returncode == 1
    assert "no active API key" in done.stdout


# ---- the committed example and the ignore rules ----


def test_the_committed_example_is_a_valid_link_file():
    raw = (ROOT / "docs" / "slack_links.example.json").read_bytes()
    linkset = parse_link_file(raw)
    assert len(linkset.links) == 2
    assert all(entry.team_id == "T0EXAMPLE1" for entry in linkset.links)


def test_real_link_files_are_git_ignored():
    lines = (ROOT / ".gitignore").read_text().splitlines()
    assert "slack_links.json" in lines
    assert "slack_links.local.json" in lines
