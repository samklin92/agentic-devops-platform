import io
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from app.api import keys
from app.api.apikeys import ApiKeyAuthenticator, hash_token, parse_key_file
from app.test_api_apikeys import bearer

TOKEN = re.compile(r"adp_[A-Za-z0-9_-]{43}")


def run(*argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    code = keys.main(list(argv), stdin=io.StringIO(stdin), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def parts(output: str):
    """The token and the two JSON snippets a generate run prints."""
    token = TOKEN.search(output).group(0)
    blocks = re.findall(r"\{.*?\n\}", output, flags=re.S)
    return token, json.loads(blocks[0]), json.loads(blocks[1])


# ---- generate ----


def test_generate_prints_the_token_once_and_a_matching_entry():
    code, out, _ = run("generate", "--principal", "alice", "--roles", "operator,viewer")
    assert code == 0
    assert len(TOKEN.findall(out)) == 1
    token, entry, principal = parts(out)
    assert entry["sha256"] == hash_token(token)
    assert entry["principal"] == "alice"
    assert principal == {"alice": {"roles": ["operator", "viewer"]}}
    assert token not in json.dumps(entry) and token not in json.dumps(principal)


def test_each_run_makes_a_different_token_and_key_id():
    first = parts(run("generate", "--principal", "alice", "--roles", "viewer")[1])
    second = parts(run("generate", "--principal", "alice", "--roles", "viewer")[1])
    assert first[0] != second[0]
    assert first[1]["sha256"] != second[1]["sha256"]


def test_the_default_key_id_names_the_principal_and_the_day():
    entry = parts(run("generate", "--principal", "alice", "--roles", "viewer")[1])[1]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    assert re.fullmatch(rf"alice-{stamp}-[a-z0-9_-]{{4}}", entry["key_id"])


def test_a_key_id_can_be_chosen():
    entry = parts(run("generate", "--principal", "alice", "--roles", "viewer", "--key-id", "ci-2027")[1])[1]
    assert entry["key_id"] == "ci-2027"


def test_the_printed_pieces_make_a_file_the_api_accepts(tmp_path):
    out = run("generate", "--principal", "bob", "--roles", "approver")[1]
    token, entry, principal = parts(out)
    path = tmp_path / "keys.json"
    path.write_text(json.dumps({"principals": principal, "keys": [entry]}))
    auth = ApiKeyAuthenticator(path)
    assert auth.authenticate(bearer(token)).id == "bob"
    assert auth.known_approvers() == frozenset({"bob"})


def test_expiry_is_only_included_when_asked_for():
    plain = parts(run("generate", "--principal", "a", "--roles", "viewer")[1])[1]
    assert "expires_at" not in plain
    future = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%d")
    dated = parts(run("generate", "--principal", "a", "--roles", "viewer", "--expires", future)[1])[1]
    assert dated["expires_at"] == f"{future}T00:00:00Z"


def test_an_expiry_with_a_zone_is_converted_to_utc():
    future = (datetime.now(timezone.utc) + timedelta(days=30)).replace(microsecond=0)
    local = future.astimezone(timezone(timedelta(hours=5, minutes=30))).isoformat()
    entry = parts(run("generate", "--principal", "a", "--roles", "viewer", "--expires", local)[1])[1]
    assert entry["expires_at"] == future.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize(
    "args",
    [
        ["--principal", "bad name", "--roles", "viewer"],
        ["--principal", "", "--roles", "viewer"],
        ["--principal", "a", "--roles", "root"],
        ["--principal", "a", "--roles", ""],
        ["--principal", "a", "--roles", "viewer,viewer"],
        ["--principal", "a"],
        ["--roles", "viewer"],
        ["--principal", "a", "--roles", "viewer", "--key-id", "bad id"],
        ["--principal", "a", "--roles", "viewer", "--expires", "2020-01-01"],
        ["--principal", "a", "--roles", "viewer", "--expires", "tomorrow"],
        ["--principal", "a", "--roles", "viewer", "--expires", "2099-01-01T00:00:00"],
    ],
)
def test_bad_arguments_exit_2_and_make_no_token(args, capsys):
    code, out, _ = run("generate", *args)
    assert code == 2
    assert out == ""
    assert not TOKEN.search(capsys.readouterr().out)


def test_no_command_is_a_usage_error(capsys):
    assert run()[0] == 2


# ---- check ----


def write(tmp_path, doc):
    path = tmp_path / "keys.json"
    path.write_text(doc if isinstance(doc, str) else json.dumps(doc))
    return path


def test_check_summarises_a_valid_file(tmp_path):
    past = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    path = write(tmp_path, {
        "principals": {"alice": {"roles": ["operator"]}},
        "keys": [
            {"key_id": "a1", "principal": "alice", "sha256": "1" * 64},
            {"key_id": "a2", "principal": "alice", "sha256": "2" * 64, "disabled": True},
            {"key_id": "a3", "principal": "alice", "sha256": "3" * 64, "expires_at": past},
        ],
    })
    code, out, err = run("check", str(path))
    assert (code, err) == (0, "")
    assert out.strip() == "OK: 1 principal(s), 3 key(s), 1 active, 2 disabled or expired."


def test_check_reports_the_reason_and_position_of_an_invalid_file_but_not_its_content(tmp_path):
    secret = "f" * 64
    path = write(tmp_path, {
        "principals": {"alice": {"roles": ["operator"]}},
        "keys": [{"key_id": "bad key", "principal": "alice", "sha256": secret}],
    })
    code, out, err = run("check", str(path))
    assert code == 1 and out == ""
    assert "invalid_key" in err and "keys[0]" in err and "refuse everyone" in err
    assert secret not in err and "bad key" not in err


def test_check_fails_on_garbage_and_on_a_missing_file(tmp_path):
    assert run("check", str(write(tmp_path, "not json")))[0] == 1
    code, _, err = run("check", str(tmp_path / "missing.json"))
    assert code == 1 and "cannot be read" in err


def test_check_agrees_with_the_authenticator(tmp_path):
    """The tool must never bless a file the API would reject."""
    docs = [
        {"principals": {}, "keys": []},
        {"principals": {"a": {"roles": ["viewer"]}}, "keys": [{"key_id": "k", "principal": "z", "sha256": "0" * 64}]},
        {"principals": {"a": {"roles": ["viewer"]}}, "keys": [{"key_id": "k", "principal": "a", "sha256": "0" * 64}]},
    ]
    for doc in docs:
        path = write(tmp_path, doc)
        try:
            parse_key_file(path.read_bytes())
            valid = True
        except Exception:
            valid = False
        assert (run("check", str(path))[0] == 0) is valid


# ---- hash ----


def test_hash_reads_the_token_from_stdin_and_prints_its_sha256():
    token = "adp_" + "x" * 43
    code, out, _ = run("hash", stdin=token + "\n")
    assert code == 0 and out.strip() == hash_token(token)


# ---- as a program ----


@pytest.mark.slow
def test_the_module_runs_as_a_program():
    result = subprocess.run(
        [sys.executable, "-m", "app.api.keys", "generate", "--principal", "ci", "--roles", "operator"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert len(TOKEN.findall(result.stdout)) == 1
    assert TOKEN.search(result.stderr) is None


# ---- the committed example ----


def test_the_example_key_file_is_valid_and_grants_nobody_access():
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "docs" / "api_keys.example.json"
    keyset = parse_key_file(path.read_bytes())
    assert run("check", str(path))[0] == 0
    assert [k.key_id for k in keyset.keys] == ["alice-example"]
    # Its token was discarded when it was made, so no token matches it.
    assert keyset.keys[0].sha256 not in {hash_token(f"adp_{'x' * 43}"), hash_token("")}
