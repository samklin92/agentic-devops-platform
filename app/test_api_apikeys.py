import json
import logging
import threading
from datetime import datetime, timedelta, timezone

import pytest
from starlette.requests import Request

from app.api import apikeys
from app.api.apikeys import (
    MAX_FILE_BYTES,
    MAX_KEYS,
    ApiKeyAuthenticator,
    KeyEntry,
    KeyFileError,
    generate_token,
    hash_token,
    parse_key_file,
)
from app.api.auth import Principal
from app.api.errors import ApiError

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


class Mono:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def request(*authorization: str) -> Request:
    headers = [(b"authorization", v.encode()) for v in authorization]
    return Request({"type": "http", "method": "GET", "path": "/", "headers": headers})


def bearer(token: str) -> Request:
    return request(f"Bearer {token}")


class KeyEnv:
    """A key file in a temp dir, with tokens made on demand."""

    def __init__(self, tmp_path):
        self.path = tmp_path / "keys.json"
        self.tokens: dict[str, str] = {}
        self.clock = Clock()
        self.mono = Mono()

    def token(self, key_id: str) -> str:
        return self.tokens.setdefault(key_id, generate_token())

    def key(self, key_id, principal, **extra):
        return {"key_id": key_id, "principal": principal,
                "sha256": hash_token(self.token(key_id)), **extra}

    def write(self, principals=None, keys=None, raw=None):
        if raw is None:
            raw = json.dumps({
                "principals": principals if principals is not None else {
                    "alice": {"roles": ["operator"]},
                    "bob": {"roles": ["approver"]},
                },
                "keys": keys if keys is not None else [
                    self.key("alice-1", "alice"), self.key("bob-1", "bob")],
            })
        self.path.write_text(raw) if isinstance(raw, str) else self.path.write_bytes(raw)

    def authenticator(self, interval=0.0) -> ApiKeyAuthenticator:
        return ApiKeyAuthenticator(self.path, clock=self.clock, monotonic=self.mono, interval=interval)


@pytest.fixture
def env(tmp_path):
    return KeyEnv(tmp_path)


def valid_doc(env):
    return {
        "principals": {"alice": {"roles": ["operator"]}},
        "keys": [env.key("alice-1", "alice")],
    }


def parse(doc) -> object:
    return parse_key_file(json.dumps(doc).encode())


def reason(doc_or_raw):
    raw = doc_or_raw if isinstance(doc_or_raw, bytes) else json.dumps(doc_or_raw).encode()
    with pytest.raises(KeyFileError) as error:
        parse_key_file(raw)
    return error.value.reason, error.value.where


# ---- token helpers ----


def test_a_token_has_the_prefix_and_43_url_safe_characters():
    token = generate_token()
    assert token.startswith("adp_") and len(token) == 47
    assert apikeys._TOKEN.fullmatch(token)


def test_tokens_are_unique():
    assert len({generate_token() for _ in range(200)}) == 200


def test_the_hash_is_sha256_hex_and_stable():
    assert hash_token("adp_x") == hash_token("adp_x") != hash_token("adp_y")
    assert len(hash_token("adp_x")) == 64


# ---- validating a whole file ----


def test_a_valid_file_becomes_an_immutable_key_set(env):
    keyset = parse({
        "principals": {"alice": {"roles": ["operator", "viewer"]}, "bob": {"roles": ["approver"]}},
        "keys": [env.key("a1", "alice"), env.key("b1", "bob", expires_at="2027-03-01T00:00:00Z", disabled=False)],
    })
    assert keyset.roles_of("alice") == frozenset({"operator", "viewer"})
    assert [k.key_id for k in keyset.keys] == ["a1", "b1"]
    assert keyset.keys[1].expires_at == datetime(2027, 3, 1, tzinfo=timezone.utc)
    with pytest.raises(Exception):
        keyset.keys[0].disabled = True


def test_an_empty_key_list_is_valid_and_means_nobody_can_log_in():
    keyset = parse({"principals": {"alice": {"roles": ["viewer"]}}, "keys": []})
    assert keyset.keys == ()
    assert parse({"principals": {}, "keys": []}).principals == ()


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (lambda d: d.pop("keys"), "invalid_structure"),
        (lambda d: d.pop("principals"), "invalid_structure"),
        (lambda d: d.update(extra=1), "invalid_structure"),
        (lambda d: d.update(principals=[]), "invalid_structure"),
        (lambda d: d["principals"].update({"bad name": {"roles": ["viewer"]}}), "invalid_principal"),
        (lambda d: d["principals"].update({"": {"roles": ["viewer"]}}), "invalid_principal"),
        (lambda d: d["principals"].update({"x" * 129: {"roles": ["viewer"]}}), "invalid_principal"),
        (lambda d: d["principals"].update(carol="viewer"), "invalid_structure"),
        (lambda d: d["principals"].update(carol={"roles": ["viewer"], "x": 1}), "invalid_structure"),
        (lambda d: d["principals"].update(carol={}), "invalid_structure"),
        (lambda d: d["principals"].update(carol={"roles": []}), "invalid_roles"),
        (lambda d: d["principals"].update(carol={"roles": "viewer"}), "invalid_roles"),
        (lambda d: d["principals"].update(carol={"roles": ["root"]}), "invalid_roles"),
        (lambda d: d["principals"].update(carol={"roles": ["viewer", "viewer"]}), "invalid_roles"),
        (lambda d: d["principals"].update(carol={"roles": [1]}), "invalid_roles"),
        (lambda d: d.update(keys={}), "invalid_structure"),
        (lambda d: d["keys"].append("x"), "invalid_structure"),
        (lambda d: d["keys"][0].pop("sha256"), "invalid_structure"),
        (lambda d: d["keys"][0].update(extra=1), "invalid_structure"),
        (lambda d: d["keys"][0].update(key_id="bad id"), "invalid_key"),
        (lambda d: d["keys"][0].update(key_id=""), "invalid_key"),
        (lambda d: d["keys"][0].update(key_id="k" * 65), "invalid_key"),
        (lambda d: d["keys"][0].update(sha256="A" * 64), "invalid_key"),
        (lambda d: d["keys"][0].update(sha256="ab"), "invalid_key"),
        (lambda d: d["keys"][0].update(sha256="g" * 64), "invalid_key"),
        (lambda d: d["keys"][0].update(principal="nobody"), "unknown_principal"),
        (lambda d: d["keys"][0].update(principal=7), "unknown_principal"),
        (lambda d: d["keys"][0].update(disabled="false"), "invalid_key"),
        (lambda d: d["keys"][0].update(disabled=0), "invalid_key"),
        (lambda d: d["keys"][0].update(expires_at="2027-03-01T00:00:00"), "invalid_expiry"),
        (lambda d: d["keys"][0].update(expires_at="2027-03-01"), "invalid_expiry"),
        (lambda d: d["keys"][0].update(expires_at=20270301), "invalid_expiry"),
        (lambda d: d["keys"][0].update(expires_at="soon"), "invalid_expiry"),
        (lambda d: d["keys"].append(dict(d["keys"][0], sha256="b" * 64)), "duplicate_key_id"),
        (lambda d: d["keys"].append(dict(d["keys"][0], key_id="other")), "duplicate_key_hash"),
    ],
)
def test_every_kind_of_invalid_file_is_refused_with_a_code(env, mutate, expected):
    doc = valid_doc(env)
    mutate(doc)
    assert reason(doc)[0] == expected


@pytest.mark.parametrize(
    "raw",
    [b"", b"not json", b"\xff\xfe\x00", b"[]", b"null", b'"keys"', b"{", b'{"principals": {}, "keys": []} trailing'],
)
def test_garbage_is_refused(raw):
    assert reason(raw)[0] in {"invalid_json", "invalid_structure"}


@pytest.mark.parametrize(
    "raw",
    [
        b'{"principals": {}, "principals": {}, "keys": []}',
        b'{"principals": {"alice": {"roles": ["viewer"]}, "alice": {"roles": ["approver"]}}, "keys": []}',
    ],
)
def test_a_repeated_field_is_an_error_never_last_one_wins(raw):
    assert reason(raw)[0] == "duplicate_field"


def test_a_repeated_field_inside_a_key_entry_is_refused(env):
    entry = json.dumps(env.key("a1", "alice"))[:-1] + ', "disabled": false, "disabled": true}'
    raw = ('{"principals": {"alice": {"roles": ["viewer"]}}, "keys": [' + entry + "]}").encode()
    assert reason(raw)[0] == "duplicate_field"


def test_an_oversized_file_and_too_many_keys_are_refused(env):
    assert reason(b" " * (MAX_FILE_BYTES + 1))[0] == "file_too_large"
    doc = {"principals": {"alice": {"roles": ["viewer"]}},
           "keys": [{"key_id": f"k{n}", "principal": "alice", "sha256": f"{n:064x}"}
                    for n in range(MAX_KEYS + 1)]}
    assert reason(doc)[0] == "invalid_structure"


def test_the_error_names_a_position_but_never_a_value(env):
    doc = valid_doc(env)
    doc["keys"].append(dict(doc["keys"][0], key_id="SECRET VALUE!"))
    code, where = reason(doc)
    assert (code, where) == ("invalid_key", "keys[1]")
    assert "SECRET" not in where


def test_one_bad_entry_rejects_the_whole_file(env):
    doc = valid_doc(env)
    doc["principals"]["bob"] = {"roles": ["approver"]}
    doc["keys"] += [env.key("b1", "bob"), {"key_id": "bad key", "principal": "bob", "sha256": "0" * 64}]
    assert reason(doc)[0] == "invalid_key"


def test_expiry_is_normalised_to_utc(env):
    doc = valid_doc(env)
    doc["keys"][0]["expires_at"] = "2027-03-01T05:30:00+05:30"
    assert parse(doc).keys[0].expires_at == datetime(2027, 3, 1, 0, 0, tzinfo=timezone.utc)


def test_a_key_is_active_until_its_expiry_and_never_when_disabled():
    expiry = T0 + timedelta(days=1)
    key = KeyEntry("k", "alice", "0" * 64, expiry, False)
    assert key.active(T0)
    assert key.active(expiry - timedelta(seconds=1))
    assert not key.active(expiry)
    assert not key.active(expiry + timedelta(days=1))
    assert not KeyEntry("k", "alice", "0" * 64, None, True).active(T0)
    assert KeyEntry("k", "alice", "0" * 64, None, False).active(T0 + timedelta(days=9999))


def test_only_approvers_with_an_active_key_are_approvers(env):
    keyset = parse({
        "principals": {
            "bob": {"roles": ["approver"]}, "carol": {"roles": ["approver"]},
            "dave": {"roles": ["approver"]}, "erin": {"roles": ["operator"]},
        },
        "keys": [
            env.key("b1", "bob"),
            env.key("c1", "carol", disabled=True),
            env.key("d1", "dave", expires_at="2026-01-01T00:00:00Z"),
            env.key("e1", "erin"),
        ],
    })
    assert keyset.approvers(T0) == frozenset({"bob"})


def test_an_unknown_principal_has_no_roles(env):
    assert parse(valid_doc(env)).roles_of("nobody") == frozenset()


# ---- authenticating ----


def test_a_valid_token_gives_its_principal_and_roles(env):
    env.write()
    auth = env.authenticator()
    assert auth.authenticate(bearer(env.token("alice-1"))) == Principal("alice", {"operator"})
    assert auth.authenticate(bearer(env.token("bob-1"))) == Principal("bob", {"approver"})


def test_the_scheme_is_case_insensitive(env):
    env.write()
    auth = env.authenticator()
    assert auth.authenticate(request(f"bearer {env.token('alice-1')}")).id == "alice"
    assert auth.authenticate(request(f"BEARER {env.token('alice-1')}")).id == "alice"


def refused(auth, req):
    with pytest.raises(ApiError) as error:
        auth.authenticate(req)
    return (error.value.status_code, error.value.code, error.value.message, error.value.headers)


def test_every_refusal_is_the_same_401(env):
    env.write()
    auth = env.authenticator()
    good = env.token("alice-1")
    other = generate_token()
    cases = [
        request(),
        request(""),
        request("Bearer"),
        request("Bearer "),
        request(f"Basic {good}"),
        request(f"Token {good}"),
        request(good),
        request(f"Bearer {other}"),
        request(f"Bearer {good}x"),
        request(f"Bearer  {good}"),
        request(f"Bearer {good[:-1]}"),
        request(f"Bearer {good.upper()}"),
        request(f"Bearer {good}", f"Bearer {good}"),
        request(f"Bearer {good}", f"Bearer {other}"),
        request(f"Bearer {hash_token(good)}"),
    ]
    results = {repr(refused(auth, c)) for c in cases}
    assert len(results) == 1
    status, code, message, headers = refused(auth, cases[0])
    assert (status, code, headers) == (401, "unauthorized", {"WWW-Authenticate": "Bearer"})
    assert good not in message


def test_a_disabled_key_does_not_authenticate_but_a_sibling_key_does(env):
    env.write(keys=[env.key("alice-old", "alice", disabled=True), env.key("alice-new", "alice")])
    auth = env.authenticator()
    refused(auth, bearer(env.token("alice-old")))
    assert auth.authenticate(bearer(env.token("alice-new"))).id == "alice"


def test_a_key_expires_without_a_reload(env):
    env.write(keys=[env.key("alice-1", "alice", expires_at="2026-12-02T12:00:00Z")])
    auth = env.authenticator(interval=10_000)
    assert auth.authenticate(bearer(env.token("alice-1"))).id == "alice"
    env.clock.advance(days=1, seconds=1)
    refused(auth, bearer(env.token("alice-1")))


def test_two_keys_for_one_principal_support_rotation(env):
    env.write(keys=[env.key("alice-1", "alice"), env.key("alice-2", "alice")])
    auth = env.authenticator()
    assert auth.authenticate(bearer(env.token("alice-1"))).id == "alice"
    assert auth.authenticate(bearer(env.token("alice-2"))).id == "alice"


def test_known_approvers_follow_the_file_and_the_clock(env):
    env.write(
        principals={"bob": {"roles": ["approver"]}, "carol": {"roles": ["approver"]}},
        keys=[env.key("b1", "bob"), env.key("c1", "carol", expires_at="2026-12-02T00:00:00Z")],
    )
    auth = env.authenticator(interval=10_000)
    assert auth.known_approvers() == frozenset({"bob", "carol"})
    env.clock.advance(days=2)
    assert auth.known_approvers() == frozenset({"bob"})


# ---- reloading, and failing closed ----


def test_a_revoked_key_stops_working_without_a_restart(env):
    env.write()
    auth = env.authenticator()
    assert auth.authenticate(bearer(env.token("bob-1"))).id == "bob"
    env.write(keys=[env.key("alice-1", "alice"), env.key("bob-1", "bob", disabled=True)])
    refused(auth, bearer(env.token("bob-1")))
    assert auth.authenticate(bearer(env.token("alice-1"))).id == "alice"


def test_a_new_key_works_without_a_restart(env):
    env.write()
    auth = env.authenticator()
    refused(auth, bearer(env.token("carol-1")))
    env.write(principals={"carol": {"roles": ["viewer"]}}, keys=[env.key("carol-1", "carol")])
    assert auth.authenticate(bearer(env.token("carol-1"))).id == "carol"


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        "",
        "{",
        '{"principals": {}}',
        '{"principals": {"alice": {"roles": ["root"]}}, "keys": []}',
    ],
)
def test_an_invalid_edit_denies_everyone_at_once_and_keeps_nothing(env, raw):
    env.write()
    auth = env.authenticator()
    assert auth.authenticate(bearer(env.token("alice-1"))).id == "alice"
    env.write(raw=raw)
    refused(auth, bearer(env.token("alice-1")))
    refused(auth, bearer(env.token("bob-1")))
    assert auth.known_approvers() == frozenset()


def test_a_corrected_file_restores_authentication_without_a_restart(env, caplog):
    env.write()
    auth = env.authenticator()
    env.write(raw="oops")
    refused(auth, bearer(env.token("alice-1")))
    with caplog.at_level(logging.INFO, logger="app.api"):
        env.write()
        assert auth.authenticate(bearer(env.token("alice-1"))).id == "alice"
    assert "authentication restored" in caplog.text


def test_a_half_valid_file_activates_nothing(env):
    env.write()
    auth = env.authenticator()
    # The first entries are fine; a later one is not. None of it may be used.
    env.write(
        principals={"alice": {"roles": ["operator"]}, "bob": {"roles": ["approver"]}},
        keys=[env.key("alice-1", "alice"), env.key("bob-1", "bob"),
              {"key_id": "broken one", "principal": "bob", "sha256": "0" * 64}],
    )
    refused(auth, bearer(env.token("alice-1")))
    refused(auth, bearer(env.token("bob-1")))


def test_a_deleted_file_denies_everyone_and_a_new_one_restores(env):
    env.write()
    auth = env.authenticator()
    env.path.unlink()
    refused(auth, bearer(env.token("alice-1")))
    env.write()
    assert auth.authenticate(bearer(env.token("alice-1"))).id == "alice"


def test_an_unreadable_path_denies_everyone(env):
    env.path.mkdir()  # a directory where a file should be
    auth = env.authenticator()
    refused(auth, bearer(generate_token()))


def test_a_start_with_a_missing_or_invalid_file_denies_and_never_raises(env):
    assert env.authenticator().known_approvers() == frozenset()
    env.write(raw="garbage")
    refused(env.authenticator(), bearer(generate_token()))


def test_the_file_is_only_re_read_after_the_interval(env):
    env.write()
    auth = env.authenticator(interval=1.0)
    token = env.token("alice-1")
    env.write(keys=[env.key("alice-1", "alice", disabled=True), env.key("bob-1", "bob")])
    assert auth.authenticate(bearer(token)).id == "alice"  # too soon to notice
    env.mono.advance(0.5)
    assert auth.authenticate(bearer(token)).id == "alice"
    env.mono.advance(0.6)
    refused(auth, bearer(token))


def test_an_unchanged_file_is_not_parsed_again(env, monkeypatch):
    env.write()
    calls = []
    real = apikeys.parse_key_file
    monkeypatch.setattr(apikeys, "parse_key_file", lambda raw: calls.append(1) or real(raw))
    auth = env.authenticator()
    for _ in range(5):
        auth.authenticate(bearer(env.token("alice-1")))
    assert len(calls) == 1
    env.write(keys=[env.key("alice-1", "alice")])
    auth.authenticate(bearer(env.token("alice-1")))
    assert len(calls) == 2


def test_a_change_is_noticed_even_if_the_size_stays_the_same(env):
    env.write(keys=[env.key("alice-1", "alice"), env.key("bob-1", "bob")])
    auth = env.authenticator()
    assert auth.authenticate(bearer(env.token("bob-1"))).id == "bob"
    env.write(keys=[env.key("alice-1", "alice"), env.key("bob-1", "bob", disabled=True)])
    refused(auth, bearer(env.token("bob-1")))


# ---- what is logged ----


def test_an_invalid_file_logs_one_error_with_a_reason_and_no_key_material(env, caplog):
    env.write()
    auth = env.authenticator()
    token, digest = env.token("alice-1"), hash_token(env.token("alice-1"))
    with caplog.at_level(logging.INFO, logger="app.api"):
        env.write(raw=json.dumps({"principals": {"alice": {"roles": ["operator"]}},
                                  "keys": [{"key_id": "bad key", "principal": "alice", "sha256": digest}]}))
        for _ in range(5):
            with pytest.raises(ApiError):
                auth.authenticate(bearer(token))
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert "invalid_key" in errors[0].getMessage() and "keys[0]" in errors[0].getMessage()
    assert token not in caplog.text and digest not in caplog.text and "bad key" not in caplog.text


@pytest.mark.parametrize(
    "raw",
    [
        "not json at all",
        "",
        '{"principals": {}}',
        '{"principals": {}, "principals": {}, "keys": []}',
        '{"principals": {"alice": {"roles": ["root"]}}, "keys": []}',
        '{"principals": {"alice": {"roles": ["viewer"]}}, "keys": [{"key_id": "k", "principal": "z", "sha256": "%s"}]}' % ("ab" * 32),
    ],
)
def test_no_failure_kind_ever_logs_a_hash_or_a_token(env, caplog, raw):
    import re
    env.write()
    auth = env.authenticator()
    with caplog.at_level(logging.DEBUG):
        env.write(raw=raw)
        with pytest.raises(ApiError):
            auth.authenticate(bearer(env.token("alice-1")))
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert not re.search(r"[0-9a-f]{32,}", caplog.text)
    assert not re.search(r"adp_[A-Za-z0-9_-]{10,}", caplog.text)


def test_each_new_cause_is_logged_once(env, caplog):
    env.write()
    auth = env.authenticator()
    with caplog.at_level(logging.ERROR, logger="app.api"):
        env.write(raw="one")
        auth.known_approvers()
        auth.known_approvers()
        env.write(raw="two")
        auth.known_approvers()
        env.path.unlink()
        auth.known_approvers()
        auth.known_approvers()
    assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == 3


def test_no_token_or_hash_is_ever_logged_while_authenticating(env, caplog):
    env.write()
    auth = env.authenticator()
    token = env.token("alice-1")
    with caplog.at_level(logging.DEBUG):
        auth.authenticate(bearer(token))
        with pytest.raises(ApiError):
            auth.authenticate(bearer(generate_token()))
        with pytest.raises(ApiError):
            auth.authenticate(bearer(token + "x"))
    assert token not in caplog.text and hash_token(token) not in caplog.text


# ---- concurrency ----


def test_authentication_during_reloads_is_always_all_or_nothing(env):
    env.write(principals={"alice": {"roles": ["operator"]}}, keys=[env.key("alice-1", "alice")])
    valid_a = env.path.read_text()
    env.write(principals={"bob": {"roles": ["approver"]}}, keys=[env.key("bob-1", "bob")])
    valid_b = env.path.read_text()
    auth = env.authenticator(interval=0.0)
    stop = threading.Event()
    problems: list[str] = []
    tokens = {"alice": env.token("alice-1"), "bob": env.token("bob-1")}

    def writer():
        contents = [valid_a, "{\"principals\": {", valid_b, "", valid_a]
        n = 0
        while not stop.is_set():
            env.path.write_text(contents[n % len(contents)])
            n += 1

    def reader(name):
        for _ in range(300):
            try:
                principal = auth.authenticate(bearer(tokens[name]))
                if principal.id != name:
                    problems.append(f"{name} authenticated as {principal.id}")
            except ApiError as error:
                if error.status_code != 401:
                    problems.append(f"unexpected {error.status_code}")
            except Exception as error:  # nothing else may escape
                problems.append(type(error).__name__)

    threads = [threading.Thread(target=reader, args=(n,)) for n in ("alice", "bob", "alice", "bob")]
    w = threading.Thread(target=writer)
    w.start()
    [t.start() for t in threads]
    [t.join() for t in threads]
    stop.set()
    w.join()
    assert problems == []


# ---- principal_for (E1: a valid file, a declared principal, an active key) ----


def test_principal_for_returns_a_declared_principal_with_an_active_key(env):
    env.write()
    auth = env.authenticator()
    assert auth.principal_for("alice") == Principal("alice", {"operator"})
    assert auth.principal_for("bob") == Principal("bob", {"approver"})


@pytest.mark.parametrize(
    "value", ["nobody", "", " alice", "alice ", "ALICE", "alice\n", "alic"]
)
def test_principal_for_matches_the_declared_id_exactly(env, value):
    env.write()
    assert env.authenticator().principal_for(value) is None


class _SneakyId(str):
    pass


@pytest.mark.parametrize(
    "value", [None, 1, b"alice", ("alice",), ["alice"], object(), _SneakyId("alice")]
)
def test_principal_for_accepts_only_a_plain_string(env, value):
    env.write()
    assert env.authenticator().principal_for(value) is None


def test_principal_for_needs_an_active_key_not_just_a_declaration(env):
    env.write(
        principals={
            name: {"roles": ["approver"]}
            for name in ("bob", "carol", "dave", "erin", "frank")
        },
        keys=[
            env.key("b1", "bob"),
            env.key("c1", "carol", disabled=True),
            env.key("d1", "dave", expires_at="2026-01-01T00:00:00Z"),
            env.key("e1", "erin", disabled=True),
            env.key("e2", "erin"),
        ],
    )
    auth = env.authenticator()
    assert auth.principal_for("bob") is not None
    assert auth.principal_for("carol") is None  # its only key is disabled
    assert auth.principal_for("dave") is None  # its only key has expired
    assert auth.principal_for("erin") is not None  # one disabled, one active
    assert auth.principal_for("frank") is None  # declared, no key at all


def test_principal_for_follows_the_clock_to_the_second(env):
    env.write(
        principals={"bob": {"roles": ["approver"]}},
        keys=[env.key("b1", "bob", expires_at="2026-12-02T12:00:00Z")],
    )
    auth = env.authenticator(interval=10_000)
    env.clock.advance(hours=23, minutes=59, seconds=59)
    assert auth.principal_for("bob") == Principal("bob", {"approver"})
    env.clock.advance(seconds=1)
    assert auth.principal_for("bob") is None


def test_principal_for_stops_when_the_keys_are_disabled_without_a_restart(env):
    env.write()
    auth = env.authenticator()
    assert auth.principal_for("bob") is not None
    env.write(keys=[env.key("alice-1", "alice"), env.key("bob-1", "bob", disabled=True)])
    assert auth.principal_for("bob") is None
    assert auth.principal_for("alice") is not None


def test_principal_for_reports_the_roles_the_file_has_now(env):
    env.write()
    auth = env.authenticator()
    env.write(principals={"bob": {"roles": ["viewer"]}}, keys=[env.key("bob-1", "bob")])
    assert auth.principal_for("bob") == Principal("bob", {"viewer"})
    assert auth.principal_for("alice") is None


@pytest.mark.parametrize(
    "raw", ["oops", "{}", '{"principals": {}, "keys": "x"}', b"\xff\xfe"]
)
def test_principal_for_denies_everyone_when_the_file_is_invalid(env, raw):
    env.write()
    auth = env.authenticator()
    assert auth.principal_for("bob") is not None
    env.write(raw=raw)
    assert auth.principal_for("alice") is None
    assert auth.principal_for("bob") is None


def test_principal_for_denies_everyone_when_the_file_is_missing_and_recovers(env):
    env.write()
    auth = env.authenticator()
    env.path.unlink()
    assert auth.principal_for("bob") is None
    env.write()
    assert auth.principal_for("bob") == Principal("bob", {"approver"})


def test_principal_for_recovers_when_the_file_is_corrected_without_a_restart(env):
    env.write()
    auth = env.authenticator()
    env.write(raw="oops")
    assert auth.principal_for("alice") is None
    env.write()
    assert auth.principal_for("alice") == Principal("alice", {"operator"})


def test_principal_for_with_an_invalid_file_at_startup_denies_and_never_raises(env):
    env.write(raw="oops")
    assert env.authenticator().principal_for("alice") is None


def test_principal_for_and_authenticate_share_one_error_per_cause(env, caplog):
    env.write()
    auth = env.authenticator()
    with caplog.at_level(logging.ERROR, logger="app.api"):
        env.write(raw="oops")
        for _ in range(3):
            auth.principal_for("alice")
            auth.known_approvers()
        with pytest.raises(ApiError):
            auth.authenticate(bearer(env.token("alice-1")))
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1
    assert env.token("alice-1") not in caplog.text
