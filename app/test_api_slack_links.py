# Tests for app/api/slack/links.py (M4 step 4a).

import json
import logging
import threading
import time
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from app.api.apikeys import MAX_FILE_BYTES, KeyFileError
from app.api.slack import links as links_module
from app.api.slack.links import (
    MAX_LINKS,
    LinkEntry,
    LinkResult,
    SlackLinks,
    parse_link_file,
)
from app.test_api_apikeys import T0, Clock, Mono

TEAM = "T012ABCDE"
OTHER_TEAM = "T0OTHER99"
ALICE = "U0000ALICE"
ALICE_2 = "U0000ALIC2"
BOB = "U00000BOB1"


def link(link_id, team, user, principal, **extra):
    return {
        "link_id": link_id,
        "team_id": team,
        "user_id": user,
        "principal": principal,
        **extra,
    }


def default_links():
    return [
        link("alice-1", TEAM, ALICE, "alice"),
        link("alice-2", TEAM, ALICE_2, "alice"),
        link("bob-1", TEAM, BOB, "bob"),
    ]


def doc_bytes(links) -> bytes:
    return json.dumps({"links": links}).encode()


def parse(links):
    return parse_link_file(doc_bytes(links))


def refused(doc_or_raw):
    raw = doc_or_raw if isinstance(doc_or_raw, bytes) else json.dumps(doc_or_raw).encode()
    with pytest.raises(KeyFileError) as error:
        parse_link_file(raw)
    return error.value.reason, error.value.where


def one(**over):
    entry = link("a-1", TEAM, ALICE, "alice")
    entry.update(over)
    return {"links": [entry]}


class LinkEnv:
    """A link file in a temp dir, with an injectable clock."""

    def __init__(self, tmp_path):
        self.path = tmp_path / "slack_links.json"
        self.clock = Clock()
        self.mono = Mono()

    def write(self, links=None, raw=None):
        if raw is None:
            raw = json.dumps({"links": default_links() if links is None else links})
        self.path.write_text(raw) if isinstance(raw, str) else self.path.write_bytes(raw)

    def links(self, interval=0.0) -> SlackLinks:
        return SlackLinks(self.path, clock=self.clock, monotonic=self.mono, interval=interval)


@pytest.fixture
def env(tmp_path):
    return LinkEnv(tmp_path)


class _SneakyStr(str):
    pass


# ---- parsing ----


def test_a_valid_file_becomes_an_immutable_link_set():
    linkset = parse(default_links())
    assert isinstance(linkset.links, tuple) and len(linkset.links) == 3
    entry = linkset.links[0]
    assert entry == LinkEntry("alice-1", TEAM, ALICE, "alice", None, False)
    with pytest.raises(FrozenInstanceError):
        entry.principal = "mallory"
    with pytest.raises(FrozenInstanceError):
        linkset.links = ()


def test_an_empty_link_list_is_valid_and_links_nobody(env):
    env.write(links=[])
    assert env.links().resolve(TEAM, ALICE) == LinkResult("unlinked")


def test_one_principal_may_have_several_slack_identities(env):
    env.write()
    auth = env.links()
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")
    assert auth.resolve(TEAM, ALICE_2) == LinkResult("linked", "alice")


def test_the_same_user_id_in_two_teams_is_two_identities(env):
    env.write(
        links=[
            link("a-1", TEAM, ALICE, "alice"),
            link("a-2", OTHER_TEAM, ALICE, "bob"),
        ]
    )
    auth = env.links()
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")
    assert auth.resolve(OTHER_TEAM, ALICE) == LinkResult("linked", "bob")


def test_enterprise_and_workspace_style_ids_are_accepted():
    parse([link("e-1", "E012ABCDE", "W012ABCDE", "alice")])


def test_the_most_links_allowed_are_accepted_and_one_more_is_refused():
    many = [link(f"L{i}", TEAM, f"U{i:08d}", "alice") for i in range(MAX_LINKS)]
    assert len(parse(many).links) == MAX_LINKS
    assert refused({"links": [0] * (MAX_LINKS + 1)}) == ("invalid_structure", "links")


def test_an_oversized_file_is_refused():
    assert refused(b" " * (MAX_FILE_BYTES + 1)) == ("file_too_large", "")


@pytest.mark.parametrize(
    "team",
    ["t012abcde", "X012ABCDE", "U012ABCDE", "T", "T0", "T012 ABCDE", "T012ABCDE\n",
     "", "T012\u00c5BCDE", 123, None, "T" + "A" * 64],
)
def test_a_bad_team_id_is_refused(team):
    assert refused(one(team_id=team)) == ("invalid_slack_id", "links[0]")


@pytest.mark.parametrize(
    "user",
    ["u0000alice", "T0000ALICE", "A0000ALICE", "U", "U0", "U 0000ALICE", "U0000ALICE\n",
     "", "U\u00c50000", 5, None, "U" + "A" * 64],
)
def test_a_bad_user_id_is_refused(user):
    assert refused(one(user_id=user)) == ("invalid_slack_id", "links[0]")


@pytest.mark.parametrize(
    "principal", ["", "has space", "a" * 129, 5, None, "alice\n", "ali/ce"]
)
def test_a_bad_principal_is_refused(principal):
    assert refused(one(principal=principal)) == ("invalid_principal", "links[0]")


@pytest.mark.parametrize("link_id", ["", "a b", "x" * 65, 5, None, "a/b"])
def test_a_bad_link_id_is_refused(link_id):
    assert refused(one(link_id=link_id)) == ("invalid_link", "links[0]")


@pytest.mark.parametrize("disabled", ["yes", 1, 0, None, "false"])
def test_disabled_must_be_a_real_boolean(disabled):
    assert refused(one(disabled=disabled)) == ("invalid_link", "links[0]")


def test_a_repeated_link_id_is_refused():
    doc = {"links": [link("x", TEAM, ALICE, "alice"), link("x", TEAM, BOB, "bob")]}
    assert refused(doc) == ("duplicate_link_id", "links[1]")


def test_one_slack_identity_cannot_map_to_two_principals():
    doc = {"links": [link("a", TEAM, ALICE, "alice"), link("b", TEAM, ALICE, "mallory")]}
    assert refused(doc) == ("duplicate_slack_identity", "links[1]")


def test_the_same_identity_twice_for_one_principal_is_also_refused():
    doc = {"links": [link("a", TEAM, ALICE, "alice"), link("b", TEAM, ALICE, "alice")]}
    assert refused(doc) == ("duplicate_slack_identity", "links[1]")


@pytest.mark.parametrize(
    "raw",
    [
        b"", b"oops", b"[]", b"null", b"{}", b'{"links": {}}', b'{"links": "x"}',
        b'{"links": null}', b'{"links": [], "extra": 1}', b"\xff\xfe",
        b'{"links": [1]}', b'{"links": [[]]}',
    ],
)
def test_every_wrong_structure_is_refused_with_a_code(raw):
    reason, where = refused(raw)
    assert reason and isinstance(where, str)


def test_unknown_missing_and_repeated_fields_are_refused():
    base = link("a-1", TEAM, ALICE, "alice")
    refused({"links": [{**base, "email": "alice@example.com"}]})
    refused({"links": [{**base, "display_name": "Alice"}]})
    for key in ("link_id", "team_id", "user_id", "principal"):
        refused({"links": [{k: v for k, v in base.items() if k != key}]})
    assert refused(b'{"links": [], "links": []}')[0] == "duplicate_field"
    repeated = (
        b'{"links": [{"link_id": "a", "link_id": "b", "team_id": "T012ABCDE", '
        b'"user_id": "U0000ALICE", "principal": "alice"}]}'
    )
    assert refused(repeated)[0] == "duplicate_field"


@pytest.mark.parametrize("expires", ["tomorrow", 123, None, "2027-13-45T00:00:00Z", True, ""])
def test_a_bad_expiry_is_refused(expires):
    refused(one(expires_at=expires))


def test_one_bad_entry_rejects_the_whole_file():
    good = link("a-1", TEAM, ALICE, "alice")
    bad = link("a-2", TEAM, BOB, "has space")
    assert refused({"links": [good, bad]}) == ("invalid_principal", "links[1]")


def test_the_error_names_a_position_but_never_a_value():
    secret = "TSECRET-TOKEN-VALUE"
    with pytest.raises(KeyFileError) as error:
        parse_link_file(json.dumps(one(team_id=secret)).encode())
    text = " ".join([str(error.value), repr(error.value), repr(error.value.args), error.value.where])
    assert "SECRET" not in text
    assert error.value.reason == "invalid_slack_id" and error.value.where == "links[0]"
    assert str(error.value) == error.value.reason


@pytest.mark.parametrize(
    "stamp", ["2027-01-01T00:00:00Z", "2027-01-01T02:00:00+02:00"]
)
def test_expiry_is_normalised_to_utc(stamp):
    entry = parse([link("a-1", TEAM, ALICE, "alice", expires_at=stamp)]).links[0]
    assert entry.expires_at == datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert entry.expires_at.utcoffset() == timedelta(0)


def test_a_link_is_active_until_its_expiry_and_never_when_disabled():
    expiry = T0 + timedelta(days=1)
    entry = LinkEntry("l", TEAM, ALICE, "alice", expiry, False)
    assert entry.active(T0)
    assert entry.active(expiry - timedelta(seconds=1))
    assert not entry.active(expiry)
    assert not entry.active(expiry + timedelta(days=1))
    assert not LinkEntry("l", TEAM, ALICE, "alice", None, True).active(T0)
    assert LinkEntry("l", TEAM, ALICE, "alice", None, False).active(T0 + timedelta(days=9999))


def test_a_link_result_carries_a_principal_only_when_linked():
    assert LinkResult("linked", "alice").principal == "alice"
    for status in ("unlinked", "link_inactive", "links_unavailable"):
        assert LinkResult(status).principal is None
        with pytest.raises(ValueError):
            LinkResult(status, "alice")
    with pytest.raises(ValueError):
        LinkResult("linked")
    with pytest.raises(ValueError):
        LinkResult("linked", "")
    with pytest.raises(ValueError):
        LinkResult("bogus")


# ---- resolving ----


def test_an_exact_identity_resolves_to_its_principal(env):
    env.write()
    auth = env.links()
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")
    assert auth.resolve(TEAM, BOB) == LinkResult("linked", "bob")


@pytest.mark.parametrize(
    "team, user",
    [
        (TEAM, "U0000NOBODY"),
        ("T0NOTHERE", ALICE),
        (OTHER_TEAM, ALICE),
        (TEAM, "u0000alice"),
        ("t012abcde", ALICE),
        (TEAM, " " + ALICE),
        (TEAM, ALICE + " "),
        (TEAM, ALICE + "\n"),
        (ALICE, TEAM),
        (TEAM, ""),
        ("", ""),
        (None, ALICE),
        (TEAM, None),
        (1, 2),
        (TEAM.encode(), ALICE.encode()),
        ((TEAM,), [ALICE]),
        (_SneakyStr(TEAM), _SneakyStr(ALICE)),
    ],
)
def test_anything_but_an_exact_known_pair_is_unlinked(env, team, user):
    env.write()
    assert env.links().resolve(team, user) == LinkResult("unlinked")


def test_a_disabled_link_is_inactive_and_a_sibling_link_still_works(env):
    env.write(
        links=[
            link("alice-1", TEAM, ALICE, "alice", disabled=True),
            link("alice-2", TEAM, ALICE_2, "alice"),
        ]
    )
    auth = env.links()
    assert auth.resolve(TEAM, ALICE) == LinkResult("link_inactive")
    assert auth.resolve(TEAM, ALICE_2) == LinkResult("linked", "alice")


def test_an_expired_link_is_inactive_without_a_reload(env):
    env.write(links=[link("alice-1", TEAM, ALICE, "alice", expires_at="2026-12-02T12:00:00Z")])
    auth = env.links(interval=10_000)
    env.clock.advance(hours=23, minutes=59, seconds=59)
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")
    env.clock.advance(seconds=1)
    assert auth.resolve(TEAM, ALICE) == LinkResult("link_inactive")


def test_a_link_to_an_unknown_principal_still_resolves_here(env):
    # Authorisation is elsewhere: principal_for and the role check decide later.
    env.write(links=[link("g-1", TEAM, ALICE, "ghost")])
    assert env.links().resolve(TEAM, ALICE) == LinkResult("linked", "ghost")


def test_a_new_link_works_and_a_removed_or_disabled_one_stops_without_a_restart(env):
    env.write(links=[link("alice-1", TEAM, ALICE, "alice")])
    auth = env.links()
    assert auth.resolve(TEAM, BOB) == LinkResult("unlinked")
    env.write(links=[link("alice-1", TEAM, ALICE, "alice"), link("bob-1", TEAM, BOB, "bob")])
    assert auth.resolve(TEAM, BOB) == LinkResult("linked", "bob")
    env.write(links=[link("alice-1", TEAM, ALICE, "alice", disabled=True)])
    assert auth.resolve(TEAM, ALICE) == LinkResult("link_inactive")
    assert auth.resolve(TEAM, BOB) == LinkResult("unlinked")
    env.write(links=[])
    assert auth.resolve(TEAM, ALICE) == LinkResult("unlinked")


def test_a_relinked_identity_follows_the_file(env):
    env.write(links=[link("a-1", TEAM, ALICE, "alice")])
    auth = env.links()
    env.write(links=[link("a-1", TEAM, ALICE, "bob")])
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "bob")


# ---- reloading, and failing closed ----


@pytest.mark.parametrize(
    "raw",
    ["oops", "{}", '{"links": "x"}', b"\xff\xfe",
     json.dumps(one(principal="has space"))],
)
def test_an_invalid_edit_refuses_everyone_at_once_and_keeps_nothing(env, raw):
    env.write()
    auth = env.links()
    assert auth.resolve(TEAM, ALICE).status == "linked"
    env.write(raw=raw)
    for team, user in ((TEAM, ALICE), (TEAM, BOB), (TEAM, "U0000NOBODY")):
        assert auth.resolve(team, user) == LinkResult("links_unavailable")


def test_a_corrected_file_restores_service_without_a_restart(env, caplog):
    env.write()
    auth = env.links()
    env.write(raw="oops")
    assert auth.resolve(TEAM, ALICE) == LinkResult("links_unavailable")
    with caplog.at_level(logging.INFO, logger="app.api"):
        env.write()
        assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")
    assert "approvals restored" in caplog.text


def test_a_half_valid_file_activates_nothing(env):
    env.write(links=[link("alice-1", TEAM, ALICE, "alice")])
    auth = env.links()
    env.write(
        links=[
            link("alice-1", TEAM, ALICE, "alice"),
            link("bob-1", TEAM, BOB, "has space"),
        ]
    )
    assert auth.resolve(TEAM, ALICE) == LinkResult("links_unavailable")
    assert auth.resolve(TEAM, BOB) == LinkResult("links_unavailable")


def test_a_deleted_file_refuses_everyone_and_a_new_one_restores(env):
    env.write()
    auth = env.links()
    env.path.unlink()
    assert auth.resolve(TEAM, ALICE) == LinkResult("links_unavailable")
    env.write()
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")


def test_an_unreadable_path_refuses_everyone_and_recovers(env):
    env.write()
    auth = env.links()
    env.path.unlink()
    env.path.mkdir()  # reading a directory fails with an OSError
    assert auth.resolve(TEAM, ALICE) == LinkResult("links_unavailable")
    env.path.rmdir()
    env.write()
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")


def test_a_start_with_a_missing_or_invalid_file_refuses_and_never_raises(env):
    assert env.links().resolve(TEAM, ALICE) == LinkResult("links_unavailable")
    env.write(raw="oops")
    assert env.links().resolve(TEAM, ALICE) == LinkResult("links_unavailable")


def test_the_file_is_only_re_read_after_the_interval(env):
    env.write(links=[link("a-1", TEAM, ALICE, "alice")])
    auth = env.links(interval=10)
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")
    env.write(links=[link("a-1", TEAM, ALICE, "bob")])
    env.mono.advance(9.9)
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")
    env.mono.advance(0.2)
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "bob")


def test_an_unchanged_file_is_not_parsed_again(env, monkeypatch):
    env.write()
    auth = env.links()
    calls = []
    real = links_module.parse_link_file

    def counting(raw):
        calls.append(1)
        return real(raw)

    monkeypatch.setattr(links_module, "parse_link_file", counting)
    for _ in range(5):
        auth.resolve(TEAM, ALICE)
    assert calls == []
    env.write(links=[link("alice-1", TEAM, ALICE, "bob")])
    auth.resolve(TEAM, ALICE)
    assert calls == [1]


def test_a_change_is_noticed_even_if_the_size_stays_the_same(env):
    env.write(links=[link("alice-1", TEAM, ALICE, "alice")])
    auth = env.links()
    env.write(links=[link("alice-1", TEAM, ALICE, "alicf")])
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alicf")


def test_each_refresh_reads_the_file_once_and_uses_those_bytes(env, monkeypatch):
    a = doc_bytes([link("a-1", TEAM, ALICE, "alice")])
    b = doc_bytes([link("a-1", TEAM, ALICE, "bob")])
    c = doc_bytes([])
    reads = iter([a, b, c])
    monkeypatch.setattr(SlackLinks, "_read", lambda self: next(reads))
    auth = SlackLinks(env.path, clock=env.clock, monotonic=env.mono, interval=10_000)
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "alice")
    assert next(reads) == b  # the load consumed exactly one read
    env.mono.advance(10_001)  # the next refresh reads c, the empty set
    assert auth.resolve(TEAM, ALICE) == LinkResult("unlinked")


def test_the_previous_set_stays_in_place_until_the_new_one_is_complete(env, monkeypatch):
    env.write(links=[link("a-1", TEAM, ALICE, "alice")])
    auth = env.links()
    seen = []
    real = links_module.parse_link_file

    def spy(raw):
        seen.append(auth._links)  # what a concurrent request would read right now
        return real(raw)

    monkeypatch.setattr(links_module, "parse_link_file", spy)
    env.write(links=[link("a-1", TEAM, ALICE, "bob")])
    assert auth.resolve(TEAM, ALICE) == LinkResult("linked", "bob")
    assert len(seen) == 1
    assert seen[0] is not None and seen[0].links[0].principal == "alice"


def _hammer(env, monkeypatch, docs, allowed):
    state = {"raw": docs[0]}
    monkeypatch.setattr(SlackLinks, "_read", lambda self: state["raw"])
    auth = SlackLinks(env.path, clock=env.clock, monotonic=env.mono, interval=0.0)
    stop = threading.Event()
    seen: list[LinkResult] = []
    errors: list[BaseException] = []

    def writer():
        i = 0
        while not stop.is_set():
            state["raw"] = docs[i % len(docs)]
            i += 1
            time.sleep(0)

    def reader():
        try:
            for _ in range(300):
                seen.append(auth.resolve(TEAM, ALICE))
        except BaseException as error:  # noqa: BLE001
            errors.append(error)

    flipper = threading.Thread(target=writer)
    readers = [threading.Thread(target=reader) for _ in range(4)]
    flipper.start()
    for thread in readers:
        thread.start()
    for thread in readers:
        thread.join()
    stop.set()
    flipper.join()
    assert errors == []
    assert len(seen) == 1200
    assert all(result in allowed for result in seen)


def test_lookups_during_reloads_between_two_valid_sets_see_one_or_the_other(env, monkeypatch):
    docs = [
        doc_bytes([link("a-1", TEAM, ALICE, "alice")]),
        doc_bytes([link("a-1", TEAM, ALICE, "bob")]),
    ]
    _hammer(
        env, monkeypatch, docs,
        {LinkResult("linked", "alice"), LinkResult("linked", "bob")},
    )


def test_lookups_during_reloads_with_an_invalid_file_never_see_a_mixture(env, monkeypatch):
    docs = [
        doc_bytes([link("a-1", TEAM, ALICE, "alice")]),
        b"oops",
        doc_bytes([link("a-1", TEAM, ALICE, "bob")]),
    ]
    _hammer(
        env, monkeypatch, docs,
        {
            LinkResult("linked", "alice"),
            LinkResult("linked", "bob"),
            LinkResult("links_unavailable"),
        },
    )


# ---- logging ----


def test_an_invalid_file_logs_one_error_with_a_reason_and_no_ids(env, caplog):
    env.write()
    auth = env.links()
    bad = json.dumps(one(principal="bad principal"))
    with caplog.at_level(logging.ERROR, logger="app.api"):
        env.write(raw=bad)
        for _ in range(3):
            auth.resolve(TEAM, ALICE)
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1
    text = caplog.text
    assert "invalid_principal" in text and "links[0]" in text
    for leaked in (TEAM, ALICE, "bad principal", "alice", "a-1"):
        assert leaked not in text


def test_each_new_cause_is_logged_once(env, caplog):
    env.write()
    auth = env.links()
    with caplog.at_level(logging.ERROR, logger="app.api"):
        env.write(raw="oops")
        auth.resolve(TEAM, ALICE)
        auth.resolve(TEAM, ALICE)
        env.path.unlink()
        auth.resolve(TEAM, ALICE)
        auth.resolve(TEAM, ALICE)
        env.write(raw='{"links": 5}')
        auth.resolve(TEAM, ALICE)
        auth.resolve(TEAM, ALICE)
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 3
    assert "invalid_json" in caplog.text and "file_missing" in caplog.text
    assert "invalid_structure" in caplog.text


def test_nothing_from_the_file_is_logged_while_resolving(env, caplog):
    env.write()
    auth = env.links()
    with caplog.at_level(logging.DEBUG, logger="app.api"):
        auth.resolve(TEAM, ALICE)
        auth.resolve(TEAM, "U0000NOBODY")
        auth.resolve(None, None)
    assert caplog.records == []
