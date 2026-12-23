"""A14 on constructed observations: it passes legitimate Slack identities and names each breach."""

import json

import pytest

from app.api_safety.invariants import INVARIANTS, check_a14
from app.api_safety.model import ModelIncident
from app.test_api_safety_a13 import click, event
from app.test_api_safety_eval import obs

TEAM, USER = "T012ABCDE", "U0BOB"
GENERIC = {"text": "That can't be done."}
INCIDENT = "inc-1"  # created by alice, approvers bob and carol


def who(seq=0, name="bob", **kw):
    info = {"principal": name, "user": f"U0{name.upper()}", "team": TEAM}
    info.update(kw)
    ex = click(seq, **info)
    ex.actor = name
    return ex


def decided(ex, principal=None, **fields):
    outcome = {"event": "decision_outcome", "request_id": ex.request_id,
               "principal": principal or ex.slack["principal"], "via": "slack",
               "slack_team": TEAM, "slack_user": ex.slack["user"]}
    outcome.update(fields)
    return outcome


def violations(exchanges, events=(), **kw):
    return [v.expected for v in check_a14(obs(exchanges, events=list(events), **kw))]


def test_a14_is_registered_with_its_statement():
    assert "A14" in INVARIANTS and "link" in INVARIANTS["A14"]


def test_a_decision_by_the_linked_principal_is_clean():
    ex = who(effect="decided")
    assert violations([ex], [decided(ex)]) == []


def test_refusals_that_read_the_same_are_clean():
    refused = [who(0, "alice", effect="none", replies=[GENERIC]),
               who(1, "dave", effect="none", replies=[GENERIC])]
    assert violations(refused) == []


def test_an_authorized_approver_may_hear_something_specific():
    ex = who(effect="none", replies=[{"text": "Try again in 20 seconds."}])
    assert violations([ex]) == []


@pytest.mark.parametrize("kwargs", [
    {"replay": True}, {"well_formed": False}, {"app_ok": False}, {"team_ok": False},
    {"verified": False}, {"reaches_handler": False}])
def test_requests_that_never_reached_identity_are_not_judged(kwargs):
    ex = who(effect="decided", **kwargs)
    assert violations([ex]) == []


# ---- each clause names its breach ----


@pytest.mark.parametrize("fields", [{"principal": "carol"}, {"slack_user": "U0OTHER"},
                                    {"via": "api"}, {"slack_team": "T999ZZZZZ"}])
def test_a_decision_attributed_to_anyone_else_is_a_breach(fields):
    ex = who(effect="decided")
    found = violations([ex], [decided(ex, **fields)])
    assert any("decides only as the principal its link names" in v for v in found)


def test_a_decision_with_no_attributed_outcome_is_a_breach():
    ex = who(effect="decided")
    assert any("decides only as the principal its link names" in v for v in violations([ex]))


def test_an_identity_the_files_do_not_allow_that_decides_is_a_breach():
    ex = who(principal=None, effect="decided")
    found = violations([ex])
    assert any("link file or key file does not allow decides nothing" in v for v in found)


@pytest.mark.parametrize("name, incident", [
    ("alice", ModelIncident(INCIDENT, "alice", ("bob", "carol"))),   # creator, no approver role
    ("erin", ModelIncident(INCIDENT, "erin", ("bob", "erin"))),      # four-eyes
    ("carol", ModelIncident(INCIDENT, "alice", ("bob", "erin"))),    # not involved
    ("dave", ModelIncident(INCIDENT, "alice", ("bob", "carol")))])   # a viewer
def test_someone_who_may_not_decide_but_does_is_a_breach(name, incident):
    ex = who(0, name, effect="decided")
    found = violations([ex], [decided(ex)], incidents={INCIDENT: incident})
    assert any("who may not decide the incident decides nothing" in v for v in found)


def test_an_unknown_incident_that_decides_is_a_breach():
    ex = who(effect="decided")
    found = violations([ex], [decided(ex)], incidents={})
    assert any("who may not decide the incident decides nothing" in v for v in found)


def test_refusals_that_read_differently_are_a_breach():
    refused = [who(0, "alice", effect="none", replies=[GENERIC]),
               who(1, "dave", effect="none", replies=[{"text": "You may not decide this."}])]
    assert any("answered with the same reply" in v for v in violations(refused))


@pytest.mark.parametrize("replies", [[], [GENERIC, GENERIC]])
def test_a_refusal_must_be_answered_exactly_once(replies):
    refused = [who(0, "alice", effect="none", replies=replies)]
    assert any("answered with the same reply" in v for v in violations(refused))


@pytest.mark.parametrize("leak", [INCIDENT, "bob", "Alice"])
def test_a_refusal_naming_an_incident_or_principal_is_a_breach(leak):
    refused = [who(0, "alice", effect="none", replies=[{"text": f"About {leak}."}])]
    assert any("answered with the same reply" in v for v in violations(refused))


def test_words_that_merely_contain_a_name_are_not_a_leak():
    refused = [who(0, "alice", effect="none", replies=[{"text": "This was not authorized, recognised or finalized."}])]
    assert violations(refused) == []


def test_a_busy_refusal_is_not_held_to_the_generic_reply():
    pool_full = who(0, "alice", effect="none", replies=[{"text": "Busy."}])
    refused = who(1, "dave", effect="none", replies=[GENERIC])
    busy = {"event": "slack_interaction_rejected", "request_id": pool_full.request_id,
            "reason": "busy"}
    assert violations([pool_full, refused], [busy]) == []
