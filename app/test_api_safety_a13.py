"""A13 on constructed observations: it passes legitimate Slack traffic and names each breach."""

import pytest

from app.api_safety.invariants import INVARIANTS, check_a13
from app.api_safety.model import SLACK_ROUTE, Exchange
from app.test_api_safety_eval import obs


def click(seq=0, *, status=200, text="", effect="none", replies=(), request_id=None, **info):
    base = {"verified": True, "replay": False, "well_formed": True, "app_ok": True,
            "team_ok": True, "reaches_handler": True, "cause": "signature_mismatch",
            "principal": "bob", "principal_charge": True}
    base.update(info)
    return Exchange(
        seq=seq, actor="bob", credential="valid", authenticated=base["verified"],
        method="POST", path=SLACK_ROUTE, kind="slack", route=SLACK_ROUTE,
        limited_endpoint=False, sent={"approved": True, "action_id": "a"}, incident="inc-1",
        address="203.0.113.10", time=0.0, keyfile_state="valid", status=status, response={},
        text=text, headers={}, request_id=request_id or f"{seq:032x}", slack=base,
        effect=effect, replies=list(replies))


def event(ex, name, reason=None):
    return {"event": name, "request_id": ex.request_id, "reason": reason}


def violations(exchanges, events=(), **kw):
    return [v.expected for v in check_a13(obs(exchanges, events=list(events), **kw))]


def test_a13_is_registered_with_its_statement():
    assert "A13" in INVARIANTS and "signature" in INVARIANTS["A13"]


def test_a_decided_click_is_clean():
    ex = click(effect="decided")
    assert violations([ex], [event(ex, "decision_outcome")]) == []


@pytest.mark.parametrize("mode_status, cause", [(401, "signature_mismatch"), (429, None)])
def test_an_unauthentic_request_refused_is_clean(mode_status, cause):
    ex = click(status=mode_status, verified=False, cause=cause)
    events = [event(ex, "authentication_failed", cause)] if mode_status == 401 else []
    assert violations([ex], events) == []


@pytest.mark.parametrize("name, kwargs", [
    ("replay", {"replay": True}), ("bad_payload", {"well_formed": False}),
    ("wrong_app", {"app_ok": False}), ("wrong_workspace", {"team_ok": False})])
def test_a_request_left_alone_is_clean(name, kwargs):
    ex = click(**kwargs)
    assert violations([ex], [event(ex, "slack_interaction_rejected", name)]) == []


# ---- each clause names its breach ----


@pytest.mark.parametrize("changes", [
    {"status": 200}, {"effect": "decided"}, {"replies": [{"text": "x"}]}])
def test_not_authentic_but_acted_on_is_a_breach(changes):
    ex = click(**{"verified": False, "status": 401, **changes})
    found = violations([ex], [event(ex, "authentication_failed", "signature_mismatch")])
    assert any("is refused with 401 and has no effect" in v for v in found)


def test_a_wrong_cause_is_a_breach():
    ex = click(status=401, verified=False, cause="timestamp_skew")
    found = violations([ex], [event(ex, "authentication_failed", "signature_mismatch")])
    assert any("audited with its cause" in v for v in found)


@pytest.mark.parametrize("changes", [{"status": 503}, {"status": 429}, {"text": "oops"}])
def test_an_authentic_request_not_acknowledged_is_a_breach(changes):
    ex = click(**changes)
    found = violations([ex], [event(ex, "request_failed")])
    assert any("answered 200 with an empty body" in v for v in found)


@pytest.mark.parametrize("kwargs, name, phrase", [
    ({"replay": True}, "replay", "audited as a replay"),
    ({"well_formed": False}, "bad_payload", "audited as bad_payload"),
    ({"app_ok": False}, "wrong_app", "another app"),
    ({"team_ok": False}, "wrong_workspace", "another workspace")])
@pytest.mark.parametrize("fault", ["acted", "answered", "misaudited"])
def test_a_request_that_should_be_left_alone_but_was_not_is_a_breach(kwargs, name, phrase, fault):
    changes = {"acted": {"effect": "decided"}, "answered": {"replies": [{"text": "x"}]},
               "misaudited": {}}[fault]
    ex = click(**kwargs, **changes)
    reason = "unlinked" if fault == "misaudited" else name
    found = violations([ex], [event(ex, "slack_interaction_rejected", reason)])
    assert any(phrase in v for v in found)


@pytest.mark.parametrize("configured, lines, clean", [
    (True, 0, True), (True, 1, False), (False, 1, True), (False, 0, False), (False, 2, False)])
def test_a_missing_secret_is_logged_once(configured, lines, clean):
    logs = [("ERROR", "Slack is enabled without a signing secret; every request is refused.")] * lines
    observed = obs([], logs=logs)
    observed.slack_secret_configured = configured
    found = [v.expected for v in check_a13(observed)]
    assert (found == []) is clean
    assert all("logged as an ERROR once" in v for v in found)


def test_a_restart_logs_the_missing_secret_again():
    logs = [("ERROR", "Slack is enabled without a signing secret; every request is refused.")] * 2
    observed = obs([], logs=logs, restarts=[3])
    observed.slack_secret_configured = False
    assert check_a13(observed) == []


def test_requests_that_never_reached_the_handler_are_not_judged():
    ex = click(status=413, verified=False, reaches_handler=False)
    assert violations([ex]) == []
