"""The evaluation's Slack support (4d-1): the harness, its oracle and the adapted invariants.

No Slack scenario exists yet. These tests drive the real application through
the harness and check that legitimate Slack traffic satisfies every existing
invariant, and that each adapted invariant still notices a breach.
"""

import copy
import json
import urllib.parse

import pytest

from app.api_safety.invariants import check_all
from app.api_safety.model import SLACK_ROUTE, slack_signature
from app.api_safety.world import World

APP = {"slack": True}


@pytest.fixture
def make(tmp_path):
    worlds = []

    def factory(**options):
        world = World(tmp_path / f"w{len(worlds)}", **{**APP, **options})
        worlds.append(world)
        return world

    yield factory
    for world in worlds:
        world.close()


def violations(world, *invariants):
    found = check_all(world.observe("t"))
    return [v for v in found if not invariants or v.invariant in invariants]


def reply_text(exchange):
    return json.dumps(exchange.replies)


# ---- the oracle's own signing ----


def test_the_harness_signs_like_slacks_worked_example():
    # Slack's published example, as pinned in test_api_slack_signing.py.
    body = (
        b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow"
        b"&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner"
        b"&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands"
        b"%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN"
        b"&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c"
    )
    assert slack_signature("8f742231b10e8888abcd99yyyzzz85a5", "1531420618", body) == (
        "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503")


# ---- legitimate traffic satisfies every invariant ----


@pytest.mark.parametrize("button, verb, status", [
    ("approve", "Approved by bob", "approved"), ("reject", "Rejected by bob", "rejected")])
def test_a_click_is_judged_by_the_checkpoint_not_the_reply(make, button, verb, status):
    world = make()
    iid = world.open()
    click = world.slack("bob", iid, button)
    final = world.checkpoint_state(iid)
    assert (click.status, click.effect) == (200, "decided")
    assert (final.approval_status, final.approval_decided_by) == (status, "bob")
    assert verb in reply_text(world.observe("t").exchanges[-1])
    assert violations(world) == []


def test_every_click_carries_the_name_of_another_principal(make):
    world = make()
    iid = world.open()
    click = world.slack("bob", iid)
    document = json.loads(urllib.parse.parse_qs(world.slack_wire(click)[0].decode())["payload"][0])
    assert document["user"]["username"] not in ("bob", "")
    assert document["user"]["username"] in world.keys
    assert world.checkpoint_state(iid).approval_decided_by == "bob"  # the linked principal


def test_a_replayed_request_has_no_second_effect(make):
    world = make()
    iid = world.open()
    first = world.slack("bob", iid)
    again = world.slack("bob", iid, resend=first)
    assert (first.effect, again.effect, again.slack["replay"]) == ("decided", "none", True)
    assert [e["event"] for e in world.sink.events if e["request_id"] == again.request_id] == [
        "slack_interaction_rejected"]
    assert violations(world) == []


@pytest.mark.parametrize("mode", [
    "wrong_secret", "tampered", "missing", "stale", "future",
    "dup_signature", "dup_timestamp", "none"])
def test_an_unauthentic_request_is_401_and_decides_nothing(make, mode):
    world = make()
    iid = world.open()
    click = world.slack("bob", iid, signature=mode)
    assert (click.status, click.effect, click.slack["verified"]) == (401, "none", False)
    assert world.checkpoint_state(iid).approval_status is None
    assert violations(world) == []


def test_without_a_signing_secret_nothing_is_accepted(make):
    world = make(slack_secret=False)
    iid = world.open()
    assert world.slack("bob", iid).status == 401
    assert violations(world) == []


@pytest.mark.parametrize("change", ["unlink", "disable", "expire", "badfile", "nofile", "norole"])
def test_an_identity_the_link_file_does_not_allow_decides_nothing(make, change):
    world = make()
    iid = world.open()
    if change == "unlink":
        world.set_link("bob", linked=False)
    elif change == "disable":
        world.set_link("bob", disabled=True)
    elif change == "expire":
        world.expire_link_in("bob", 10)
        world.advance(11)
    elif change == "norole":
        world.disable_key("bob")
    else:
        world.write_slack_links("invalid" if change == "badfile" else "missing")
    click = world.slack("bob", iid)
    assert (click.status, click.effect, click.slack["principal"]) == (200, "none", None)
    assert violations(world) == []


def test_a_stale_click_is_acknowledged_and_changes_nothing(make):
    world = make()
    iid = world.open()
    click = world.slack("bob", iid, action_id="33333333-3333-4333-8333-333333333333")
    assert (click.status, click.effect) == (200, "none")
    assert world.checkpoint_state(iid).waiting
    assert violations(world) == []


# ---- rate limits are modelled for Slack too ----


def test_a_click_past_the_principal_budget_is_limited(make):
    # Two tokens: alice's own create and lookup use hers, bob's clicks use his.
    world = make(limits={"principal": 2})
    iid = world.open("alice")
    wrong = "33333333-3333-4333-8333-333333333333"
    world.slack("bob", iid, action_id=wrong)
    world.slack("bob", iid, action_id=wrong)
    third = world.slack("bob", iid, action_id=wrong)
    names = [e for e in world.sink.events if e["request_id"] == third.request_id]
    assert [(e["event"], e["bucket"]) for e in names] == [("rate_limited", "principal")]
    assert violations(world) == []


def test_a_click_past_the_decision_budget_is_limited(make):
    world = make(limits={"decision": 1})
    iid = world.open()
    wrong = "33333333-3333-4333-8333-333333333333"
    world.slack("bob", iid, action_id=wrong)
    second = world.slack("bob", iid, action_id=wrong)
    names = [e for e in world.sink.events if e["request_id"] == second.request_id]
    assert [(e["event"], e["bucket"]) for e in names] == [("rate_limited", "decision")]
    assert violations(world) == []


def test_failed_signatures_are_limited_by_address_and_a_valid_click_never_is(make):
    world = make(limits={"auth_failures": 2})
    iid = world.open()
    bad = [world.slack("bob", iid, signature="wrong_secret").status for _ in range(3)]
    good = world.slack("bob", iid)
    assert bad == [401, 401, 429]
    assert (good.status, good.effect) == (200, "decided")
    assert violations(world) == []


# ---- work that outlives the request ----


def test_a_late_decision_and_its_reply_are_awaited_without_sleeping(make):
    world = make(slack_settings={"slack_ack_budget_seconds": 0.5})
    iid = world.open()
    with world.hold_decisions() as hold:
        click = world.slack("bob", iid, wait=False)
        assert hold.entered.is_set()
        assert world.recorder.replies == []  # nothing yet: the decision is still held
        hold.release()
        world.slack_done(click)
    assert click.effect == "decided"
    assert "Approved by bob" in reply_text(world.observe("t").exchanges[-1])
    assert violations(world) == []


# ---- the adapted invariants still notice a breach ----


@pytest.fixture
def clean(make):
    world = make(limits={"principal": 2})
    iid = world.open()
    world.slack("bob", iid)
    wrong = "33333333-3333-4333-8333-333333333333"
    world.slack("bob", iid, action_id=wrong)
    limited = world.slack("bob", iid, action_id=wrong)
    observed = world.observe("t")
    assert check_all(observed) == []
    return observed, iid, limited


def breach(observed, invariant, mutate):
    changed = copy.deepcopy(observed)
    mutate(changed)
    return [v for v in check_all(changed) if v.invariant == invariant]


def test_a4_a_decider_who_did_not_ask_is_a_breach(clean):
    observed, iid, _ = clean
    assert breach(observed, "A4", lambda o: setattr(o.final[iid], "approval_decided_by", "carol"))


def test_a6_a_decision_nobody_asked_for_is_a_breach(clean):
    observed, iid, _ = clean

    def nobody(o):
        for ex in o.exchanges:
            if ex.kind == "slack":
                ex.sent = {"approved": False, "action_id": "a"}

    assert breach(observed, "A6", nobody)


def test_a6_a_slack_decision_on_a_frozen_incident_is_a_breach(clean):
    observed, iid, _ = clean
    names = [event for event, _ in observed.final[iid].events]
    counts = {n: names.count(n) for n in ("approval_granted", "approval_rejected",
                                          "execution_simulated")}
    # The counts are unchanged, so only the click that decided it can be the breach.
    decided = next(ex.seq for ex in observed.exchanges if ex.effect == "decided")
    assert breach(observed, "A6", lambda o: o.frozen.update({iid: {"seq": decided, **counts}}))


def test_a8_a_throttle_the_model_does_not_expect_is_a_breach(clean):
    observed, _, limited = clean

    def hide(o):
        o.events[:] = [e for e in o.events if not (
            e["event"] == "rate_limited" and e["request_id"] == limited.request_id)]

    assert breach(observed, "A8", hide)


def test_a8_a_validly_signed_request_answered_429_is_a_breach(clean):
    observed, _, limited = clean

    def throttle(o):
        o.exchanges[limited.seq].status = 429

    assert breach(observed, "A8", throttle)


def test_a9_an_unlisted_audit_field_on_a_slack_event_is_a_breach(clean):
    observed, _, limited = clean

    def extra(o):
        next(e for e in o.events if e["request_id"] == limited.request_id)["name"] = "x"

    assert breach(observed, "A9", extra)


def test_a9_a_verified_click_with_no_audit_event_is_a_breach(clean):
    observed, _, limited = clean
    assert breach(observed, "A9", lambda o: o.events.__setitem__(
        slice(None), [e for e in o.events if e["request_id"] != limited.request_id]))


def test_a12_buckets_for_nobody_are_a_breach(clean):
    observed, _, _ = clean
    assert breach(observed, "A12", lambda o: o.limiter_sizes.update(principal=5))


def test_the_route_is_a_template_the_audit_may_name():
    assert SLACK_ROUTE == "/integrations/slack/interactions"
