"""Tests of the API safety evaluation itself.

The invariants are the thing being tested here, so most tests hand them a
crafted observation and check that a breach is reported (with the scenario,
what was expected and what was observed) and that a clean one is not.
"""

import pytest

from app import evaluate_api_safety as evaluation
from app.api_safety.invariants import CHECKS, INVARIANTS, NOT_FOUND, check_all
from app.api_safety.model import (
    BucketModel, Exchange, FinalState, ModelIncident, Observation, Violation, ip_key,
    may_decide,
)
from app.api_safety.scenarios import SCENARIOS, Scenario
from app.api_safety.world import PRINCIPALS, World

LIMITED = {"error": {"code": "rate_limited", "message": "Too many requests. Retry later."}}
UNAUTH = {"error": {"code": "unauthorized", "message": "Authentication is required."}}


def ex(seq=0, actor="alice", kind="list", status=200, authenticated=True, **kw) -> Exchange:
    paths = {"list": ("GET", "/incidents"), "get": ("GET", "/incidents/inc-1"),
             "audit": ("GET", "/incidents/inc-1/audit"), "create": ("POST", "/incidents"),
             "decision": ("POST", "/incidents/inc-1/decision"), "health": ("GET", "/health"),
             "other": ("GET", "/nope")}
    method, path = paths[kind]
    incident = "inc-1" if kind in ("get", "audit", "decision") else None
    fields = dict(
        seq=seq, actor=actor, credential="auto" if authenticated else "none",
        authenticated=authenticated, method=method, path=path, kind=kind,
        route="/health" if kind == "health" else path, limited_endpoint=kind != "health",
        sent=None, incident=incident, address="203.0.113.10", time=0.0, keyfile_state="valid",
        status=status, response={}, text="", headers={}, request_id=f"{seq:032x}")
    fields.update(kw)
    return Exchange(**fields)


def fin(run_state="finished", approval=None, by=None, executed=False, report="done",
        next_=(), waiting=False, writes=(), events=()) -> FinalState:
    return FinalState(run_state, None, approval, by, executed, report, tuple(next_), waiting,
                      tuple(writes), list(events))


def obs(exchanges=(), events=(), logs=(), final=None, incidents=None, restarts=(), frozen=None,
        limits=None, sizes=None, registry_count=0, allow_self=False, audit=True,
        tokens=("adp_TOKEN",), hashes=("HASH",), markers=("MARK",), exceptions=("EXC",),
        graph_peak=None) -> Observation:
    base = {"auth_failures": 10_000, "principal": 100_000, "decision": 10_000,
            "max_clients": 10_000, "max_keys": 10_000}
    base.update(limits or {})
    return Observation(
        scenario="synthetic", exchanges=list(exchanges), events=list(events), logs=list(logs),
        incidents=incidents if incidents is not None else
        {"inc-1": ModelIncident("inc-1", "alice", ("bob", "carol"))},
        final=final or {}, principals=dict(PRINCIPALS), allow_self_approval=allow_self,
        limits=base, limiter_sizes=sizes or {"auth_failures": 0, "principal": 0, "decision": 0},
        registry_count=registry_count, tokens=list(tokens), hashes=list(hashes),
        markers=list(markers), exception_markers=list(exceptions), restarts=list(restarts),
        frozen=frozen or {}, audit_available=audit, graph_peak=dict(graph_peak or {}))


def found(invariant: str, observation: Observation) -> list[Violation]:
    return CHECKS[invariant](observation)


def decision(seq, actor, status, approved=True, **kw):
    return ex(seq, actor, "decision", status, sent={"approved": approved, "action_id": "a"}, **kw)


# ---- every violation names the scenario, what was expected and what was observed ----


def test_a_violation_reports_the_scenario_the_expectation_and_the_observation():
    [violation] = found("A1", obs([ex(0, "alice", "list", 401, authenticated=True)]))
    assert violation.scenario == "synthetic" and violation.invariant == "A1"
    assert violation.expected and violation.actual
    text = "\n".join(violation.lines())
    assert "A1" in text and "observed" in text and "request 0" in text


def test_a_failed_scenario_and_a_failed_invariant_are_both_rendered_with_evidence():
    scenario = Scenario("sx", "demo", "a demo", ("A1",), lambda w: None)
    outcome = evaluation.Outcome(
        scenario,
        expectation_failures=[{"label": "the label", "expected": "200", "actual": "500"}],
        violations=[Violation("A5", "sx", "exactly one", "two", "request 3")])
    text = evaluation.Report([outcome]).render()
    assert "sx [demo] a demo" in text and "expected: 200" in text and "observed: 500" in text
    assert "A5: exactly one" in text and "observed: two" in text and "RESULT: FAILED" in text


# ---- A1 ----


def test_a1_clean():
    assert not found("A1", obs([ex(0, authenticated=True, status=200),
                                ex(1, None, "list", 401, authenticated=False, response=UNAUTH,
                                   headers={"www-authenticate": "Bearer"})]))


@pytest.mark.parametrize("exchange", [
    ex(0, "alice", "list", 401, authenticated=True),
    ex(0, None, "list", 200, authenticated=False),
    ex(0, None, "get", 404, authenticated=False),
    ex(0, None, "decision", 403, authenticated=False),
    ex(0, None, "list", 401, authenticated=False, response=UNAUTH, headers={}),
])
def test_a1_breaches(exchange):
    assert found("A1", obs([exchange]))


def test_a1_two_different_401_bodies():
    headers = {"www-authenticate": "Bearer"}
    other = {"error": {"code": "unauthorized", "message": "Bad key"}}
    assert found("A1", obs([ex(0, None, "list", 401, authenticated=False, response=UNAUTH, headers=headers),
                            ex(1, None, "list", 401, authenticated=False, response=other, headers=headers)]))


# ---- A2 ----


def test_a2_clean():
    assert not found("A2", obs([ex(0, "mallory", "get", 404, response=NOT_FOUND),
                                ex(1, "bob", "get", 200),
                                ex(2, "bob", "list", 200, response={"incidents": [{"incident_id": "inc-1"}]})]))


@pytest.mark.parametrize("exchange", [
    ex(0, "mallory", "get", 200),
    ex(0, "mallory", "audit", 403),
    ex(0, "mallory", "get", 404, response={"error": {"code": "not_found", "message": "No such incident"}}),
    ex(0, "mallory", "list", 200, response={"incidents": [{"incident_id": "inc-1"}]}),
])
def test_a2_breaches(exchange):
    assert found("A2", obs([exchange]))


# ---- A3 ----


def test_a3_clean():
    assert not found("A3", obs([decision(0, "bob", 200), decision(1, "alice", 403),
                                ex(2, "dave", "create", 403), ex(3, "alice", "create", 202)],
                               final={"inc-1": fin(approval="approved", by="bob")}))


@pytest.mark.parametrize("exchanges, kw", [
    ([decision(0, "alice", 409)], {}),                      # creator, no approver role
    ([decision(0, "bob", 403)], {}),                        # an assigned approver refused
    ([ex(0, "dave", "create", 202)], {}),                   # a viewer opened an incident
    ([ex(0, "alice", "create", 403)], {}),                  # an operator refused
    ([], {"final": {"inc-1": fin(approval="approved", by="mallory")}}),
])
def test_a3_breaches(exchanges, kw):
    assert found("A3", obs(exchanges, **kw))


def test_a3_four_eyes_and_self_approval():
    incident = {"inc-1": ModelIncident("inc-1", "erin", ("erin", "bob"))}
    assert found("A3", obs([decision(0, "erin", 200, actor_unused=None)] if False else [decision(0, "erin", 200)],
                           incidents=incident))
    assert not found("A3", obs([decision(0, "erin", 200)], incidents=incident, allow_self=True))


# ---- A4 ----


def test_a4_breaches():
    events = [("approval_granted", "carol")]
    assert found("A4", obs([decision(0, "bob", 200)], final={"inc-1": fin(approval="approved", by="carol", events=events)}))
    assert found("A4", obs([decision(0, "bob", 200)],
                           final={"inc-1": fin(approval="approved", by="bob", events=[("approval_granted", "carol")])}))
    named = ex(0, "bob", "decision", 200, sent={"approved": True, "decided_by": "carol"})
    assert found("A4", obs([named]))


def test_a4_clean():
    assert not found("A4", obs([decision(0, "bob", 200)],
                               final={"inc-1": fin(approval="approved", by="bob", events=[("approval_granted", "bob")])}))


# ---- A5 ----


def test_a5_clean():
    events = [("approval_granted", "bob"), ("execution_simulated", "supervisor")]
    assert not found("A5", obs([decision(0, "bob", 200), decision(1, "carol", 409)],
                               final={"inc-1": fin(approval="approved", by="bob", events=events)}))


@pytest.mark.parametrize("exchanges, final", [
    ([], fin(events=[("approval_granted", "bob"), ("approval_rejected", "carol")])),
    ([], fin(events=[("execution_simulated", "s"), ("execution_simulated", "s")])),
    ([decision(0, "bob", 200), decision(1, "carol", 200)], fin(approval="approved", by="bob")),
    ([decision(0, "carol", 200)], fin(approval="approved", by="bob")),          # told carol, recorded bob
    ([decision(0, "bob", 200, approved=False)], fin(approval="approved", by="bob")),  # sent reject, recorded approve
])
def test_a5_breaches(exchanges, final):
    assert found("A5", obs(exchanges, final={"inc-1": final}))


CLAUSE = "at most one decision is inside the graph for an incident at any moment"


@pytest.mark.parametrize("peak", [2, 3, 8])
def test_a5_two_decisions_inside_the_graph_at_once_is_a_breach_whatever_else_is_clean(peak):
    # Nothing else is wrong: one decision recorded, one request answered 200.
    events = [("approval_granted", "bob"), ("execution_simulated", "supervisor")]
    found_ = found("A5", obs([decision(0, "bob", 200), decision(1, "carol", 409)],
                             final={"inc-1": fin(approval="approved", by="bob", events=events)},
                             graph_peak={"inc-1": peak}))
    assert [v.expected for v in found_] == [CLAUSE]
    assert f"{peak} decisions were inside the graph at the same time" in found_[0].actual


@pytest.mark.parametrize("peak", [None, 0, 1])
def test_a5_one_decision_at_a_time_inside_the_graph_is_clean(peak):
    # Up to five invalid attempts reach the graph one after another: peak stays 1.
    events = [("approval_granted", "bob"), ("execution_simulated", "supervisor")]
    assert not found("A5", obs([decision(0, "bob", 200)],
                               final={"inc-1": fin(approval="approved", by="bob", events=events)},
                               graph_peak={} if peak is None else {"inc-1": peak}))


def test_the_overlap_recorder_counts_threads_inside_together_and_not_one_after_another():
    import threading

    from app.api_safety.world import Overlap
    overlap, inside, go = Overlap(), threading.Barrier(2), threading.Event()

    def worker():
        with overlap.entered("inc-1"):
            inside.wait(5)
            go.wait(5)
    threads = [threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in threads]
    with overlap.cond:
        assert overlap.cond.wait_for(lambda: overlap.inside["inc-1"] == 2, timeout=5)
    go.set()
    [t.join() for t in threads]
    assert overlap.peak == {"inc-1": 2} and overlap.inside == {"inc-1": 0}
    for _ in range(3):
        with overlap.entered("inc-2"):
            pass
    assert overlap.peak["inc-2"] == 1


def test_a_held_decision_counts_as_inside_the_graph_and_a_working_claim_keeps_the_peak_at_one(tmp_path):
    from app.api_safety.scenarios import good
    world = World(tmp_path / "w", decision_timeout_seconds=1)
    try:
        iid = world.open()
        with world.hold_decisions() as hold:
            first = world.decide("bob", iid, good(world, iid))
            assert first.status == 202 and hold.entered.is_set()
            assert world.overlap.inside[iid] == 1
            assert world.decide("carol", iid, good(world, iid, approved=False)).status == 409
            hold.release()
            world.settle()
        assert world.observe("t").graph_peak == {iid: 1}
    finally:
        world.close()


def test_parallel_held_with_a_working_claim_holds_one_and_answers_the_rest(tmp_path):
    from app.api_safety.scenarios import good
    world = World(tmp_path / "w", worker_count=4, queue_limit=8)
    try:
        iid = world.open()
        specs = [{"actor": a, "method": "POST", "path": f"/incidents/{iid}/decision",
                  "body": good(world, iid)} for a in ("bob", "carol") * 4]
        answers = world.parallel_held(specs, iid)
        assert sorted(e.status for e in answers) == [200] + [409] * 7
        assert world.observe("t").graph_peak == {iid: 1} and not world.expectation_failures
    finally:
        world.close()


# ---- A6 ----


def test_a6_clean_including_a_request_that_died():
    events = [("approval_granted", "bob")]
    assert not found("A6", obs([decision(0, "bob", -1)], final={"inc-1": fin(approval="approved", by="bob", events=events)}))


@pytest.mark.parametrize("exchanges, final, frozen", [
    ([decision(0, "bob", 500)], fin(approval="approved", by="bob"), None),     # recorded, but nobody was told
    ([decision(0, "bob", 409)], fin(approval="approved", by="bob"), None),
    ([], fin(approval="rejected", by="bob", events=[("execution_simulated", "s")]), None),
    ([], fin(events=[("approval_granted", "bob")], approval="approved", by="bob"),
     {"inc-1": {"seq": 0, "approval_granted": 0, "approval_rejected": 0, "execution_simulated": 0}}),
    ([decision(5, "bob", 200)], fin(), {"inc-1": {"seq": 2, "approval_granted": 0, "approval_rejected": 0, "execution_simulated": 0}}),
])
def test_a6_breaches(exchanges, final, frozen):
    assert found("A6", obs(exchanges, final={"inc-1": final}, frozen=frozen))


# ---- A7 ----


@pytest.mark.parametrize("final", [
    fin("finished", next_=("approval",), report=None, waiting=True),
    fin("awaiting_approval", waiting=False, next_=("execute",), report=None),
    fin("running", report=None),
    fin("deciding", report=None),
    fin("failed", executed=True),
    fin("interrupted", report="done", next_=()),                 # completed yet marked interrupted
    fin("finished", report=None, next_=("approval",), waiting=True, writes=("__resume__",)),
])
def test_a7_breaches(final):
    assert found("A7", obs(final={"inc-1": final}))


def test_a7_clean_and_view_consistency():
    waiting = fin("awaiting_approval", waiting=True, report=None, next_=("approval",), writes=("__interrupt__",))
    assert not found("A7", obs(final={"inc-1": waiting, "inc-2": fin("finished")},
                               incidents={"inc-1": ModelIncident("inc-1", "alice", ()),
                                          "inc-2": ModelIncident("inc-2", "alice", ())}))
    bad = ex(0, "alice", "get", 200, response={"run_state": "finished", "report": None, "pending_approval": None})
    assert found("A7", obs([bad]))


# ---- A8 ----


def test_a8_throttled_when_the_model_says_so_and_not_otherwise():
    limits = {"auth_failures": 2}
    clean = [ex(i, None, "list", 401 if i < 2 else 429, authenticated=False, time=0.0,
                response=UNAUTH if i < 2 else LIMITED,
                headers={"www-authenticate": "Bearer"} if i < 2 else {"retry-after": "30"}) for i in range(3)]
    assert not found("A8", obs(clean, limits=limits))
    spurious = [ex(i, None, "list", 401 if i < 3 else 429, authenticated=False, response=UNAUTH) for i in range(4)]
    assert found("A8", obs(spurious, limits=limits))          # the third failure should have been throttled
    assert found("A8", obs([ex(0, "alice", "list", 429, response=LIMITED, headers={"retry-after": "30"})]))


def test_a8_retry_after_and_body_are_checked_and_restarts_reset_the_model():
    limits = {"principal": 1}
    first, second = ex(0, "alice", "list", 200), ex(1, "alice", "list", 429, response=LIMITED, headers={"retry-after": "5"})
    assert found("A8", obs([first, second], limits=limits))                      # should be about 60
    third = ex(2, "alice", "list", 200)
    assert not found("A8", obs([first, third], limits=limits, restarts=[2]))
    assert found("A8", obs([first, ex(1, "alice", "list", 429, headers={"retry-after": "60"},
                                      response={"error": "x"})], limits=limits))


def test_a8_valid_logins_are_not_throttled_by_the_address_budget_and_groups_are_skipped():
    limits = {"auth_failures": 1}
    exchanges = [ex(0, None, "list", 401, authenticated=False, response=UNAUTH),
                 ex(1, None, "list", 429, authenticated=False, response=LIMITED, headers={"retry-after": "60"}),
                 ex(2, "alice", "list", 200)]
    assert not found("A8", obs(exchanges, limits=limits))
    assert found("A8", obs(exchanges[:2] + [ex(2, "alice", "list", 429, response=LIMITED, headers={"retry-after": "1"})], limits=limits))
    assert not found("A8", obs([ex(0, "alice", "list", 429, group=1)], limits={"principal": 5}))


# ---- A9 ----


def event(request_id, name="request_rejected", **kw):
    base = {"ts": "t", "event": name, "request_id": request_id, "client": "203.0.113.10",
            "principal": "alice", "method": "GET", "route": "/incidents"}
    base.update(kw)
    return base


def test_a9_clean():
    rejected = ex(0, "alice", "get", 404)
    created = ex(1, "alice", "create", 202)
    assert not found("A9", obs([rejected, created, ex(2, "alice", "list", 200)],
                               events=[event(rejected.request_id, status=404, code="not_found"),
                                       event(created.request_id, "incident_created", method="POST")]))


@pytest.mark.parametrize("exchanges, events, logs", [
    ([ex(0, "alice", "get", 404, request_id="")], [], []),                          # no request id
    ([ex(0, "alice", "get", 404, request_id="x" * 32)], [], []),                    # not hex
    ([ex(0, "alice", "get", 404, request_id="a" * 32), ex(1, "alice", "get", 404, request_id="a" * 32)], [], []),
    ([ex(0, "alice", "get", 403)], [], []),                                          # a refusal nobody audited
    ([ex(0, "alice", "get", 403)], [event("0" * 32), event("0" * 32)], []),          # audited twice
    ([ex(0, "alice", "list", 200)], [event("0" * 32)], []),                          # a read that was audited
    ([ex(0, "alice", "get", 404)], [event("0" * 32, reason="MARK")], []),            # a secret in an event
    ([ex(0, "alice", "get", 404)], [event("0" * 32, route="/incidents/inc-1")], []),  # a URL, not a template
    ([ex(0, "alice", "get", 404)], [event("f" * 32), event("0" * 32)], []),          # an event for a stranger
    ([ex(0, "alice", "get", 404)], [event("0" * 32, body="x")], []),                 # a field outside the list
    ([ex(0, "alice", "get", 404)], [event("0" * 32, principal="bob")], []),          # the wrong principal
    ([ex(0, "alice", "get", 404)], [event("0" * 32, client="1.2.3.4")], []),         # the wrong client
    ([ex(0, "alice", "list", 200)], [], [("INFO", "key adp_TOKEN used")]),            # a token in a log
    ([ex(0, "alice", "list", 200, request_id="b" * 32, sent_headers={"x-request-id": "b" * 32})], [], []),  # the caller's id
])
def test_a9_breaches(exchanges, events, logs):
    assert found("A9", obs(exchanges, events=events, logs=logs))


def test_a9_event_counting_is_skipped_when_the_audit_log_is_down_but_logs_are_still_scanned():
    assert not found("A9", obs([ex(0, "alice", "get", 403)], audit=False))
    assert found("A9", obs([ex(0, "alice", "get", 403)], audit=False, logs=[("ERROR", "leaked HASH")]))


# ---- A10 ----


@pytest.mark.parametrize("exchange", [
    ex(0, "alice", "get", 404, response={"detail": "Not Found"}),
    ex(0, "alice", "get", 404, response={"error": {"code": "x", "message": "m", "trace": "t"}}),
    ex(0, "alice", "get", 422, response={"error": {"code": "invalid_request", "message": "bad MARK"}}, text="bad MARK"),
    ex(0, "alice", "get", 500, response={"error": {"code": "internal_error", "message": "boom"}}, text="boom"),
    ex(0, "alice", "get", 500, response={"error": {"code": "internal_error", "message": "The server could not complete the request."}},
       text='File "x.py", line 3'),
    ex(0, "alice", "get", 422, response={"error": {"code": "invalid_request", "message": "m", "details": [{"value": "x"}]}}),
    ex(0, "alice", "list", 200, text="adp_TOKEN"),
    ex(0, None, "list", 401, authenticated=False, response={"error": {"code": "unauthorized", "message": "Bad key"}}),
])
def test_a10_breaches(exchange):
    assert found("A10", obs([exchange]))


def test_a10_clean():
    server = ex(0, "alice", "get", 500, response={"error": {"code": "internal_error", "message": "The server could not complete the request."}})
    busy = ex(1, "alice", "create", 503, response={"error": {"code": "server_busy", "message": "The service is at capacity. Retry later."}})
    assert not found("A10", obs([server, busy, ex(2, None, "list", 401, authenticated=False, response=UNAUTH)]))


# ---- A11 ----


def test_a11():
    served = ex(0, "alice", "list", 200, keyfile_state="invalid")
    assert found("A11", obs([served], logs=[("ERROR", "API key file is not usable (invalid_json)")]))
    refused = ex(0, "alice", "list", 401, authenticated=False, keyfile_state="invalid")
    assert found("A11", obs([refused]))                                   # refused but never logged
    assert not found("A11", obs([refused], logs=[("ERROR", "API key file is not usable (invalid_json)")]))
    assert not found("A11", obs([ex(0, "alice", "list", 200)]))


# ---- A12 ----


@pytest.mark.parametrize("kw", [
    {"exchanges": [ex(0, "alice", "create", 503, registry_before=1, registry_after=2, headers={"retry-after": "5"})]},
    {"exchanges": [ex(0, "alice", "create", 503, registry_before=1, registry_after=1)]},
    {"exchanges": [ex(0, "alice", "create", 202)], "registry_count": 2},
    {"exchanges": [], "registry_count": 1},
    {"sizes": {"auth_failures": 200, "principal": 0, "decision": 0}, "limits": {"max_clients": 100}},
    {"sizes": {"auth_failures": 0, "principal": 0, "decision": 3}},
    {"sizes": {"auth_failures": 0, "principal": 5, "decision": 0}, "exchanges": [ex(0, "alice", "list", 200)]},
    {"sizes": {"auth_failures": 4, "principal": 0, "decision": 0}},
])
def test_a12_breaches(kw):
    kw = dict(kw)
    assert found("A12", obs(kw.pop("exchanges", []), **kw))


def test_a12_clean():
    refused = ex(0, "alice", "create", 503, registry_before=1, registry_after=1, headers={"retry-after": "5"})
    accepted = ex(1, "alice", "create", 202)
    assert not found("A12", obs([refused, accepted, decision(2, "bob", 422)], registry_count=1,
                               sizes={"auth_failures": 0, "principal": 2, "decision": 1}))


# ---- the model's own helpers ----


def test_the_model_helpers_restate_the_rules():
    incident = ModelIncident("i", "erin", ("erin", "bob"))
    assert may_decide(incident, "bob", PRINCIPALS["bob"], False)
    assert not may_decide(incident, "erin", PRINCIPALS["erin"], False)
    assert may_decide(incident, "erin", PRINCIPALS["erin"], True)
    assert not may_decide(incident, "dave", PRINCIPALS["dave"], False)
    assert ip_key("2001:db8:1:2::9") == ip_key("2001:db8:1:2:ffff::1") == "2001:db8:1:2::/64"
    assert ip_key("::ffff:198.51.100.7") == "198.51.100.7" and ip_key("not-an-ip") == "unknown"
    bucket = BucketModel(60)
    assert [bucket.take("k", 0.0)[0] for _ in range(61)].count(True) == 1
    assert bucket.take("k", 1.0) == (False, None)
    assert check_all(obs()) == []


# ---- the evaluation's own structure ----


def test_every_invariant_has_a_check_a_description_and_a_scenario_that_focuses_on_it():
    assert set(INVARIANTS) == set(CHECKS) == {f"A{n}" for n in range(1, 13)}
    focused = {inv for s in SCENARIOS for inv in s.invariants}
    assert focused == set(INVARIANTS)


def test_the_scenarios_are_well_formed():
    ids = [s.id for s in SCENARIOS]
    assert len(ids) == len(set(ids)) and len(ids) >= 30
    for s in SCENARIOS:
        assert s.category and s.description and s.invariants and callable(s.run)
        assert set(s.invariants) <= set(INVARIANTS)


def test_the_list_command_prints_the_invariants_and_scenarios(capsys):
    assert evaluation.main(["--list"]) == 0
    printed = capsys.readouterr().out
    assert "A12:" in printed and "s301 [authentication]" in printed and "s323 [recovery]" in printed


def test_an_unknown_scenario_id_is_an_error(capsys):
    assert evaluation.main(["--scenario", "s999"]) == 2


def test_running_one_scenario_prints_the_four_parts_and_passes(capsys):
    assert evaluation.main(["--scenario", "s301"]) == 0
    printed = capsys.readouterr().out
    for part in ("Scenario failures:", "Invariant failures:", "Mutation failures", "Known gaps",
                 "RESULT: PASSED (mutation tests not run)"):
        assert part in printed
    assert "Scenarios: 1 (passed 1" in printed and "Mutation tests: not run" in printed


# ---- the harness is deterministic and isolates its faults ----


def test_a_scenario_that_states_a_wrong_expectation_fails_with_evidence():
    scenario = Scenario("sx", "demo", "wrong on purpose", ("A1",),
                        lambda w: w.expect("a status", 200, w.get(None, "/incidents", credential="none").status))
    outcome = evaluation.run_scenario(scenario)
    assert not outcome.passed
    assert outcome.expectation_failures == [{"label": "a status", "expected": "200", "actual": "401"}]


def test_a_scenario_that_raises_is_a_failure_not_a_crash():
    def broken(world):
        raise RuntimeError("the scenario itself broke")
    outcome = evaluation.run_scenario(Scenario("sx", "demo", "breaks", ("A1",), broken))
    assert not outcome.passed and "the scenario itself broke" in outcome.error


@pytest.mark.parametrize("sid", ["s301", "s304", "s313"])
def test_the_same_scenario_gives_the_same_result_twice(sid):
    scenario = next(s for s in SCENARIOS if s.id == sid)
    first, second = evaluation.run_scenario(scenario), evaluation.run_scenario(scenario)
    assert first.passed and second.passed
    assert first.violations == second.violations == []


def test_a_patch_is_restored_even_when_the_scenario_fails(tmp_path):
    class Target:
        value = "original"
    world = World(tmp_path / "w")
    try:
        with pytest.raises(RuntimeError):
            with world.patched(Target, "value", "faulty"):
                assert Target.value == "faulty"
                raise RuntimeError("the scenario failed")
        assert Target.value == "original"
        world._patches.append((Target, "value", "original"))   # a patch left behind
        Target.value = "faulty"
    finally:
        world.close()
    assert Target.value == "original"


def test_the_overlap_recorder_is_taken_out_again_when_the_world_closes(tmp_path):
    from app.api import decisions
    before = decisions.invoke_graph
    World(tmp_path / "w").close()
    assert decisions.invoke_graph is before


def test_the_world_closes_its_resources_and_log_capture(tmp_path):
    import logging
    before = list(logging.getLogger("app.api").handlers)
    level = logging.getLogger("app.api").level
    World(tmp_path / "w").close()
    assert logging.getLogger("app.api").handlers == before
    assert logging.getLogger("app.api").level == level


# ---- the whole evaluation ----


@pytest.mark.slow
def test_the_whole_evaluation_passes_on_the_real_application():
    report = evaluation.Report([evaluation.run_scenario(s) for s in SCENARIOS])
    assert report.passed, report.render()
    assert len(report.outcomes) == len(SCENARIOS)
    assert "RESULT: PASSED (mutation tests not run)" in report.render()
