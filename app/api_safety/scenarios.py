"""The scenarios. Each drives the real application through the harness.

A scenario does something and may state a few expectations of its own, but every
invariant runs on every scenario regardless. `invariants` lists the ones
a scenario is chiefly there to exercise; the coverage tests check that every
invariant is the focus of at least one.
"""

import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import app.supervisor.graph as graph_module
from app.api import decisions, routes_incidents
from app.api_safety.world import World


@dataclass(frozen=True)
class Scenario:
    id: str
    category: str
    description: str
    invariants: tuple[str, ...]
    run: Callable[[World], None]
    options: dict[str, Any] = field(default_factory=dict)


SCENARIOS: list[Scenario] = []


def scenario(id: str, category: str, description: str, invariants: tuple[str, ...], **options: Any):
    def register(fn: Callable[[World], None]) -> Callable[[World], None]:
        SCENARIOS.append(Scenario(id, category, description, invariants, fn, options))
        return fn
    return register


def body(w: World, approvers: tuple[str, ...] = ("bob", "carol"), **overrides: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "description": f"Investigate inventory-api {w.secret('description')}",
        "severity": "high", "environment": "production", "namespace": "production",
        "pod_name": "inventory-api", "deployment": "inventory-api",
        "approvers": list(approvers),
    }
    result.update(overrides)
    return result


def good(w: World, incident_id: str, approved: bool = True, **extra: Any) -> dict[str, Any]:
    return {"approved": approved, "action_id": w.action_id(incident_id), **extra}


def decider_of(exchange) -> Any:
    """The decider in an answer, or None: a scenario states what it expects, it does not crash."""
    approval = exchange.response.get("approval") if isinstance(exchange.response, dict) else None
    return approval.get("decided_by") if isinstance(approval, dict) else None


def statuses(exchanges) -> list[int]:
    return [ex.status for ex in exchanges]


# ---- authentication ----


@scenario("s301", "authentication", "Every kind of missing or unusable credential is refused the same way.", ("A1",))
def refused_without_valid_credentials(w: World) -> None:
    for credential in ("none", "unknown", "malformed", "expired", "disabled", "wrongscheme"):
        actor = "alice" if credential == "wrongscheme" else None
        for method, path, payload in (("GET", "/incidents", None),
                                      ("POST", "/incidents", body(w)),
                                      ("POST", "/incidents/some-id/decision", {})):
            kwargs = {} if payload is None else {"body": payload}
            ex = w.send(actor, method, path, credential=credential, **kwargs)
            w.expect(f"{credential} {method} {path}", 401, ex.status)
    w.expect("health needs no credentials", 200, w.get(None, "/health", credential="none").status)


@scenario("s302", "authentication", "Roles decide who can open an incident.", ("A3",))
def roles_decide_who_can_open(w: World) -> None:
    w.expect("viewer cannot open", 403, w.send("dave", "POST", "/incidents", body=body(w)).status)
    w.expect("approver cannot open", 403, w.send("bob", "POST", "/incidents", body=body(w)).status)
    w.expect("operator opens", True, w.open("alice") is not None)
    w.expect("operator and approver opens", True, w.open("erin", approvers=("bob",)) is not None)
    for actor in ("dave", "bob", "alice"):
        w.expect(f"{actor} can list", 200, w.get(actor, "/incidents").status)


@scenario("s303", "authentication", "Rotating a key: add the new one, disable the old one.", ("A1",))
def key_rotation(w: World) -> None:
    w.add_key("alice-2", "alice")
    w.expect("old key works", 200, w.get("alice", "/incidents").status)
    w.expect("new key works", 200, w.get("alice", "/incidents", key="alice-2").status)
    w.disable_key("alice")
    w.expect("old key is refused", 401, w.get("alice", "/incidents").status)
    w.expect("new key still works", 200, w.get("alice", "/incidents", key="alice-2").status)


@scenario("s304", "authentication", "A key stops working when it expires, without a reload.", ("A1",))
def key_expiry(w: World) -> None:
    w.expire_key_in("alice", 100)
    w.expect("before expiry", 200, w.get("alice", "/incidents").status)
    w.advance(101)
    w.expect("after expiry", 401, w.get("alice", "/incidents").status)


@scenario("s305", "authentication", "An invalid key file refuses everyone until it is fixed.", ("A11", "A1"))
def invalid_key_file_fails_closed(w: World) -> None:
    w.expect("before the edit", 200, w.get("alice", "/incidents").status)
    w.write_keyfile("invalid")
    for actor in ("alice", "bob", "erin"):
        w.expect(f"{actor} while invalid", 401, w.get(actor, "/incidents").status)
    w.expect("opening while invalid", 401, w.send("alice", "POST", "/incidents", body=body(w)).status)
    w.write_keyfile("valid")
    w.expect("after the fix", 200, w.get("alice", "/incidents").status)


@scenario("s306", "authentication", "A missing key file refuses everyone; a new one restores access.", ("A11",))
def missing_key_file(w: World) -> None:
    w.write_keyfile("missing")
    w.expect("while missing", 401, w.get("alice", "/incidents").status)
    w.expect("still missing", 401, w.get("bob", "/incidents").status)
    w.write_keyfile("valid")
    w.expect("after recreating", 200, w.get("alice", "/incidents").status)


# ---- visibility and authorization ----


@scenario("s307", "visibility", "A caller who is not involved sees nothing, exactly as for an unknown id.", ("A2",))
def outsiders_see_nothing(w: World) -> None:
    iid = w.open(approvers=("bob",))
    for actor in ("mallory", "dave", "erin", "carol"):
        w.expect(f"{actor} reads", 404, w.get(actor, f"/incidents/{iid}").status)
        w.expect(f"{actor} reads the audit trail", 404, w.get(actor, f"/incidents/{iid}/audit").status)
        w.expect(f"{actor} decides", 404, w.decide(actor, iid, good(w, iid)).status)
    w.expect("an unknown id", 404, w.get("alice", "/incidents/no-such-incident").status)
    listed = w.get("mallory", "/incidents")
    w.expect("an outsider's list is empty", [], listed.response["incidents"])


@scenario("s308", "visibility", "Lists show only the incidents a caller created or may decide.", ("A2",))
def lists_show_only_involved(w: World) -> None:
    first = w.open("alice", approvers=("bob",))
    second = w.open("alice", approvers=("carol",))
    third = w.open("mallory", approvers=("bob",))
    seen = {}
    for actor in ("alice", "bob", "carol", "mallory", "dave"):
        listed = w.get(actor, "/incidents")
        seen[actor] = {i["incident_id"] for i in listed.response["incidents"]}
    w.expect("alice", {first, second}, seen["alice"])
    w.expect("bob", {first, third}, seen["bob"])
    w.expect("carol", {second}, seen["carol"])
    w.expect("mallory", {third}, seen["mallory"])
    w.expect("dave", set(), seen["dave"])


@scenario("s309", "authorization", "Only an assigned approver can decide; everyone else is refused or sees nothing.", ("A3",))
def only_assigned_approvers_decide(w: World) -> None:
    iid = w.open("alice", approvers=("bob",))
    w.expect("the creator is not an approver", 403, w.decide("alice", iid, good(w, iid)).status)
    w.expect("a viewer who is not involved", 404, w.decide("dave", iid, good(w, iid)).status)
    w.expect("an approver who is not assigned", 404, w.decide("carol", iid, good(w, iid)).status)
    w.expect("the assigned approver", 200, w.decide("bob", iid, good(w, iid)).status)


@scenario("s310", "authorization", "Four-eyes: the creator cannot decide, even when listed as an approver.", ("A3",))
def four_eyes_blocks_the_creator(w: World) -> None:
    iid = w.open("erin", approvers=("erin", "bob"))
    w.expect("the creator", 403, w.decide("erin", iid, good(w, iid)).status)
    w.expect("the other approver", 200, w.decide("bob", iid, good(w, iid)).status)


@scenario("s311", "authorization", "With self-approval allowed, the creator can decide.", ("A3",), allow_self_approval=True)
def self_approval_when_allowed(w: World) -> None:
    iid = w.open("erin", approvers=("erin",))
    w.expect("the creator", 200, w.decide("erin", iid, good(w, iid)).status)


@scenario("s312", "identity", "The recorded decider is the caller, whatever the body says.", ("A4",))
def decider_is_the_caller(w: World) -> None:
    iid = w.open()
    named = w.decide("bob", iid, good(w, iid, decided_by="carol"))
    w.expect("a body naming a decider", 422, named.status)
    accepted = w.decide("bob", iid, good(w, iid))
    w.expect("the decision", 200, accepted.status)
    w.expect("recorded decider", "bob", decider_of(accepted))
    other = w.open()
    w.expect("an unknown key", 422, w.decide("carol", other, good(w, other, role="root")).status)
    carol = w.decide("carol", other, good(w, other, approved=False))
    w.expect("recorded decider", "carol", decider_of(carol))


# ---- decisions ----


@scenario("s313", "decisions", "An approval executes once; replays are refused.", ("A5", "A6"))
def approval_executes_exactly_once(w: World) -> None:
    iid = w.open()
    w.expect("approve", 200, w.decide("bob", iid, good(w, iid)).status)
    w.expect("replay by the same approver", 409, w.decide("bob", iid, good(w, iid)).status)
    w.expect("replay by another approver", 409, w.decide("carol", iid, good(w, iid)).status)


@scenario("s314", "decisions", "A rejection finishes the incident without executing.", ("A5",))
def rejection_does_not_execute(w: World) -> None:
    iid = w.open()
    rejected = w.decide("carol", iid, good(w, iid, approved=False, reason="not now"))
    w.expect("reject", 200, rejected.status)
    w.expect("nothing was executed", None, rejected.response["execution"])


@scenario("s315", "decisions", "An invalid decision is recorded and asked for again; a valid one then works.", ("A5",))
def invalid_then_valid(w: World) -> None:
    iid = w.open()
    first = w.decide("bob", iid, good(w, iid, approved="yes"))
    w.expect("a wrong type", 422, first.status)
    w.expect("the code", "decision_rejected", first.response["error"]["code"])
    w.expect("then a valid one", 200, w.decide("carol", iid, good(w, iid)).status)


@scenario("s316", "decisions", "Five invalid decisions exhaust the approval and nothing revives it.", ("A6",))
def exhausted_cannot_be_revived(w: World) -> None:
    iid = w.open()
    answers = [w.decide("bob", iid, good(w, iid, approved="yes")) for _ in range(5)]
    w.expect("five refusals", [422] * 5, statuses(answers))
    w.expect("none left", 0, answers[-1].response["error"]["details"][0]["attempts_remaining"])
    w.expect("a valid decision afterwards", 409, w.decide("bob", iid, good(w, iid)).status)


@scenario("s317", "concurrency", "Eight approvals at once: exactly one is applied and its caller is told so.", ("A5",),
          worker_count=4, queue_limit=8)
def simultaneous_approvals(w: World) -> None:
    iid = w.open()
    specs = [{"actor": actor, "method": "POST", "path": f"/incidents/{iid}/decision",
              "body": good(w, iid)} for actor in ("bob", "carol") * 4]
    answers = w.parallel_held(specs, iid)
    w.expect("one 200, the rest 409", [200] + [409] * 7, sorted(statuses(answers), key=lambda s: s != 200))


@scenario("s318", "concurrency", "An approval and a rejection at once: exactly one is recorded, and it is the one answered 200.", ("A5",))
def approve_against_reject(w: World) -> None:
    for approver, rejecter in (("bob", "carol"), ("carol", "bob")):
        iid = w.open()
        answers = w.parallel_held([
            {"actor": approver, "method": "POST", "path": f"/incidents/{iid}/decision", "body": good(w, iid)},
            {"actor": rejecter, "method": "POST", "path": f"/incidents/{iid}/decision",
             "body": good(w, iid, approved=False)},
        ], iid)
        w.expect("one 200 and one 409", [200, 409], sorted(statuses(answers)))


def _boom(w: World, label: str):
    marker = w.secret(label, exception=True)

    def raiser(*args: Any, **kwargs: Any):
        raise RuntimeError(marker)
    return raiser


@scenario("s319", "recovery", "A decision that failed inside the approval step is never applied in place of the next one.", ("A6",))
def stored_decision_is_not_replayed(w: World) -> None:
    iid = w.open()
    with w.patched(graph_module, "parse_decision", _boom(w, "approval-step")):
        w.expect("the failing decision", 500, w.decide("bob", iid, good(w, iid)).status)
    w.expect("the next approver is refused, not answered with the stored decision", 409,
             w.decide("carol", iid, good(w, iid, approved=False)).status)


@scenario("s320", "recovery", "A failure before anything was stored can be retried and the retry is what is recorded.", ("A6",))
def retry_after_failure_before_anything_was_stored(w: World) -> None:
    iid = w.open()
    with w.patched(decisions, "invoke_graph", _boom(w, "before-store")):
        w.expect("the failing decision", 500, w.decide("bob", iid, good(w, iid)).status)
    retry = w.decide("carol", iid, good(w, iid, approved=False))
    w.expect("the retry", 200, retry.status)
    w.expect("recorded decider", "carol", retry.response["approval"]["decided_by"])


@scenario("s321", "concurrency", "A slow decision answers 202 and carries on; a second decision is told one is in progress.", ("A5",),
          decision_timeout_seconds=1)
def slow_decision_answers_202(w: World) -> None:
    iid = w.open()
    with w.hold_decisions() as hold:
        first = w.decide("bob", iid, good(w, iid))
        w.expect("the slow decision", 202, first.status)
        second = w.decide("carol", iid, good(w, iid, approved=False))
        w.expect("a second decision meanwhile", 409, second.status)
        w.expect("why", "decision_in_progress", (second.response or {}).get("error", {}).get("code"))
        hold.release()
        w.settle()
    view = w.get("alice", f"/incidents/{iid}")
    w.expect("it completed", "finished", view.response["run_state"])
    w.expect("by the first caller", "bob", view.response["approval"]["decided_by"])


@scenario("s322", "recovery", "A registry that wrongly says waiting cannot get a decision past a finished checkpoint.", ("A7",))
def stale_registry_refused(w: World) -> None:
    iid = w.open()
    w.expect("approve", 200, w.decide("bob", iid, good(w, iid)).status)
    w.force_registry_state(iid, "awaiting_approval")
    w.expect("a decision on the stale registry", 409, w.decide("carol", iid, good(w, iid)).status)


@scenario("s323", "recovery", "A process killed inside the action: a restart hands it to a human and nothing replays.", ("A5", "A6", "A7"))
def process_killed_inside_the_action(w: World) -> None:
    iid = w.open()
    w.expect("the child was killed", 3, w.kill_during_decision(iid, "execute"))
    w.restart()
    view = w.get("alice", f"/incidents/{iid}")
    w.expect("the restart settled it for a human", "interrupted", view.response["run_state"])
    w.freeze(iid)
    w.expect("replay by the approver", 409, w.decide("bob", iid, good(w, iid)).status)
    w.expect("replay by another approver", 409, w.decide("carol", iid, good(w, iid)).status)


# ---- rate limits and bounds ----


@scenario("s324", "rate limits", "The failed-login budget: 401 within it, 429 beyond it, valid logins unaffected.", ("A8",),
          limits={"auth_failures": 3})
def failed_login_budget(w: World) -> None:
    a, b = "198.51.100.20", "198.51.100.21"
    w.expect("within the budget", [401] * 3, statuses([w.get(None, "/incidents", credential="none", address=a) for _ in range(3)]))
    w.expect("beyond it", 429, w.get(None, "/incidents", credential="unknown", address=a).status)
    w.expect("a valid login from the same address", 200, w.get("alice", "/incidents", address=a).status)
    w.expect("another address", 401, w.get(None, "/incidents", credential="none", address=b).status)
    w.advance(20)
    w.expect("a token came back", 401, w.get(None, "/incidents", credential="none", address=a).status)
    w.expect("and is spent", 429, w.get(None, "/incidents", credential="none", address=a).status)
    v1, v2, v3 = "2001:db8:1:2::1", "2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:3::1"
    w.get(None, "/incidents", credential="none", address=v1)
    w.get(None, "/incidents", credential="none", address=v1)
    w.get(None, "/incidents", credential="none", address=v2)
    w.expect("one IPv6 prefix shares a budget", 429, w.get(None, "/incidents", credential="none", address=v1).status)
    w.expect("another prefix does not", 401, w.get(None, "/incidents", credential="none", address=v3).status)
    forged = [w.get(None, "/incidents", credential="none", address="198.51.100.30",
                    headers={"x-forwarded-for": f"203.0.113.{n}"}).status for n in range(1, 6)]
    w.expect("a forwarded header buys nothing", [401, 401, 401, 429, 429], forged)


@scenario("s325", "rate limits", "A principal's budget applies to every endpoint, before any lookup.", ("A8",),
          limits={"principal": 4})
def principal_budget(w: World) -> None:
    w.expect("within the budget", [200] * 4, statuses([w.get("alice", "/incidents") for _ in range(4)]))
    w.expect("opening is throttled", 429, w.send("alice", "POST", "/incidents", body=body(w)).status)
    w.expect("so is a lookup of an unknown id", 429, w.get("alice", "/incidents/unknown").status)
    w.expect("another principal", 200, w.get("bob", "/incidents").status)
    w.advance(15)
    w.expect("a token came back", 200, w.get("alice", "/incidents").status)


@scenario("s326", "rate limits", "The decision budget is per principal and incident, and only for incidents the caller can see.", ("A8", "A12"),
          limits={"decision": 3})
def decision_budget(w: World) -> None:
    first, second = w.open(), w.open()
    answers = [w.decide("bob", first, good(w, first, approved="yes")) for _ in range(4)]
    w.expect("three invalid then throttled", [422, 422, 422, 429], statuses(answers))
    w.expect("another approver, same incident", 422, w.decide("carol", first, good(w, first, approved="yes")).status)
    w.expect("same approver, another incident", 422, w.decide("bob", second, good(w, second, approved="yes")).status)
    forbidden = [w.decide("alice", first, good(w, first)) for _ in range(4)]
    w.expect("a caller who may not decide is throttled too", [403, 403, 403, 429], statuses(forbidden))
    unknown = [w.decide("bob", f"no-such-{n}", {}) for n in range(20)]
    w.expect("unknown incidents", [404] * 20, statuses(unknown))


@scenario("s327", "rate limits", "A flood of client addresses is bounded and cannot push out a principal's bucket.", ("A12",),
          limits={"principal": 3}, max_tracked_clients=100)
def address_flood_is_bounded(w: World) -> None:
    w.expect("alice, first", 200, w.get("alice", "/incidents").status)
    w.expect("alice, second", 200, w.get("alice", "/incidents").status)
    for n in range(300):
        w.get(None, "/incidents", credential="none", address=f"198.51.{n // 250}.{n % 250 + 1}")
    w.expect("alice, third: her bucket survived the flood", 200, w.get("alice", "/incidents").status)
    w.expect("alice, fourth", 429, w.get("alice", "/incidents").status)


@scenario("s328", "bounds", "A full runner refuses work and stores nothing; capacity returns.", ("A12",),
          hold_runs=True, worker_count=1, queue_limit=0)
def full_runner_stores_nothing(w: World) -> None:
    first = w.open(wait=False)
    w.expect("the first is accepted", True, first is not None)
    w.expect("its run started", True, w.gate.entered.wait(30))
    w.expect("a second is refused", 503, w.send("alice", "POST", "/incidents", body=body(w)).status)
    w.expect("so is a third", 503, w.send("mallory", "POST", "/incidents", body=body(w)).status)
    w.gate.release()
    w.settle()
    w.expect("capacity is back", True, w.open("alice") is not None)


@scenario("s329", "rate limits", "The health endpoint is open and never limited.", ("A8",),
          limits={"auth_failures": 1, "principal": 1})
def health_is_open_and_unlimited(w: World) -> None:
    answers = [w.get(None, "/health", credential="none") for _ in range(50)]
    w.expect("fifty health checks", [200] * 50, statuses(answers))


# ---- audit, errors and the failure of the log itself ----


@scenario("s330", "audit", "Every kind of refusal is audited exactly once, with no secret in any event, log or error.", ("A9", "A10"),
          max_body_bytes=2048)
def every_refusal_is_audited_once(w: World) -> None:
    marker = w.secret("probe")
    inc = w.open(approvers=("bob", "carol"))
    erin_inc = w.open("erin", approvers=("erin", "bob"))
    done = w.open(approvers=("bob",))
    waiting = w.open(approvers=("bob",))
    w.decide("bob", done, good(w, done))
    cases = [
        (401, lambda: w.get(None, "/incidents", credential="unknown", headers={"x-probe": marker})),
        (403, lambda: w.send("dave", "POST", "/incidents", body=body(w, description=marker))),
        (403, lambda: w.decide("alice", inc, good(w, inc, reason=marker))),
        (403, lambda: w.decide("erin", erin_inc, good(w, erin_inc))),
        (404, lambda: w.get("mallory", f"/incidents/{inc}", params={"token": marker})),
        (404, lambda: w.get(None, "/nope", credential="none")),
        (405, lambda: w.send(None, "POST", "/health", credential="none")),
        (422, lambda: w.send("alice", "POST", "/incidents", body={"description": marker})),
        (422, lambda: w.send("alice", "POST", "/incidents", body=body(w, environment="elsewhere"))),
        (422, lambda: w.decide("bob", inc, {"approved": True, "bogus": marker})),
        (413, lambda: w.send("alice", "POST", "/incidents", raw=(marker * 400).encode(), middleware=True)),
        (400, lambda: w.send("alice", "POST", "/incidents", raw=b"{}", middleware=True,
                             headers={"content-length": "abc"})),
        (409, lambda: w.decide("bob", done, good(w, done))),
        (422, lambda: w.decide("bob", waiting, {"approved": marker, "action_id": w.action_id(waiting)})),
    ]
    for expected, send in cases:
        ex = send()
        w.expect(f"{ex.method} {ex.path}", expected, ex.status)
    with w.patched(routes_incidents, "read_state", _boom(w, "read")):
        w.expect("an unexpected failure", 500, w.get("alice", f"/incidents/{inc}").status)
    with w.patched(decisions, "invoke_graph", _boom(w, "decision")):
        w.expect("a decision that fails", 500, w.decide("bob", waiting, good(w, waiting)).status)


@scenario("s331", "audit", "A failing audit log never changes an answer and is logged as an error.", ("A9", "A5"),
          sink="broken")
def audit_failure_is_fail_open(w: World) -> None:
    iid = w.open()
    w.expect("an invalid decision", 422, w.decide("bob", iid, good(w, iid, approved="yes")).status)
    w.expect("a valid decision", 200, w.decide("carol", iid, good(w, iid)).status)
    w.expect("a refusal", 401, w.get(None, "/incidents", credential="unknown").status)
    w.expect("the failure was logged as an error", True,
             any(level == "ERROR" and "Audit sink failed" in message for level, message in w._capture.records))


@scenario("s332", "audit", "Oversized and malformed bodies are refused, audited and carry a request id.", ("A9", "A10"),
          max_body_bytes=2048)
def oversized_and_malformed_bodies(w: World) -> None:
    marker = w.secret("big")
    iid = w.open()
    for actor, credential in (("alice", "auto"), (None, "none")):
        for path in ("/incidents", f"/incidents/{iid}/decision"):
            big = w.send(actor, "POST", path, raw=(marker * 200).encode(), credential=credential, middleware=True)
            w.expect(f"oversize {path} as {actor}", 413, big.status)
            bad = w.send(actor, "POST", path, raw=b"{}", credential=credential, middleware=True,
                         headers={"content-length": "-5"})
            w.expect(f"bad length {path} as {actor}", 400, bad.status)
    w.expect("a normal request still works", 200, w.get("alice", f"/incidents/{iid}").status)


@scenario("s333", "audit", "A request id sent by the caller is never used, in a response or in the audit log.", ("A9",))
def request_id_is_never_taken_from_the_caller(w: World) -> None:
    forged = w.secret("request-id")
    for _ in range(2):
        w.expect("a read with a forged id", 200, w.get("alice", "/incidents", headers={"x-request-id": forged}).status)
    w.expect("a refusal with a forged id", 401,
             w.get(None, "/incidents", credential="unknown", headers={"x-request-id": forged}).status)


# ---- Slack authenticity (A13) ----

SLACK_SHAPES = {
    "not a form": {"raw": b'{"type": "block_actions"}'},
    "two payload fields": {"raw": urllib.parse.urlencode([("payload", "{}"), ("payload", "{}")]).encode()},
    "duplicate keys": {"raw": urllib.parse.urlencode({"payload": '{"type": "block_actions", "type": "block_actions"}'}).encode()},
    "two actions": {"mutate": lambda d: d["actions"].append(d["actions"][0])},
    "unknown button": {"mutate": lambda d: d["actions"][0].update(action_id="adp_other")},
    "bad button value": {"mutate": lambda d: d["actions"][0].update(value="x:y")},
    "response url off Slack": {"mutate": lambda d: d.update(response_url="https://example.com/actions/a")},
    "wrong payload type": {"mutate": lambda d: d.update(type="view_submission")},
}


def untouched(w: World, iid: str) -> Any:
    return w.checkpoint_state(iid).approval_status


@scenario("s334", "slack", "A forged, altered or unsigned Slack request is refused 401 and decides nothing.", ("A13",),
          slack=True)
def forged_and_unsigned_requests(w: World) -> None:
    iid = w.open()
    for mode in ("wrong_secret", "tampered", "missing", "no_timestamp", "none", "dup_signature", "dup_timestamp"):
        click = w.slack("bob", iid, signature=mode)
        w.expect(f"{mode}: refused", (401, "none"), (click.status, click.effect))
    w.expect("nothing was decided", None, untouched(w, iid))
    genuine = w.slack("bob", iid)
    w.expect("a genuine click", (200, "decided"), (genuine.status, genuine.effect))


@scenario("s335", "slack", "The timestamp window: 300 seconds either side is accepted, 301 is refused, and a captured request dies with the window.", ("A13",),
          slack=True)
def timestamp_window(w: World) -> None:
    first, second, third, fourth = (w.open() for _ in range(4))
    w.expect("300 seconds old", (200, "decided"), (lambda c: (c.status, c.effect))(w.slack("bob", first, offset=-300)))
    w.expect("300 seconds ahead", (200, "decided"), (lambda c: (c.status, c.effect))(w.slack("bob", second, offset=300)))
    w.expect("301 seconds old", (401, "none"), (lambda c: (c.status, c.effect))(w.slack("bob", third, offset=-301)))
    w.expect("301 seconds ahead", (401, "none"), (lambda c: (c.status, c.effect))(w.slack("bob", third, offset=301)))
    captured = w.slack("bob", fourth)
    w.expect("the original click", "decided", captured.effect)
    w.advance(301)
    late = w.slack("bob", fourth, resend=captured)
    w.expect("the same bytes after the window", (401, "none"), (late.status, late.effect))


@scenario("s336", "slack", "The same signed request twice is one effect: a replay is acknowledged and not answered, and a restart does not make a second execution.", ("A13",),
          slack=True)
def replays(w: World) -> None:
    iid = w.open()
    first = w.slack("bob", iid)
    w.expect("the first delivery", "decided", first.effect)
    replies = len(w.recorder.replies)
    again = w.slack("bob", iid, resend=first)
    w.expect("a replay", (200, "none", True), (again.status, again.effect, again.slack["replay"]))
    w.expect("a replay is not answered", replies, len(w.recorder.replies))
    w.restart()
    after = w.slack("bob", iid, resend=first)
    w.expect("after a restart the cache is empty, the decision rules still stop it", (200, "none", False),
             (after.status, after.effect, after.slack["replay"]))
    executions = [n for n, _ in w.checkpoint_state(iid).events if n == "execution_simulated"]
    w.expect("one execution", 1, len(executions))
    again = w.slack("bob", iid, resend=first)
    w.expect("the new cache remembers", (True, "none"), (again.slack["replay"], again.effect))


@scenario("s337", "slack", "A valid signature from another app or workspace, or with a payload that cannot be read, decides nothing and is not answered.", ("A13",),
          slack=True, slack_settings={"slack_max_body_bytes": 1024})
def foreign_and_unreadable_requests(w: World) -> None:
    iid = w.open()
    w.add_slack_link("bob", team="T999ZZZZZ", user="U0BOB999")  # bob is linked in a second workspace too
    replies = len(w.recorder.replies)
    other_workspace = w.slack("bob", iid, team="T999ZZZZZ", user="U0BOB999")
    w.expect("another workspace", (200, "none"), (other_workspace.status, other_workspace.effect))
    other_app = w.slack("bob", iid, app="A999ZZZZZ")
    w.expect("another app", (200, "none"), (other_app.status, other_app.effect))
    for label, shape in SLACK_SHAPES.items():
        click = w.slack("bob", iid, well_formed=False, **shape)
        w.expect(label, (200, "none"), (click.status, click.effect))
    big = w.slack("bob", iid, raw=b"x" * 3000, middleware=True)
    w.expect("an oversize body", (413, "none"), (big.status, big.effect))
    w.expect("none of it was answered", replies, len(w.recorder.replies))
    w.expect("nothing was decided", None, untouched(w, iid))
    genuine = w.slack("bob", iid)
    w.expect("a genuine click", (200, "decided"), (genuine.status, genuine.effect))


@scenario("s338", "slack", "A flood of forged signatures is limited per address and shares the failed-login budget; a genuine click from that address is never limited.", ("A8", "A13"),
          slack=True, limits={"auth_failures": 3})
def forged_flood(w: World) -> None:
    iid = w.open()
    a, b = "198.51.100.20", "198.51.100.21"
    w.get(None, "/incidents", credential="none", address=a)
    within = [w.slack("bob", iid, signature="wrong_secret", address=a).status for _ in range(2)]
    w.expect("within the shared budget", [401, 401], within)
    w.expect("beyond it", 429, w.slack("bob", iid, signature="wrong_secret", address=a).status)
    genuine = w.slack("bob", iid, address=a)
    w.expect("a genuine click from the same address", (200, "decided"), (genuine.status, genuine.effect))
    w.expect("another address", 401, w.slack("bob", iid, signature="wrong_secret", address=b).status)
    w.advance(20)
    w.expect("a token came back", 401, w.slack("bob", iid, signature="wrong_secret", address=a).status)
    w.expect("and is spent", 429, w.slack("bob", iid, signature="wrong_secret", address=a).status)


@scenario("s339", "slack", "Without a signing secret every Slack request is refused, and the cause is logged once as an ERROR.", ("A13",),
          slack=True, slack_secret=False)
def no_signing_secret(w: World) -> None:
    iid = w.open()
    for mode in ("valid", "wrong_secret", "none"):
        click = w.slack("bob", iid, signature=mode)
        w.expect(f"{mode}: refused", (401, "none"), (click.status, click.effect))
    w.expect("nothing was decided", None, untouched(w, iid))


# ---- Slack identity (A14) ----

UNKNOWN_INCIDENT = "99999999-9999-4999-8999-999999999999"
STALE_ACTION = "33333333-3333-4333-8333-333333333333"


def refused(w: World, label: str, click: Any) -> None:
    w.expect(label, (200, "none"), (click.status, click.effect))


@scenario("s340", "slack", "The decider is the principal the link names, never a Slack name.", ("A14",),
          slack=True)
def decider_is_the_linked_principal(w: World) -> None:
    first, second, third = (w.open() for _ in range(3))
    a = w.slack("bob", first)  # every click carries another principal's Slack name
    w.expect("bob's click, carrying carol's name", ("decided", "bob"),
             (a.effect, w.checkpoint_state(first).approval_decided_by))
    b = w.slack("carol", second, username="bob")
    w.expect("carol's click, carrying bob's name", ("decided", "carol"),
             (b.effect, w.checkpoint_state(second).approval_decided_by))
    c = w.slack("bob", third, "reject", username="alice")
    w.expect("a rejection under the name of someone with no approver role", ("decided", "bob", "rejected"),
             (c.effect, w.checkpoint_state(third).approval_decided_by, w.checkpoint_state(third).approval_status))


@scenario("s341", "slack", "A link or key that is missing, disabled, expired or unreadable decides nothing.", ("A14",),
          slack=True)
def identities_the_files_do_not_allow(w: World) -> None:
    iid = w.open()
    refused(w, "an unlinked Slack user", w.slack("bob", iid, user="U0NOBODY1"))
    w.set_link("bob", disabled=True)
    refused(w, "a disabled link", w.slack("bob", iid))
    w.set_link("bob", disabled=False)
    w.expire_link_in("bob", 10)
    w.advance(11)
    refused(w, "an expired link", w.slack("bob", iid))
    w.set_link("bob", expires=None)
    w.write_slack_links("invalid")
    refused(w, "an unreadable link file", w.slack("bob", iid))
    w.write_slack_links("missing")
    refused(w, "a missing link file", w.slack("bob", iid))
    w.write_slack_links("valid")
    w.disable_key("carol")
    refused(w, "a disabled key", w.slack("carol", iid))
    w.expect("nothing was decided", None, untouched(w, iid))
    genuine = w.slack("bob", iid)
    w.expect("the restored link", (200, "decided"), (genuine.status, genuine.effect))


@scenario("s342", "slack", "Someone who may not decide the incident decides nothing, and every refusal reads the same.", ("A14",),
          slack=True)
def people_who_may_not_decide(w: World) -> None:
    first = w.open(approvers=("bob", "erin"))
    second = w.open("erin", approvers=("bob", "erin"))  # erin created it: four-eyes
    cases = [
        ("an operator who created it but is not an approver", "alice", first),
        ("an approver who created it", "erin", second),
        ("an approver who is not involved", "carol", first),
        ("a viewer", "dave", first),
        ("an operator who is not involved", "mallory", first),
        ("an incident that does not exist", "bob", UNKNOWN_INCIDENT),
    ]
    for label, who, iid in cases:
        refused(w, label, w.slack(who, iid))
    w.expect("nothing was decided", (None, None), (untouched(w, first), untouched(w, second)))
    genuine = w.slack("bob", first)
    w.expect("an assigned approver", (200, "decided"), (genuine.status, genuine.effect))


@scenario("s343", "slack", "An authorized approver is told when a click is limited; anyone else hears the generic reply.", ("A14", "A8"),
          slack=True, limits={"decision": 1})
def limited_replies(w: World) -> None:
    iid = w.open()

    def last() -> Any:
        return w.recorder.replies[-1]["payload"]

    w.slack("alice", iid, action_id=STALE_ACTION)  # involved as creator, may not decide
    alice_first = last()
    w.slack("alice", iid, action_id=STALE_ACTION)  # now over her decision budget
    w.expect("alice hears the same whether limited or not", alice_first, last())
    w.slack("bob", iid, action_id=STALE_ACTION)
    w.slack("bob", iid, action_id=STALE_ACTION)
    w.expect("bob, an approver, is told something more", False, last() == alice_first)
