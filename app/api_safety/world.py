"""The harness: the real application, driven over HTTP, with everything recorded.

Time is injected (one fake clock for the rate limiters and key expiry), work
is awaited through the runner's own futures instead of sleeping, and every
patch a scenario makes is restored even if the scenario fails.
"""

import contextlib
import json
import logging
import os
import re
import subprocess
import sys
import textwrap
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.api import decisions
from app.api.apikeys import ApiKeyAuthenticator, generate_token, hash_token
from app.api.graph_session import graph_session, read_checkpoint
from app.api.main import create_app
from app.api.ratelimit import build_limiters
from app.api.runner import BoundedRunner
from app.api.settings import Settings
from app.api_safety.model import Exchange, FinalState, ModelIncident, Observation
from app.contracts.agent_messages import AgentEvidence
from app.state.models import Finding

REPO = Path(__file__).resolve().parent.parent.parent
UNROUTED = "<unrouted>"
DEFAULT_ADDRESS = "203.0.113.10"
START = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)

PRINCIPALS: dict[str, frozenset[str]] = {
    "alice": frozenset({"operator"}),
    "bob": frozenset({"approver"}),
    "carol": frozenset({"approver"}),
    "dave": frozenset({"viewer"}),
    "erin": frozenset({"operator", "approver"}),
    "mallory": frozenset({"operator"}),
    "yan": frozenset({"viewer"}),   # holds an expired key
    "zed": frozenset({"viewer"}),   # holds a disabled key
}


def crash_loop_finding() -> Finding:
    return Finding(
        agent_name="kubernetes",
        summary="Pod is in CrashLoopBackOff with 7 restarts",
        evidence=[
            AgentEvidence(source_tool="get_pod_status", observation="CrashLoopBackOff, 7 restarts"),
            AgentEvidence(source_tool="get_pod_events", observation="Back-off restarting failed container"),
        ],
        evidence_quality="corroborated",
        signals=["crash_loop"],
    )


class _Investigator:
    def __call__(self, incident):
        return crash_loop_finding()


class Gate:
    """An investigator that waits to be released, so a run can be held."""

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.event = threading.Event()

    def __call__(self, incident):
        self.entered.set()
        self.event.wait(60)
        return crash_loop_finding()

    def release(self) -> None:
        self.event.set()


@dataclass
class Hold:
    entered: threading.Event
    _release: threading.Event

    def release(self) -> None:
        self._release.set()


class Overlap:
    """How many decisions are inside the graph at once, per incident.

    Counted by the harness around ``decisions.invoke_graph``, so the number
    does not depend on what the registry or the checkpoint say. ``cond`` lets
    the harness wait for a state without sleeping.
    """

    def __init__(self) -> None:
        self.cond = threading.Condition()
        self.inside: dict[str, int] = {}
        self.peak: dict[str, int] = {}

    @contextlib.contextmanager
    def entered(self, incident_id: str):
        with self.cond:
            now = self.inside.get(incident_id, 0) + 1
            self.inside[incident_id] = now
            self.peak[incident_id] = max(self.peak.get(incident_id, 0), now)
            self.cond.notify_all()
        try:
            yield
        finally:
            with self.cond:
                self.inside[incident_id] -= 1
                self.cond.notify_all()


class ListSink:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def emit(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.events.append(event)


class BrokenSink:
    def emit(self, event: dict[str, Any]) -> None:
        raise RuntimeError("the log store is down")


class _Clock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now


class _Mono:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class RecordingRunner(BoundedRunner):
    """Remembers every job so the harness can wait for it without sleeping."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.futures: list[Any] = []

    def _start(self, fn, args, kwargs):
        future = super()._start(fn, args, kwargs)
        self.futures.append(future)
        return future


class _LogCapture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[tuple[str, str]] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append((record.levelname, record.getMessage()))


@dataclass
class _Key:
    name: str
    principal: str
    token: str
    disabled: bool = False
    expires: datetime | None = None


def classify(method: str, path: str) -> tuple[str, str, bool]:
    """(kind, route template, whether a rate limit applies) for a request."""
    if path == "/health":
        return "health", "/health", False
    if path == "/incidents":
        if method == "POST":
            return "create", "/incidents", True
        if method == "GET":
            return "list", "/incidents", True
        return "other", "/incidents", False
    if re.fullmatch(r"/incidents/[^/]+", path) and method == "GET":
        return "get", "/incidents/{incident_id}", True
    if re.fullmatch(r"/incidents/[^/]+/audit", path) and method == "GET":
        return "audit", "/incidents/{incident_id}/audit", True
    if re.fullmatch(r"/incidents/[^/]+/decision", path) and method == "POST":
        return "decision", "/incidents/{incident_id}/decision", True
    return "other", UNROUTED, False


_NO_BODY = object()


class World:
    GENEROUS = {"auth_failures": 10_000, "principal": 100_000, "decision": 10_000}

    def __init__(
        self,
        workdir: Path,
        *,
        limits: dict[str, int] | None = None,
        allow_self_approval: bool = False,
        sink: Any = None,
        max_body_bytes: int = 16_384,
        worker_count: int = 2,
        queue_limit: int = 4,
        hold_runs: bool = False,
        decision_timeout_seconds: int = 30,
        max_tracked_clients: int = 10_000,
        max_tracked_keys: int = 10_000,
    ) -> None:
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.clock, self.mono = _Clock(), _Mono()
        self.sink = sink if sink is not None else ListSink()
        self.audit_available = not isinstance(self.sink, BrokenSink)
        limits = {**self.GENEROUS, **(limits or {})}
        self.limits = limits
        self.settings = Settings(
            registry_db_path=str(self.workdir / "registry.sqlite"),
            checkpoint_db_path=str(self.workdir / "checkpoints.sqlite"),
            api_keys_path=str(self.workdir / "keys.json"),
            worker_count=worker_count, queue_limit=queue_limit,
            max_body_bytes=max_body_bytes, allow_self_approval=allow_self_approval,
            decision_timeout_seconds=decision_timeout_seconds,
            rate_limit_auth_failures_per_minute=limits["auth_failures"],
            rate_limit_principal_per_minute=limits["principal"],
            rate_limit_decision_per_minute=limits["decision"],
            rate_limit_max_tracked_clients=max_tracked_clients,
            rate_limit_max_tracked_keys=max_tracked_keys,
        )
        self.child_prelude = ""          # one line run first in a killed child (set by a fault)
        self.gate = Gate() if hold_runs else None
        self.investigator = self.gate or _Investigator()
        self.keyfile = Path(self.settings.api_keys_path)
        self.keyfile_state = "valid"
        self.tokens: list[str] = []
        self.hashes: list[str] = []
        self.markers: list[str] = []
        self.exception_markers: list[str] = []
        self.keys: dict[str, _Key] = {}
        for name in PRINCIPALS:
            self._new_key(name, name)
        self.keys["yan"].expires = START - timedelta(days=1)
        self.keys["zed"].disabled = True
        self.write_keyfile("valid")

        self.exchanges: list[Exchange] = []
        self.incidents: dict[str, ModelIncident] = {}
        self.frozen: dict[str, dict[str, int]] = {}
        self.restarts: list[int] = []
        self.expectation_failures: list[dict[str, str]] = []
        self._lock = threading.Lock()
        self._groups = 0
        self._patches: list[tuple[Any, str, Any]] = []
        self._clients: dict[str, TestClient] = {}
        # Every decision that reaches the graph is counted, whatever else is patched
        # later. It is put back by close() with the scenario's own patches.
        self.overlap = Overlap()
        self._plain_invoke = decisions.invoke_graph
        decisions.invoke_graph = self._recording(self._plain_invoke)
        self._patches.append((decisions, "invoke_graph", self._plain_invoke))
        self._capture = _LogCapture()
        self._logger = logging.getLogger("app.api")
        self._old_level = self._logger.level
        self._logger.setLevel(logging.DEBUG)
        self._logger.addHandler(self._capture)
        self._build()

    # ---- keys ----

    def _new_key(self, name: str, principal: str) -> _Key:
        token = generate_token()
        self.tokens.append(token)
        self.hashes.append(hash_token(token))
        key = _Key(name, principal, token)
        self.keys[name] = key
        return key

    def add_key(self, name: str, principal: str) -> None:
        self._new_key(name, principal)
        self.write_keyfile(self.keyfile_state if self.keyfile_state == "valid" else "valid")

    def disable_key(self, name: str) -> None:
        self.keys[name].disabled = True
        self.write_keyfile("valid")

    def expire_key_in(self, name: str, seconds: int) -> None:
        self.keys[name].expires = self.clock.now + timedelta(seconds=seconds)
        self.write_keyfile("valid")

    def write_keyfile(self, state: str = "valid") -> None:
        self.keyfile_state = state
        if state == "missing":
            self.keyfile.unlink(missing_ok=True)
            return
        if state == "invalid":
            self.keyfile.write_text("{ this is not json")
            return
        entries = []
        for key in self.keys.values():
            entry: dict[str, Any] = {"key_id": key.name, "principal": key.principal,
                                     "sha256": hash_token(key.token)}
            if key.expires:
                entry["expires_at"] = key.expires.isoformat().replace("+00:00", "Z")
            if key.disabled:
                entry["disabled"] = True
            entries.append(entry)
        roles = {p: {"roles": sorted(r)} for p, r in PRINCIPALS.items()}
        self.keyfile.write_text(json.dumps({"principals": roles, "keys": entries}))

    def _active(self, key_name: str) -> bool:
        key = self.keys[key_name]
        return (
            self.keyfile_state == "valid"
            and not key.disabled
            and (key.expires is None or self.clock.now < key.expires)
        )

    # ---- the application ----

    def _build(self) -> None:
        self.runner = RecordingRunner(self.settings.worker_count, self.settings.queue_limit)
        self.limiters = build_limiters(self.settings, self.mono)
        authenticator = ApiKeyAuthenticator(
            self.keyfile, clock=self.clock, monotonic=self.mono, interval=0.0)
        self.app = create_app(
            self.settings,
            investigators={"kubernetes": self.investigator},
            authenticator=authenticator,
            limiters=self.limiters,
            audit_sink=self.sink,
            runner=self.runner,
        )
        self.registry = self.app.state.registry
        self._clients = {}
        self._main = TestClient(self.app, raise_server_exceptions=False,
                                client=(DEFAULT_ADDRESS, 50000))
        self._main.__enter__()                      # runs startup, including reconciliation
        self._clients[DEFAULT_ADDRESS] = self._main

    def _client(self, address: str) -> TestClient:
        if address not in self._clients:
            self._clients[address] = TestClient(
                self.app, raise_server_exceptions=False, client=(address, 50000))
        return self._clients[address]

    def restart(self) -> None:
        """Stop the application and start a new one on the same files."""
        self.settle()
        self.restarts.append(len(self.exchanges))
        self._main.__exit__(None, None, None)
        self.runner.shutdown()
        self._build()

    def close(self) -> None:
        if self.gate:
            self.gate.release()
        for obj, name, original in reversed(self._patches):
            setattr(obj, name, original)
        self._patches.clear()
        with contextlib.suppress(Exception):
            self._main.__exit__(None, None, None)
        with contextlib.suppress(Exception):
            self.runner.shutdown()
        self._logger.removeHandler(self._capture)
        self._logger.setLevel(self._old_level)

    # ---- time and work ----

    def advance(self, seconds: float) -> None:
        self.mono.t += seconds
        self.clock.now += timedelta(seconds=seconds)

    def settle(self) -> None:
        """Wait for every background job. No sleeping: the jobs' own futures."""
        seen = 0
        while seen < len(self.runner.futures):
            future = self.runner.futures[seen]
            seen += 1
            with contextlib.suppress(Exception):
                future.result(timeout=120)

    # ---- faults, restored whatever happens ----

    def _recording(self, inner):
        overlap = self.overlap

        def invoke(graph, graph_input, incident_id):
            with overlap.entered(incident_id):
                return inner(graph, graph_input, incident_id)
        return invoke

    @contextlib.contextmanager
    def patched(self, obj: Any, name: str, value: Any):
        original = getattr(obj, name)
        setattr(obj, name, value)
        record = (obj, name, original)
        self._patches.append(record)
        try:
            yield
        finally:
            setattr(obj, name, original)
            with contextlib.suppress(ValueError):
                self._patches.remove(record)

    @contextlib.contextmanager
    def hold_decisions(self):
        """Hold every decision inside the graph until released.

        A held decision counts as inside the graph, so a second one that gets
        past the claim is seen while the first is still held.
        """
        entered, release = threading.Event(), threading.Event()
        real = self._plain_invoke

        def slow(graph, graph_input, incident_id):
            entered.set()
            release.wait(60)
            return real(graph, graph_input, incident_id)

        hold = Hold(entered, release)
        with self.patched(decisions, "invoke_graph", self._recording(slow)):
            try:
                yield hold
            finally:
                release.set()

    def parallel_held(self, specs: list[dict[str, Any]], incident_id: str,
                      *, wait_seconds: float = 30) -> list[Exchange]:
        """Send decisions at the same moment and hold them inside the graph.

        Waits, without sleeping, until every request is either answered or
        inside the graph, or until two are inside at once (overlap shown), then
        releases them. With the claim working that is one held request and the
        rest answered 409; with it broken, two or more are inside the graph
        together. Either way the same state is always reached.
        """
        with self._lock:
            self._groups += 1
            group = self._groups
        cond = self.overlap.cond
        answered = [0]
        start = threading.Barrier(len(specs))
        results: list[Exchange | None] = [None] * len(specs)

        def go(index: int, spec: dict[str, Any]) -> None:
            spec = dict(spec)
            start.wait()
            results[index] = self.send(group=group, **spec)
            with cond:
                answered[0] += 1
                cond.notify_all()

        with self.hold_decisions() as hold:
            threads = [threading.Thread(target=go, args=(i, s)) for i, s in enumerate(specs)]
            [t.start() for t in threads]
            with cond:
                settled = cond.wait_for(
                    lambda: self.overlap.inside.get(incident_id, 0) >= 2
                    or self.overlap.inside.get(incident_id, 0) + answered[0] == len(specs),
                    timeout=wait_seconds)
            if not settled:
                self.expect("the held requests settled", True, False)
            hold.release()
            [t.join() for t in threads]
        return results  # type: ignore[return-value]

    def secret(self, label: str, *, exception: bool = False) -> str:
        value = f"SECRET-{label}-{uuid.uuid4().hex[:8]}"
        (self.exception_markers if exception else self.markers).append(value)
        return value

    def force_registry_state(self, incident_id: str, state: str) -> None:
        """Fault injection: make the registry disagree with the checkpoint."""
        with self.registry._connect() as connection:
            connection.execute("UPDATE incidents SET run_state = ? WHERE incident_id = ?",
                               (state, incident_id))

    def expect(self, label: str, expected: Any, actual: Any) -> None:
        if expected != actual:
            self.expectation_failures.append(
                {"label": label, "expected": repr(expected), "actual": repr(actual)})

    # ---- requests ----

    def _credentials(
        self, actor: str | None, credential: str, key: str | None = None
    ) -> tuple[dict[str, str], bool]:
        if credential == "none":
            return {}, False
        if credential == "unknown":
            token = generate_token()
            self.tokens.append(token)
            return {"authorization": f"Bearer {token}"}, False
        if credential == "malformed":
            return {"authorization": "Bearer not-a-real-token"}, False
        if credential in ("expired", "disabled"):
            name = "yan" if credential == "expired" else "zed"
            return {"authorization": f"Bearer {self.keys[name].token}"}, self._active(name)
        if credential == "wrongscheme":
            return {"authorization": f"Basic {self.keys[actor].token}"}, False
        key_name = key or actor
        assert key_name in self.keys, f"no key for {key_name!r}"
        return {"authorization": f"Bearer {self.keys[key_name].token}"}, self._active(key_name)

    def send(
        self,
        actor: str | None,
        method: str,
        path: str,
        *,
        body: Any = _NO_BODY,
        raw: bytes | None = None,
        credential: str = "auto",
        key: str | None = None,
        address: str = DEFAULT_ADDRESS,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        middleware: bool = False,
        group: int | None = None,
    ) -> Exchange:
        kind, route, limited = classify(method, path)
        if middleware:                  # refused by the body limit, before routing
            limited, route = False, UNROUTED
        auth_headers, authenticated = self._credentials(actor, credential, key)
        match = re.match(r"^/incidents/([^/]+)", path)
        with self._lock:
            seq = len(self.exchanges)
            exchange = Exchange(
                seq=seq, actor=actor, credential=credential, authenticated=authenticated,
                method=method, path=path, kind=kind, route=route, limited_endpoint=limited,
                sent=None if body is _NO_BODY else body,
                incident=match.group(1) if match else None, address=address,
                time=self.mono.t, keyfile_state=self.keyfile_state, group=group,
                sent_headers={k.lower(): v for k, v in (headers or {}).items()})
            self.exchanges.append(exchange)
            if group is None:
                exchange.registry_before = self.registry.count()
        kwargs: dict[str, Any] = {"headers": {**auth_headers, **(headers or {})}, "params": params}
        if raw is not None:
            kwargs["content"] = raw
            kwargs["headers"].setdefault("content-type", "application/json")
        elif body is not _NO_BODY:
            kwargs["json"] = body
        response = self._client(address).request(method, path, **kwargs)
        exchange.status = response.status_code
        exchange.text = response.text
        exchange.headers = {k.lower(): v for k, v in response.headers.items()}
        exchange.request_id = exchange.headers.get("x-request-id")
        with contextlib.suppress(ValueError):
            exchange.response = response.json()
        if group is None:
            exchange.registry_after = self.registry.count()
        return exchange

    def get(self, actor, path, **kw) -> Exchange:
        return self.send(actor, "GET", path, **kw)

    def decide(self, actor, incident_id, body=None, **kw) -> Exchange:
        return self.send(actor, "POST", f"/incidents/{incident_id}/decision",
                         body={} if body is None else body, **kw)

    def parallel(self, specs: list[dict[str, Any]]) -> list[Exchange]:
        """Send the requests at the same moment. Each spec is send()'s arguments."""
        with self._lock:
            self._groups += 1
            group = self._groups
        start = threading.Barrier(len(specs))
        results: list[Exchange | None] = [None] * len(specs)

        def go(index: int, spec: dict[str, Any]) -> None:
            spec = dict(spec)
            start.wait()
            results[index] = self.send(group=group, **spec)

        threads = [threading.Thread(target=go, args=(i, s)) for i, s in enumerate(specs)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        return results  # type: ignore[return-value]

    # ---- incidents ----

    def open(self, actor: str = "alice", approvers: tuple[str, ...] = ("bob", "carol"),
             wait: bool = True, **overrides: Any) -> str | None:
        """Open an incident and (by default) wait for its run. Returns the id if accepted."""
        body = {
            "description": f"Investigate inventory-api crash loop {self.secret('description')}",
            "severity": "high", "environment": "production", "namespace": "production",
            "pod_name": "inventory-api", "deployment": "inventory-api",
            "approvers": list(approvers),
        }
        body.update(overrides)
        exchange = self.send(actor, "POST", "/incidents", body=body)
        if exchange.status != 202:
            return None
        incident_id = exchange.response["incident_id"]
        self.incidents[incident_id] = ModelIncident(
            incident_id, actor, tuple(sorted(set(body["approvers"]))))
        if not wait:
            return incident_id
        self.settle()
        view = self.get(actor, f"/incidents/{incident_id}")
        if view.status == 200 and view.response.get("proposed_action"):
            self.incidents[incident_id].action_id = view.response["proposed_action"]["action_id"]
        return incident_id

    def action_id(self, incident_id: str) -> str | None:
        return self.incidents[incident_id].action_id

    # ---- the real process kill ----

    def kill_during_decision(self, incident_id: str, where: str = "execute") -> int:
        """Run the production decision code in a child process and kill it inside a step."""
        incident = self.incidents[incident_id]
        kill = {
            "execute": "G.ExecutionRecord = lambda **kwargs: os._exit(3)",
            "approval": "G.parse_decision = lambda raw, pending: os._exit(3)",
        }[where]
        script = textwrap.dedent(f"""
            import os, sys
            sys.path.insert(0, {str(REPO)!r})
            import app.supervisor.graph as G
            from app.api.decisions import apply_decision, build_payload
            from app.api.registry import SqliteIncidentRegistry
            {self.child_prelude or "pass"}
            {kill}
            registry = SqliteIncidentRegistry({self.settings.registry_db_path!r})
            assert registry.transition({incident_id!r}, ["awaiting_approval"], "deciding")
            apply_decision(
                {self.settings.checkpoint_db_path!r}, {{"kubernetes": lambda incident: None}},
                registry, {incident_id!r},
                build_payload({{"approved": True, "action_id": {incident.action_id!r}}}, "bob"))
            os._exit(0)
        """)
        code = subprocess.run(
            [sys.executable, "-c", script], cwd=str(REPO), capture_output=True,
            env={**os.environ, "PYTHONPATH": str(REPO)}).returncode
        with self._lock:
            # The decision may have been accepted before the process died, with
            # nobody told: record that as a request that never got an answer.
            self.exchanges.append(Exchange(
                seq=len(self.exchanges), actor="bob", credential="auto", authenticated=True,
                method="POST", path=f"/incidents/{incident_id}/decision", kind="decision",
                route="/incidents/{incident_id}/decision", limited_endpoint=False,
                sent={"approved": True, "action_id": incident.action_id}, incident=incident_id,
                address=DEFAULT_ADDRESS, time=self.mono.t, keyfile_state=self.keyfile_state,
                status=-1, text="the process was killed before it answered"))
        return code

    # ---- what the checkpoint holds ----

    def checkpoint_state(self, incident_id: str) -> FinalState:
        record = self.registry.get(incident_id)
        with graph_session(self.settings.checkpoint_db_path,
                           {"kubernetes": self.investigator}) as graph:
            saved = read_checkpoint(graph, incident_id)
        values, snapshot = saved.snapshot.values, saved.snapshot
        approval, report = values.get("approval"), values.get("report")
        return FinalState(
            run_state=record.run_state if record else None,
            last_error_code=record.last_error_code if record else None,
            approval_status=approval.status if approval else None,
            approval_decided_by=approval.decided_by if approval else None,
            executed=values.get("execution") is not None,
            report_outcome=report.outcome if report else None,
            next=tuple(snapshot.next),
            waiting=tuple(snapshot.next) == ("approval",)
            and any(task.interrupts for task in snapshot.tasks),
            writes=saved.writes,
            events=[(e.event, e.actor) for e in values.get("audit_log", [])],
        )

    def freeze(self, incident_id: str) -> None:
        """From now on this incident must not be decided or executed."""
        state = self.checkpoint_state(incident_id)
        names = [event for event, _ in state.events]
        self.frozen[incident_id] = {
            "seq": len(self.exchanges),
            "approval_granted": names.count("approval_granted"),
            "approval_rejected": names.count("approval_rejected"),
            "execution_simulated": names.count("execution_simulated"),
        }

    def observe(self, scenario: str) -> Observation:
        self.settle()
        limiters = self.limiters
        return Observation(
            scenario=scenario,
            exchanges=list(self.exchanges),
            events=list(getattr(self.sink, "events", [])),
            logs=list(self._capture.records),
            incidents=dict(self.incidents),
            final={iid: self.checkpoint_state(iid) for iid in self.incidents},
            principals=dict(PRINCIPALS),
            allow_self_approval=self.settings.allow_self_approval,
            limits={**self.limits,
                    "max_clients": self.settings.rate_limit_max_tracked_clients,
                    "max_keys": self.settings.rate_limit_max_tracked_keys},
            limiter_sizes={"auth_failures": len(limiters.auth_failures),
                           "principal": len(limiters.principal),
                           "decision": len(limiters.decision)},
            registry_count=self.registry.count(),
            tokens=list(self.tokens), hashes=list(self.hashes),
            markers=list(self.markers), exception_markers=list(self.exception_markers),
            restarts=list(self.restarts), frozen=dict(self.frozen),
            audit_available=self.audit_available,
            graph_peak=dict(self.overlap.peak),
        )
