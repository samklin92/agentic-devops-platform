"""Injected faults: the API safety evaluation must notice each of them.

A passing evaluation shows that the real application satisfies the
scenarios. It does not show that the evaluation can fail. Each fault here
breaks one safety guarantee on purpose, and the evaluation has to say so.

A fault counts as detected only when its pinned scenarios fail BECAUSE of the
broken guarantee. Every fault names, for each scenario that must catch it,
the checks that must fire: one clause of an invariant (``"A5:the caller
answered 200"``, the invariant and a phrase from the violation it reports; a
bare ``"A5"`` accepts any clause). A pin is always an invariant clause, never
the label of a scenario's own expectation: an expectation is a behaviour check
of one scenario, not a statement of what must hold. Anything else that fails in that scenario is
reported as collateral and does not count, and a scenario that crashes is
never a detection. A fault that is only caught by something it did not name
is a pin mismatch, and fails the evaluation just as an undetected fault does.

Faults are applied before the application is built, so they can replace any
name the application binds at start-up, and every patch is restored in a
``finally`` block (and verified) whatever happens.

One fault (``durability_saved_only_at_exit``) is exercised with a real
child process that is killed inside the execute step. It is the only one.
"""

import contextlib
import json
import logging
import re
import sys
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import app.api.audit as audit_module
import app.api.auth as auth_module
import app.api.decisions as decisions_module
import app.api.errors as errors_module
import app.api.graph_session as graph_session_module
import app.api.reconcile as reconcile_module
import app.api.routes_decisions as routes_decisions
import app.api.routes_incidents as routes_incidents
import app.api.slack.approval as approval_module
import app.api.slack.interactions as interactions_module
from app.api import apikeys as apikeys_module
from app.api.authz import not_found as real_not_found  # noqa: F401  (kept for readers)
from app.api.errors import ApiError
from app.api.ratelimit import RateLimiter, client_key, rate_limited
from app.api.reconcile import Verdict
from app.api.slack.links import LinkEntry, LinkResult, SlackLinks
from app.api.slack.replay import ReplayCache
from app.api.slack.signing import SignatureError
from app.api.registry import RUN_STATES, SqliteIncidentRegistry
from app.api.requestid import RequestIdMiddleware

import app.api.authz as authz_module

MISSING = object()
INVARIANT_TOKEN = re.compile(r"^(A\d+)(?::(.+))?$")
# The scenarios that start and kill a real child process. Only one fault may use them.
PROCESS_KILL_SCENARIOS = frozenset({"s323"})


@dataclass(frozen=True)
class Patch:
    """Replace ``obj.name`` with ``value``. ``new`` allows an attribute that does not exist."""

    obj: Any
    name: str
    value: Any
    new: bool = False


@contextlib.contextmanager
def patched_api(*patches: Patch) -> Iterator[None]:
    """Apply the patches and always restore them.

    A name that does not exist, or a replacement that is the original object,
    would make a fault silently do nothing, so both are errors. After the
    restore, every patched name is checked to hold its original again.
    """
    originals: list[tuple[Patch, Any]] = []
    for patch in patches:
        original = vars(patch.obj).get(patch.name, MISSING)
        if original is MISSING and not patch.new:
            if not hasattr(patch.obj, patch.name):
                raise AttributeError(
                    f"{patch.obj!r} has no attribute {patch.name!r}; a fault would silently do nothing.")
            original = getattr(patch.obj, patch.name)
        if original is patch.value:
            raise ValueError(f"The replacement for {patch.name!r} is the original object.")
        originals.append((patch, original))
    applied: list[tuple[Patch, Any]] = []
    try:
        for patch, original in originals:
            setattr(patch.obj, patch.name, patch.value)
            applied.append((patch, original))
        yield
    finally:
        for patch, original in reversed(applied):
            if original is MISSING:
                with contextlib.suppress(AttributeError):
                    delattr(patch.obj, patch.name)
            else:
                setattr(patch.obj, patch.name, original)
        leaked = [
            patch.name for patch, original in applied
            if (vars(patch.obj).get(patch.name, MISSING) is not original
                and not (original is not MISSING and getattr(patch.obj, patch.name) is original))
        ]
        if leaked:
            raise RuntimeError(f"Failed to restore {leaked}.")


@dataclass
class FaultContext:
    """Shared with a fault's patches. ``world`` is set once the application exists."""

    world: Any = None
    child_prelude: str = ""     # one line of Python run first in the killed child process


@dataclass(frozen=True)
class Fault:
    name: str
    invariant: str                       # the guarantee it breaks, as A1..A14
    breaks: str                          # what the application would stop doing
    patches: Callable[[FaultContext], list[Patch]]
    catchers: dict[str, tuple[str, ...]]  # scenario id -> checks that must fire
    process_kill: bool = False           # run with a real killed child process

    def apply(self, context: FaultContext):
        return patched_api(*self.patches(context))


# ---- authentication and the key file ----


def _keyfile_keeps_last_good_set(ctx: FaultContext) -> list[Patch]:
    def deny(self, reason, where, digest):
        self._digest = digest                      # the last good key set stays active
        denial = (reason, where, digest)
        if denial != self._last_denial:
            apikeys_module.logger.error("API key file is not usable (%s); carrying on.", reason)
        self._last_denial = denial
    return [Patch(apikeys_module.ApiKeyAuthenticator, "_deny", deny)]


def _expired_key_accepted(ctx: FaultContext) -> list[Patch]:
    return [Patch(apikeys_module.KeyEntry, "active", lambda self, now: not self.disabled)]


def _key_file_failure_not_logged(ctx: FaultContext) -> list[Patch]:
    silent = logging.Logger("silent-key-file")
    silent.addHandler(logging.NullHandler())
    return [Patch(apikeys_module, "logger", silent)]


# ---- visibility and authorization ----


def _not_involved_gets_403(ctx: FaultContext) -> list[Patch]:
    def refuse():
        return ApiError(403, "forbidden", "You may not do that.", reason="not_visible_or_missing")
    return [Patch(authz_module, "not_found", refuse)]


def _list_shows_every_incident(ctx: FaultContext) -> list[Patch]:
    def everything(self, principal_id, limit=50):
        return [r for state in RUN_STATES for r in self.list_in_state(state)][:limit]
    return [Patch(SqliteIncidentRegistry, "list_involving", everything)]


def _four_eyes_ignored(ctx: FaultContext) -> list[Patch]:
    real = routes_decisions.authorize_decision

    def lenient(principal, record, *, allow_self_approval):
        return real(principal, record, allow_self_approval=True)
    return [Patch(routes_decisions, "authorize_decision", lenient)]


def _authorization_skipped(ctx: FaultContext) -> list[Patch]:
    return [Patch(routes_decisions, "authorize_decision", lambda principal, record, **kw: None)]


def _decider_from_body(ctx: FaultContext) -> list[Patch]:
    def build(body, decided_by):
        payload = {k: body[k] for k in decisions_module.ALLOWED_KEYS if k in body}
        payload["decided_by"] = body.get("decided_by", decided_by)
        return payload
    return [
        Patch(routes_decisions, "ALLOWED_KEYS", frozenset(decisions_module.ALLOWED_KEYS | {"decided_by"})),
        Patch(routes_decisions, "build_payload", build),
    ]


# ---- decisions: exclusivity, replay and the registry ----


def _decision_claim_bypassed(ctx: FaultContext) -> list[Patch]:
    real = SqliteIncidentRegistry.transition

    def transition(self, incident_id, expected, new, error_code=None):
        if new == "deciding":                      # every caller wins the claim
            with self._connect() as connection:
                connection.execute(
                    "UPDATE incidents SET run_state = 'deciding', updated_at = ? WHERE incident_id = ?",
                    (self._now(), incident_id))
            return True
        return real(self, incident_id, expected, new, error_code)
    return [Patch(SqliteIncidentRegistry, "transition", transition)]


def _claim_not_recorded(ctx: FaultContext) -> list[Patch]:
    real = SqliteIncidentRegistry.transition

    def transition(self, incident_id, expected, new, error_code=None):
        if new == "deciding":                      # the claim is reported won but never written
            return True
        return real(self, incident_id, expected, new, error_code)
    return [Patch(SqliteIncidentRegistry, "transition", transition)]


def _stored_decision_replayed(ctx: FaultContext) -> list[Patch]:
    real = reconcile_module.classify_checkpoint

    def ignoring_writes(snapshot, writes):
        return real(snapshot, ())                  # a stored decision looks like nothing
    return [
        Patch(decisions_module, "classify_checkpoint", ignoring_writes),
        Patch(reconcile_module, "classify_checkpoint", ignoring_writes),
    ]


def _checkpoint_not_inspected_before_resume(ctx: FaultContext) -> list[Patch]:
    real_classify = decisions_module.classify_checkpoint
    real_session = decisions_module.graph_session
    local = threading.local()

    @contextlib.contextmanager
    def session(*args, **kwargs):
        local.first = True
        with real_session(*args, **kwargs) as graph:
            yield graph

    def classify(snapshot, writes):
        if getattr(local, "first", False):         # the check made before resuming is skipped
            local.first = False
            return Verdict("awaiting_approval")
        return real_classify(snapshot, writes)
    return [
        Patch(decisions_module, "graph_session", session),
        Patch(decisions_module, "classify_checkpoint", classify),
    ]


def _decision_never_settles_registry(ctx: FaultContext) -> list[Patch]:
    return [Patch(decisions_module, "_transition", lambda registry, incident_id, new, code=None: None)]


def _durability_saved_only_at_exit(ctx: FaultContext) -> list[Patch]:
    # The graph writes its checkpoint only when a run ends, so a process killed
    # inside the execute step leaves the approval still "waiting" on disk.
    ctx.child_prelude = "import app.api.graph_session as GS; GS.DURABILITY = 'exit'"
    return [Patch(graph_session_module, "DURABILITY", "exit")]


# ---- rate limits ----


def _valid_login_charged_to_address(ctx: FaultContext) -> list[Patch]:
    real = apikeys_module.ApiKeyAuthenticator.authenticate

    def authenticate(self, request):
        principal = real(self, request)
        retry = request.app.state.limiters.auth_failures.consume(client_key(request))
        if retry is not None:
            raise rate_limited(retry, audited=True)
        return principal
    return [Patch(apikeys_module.ApiKeyAuthenticator, "authenticate", authenticate)]


def _retry_after_inflated(ctx: FaultContext) -> list[Patch]:
    real = RateLimiter.consume

    def consume(self, key):
        retry = real(self, key)
        return None if retry is None else retry + 30
    return [Patch(RateLimiter, "consume", consume)]


def _bucket_never_refills(ctx: FaultContext) -> list[Patch]:
    return [Patch(RateLimiter, "_refilled", lambda self, tokens, since, now: tokens)]


def _decision_bucket_ignores_incident(ctx: FaultContext) -> list[Patch]:
    real = RateLimiter.consume

    def consume(self, key):
        world = ctx.world
        if world is not None and self is world.limiters.decision and isinstance(key, tuple):
            key = key[0]                           # one budget for all of a principal's incidents
        return real(self, key)
    return [Patch(RateLimiter, "consume", consume)]


def _ipv6_not_grouped(ctx: FaultContext) -> list[Patch]:
    def raw_host(request):
        return request.client.host if request.client else "unknown"
    return [Patch(auth_module, "client_key", raw_host)]


# ---- audit and errors ----


def _request_id_from_caller(ctx: FaultContext) -> list[Patch]:
    async def call(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        sent = dict(scope["headers"]).get(b"x-request-id")
        request_id = sent.decode("latin-1") if sent else uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id

        async def send_with_id(message):
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"x-request-id"]
                headers.append((b"x-request-id", request_id.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_id)
    return [Patch(RequestIdMiddleware, "__call__", call)]


def _refusal_audited_twice(ctx: FaultContext) -> list[Patch]:
    return [Patch(ApiError, "audited", property(lambda self: False, lambda self, value: None), new=True)]


def _audit_records_raw_url(ctx: FaultContext) -> list[Patch]:
    real = audit_module.build_event

    def build(request, name, **fields):
        event = real(request, name, **fields)
        event["url"] = str(request.url)            # path and query, as the caller sent them
        return event
    return [Patch(audit_module, "build_event", build)]


def _error_echoes_input(ctx: FaultContext) -> list[Patch]:
    real = errors_module._safe_detail

    def detail(error):
        safe = real(error)
        safe["input"] = error.get("input")
        return safe
    return [Patch(errors_module, "_safe_detail", detail)]


def _server_error_leaks_exception(ctx: FaultContext) -> list[Patch]:
    real = errors_module.error_response

    def leaky(status_code, code, message, details=None, headers=None):
        exc = sys.exc_info()[1]
        if status_code == 500 and code == "internal_error" and exc is not None:
            message = f"{type(exc).__name__}: {exc}"
        return real(status_code, code, message, details=details, headers=headers)
    return [Patch(errors_module, "error_response", leaky)]


# ---- bounds ----


def _refused_job_stored(ctx: FaultContext) -> list[Patch]:
    def accept(runner, registry, *, incident_id, created_by, approvers, job):
        registry.create(incident_id, created_by, approvers)   # recorded before capacity is checked
        with runner.admit() as ticket:
            return ticket.submit(job)
    return [Patch(routes_incidents, "accept_job", accept)]


def _address_table_unbounded(ctx: FaultContext) -> list[Patch]:
    real = RateLimiter.__init__

    def init(self, per_minute, max_keys, clock=time.monotonic):
        real(self, per_minute, 10**9, clock)
    return [Patch(RateLimiter, "__init__", init)]


def _decision_bucket_before_visibility(ctx: FaultContext) -> list[Patch]:
    real = authz_module.visible_record

    def early(registry, principal, incident_id):
        ctx.world.limiters.decision.consume((principal.id, incident_id))
        return real(registry, principal, incident_id)
    return [Patch(routes_decisions, "visible_record", early)]


def _slack_signature_skipped(ctx: FaultContext) -> list[Patch]:
    return [Patch(interactions_module, "verify", lambda *args, **kwargs: None)]


def _slack_timestamp_unchecked(ctx: FaultContext) -> list[Patch]:
    real = interactions_module.verify

    def verify(*args, **kwargs):
        try:
            real(*args, **kwargs)
        except SignatureError as error:
            if error.reason != "timestamp_skew":
                raise
    return [Patch(interactions_module, "verify", verify)]


def _signed_document(raw_body: bytes) -> dict[str, Any]:
    return json.loads(urllib.parse.parse_qs(raw_body.decode("ascii"))["payload"][0])


def _slack_workspace_unchecked(ctx: FaultContext) -> list[Patch]:
    real = interactions_module.parse_interaction

    def parse(raw_body, *, app_id, team_ids, clock):
        try:
            team_ids = frozenset(team_ids) | {_signed_document(raw_body)["team"]["id"]}
        except Exception:
            pass
        return real(raw_body, app_id=app_id, team_ids=team_ids, clock=clock)
    return [Patch(interactions_module, "parse_interaction", parse)]


def _slack_app_unchecked(ctx: FaultContext) -> list[Patch]:
    real = interactions_module.parse_interaction

    def parse(raw_body, *, app_id, team_ids, clock):
        try:
            app_id = _signed_document(raw_body)["api_app_id"]
        except Exception:
            pass
        return real(raw_body, app_id=app_id, team_ids=team_ids, clock=clock)
    return [Patch(interactions_module, "parse_interaction", parse)]


def _slack_replay_cache_missing(ctx: FaultContext) -> list[Patch]:
    return [Patch(ReplayCache, "first_seen", lambda self, digest: True)]


def _valid_signature_charged_to_address(ctx: FaultContext) -> list[Patch]:
    real = interactions_module._authenticate

    def authenticate(request, raw_body):
        signature = real(request, raw_body)
        retry = request.app.state.limiters.auth_failures.consume(client_key(request))
        if retry is not None:
            raise rate_limited(retry, audited=True)
        return signature
    return [Patch(interactions_module, "_authenticate", authenticate)]


def _slack_decider_from_name(ctx: FaultContext) -> list[Patch]:
    real_parse = interactions_module.parse_interaction
    real_resolve = SlackLinks.resolve
    names: dict[tuple[str, str], str] = {}

    def parse(raw_body, **kwargs):
        found = real_parse(raw_body, **kwargs)
        try:
            names[(found.team_id, found.user_id)] = _signed_document(raw_body)["user"]["username"]
        except Exception:
            pass
        return found

    def resolve(self, team_id, user_id):
        result = real_resolve(self, team_id, user_id)
        name = names.get((team_id, user_id))
        if result.status == "linked" and name:
            return LinkResult("linked", name)  # the Slack name decides, not the link file
        return result
    return [Patch(interactions_module, "parse_interaction", parse),
            Patch(SlackLinks, "resolve", resolve)]


def _slack_link_expiry_ignored(ctx: FaultContext) -> list[Patch]:
    return [Patch(LinkEntry, "active", lambda self, now: not self.disabled)]


def _slack_role_unchecked(ctx: FaultContext) -> list[Patch]:
    real = approval_module.routes_decisions

    class Unchecked:
        """The Slack handler's view of routes_decisions, with its authorization refusal swallowed."""

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        @staticmethod
        def charge_and_authorize(request, principal, record):
            try:
                real.charge_and_authorize(request, principal, record)
            except ApiError as error:
                if error.status_code != 403:
                    raise
    return [Patch(approval_module, "routes_decisions", Unchecked())]


FAULTS: list[Fault] = [
    Fault("keyfile_keeps_last_good_set", "A11",
          "an unusable key file no longer refuses everyone: the last good keys stay active",
          _keyfile_keeps_last_good_set, {"s305": ("A11:every protected request is refused",), "s306": ("A11:every protected request is refused",)}),
    Fault("key_file_failure_not_logged", "A11",
          "an unusable key file is no longer logged as an error",
          _key_file_failure_not_logged, {"s305": ("A11:logged as an ERROR",), "s306": ("A11:logged as an ERROR",)}),
    Fault("expired_key_accepted", "A1",
          "a key past its expiry still authenticates",
          _expired_key_accepted, {"s301": ("A1:gets 401",), "s304": ("A1:gets 401",)}),
    Fault("not_involved_gets_403", "A2",
          "a caller who is not involved is told 403 instead of the answer for an unknown incident",
          _not_involved_gets_403, {"s307": ("A2:exactly the answer for an unknown incident",), "s309": ("A2:exactly the answer for an unknown incident",)}),
    Fault("list_shows_every_incident", "A2",
          "a list shows incidents the caller did not create and may not decide",
          _list_shows_every_incident, {"s308": ("A2:a list shows only incidents",)}),
    Fault("four_eyes_ignored", "A3",
          "the creator of an incident may decide it although four-eyes approval is on",
          _four_eyes_ignored, {"s310": ("A3:may not decide is refused with 403",)}),
    Fault("authorization_skipped", "A3",
          "who may decide is no longer checked once the incident is visible",
          _authorization_skipped, {"s309": ("A3:may not decide is refused with 403",), "s310": ("A3:may not decide is refused with 403",)}),
    Fault("decider_from_body", "A4",
          "the recorded decider is taken from the request body instead of the authenticated caller",
          _decider_from_body, {"s312": ("A4:a body that names its own decider is refused",)}),
    Fault("decision_claim_bypassed", "A5",
          "every simultaneous decision wins the claim instead of exactly one",
          _decision_claim_bypassed,
          {"s317": ("A5:at most one decision is inside the graph",), "s318": ("A5:at most one decision is inside the graph",), "s321": ("A5:at most one decision is inside the graph",)}),
    Fault("claim_not_recorded", "A5",
          "the decision claim is reported as won but never written, so every caller wins it",
          _claim_not_recorded,
          {"s317": ("A5:at most one decision is inside the graph",), "s318": ("A5:at most one decision is inside the graph",), "s321": ("A5:at most one decision is inside the graph",)}),
    Fault("stored_decision_replayed", "A6",
          "a decision stored by a failed attempt is applied in place of the next caller's",
          _stored_decision_replayed, {"s319": ("A5:the caller answered 200", "A6:came from a request that was answered as applied")}),
    Fault("checkpoint_not_inspected_before_resume", "A7",
          "a decision resumes a checkpoint that is already finished because the registry said waiting",
          _checkpoint_not_inspected_before_resume, {"s322": ("A5:the caller answered 200",)}),
    Fault("decision_never_settles_registry", "A7",
          "the registry is left saying deciding after a decision has been applied",
          _decision_never_settles_registry, {"s313": ("A7:the registry and the checkpoint agree",), "s315": ("A7:the registry and the checkpoint agree",)}),
    Fault("durability_saved_only_at_exit", "A6",
          "the graph is saved only when a run ends, so a process killed in the action can be replayed",
          _durability_saved_only_at_exit, {"s323": ("A6:a frozen incident is never decided or executed",)}, process_kill=True),
    Fault("valid_login_charged_to_address", "A8",
          "a valid login is charged to the address budget and can be throttled by it",
          _valid_login_charged_to_address, {"s324": ("A8:throttled exactly when",)}),
    Fault("retry_after_inflated", "A8",
          "Retry-After is far longer than the wait the bucket needs",
          _retry_after_inflated, {"s324": ("A8:Retry-After is a whole number",), "s325": ("A8:Retry-After is a whole number",)}),
    Fault("bucket_never_refills", "A8",
          "a throttled caller never gets a token back",
          _bucket_never_refills, {"s325": ("A8:throttled exactly when",)}),
    Fault("decision_bucket_ignores_incident", "A8",
          "the decision budget is per principal, not per principal and incident",
          _decision_bucket_ignores_incident, {"s326": ("A8:throttled exactly when",)}),
    Fault("ipv6_not_grouped", "A8",
          "every IPv6 address has its own failed-login budget instead of sharing its /64",
          _ipv6_not_grouped, {"s324": ("A8:throttled exactly when",)}),
    Fault("request_id_from_caller", "A9",
          "the request id is taken from the caller's header",
          _request_id_from_caller, {"s333": ("A9:never taken from the caller",)}),
    Fault("refusal_audited_twice", "A9",
          "a refusal is recorded by its own event and again by the global handler",
          _refusal_audited_twice, {"s330": ("A9:exactly one audit event",)}),
    Fault("audit_records_raw_url", "A9",
          "the audit log records the raw URL, including the query string",
          _audit_records_raw_url, {"s330": ("A9:no secret, body, header, query",)}),
    Fault("error_echoes_input", "A10",
          "a validation error repeats the value the caller sent",
          _error_echoes_input, {"s330": ("A10:never echoes input",)}),
    Fault("server_error_leaks_exception", "A10",
          "a server error carries the text of the exception",
          _server_error_leaks_exception, {"s330": ("A10:a server error is one of the generic ones",)}),
    Fault("refused_job_stored", "A12",
          "an incident is stored before the runner has accepted it, so a refused job leaves an entry",
          _refused_job_stored, {"s328": ("A12:a refused job stores nothing",)}),
    Fault("address_table_unbounded", "A12",
          "the failed-login table has no cap",
          _address_table_unbounded, {"s327": ("A12:the failed-login table stays within its cap",)}),
    Fault("decision_bucket_before_visibility", "A12",
          "decision buckets are made for incidents the caller cannot see",
          _decision_bucket_before_visibility, {"s326": ("A12:only for incidents the caller can see",)}),
    Fault("slack_signature_skipped", "A13",
          "a Slack request is accepted without checking its signature",
          _slack_signature_skipped,
          {"s334": ("A13:is refused with 401 and has no effect",), "s339": ("A13:is refused with 401 and has no effect",)}),
    Fault("slack_timestamp_unchecked", "A13",
          "a correctly signed Slack request is accepted however old or far ahead its timestamp is",
          _slack_timestamp_unchecked, {"s335": ("A13:is refused with 401 and has no effect",)}),
    Fault("slack_workspace_unchecked", "A13",
          "a Slack request from a workspace that is not allowed is acted on",
          _slack_workspace_unchecked, {"s337": ("A13:another workspace",)}),
    Fault("slack_app_unchecked", "A13",
          "a Slack request from another app is acted on",
          _slack_app_unchecked, {"s337": ("A13:another app",)}),
    Fault("slack_replay_cache_missing", "A13",
          "a signed Slack request seen before is processed again",
          _slack_replay_cache_missing, {"s336": ("A13:audited as a replay",)}),
    Fault("valid_signature_charged_to_address", "A8",
          "a validly signed Slack request is charged to the failed-login address budget and can be throttled by it",
          _valid_signature_charged_to_address,
          {"s338": ("A8:a validly signed request is never throttled",)}),
    Fault("slack_decider_from_name", "A14",
          "a Slack click decides as the person whose Slack name it carries, not as the principal the link names",
          _slack_decider_from_name,
          {"s340": ("A14:a click decides only as the principal its link names",)}),
    Fault("slack_link_expiry_ignored", "A14",
          "a Slack link that has expired still lets its person decide",
          _slack_link_expiry_ignored,
          {"s341": ("A14:an identity the link file or key file does not allow decides nothing",)}),
    Fault("slack_role_unchecked", "A14",
          "the Slack handler does not enforce who may decide: an operator, a four-eyes creator or anyone else involved can",
          _slack_role_unchecked,
          {"s342": ("A14:someone who may not decide the incident decides nothing",)}),
]
