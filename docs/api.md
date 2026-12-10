# API layer (Phase 2, milestone 3)

The HTTP API wraps the Supervisor graph. This page describes what exists
after sub-milestones 3.1 (the foundation), 3.2 (the incident endpoints),
3.3a (identity), 3.3b (the decision endpoint), 3.4 (rate limiting and
the API audit log) and 3.5 (the API safety evaluation, described in
`docs/api-safety-eval.md`).

## Design decisions

| Decision | Choice |
|---|---|
| Execution | The synchronous graph runs on a bounded pool of worker threads. No `ainvoke`. |
| Starting an incident | `POST /incidents` answers 202 with a server-generated id; clients poll. |
| Registry | An API-owned SQLite table behind an `IncidentRegistry` interface. Graph state is unchanged. |
| Authentication | Static bearer API keys (hashed in configuration), behind an interface that can take OIDC or JWT later. |
| Approval | Four-eyes by default: the creator of an incident cannot decide it (`allow_self_approval=False`). |
| Identity | `decided_by` always comes from the authenticated principal, never from the body. |
| Concurrency | A durable claim in the registry (`awaiting_approval` to `deciding`), not an in-process lock. Startup recovery still assumes one process. |
| Durability | Every graph run uses `durability="sync"`. |
| Limits | In-memory token buckets, so the server runs **one process**. |

## What exists in 3.1

`app/api/` holds the pieces below. `GET /health` is the one route that
needs no credentials.

| Module | Responsibility |
|---|---|
| `settings.py` | `Settings`: safe defaults, read from `API_*` variables. An unknown `API_*` variable is refused, so a misspelt security setting is never silently ignored. |
| `runner.py` | `BoundedRunner`: bounded workers and bounded admission. |
| `registry.py` | `SqliteIncidentRegistry`: owner, approvers and run state, with compare-and-set transitions. |
| `intake.py` | `accept_job`: admit, then record, then start. |
| `graph_session.py` | One SQLite connection and one freshly built graph per job, and the event-loop guard. |
| `investigators.py` | Validation of the specialist mapping and the default stdio mapping. |
| `errors.py` | One error format that never echoes input. |
| `body_limit.py` | Rejects oversized bodies, declared or streamed. |
| `main.py` | `create_app(settings, investigators, registry, runner, authenticator)`. |
| `auth.py` | `Principal`, the `Authenticator` interface, a fail-closed default and `require_role`. |
| `apikeys.py` | The key file model, strict validation and the fail-closed `ApiKeyAuthenticator`. |
| `keys.py` | The key tool: `generate`, `check`, `hash`. |
| `authz.py` | Per-incident visibility and approver validation. |
| `schemas.py` | Strict request model and the response views. |
| `jobs.py` | The job that runs one incident and follows it in the registry. |
| `decisions.py` | Applies one decision under the claim and settles the registry from the checkpoint. |
| `reconcile.py` | Classifies a checkpoint and settles incidents left `deciding` at restart. |
| `routes_decisions.py` | The decision endpoint. |
| `ratelimit.py` | Token buckets with bounded storage, the three limiters and client address normalisation. |
| `audit.py` | The audit event builder, the sink interface and the fail-open emit. |
| `requestid.py` | The server-made request id. |
| `serve.py` | `python -m app.api.serve` and the uvicorn configuration. |
| `routes_incidents.py` | The four incident endpoints. |

### Bounded admission

`ThreadPoolExecutor(max_workers=n)` bounds how many jobs run at once, but
not how many wait. `BoundedRunner` reserves one of `workers + queue_limit`
slots in `admit()` and raises `RunnerSaturated` at once when none is free.
The API then answers 503 with `Retry-After`. A slot is freed when the job
ends, even if it raises, or when an unused admission is released.

`accept_job` fixes the order: admit, record in the registry, submit. A job
that was refused therefore leaves no registry entry, a duplicate id or a
registry failure gives the slot back, and a failed submit marks the entry
`failed` with the code `not_started`.

### Run states

`queued`, `running`, `awaiting_approval`, `finished`, `failed`,
`interrupted`. Every change is a compare-and-set that applies only if the
incident is still in the expected state, so two workers can never both
move one incident. Moves that do not exist (for example `finished` to
`running`) raise `ValueError`. A restart ends `queued` and `running` runs
(`mark_interrupted`, wired in 3.2); a run waiting for a decision keeps its
pause in the checkpoint and survives. The table has no `CHECK` on the
state, so a state added later needs no migration. Error codes are short
lowercase codes, never exception text.

### Errors

Every error is `{"error": {"code", "message", "details"?}}`. Validation
details are the location and type of each problem only: never the value
sent, never the framework's message (which can quote it), and never a
field name the caller invented (shown as `*`). An unexpected failure is
logged in full on the server and answered with a fixed message. The
interactive docs and the OpenAPI schema are off unless `expose_docs` is
set.

## Incident endpoints (3.2)

| Route | Who | Answers |
|---|---|---|
| `POST /incidents` | `operator` | 202 with `{incident_id, run_state: "queued"}` and a `Location` header |
| `GET /incidents` | any role | the incidents the caller created or may decide, newest first (`limit` 1 to 100) |
| `GET /incidents/{id}` | creator or an approver of it | the incident view |
| `GET /incidents/{id}/audit` | creator or an approver of it | the checkpointed audit trail |

Order of checks on `POST`: authentication (401), role (403), body
validation (422), environment (422), approvers (422), capacity (503). An
incident is stored only after capacity has been reserved.

### Authentication is an interface

`Authenticator` returns a `Principal` (an id and roles from `viewer`,
`operator`, `approver`) or raises 401, and lists the principals who hold
the approver role. The app takes one as an argument, or builds the API-key
authenticator from `api_keys_path`. **With neither, every protected
endpoint answers 401**, so an app that was never configured cannot be
used. Most tests use a header-trusting authenticator that lives in a test
module so the application cannot import it.

### Who sees what

A principal sees an incident only if it created it or is one of its
approvers; a role alone grants nothing. Anyone else gets the same 404 body
as for an id that does not exist, so ids cannot be probed.

### Opening an incident

The body is strict: unknown fields are refused, so a caller cannot choose
the incident id, source or time, which the server sets. Text is bounded
(description 2000 characters), `namespace` follows the DNS label rule,
resource names follow the DNS subdomain rule, `environment` must be in the
`environments` setting, and approvers use a safe character set.

Every approver must hold the approver role. With four-eyes approval
(`allow_self_approval=False`, the default) at least one approver must be
someone other than the creator, or nobody could decide the incident. The
errors never say which id was refused. Duplicate approvers are stored once.

### The run

The job moves the registry `queued`, `running`, then `awaiting_approval` or
`finished`. A specialist failure is contained by the graph, so the run
still ends `finished` and the report carries the outcome
(`investigation_failed`). A crash of the job itself ends `failed` with the
fixed code `run_error`; the exception goes to the log only. A job whose
incident is no longer `queued` (a restart ended it) does nothing. At
startup, queued and running runs are marked `interrupted`; a run waiting
for a decision keeps its pause in the checkpoint.

### What the view shows, and what it leaves out

The incident view combines the registry record with the saved graph state:
routing, findings with their evidence, correlations, the proposed action,
the pending approval request (`attempt`, `attempts_remaining`,
`last_rejection`), the decision, the simulated execution and the report.
It is written out field by field. Call limits, usage records, and the text
of specialist exceptions are left out on purpose, because exception text
can carry paths and hostnames. An incident that has saved nothing yet has
an empty view.

Handlers are plain `def`, so the framework runs them on its own threads
and never on the event loop. Reads open a short-lived checkpoint
connection per request and do not go through the bounded runner.

## Identity: API keys (3.3a)

Callers send `Authorization: Bearer adp_<43 characters>`. The token is 256
bits of randomness, and only its sha256 is stored, in a JSON key file named
by the `api_keys_path` setting. With no path set nobody can authenticate.

```json
{
  "principals": {"alice": {"roles": ["operator"]}, "bob": {"roles": ["approver"]}},
  "keys": [
    {"key_id": "alice-1", "principal": "alice", "sha256": "<64 hex>",
     "expires_at": "2027-03-01T00:00:00Z", "disabled": false}
  ]
}
```

`expires_at` (with a zone) and `disabled` are optional. Roles belong to the
principal, so every key of a principal has the same roles. An empty `keys`
list is valid and revokes everyone. `docs/api_keys.example.json` is a
starting point; real key files are git-ignored (`api_keys.json`).

The file is checked strictly. Unknown fields, repeated fields (JSON would
silently keep the last), unknown roles, duplicate key ids or hashes,
unknown principals and expiries without a zone all make the file invalid.

### Failing closed

- The file is validated completely into a new immutable key set. Only a set
  that passed becomes active, so a partly loaded set is never used.
- If the file is missing, unreadable or invalid, **every request is
  refused with 401**. The last good key set is not kept, so a typo made
  while revoking a key cannot leave that key working.
- The file is re-read at most once a second and parsed again only when its
  content changed. A corrected file restores authentication, and a revoked
  key stops working, with no restart. Expiry is checked against the clock
  on every request.
- The same applies at startup: an unusable file starts the app denied and
  logs an ERROR, so there is one rule instead of two.
- Every refusal is the same 401 (`WWW-Authenticate: Bearer`), whatever the
  reason: no token, wrong scheme, two headers, unknown, disabled, expired
  or a denied state. The reason, as a short code and a position such as
  `keys[2]`, goes to the log once per cause. No token, hash or file
  content is ever logged. `/health` is not affected.
- The presented token is hashed and compared with `hmac.compare_digest`
  against every entry, with no early exit.

### The key tool

```
python -m app.api.keys generate --principal alice --roles operator [--key-id ID] [--expires 2027-03-01]
python -m app.api.keys check api_keys.json
python -m app.api.keys hash            # reads a token from standard input
```

`generate` prints the token once and never stores it, with the entry to add
to `keys` and the entry to add to `principals` if the principal is new. A
date is midnight UTC. **Run `check` before saving an edit**: it validates
the file exactly as the API does, and an invalid file locks everyone out.

### Rotating a key

1. `generate` a second key for the principal and add its entry. Both keys
   work.
2. Switch the client to the new token.
3. Set `"disabled": true` on the old entry (or delete it). The old token
   stops working within a second.

### Approvers

`known_approvers` is the set of principals that hold the approver role and
have at least one active key. Opening an incident accepts only those, so an
approver whose keys are all disabled or expired cannot be assigned.

## The decision endpoint (3.3b)

`POST /incidents/{id}/decision` with `{"approved": bool, "action_id": str, "reason"?: str}`.

Order of checks: authentication (401), the principal's rate limit (429),
visibility (404), the decision rate limit (429), authorization (403), body
(422), capacity (503), claim (409), then the decision runs on a worker. A body that is not parseable JSON at all is refused by the
framework first.

- **Authorization.** The caller must hold the approver role *and* be one of
  the incident's approvers. With four-eyes approval the creator may not
  decide, even if listed. Anyone not involved gets the same 404 as for an
  unknown id.
- **Identity.** `decided_by` is always the authenticated principal. A body
  containing `decided_by`, or any key other than `approved`, `action_id` and
  `reason`, is refused (422) before the graph. Allowed keys pass through with
  whatever type they have, so a badly typed value reaches the graph and is
  recorded there as a rejected attempt.

| Answer | When |
|---|---|
| 200 with the incident view | The decision was valid and the run completed. |
| 422 `decision_rejected` with `{code, attempt, attempts_remaining, run_state}` | The graph rejected the decision and asks again. The attempt that exhausts the limit adds `outcome: approval_attempts_exhausted` and `attempts_remaining: 0`, and the incident is finished. |
| 202 `{incident_id, run_state: "deciding"}` | The decision took longer than `decision_timeout_seconds` (default 30). It carries on in the background; poll the incident. |
| 409 `decision_in_progress` | Another decision is being applied. |
| 409 `not_awaiting_approval` | The incident is not waiting for a decision, or its checkpoint showed it was not. |
| 503 with `Retry-After` | No capacity. Checked before the claim, so the incident keeps waiting. |
| 500 `decision_failed` | An unexpected failure. Depending on checkpoint evidence, the incident returns to `awaiting_approval` for a safe retry or becomes `finished` or `interrupted`. |

### The durable claim

A decision moves the incident `awaiting_approval` to `deciding` with the
registry's compare-and-set. That succeeds for one caller only, across
threads **and processes** sharing the file (measured: 8 processes racing, 8
rounds, one winner each). The claim is taken *before* the checkpoint is
read, and the checkpoint is inspected while the claim is held, so two
callers can never independently act on the same approval state. Earlier
measurements without a claim showed two simultaneous decisions on one
thread both receiving success while one of them vanished.

The job then settles the registry from what the checkpoint says afterwards:

| Result | Registry |
|---|---|
| Invalid decision, attempts left | `deciding` to `awaiting_approval` |
| Valid rejection, or approval with the simulated execution completed | `deciding` to `finished` |
| Attempt limit exhausted | `deciding` to `finished` |
| Checkpoint not waiting when inspected | `deciding` to `finished` or `interrupted`; the graph is not resumed |
| Unexpected failure, checkpoint still waiting with nothing stored for the step | `deciding` to `awaiting_approval`; a fresh decision claim is required to retry |
| Unexpected failure, checkpoint looks untouched but the framework stored the decision or an error | `deciding` to `interrupted` (`resume_pending`) |
| Unexpected failure, run completed anyway | `deciding` to `finished` |
| Unexpected failure, anything else | `deciding` to `interrupted` |

### Synchronous durability

LangGraph saves the next checkpoint in the background by default. In a
crash experiment the process was killed inside the execute step and the
checkpoint still said the approval was pending, which would invite a
replay and a second execution. With `durability="sync"` each step is saved
before the next begins, so the checkpoint says where the run really was:
the approval accepted, the action pending. `invoke_graph` in
`graph_session.py` is the only place the API runs the graph, and a test
fails if any other API module calls `invoke`, `stream` or their async forms.

### A stored decision is not "waiting"

When a decision fails with an exception inside the approval step, the
saved state still looks untouched, but LangGraph keeps the decision it was
given (`__resume__`) and the error (`__error__`) as pending writes for that
step. The next decision for the same step is then answered with the stored
one. Measured: bob's approval failed inside the step, the incident went
back to waiting, carol rejected, and the graph recorded **bob's approval and
executed the action**, answering carol as if her rejection had been applied.

So "waiting and untouched" is judged on the state **and** on the pending
writes. A clean waiting checkpoint holds exactly one write, the approval
request (`__interrupt__`). Anything more, checked both before a decision is
resumed and when an incident is settled after a failure or a restart, means
the incident is `interrupted` with `resume_pending` and goes to a human.
Retrying stays possible when nothing was stored, for example when the
failure came before the graph started. A process killed inside the approval
step stores nothing, so that case settles safely; a test pins the invariant
that no other decision is ever applied in place of the one submitted.

### Reconciling after a restart

At startup, every incident left `deciding` is settled from its checkpoint
before requests are served:

| Checkpoint says | Registry becomes |
|---|---|
| Waiting at the approval step, nothing decided, executed or reported, and nothing stored for the step except the approval request | `awaiting_approval` (the decision was not applied; submit it again) |
| Waiting, but the framework holds a stored decision or error for the step | `interrupted` (`resume_pending`) |
| Completed and reported | `finished` |
| Approval accepted and execution pending or in progress | `interrupted` (`decision_in_flight`) |
| Missing, unreadable, or inconsistent | `interrupted` (`checkpoint_missing`, `checkpoint_unreadable`, `checkpoint_inconsistent`) |

Missing evidence is never read as permission, and nothing is ever
continued automatically: a stale approval must not run unattended after a
restart. Reconciliation runs on a worker thread because the graph must not
run on the event loop, and it assumes a single process.

### The crash regression test

`test_api_crash_recovery.py` runs the production decision code in a child
process that is killed (`os._exit`) inside the execute step. It then checks
that the checkpoint records the accepted approval and the pending action,
that a restart hands the incident to a human, that replaying the approval
through the API answers 409 and executes nothing, and that even a registry
forced back to `awaiting_approval` cannot replay it, because the checkpoint
is checked under the claim. It fails if durability is not synchronous.

## Rate limiting and the audit log (3.4)

### Three limiters

| Limiter | Keyed by | Default | Charged when |
|---|---|---|---|
| Failed authentication | client address | 10 a minute | a request fails authentication |
| Principal | authenticated principal | 120 a minute | every authenticated request |
| Decision | principal and incident | 10 a minute | every decision request for a visible incident |

Each is a token bucket as large as its per-minute figure that refills
continuously. A refusal is `429` with `Retry-After` (whole seconds, at
least 1), a fixed body and no other headers. No limit can be switched off:
each setting is at least 1.

| Request | Answer |
|---|---|
| Failed authentication, budget available | 401 |
| Failed authentication, budget exhausted | 429 |
| Valid authentication, address budget exhausted | proceeds: valid logins are never charged to, or refused because of, an address |
| Valid authentication, principal budget exhausted | 429 |

A shared address (a corporate network, NAT, a proxy that hides clients)
therefore cannot lock legitimate users out; at worst their mistyped
attempts are refused sooner. Guessing a 256-bit token is infeasible either
way, so this limiter exists to stop floods and credential stuffing.

The decision bucket is checked after visibility, so unknown or invisible
incident ids never create a bucket, and before authorization, so a caller
who may not decide cannot hammer the endpoint. `/health` is not limited.

### Storage is bounded

Each limiter owns its table, so a flood of one kind of key cannot push out
another's. Full buckets are swept at most once a minute, which loses
nothing because a full bucket equals a missing one. A hard cap evicts the
least recently used bucket (10,000 clients; 10,000 keys for each of the
other two). Failed authentication is keyed by an address the caller
controls, which is where the cap matters.

### Who is the client?

The app does not parse `X-Forwarded-For`. It reads `request.client.host`,
validates it with `ipaddress`, treats IPv4-mapped IPv6 as IPv4, groups other
IPv6 by /64 (one subscriber holds a whole /64) and puts anything that is not
an address in one shared `unknown` bucket. Trust in forwarded headers is
uvicorn's, and was measured:

| Situation | Address the app sees |
|---|---|
| No proxy trusted, a direct caller spoofs the header | The caller's real address |
| One trusted proxy that appended the real client | The real client |
| One trusted proxy, caller pre-filled the header | The real client (uvicorn takes the rightmost untrusted entry) |
| Trust everything (`*`) | Whatever the caller wrote |
| Trusted proxy sending a malformed header | The malformed string, hence the validation above |

uvicorn's own default is to trust `127.0.0.1`, which is why
`build_server_config` always sets `proxy_headers` explicitly, and why `*` is
refused in settings and by the server.

### The audit log

One JSON line per event, to the logger `app.api.audit`. It records what
happens at the API boundary; the checkpointed audit log stays the authority
for what happened to an incident.

| Event | When |
|---|---|
| `authentication_failed` | a request failed authentication within the address budget |
| `rate_limited` | a limiter refused a request; `bucket` is `auth_failures`, `principal` or `decision` |
| `request_rejected` | any other refusal, with `status`, `code` and a fixed `reason` where there is one (`role_required`, `not_approver`, `creator_excluded`, `not_visible_or_missing`, `validation`, `body_limit`, `no_capacity`) |
| `request_failed` | an unexpected error (500); the exception text is never recorded |
| `incident_created` | an incident was opened |
| `decision_outcome` | a decision was answered: `applied`, `rejected`, `exhausted`, `stale`, `failed` or `timeout` |

Every event carries a timestamp, a request id, the client key, the
principal (or null), the method and the route.

- **Nothing secret can get in.** Field names come from a closed list, values
  are short scalars, and the route is the route *template*
  (`/incidents/{incident_id}/decision`), or `<unrouted>`, never the URL or
  its query. No body, header, token, key material or exception text is
  recorded, and the JSON is ASCII, so no value can forge a line.
- **Each rejection is recorded once.** A rejection that a specific event
  already recorded is marked, and the global error handler skips it.
- **The request id is made by the server**, returned as `X-Request-ID` on
  every response, including 413 and 500, and never taken from the caller.
- **A failing sink never fails a request.** It is logged as an ERROR and the
  request carries on. Decisions are safe because of the claim and the
  checkpoint, not because of this log.

## Running it

```
python -m app.api.serve
```

reads `API_*` variables (`API_HOST`, `API_PORT`, `API_API_KEYS_PATH`,
`API_FORWARDED_ALLOW_IPS`, and the rest of the settings) and refuses unknown
ones. The equivalent is
`uvicorn app.api.main:create_app_from_env --factory --proxy-headers --forwarded-allow-ips <proxy>`.

- **One process.** Rate-limit state is in memory, so every extra worker would
  have independent buckets and multiply each configured limit. `serve` takes
  no workers option.
- **Behind a proxy**, name it in `API_FORWARDED_ALLOW_IPS` (addresses or
  networks, comma separated). Leave it empty when clients connect directly.
  Never `*`.
- Multi-process or multi-host deployment needs a shared limiter (Redis or the
  gateway), which is outside this milestone.

## Event-loop guard

The graph is synchronous and its investigators call `asyncio.run`, which
fails on a thread with a running event loop. The investigate node contains
that as a failed finding, so a graph run inline in an async handler would
quietly end as `investigation_failed`. `graph_session` therefore refuses
to start on an event-loop thread, and handlers hand jobs to the runner.

## Are the shared investigators thread-safe?

The mapping is built once at startup and shared by every worker thread.
This was checked, not assumed.

- **Static.** The Kubernetes, Observability and Security investigators
  close over only a tools provider or session factory. Each investigation
  opens its own MCP session, which for the stdio provider is a subprocess
  of its own. The modules on the path keep only read-only constants. The
  usage collector is a `ContextVar`, so it is per thread.
- **Fakes.** Sixteen incidents run in parallel on one database through one
  shared investigator, each finding names only its own incident and
  usage records stay with their incident
  (`test_api_graph_session.py`).
- **Real subprocesses.** Three shared investigators called from six
  threads, and three concurrent graph jobs, give findings identical to
  the same work done one at a time
  (`test_api_investigators_stdio.py`).
- **Not covered.** The default mapping passes no embedding model. A shared
  model object would be shared across threads and sentence-transformers
  does not promise thread-safe inference, so adding one needs a lock or
  one model per thread, decided and tested then.

## Measurements behind the design

| Question | Result |
|---|---|
| Graph on the event-loop thread | Every investigation becomes a failed finding. |
| `ainvoke` with `SqliteSaver` | `NotImplementedError`; it needs `AsyncSqliteSaver`. |
| 16 parallel runs, one SQLite file, one connection each | No errors. |
| Two simultaneous decisions on one thread | No error, but one decision is silently lost and both callers see success, so a per-incident lock is required (3.3). |

## Operating notes

- Run one process. The decision claim is durable and atomic in the registry,
  but the rate limiters keep their state in memory, so several worker
  processes would each have their own budgets; multi-process operation
  arrives with the PostgreSQL milestone.
- SQLite runs in WAL mode, which adds `-wal` and `-shm` files next to the
  database. All three patterns are git-ignored.
- Dependencies added: `fastapi`, with `starlette` and `uvicorn` pinned
  because the code now imports them directly. The TestClient uses the
  `httpx2` package already in `requirements.txt`.

## Tests

| Module | Covers |
|---|---|
| `test_api_settings` | Defaults, environment loading, unknown and invalid values |
| `test_api_runner` | Bounded admission, racing admissions, slot release, shutdown |
| `test_api_registry` | Create, compare-and-set, restart handling, races, injection |
| `test_api_intake` | Admit-record-submit order and every failure path |
| `test_api_graph_session` | Event-loop guard, connections, parallel jobs, usage isolation |
| `test_api_investigators` | Mapping validation, default mapping, no embedding model |
| `test_api_investigators_stdio` | Shared investigators against real subprocesses |
| `test_api_app` | Error format, no echo, body limit, 503, docs off, wiring, startup recovery |
| `test_api_auth` | Principal, fail-closed default, order of 401, 403 and 422 |
| `test_api_authz` | Involvement, indistinguishable 404, approver rules and four-eyes |
| `test_api_schemas` | Request rules, views from real saved state, snapshot helpers |
| `test_api_jobs` | Run states, crash handling, no double run |
| `test_api_incidents` | The endpoints end to end, visibility, listing, audit, capacity |
| `test_api_apikeys` | File validation, authentication, reload, failing closed, logging |
| `test_api_keys_cli` | The key tool and the committed example |
| `test_api_identity` | API keys through the real app: roles, revocation, rotation, lockout |
| `test_api_decide` | The decision endpoint end to end: authorization, every answer, concurrency |
| `test_api_decisions` | The decision job: outcomes, stale checkpoints, failures, no replay |
| `test_api_reconcile` | Checkpoint classification and restart reconciliation |
| `test_api_durability` | Synchronous durability and the single entry point for running the graph |
| `test_api_crash_recovery` | A killed process, a restart and a replay |
| `test_api_ratelimit` | Bucket arithmetic, storage bounds and cleanup, contention, client address normalisation |
| `test_api_ratelimit_http` | The limiters through the app: the behaviour table, order of checks, storage |
| `test_api_audit` | Request ids, event shape, single recording, no secrets, fail-open sink |
| `test_api_serve` | Server configuration and a real uvicorn server for proxy trust |
| `test_api_safety_eval` | The API safety evaluation: each invariant on good and bad observations, the harness, every scenario, the report |
| `test_api_safety_faults` | The fault catalogue and its pins, detection of every fault, the process-kill fault, the report states |
| `test_api_safety_docs` | `docs/api-safety-eval.md` matches `--list` |
| `test_pytest_markers` | The `slow` marker deselects nothing: fast plus slow is exactly the whole suite (see `docs/testing.md`) |
| `test_api_audit_support`, `test_api_support` | Shared helpers (test only, no tests of their own) |
