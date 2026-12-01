# API layer (Phase 2, milestone 3)

The HTTP API wraps the Supervisor graph. This page describes what exists
after sub-milestones 3.1 (the foundation) and 3.2 (the incident endpoints).
Later sub-milestones add API-key authentication and the decision endpoint
(3.3), rate limiting and the API audit sink (3.4) and an API safety
evaluation (3.5).

## Design decisions

| Decision | Choice |
|---|---|
| Execution | The synchronous graph runs on a bounded pool of worker threads. No `ainvoke`. |
| Starting an incident | `POST /incidents` answers 202 with a server-generated id; clients poll. |
| Registry | An API-owned SQLite table behind an `IncidentRegistry` interface. Graph state is unchanged. |
| Authentication | Static bearer API keys (hashed in configuration), behind an interface that can take OIDC or JWT later. |
| Approval | Four-eyes by default: the creator of an incident cannot decide it (`allow_self_approval=False`). |
| Identity | `decided_by` always comes from the authenticated principal, never from the body. |
| Concurrency | One in-process lock per incident; the API runs as a single process until the PostgreSQL milestone. |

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
| `authz.py` | Per-incident visibility and approver validation. |
| `schemas.py` | Strict request model and the response views. |
| `jobs.py` | The job that runs one incident and follows it in the registry. |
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

### Authentication is an interface in 3.2

`Authenticator` returns a `Principal` (an id and roles from `viewer`,
`operator`, `approver`) or raises 401, and lists the principals who hold
the approver role. The app takes one as an argument. **Without one, every
protected endpoint answers 401**, so an app that was never configured
cannot be used. The static API-key implementation arrives in 3.3. The
tests use a header-trusting authenticator that lives in a test module so
the application cannot import it.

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

- Run one process. The per-incident lock is in-process, so several worker
  processes would not exclude each other; multi-process safety arrives with
  the PostgreSQL milestone.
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
| `test_api_support` | Shared helpers (test only, no tests of its own) |
