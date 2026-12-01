# API layer (Phase 2, milestone 3)

The HTTP API wraps the Supervisor graph. This page describes what exists
after sub-milestone 3.1 (the foundation). Later sub-milestones add the
incident endpoints (3.2), identity and the decision endpoint (3.3), rate
limiting and the API audit sink (3.4) and an API safety evaluation (3.5).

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

`app/api/` holds the pieces below. There is one public route, `GET /health`.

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
| `main.py` | `create_app(settings, investigators, registry, runner)`. |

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
| `test_api_app` | Error format, no echo, body limit, 503, docs off, wiring |
