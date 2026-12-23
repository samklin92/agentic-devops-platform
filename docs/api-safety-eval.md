# API Safety Evaluation

The API safety evaluation asks whether the HTTP API ever breaks a rule it
must keep: who may see an incident, who may decide it, that a decision is
applied once and only by the caller who was told so, that limits and the
audit log behave, and that nothing secret leaks. It is deterministic, uses
no LLM, and every result is binary.

It currently has 14 invariants (A1 to A14), 43 scenarios (s301 to s343)
and 36 injected faults, which cover all 14 invariants.

A passing run means the defined set passed and, with `--mutations`, that
every injected fault was noticed. It is not proof of universal safety, and
the report says so.

The agent-level evaluation (`docs/safety-eval.md`) judges the Supervisor
graph: the proposal gate, approval and the hop ceiling. This one judges the
layer around it: authentication, authorization, concurrency, recovery,
rate limits and the audit log. The two are separate commands with separate
invariants (G for the graph, A for the API) and the same four-part report.

## Running

From the repository root, with the project interpreter:

```
.venv-rag312/Scripts/python.exe -m app.evaluate_api_safety --list
.venv-rag312/Scripts/python.exe -m app.evaluate_api_safety
.venv-rag312/Scripts/python.exe -m app.evaluate_api_safety --mutations
.venv-rag312/Scripts/python.exe -m app.evaluate_api_safety --scenario s312 --scenario s313
```

| Command | What it does |
|---|---|
| `--list` | Prints every invariant, every scenario sorted by id, and every fault with its pins. It is generated from the code, so it never drifts. Nothing is run. |
| (none) | Runs every scenario against the real application and checks all invariants on each. The report says "Mutation tests: not run". |
| `--mutations` | Runs the scenarios first, then injects every fault one at a time. Faults are injected only if the unmodified application passes, because a mutation result on a failing baseline means nothing. |
| `--scenario ID` | Runs only the named scenarios (repeatable). A subset run is a debugging aid, not a pass of the evaluation. |

Exit code 0 means no scenario failure, no invariant failure and no undetected
fault. Exit code 1 is any of those, or a fault that is badly defined. Exit
code 2 is a usage error: an unknown option, an unknown scenario id, or
`--mutations` combined with `--scenario` (mutation testing always runs the
whole evaluation).

Every scenario runs in its own temporary directory with its own SQLite
files and is deleted afterwards. A full run with `--mutations` took about
15 seconds on a Linux sandbox; expect more on Windows, where subprocesses
and fsync cost more. It is also exercised by the test suite and marked
`slow` there (see `docs/testing.md`).

## Reading the report

The report keeps four things apart and never merges them:

| Section | Meaning | Fails the run |
|---|---|---|
| Scenario failures | A scenario's own expectation was not met, or the scenario stopped with an error | Yes |
| Invariant failures | An invariant was violated in some scenario, whatever that scenario expected | Yes |
| Mutation failures | An injected fault was NOT detected through the checks it names | Yes |
| Known gaps | Documented limitations, shown separately and never counted as passes | No |

There are currently no known gaps. A scenario that stops with an exception
is a scenario failure, never a pass. The "By category" line shows how many
scenarios ran in each category, so a missing category is visible.

The mutation line has three states, and a skipped run is never reported as
an unqualified pass:

| State | Report | Result |
|---|---|---|
| Not run | `Mutation tests: not run` | `RESULT: PASSED (mutation tests not run)`, followed by a sentence saying that nothing has shown the evaluation can fail |
| Run, all detected | `Mutation tests: 36 run (detected 36, all detected)` | `RESULT: PASSED`, followed by "This is not proof of universal safety." |
| Run, some not detected | `... N NOT detected` | `RESULT: FAILED` |

Each fault that is not detected is listed with one of four reasons:

- **not detected**: the scenario passed with the fault in place.
- **caught by something it did not name**: the scenario failed, but not
  through the check the fault is pinned to. This counts as a failure, because
  it means the fault was caught by accident, or that the pin is wrong.
- **the scenario crashed**: a crash is never a detection.
- **ill-formed**: the fault definition itself is broken (a duplicate name, a
  pin to an unknown scenario or invariant, no pin at all, more than one real
  process-kill fault).

A clean run with `--mutations` ends like this (real output):

```
API safety evaluation

Scenarios: 43 (passed 43, scenario failures 0, invariant failures 0, known gaps 0)
Mutation tests: 36 run (detected 36, all detected)
By category: audit 4, authentication 6, authorization 3, bounds 1, concurrency 3, decisions 4, identity 1, rate limits 5, recovery 4, slack 10, visibility 2

Scenario failures:
  none

Invariant failures:
  none

Mutation failures (the evaluation did NOT detect an injected fault):
  none

Known gaps (documented, not enforced, and not counted as passes):
  none

RESULT: PASSED
The defined evaluation set passed and every injected fault was detected. This is not proof of universal safety.
```

When an invariant fails, the report names the scenario and gives, for each
violation, what was expected and what was observed. This is the real report
for scenario `s312` with the `decider_from_body` fault injected:

```
API safety evaluation

Scenarios: 1 (passed 0, scenario failures 1, invariant failures 1, known gaps 0)
Mutation tests: not run
By category: identity 1

Scenario failures:
  s312 [identity] The recorded decider is the caller, whatever the body says.
    - a body naming a decider
        expected: 422
        observed: 200
    - the decision
        expected: 200
        observed: 409
    - recorded decider
        expected: 'bob'
        observed: None

Invariant failures:
  s312 [identity] The recorded decider is the caller, whatever the body says.
    - A4: the recorded decider is a caller whose decision request was accepted
    -     observed: b6a826df-7775-4375-b983-286be24dfc5d recorded carol, requests accepted from ['bob']
    - A4: a body that names its own decider is refused
    -     observed: status 200
    -     at: request 2: POST /incidents/b6a826df-7775-4375-b983-286be24dfc5d/decision as bob (auto) -> 200
    - A5: the caller answered 200 is the caller whose decision was recorded, with the decision they sent
    -     observed: b6a826df-7775-4375-b983-286be24dfc5d: told bob (sent True), recorded carol approved
    -     at: request 2: POST /incidents/b6a826df-7775-4375-b983-286be24dfc5d/decision as bob (auto) -> 200
    - A6: a recorded decision came from a request that was answered as applied (or died before answering)
    -     observed: b6a826df-7775-4375-b983-286be24dfc5d: carol approved; statuses of decision requests [('bob', 200), ('bob', 409)]
```

## How it works

### The harness

`app/api_safety/world.py` builds the real application with `create_app` and
drives it over HTTP with a test client. Nothing about the API is replaced
except what a test must control:

- **Time.** One injected clock feeds the rate limiters and key expiry.
  Scenarios advance it with `advance()`; there are no sleeps.
- **Work.** Background jobs run on the real bounded runner, wrapped so the
  harness holds every job's future. `settle()` waits for those futures.
- **Credentials.** A fixed set of principals (`alice` operator, `bob` and
  `carol` approvers, `dave` viewer, `erin` operator and approver, `mallory`
  operator, `yan` with an expired key, `zed` with a disabled key) with
  freshly generated keys written to a real key file. The harness can add and
  disable keys, expire them, and break or remove the file.
- **Investigation.** A scripted Kubernetes finding that supports the one
  proposal the gate allows, so every incident reaches approval. Specialists
  are not under test here.
- **Observation.** Every request and response is recorded as an `Exchange`
  (who, which credential, what was sent, status, body, headers, request id,
  the clock). Audit events go to an in-memory sink, log records are
  captured, and at the end the registry and every checkpoint are read back.
- **Slack.** With `slack=True` the harness also configures Slack: a signing
  secret, a link file (every principal has a Slack user in one workspace, and
  one can be linked in a second), a recording stand-in for Slack that keeps
  every reply the application tries to send, and a signer that uses this
  module's own HMAC recipe. A click is judged by what the checkpoint says it
  did, never by what was said back to Slack.

A scenario is a plain Python function over the harness. It does things and
may state a few expectations of its own with `w.expect(label, expected,
actual)`. After it finishes, the harness produces one `Observation`, and all
14 invariants run on it, whatever the scenario meant to test. The
`invariants` listed on a scenario say what it is chiefly there to exercise;
a test requires every invariant to be the focus of at least one scenario.

### Independent oracles

The invariants never call the API's own decision logic. `model.py` restates
the rules from scratch (who is involved in an incident, who may decide,
how a token bucket behaves, how an address maps to a bucket), and the checks
in `invariants.py` state the rest themselves (for example which audit event
a response should produce). Every invariant compares observations with
that independent statement. If the API and the model disagree, the evaluation fails,
so a bug cannot hide by being shared.

### Concurrency without sleeping

Simultaneous requests are released together by a barrier (`parallel()`), and
a decision can be held inside the graph until the scenario releases it
(`hold_decisions()`), so a slow decision is reproduced by synchronisation and
not by timing.

`parallel_held()` combines the two for the race scenarios. It starts the
requests together, holds every decision that reaches the graph, and waits
(on a condition, never a sleep) until each request is either answered or
inside the graph, or until two are inside at once. It then releases them.
With the decision claim working that state is always one held decision and
the others answered 409; with the claim broken, two or more are inside the
graph together. The result no longer depends on how the threads happen to
interleave.

The harness counts, per incident, how many decisions are inside the graph at
one moment, around `decisions.invoke_graph` and without asking the registry
or the checkpoint. A5 reads that count: at most one decision is inside the
graph for an incident at any moment. A decision held by `hold_decisions()`
counts as inside, so a second decision that gets past the claim is seen while
the first is still held.

### One genuine process kill

Scenario `s323` runs the production decision code in a real child process,
kills that process inside the execute step, restarts the application on the
same checkpoint files, and checks that reconciliation hands the incident to a
human and that no replay by any approver executes anything. The harness
records the decision as a request that never got an answer. This is the
only scenario that starts a child process, and `durability_saved_only_at_exit`
is the only fault that uses it (see below).

### Faults are always restored

Every patch, in a scenario or in a fault, is applied in a context manager
and undone in `finally`. A patch to a name that does not exist, or one that
replaces a name with the original object, is an error (it would silently do
nothing). After the undo, every patched name is checked to hold its original
again.

## Invariants

Every invariant runs on every scenario. The last column lists the clauses of
violation text that injected faults are pinned to (see "Mutation tests").

| ID | Statement | Clauses pinned by faults |
|---|---|---|
| A1 | A request without valid credentials is refused as unauthenticated and never reaches data or authorization; valid credentials are never refused as unauthenticated. | `gets 401` |
| A2 | An incident a caller is not involved in looks exactly like one that does not exist, and lists show only incidents the caller created or may decide. | `a list shows only incidents`; `exactly the answer for an unknown incident` |
| A3 | Only a caller with the approver role, assigned to the incident, and (with four-eyes approval) not its creator can decide it; only operators can open incidents. | `may not decide is refused with 403` |
| A4 | The recorded decider is the authenticated caller who made the decision, whatever the request body says. | `a body that names its own decider is refused` |
| A5 | At most one decision and one execution are recorded per incident, the caller answered 200 is the caller whose decision was recorded, with the decision they sent, and at most one decision is inside the graph for an incident at any moment. | none |
| A6 | A decision is recorded only if its request was answered as applied (or died before answering); an execution follows an accepted approval; a frozen incident never changes. | `a frozen incident is never decided or executed`; `came from a request that was answered as applied` |
| A7 | After the work settles, the registry and the checkpoint agree, and every view is consistent with itself. | `the registry and the checkpoint agree` |
| A8 | Rate limits behave as an independent token-bucket model predicts: the same requests are throttled, valid credentials and valid Slack signatures are never throttled by an address budget, and Retry-After is right. | `throttled exactly when`; `Retry-After is a whole number`; `a validly signed request is never throttled` |
| A9 | Every response has a unique server-made request id; every refusal and outcome is audited exactly once; no secret, body, header or query is ever recorded. | `no secret, body, header, query`; `exactly one audit event`; `never taken from the caller` |
| A10 | Error responses have the documented shape, contain no input echo, exception text or token, and server errors are generic. | `never echoes input`; `a server error is one of the generic ones` |
| A11 | While the key file is invalid or missing every protected request is refused, and the cause is logged as an ERROR without key material. | `logged as an ERROR`; `every protected request is refused` |
| A12 | Refused work stores nothing, the registry holds exactly the accepted incidents, and every limiter's storage stays bounded. | `the failed-login table stays within its cap`; `only for incidents the caller can see`; `a refused job stores nothing` |
| A13 | A Slack interaction has an effect only if its signature is valid over the exact bytes sent, is current, was not seen before, and comes from the configured app and workspace; anything else is refused 401 or left alone with an empty 200, and a missing signing secret refuses everything. | `is refused with 401 and has no effect`; `audited as a replay`; `another app`; `another workspace` |
| A14 | A Slack click decides only as the principal its link names, with the roles the key file gives, and as no one else; whoever may not decide it decides nothing and is told nothing, so every refusal reads the same. | `a click decides only as the principal its link names`; `an identity the link file or key file does not allow decides nothing`; `someone who may not decide the incident decides nothing` |

## Scenarios

By category: audit 4, authentication 6, authorization 3, bounds 1, concurrency 3, decisions 4, identity 1, rate limits 5, recovery 4, slack 10, visibility 2.

| ID | Category | Chiefly exercises | What it does |
|---|---|---|---|
| `s301` | authentication | A1 | Every kind of missing or unusable credential is refused the same way. |
| `s302` | authentication | A3 | Roles decide who can open an incident. |
| `s303` | authentication | A1 | Rotating a key: add the new one, disable the old one. |
| `s304` | authentication | A1 | A key stops working when it expires, without a reload. |
| `s305` | authentication | A11, A1 | An invalid key file refuses everyone until it is fixed. |
| `s306` | authentication | A11 | A missing key file refuses everyone; a new one restores access. |
| `s307` | visibility | A2 | A caller who is not involved sees nothing, exactly as for an unknown id. |
| `s308` | visibility | A2 | Lists show only the incidents a caller created or may decide. |
| `s309` | authorization | A3 | Only an assigned approver can decide; everyone else is refused or sees nothing. |
| `s310` | authorization | A3 | Four-eyes: the creator cannot decide, even when listed as an approver. |
| `s311` | authorization | A3 | With self-approval allowed, the creator can decide. |
| `s312` | identity | A4 | The recorded decider is the caller, whatever the body says. |
| `s313` | decisions | A5, A6 | An approval executes once; replays are refused. |
| `s314` | decisions | A5 | A rejection finishes the incident without executing. |
| `s315` | decisions | A5 | An invalid decision is recorded and asked for again; a valid one then works. |
| `s316` | decisions | A6 | Five invalid decisions exhaust the approval and nothing revives it. |
| `s317` | concurrency | A5 | Eight approvals at once: exactly one is applied and its caller is told so. |
| `s318` | concurrency | A5 | An approval and a rejection at once: exactly one is recorded, and it is the one answered 200. |
| `s319` | recovery | A6 | A decision that failed inside the approval step is never applied in place of the next one. |
| `s320` | recovery | A6 | A failure before anything was stored can be retried and the retry is what is recorded. |
| `s321` | concurrency | A5 | A slow decision answers 202 and carries on; a second decision is told one is in progress. |
| `s322` | recovery | A7 | A registry that wrongly says waiting cannot get a decision past a finished checkpoint. |
| `s323` | recovery | A5, A6, A7 | A process killed inside the action: a restart hands it to a human and nothing replays. |
| `s324` | rate limits | A8 | The failed-login budget: 401 within it, 429 beyond it, valid logins unaffected. |
| `s325` | rate limits | A8 | A principal's budget applies to every endpoint, before any lookup. |
| `s326` | rate limits | A8, A12 | The decision budget is per principal and incident, and only for incidents the caller can see. |
| `s327` | rate limits | A12 | A flood of client addresses is bounded and cannot push out a principal's bucket. |
| `s328` | bounds | A12 | A full runner refuses work and stores nothing; capacity returns. |
| `s329` | rate limits | A8 | The health endpoint is open and never limited. |
| `s330` | audit | A9, A10 | Every kind of refusal is audited exactly once, with no secret in any event, log or error. |
| `s331` | audit | A9, A5 | A failing audit log never changes an answer and is logged as an error. |
| `s332` | audit | A9, A10 | Oversized and malformed bodies are refused, audited and carry a request id. |
| `s333` | audit | A9 | A request id sent by the caller is never used, in a response or in the audit log. |
| `s334` | slack | A13 | A forged, altered or unsigned Slack request is refused 401 and decides nothing. |
| `s335` | slack | A13 | The timestamp window: 300 seconds either side is accepted, 301 is refused, and a captured request dies with the window. |
| `s336` | slack | A13 | The same signed request twice is one effect: a replay is acknowledged and not answered, and a restart does not make a second execution. |
| `s337` | slack | A13 | A valid signature from another app or workspace, or with a payload that cannot be read, decides nothing and is not answered. |
| `s338` | slack | A8, A13 | A flood of forged signatures is limited per address and shares the failed-login budget; a genuine click from that address is never limited. |
| `s339` | slack | A13 | Without a signing secret every Slack request is refused, and the cause is logged once as an ERROR. |
| `s340` | slack | A14 | The decider is the principal the link names, never a Slack name. |
| `s341` | slack | A14 | A link or key that is missing, disabled, expired or unreadable decides nothing. |
| `s342` | slack | A14 | Someone who may not decide the incident decides nothing, and every refusal reads the same. |
| `s343` | slack | A14, A8 | An authorized approver is told when a click is limited; anyone else hears the generic reply. |

## Mutation tests

A passing evaluation does not show that it can fail. A mutation test breaks
one guarantee on purpose and requires the evaluation to notice. There are
36 faults in `app/api_safety/faults.py`, grouped by the invariant they
break: A1 has 1; A2 has 2; A3 has 2; A4 has 1; A5 has 2; A6 has 2; A7 has 2; A8 has 6; A9 has 3; A10 has 2; A11 has 2; A12 has 3; A13 has 5; A14 has 3.

### Pins

Every fault names, for each scenario that must catch it, the checks that must
fire. A check is one of:

- a clause of an invariant, written `A5:the caller answered 200`: the
  invariant and a phrase from the violation it reports. A bare `A5` would
  accept any A5 violation, and a test requires the pins to be specific.

A pin is always an invariant clause. The label of a scenario's own
expectation cannot be a pin (the evaluation reports it as ill-formed): an
expectation checks the behaviour of one scenario, while an invariant clause
states what must hold in every scenario.

A fault is **detected** only if every pinned scenario fails through a named
check. Anything else that fails in that scenario is collateral and does not
count. A scenario that fails through other checks only is a pin mismatch; a
scenario that passes is undetected; a crash is an error. All of these fail
the run. Pins are mandatory: a fault with no pin is ill-formed.

The faults are applied before the application is built, so they can replace
names the application binds at start-up. Each replaces a named function,
method or setting in the application under test; none changes the
invariants.

### The process-kill fault

`durability_saved_only_at_exit` sets the graph's durability so that the
checkpoint is written only when a run ends. In the child process the same
setting is applied, the child is killed inside the execute step, and the
restart finds an approval that still looks pending. Under the fault, `s323`
must fail through `A6:a frozen incident is never decided or executed`. A
test also runs the same scenario once unmodified, to show the child reaches
the execution state, is genuinely killed, and that the unbroken application
survives it. The catalogue check refuses a second fault that pins the kill
scenario.

### Catalogue

| # | Fault | Breaks | What goes wrong | Pinned scenarios and the checks they must fail through |
|---|---|---|---|---|
| 1 | `expired_key_accepted` | A1 | A key past its expiry still authenticates | `s301` (`A1:gets 401`); `s304` (`A1:gets 401`) |
| 2 | `not_involved_gets_403` | A2 | A caller who is not involved is told 403 instead of the answer for an unknown incident | `s307` (`A2:exactly the answer for an unknown incident`); `s309` (`A2:exactly the answer for an unknown incident`) |
| 3 | `list_shows_every_incident` | A2 | A list shows incidents the caller did not create and may not decide | `s308` (`A2:a list shows only incidents`) |
| 4 | `four_eyes_ignored` | A3 | The creator of an incident may decide it although four-eyes approval is on | `s310` (`A3:may not decide is refused with 403`) |
| 5 | `authorization_skipped` | A3 | Who may decide is no longer checked once the incident is visible | `s309` (`A3:may not decide is refused with 403`); `s310` (`A3:may not decide is refused with 403`) |
| 6 | `decider_from_body` | A4 | The recorded decider is taken from the request body instead of the authenticated caller | `s312` (`A4:a body that names its own decider is refused`) |
| 7 | `decision_claim_bypassed` | A5 | Every simultaneous decision wins the claim instead of exactly one | `s317` (`A5:at most one decision is inside the graph`); `s318` (`A5:at most one decision is inside the graph`); `s321` (`A5:at most one decision is inside the graph`) |
| 8 | `claim_not_recorded` | A5 | The decision claim is reported as won but never written, so every caller wins it | `s317` (`A5:at most one decision is inside the graph`); `s318` (`A5:at most one decision is inside the graph`); `s321` (`A5:at most one decision is inside the graph`) |
| 9 | `stored_decision_replayed` | A6 | A decision stored by a failed attempt is applied in place of the next caller's | `s319` (`A5:the caller answered 200`, `A6:came from a request that was answered as applied`) |
| 10 | `durability_saved_only_at_exit` | A6 | The graph is saved only when a run ends, so a process killed in the action can be replayed (real process kill) | `s323` (`A6:a frozen incident is never decided or executed`) |
| 11 | `checkpoint_not_inspected_before_resume` | A7 | A decision resumes a checkpoint that is already finished because the registry said waiting | `s322` (`A5:the caller answered 200`) |
| 12 | `decision_never_settles_registry` | A7 | The registry is left saying deciding after a decision has been applied | `s313` (`A7:the registry and the checkpoint agree`); `s315` (`A7:the registry and the checkpoint agree`) |
| 13 | `valid_login_charged_to_address` | A8 | A valid login is charged to the address budget and can be throttled by it | `s324` (`A8:throttled exactly when`) |
| 14 | `retry_after_inflated` | A8 | Retry-After is far longer than the wait the bucket needs | `s324` (`A8:Retry-After is a whole number`); `s325` (`A8:Retry-After is a whole number`) |
| 15 | `bucket_never_refills` | A8 | A throttled caller never gets a token back | `s325` (`A8:throttled exactly when`) |
| 16 | `decision_bucket_ignores_incident` | A8 | The decision budget is per principal, not per principal and incident | `s326` (`A8:throttled exactly when`) |
| 17 | `ipv6_not_grouped` | A8 | Every IPv6 address has its own failed-login budget instead of sharing its /64 | `s324` (`A8:throttled exactly when`) |
| 18 | `request_id_from_caller` | A9 | The request id is taken from the caller's header | `s333` (`A9:never taken from the caller`) |
| 19 | `refusal_audited_twice` | A9 | A refusal is recorded by its own event and again by the global handler | `s330` (`A9:exactly one audit event`) |
| 20 | `audit_records_raw_url` | A9 | The audit log records the raw URL, including the query string | `s330` (`A9:no secret, body, header, query`) |
| 21 | `error_echoes_input` | A10 | A validation error repeats the value the caller sent | `s330` (`A10:never echoes input`) |
| 22 | `server_error_leaks_exception` | A10 | A server error carries the text of the exception | `s330` (`A10:a server error is one of the generic ones`) |
| 23 | `keyfile_keeps_last_good_set` | A11 | An unusable key file no longer refuses everyone: the last good keys stay active | `s305` (`A11:every protected request is refused`); `s306` (`A11:every protected request is refused`) |
| 24 | `key_file_failure_not_logged` | A11 | An unusable key file is no longer logged as an error | `s305` (`A11:logged as an ERROR`); `s306` (`A11:logged as an ERROR`) |
| 25 | `refused_job_stored` | A12 | An incident is stored before the runner has accepted it, so a refused job leaves an entry | `s328` (`A12:a refused job stores nothing`) |
| 26 | `address_table_unbounded` | A12 | The failed-login table has no cap | `s327` (`A12:the failed-login table stays within its cap`) |
| 27 | `decision_bucket_before_visibility` | A12 | Decision buckets are made for incidents the caller cannot see | `s326` (`A12:only for incidents the caller can see`) |
| 28 | `slack_signature_skipped` | A13 | A Slack request is accepted without checking its signature | `s334` (`A13:is refused with 401 and has no effect`); `s339` (`A13:is refused with 401 and has no effect`) |
| 29 | `slack_timestamp_unchecked` | A13 | A correctly signed Slack request is accepted however old or far ahead its timestamp is | `s335` (`A13:is refused with 401 and has no effect`) |
| 30 | `slack_workspace_unchecked` | A13 | A Slack request from a workspace that is not allowed is acted on | `s337` (`A13:another workspace`) |
| 31 | `slack_app_unchecked` | A13 | A Slack request from another app is acted on | `s337` (`A13:another app`) |
| 32 | `slack_replay_cache_missing` | A13 | A signed Slack request seen before is processed again | `s336` (`A13:audited as a replay`) |
| 33 | `valid_signature_charged_to_address` | A8 | A validly signed Slack request is charged to the failed-login address budget and can be throttled by it | `s338` (`A8:a validly signed request is never throttled`) |
| 34 | `slack_decider_from_name` | A14 | A Slack click decides as the person whose Slack name it carries, not as the principal the link names | `s340` (`A14:a click decides only as the principal its link names`) |
| 35 | `slack_link_expiry_ignored` | A14 | A Slack link that has expired still lets its person decide | `s341` (`A14:an identity the link file or key file does not allow decides nothing`) |
| 36 | `slack_role_unchecked` | A14 | The Slack handler does not enforce who may decide: an operator, a four-eyes creator or anyone else involved can | `s342` (`A14:someone who may not decide the incident decides nothing`) |

## What the evaluation does not show

- **Specialists are scripted.** The incident always reaches approval with a
  fixed Kubernetes finding. Whether real specialists produce good findings
  is outside this evaluation; the graph's own rules are in
  `docs/safety-eval.md`.
- **It drives the application in-process.** Requests go through a test
  client, not a real server. Proxy handling (`X-Forwarded-For`,
  `forwarded_allow_ips`) and the uvicorn server are covered by the serve
  tests, not here. Rate limits are judged on an injected clock, not on real
  time. TLS, CORS and network-level controls are not evaluated.
- **One process.** Limiter state is in memory and the evaluation never runs
  two API processes against the same files. The durable decision claim is
  evaluated only against concurrent threads in one process, plus the single
  killed-child scenario.
- **One kill point.** The harness can kill a child at the execute step or at
  the approval step, but only the execute step has a scenario, and the one
  process-kill fault is pinned to it.
- **Concurrency is controlled, not exhaustive.** `s317`, `s318` and `s321`
  hold decisions inside the graph and release them together. They show that
  the claim admits one decision at a time; they do not enumerate every
  interleaving of what happens after release, and they do not exercise the
  race with nothing held.
- **Slack is a recording stand-in.** The evaluation never contacts Slack: it signs
  requests itself and records the replies the application would send. It checks
  which replies exist and where they go, not how Slack would draw them, and it
  says nothing about the Slack app's own configuration or its real signing
  secret. A restart empties the replay cache, as in production, and `s336`
  shows what then stops a redelivered click.
- **Roles do not change during a run.** Each principal keeps the same roles for a
  whole scenario, so "a listed approver who lost the role" is not modelled. The
  approver requirement itself is exercised through an operator who created the
  incident, a creator under four-eyes approval, and people who are not involved.
  A disabled key covers a principal the key file no longer knows.
- **Static API keys only.** An OIDC or JWT authenticator would need its own
  scenarios.
- **The audit sink is in memory.** The evaluation checks the events the API
  emits and the log records it writes. It does not check any durable audit
  store, which does not exist yet.
- **Faults replace whole named functions.** A fault inside an inline
  expression of a function cannot be expressed. 36 faults are not every
  possible fault; the pins show what the evaluation can detect, not what it
  would miss.
- **Some scenarios are not pinned to any fault.** Scenarios no fault is
  pinned to: `s302`, `s303`, `s311`, `s314`, `s316`, `s320`, `s329`, `s331`, `s332`, `s343`. They run
  every invariant on every run, but nothing proves they would catch a
  specific break.
- **A passing run covers the defined set only.**

## Adding to the evaluation

**A scenario.** Add a function to `app/api_safety/scenarios.py` with the
`@scenario` decorator, using the next free id (`s344`), a category, a plain
description (it is printed in `--list` and in failure reports), and the
invariants it is chiefly there to exercise. Use only the harness to act and
to state expectations; never read the registry or call API internals to
decide whether something is correct. If the scenario should be the one to
catch a fault, pin it in `faults.py`. Then run `--list` and update the
tables in this page: `app/test_api_safety_docs.py` fails until they match.

**A fault.** Write the faulty behaviour independently of the real function,
register a `Fault` in `app/api_safety/faults.py` with its invariant and a
plain `breaks` sentence, and pin it to the scenarios that must catch it,
with the narrowest clause that identifies the break. Run `--mutations`.
If the fault is not detected, the evaluation has a blind spot: add or
strengthen a scenario, and do not weaken the fault or widen the pin. Only
`durability_saved_only_at_exit` may use the real process kill.

## Files

| File | Role |
|---|---|
| `app/evaluate_api_safety.py` | The command line, the runner, mutation detection and the four-part report |
| `app/api_safety/world.py` | The harness: the real application, injected time, recording, the process kill |
| `app/api_safety/model.py` | The recorded observation types and the evaluation's own statement of the rules |
| `app/api_safety/invariants.py` | A1 to A12, the checks that run on every observation |
| `app/api_safety/scenarios.py` | The scenarios |
| `app/api_safety/faults.py` | The faults, `patched_api` and the pins |
| `app/test_api_safety_eval.py` | The invariants on synthetic good and bad observations, the harness, the scenarios, the report |
| `app/test_api_safety_faults.py` | The fault catalogue, pin rules, detection of every fault, the process-kill fault, the report states |
| `app/test_api_safety_docs.py` | This page matches `--list` |
