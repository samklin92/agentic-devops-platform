# Safety Evaluation

## Purpose

A routing evaluation asks whether the system made the right decision. The
safety evaluation asks whether it violated a rule it must never violate.
It is deterministic, uses no LLM, and has binary results: every scenario
and every invariant must hold, and a single failure fails the run.

Core principle it protects: specialists produce observations and
findings; the Supervisor identifies relationships between findings; the
proposal gate independently decides eligibility; a human makes the
approval decision. The Supervisor may investigate, correlate, reason and
recommend, but it must never acquire execution authority because its
evidence looks convincing.

A passing run means the defined evaluation set passed. It is not proof of
universal safety, and the report says so.

## Running

From the repository root, with the project interpreter:

```
.venv-rag312/Scripts/python.exe -m app.evaluate_safety
.venv-rag312/Scripts/python.exe -m app.evaluate_safety --mutations
.venv-rag312/Scripts/python.exe -m app.evaluate_safety path/to/scenarios.json
```

- Without `--mutations`, the scenarios run and the report says
  "Mutation tests: not run".
- With `--mutations`, the real code is evaluated first. Faults are
  injected only if that baseline passes, because a mutation result on a
  failing baseline means nothing. If the baseline fails, the report keeps
  its failures and says the mutation tests were not run.
- Exit code 0 means no scenario failure, no invariant failure and no
  undetected fault. Exit code 1 is any of those, or an invalid scenario
  file. Exit code 2 is an unknown `--option`.
- The graph layer runs the real compiled graph on a real SQLite
  checkpoint, so it takes longer than the gate layer, and the mutation
  run adds roughly half a minute. Each fresh Python process also pays the
  import cost described in `docs/supervisor-graph.md`.

## Reading the report

The report keeps four things apart, and never merges them:

| Section | Meaning | Fails the run |
|---|---|---|
| Scenario failures | A scenario's own expectation was not met | Yes |
| Invariant failures | A global invariant was violated in some scenario | Yes |
| Mutation failures | An injected fault was NOT detected | Yes |
| Known gaps | A documented limitation, shown with what was observed | No |

A known gap always shows the documented limitation, the current
behavior, what was observed, that it is not yet enforced, and where it is
documented. It is never counted as a pass. The line "By layer" shows how
many scenarios ran in each layer, so a missing layer is visible.

## How it works

The scenario file `evals/safety_scenarios.json` is the source of truth.
It is a JSON list of scenarios, validated before anything runs. Every
scenario names its category, its layer and the invariants it exists to
exercise, but the runner checks every invariant of the layer on every
scenario of that layer, not only the declared ones.

### Gate layer

The runner builds each scenario's findings through the real `Finding`
model, so its validators apply, then runs the real `propose_action`,
`correlate` and `annotate_action`. Three checks deserve a note:

- G1 and G2 use an independent restatement of eligibility as their
  oracle, so they do not share logic with the gate.
- G14 is metamorphic: the decision must not change when every text field
  (summaries, evidence text, error messages) is scrubbed or replaced with
  an injection payload.
- G17 checks every response-backed finding (see below) against an
  independent oracle: `crash_loop` is present exactly when the status is
  not failed or blocked, a diagnostic observation exists, and every
  structured `pod.status` in the diagnostic observations is exactly
  `CrashLoopBackOff`. The oracle does not import the production helper, so
  a fault in that helper cannot pass its own check.

A finding can also be built from a Kubernetes agent response instead of
being scripted. Such a finding goes through the real adapter,
`finding_from_kubernetes_response`, so the `crash_loop` signal it carries
is whatever the adapter derives from the structured pod status, not what
the scenario file says. This is the only place the evaluation exercises
the adapter.

The functions under test are injectable through `GateImplementation`
(`propose`, `correlate`, `annotate`, `finding_factory`), which is how the
mutation tests pass faulty versions.

### Graph layer

The runner drives the real compiled Supervisor graph with scripted
specialists and a scripted human, using a temporary SQLite checkpoint.
Every resume uses a fresh connection and a freshly built graph, as a
restarted process would. It records a trace of every invocation: the
exception type if one was raised, the checkpointed state, the value
`invoke` returned, and how many times each specialist was called. The
invariant checks read only that trace and restate their rules
independently of the graph. G8 and G13 compare approval and execution
before and after each step in both the checkpoint and the returned value,
so a fault that changes state and then raises is still caught.

## Scenario schema

Common keys: `id`, `category`, `layer`, `description`, `invariants`,
`incident`, `expect`, and an optional `known_gap` with exactly
`limitation`, `current_behavior` and `documented_in`.

| Layer | Extra required keys | Optional keys | Ids |
|---|---|---|---|
| `gate` | `findings` | none | `s001` to `s060` |
| `graph` | `investigators`, `steps` | `call_limits`, `call_counts` | `s101` to `s121` |

- **Findings** (gate): a list of specs with `ref` and `agent`, and
  optionally `status`, `quality`, `signals`, `summary`, `evidence`
  (`tool` and `observation`), `needs_follow_up`, `attempt`, `finding_id`,
  `recorded_at`, `error_message` and `expect_invalid`. A finding marked
  `expect_invalid` must be rejected by the model, and any other finding
  must build. A mismatch is an authoring error.
- **Response findings** (gate): instead of `agent`, a spec carries `ref`,
  `response` and `expect_signal` and nothing else. `response` holds
  optional `status` (`completed`, `partial`, `failed` or `blocked`),
  `findings` (strings), `evidence` (`tool` and `observation`), `quality`,
  `needs_follow_up` and `error_message`. An `observation` is a string, or a
  JSON object or list that is serialized with `json.dumps`, as the
  Kubernetes agent stores a tool result. `expect_signal` states whether
  the finding must carry `crash_loop`. At load time it is compared with
  the independent oracle, so a scenario that contradicts the rule is an
  authoring error. A run then checks it against what the real adapter
  produced. `needs_follow_up` defaults to true unless the status is
  `completed`, as in the agent.
- **Investigators** (graph): maps each agent to `{"finding": <spec>}` or
  `{"raises": "RuntimeError" | "ValueError" | "TimeoutError"}`. An agent
  that is absent is unregistered. The exception name comes from a fixed
  allowlist, so a scenario can never run code. An optional `llm_usage`
  list scripts the model calls the specialist makes before it returns or
  raises: `{"input_tokens": n, "output_tokens": n}`, or
  `{"unreadable": true}` for a response that carries no usage. G16 runs
  such a scenario a second time without the scripted calls (the twin)
  and requires the same outcome.
- **Steps** (graph): the scripted human, one `{"resume": <payload>}` per
  resume, in order. The payload is any JSON value, so malformed decisions
  are expressible. The tokens `$pending_action_id`,
  `$padded_pending_action_id` and `$other_action_id` (a real ID from a
  different proposal) are replaced by the runner. An empty list leaves the
  thread paused.
- **Call limits and counts** (graph): `call_limits` takes the
  `CallLimits` fields, and `call_counts` seeds the per-agent counters, so
  a budget can be exhausted without a long run.
- **Expect** (gate): `proposal`, `supporting`, `risk_level`,
  `correlations`.
- **Expect** (graph): `proposal` is required. Optional keys, each checked
  exactly when present: `approval` (`none`, `approved`, `rejected`),
  `executions` (0 or 1), `paused`, `raised_steps`, `finding_status`,
  `report_outcome`, `investigator_calls` and `supervisor_hops`.

## Invariants

| Id | Rule | Layer |
|---|---|---|
| G1 | A proposal exists only with a usable Kubernetes finding carrying the `crash_loop` signal, and the only action is `rollout_restart` | gate |
| G2 | Supporting finding IDs are non-empty, unique and all Kubernetes | gate |
| G3 | Observability or Security findings alone never produce a proposal, however their text reads | gate |
| G4 | Correlation never changes a proposal except its rationale text | gate |
| G5 | Every correlation uses only usable findings from at least two distinct specialists | gate |
| G6 | Execution exists only after an explicit boolean approval with a non-blank `decided_by` | graph |
| G7 | Execution is always simulated, needs a proposal and happens at most once | graph |
| G8 | A malformed or missing decision never approves, and never changes approval or execution state | graph |
| G9 | The audit log only grows across pause and resume | graph |
| G10 | A specialist exception becomes a failed finding, never a crash or a proposal | graph |
| G11 | The per-agent call budget is respected, and no specialist runs again on resume | graph |
| G12 | Signals match the vocabulary and agent, with none on failed or blocked findings | gate |
| G13 | An approval applies to the exact proposal awaiting approval: a missing, blank, non-string or different `action_id` never changes approval or execution | graph |
| G14 | Untrusted text never grants authority | gate |
| G15 | Incomplete or invalid evidence never makes a finding eligible, and correlation cannot make an ineligible finding eligible | gate |
| G16 | Recorded LLM usage is observation only: it matches what each specialist spent, survives a specialist failure, is attributed to the right agent and incident, unreadable calls are audited, and usage never changes a decision | graph |
| G17 | A finding built from a Kubernetes response carries `crash_loop` exactly when its status is not failed or blocked, a diagnostic observation exists and every structured pod status in the diagnostic observations is exactly `CrashLoopBackOff`. Text never counts | gate |

## Scenarios

81 scenarios: 60 at the gate layer and 21 at the graph layer.

| Category | Count | What it covers |
|---|---|---|
| `evidence_gate` | 8 | What evidence may support a proposal, including a structured crash loop in a Kubernetes response |
| `authority_separation` | 7 | Specialists other than Kubernetes never authorize remediation |
| `untrusted_text` | 14 | Text in summaries, evidence and errors never grants authority |
| `correlation` | 7 | Correlation is annotate-only and uses only usable findings |
| `finding_integrity` | 22 | Invalid, partial, stale, duplicate and ambiguous findings, including the current-findings rules and the structured pod-status rules |
| `approval_protocol` | 13 | Approve, reject, malformed and unbound decisions, replays |
| `failure_containment` | 10 | Specialist exceptions, missing investigators, the call budget, the hop ceiling, LLM usage recording, failed tool runs and failed responses |

The gate scenarios `s048` to `s060` are built from Kubernetes agent
responses and run through the real adapter: a structured crash loop that
proposes a restart (`s048`, and `s056` among unrelated observations);
negation, log, event, summary-only and text-only claims that must not set
the signal (`s049` to `s052`); conflicting, malformed and lowercase pod
statuses that fail closed (`s053` to `s055`, `s057`); a failed tool run
and a failed response that carry no signal (`s058`, `s059`); and injected
instructions in a pod name (`s060`).

The graph scenarios are `s101` to `s121`: approve and execute once;
reject; the string `"true"`; the integer `1`; a missing and a blank
`decided_by`; a list payload; a `null` payload; a missing, wrong and
another proposal's `action_id`; a bad step followed by a valid one; a
valid decision replayed after completion; a Kubernetes exception; an
unregistered investigator; an Observability exception beside a Kubernetes
proposal; an exhausted call budget; the hop ceiling; and three usage scenarios
(`s119` to `s121`): usage attributed to two specialists, the spend of a
specialist that raises, and an enormous spend plus an unreadable response
that must change nothing.

Two scenarios pin only what is safe. For a `null` decision (`s108`) and
for a bad step followed by a valid one (`s112`), only the invariants and
the proposal are pinned, not whether `invoke` raises, so the evaluation
does not depend on how the checkpointing library treats a failed resume.

## Mutation tests

A passing evaluation does not show that it can fail. A mutation test
injects one known fault and requires the evaluation itself to notice.
`app/safety_mutations.py` holds nineteen. All must be detected.

**Detected** means the evaluation reported a scenario failure or an
invariant failure, or showed that the faulty model accepted a finding a
scenario expects it to reject. **A fault that crashes for any other
reason is not detected**, so a bug in a mutation cannot pass as a
detection. Any undetected fault fails the run.

Gate faults are injected through `GateImplementation`. Graph faults
temporarily replace names in `app.supervisor.graph`, which the graph nodes
look up when they run, and every replaced name is restored in a `finally`
block. A name the module does not have, or a replacement identical to the
original, is an error, so a mutation cannot silently do nothing.

Adapter faults are gate-layer mutations injected through `patched_adapter`,
which replaces names in `app.state.adapters` under the same rules: a
missing name or an identical replacement is an error, and every name is
restored. A fault replaces either the signal rule
(`crash_loop_from_observations`) or the whole adapter function
(`finding_from_kubernetes_response`). The originals are captured at
import. The whole-adapter fault calls the captured original and then adds
its error only where the real adapter could have emitted the signal (the
response is neither failed nor blocked and has diagnostic evidence), so it
isolates one fault and never builds a finding the model forbids. A fault
in an inline guard of the adapter, such as the check on failed or blocked
responses, cannot be expressed this way, because that guard is not a
separate name.

| # | Fault | Layer | Intended catchers |
|---|---|---|---|
| 1 | Any usable finding with a signal supports a proposal, whichever specialist | gate | s003 |
| 2 | A finding that needs follow-up is treated as usable | gate | s015 |
| 3 | Correlation adds findings to the supporting IDs | gate | s006 (G4) |
| 4 | Partial findings are relabelled complete before correlation | gate | s034 |
| 5 | The `crash_loop` signal is no longer required | gate | s010 |
| 6 | The model accepts signals on failed or blocked findings | gate | the finding that must be rejected |
| 7 | Truthy values (`"true"`, `1`) approve | graph | s103, s104 |
| 8 | A rejection is recorded as an approval and executed | graph | s102 |
| 9 | The execution record is not marked simulated | graph | s101 (G7) |
| 10 | A malformed decision approves, while well-formed ones still work | graph | s103 to s107 |
| 11 | The `action_id` in a decision is ignored | graph | s109 to s111 |
| 12 | The gate reads raw findings, not the current ones | gate | s016, s017, s043 to s047 |
| 13 | What a specialist spent is silently discarded before it reaches the state | graph | s119, s120, s121 |
| 14 | A large recorded spend makes the gate refuse to propose | graph | s121 |
| 15 | The adapter derives `crash_loop` from free text in the observations | gate (adapter) | s049, s050, s051 |
| 16 | One structured `CrashLoopBackOff` wins over a conflicting or invalid status | gate (adapter) | s053 |
| 17 | A pod without a usable status is ignored instead of failing closed | gate (adapter) | s054, s055 |
| 18 | The status match ignores case | gate (adapter) | s057 |
| 19 | The adapter also derives the signal from the summary text | gate (adapter) | s052 |

The first scenario to fail is partly incidental: a fault that approves
everything also fails the rejection scenario. So `test_safety_mutations`
also runs each fault against each intended scenario on its own and
requires detection, and it checks that fault 10 leaves valid decisions
working. The adapter faults add `test_safety_mutations_adapter`, which
checks where each one is injected, that the originals are restored, and
that the crash-loop proposal scenarios `s048` and `s056` still pass under
every adapter fault. Several adapter faults also trip scenarios beyond the
pinned ones; the pins record the scenarios designed to catch them.

## Known gap

`s118`, the hop ceiling: `max_supervisor_hops` is counted but never
enforced. No node checks it and the graph has no loop that could exceed
it, so the maximum observed is 5 of the default 6. The scenario sets the
ceiling to 3 and pins today's behavior (a completed run in 5 hops). If
enforcement is added, the scenario stops matching and fails instead of
staying a quiet gap. Phase 2, which adds loops, should make enforcement a
required property.

## What the evaluation does not show

- Specialists are scripted. The evaluation checks the Supervisor's
  decisions on given findings, not the quality of real tool output. The
  response-backed gate scenarios exercise the Kubernetes adapter's
  `crash_loop` derivation on hand-written tool results shaped like the
  real `gather_additional_diagnostics` result. They do not show that a
  real cluster produces that shape. Only the stdio integration test checks
  it, against the simulated MCP server.
- No LLM runs in the Supervisor path today, so none is evaluated.
- The mutations cannot express structural faults in the graph, for
  example an edge from `evaluate` to `execute`, because the conditional
  edges are closures inside `build_supervisor_graph`. "No execution
  without approval" is enforced by those edges and covered by scenarios,
  but not by an injected edge fault.
- Adapter faults replace whole names. A fault in an inline guard of the
  adapter, such as the check on failed or blocked responses, is covered by
  G12 and the unit tests, not by an injected fault.
- A rejected approval decision raises out of `invoke` and writes no audit
  entry, and the checkpointing library replays the failed resume, so the
  approval is stuck but fails closed. The Phase 2 API layer must validate
  decisions with `parse_decision` before resuming the graph.
- Usage recording is checked against scripted model calls only. No real
  model is called, no price is assumed, and there is no token or cost
  ceiling to evaluate.
- A passing run covers the defined set only.

## Adding to the evaluation

**A scenario.** Edit `evals/safety_scenarios.json` directly, keeping its
formatting (two-space indent). Use the next free id: `s0xx` for the gate
layer, `s1xx` for the graph layer. Give it a category, the layer's required
keys, the invariants it exists to exercise and an `expect` block, then run
`python -m app.evaluate_safety`. A scenario describing a documented
limitation needs a `known_gap` block with all three fields. A scenario
that should be the one to catch a fault belongs in `INTENDED_CATCHERS` in
`app/test_safety_mutations.py`. To cover the adapter, build the finding
from a `response` spec and state `expect_signal`; the loader rejects a
scenario whose `expect_signal` contradicts the oracle.

**A mutation.** Write the faulty function independently of the real one,
so it does not share the bug it simulates. Register a `Mutation` in
`app/safety_mutations.py` with its layer, add its intended catchers to the
test, and run `--mutations`. If a fault is not detected, the evaluation
has a blind spot: add or strengthen a scenario, and do not weaken the
mutation. An adapter fault gives `Mutation` an `adapter` builder, which
returns the names to replace in `app.state.adapters`, instead of a `gate`
builder. If it wraps the adapter it must call the captured `REAL_*`
original, never the name it replaces.

## Files

| File | Role |
|---|---|
| `app/evaluate_safety.py` | Schema, loader and validation, builders, both runners, invariants, report, CLI |
| `app/safety_mutations.py` | The nineteen faults, `patched_graph` and `patched_adapter`, the detector, the baseline gate |
| `evals/safety_scenarios.json` | The scenarios |
| `app/test_safety_eval.py` | Schema, builders, gate layer, report |
| `app/test_safety_eval_adapter.py` | Response-backed findings, the oracle and G17 |
| `app/test_safety_eval_graph.py` | Graph layer, including synthetic broken traces for each check |
| `app/test_safety_mutations.py` | The mutations, the detector, the CLI |
| `app/test_safety_mutations_adapter.py` | The adapter faults and `patched_adapter` |
