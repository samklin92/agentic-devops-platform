"""The API safety evaluation: scenarios, invariants and (later) injected faults.

Run it with `python -m app.evaluate_api_safety`. Scenarios drive the real
application through HTTP with injected clocks and recorded observations. The
invariants judge only what was observed (responses, audit events, logs, the
registry and the checkpoints) against a model of the rules that is written
here, separately from the implementation, so the evaluation cannot pass just
because production code agrees with itself.
"""
