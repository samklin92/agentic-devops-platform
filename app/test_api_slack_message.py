# Tests for app/api/slack/message.py (M4 step 4c-2).

import ast
import inspect
import json
from dataclasses import FrozenInstanceError
from typing import get_args

import pytest

from app.api.slack import message
from app.api.slack.message import (
    ACTION_APPROVE,
    ACTION_REJECT,
    ACTION_TYPES,
    ACTIONS_BLOCK_ID,
    FALLBACK_CLOSED,
    FALLBACK_DECIDED,
    FALLBACK_TEXT,
    REPLY_KINDS,
    RISK_LEVELS,
    ApprovalSummary,
    build_approval_message,
    build_decided_message,
    build_exhausted_message,
    build_reply,
    encode_button_value,
    parse_button_value,
    summarize,
)
from app.state.models import ActionType, RiskLevel

INCIDENT = "0b7e6a52-1c3f-4b53-9a3e-5d2a7f1c8e90"
ACTION = "9f1d2c3b-4a5e-4f60-8b71-a2c3d4e5f607"
OTHER = "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f"


class _Sneaky(str):
    pass


def pending(**over):
    payload = {
        "action_id": ACTION,
        "action_type": "rollout_restart",
        "target": "inventory-api",
        "risk_level": "high",
        "rationale": "RATIONALE-FREE-TEXT-MUST-NOT-APPEAR",
        "correlations": [{"explanation": "EVIDENCE-MUST-NOT-APPEAR"}],
        "attempt": 1,
        "attempts_remaining": 5,
        "last_rejection": "REJECTION-NOTE-MUST-NOT-APPEAR",
    }
    payload.update(over)
    return payload


def summary(**over):
    return summarize(INCIDENT, pending(**over))


def walk(node):
    """Every dict and list in a payload, depth first."""
    yield node
    if isinstance(node, dict):
        for child in node.values():
            yield from walk(child)
    elif isinstance(node, list):
        for child in node:
            yield from walk(child)


def text_objects(payload):
    return [
        node for node in walk(payload)
        if isinstance(node, dict) and node.get("type") in ("plain_text", "mrkdwn")
    ]


def block_types(payload):
    return [block["type"] for block in payload["blocks"]]


# ---- the summary ----


def test_a_valid_pending_approval_is_summarised():
    result = summary()
    assert result == ApprovalSummary(
        INCIDENT, ACTION, "rollout_restart", "high", "inventory-api", None
    )
    with pytest.raises(FrozenInstanceError):
        result.target = "other"


def test_the_allowed_values_come_from_the_models_literals():
    assert ACTION_TYPES == frozenset(get_args(ActionType))
    assert RISK_LEVELS == frozenset(get_args(RiskLevel))


@pytest.mark.parametrize("action_type", sorted(get_args(ActionType)))
@pytest.mark.parametrize("risk_level", sorted(get_args(RiskLevel)))
def test_every_model_action_type_and_risk_level_builds_a_message(action_type, risk_level):
    result = summary(action_type=action_type, risk_level=risk_level)
    built = build_approval_message(result)
    assert built["blocks"] and built["text"] == FALLBACK_TEXT


@pytest.mark.parametrize(
    "over",
    [
        {"action_type": "format_disk"}, {"action_type": ""}, {"action_type": None},
        {"action_type": 5}, {"action_type": _Sneaky("other")},
        {"risk_level": "extreme"}, {"risk_level": ""}, {"risk_level": None},
        {"risk_level": _Sneaky("low")},
        {"target": ""}, {"target": None}, {"target": 5}, {"target": "-lead"},
        {"target": "has space"}, {"target": "new\nline"}, {"target": "<!channel>"},
        {"target": "<@U0000ALICE>"}, {"target": "back`tick"}, {"target": "a" * 101},
        {"target": "caf\u00e9"}, {"target": _Sneaky("inventory-api")},
        {"action_id": ""}, {"action_id": None}, {"action_id": "act-1"},
        {"action_id": ACTION.upper()}, {"action_id": ACTION + " "}, {"action_id": ACTION + "\n"},
        {"action_id": _Sneaky(ACTION)}, {"action_id": 5},
        {"namespace": ""}, {"namespace": "Prod"}, {"namespace": "-prod"}, {"namespace": "prod-"},
        {"namespace": "a" * 64}, {"namespace": "pro d"}, {"namespace": 5}, {"namespace": "<!here>"},
    ],
)
def test_anything_unknown_or_unsafe_in_the_payload_is_refused(over):
    with pytest.raises(ValueError):
        summary(**over)


@pytest.mark.parametrize("key", ["action_id", "action_type", "target", "risk_level"])
def test_a_missing_required_field_is_refused(key):
    payload = pending()
    del payload[key]
    with pytest.raises(ValueError):
        summarize(INCIDENT, payload)


@pytest.mark.parametrize(
    "incident_id",
    ["", None, 5, "inc-1", INCIDENT.upper(), INCIDENT + "\n", " " + INCIDENT, INCIDENT + ":x",
     _Sneaky(INCIDENT)],
)
def test_a_bad_incident_id_is_refused(incident_id):
    with pytest.raises(ValueError):
        summarize(incident_id, pending())


@pytest.mark.parametrize("payload", [None, "x", 5, ["action_id"], ()])
def test_a_pending_approval_that_is_not_a_mapping_is_refused(payload):
    with pytest.raises(ValueError):
        summarize(INCIDENT, payload)


def test_the_longest_target_and_valid_namespaces_are_accepted():
    assert summary(target="a" * 100).target == "a" * 100
    assert summary(target="deployment/inventory-api.v2_x").target == "deployment/inventory-api.v2_x"
    for namespace in ("a", "prod", "team-a-1", "a" * 63):
        assert summary(namespace=namespace).namespace == namespace
    assert summary(namespace=None).namespace is None


def test_an_error_never_echoes_the_value_it_refused():
    with pytest.raises(ValueError) as error:
        summary(target="<!channel> SECRET-TARGET")
    assert "SECRET" not in str(error.value) and "channel" not in str(error.value)


def test_a_summary_cannot_be_built_with_bad_values_directly():
    with pytest.raises(ValueError):
        ApprovalSummary(INCIDENT, ACTION, "rollout_restart", "high", "bad target")
    with pytest.raises(ValueError):
        ApprovalSummary("x", ACTION, "rollout_restart", "high", "ok")


# ---- the button value ----


def test_a_button_value_is_the_two_ids_joined_by_a_colon_and_parses_back():
    value = encode_button_value(INCIDENT, ACTION)
    assert value == f"{INCIDENT}:{ACTION}" and len(value) < 2000
    assert parse_button_value(value) == (INCIDENT, ACTION)


@pytest.mark.parametrize(
    "value",
    [
        "", ":", INCIDENT, f"{INCIDENT}:", f":{ACTION}", f"{INCIDENT}:{ACTION}:{OTHER}",
        f"{INCIDENT}:{ACTION} ", f" {INCIDENT}:{ACTION}", f"{INCIDENT}:{ACTION}\n",
        f"{INCIDENT.upper()}:{ACTION}", f"{INCIDENT};{ACTION}", f"{INCIDENT}::{ACTION}",
        f"{INCIDENT}:{ACTION[:-1]}", f"{INCIDENT}:not-an-id", None, 5, b"x",
        _Sneaky(f"{INCIDENT}:{ACTION}"),
    ],
)
def test_a_button_value_that_is_not_exactly_two_ids_is_refused(value):
    with pytest.raises(ValueError):
        parse_button_value(value)


@pytest.mark.parametrize("ids", [("x", ACTION), (INCIDENT, "x"), (None, ACTION), (INCIDENT, 5)])
def test_a_button_value_cannot_be_encoded_from_bad_ids(ids):
    with pytest.raises(ValueError):
        encode_button_value(*ids)


# ---- the approval request ----


def test_the_request_has_the_expected_blocks_and_a_fixed_fallback():
    built = build_approval_message(summary())
    assert set(built) == {"text", "blocks"}
    assert built["text"] == FALLBACK_TEXT
    assert block_types(built) == ["header", "section", "context", "actions"]
    json.dumps(built)  # plain data, serialisable


def test_the_request_shows_exactly_the_allowed_facts():
    built = build_approval_message(summary(namespace="production"))
    fields = [f["text"] for f in built["blocks"][1]["fields"]]
    assert fields == [
        "Action: Rollout restart", "Risk: High", "Target: inventory-api",
        "Namespace: production",
    ]
    assert built["blocks"][2]["elements"][0]["text"] == f"Incident {INCIDENT}"


def test_no_namespace_line_appears_when_there_is_none():
    built = build_approval_message(summary())
    fields = [f["text"] for f in built["blocks"][1]["fields"]]
    assert fields == ["Action: Rollout restart", "Risk: High", "Target: inventory-api"]


@pytest.mark.parametrize(
    "build",
    [
        lambda s: build_approval_message(s),
        lambda s: build_decided_message(s, "approved", "alice"),
        lambda s: build_exhausted_message(s),
    ],
)
def test_nothing_but_the_allowed_facts_is_ever_shown(build):
    text = json.dumps(build(summary()))
    for forbidden in ("RATIONALE", "EVIDENCE", "REJECTION-NOTE", "correlations", "last_rejection"):
        assert forbidden not in text


@pytest.mark.parametrize(
    "build",
    [
        lambda s: build_approval_message(s),
        lambda s: build_decided_message(s, "rejected", "alice"),
        lambda s: build_exhausted_message(s),
    ],
)
def test_every_text_object_is_plain_text_without_emoji_parsing(build):
    objects = text_objects(build(summary(namespace="production")))
    assert objects
    for obj in objects:
        assert obj["type"] == "plain_text" and obj["emoji"] is False


@pytest.mark.parametrize(
    "hostile",
    ["<!channel>", "<!here>", "<@U0000ALICE>", "<https://evil.example|click>", "@channel"],
)
def test_a_name_that_could_be_a_mention_or_a_link_is_never_shown(hostile):
    with pytest.raises(ValueError):
        summary(target=hostile)
    with pytest.raises(ValueError):
        summary(namespace=hostile)


def test_the_approve_button_confirms_and_the_reject_button_does_not():
    built = build_approval_message(summary())
    approve, reject = built["blocks"][3]["elements"]
    assert built["blocks"][3]["block_id"] == ACTIONS_BLOCK_ID
    assert approve["action_id"] == ACTION_APPROVE and reject["action_id"] == ACTION_REJECT
    assert approve["style"] == "primary" and reject["style"] == "danger"
    assert approve["text"] == {"type": "plain_text", "text": "Approve", "emoji": False}
    assert reject["text"] == {"type": "plain_text", "text": "Reject", "emoji": False}
    value = f"{INCIDENT}:{ACTION}"
    assert approve["value"] == value and reject["value"] == value
    assert "confirm" not in reject
    confirm = approve["confirm"]
    assert set(confirm) == {"title", "text", "confirm", "deny"}
    for part in confirm.values():
        assert part["type"] == "plain_text"
    assert confirm["text"]["text"] == (
        "Approve Rollout restart on inventory-api? The platform will carry it out."
    )


def test_every_slack_size_limit_holds_for_the_largest_allowed_message():
    built = build_approval_message(summary(
        action_type="scale_deployment", risk_level="critical",
        target="a" * 100, namespace="a" * 63,
    ))
    header = built["blocks"][0]["text"]["text"]
    assert len(header) <= 150
    for field in built["blocks"][1]["fields"]:
        assert len(field["text"]) <= 2000
    approve, reject = built["blocks"][3]["elements"]
    for button in (approve, reject):
        assert len(button["text"]["text"]) <= 75
        assert len(button["value"]) <= 2000 and len(button["action_id"]) <= 255
    assert len(approve["confirm"]["title"]["text"]) <= 100
    assert len(approve["confirm"]["text"]["text"]) <= 300
    assert len(approve["confirm"]["confirm"]["text"]) <= 30
    assert len(approve["confirm"]["deny"]["text"]) <= 30
    assert len(built["blocks"][3]["block_id"]) <= 255


def test_the_fallback_text_never_holds_a_dynamic_value():
    for target in ("inventory-api", "another-target"):
        built = build_approval_message(summary(target=target))
        assert built["text"] == "An action needs your approval."


def test_each_build_returns_fresh_data():
    first = build_approval_message(summary())
    first["blocks"].clear()
    second = build_approval_message(summary())
    assert len(second["blocks"]) == 4


# ---- after the fact ----


@pytest.mark.parametrize(
    "decision, sentence",
    [("approved", "Approved by alice via Slack"), ("rejected", "Rejected by alice via Slack")],
)
def test_a_recorded_decision_replaces_the_request_without_buttons(decision, sentence):
    built = build_decided_message(summary(), decision, "alice")
    assert built["replace_original"] is True and built["text"] == FALLBACK_DECIDED
    assert "actions" not in block_types(built)
    assert built["blocks"][-1]["text"]["text"] == sentence
    wrong = "Rejected" if decision == "approved" else "Approved"
    assert wrong not in json.dumps(built)


def test_a_principal_id_with_the_allowed_punctuation_is_accepted():
    built = build_decided_message(summary(), "approved", "alice@example.com")
    assert built["blocks"][-1]["text"]["text"] == "Approved by alice@example.com via Slack"


@pytest.mark.parametrize(
    "decision", ["exhausted", "approve", "", "APPROVED", None, 5, True, _Sneaky("approved")]
)
def test_only_approved_or_rejected_can_be_worded_as_a_decision(decision):
    with pytest.raises(ValueError):
        build_decided_message(summary(), decision, "alice")


@pytest.mark.parametrize(
    "principal", ["", "<@U0000ALICE>", "a b", "x" * 129, None, 5, "alice\n", _Sneaky("alice")]
)
def test_a_decided_message_needs_a_valid_principal_id(principal):
    with pytest.raises(ValueError):
        build_decided_message(summary(), "approved", principal)


def test_an_exhausted_approval_is_never_called_approved_or_rejected():
    built = build_exhausted_message(summary())
    assert built["replace_original"] is True and built["text"] == FALLBACK_CLOSED
    assert "actions" not in block_types(built)
    text = json.dumps(built)
    assert "Approved" not in text and "Rejected" not in text
    assert "No decision was recorded" in text


# ---- ephemeral replies ----

EXPECTED_REPLIES = {
    "generic": "This approval request can't be processed.",
    "stale": "This approval request is no longer current.",
    "busy": "The platform is busy right now. Please try again in a moment.",
    "not_accepted": "The decision was not accepted. Check the incident in the API.",
    "failed": "The decision could not be completed. Check the incident.",
}


def test_the_six_reply_kinds_are_fixed():
    assert REPLY_KINDS == set(EXPECTED_REPLIES) | {"rate_limited"}


@pytest.mark.parametrize("kind", sorted(EXPECTED_REPLIES))
def test_each_fixed_reply_is_ephemeral_with_its_exact_text(kind):
    assert build_reply(kind) == {
        "response_type": "ephemeral", "replace_original": False, "text": EXPECTED_REPLIES[kind],
    }


@pytest.mark.parametrize("seconds, text", [
    (1, "Too many attempts. Try again in 1 second."),
    (2, "Too many attempts. Try again in 2 seconds."),
    (3600, "Too many attempts. Try again in 3600 seconds."),
])
def test_a_rate_limited_reply_names_only_a_bounded_number_of_seconds(seconds, text):
    built = build_reply("rate_limited", retry_after=seconds)
    assert built["text"] == text and built["response_type"] == "ephemeral"


@pytest.mark.parametrize("retry_after", [0, -1, 3601, True, 1.5, "5", None])
def test_a_rate_limited_reply_refuses_an_unbounded_or_untyped_retry_time(retry_after):
    with pytest.raises(ValueError):
        build_reply("rate_limited", retry_after=retry_after)


@pytest.mark.parametrize("kind", sorted(EXPECTED_REPLIES))
def test_only_a_rate_limited_reply_may_carry_a_retry_time(kind):
    with pytest.raises(ValueError):
        build_reply(kind, retry_after=5)


@pytest.mark.parametrize("kind", ["", "forbidden", None, 5, ["generic"], "Generic"])
def test_an_unknown_reply_kind_is_refused(kind):
    with pytest.raises(ValueError):
        build_reply(kind)


# ---- the module stays pure ----


def test_the_module_imports_nothing_but_the_standard_library_and_two_data_modules():
    tree = ast.parse(inspect.getsource(message))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    assert imported == {
        "re", "collections.abc", "dataclasses", "typing",
        "app.api.apikeys", "app.state.models",
    }
