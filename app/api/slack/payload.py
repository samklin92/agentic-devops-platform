"""Strict parsing of a verified Slack interaction. Pure: no I/O, no audit.

Call it only on a body whose signature has been verified. It reads the few
fields an approval needs and ignores everything else Slack sends; names and
email addresses are never read. Failures carry a closed reason code and
nothing from the body.
"""

import json
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app.api.apikeys import no_duplicate_fields
from app.api.slack.ids import TEAM_ID_PATTERN, USER_ID_PATTERN
from app.api.slack.message import ACTION_APPROVE, ACTION_REJECT, parse_button_value
from app.api.slack.responder import ResponseChannel


class PayloadRejected(Exception):
    """`reason` is bad_payload, wrong_app or wrong_workspace."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Interaction:
    team_id: str
    user_id: str
    approve: bool
    incident_id: str
    action_id: str  # the pending action, from the button value
    channel: ResponseChannel


def _require(condition: bool, reason: str = "bad_payload") -> None:
    if not condition:
        raise PayloadRejected(reason)


def _no_constant(_: str) -> None:
    raise ValueError("Not a JSON value.")


def _document(raw_body: bytes) -> dict[str, Any]:
    try:
        fields = urllib.parse.parse_qsl(
            raw_body.decode("ascii"), keep_blank_values=True, strict_parsing=True,
            errors="strict", max_num_fields=1)
        [(name, text)] = fields
        _require(name == "payload")
        document = json.loads(
            text, object_pairs_hook=no_duplicate_fields, parse_constant=_no_constant)
    except PayloadRejected:
        raise
    except Exception:  # anything unreadable, including very deep nesting
        raise PayloadRejected("bad_payload") from None
    _require(type(document) is dict)
    return document


def _id_of(value: Any, pattern) -> str:
    _require(type(value) is dict)
    ident = value.get("id")
    _require(type(ident) is str and pattern.fullmatch(ident) is not None)
    return ident


def parse_interaction(
    raw_body: bytes,
    *,
    app_id: str,
    team_ids: frozenset[str],
    clock: Callable[[], float],
) -> Interaction:
    document = _document(raw_body)
    _require(document.get("type") == "block_actions")
    _require(type(document.get("api_app_id")) is str)
    _require(document["api_app_id"] == app_id, "wrong_app")
    team_id = _id_of(document.get("team"), TEAM_ID_PATTERN)
    _require(team_id in team_ids, "wrong_workspace")
    user_id = _id_of(document.get("user"), USER_ID_PATTERN)

    actions = document.get("actions")
    _require(type(actions) is list and len(actions) == 1 and type(actions[0]) is dict)
    kind = actions[0].get("action_id")
    _require(kind in (ACTION_APPROVE, ACTION_REJECT))
    try:
        incident_id, action_id = parse_button_value(actions[0].get("value"))
        channel = ResponseChannel(document.get("response_url"), clock=clock)
    except Exception:
        raise PayloadRejected("bad_payload") from None
    return Interaction(
        team_id, user_id, kind == ACTION_APPROVE, incident_id, action_id, channel)
