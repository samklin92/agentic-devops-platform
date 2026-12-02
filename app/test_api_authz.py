from datetime import datetime, timezone

import pytest

from app.api.auth import Principal
from app.api.authz import (
    authorize_decision,
    is_involved,
    not_found,
    validate_approvers,
    visible_record,
)
from app.api.errors import ApiError
from app.api.registry import IncidentRecord, SqliteIncidentRegistry

KNOWN = frozenset({"bob", "carol", "erin"})
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def record(created_by="alice", approvers=("bob",)):
    return IncidentRecord("inc-1", created_by, tuple(approvers), "queued", None, NOW, NOW)


@pytest.mark.parametrize(
    "who, involved",
    [("alice", True), ("bob", True), ("carol", False), ("mallory", False)],
)
def test_only_the_creator_and_the_approvers_are_involved(who, involved):
    assert is_involved(Principal(who, {"viewer"}), record()) is involved


def test_a_role_alone_does_not_make_a_principal_involved():
    assert not is_involved(Principal("carol", {"approver", "operator", "viewer"}), record())


@pytest.fixture
def registry(tmp_path):
    registry = SqliteIncidentRegistry(tmp_path / "r.db")
    registry.create("inc-1", "alice", ["bob"])
    return registry


def test_a_visible_record_is_returned(registry):
    assert visible_record(registry, Principal("bob", {"approver"}), "inc-1").incident_id == "inc-1"


def test_a_missing_incident_and_an_invisible_one_look_identical(registry):
    outsider = Principal("mallory", {"operator"})
    with pytest.raises(ApiError) as hidden:
        visible_record(registry, outsider, "inc-1")
    with pytest.raises(ApiError) as missing:
        visible_record(registry, outsider, "no-such-incident")
    for error in (hidden.value, missing.value):
        assert (error.status_code, error.code, error.message) == (404, "not_found", "Not Found")
    assert hidden.value.headers == missing.value.headers


def test_not_found_matches_the_framework_404():
    error = not_found()
    assert (error.status_code, error.code, error.message) == (404, "not_found", "Not Found")


def approvers(requested, creator="alice", known=KNOWN, self_ok=False):
    return validate_approvers(
        requested, creator=creator, known_approvers=known, allow_self_approval=self_ok
    )


def test_approvers_are_deduplicated_and_sorted():
    assert approvers(["carol", "bob", "carol"]) == ("bob", "carol")


@pytest.mark.parametrize(
    "requested", [[], ["mallory"], ["bob", "mallory"], ["BOB"], [""]]
)
def test_approvers_must_all_hold_the_approver_role(requested):
    with pytest.raises(ApiError) as error:
        approvers(requested)
    assert (error.value.status_code, error.value.code) == (422, "invalid_approvers")


def test_the_error_never_names_the_refused_id():
    with pytest.raises(ApiError) as error:
        approvers(["secret-person-id"])
    assert "secret-person-id" not in error.value.message


def test_four_eyes_needs_an_approver_other_than_the_creator():
    with pytest.raises(ApiError) as error:
        approvers(["erin"], creator="erin")
    assert (error.value.status_code, error.value.code) == (422, "no_eligible_approver")


def test_four_eyes_allows_the_creator_to_be_listed_beside_another_approver():
    assert approvers(["erin", "bob"], creator="erin") == ("bob", "erin")


def test_self_approval_can_be_allowed():
    assert approvers(["erin"], creator="erin", self_ok=True) == ("erin",)


def test_an_empty_directory_refuses_everything():
    with pytest.raises(ApiError):
        approvers(["bob"], known=frozenset())


# ---- who may decide ----


def decision_attempt(principal, rec=None, self_ok=False):
    authorize_decision(principal, rec or record(), allow_self_approval=self_ok)


def test_an_assigned_approver_may_decide():
    decision_attempt(Principal("bob", {"approver"}))


@pytest.mark.parametrize(
    "principal",
    [
        Principal("bob", {"viewer", "operator"}),      # assigned, but no approver role
        Principal("carol", {"approver"}),              # approver role, but not assigned
        Principal("mallory", {"viewer"}),
    ],
)
def test_the_role_and_the_assignment_are_both_needed(principal):
    with pytest.raises(ApiError) as error:
        decision_attempt(principal)
    assert (error.value.status_code, error.value.code) == (403, "forbidden")
    assert error.value.message == "You may not decide this incident."


def test_the_creator_may_not_decide_under_four_eyes_even_when_listed():
    rec = record(created_by="erin", approvers=("erin", "bob"))
    with pytest.raises(ApiError) as error:
        decision_attempt(Principal("erin", {"operator", "approver"}), rec)
    assert error.value.message == "The creator of an incident may not decide it."
    decision_attempt(Principal("bob", {"approver"}), rec)


def test_the_creator_may_decide_when_self_approval_is_allowed():
    rec = record(created_by="erin", approvers=("erin",))
    decision_attempt(Principal("erin", {"approver"}), rec, self_ok=True)


def test_the_assignment_check_is_exact():
    with pytest.raises(ApiError):
        decision_attempt(Principal("bo", {"approver"}), record(approvers=("bob",)))
    with pytest.raises(ApiError):
        decision_attempt(Principal("bobby", {"approver"}), record(approvers=("bob",)))
