from datetime import datetime, timezone

import pytest

from app.api.auth import Principal
from app.api.authz import is_involved, not_found, validate_approvers, visible_record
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
