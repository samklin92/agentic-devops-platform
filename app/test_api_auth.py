import pytest
from fastapi.testclient import TestClient

from app.api.auth import (
    DenyAllAuthenticator,
    Principal,
    has_any_role,
    require_role,
)
from app.api.main import create_app
from app.test_api_support import (
    HeaderAuthenticator,
    as_user,
    create_body,
    make_app,
    make_client,
    make_settings,
)
from app.test_supervisor_graph import FakeInvestigator, crash_loop_finding


@pytest.fixture
def app(tmp_path):
    application = make_app(tmp_path)
    yield application
    application.state.runner.shutdown()


@pytest.fixture
def client(app):
    return make_client(app)


# ---- Principal ----


def test_a_principal_holds_a_frozen_set_of_known_roles():
    principal = Principal("alice", {"operator", "viewer"})
    assert principal.roles == frozenset({"operator", "viewer"})
    assert isinstance(principal.roles, frozenset)


@pytest.mark.parametrize("bad_id", ["", "   ", "x" * 129, None, 7])
def test_a_principal_needs_a_sensible_id(bad_id):
    with pytest.raises(ValueError):
        Principal(bad_id, {"viewer"})


@pytest.mark.parametrize("roles", [{"admin"}, {"viewer", "root"}, {""}])
def test_an_unknown_role_is_refused(roles):
    with pytest.raises(ValueError):
        Principal("alice", roles)


def test_a_principal_cannot_be_changed_afterwards():
    principal = Principal("alice", {"viewer"})
    with pytest.raises(Exception):
        principal.roles = frozenset({"approver"})


def test_has_any_role():
    principal = Principal("alice", {"operator"})
    assert has_any_role(principal, ["viewer", "operator"])
    assert not has_any_role(principal, ["approver"])


def test_requiring_an_unknown_role_is_a_bug():
    with pytest.raises(ValueError):
        require_role("admin")


# ---- the default refuses everyone ----


def test_deny_all_knows_no_approvers():
    assert DenyAllAuthenticator().known_approvers() == frozenset()


@pytest.mark.parametrize(
    "method, path, kwargs",
    [
        ("get", "/incidents", {}),
        ("get", "/incidents/some-id", {}),
        ("get", "/incidents/some-id/audit", {}),
        ("post", "/incidents", {"json": create_body()}),
    ],
)
def test_an_app_without_an_authenticator_refuses_every_protected_endpoint(
    tmp_path, method, path, kwargs
):
    application = create_app(
        make_settings(tmp_path),
        investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
    )
    try:
        response = getattr(make_client(application), method)(path, **kwargs)
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "unauthorized"
        assert response.headers["www-authenticate"] == "Bearer"
        assert application.state.registry.count() == 0
    finally:
        application.state.runner.shutdown()


def test_health_stays_open_without_an_authenticator(tmp_path):
    application = create_app(
        make_settings(tmp_path),
        investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
    )
    try:
        assert make_client(application).get("/health").status_code == 200
    finally:
        application.state.runner.shutdown()


# ---- the order of the checks ----


def test_a_missing_or_unknown_caller_gets_the_same_401(client):
    missing = client.get("/incidents")
    unknown = client.get("/incidents", headers=as_user("nobody"))
    assert missing.status_code == unknown.status_code == 401
    assert missing.json() == unknown.json()


def test_authentication_comes_before_body_validation(client):
    response = client.post("/incidents", json={"description": ""})
    assert response.status_code == 401


def test_the_role_check_comes_before_body_validation(client):
    response = client.post("/incidents", json={"description": ""}, headers=as_user("dave"))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"


def test_validation_applies_once_the_caller_is_allowed(client):
    response = client.post("/incidents", json={"description": ""}, headers=as_user("alice"))
    assert response.status_code == 422


@pytest.mark.parametrize("user", ["dave", "bob"])
def test_only_operators_can_open_incidents(client, app, user):
    response = client.post("/incidents", json=create_body(), headers=as_user(user))
    assert response.status_code == 403
    assert app.state.registry.count() == 0


def test_a_failing_authenticator_is_a_500_never_a_pass(tmp_path):
    class Broken:
        def authenticate(self, request):
            raise RuntimeError("directory unreachable")

        def known_approvers(self):
            return frozenset()

    application = create_app(
        make_settings(tmp_path),
        investigators={"kubernetes": FakeInvestigator(crash_loop_finding())},
        authenticator=Broken(),
    )
    try:
        response = make_client(application).get("/incidents")
        assert response.status_code == 500
        assert "directory" not in response.text
    finally:
        application.state.runner.shutdown()


def test_the_test_authenticator_lists_only_approvers():
    assert HeaderAuthenticator().known_approvers() == frozenset({"bob", "carol", "erin"})


def test_deny_all_has_no_principal_for_anyone():
    deny = DenyAllAuthenticator()
    for value in ("alice", "", None):
        assert deny.principal_for(value) is None


def test_the_real_authenticators_implement_principal_for_like_the_protocol():
    import inspect

    from app.api.apikeys import ApiKeyAuthenticator
    from app.api.auth import Authenticator

    wanted = list(inspect.signature(Authenticator.principal_for).parameters)
    assert wanted == ["self", "principal_id"]
    for cls in (DenyAllAuthenticator, ApiKeyAuthenticator):
        assert list(inspect.signature(cls.principal_for).parameters) == wanted
