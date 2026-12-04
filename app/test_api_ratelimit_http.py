import pytest

from app.test_api_audit_support import build, client_at
from app.test_api_support import as_user, create_body, shutdown, wait_for

LIMITED = {"error": {"code": "rate_limited", "message": "Too many requests. Retry later."}}


@pytest.fixture
def made(tmp_path):
    made = []

    def make(**kw):
        result = build(tmp_path / f"app{len(made)}", **kw)
        made.append(result[0])
        return result

    yield make
    for app in made:
        shutdown(app)


def bad(client, **extra):
    return client.get("/incidents", headers={"x-test-principal": "nobody", **extra})


# ---- failed authentication, per client address ----


def test_failures_within_the_budget_are_401_and_beyond_it_429(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=3)
    client = client_at(app)
    assert [bad(client).status_code for _ in range(3)] == [401, 401, 401]
    response = bad(client)
    assert response.status_code == 429
    assert response.json() == LIMITED
    assert response.headers["retry-after"] == "20"       # 3 a minute: a token every 20 s
    assert "www-authenticate" not in response.headers


def test_a_valid_login_still_works_from_an_address_whose_budget_is_spent(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=2)
    client = client_at(app)
    for _ in range(5):
        bad(client)
    assert bad(client).status_code == 429
    for _ in range(10):
        assert client.get("/incidents", headers=as_user("alice")).status_code == 200


def test_valid_logins_are_never_charged_to_the_address(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=2)
    client = client_at(app)
    for _ in range(50):
        assert client.get("/incidents", headers=as_user("alice")).status_code == 200
    assert len(app.state.limiters.auth_failures) == 0
    assert [bad(client).status_code for _ in range(2)] == [401, 401]


def test_the_behaviour_table(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=1, rate_limit_principal_per_minute=2)
    client = client_at(app)
    assert bad(client).status_code == 401                  # failed, budget available
    assert bad(client).status_code == 429                  # failed, budget exhausted
    assert client.get("/incidents", headers=as_user("alice")).status_code == 200   # valid, IP spent
    assert client.get("/incidents", headers=as_user("alice")).status_code == 200
    assert client.get("/incidents", headers=as_user("alice")).status_code == 429   # principal spent


def test_another_address_is_not_affected(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=1)
    first, second = client_at(app, "203.0.113.5"), client_at(app, "203.0.113.6")
    bad(first), bad(first)
    assert bad(first).status_code == 429
    assert bad(second).status_code == 401


def test_clients_in_one_ipv6_prefix_share_a_budget_and_other_prefixes_do_not(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=2)
    a = client_at(app, "2001:db8:1:2::1")
    b = client_at(app, "2001:db8:1:2:aaaa:bbbb:cccc:dddd")
    c = client_at(app, "2001:db8:1:3::1")
    bad(a), bad(b)
    assert bad(a).status_code == 429 and bad(b).status_code == 429
    assert bad(c).status_code == 401


def test_a_forwarded_header_cannot_buy_a_fresh_budget(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=2)
    client = client_at(app)
    statuses = [bad(client, **{"x-forwarded-for": f"198.51.100.{n}"}).status_code for n in range(6)]
    assert statuses == [401, 401, 429, 429, 429, 429]


def test_a_request_with_no_credentials_at_all_is_a_failure_too(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=2)
    client = client_at(app)
    assert [client.get("/incidents").status_code for _ in range(3)] == [401, 401, 429]


def test_the_budget_comes_back_as_time_passes(made):
    app, _, clock = made(rate_limit_auth_failures_per_minute=3)
    client = client_at(app)
    for _ in range(3):
        bad(client)
    assert bad(client).status_code == 429
    clock.advance(20)
    assert bad(client).status_code == 401
    assert bad(client).status_code == 429


def test_the_wait_the_server_states_is_enough(made):
    app, _, clock = made(rate_limit_auth_failures_per_minute=6)
    client = client_at(app)
    for _ in range(6):
        bad(client)
    response = bad(client)
    clock.advance(int(response.headers["retry-after"]))
    assert bad(client).status_code == 401


# ---- per principal ----


def test_a_principal_is_limited_on_every_authenticated_endpoint(made):
    app, _, _ = made(rate_limit_principal_per_minute=4)
    client = client_at(app)
    alice = as_user("alice")
    assert client.get("/incidents", headers=alice).status_code == 200
    assert client.post("/incidents", json=create_body(), headers=alice).status_code == 202
    assert client.get("/incidents/anything", headers=alice).status_code == 404
    assert client.get("/incidents/anything/audit", headers=alice).status_code == 404
    for response in (client.get("/incidents", headers=alice),
                     client.post("/incidents", json=create_body(), headers=alice),
                     client.get("/incidents/anything", headers=alice),
                     client.post("/incidents/anything/decision", json={}, headers=as_user("alice"))):
        assert response.status_code == 429
        assert response.json() == LIMITED
        assert int(response.headers["retry-after"]) >= 1


def test_one_principal_spending_its_budget_does_not_touch_another(made):
    app, _, _ = made(rate_limit_principal_per_minute=2)
    client = client_at(app)
    for _ in range(3):
        client.get("/incidents", headers=as_user("alice"))
    assert client.get("/incidents", headers=as_user("alice")).status_code == 429
    assert client.get("/incidents", headers=as_user("bob")).status_code == 200


def test_the_principal_budget_is_per_principal_not_per_address(made):
    app, _, _ = made(rate_limit_principal_per_minute=2)
    one, two = client_at(app, "203.0.113.5"), client_at(app, "203.0.113.99")
    one.get("/incidents", headers=as_user("alice")), two.get("/incidents", headers=as_user("alice"))
    assert one.get("/incidents", headers=as_user("alice")).status_code == 429
    assert two.get("/incidents", headers=as_user("alice")).status_code == 429


def test_the_principal_limit_comes_before_the_lookup(made):
    app, _, _ = made(rate_limit_principal_per_minute=1)
    client = client_at(app)
    assert client.get("/incidents/unknown-id", headers=as_user("alice")).status_code == 404
    assert client.get("/incidents/unknown-id", headers=as_user("alice")).status_code == 429


def test_the_health_endpoint_is_not_limited(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=1, rate_limit_principal_per_minute=1)
    client = client_at(app)
    assert all(client.get("/health").status_code == 200 for _ in range(100))
    assert len(app.state.limiters.auth_failures) == 0


# ---- decisions, per principal and incident ----


def ready(client, approvers=("bob", "carol")):
    incident_id = client.post("/incidents", json=create_body(approvers=list(approvers)),
                              headers=as_user("alice")).json()["incident_id"]
    view = wait_for(client, "alice", incident_id, {"awaiting_approval"})
    return incident_id, view["proposed_action"]["action_id"]


def decide(client, incident_id, user="bob", **body):
    return client.post(f"/incidents/{incident_id}/decision", json=body, headers=as_user(user))


def test_decisions_are_limited_per_principal_and_incident(made):
    app, _, _ = made(rate_limit_decision_per_minute=3)
    client = client_at(app)
    first, action_id = ready(client)
    second, second_action = ready(client)
    for _ in range(3):
        assert decide(client, first, approved="yes", action_id=action_id).status_code == 422
    limited = decide(client, first, approved="yes", action_id=action_id)
    assert limited.status_code == 429 and limited.json() == LIMITED
    # Another incident, and another approver on the same incident, are unaffected.
    assert decide(client, second, approved="yes", action_id=second_action).status_code == 422
    assert decide(client, first, user="carol", approved="yes", action_id=action_id).status_code == 422


@pytest.mark.slow
def test_an_unknown_or_invisible_incident_never_creates_a_decision_bucket(made):
    app, _, _ = made(rate_limit_decision_per_minute=3)
    client = client_at(app)
    incident_id, _ = ready(client, approvers=("bob",))
    for n in range(60):
        assert decide(client, f"no-such-incident-{n}", user="bob", approved=True).status_code == 404
        assert decide(client, incident_id, user="carol", approved=True).status_code == 404
    assert len(app.state.limiters.decision) == 0


def test_a_caller_who_may_not_decide_is_still_limited(made):
    app, _, _ = made(rate_limit_decision_per_minute=3)
    client = client_at(app)
    incident_id, action_id = ready(client)
    statuses = [decide(client, incident_id, user="alice", approved=True, action_id=action_id).status_code
                for _ in range(5)]
    assert statuses == [403, 403, 403, 429, 429]


def test_the_decision_limit_is_stricter_than_the_general_one(made):
    app, _, _ = made(rate_limit_decision_per_minute=2, rate_limit_principal_per_minute=100)
    client = client_at(app)
    incident_id, action_id = ready(client)
    assert [decide(client, incident_id, approved="yes", action_id=action_id).status_code
            for _ in range(3)] == [422, 422, 429]
    assert client.get(f"/incidents/{incident_id}", headers=as_user("bob")).status_code == 200


def test_a_limited_decision_never_reaches_the_graph(made):
    app, _, _ = made(rate_limit_decision_per_minute=1)
    client = client_at(app)
    incident_id, action_id = ready(client)
    assert decide(client, incident_id, approved="yes", action_id=action_id).status_code == 422
    assert decide(client, incident_id, approved="yes", action_id=action_id).status_code == 429
    view = client.get(f"/incidents/{incident_id}", headers=as_user("alice")).json()
    assert view["approval_attempts"] == 1 and view["run_state"] == "awaiting_approval"


# ---- storage ----


@pytest.mark.slow
def test_a_flood_of_addresses_is_bounded_and_leaves_other_limiters_alone(made):
    app, _, _ = made(rate_limit_max_tracked_clients=100, rate_limit_principal_per_minute=3)
    alice = as_user("alice")
    client_at(app).get("/incidents", headers=alice)
    client_at(app).get("/incidents", headers=alice)
    for n in range(300):
        bad(client_at(app, f"198.51.{n // 250}.{n % 250 + 1}"))
    assert len(app.state.limiters.auth_failures) <= 100
    assert client_at(app).get("/incidents", headers=alice).status_code == 200
    assert client_at(app).get("/incidents", headers=alice).status_code == 429


def test_idle_buckets_are_cleaned_up_over_time(made):
    app, _, clock = made()
    client = client_at(app)
    for user in ("alice", "bob", "carol", "dave"):
        client.get("/incidents", headers=as_user(user))
    assert len(app.state.limiters.principal) == 4
    clock.advance(120)
    client.get("/incidents", headers=as_user("alice"))
    assert len(app.state.limiters.principal) == 1


def test_limits_are_the_configured_ones(made):
    app, _, _ = made(rate_limit_auth_failures_per_minute=7, rate_limit_principal_per_minute=9,
                     rate_limit_decision_per_minute=11)
    client = client_at(app)
    assert sum(1 for _ in range(30) if bad(client).status_code == 401) == 7
    assert sum(1 for _ in range(30)
               if client.get("/incidents", headers=as_user("bob")).status_code == 200) == 9
