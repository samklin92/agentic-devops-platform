import threading

import pytest
from starlette.requests import Request

from app.api.ratelimit import (
    SWEEP_INTERVAL_SECONDS,
    UNKNOWN_CLIENT,
    RateLimiter,
    build_limiters,
    client_key,
    rate_limited,
)
from app.api.settings import Settings
from app.test_api_apikeys import Mono


def limiter(per_minute=60, max_keys=1000):
    clock = Mono()
    return RateLimiter(per_minute, max_keys, clock), clock


# ---- the bucket ----


def test_a_bucket_allows_its_capacity_then_refuses():
    bucket, _ = limiter(per_minute=3)
    assert [bucket.consume("k") for _ in range(3)] == [None, None, None]
    assert bucket.consume("k") is not None


def test_a_refusal_says_how_many_whole_seconds_until_a_token_exists():
    bucket, _ = limiter(per_minute=60)           # one token a second
    for _ in range(60):
        bucket.consume("k")
    assert bucket.consume("k") == 1
    slow, _ = limiter(per_minute=6)              # one token every ten seconds
    for _ in range(6):
        slow.consume("k")
    assert slow.consume("k") == 10


def test_tokens_come_back_continuously_and_never_early():
    bucket, clock = limiter(per_minute=60)
    for _ in range(60):
        bucket.consume("k")
    clock.advance(0.5)
    assert bucket.consume("k") == 1               # half a token is not a token
    clock.advance(0.5)
    assert bucket.consume("k") is None            # now there is one
    assert bucket.consume("k") == 1


def test_a_refusal_takes_nothing_so_waiting_the_stated_time_works():
    bucket, clock = limiter(per_minute=6)
    for _ in range(6):
        bucket.consume("k")
    waits = {bucket.consume("k") for _ in range(20)}
    assert waits == {10}
    clock.advance(10)
    assert bucket.consume("k") is None


def test_an_idle_bucket_never_holds_more_than_its_capacity():
    bucket, clock = limiter(per_minute=3)    # a token every 20 seconds
    bucket.consume("k")                      # two left
    clock.advance(50)                        # +2.5: past full, but before any sweep
    assert [bucket.consume("k") for _ in range(3)] == [None] * 3
    assert bucket.consume("k") is not None   # 3 in all, never 4


def test_after_a_very_long_idle_the_bucket_is_simply_gone_and_a_fresh_one_is_the_same():
    bucket, clock = limiter(per_minute=3)
    bucket.consume("k")
    clock.advance(10_000)
    assert [bucket.consume("k") for _ in range(3)] == [None] * 3
    assert bucket.consume("k") is not None


def test_keys_do_not_affect_each_other():
    bucket, _ = limiter(per_minute=2)
    bucket.consume("a"), bucket.consume("a")
    assert bucket.consume("a") is not None
    assert bucket.consume("b") is None
    assert bucket.consume(("alice", "inc-1")) is None


def test_a_clock_that_steps_back_never_creates_tokens():
    bucket, clock = limiter(per_minute=2)
    bucket.consume("k"), bucket.consume("k")
    clock.t -= 500
    assert bucket.consume("k") is not None


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "5", None])
def test_the_limit_must_be_a_positive_integer(bad):
    with pytest.raises(ValueError):
        RateLimiter(bad, 10)


@pytest.mark.parametrize("bad", [0, -5, True, 2.5, None])
def test_the_storage_cap_must_be_a_positive_integer(bad):
    with pytest.raises(ValueError):
        RateLimiter(10, bad)


def test_exactly_the_capacity_is_granted_under_contention():
    bucket, _ = limiter(per_minute=10)
    start = threading.Barrier(64)
    granted = []
    lock = threading.Lock()

    def go():
        start.wait()
        taken = bucket.consume("k") is None
        with lock:
            granted.append(taken)

    threads = [threading.Thread(target=go) for _ in range(64)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert granted.count(True) == 10 and granted.count(False) == 54


# ---- storage stays bounded ----


def test_the_table_never_grows_past_its_cap_whatever_keys_arrive():
    bucket, _ = limiter(per_minute=5, max_keys=1000)
    for n in range(20_000):
        bucket.consume(f"attacker-{n}")
    assert len(bucket) <= 1000


def test_at_the_cap_the_least_recently_used_bucket_goes_first():
    bucket, _ = limiter(per_minute=2, max_keys=3)
    for key in ("a", "b", "c"):
        bucket.consume(key)
    bucket.consume("a")                           # a is now the most recent
    bucket.consume("d")                           # evicts b
    assert len(bucket) == 3
    # a and c keep their state; b starts again with a full bucket.
    assert bucket.consume("a") is not None        # a has used both of its tokens
    assert bucket.consume("b") is None


def test_full_buckets_are_swept_away_because_dropping_them_loses_nothing():
    bucket, clock = limiter(per_minute=6)
    for n in range(500):
        bucket.consume(f"k{n}")
    assert len(bucket) == 500
    clock.advance(SWEEP_INTERVAL_SECONDS + 1)
    bucket.consume("fresh")
    assert len(bucket) == 1


def test_a_bucket_that_is_still_recovering_survives_the_sweep():
    bucket, clock = limiter(per_minute=6)
    bucket.consume("idle")                        # full again within ten seconds
    clock.advance(30)
    for _ in range(6):
        bucket.consume("busy")                    # emptied at t = 30
    clock.advance(31)                             # t = 61: sweep time, busy is half full
    bucket.consume("probe")
    assert len(bucket) == 2                       # busy and probe; idle was swept
    assert bucket.consume("busy") is None         # it refilled about half
    for _ in range(10):
        bucket.consume("busy")
    assert bucket.consume("busy") is not None


def test_a_sweep_does_not_change_what_any_key_is_allowed():
    swept, swept_clock = limiter(per_minute=4)
    plain, plain_clock = limiter(per_minute=4)
    for b, c in ((swept, swept_clock), (plain, plain_clock)):
        for _ in range(4):
            b.consume("k")
    swept_clock.advance(SWEEP_INTERVAL_SECONDS + 5)
    plain_clock.advance(SWEEP_INTERVAL_SECONDS + 5)
    swept.consume("other")                        # triggers the sweep in one of them
    assert [swept.consume("k") for _ in range(5)] == [plain.consume("k") for _ in range(5)]


# ---- separate storage for each limiter ----


def settings(**kw):
    return Settings(**kw)


def test_the_three_limiters_are_separate_objects_with_their_own_tables():
    limiters = build_limiters(settings())
    assert len({id(limiters.auth_failures), id(limiters.principal), id(limiters.decision)}) == 3
    limiters.auth_failures.consume("1.2.3.4")
    assert len(limiters.auth_failures) == 1
    assert len(limiters.principal) == 0 and len(limiters.decision) == 0


def test_a_flood_of_client_addresses_cannot_push_out_a_principals_bucket():
    s = settings(rate_limit_max_tracked_clients=100, rate_limit_principal_per_minute=2)
    limiters = build_limiters(s)
    limiters.principal.consume("alice"), limiters.principal.consume("alice")
    for n in range(5000):
        limiters.auth_failures.consume(f"198.51.{n // 256}.{n % 256}")
    assert len(limiters.auth_failures) <= 100
    assert limiters.principal.consume("alice") is not None        # still remembered


def test_the_limits_and_caps_come_from_the_settings():
    s = settings(rate_limit_auth_failures_per_minute=3, rate_limit_principal_per_minute=4,
                 rate_limit_decision_per_minute=5, rate_limit_max_tracked_clients=100,
                 rate_limit_max_tracked_keys=200)
    limiters = build_limiters(s, Mono())
    assert [sum(1 for _ in range(50) if lim.consume(f"k") is None)
            for lim in (limiters.auth_failures, limiters.principal, limiters.decision)] == [3, 4, 5]
    for n in range(500):
        limiters.auth_failures.consume(n)
        limiters.decision.consume(n)
    assert len(limiters.auth_failures) <= 100 and len(limiters.decision) <= 200


def test_a_rate_limit_error_is_a_429_with_retry_after_and_a_fixed_message():
    error = rate_limited(17)
    assert (error.status_code, error.code, error.message) == (429, "rate_limited", "Too many requests. Retry later.")
    assert error.headers == {"Retry-After": "17"}
    assert error.audited is False and rate_limited(1, audited=True).audited is True


# ---- the client address ----


def request_from(host):
    scope = {"type": "http", "headers": []}
    if host is not ...:
        scope["client"] = (host, 5555)
    return Request(scope)


@pytest.mark.parametrize(
    "host, key",
    [
        ("203.0.113.9", "203.0.113.9"),
        ("2001:db8:abcd:12:1:2:3:4", "2001:db8:abcd:12::/64"),
        ("2001:db8:abcd:12:ffff:ffff:ffff:ffff", "2001:db8:abcd:12::/64"),
        ("2001:0db8:abcd:0012:0000:0000:0000:0001", "2001:db8:abcd:12::/64"),
        ("2001:db8:abcd:13::1", "2001:db8:abcd:13::/64"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("::1", "::/64"),
        ("fe80::1%eth0", "fe80::/64"),
    ],
)
def test_addresses_are_normalised(host, key):
    assert client_key(request_from(host)) == key


@pytest.mark.parametrize(
    "host",
    ["testclient", "not-an-ip", "", "999.1.1.1", "1.2.3.4, 5.6.7.8", "<script>", "1.2.3", " 1.2.3.4", "1.2.3.4\n"],
)
def test_anything_that_is_not_an_address_shares_one_key(host):
    assert client_key(request_from(host)) == UNKNOWN_CLIENT


def test_a_request_with_no_client_shares_that_key_too():
    assert client_key(request_from(...)) == UNKNOWN_CLIENT


def test_one_ipv6_subscriber_cannot_get_a_bucket_per_address():
    keys = {client_key(request_from(f"2001:db8:1:2:{n:x}::1")) for n in range(1000)}
    assert keys == {"2001:db8:1:2::/64"}
