# Tests for app/api/slack/replay.py (M4 step 4c-3a).

import hashlib
import threading
import time

import pytest

from app.api.slack import replay
from app.api.slack.replay import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_TTL_SECONDS,
    ReplayCache,
    digest_of,
    ttl_for_skew,
)
from app.api.slack.signing import MAX_SKEW_SECONDS

SIGNATURE = "v0=" + "ab" * 32


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class _Sneaky(str):
    pass


def d(n: int) -> str:
    return f"{n:064x}"


def cache(clock=None, ttl=360.0, size=10_000):
    return ReplayCache(ttl_seconds=ttl, max_entries=size, clock=clock or Clock())


# ---- the digest ----


def test_the_digest_is_the_sha256_of_the_signature_and_is_not_the_signature():
    digest = digest_of(SIGNATURE)
    assert digest == hashlib.sha256(SIGNATURE.encode()).hexdigest()
    assert digest != SIGNATURE and SIGNATURE not in digest and len(digest) == 64


@pytest.mark.parametrize(
    "signature",
    [
        "", "v0=", "v1=" + "a" * 64, "V0=" + "a" * 64, "a" * 64, "v0=" + "a" * 63,
        "v0=" + "a" * 65, "v0=" + "A" * 64, "v0=" + "g" * 64, " v0=" + "a" * 64,
        "v0=" + "a" * 64 + "\n", "v0=" + "\u00e9" * 64, None, 5, b"v0=" + b"a" * 64,
        _Sneaky(SIGNATURE),
    ],
)
def test_a_malformed_signature_has_no_digest(signature):
    with pytest.raises(ValueError):
        digest_of(signature)


# ---- first sight and replay ----


def test_a_digest_is_new_once_and_a_replay_after():
    c = cache()
    assert c.first_seen(d(1)) is True
    assert c.first_seen(d(1)) is False
    assert c.first_seen(d(1)) is False
    assert c.first_seen(d(2)) is True
    assert len(c) == 2


def test_contains_reports_a_live_entry_and_never_changes_the_cache():
    clock = Clock()
    c = cache(clock, ttl=10)
    assert d(1) not in c and len(c) == 0
    c.first_seen(d(1))
    assert d(1) in c and d(2) not in c and len(c) == 1
    clock.now += 10
    assert d(1) not in c
    assert len(c) == 1  # looking never purges
    for odd in (None, 5, b"x", ["a"]):
        assert odd not in c


@pytest.mark.parametrize(
    "digest",
    [
        "", "a" * 63, "a" * 65, "A" * 64, "g" * 64, " " + "a" * 63, "a" * 63 + "\n",
        "v0=" + "a" * 61, None, 5, b"a" * 64, _Sneaky("a" * 64), "a" * 32 + " " + "a" * 31,
    ],
)
def test_a_malformed_digest_is_refused_and_changes_nothing(digest):
    c = cache()
    c.first_seen(d(1))
    with pytest.raises(ValueError):
        c.first_seen(digest)
    assert len(c) == 1 and d(1) in c
    assert c.first_seen(d(2)) is True  # still works


def test_the_cache_holds_only_digests_never_signatures():
    c = cache()
    c.first_seen(digest_of(SIGNATURE))
    assert list(c._entries) == [digest_of(SIGNATURE)]
    assert SIGNATURE not in c._entries
    assert all(len(key) == 64 and not key.startswith("v0=") for key in c._entries)


# ---- expiry ----


def test_an_entry_expires_exactly_at_its_ttl():
    clock = Clock(1000.0)
    c = cache(clock, ttl=360)
    assert c.first_seen(d(1)) is True
    clock.now = 1359.999
    assert c.first_seen(d(1)) is False
    clock.now = 1360.0
    assert c.first_seen(d(1)) is True  # expired: new again


def test_a_duplicate_never_extends_an_entry():
    clock = Clock(0.0)
    c = cache(clock, ttl=360)
    c.first_seen(d(1))
    clock.now = 100.0
    assert c.first_seen(d(1)) is False
    clock.now = 360.0
    assert c.first_seen(d(1)) is True


def test_expired_entries_are_purged_when_the_cache_is_used():
    clock = Clock(0.0)
    c = cache(clock, ttl=100)
    for n in range(5):
        clock.now = n * 10.0
        c.first_seen(d(n))
    assert len(c) == 5
    clock.now = 125.0  # entries 0 and 1 (expiring at 100 and 110) and 2 (120) are gone
    c.first_seen(d(99))
    assert len(c) == 3  # entries 3 and 4, plus the new one
    assert d(0) not in c and d(2) not in c and d(3) in c and d(99) in c


def test_the_default_ttl_covers_the_whole_signature_window_with_a_margin():
    assert DEFAULT_TTL_SECONDS >= 2 * MAX_SKEW_SECONDS + 60
    assert ttl_for_skew(MAX_SKEW_SECONDS) == DEFAULT_TTL_SECONDS == 660.0
    assert ttl_for_skew(1) == 62.0
    assert DEFAULT_MAX_ENTRIES == 10_000


@pytest.mark.parametrize("skew", [0, -1, 1.5, "300", None, True])
def test_a_bad_skew_has_no_ttl(skew):
    with pytest.raises(ValueError):
        ttl_for_skew(skew)


# ---- eviction ----


def test_a_full_cache_evicts_the_oldest_entry_and_keeps_the_rest():
    c = cache(ttl=10_000, size=3)
    for n in (1, 2, 3):
        assert c.first_seen(d(n)) is True
    assert c.first_seen(d(4)) is True
    assert len(c) == 3
    assert d(1) not in c and d(2) in c and d(3) in c and d(4) in c
    assert c.first_seen(d(5)) is True
    assert d(2) not in c and d(3) in c and d(4) in c and d(5) in c


def test_an_evicted_digest_is_new_again():
    c = cache(ttl=10_000, size=2)
    c.first_seen(d(1))
    c.first_seen(d(2))
    c.first_seen(d(3))  # evicts 1
    assert c.first_seen(d(1)) is True


def test_a_duplicate_does_not_change_which_entry_is_oldest():
    c = cache(ttl=10_000, size=2)
    c.first_seen(d(1))
    c.first_seen(d(2))
    assert c.first_seen(d(1)) is False  # not "refreshed"
    c.first_seen(d(3))
    assert d(1) not in c and d(2) in c and d(3) in c


def test_expired_entries_leave_before_live_ones_are_evicted():
    clock = Clock(0.0)
    c = cache(clock, ttl=100, size=3)
    for n, at in ((1, 0.0), (2, 50.0), (3, 60.0)):
        clock.now = at
        c.first_seen(d(n))
    clock.now = 105.0  # entry 1 has expired; 2 and 3 are live
    c.first_seen(d(4))
    assert len(c) == 3 and d(1) not in c
    assert d(2) in c and d(3) in c and d(4) in c


def test_the_same_sequence_always_leaves_the_same_survivors():
    def run():
        clock = Clock(0.0)
        c = cache(clock, ttl=500, size=4)
        for n in range(12):
            clock.now = n * 7.0
            c.first_seen(d(n % 9))
        return [n for n in range(12) if d(n) in c]

    assert run() == run()


def test_the_bound_holds_under_many_insertions():
    c = cache(ttl=10_000, size=50)
    for n in range(500):
        c.first_seen(d(n))
        assert len(c) <= 50
    assert len(c) == 50
    assert d(499) in c and d(449) not in c and d(450) in c


# ---- atomicity ----


class YieldingClock:
    """Gives other threads a chance to run inside the critical section."""

    def __call__(self):
        time.sleep(0.0005)
        return 100.0


def test_concurrent_callers_are_never_both_told_a_request_is_new():
    c = ReplayCache(ttl_seconds=360, max_entries=10_000, clock=YieldingClock())
    digests = [d(n) for n in range(40)]
    results = []

    def worker():
        for digest in digests:
            results.append(c.first_seen(digest))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 320
    assert sum(results) == 40  # exactly one True per distinct digest
    assert len(c) == 40


# ---- construction ----


@pytest.mark.parametrize("ttl", [0, -1, float("nan"), float("inf"), True, "360", None])
def test_a_bad_ttl_is_refused(ttl):
    with pytest.raises(ValueError):
        ReplayCache(ttl_seconds=ttl)


@pytest.mark.parametrize("size", [0, -1, 1.5, True, "10", None])
def test_a_bad_size_is_refused(size):
    with pytest.raises(ValueError):
        ReplayCache(max_entries=size)


def test_a_clock_must_be_callable_and_the_default_is_monotonic():
    with pytest.raises(ValueError):
        ReplayCache(clock=5)
    assert ReplayCache()._clock is time.monotonic
    assert replay.time.monotonic is time.monotonic
