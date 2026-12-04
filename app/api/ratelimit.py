"""Rate limiting: token buckets in memory, with bounded storage.

Each limiter owns its own table of buckets, so a flood of one kind of key
cannot push out another's. A bucket holds `per_minute` tokens at most and
refills continuously. `consume` takes a token or says how long until one
exists.

Storage is bounded two ways:

- **Cleanup.** A bucket that has refilled completely is the same as a bucket
  that was never created, so dropping it loses nothing. Full buckets are
  swept out at most once a minute.
- **A hard cap.** At `max_keys` the least recently used bucket is evicted.
  Failed authentication is keyed by client address, which an attacker
  chooses, so that table is where the cap matters. The principal and
  incident tables are keyed by authenticated, visible things only.

State is per process. Several server processes would each have their own
buckets and so would multiply every limit: run one.
"""

import ipaddress
import math
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Hashable
from dataclasses import dataclass

from fastapi import Request

from app.api.errors import ApiError

SWEEP_INTERVAL_SECONDS = 60.0
UNKNOWN_CLIENT = "unknown"


class RateLimiter:
    def __init__(
        self,
        per_minute: int,
        max_keys: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(per_minute, bool) or not isinstance(per_minute, int) or per_minute < 1:
            raise ValueError("per_minute must be an integer of at least 1.")
        if isinstance(max_keys, bool) or not isinstance(max_keys, int) or max_keys < 1:
            raise ValueError("max_keys must be an integer of at least 1.")
        self._capacity = float(per_minute)
        self._rate = per_minute / 60.0  # tokens a second
        self._max_keys = max_keys
        self._clock = clock
        self._lock = threading.Lock()
        # key -> (tokens, time of that count); least recently used first.
        self._buckets: OrderedDict[Hashable, tuple[float, float]] = OrderedDict()
        self._last_sweep = clock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)

    def _refilled(self, tokens: float, since: float, now: float) -> float:
        return min(self._capacity, tokens + max(0.0, now - since) * self._rate)

    def _sweep(self, now: float) -> None:
        if now - self._last_sweep < SWEEP_INTERVAL_SECONDS:
            return
        self._last_sweep = now
        full = [
            key for key, (tokens, since) in self._buckets.items()
            if self._refilled(tokens, since, now) >= self._capacity
        ]
        for key in full:
            del self._buckets[key]

    def consume(self, key: Hashable) -> int | None:
        """Take one token. Returns None if taken, else whole seconds to wait."""
        with self._lock:
            now = self._clock()
            self._sweep(now)
            if key in self._buckets:
                tokens, since = self._buckets.pop(key)
                tokens = self._refilled(tokens, since, now)
            else:
                tokens = self._capacity
                while len(self._buckets) >= self._max_keys:
                    self._buckets.popitem(last=False)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return None
            self._buckets[key] = (tokens, now)  # most recently used
            return max(1, math.ceil((1.0 - tokens) / self._rate))


@dataclass(frozen=True)
class Limiters:
    """The three limiters, each with storage of its own."""

    auth_failures: RateLimiter  # per client address, charged on failed authentication
    principal: RateLimiter  # per authenticated principal, every authenticated request
    decision: RateLimiter  # per (principal, incident), decisions only


def build_limiters(settings, clock: Callable[[], float] = time.monotonic) -> Limiters:
    return Limiters(
        auth_failures=RateLimiter(
            settings.rate_limit_auth_failures_per_minute,
            settings.rate_limit_max_tracked_clients, clock),
        principal=RateLimiter(
            settings.rate_limit_principal_per_minute,
            settings.rate_limit_max_tracked_keys, clock),
        decision=RateLimiter(
            settings.rate_limit_decision_per_minute,
            settings.rate_limit_max_tracked_keys, clock),
    )


def rate_limited(retry_after: int, *, audited: bool = False) -> ApiError:
    error = ApiError(
        429,
        "rate_limited",
        "Too many requests. Retry later.",
        headers={"Retry-After": str(retry_after)},
    )
    error.audited = audited
    return error


def client_key(request: Request) -> str:
    """The client address as a bucket key.

    uvicorn decides whom to believe about forwarded addresses; this only
    validates and normalises what it left in `request.client`. IPv4-mapped
    IPv6 is treated as IPv4, other IPv6 is grouped by /64 (one subscriber
    holds a whole /64), and anything that is not an address shares one key,
    so garbage cannot create buckets.
    """
    host = request.client.host if request.client else None
    try:
        address = ipaddress.ip_address(host)
    except (ValueError, TypeError):
        return UNKNOWN_CLIENT
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        network = ipaddress.IPv6Network((address, 64), strict=False)
        return f"{network.network_address}/64"
    return str(address)
