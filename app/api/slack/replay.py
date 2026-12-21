"""A replay cache for verified Slack requests.

It answers one question: has this exact signed request been seen before? It
stops the same signed delivery being processed twice. It does not stop a
decision being executed twice; that is the decision claim's job, and neither
replaces the other.

Rules, each pinned by a test:

- It is consulted only after the signature has been verified, so a forged
  signature can never fill it or push a real entry out.
- It never holds a signature. `digest_of` turns a verified signature
  (`v0=` plus 64 lowercase hex characters) into its SHA-256, and the cache
  sees only that. Input of any other shape raises ValueError and changes
  nothing.
- Check and insert are one atomic step under a lock, so two threads carrying
  the same request cannot both be told it is new.
- Entries expire on a monotonic clock, `ttl` seconds after they were
  recorded. A duplicate neither refreshes nor extends an entry. The default
  is twice the signature window plus a margin, because a timestamp may be
  that far ahead of or behind the server's clock, so a request is never
  accepted again merely because its entry expired while its timestamp was
  still valid.
- It is bounded. With a fixed ttl and a monotonic clock, insertion order is
  expiry order, so expired entries are purged from the front, and when the
  cache is full the oldest entry is evicted: always the same one.
"""

import hashlib
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

DEFAULT_TTL_SECONDS = 660.0
DEFAULT_MAX_ENTRIES = 10_000
MARGIN_SECONDS = 60

_SIGNATURE = re.compile(r"v0=[0-9a-f]{64}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def ttl_for_skew(skew_seconds: int) -> float:
    """How long to remember a request, given the signature window in use."""
    if type(skew_seconds) is not int or skew_seconds < 1:
        raise ValueError("skew_seconds must be an integer of at least 1.")
    return float(2 * skew_seconds + MARGIN_SECONDS)


def digest_of(signature: str) -> str:
    """The SHA-256 of a verified Slack signature, or ValueError."""
    if type(signature) is not str or _SIGNATURE.fullmatch(signature) is None:
        raise ValueError("Not a Slack signature.")
    return hashlib.sha256(signature.encode("ascii")).hexdigest()


def _positive_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and value == value  # not NaN
        and 0 < value < float("inf")
    )


class ReplayCache:
    def __init__(
        self,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not _positive_number(ttl_seconds):
            raise ValueError("ttl_seconds must be a positive number.")
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("max_entries must be an integer of at least 1.")
        if not callable(clock):
            raise ValueError("clock must be callable.")
        self._ttl = float(ttl_seconds)
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        # digest -> expiry time; oldest first.
        self._entries: OrderedDict[str, float] = OrderedDict()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __contains__(self, digest: object) -> bool:
        """Whether a live entry exists. Never changes the cache."""
        if type(digest) is not str:
            return False
        with self._lock:
            expires = self._entries.get(digest)
            return expires is not None and expires > self._clock()

    def first_seen(self, digest: str) -> bool:
        """True the first time a digest is seen, False for a replay.

        Raises ValueError, changing nothing, unless `digest` is 64 lowercase
        hex characters.
        """
        if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
            raise ValueError("Not a digest.")
        with self._lock:
            self._purge(self._clock())
            if digest in self._entries:
                return False
            while len(self._entries) >= self._max_entries:
                self._entries.popitem(last=False)
            self._entries[digest] = self._clock() + self._ttl
            return True

    def _purge(self, now: float) -> None:
        while self._entries:
            digest, expires = next(iter(self._entries.items()))
            if expires > now:
                break
            del self._entries[digest]
