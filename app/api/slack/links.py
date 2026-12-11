"""Slack identity links: which Slack user may act as which principal.

A link says only "this Slack identity is that principal". It is not a
permission. Whether the principal exists, still has an active API key and
holds the approver role is decided afterwards, on every interaction, by
`Authenticator.principal_for` and the role check. This module never reads the
key file and never decides who may approve.

The link file is JSON, as strict as the API-key file:

    {
      "links": [
        {"link_id": "alice-slack-1", "team_id": "T012ABCDE",
         "user_id": "U012ABCDE", "principal": "alice",
         "expires_at": "2027-06-01T00:00:00Z", "disabled": false}
      ]
    }

`expires_at` and `disabled` are optional. An empty `links` list is valid and
means nobody can act through Slack. A principal may have several links. A
Slack identity, the pair (`team_id`, `user_id`), may appear once, so it can
never map to two principals. Matching is exact and case-sensitive on those two
ids; email addresses and display names are never used.

Failing closed, exactly as for the key file:

- A file is validated completely into a new, immutable link set. Only a set
  that passed becomes active, and it replaces the previous one in a single
  assignment, so a request sees the old set or the new set, never a mixture.
- If the file is missing, unreadable or invalid, every lookup answers
  `links_unavailable`. The last good set is not kept.
- The file is read once per refresh; the digest and the parse use those same
  bytes. It is re-read at most once a second and only a changed file is parsed
  again, so a corrected file restores service without a restart and a removed
  link stops working without one.
- The reason, as a short code and a position, goes to the log. Slack ids,
  principals and link ids from the file are never logged.
"""

import hashlib
import json
import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from app.api.apikeys import (
    MAX_FILE_BYTES,
    PRINCIPAL_PATTERN,
    RELOAD_INTERVAL_SECONDS,
    KeyFileError,
    no_duplicate_fields,
    parse_expiry,
    strict_object,
)

logger = logging.getLogger("app.api")

MAX_LINKS = 1000

_LINK_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_TEAM_ID = re.compile(r"[TE][A-Z0-9]{2,63}")
_USER_ID = re.compile(r"[UW][A-Z0-9]{2,63}")

LinkStatus = Literal["linked", "unlinked", "link_inactive", "links_unavailable"]
_STATUSES = frozenset({"linked", "unlinked", "link_inactive", "links_unavailable"})


@dataclass(frozen=True)
class LinkEntry:
    link_id: str
    team_id: str
    user_id: str
    principal: str
    expires_at: datetime | None
    disabled: bool

    def active(self, now: datetime) -> bool:
        return not self.disabled and (self.expires_at is None or now < self.expires_at)


@dataclass(frozen=True)
class LinkSet:
    links: tuple[LinkEntry, ...]

    def find(self, team_id: str, user_id: str) -> LinkEntry | None:
        for entry in self.links:
            if entry.team_id == team_id and entry.user_id == user_id:
                return entry
        return None


@dataclass(frozen=True)
class LinkResult:
    """The answer to "which principal is this Slack identity?".

    `principal` is set exactly when `status` is "linked".
    """

    status: LinkStatus
    principal: str | None = None

    def __post_init__(self) -> None:
        if self.status not in _STATUSES:
            raise ValueError("Unknown link status.")
        if self.status == "linked":
            if type(self.principal) is not str or not self.principal:
                raise ValueError("A linked result needs a principal.")
        elif self.principal is not None:
            raise ValueError("Only a linked result carries a principal.")


def parse_link_file(raw: bytes) -> LinkSet:
    """Validate a whole link file into a link set, or raise KeyFileError."""
    if len(raw) > MAX_FILE_BYTES:
        raise KeyFileError("file_too_large")
    try:
        data = json.loads(raw, object_pairs_hook=no_duplicate_fields)
    except KeyFileError:
        raise
    except (ValueError, UnicodeDecodeError):
        raise KeyFileError("invalid_json") from None
    data = strict_object(data, {"links"}, {"links"}, "file")

    items = data["links"]
    if not isinstance(items, list) or len(items) > MAX_LINKS:
        raise KeyFileError("invalid_structure", "links")
    links: list[LinkEntry] = []
    ids: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    for index, item in enumerate(items):
        where = f"links[{index}]"
        item = strict_object(
            item,
            {"link_id", "team_id", "user_id", "principal", "expires_at", "disabled"},
            {"link_id", "team_id", "user_id", "principal"},
            where,
        )
        link_id, team_id = item["link_id"], item["team_id"]
        user_id, principal = item["user_id"], item["principal"]
        if not isinstance(link_id, str) or not _LINK_ID.fullmatch(link_id):
            raise KeyFileError("invalid_link", where)
        if not isinstance(team_id, str) or not _TEAM_ID.fullmatch(team_id):
            raise KeyFileError("invalid_slack_id", where)
        if not isinstance(user_id, str) or not _USER_ID.fullmatch(user_id):
            raise KeyFileError("invalid_slack_id", where)
        if not isinstance(principal, str) or not PRINCIPAL_PATTERN.fullmatch(principal):
            raise KeyFileError("invalid_principal", where)
        disabled = item.get("disabled", False)
        if not isinstance(disabled, bool):
            raise KeyFileError("invalid_link", where)
        pair = (team_id, user_id)
        if link_id in ids:
            raise KeyFileError("duplicate_link_id", where)
        if pair in pairs:
            raise KeyFileError("duplicate_slack_identity", where)
        ids.add(link_id)
        pairs.add(pair)
        expires = parse_expiry(item["expires_at"], where) if "expires_at" in item else None
        links.append(LinkEntry(link_id, team_id, user_id, principal, expires, disabled))
    return LinkSet(tuple(links))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SlackLinks:
    """Resolves a Slack identity to a principal id, from a link file."""

    def __init__(
        self,
        path: str | Path,
        *,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        interval: float | None = None,
    ) -> None:
        self._path = Path(path)
        self._clock = clock
        self._monotonic = monotonic
        self._interval = RELOAD_INTERVAL_SECONDS if interval is None else interval
        self._lock = threading.Lock()
        self._links: LinkSet | None = None  # None means every lookup is unavailable
        self._digest: str | None = None  # of the file content last examined
        self._checked_at: float | None = None
        self._last_denial: tuple[str, str, str | None] | None = None
        self._refresh()

    # ---- loading ----

    def _read(self) -> bytes:
        return self._path.read_bytes()

    def _refresh(self) -> None:
        """Re-read the file if the interval has passed and apply what it says."""
        with self._lock:
            now = self._monotonic()
            if self._checked_at is not None and now - self._checked_at < self._interval:
                return
            self._checked_at = now
            try:
                raw = self._read()
            except FileNotFoundError:
                self._deny("file_missing", "", None)
                return
            except OSError:
                self._deny("file_unreadable", "", None)
                return
            digest = hashlib.sha256(raw).hexdigest()
            if digest == self._digest:
                return
            try:
                links = parse_link_file(raw)  # complete, or it raises
            except KeyFileError as error:
                self._deny(error.reason, error.where, digest)
                return
            self._links = links
            self._digest = digest
            if self._last_denial is not None:
                logger.info("Slack link file is valid again; Slack approvals restored.")
            self._last_denial = None

    def _deny(self, reason: str, where: str, digest: str | None) -> None:
        """Refuse every lookup. The last good set is not kept."""
        self._links = None
        self._digest = digest
        denial = (reason, where, digest)
        if denial != self._last_denial:  # once per cause, not once a second
            logger.error(
                "Slack link file is not usable (%s%s); all Slack approvals are "
                "refused until it is fixed.",
                reason,
                f" at {where}" if where else "",
            )
        self._last_denial = denial

    # ---- lookup ----

    def resolve(self, team_id: str, user_id: str) -> LinkResult:
        self._refresh()
        links = self._links
        if links is None:
            return LinkResult("links_unavailable")
        if type(team_id) is not str or type(user_id) is not str:
            return LinkResult("unlinked")
        entry = links.find(team_id, user_id)
        if entry is None:
            return LinkResult("unlinked")
        if not entry.active(self._clock()):
            return LinkResult("link_inactive")
        return LinkResult("linked", entry.principal)
