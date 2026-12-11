"""API-key authentication, from a file, failing closed.

A key is a random bearer token, `adp_` plus 43 URL-safe characters. Only
its sha256 is stored. Tokens carry 256 bits of randomness, so a plain
hash is enough; a slow password hash would protect nothing here.

The key file is JSON:

    {
      "principals": {"alice": {"roles": ["operator"]}},
      "keys": [
        {"key_id": "alice-1", "principal": "alice", "sha256": "<64 hex>",
         "expires_at": "2027-03-01T00:00:00Z", "disabled": false}
      ]
    }

`expires_at` and `disabled` are optional. An empty `keys` list is valid and
means nobody can authenticate, which is how every key is revoked at once.

Failing closed:

- A file is validated completely into a new, immutable key set. Only a set
  that passed becomes active, so a partly loaded set can never be used.
- If the file is missing, unreadable or invalid, authentication is denied
  for everyone. The last good key set is not kept.
- The file is re-read at most once a second and only a changed file is
  parsed again, so a corrected file restores authentication without a
  restart, and a revoked key stops working without one.
- Callers see one 401 whatever the reason. The reason, as a short code and
  a position, goes to the log. Nothing from the file and no token is ever
  logged.

Identities without a token (E1): `principal_for(id)` answers only for a
principal that has at least one active key. Disabling or expiring every
key of a principal therefore also ends anything granted through that
principal, such as Slack approval. The same file backs both, so a typo
that makes this file invalid denies those identities as well, not only
API calls.
"""

import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Request

from app.api.auth import ROLES, Principal, unauthorized

logger = logging.getLogger("app.api")

TOKEN_PREFIX = "adp_"
RELOAD_INTERVAL_SECONDS = 1.0
MAX_FILE_BYTES = 1_048_576
MAX_KEYS = 1000

_TOKEN = re.compile(r"^adp_[A-Za-z0-9_-]{43}$")
PRINCIPAL_PATTERN = re.compile(r"^[A-Za-z0-9._@:-]{1,128}$")
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class KeyFileError(Exception):
    """The key file is not valid. `reason` is a code, `where` a position."""

    def __init__(self, reason: str, where: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.where = where


@dataclass(frozen=True)
class KeyEntry:
    key_id: str
    principal: str
    sha256: str
    expires_at: datetime | None
    disabled: bool

    def active(self, now: datetime) -> bool:
        return not self.disabled and (self.expires_at is None or now < self.expires_at)


@dataclass(frozen=True)
class KeySet:
    principals: tuple[tuple[str, frozenset[str]], ...]
    keys: tuple[KeyEntry, ...]

    def roles_of(self, principal: str) -> frozenset[str]:
        for name, roles in self.principals:
            if name == principal:
                return roles
        return frozenset()

    def approvers(self, now: datetime) -> frozenset[str]:
        active = {k.principal for k in self.keys if k.active(now)}
        return frozenset(
            name for name, roles in self.principals
            if "approver" in roles and name in active
        )

    def active_roles(self, principal: str, now: datetime) -> frozenset[str] | None:
        """Roles of a declared principal that holds at least one active key.

        None for an unknown principal, or one whose keys are all disabled or
        expired. (`roles_of` cannot say: it returns an empty set for both.)
        """
        if not any(k.principal == principal and k.active(now) for k in self.keys):
            return None
        for name, roles in self.principals:
            if name == principal:
                return roles
        return None


def generate_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def no_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise KeyFileError("duplicate_field")
        result[key] = value
    return result


def strict_object(value: Any, allowed: set[str], required: set[str], where: str) -> dict:
    if not isinstance(value, dict) or set(value) - allowed or required - set(value):
        raise KeyFileError("invalid_structure", where)
    return value


def parse_expiry(value: Any, where: str) -> datetime:
    if not isinstance(value, str):
        raise KeyFileError("invalid_expiry", where)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise KeyFileError("invalid_expiry", where) from None
    if parsed.tzinfo is None:
        raise KeyFileError("invalid_expiry", where)
    return parsed.astimezone(timezone.utc)


def parse_key_file(raw: bytes) -> KeySet:
    """Validate a whole key file into a key set, or raise KeyFileError."""
    if len(raw) > MAX_FILE_BYTES:
        raise KeyFileError("file_too_large")
    try:
        data = json.loads(raw, object_pairs_hook=no_duplicate_fields)
    except KeyFileError:
        raise
    except (ValueError, UnicodeDecodeError):
        raise KeyFileError("invalid_json") from None
    data = strict_object(data, {"principals", "keys"}, {"principals", "keys"}, "file")

    principals: list[tuple[str, frozenset[str]]] = []
    names: set[str] = set()
    if not isinstance(data["principals"], dict):
        raise KeyFileError("invalid_structure", "principals")
    for name, spec in data["principals"].items():
        where = "principals"
        if not isinstance(name, str) or not PRINCIPAL_PATTERN.fullmatch(name):
            raise KeyFileError("invalid_principal", where)
        spec = strict_object(spec, {"roles"}, {"roles"}, where)
        roles = spec["roles"]
        if (
            not isinstance(roles, list)
            or not roles
            or not all(isinstance(r, str) for r in roles)
            or len(set(roles)) != len(roles)
            or not set(roles) <= ROLES
        ):
            raise KeyFileError("invalid_roles", where)
        names.add(name)
        principals.append((name, frozenset(roles)))

    if not isinstance(data["keys"], list) or len(data["keys"]) > MAX_KEYS:
        raise KeyFileError("invalid_structure", "keys")
    keys: list[KeyEntry] = []
    ids: set[str] = set()
    hashes: set[str] = set()
    for index, item in enumerate(data["keys"]):
        where = f"keys[{index}]"
        item = strict_object(
            item,
            {"key_id", "principal", "sha256", "expires_at", "disabled"},
            {"key_id", "principal", "sha256"},
            where,
        )
        key_id, principal, digest = item["key_id"], item["principal"], item["sha256"]
        if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
            raise KeyFileError("invalid_key", where)
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise KeyFileError("invalid_key", where)
        if not isinstance(principal, str) or principal not in names:
            raise KeyFileError("unknown_principal", where)
        disabled = item.get("disabled", False)
        if not isinstance(disabled, bool):
            raise KeyFileError("invalid_key", where)
        if key_id in ids:
            raise KeyFileError("duplicate_key_id", where)
        if digest in hashes:
            raise KeyFileError("duplicate_key_hash", where)
        ids.add(key_id)
        hashes.add(digest)
        expires = parse_expiry(item["expires_at"], where) if "expires_at" in item else None
        keys.append(KeyEntry(key_id, principal, digest, expires, disabled))
    return KeySet(tuple(principals), tuple(keys))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ApiKeyAuthenticator:
    """Authenticates `Authorization: Bearer adp_...` against a key file."""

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
        self._keyset: KeySet | None = None  # None means deny everyone
        self._digest: str | None = None  # of the file content last examined
        self._checked_at: float | None = None
        self._last_denial: tuple[str, str, str | None] | None = None
        self._refresh()

    # ---- loading ----

    def _refresh(self) -> None:
        """Re-read the file if the interval has passed and apply what it says."""
        with self._lock:
            now = self._monotonic()
            if self._checked_at is not None and now - self._checked_at < self._interval:
                return
            self._checked_at = now
            try:
                raw = self._path.read_bytes()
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
                keyset = parse_key_file(raw)  # complete, or it raises
            except KeyFileError as error:
                self._deny(error.reason, error.where, digest)
                return
            self._keyset = keyset
            self._digest = digest
            if self._last_denial is not None:
                logger.info("API key file is valid again; authentication restored.")
            self._last_denial = None

    def _deny(self, reason: str, where: str, digest: str | None) -> None:
        """Deny everyone. The last good key set is not kept."""
        self._keyset = None
        self._digest = digest
        denial = (reason, where, digest)
        if denial != self._last_denial:  # once per cause, not once a second
            logger.error(
                "API key file is not usable (%s%s); all authentication is "
                "refused until it is fixed.",
                reason,
                f" at {where}" if where else "",
            )
        self._last_denial = denial

    # ---- the Authenticator interface ----

    def authenticate(self, request: Request) -> Principal:
        self._refresh()
        keyset = self._keyset
        headers = request.headers.getlist("authorization")
        if keyset is None or len(headers) != 1:
            raise unauthorized()
        scheme, _, token = headers[0].partition(" ")
        if scheme.lower() != "bearer" or not _TOKEN.fullmatch(token):
            raise unauthorized()
        presented = hash_token(token)
        matched: KeyEntry | None = None
        for entry in keyset.keys:  # compare every entry, whatever the outcome
            if hmac.compare_digest(entry.sha256, presented):
                matched = entry
        if matched is None or not matched.active(self._clock()):
            raise unauthorized()
        return Principal(matched.principal, keyset.roles_of(matched.principal))

    def known_approvers(self) -> frozenset[str]:
        self._refresh()
        keyset = self._keyset
        return frozenset() if keyset is None else keyset.approvers(self._clock())

    def principal_for(self, principal_id: str) -> Principal | None:
        self._refresh()
        keyset = self._keyset
        if keyset is None or type(principal_id) is not str:
            return None
        roles = keyset.active_roles(principal_id, self._clock())
        if roles is None:
            return None
        return Principal(principal_id, roles)
