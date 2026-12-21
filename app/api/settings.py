"""Settings for the API layer.

Defaults are the safe ones. A variable that starts with API_ but names no
setting is refused, so a misspelt security setting can never be silently
ignored.
"""

import ipaddress
import re
from collections.abc import Mapping

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)

from app.api.slack.ids import APP_ID_PATTERN, TEAM_ID_PATTERN
from app.api.slack.signing import MAX_SKEW_SECONDS

ENV_PREFIX = "API_"
_ENVIRONMENT = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


class Settings(BaseModel):
    # Validation errors name the field and the reason but never echo the
    # supplied value, so a rejected secret cannot reach a log.
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    registry_db_path: str = Field(default="data/registry.sqlite", min_length=1)
    checkpoint_db_path: str = Field(default="data/checkpoints.sqlite", min_length=1)
    # Jobs that run at once.
    worker_count: int = Field(default=4, ge=1, le=64)
    # Accepted jobs that may wait for a worker. Past workers + queue the API
    # answers 503 and accepts nothing.
    queue_limit: int = Field(default=8, ge=0, le=1024)
    retry_after_seconds: int = Field(default=5, ge=1, le=3600)
    # How long a decision request waits for the decision to be applied. Past
    # this the answer is 202 and the decision carries on in the background.
    decision_timeout_seconds: int = Field(default=30, ge=1, le=300)
    max_body_bytes: int = Field(default=16_384, ge=1_024, le=1_048_576)
    # The environments an incident may name. Anything else is refused.
    environments: tuple[str, ...] = ("production", "staging", "development")
    # Four-eyes approval: the creator of an incident cannot decide it.
    allow_self_approval: bool = False
    # The API-key file. Unset means nobody can authenticate.
    api_keys_path: str | None = Field(default=None, min_length=1)
    # Rate limits. Every limit is a token bucket whose size is the per-minute
    # figure, held in memory, which is why the server runs ONE process.
    rate_limit_auth_failures_per_minute: int = Field(default=10, ge=1, le=10_000)
    rate_limit_principal_per_minute: int = Field(default=120, ge=1, le=100_000)
    rate_limit_decision_per_minute: int = Field(default=10, ge=1, le=10_000)
    # Hard caps on how many buckets each limiter remembers. Failed
    # authentication is keyed by client address, which an attacker controls,
    # so that limiter has a cap and a table of its own.
    rate_limit_max_tracked_clients: int = Field(default=10_000, ge=100, le=1_000_000)
    rate_limit_max_tracked_keys: int = Field(default=10_000, ge=100, le=1_000_000)
    # Used by the server entry point (serve.py), not by the app.
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    # Proxies whose X-Forwarded-For uvicorn may believe. Empty means none.
    # "*" is refused: it lets any caller choose the address the limiter sees.
    forwarded_allow_ips: tuple[str, ...] = ()
    # Interactive docs and the OpenAPI schema are off unless asked for.
    expose_docs: bool = False
    # Slack approvals (M4). Nothing reads these until the Slack route exists;
    # they are validated now so a bad value fails at startup.
    # The signing secret. Never shown in repr, logs or error messages.
    slack_signing_secret: SecretStr | None = None
    # Workspaces whose interactions are accepted, as exact team ids.
    slack_team_ids: tuple[str, ...] = ()
    # The Slack identity-link file. Unset means nobody is linked.
    slack_links_path: str | None = Field(default=None, min_length=1)
    # How old a signed request may be. Slack's own limit is 300 seconds, and a
    # larger value is refused, never clamped.
    slack_max_timestamp_skew_seconds: int = Field(default=300, ge=1, le=MAX_SKEW_SECONDS)
    # Slack is off unless asked for.
    slack_enabled: bool = False
    # The Slack app whose interactions are accepted.
    slack_app_id: str | None = None
    # The time one interaction may take before Slack is answered.
    slack_ack_budget_seconds: float = Field(default=2.0, ge=0.5, le=2.5)
    # Body allowance for the interaction path only.
    slack_max_body_bytes: int = Field(default=65_536, ge=1_024, le=1_048_576)
    # The pool that posts replies to Slack. Capacity is running plus waiting.
    slack_responder_workers: int = Field(default=2, ge=1, le=8)
    slack_responder_capacity: int = Field(default=32, ge=4, le=256)

    @field_validator("environments", mode="before")
    @classmethod
    def _split_environments(cls, value):
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("host")
    @classmethod
    def _check_host(cls, value: str) -> str:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            if not _HOST.fullmatch(value):
                raise ValueError("host is an address or a plain host name.") from None
        return value

    @field_validator("forwarded_allow_ips", mode="before")
    @classmethod
    def _split_forwarded(cls, value):
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("forwarded_allow_ips")
    @classmethod
    def _check_forwarded(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for entry in value:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                raise ValueError(
                    "forwarded_allow_ips lists addresses or networks; '*' is refused."
                ) from None
        return value

    @field_validator("environments")
    @classmethod
    def _check_environments(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("At least one environment is required.")
        for name in value:
            if not _ENVIRONMENT.fullmatch(name):
                raise ValueError("An environment is a short lowercase name.")
        if len(set(value)) != len(value):
            raise ValueError("Environments must be unique.")
        return value

    @field_validator("slack_signing_secret")
    @classmethod
    def _check_slack_secret(cls, value: SecretStr | None) -> SecretStr | None:
        # The supplied text is never echoed: the model sets
        # hide_input_in_errors, and a test pins it.
        if value is None:
            return value
        secret = value.get_secret_value()
        if (
            not 1 <= len(secret) <= 256
            or not secret.isascii()
            or not secret.isprintable()
            or secret != secret.strip()
        ):
            raise ValueError(
                "slack_signing_secret is 1 to 256 printable ASCII characters "
                "without surrounding spaces."
            )
        return value

    @field_validator("slack_team_ids", mode="before")
    @classmethod
    def _split_slack_teams(cls, value):
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("slack_team_ids")
    @classmethod
    def _check_slack_teams(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(value) > 50:
            raise ValueError("At most 50 Slack workspaces.")
        for team in value:
            if not TEAM_ID_PATTERN.fullmatch(team):
                raise ValueError("A Slack team id looks like T012ABCDE.")
        if len(set(value)) != len(value):
            raise ValueError("Slack team ids must be unique.")
        return value

    @field_validator("slack_app_id")
    @classmethod
    def _check_slack_app(cls, value: str | None) -> str | None:
        if value is not None and not APP_ID_PATTERN.fullmatch(value):
            raise ValueError("A Slack app id looks like A012ABCDE.")
        return value

    @model_validator(mode="after")
    def _check_slack_combinations(self) -> "Settings":
        # Messages name settings, never their values. A missing secret or
        # link file is not an error here: the handler refuses requests.
        if self.slack_responder_capacity < self.slack_responder_workers:
            raise ValueError(
                "slack_responder_capacity must be at least slack_responder_workers.")
        if self.slack_enabled and self.slack_app_id is None:
            raise ValueError("slack_enabled needs slack_app_id.")
        if self.slack_enabled and not self.slack_team_ids:
            raise ValueError("slack_enabled needs slack_team_ids.")
        return self

    @property
    def capacity(self) -> int:
        """The most jobs the API holds at once, running plus waiting."""
        return self.worker_count + self.queue_limit

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings":
        known = set(cls.model_fields)
        values: dict[str, str] = {}
        unknown: list[str] = []
        for key, raw in env.items():
            if not key.startswith(ENV_PREFIX):
                continue
            name = key[len(ENV_PREFIX):].lower()
            if name not in known:
                unknown.append(key)
                continue
            values[name] = raw
        if unknown:
            raise ValueError(f"Unknown settings: {sorted(unknown)}")
        return cls.model_validate(values)
