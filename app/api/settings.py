"""Settings for the API layer.

Defaults are the safe ones. A variable that starts with API_ but names no
setting is refused, so a misspelt security setting can never be silently
ignored.
"""

import re
from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field, field_validator

ENV_PREFIX = "API_"
_ENVIRONMENT = re.compile(r"^[a-z][a-z0-9-]{0,31}$")


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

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
    # Interactive docs and the OpenAPI schema are off unless asked for.
    expose_docs: bool = False

    @field_validator("environments", mode="before")
    @classmethod
    def _split_environments(cls, value):
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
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
