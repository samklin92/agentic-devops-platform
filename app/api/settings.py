"""Settings for the API layer.

Defaults are the safe ones. A variable that starts with API_ but names no
setting is refused, so a misspelt security setting can never be silently
ignored.
"""

from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field

ENV_PREFIX = "API_"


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
    max_body_bytes: int = Field(default=16_384, ge=1_024, le=1_048_576)
    # Four-eyes approval: the creator of an incident cannot decide it.
    allow_self_approval: bool = False
    # Interactive docs and the OpenAPI schema are off unless asked for.
    expose_docs: bool = False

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
