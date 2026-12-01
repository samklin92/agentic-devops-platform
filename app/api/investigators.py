"""The specialist investigators the API gives the Supervisor graph.

They are built once, at startup, and shared by every worker thread. That
is safe because of what they hold, and the tests check it:

- The Kubernetes, Observability and Security investigators close over
  nothing but a tools provider or session factory. Each investigation
  opens its own MCP session, which for the stdio provider is a subprocess
  of its own, and closes it afterwards.
- The modules on this path keep only read-only constants (allowlists,
  thresholds, wording).
- The default mapping passes no embedding model. A shared model object
  would be shared across threads, and sentence-transformers does not
  promise thread-safe inference, so adding one needs a lock or one model
  per thread, decided and tested then.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import get_args

from app.state.models import SpecialistName
from app.supervisor.investigators import Investigator

SPECIALIST_NAMES = frozenset(get_args(SpecialistName))


def validate_investigators(
    investigators: Mapping[str, Investigator],
) -> Mapping[str, Investigator]:
    """Check a mapping and return a read-only copy of it."""
    if not investigators:
        raise ValueError("At least one investigator is required.")
    unknown = sorted(set(investigators) - SPECIALIST_NAMES)
    if unknown:
        raise ValueError(f"Unknown specialists: {unknown}")
    broken = sorted(name for name, fn in investigators.items() if not callable(fn))
    if broken:
        raise ValueError(f"Investigators must be callable: {broken}")
    return MappingProxyType(dict(investigators))


def default_investigators() -> Mapping[str, Investigator]:
    """The three specialists, backed by the simulated MCP servers over stdio."""
    # Imported here so that code which injects its own investigators does
    # not load the agent stack.
    from app.supervisor.kubernetes_bridge import build_kubernetes_investigator
    from app.supervisor.mcp_tools import (
        stdio_observability_investigator,
        stdio_security_investigator,
        stdio_tools_provider,
    )

    return validate_investigators(
        {
            "kubernetes": build_kubernetes_investigator(stdio_tools_provider()),
            "observability": stdio_observability_investigator(),
            "security": stdio_security_investigator(),
        }
    )
