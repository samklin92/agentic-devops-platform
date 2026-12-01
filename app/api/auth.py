"""Who is calling, and what they may do.

This module defines the interface, not a way to log in. The app is built
with an `Authenticator`; until one is given (3.3 adds static API keys) the
default refuses every request, so an app that was never configured cannot
be used by accident.

Roles: `viewer` reads, `operator` opens incidents, `approver` decides them.
A principal sees only the incidents it created or may decide.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Literal, Protocol

from fastapi import Depends, Request

from app.api.errors import ApiError

Role = Literal["viewer", "operator", "approver"]
ROLES = frozenset({"viewer", "operator", "approver"})
_MAX_ID_LENGTH = 128


@dataclass(frozen=True)
class Principal:
    id: str
    roles: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise ValueError("A principal needs an id.")
        if len(self.id) > _MAX_ID_LENGTH:
            raise ValueError("A principal id is too long.")
        roles = frozenset(self.roles)
        if not roles <= ROLES:
            raise ValueError("Unknown role.")
        object.__setattr__(self, "roles", roles)


class Authenticator(Protocol):
    def authenticate(self, request: Request) -> Principal:
        """Return the caller, or raise ApiError(401). Never reveal why."""
        ...

    def known_approvers(self) -> frozenset[str]:
        """Ids of the principals who hold the approver role."""
        ...


def unauthorized() -> ApiError:
    return ApiError(
        401,
        "unauthorized",
        "Authentication is required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


class DenyAllAuthenticator:
    """The default: nobody is authenticated."""

    def authenticate(self, request: Request) -> Principal:
        raise unauthorized()

    def known_approvers(self) -> frozenset[str]:
        return frozenset()


def current_principal(request: Request) -> Principal:
    return request.app.state.authenticator.authenticate(request)


def require_role(role: str) -> Callable[..., Principal]:
    if role not in ROLES:
        raise ValueError("Unknown role.")

    def dependency(principal: Principal = Depends(current_principal)) -> Principal:
        if role not in principal.roles:
            raise ApiError(403, "forbidden", "You may not do that.")
        return principal

    return dependency


def has_any_role(principal: Principal, roles: Iterable[str]) -> bool:
    return bool(principal.roles & frozenset(roles))
