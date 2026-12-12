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
from typing import Literal, NoReturn, Protocol

from fastapi import Depends, Request

from app.api.audit import emit_event
from app.api.errors import ApiError
from app.api.ratelimit import client_key, rate_limited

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

    def principal_for(self, principal_id: str) -> Principal | None:
        """The principal with this id, if it may act right now, else None.

        For identities that arrive without a credential (a verified Slack
        user linked to a principal). A principal counts only if the key
        file is valid, the principal exists and it has at least one active
        key. Never raises and never says why.
        """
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

    def principal_for(self, principal_id: str) -> Principal | None:
        return None


def refuse_unauthenticated(
    request: Request, error: ApiError, *, reason: str | None = None
) -> NoReturn:
    """Charge a failed authentication to the client's address, then refuse.

    Within the budget the caller's own 401 is raised, audited; past it the
    answer is 429. A valid login never comes through here, so one caller's
    failures cannot lock others out of a shared address. Shared by
    `current_principal` and the Slack handler, whose signature failures are
    the same kind of event. `reason`, a fixed code for the audit log only, is
    recorded on the 401 event.
    """
    retry = request.app.state.limiters.auth_failures.consume(client_key(request))
    if retry is None:
        error.audited = True
        fields = {} if reason is None else {"reason": reason}
        emit_event(request, "authentication_failed", status=401, code=error.code, **fields)
        raise error
    emit_event(request, "rate_limited", bucket="auth_failures",
               retry_after=retry, status=429)
    raise rate_limited(retry, audited=True) from None


def charge_principal(request: Request, principal: Principal) -> None:
    """Take one token from the caller's own bucket, or refuse with 429.

    Shared by `current_principal` and the Slack handler (M4), which resolves
    its principal without a token. It never touches `request.state`: the
    caller decides when `principal_id` is set, so the 429 is attributed.
    """
    retry = request.app.state.limiters.principal.consume(principal.id)
    if retry is not None:
        emit_event(request, "rate_limited", bucket="principal",
                   retry_after=retry, status=429)
        raise rate_limited(retry, audited=True)


def current_principal(request: Request) -> Principal:
    """Authenticate, then apply the limits that belong to who the caller is.

    A failed login is charged to the client's address. Within its budget it
    is answered 401; past the budget, 429. A *valid* login is never charged
    to the address and never refused because of it, so one caller's failures
    cannot lock others out of a shared address. After a successful login the
    caller's own bucket applies.
    """
    state = request.app.state
    try:
        principal = state.authenticator.authenticate(request)
    except ApiError as error:
        if error.status_code != 401:
            raise
        refuse_unauthenticated(request, error)
    request.state.principal_id = principal.id
    charge_principal(request, principal)
    return principal


def require_role(role: str) -> Callable[..., Principal]:
    if role not in ROLES:
        raise ValueError("Unknown role.")

    def dependency(principal: Principal = Depends(current_principal)) -> Principal:
        if role not in principal.roles:
            raise ApiError(403, "forbidden", "You may not do that.", reason="role_required")
        return principal

    return dependency


def has_any_role(principal: Principal, roles: Iterable[str]) -> bool:
    return bool(principal.roles & frozenset(roles))
