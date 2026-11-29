"""Centralized role-based access control (RBAC) enforcement for ChangePilot."""

from __future__ import annotations

from typing import Iterable

from app.security.principal import Permission, Principal
from app.security.roles import ALL_RECOGNIZED_ROLES, Role


class AuthorizationError(PermissionError):
    """Raised when an authenticated principal lacks required RBAC permissions (HTTP 403)."""


def authorize_tenant_resource(
    principal: Principal,
    tenant_id: str,
    *,
    permission: Permission = Permission.TENANT_READ,
    allow_cross_tenant_read: bool = False,
) -> None:
    """Authorize a persisted resource after role checks, without trusting client tenant input."""
    if (
        principal.tenant_scope == tenant_id
        and principal.has_permission(permission)
    ):
        return
    if (
        permission is Permission.TENANT_READ
        and allow_cross_tenant_read
        and principal.has_permission(Permission.CROSS_TENANT_READ)
    ):
        return
    raise AuthorizationError("Access denied for tenant-scoped resource.")


def tenant_list_filter(principal: Principal, requested_tenant_id: str | None) -> str | None:
    """Resolve list SQL scope. Client filters can narrow trusted scope, never widen it."""
    if principal.has_permission(Permission.CROSS_TENANT_READ):
        return requested_tenant_id
    if not principal.tenant_scope or not principal.has_permission(Permission.TENANT_READ):
        raise AuthorizationError("Tenant-scoped access requires a verified tenant identity.")
    if requested_tenant_id is not None and requested_tenant_id != principal.tenant_scope:
        # Returning an impossible scope keeps the response empty without exposing tenant data.
        return "__changepilot_unauthorized_tenant_filter__"
    return principal.tenant_scope


READ_ALLOWED_ROLES: tuple[Role, ...] = tuple(sorted(ALL_RECOGNIZED_ROLES, key=lambda r: r.value))
REQUEST_CREATE_ROLES: tuple[Role, ...] = (Role.REQUESTER,)
REQUEST_PREVIEW_ROLES: tuple[Role, ...] = (Role.REQUESTER, Role.APPROVER, Role.OPERATOR)
APPROVAL_DECISION_ROLES: tuple[Role, ...] = (Role.APPROVER,)
OPERATOR_ACTION_ROLES: tuple[Role, ...] = (Role.OPERATOR,)
READINESS_DIAGNOSTIC_ROLES: tuple[Role, ...] = (Role.OPERATOR, Role.ADMIN)


def authorize_principal(
    principal: Principal,
    allowed_roles: Iterable[Role],
    *,
    action: str,
) -> Principal:
    """Verify that the server-derived principal holds at least one allowed role; fail closed."""
    allowed = tuple(allowed_roles)
    if not principal.roles or not principal.has_any_role(allowed):
        expected = ", ".join(role.value for role in allowed)
        raise AuthorizationError(
            f"Access denied for {action}: missing required ChangePilot role ({expected})."
        )
    return principal
