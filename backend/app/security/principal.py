"""Canonical server-derived security Principal models for human and service actors."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Literal

from app.security.roles import Role


class Permission(str, Enum):
    """Explicit tenant and system permissions derived from trusted policy inputs."""

    TENANT_READ = "TENANT_READ"
    TENANT_REQUEST_CREATE = "TENANT_REQUEST_CREATE"
    TENANT_APPROVE = "TENANT_APPROVE"
    TENANT_OPERATE = "TENANT_OPERATE"
    CROSS_TENANT_READ = "CROSS_TENANT_READ"
    SYSTEM_WORKER_RUN = "SYSTEM_WORKER_RUN"
    SYSTEM_WORKER_STATUS = "SYSTEM_WORKER_STATUS"


def parse_permission(value: Any) -> Permission | None:
    if not isinstance(value, str):
        return None
    try:
        return Permission(value.strip().upper())
    except ValueError:
        return None


def build_human_actor_key(issuer: str, subject_id: str) -> str:
    """Build immutable canonical human actor key from (issuer, subject_id)."""
    clean_issuer = issuer.strip()
    clean_sub = subject_id.strip()
    if not clean_issuer or not clean_sub:
        raise ValueError("Both issuer and subject_id are required to construct actor_key.")
    return f"{clean_issuer}|{clean_sub}"


@dataclass(frozen=True)
class Principal:
    """Server-verified identity and authorization context for an API request or background worker."""

    actor_type: Literal["human", "service"]
    subject_id: str
    issuer: str
    actor_key: str
    authentication_method: str
    identity_verified: bool
    roles: tuple[Role, ...] = ()
    permissions: tuple[Permission, ...] = ()
    tenant_scope: str | None = None
    groups: tuple[str, ...] = ()
    email: str | None = None
    display_name: str | None = None

    def has_role(self, role: Role) -> bool:
        """Return True iff the principal holds the exact requested role."""
        return role in self.roles

    def has_any_role(self, allowed_roles: Iterable[Role]) -> bool:
        """Return True iff the principal holds at least one of the allowed roles."""
        allowed = frozenset(allowed_roles)
        return any(role in allowed for role in self.roles)

    def has_permission(self, permission: Permission) -> bool:
        """Return True only for an explicitly granted permission."""
        return permission in self.permissions

    @property
    def role_values(self) -> tuple[str, ...]:
        """Return canonical string names of granted roles."""
        return tuple(role.value for role in self.roles)

    def to_audit_metadata(self, *, trigger_source: str | None = None) -> dict[str, Any]:
        """Return non-secret actor attribution fields suitable for persistence and audit logs."""
        meta: dict[str, Any] = {
            "actor_type": self.actor_type,
            "actor_key": self.actor_key,
            "actor_subject": self.subject_id,
            "actor_issuer": self.issuer,
            "actor_roles": list(self.role_values),
            "identity_verified": self.identity_verified,
            "authentication_method": self.authentication_method,
        }
        if trigger_source:
            meta["trigger_source"] = trigger_source
        return meta


WORKER_SERVICE_PRINCIPAL = Principal(
    actor_type="service",
    subject_id="changepilot-expiry-worker",
    issuer="changepilot:internal",
    actor_key="service:changepilot-expiry-worker",
    authentication_method="service",
    identity_verified=False,
    roles=(Role.OPERATOR,),
    groups=(),
    email=None,
    display_name="ChangePilot Expiry Worker",
)


def make_development_principal(
    *,
    subject_id: str,
    roles: tuple[Role, ...],
    email: str | None = None,
    display_name: str | None = None,
    groups: tuple[str, ...] = (),
    tenant_scope: str | None = None,
    permissions: tuple[Permission, ...] = (),
) -> Principal:
    """Create a clearly segregated unverified development principal (never for production)."""
    issuer = "changepilot:development"
    return Principal(
        actor_type="human",
        subject_id=subject_id.strip(),
        issuer=issuer,
        actor_key=build_human_actor_key(issuer, subject_id),
        authentication_method="development",
        identity_verified=False,
        roles=roles,
        permissions=permissions,
        tenant_scope=tenant_scope,
        groups=groups,
        email=email,
        display_name=display_name,
    )
