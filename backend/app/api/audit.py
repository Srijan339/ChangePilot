"""Audit log query endpoints for ChangePilot."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.dependencies import get_store, require_roles
from app.schemas.audit import AuditEventResponse
from app.security import READ_ALLOWED_ROLES, Principal, authorize_tenant_resource, tenant_list_filter
from app.store import AuditEventRecord, RequestNotFoundError, SnapshotStore

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


def _to_audit_response(event: AuditEventRecord) -> AuditEventResponse:
    return AuditEventResponse(
        event_id=event.event_id,
        event_type=event.event_type,
        request_id=event.request_id,
        rollout_id=event.rollout_id,
        tenant_id=event.tenant_id,
        feature_id=event.feature_id,
        actor_id=event.actor_id,
        actor_type=event.actor_type,
        actor_key=event.actor_key,
        actor_subject=event.actor_subject,
        actor_issuer=event.actor_issuer,
        actor_roles=list(event.actor_roles),
        identity_verified=event.identity_verified,
        authentication_method=event.authentication_method,
        trigger_source=event.trigger_source,
        outcome=event.outcome,
        details=event.details,
        created_at=event.created_at,
    )


@router.get("", response_model=list[AuditEventResponse])
def list_audit_events(
    request_id: str | None = Query(default=None),
    rollout_id: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    tenant_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    principal: Principal = Depends(
        require_roles(*READ_ALLOWED_ROLES, action="list audit events")
    ),
    store: SnapshotStore = Depends(get_store),
) -> list[AuditEventResponse]:
    scoped_tenant_id = tenant_list_filter(principal, tenant_id)
    events = store.list_audit_events(
        request_id=request_id,
        rollout_id=rollout_id,
        event_type=event_type,
        tenant_id=scoped_tenant_id,
        limit=limit,
    )
    return [_to_audit_response(evt) for evt in events]


@router.get("/{rollout_id}", response_model=list[AuditEventResponse])
def get_rollout_audit_events(
    rollout_id: str,
    principal: Principal = Depends(
        require_roles(*READ_ALLOWED_ROLES, action="get rollout audit events")
    ),
    store: SnapshotStore = Depends(get_store),
) -> list[AuditEventResponse]:
    scope = tenant_list_filter(principal, None)
    snapshot = store.get_snapshot(rollout_id, tenant_id=scope)
    if snapshot is not None:
        authorize_tenant_resource(principal, snapshot.tenant_id, allow_cross_tenant_read=True)
    events = store.list_audit_events_for_rollout(rollout_id, tenant_id=snapshot.tenant_id if snapshot else scope)
    if not events and snapshot is None:
        raise RequestNotFoundError(f"Audit history not found for rollout_id={rollout_id!r}.")
    return [_to_audit_response(evt) for evt in events]
