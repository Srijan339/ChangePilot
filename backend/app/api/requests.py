"""Change request endpoints (create, list, retrieve, read-only preview)."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, Query, status

from app.dependencies import (
    get_request_service,
    get_store,
    require_roles,
)
from app.schemas.approvals import ApprovalDecisionResponse
from app.schemas.requests import (
    ChangeRequestCreate,
    ChangeRequestResponse,
    PreviewRequest,
    PreviewResponse,
)
from app.security import (
    Permission,
    READ_ALLOWED_ROLES,
    REQUEST_CREATE_ROLES,
    REQUEST_PREVIEW_ROLES,
    Principal,
    authorize_tenant_resource,
    tenant_list_filter,
)
from app.services.request_service import RequestService
from app.store import (
    ApprovalDecisionRecord,
    ChangeRequestRecord,
    RequestNotFoundError,
    SnapshotStore,
)

router = APIRouter(prefix="/api/v1/requests", tags=["requests"])


def to_change_request_response(
    record: ChangeRequestRecord,
    decision: ApprovalDecisionRecord | None = None,
) -> ChangeRequestResponse:
    decision_schema = (
        ApprovalDecisionResponse(
            decision_id=decision.decision_id,
            request_id=decision.request_id,
            decision=decision.decision,
            approver_id=decision.approver_id,
            actor_type=decision.actor_type,
            actor_key=decision.actor_key,
            actor_subject=decision.actor_subject,
            actor_issuer=decision.actor_issuer,
            actor_roles=list(decision.actor_roles),
            identity_verified=decision.identity_verified,
            authentication_method=decision.authentication_method,
            reason=decision.reason,
            decided_at=decision.decided_at,
            policy_self_approval_allowed=decision.policy_self_approval_allowed,
        )
        if decision is not None
        else None
    )
    return ChangeRequestResponse(
        request_id=record.request_id,
        project_id=record.project_id,
        environment_id=record.environment_id,
        feature_id=record.feature_id,
        feature_name=record.feature_name,
        tenant_id=record.tenant_id,
        desired_enabled=record.desired_enabled,
        requested_expiry_at=record.requested_expiry_at,
        requested_duration_seconds=record.requested_duration_seconds,
        applied_at=record.applied_at,
        reason=record.reason,
        requester_id=record.requester_id,
        actor_type=record.actor_type,
        actor_key=record.actor_key,
        actor_subject=record.actor_subject,
        actor_issuer=record.actor_issuer,
        actor_roles=list(record.actor_roles),
        identity_verified=record.identity_verified,
        authentication_method=record.authentication_method,
        status=record.status,
        rollout_id=record.rollout_id,
        idempotency_key=record.idempotency_key,
        preview_summary=record.preview_summary,
        previewed_at=record.previewed_at,
        created_at=record.created_at,
        updated_at=record.updated_at,
        approval_decision=decision_schema,
    )


@router.post("", response_model=ChangeRequestResponse, status_code=status.HTTP_201_CREATED)
def create_change_request(
    payload: ChangeRequestCreate,
    principal: Principal = Depends(
        require_roles(*REQUEST_CREATE_ROLES, action="create change request")
    ),
    service: RequestService = Depends(get_request_service),
) -> ChangeRequestResponse:
    authorize_tenant_resource(principal, payload.tenant_id, permission=Permission.TENANT_REQUEST_CREATE)
    record = service.create_request(payload, principal=principal)
    return to_change_request_response(record)


@router.get("", response_model=list[ChangeRequestResponse])
def list_change_requests(
    status_filter: str | None = Query(default=None, alias="status"),
    tenant_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(
        require_roles(*READ_ALLOWED_ROLES, action="list change requests")
    ),
    store: SnapshotStore = Depends(get_store),
) -> list[ChangeRequestResponse]:
    scoped_tenant_id = tenant_list_filter(principal, tenant_id)
    records = store.list_change_requests(
        status=status_filter,
        tenant_id=scoped_tenant_id,
        limit=limit,
    )
    return [
        to_change_request_response(rec, store.get_approval_decision(rec.request_id))
        for rec in records
    ]


@router.get("/{request_id}", response_model=ChangeRequestResponse)
def get_change_request(
    request_id: str,
    principal: Principal = Depends(
        require_roles(*READ_ALLOWED_ROLES, action="retrieve change request")
    ),
    store: SnapshotStore = Depends(get_store),
) -> ChangeRequestResponse:
    scope = tenant_list_filter(principal, None)
    record = store.get_change_request(request_id, tenant_id=scope)
    if record is None:
        raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
    authorize_tenant_resource(
        principal, record.tenant_id, allow_cross_tenant_read=True
    )
    decision = store.get_approval_decision(request_id)
    return to_change_request_response(record, decision)


@router.post("/{request_id}/preview", response_model=PreviewResponse)
def preview_change_request(
    request_id: str,
    payload: PreviewRequest | None = Body(default=None),
    principal: Principal = Depends(
        require_roles(*REQUEST_PREVIEW_ROLES, action="preview change request")
    ),
    service: RequestService = Depends(get_request_service),
    store: SnapshotStore = Depends(get_store),
) -> PreviewResponse:
    scope = tenant_list_filter(principal, None)
    record = store.get_change_request(request_id, tenant_id=scope)
    if record is None:
        raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
    authorize_tenant_resource(principal, record.tenant_id)
    return service.preview_request(
        request_id,
        principal=principal,
        control_tenant_id=payload.control_tenant_id if payload else None,
    )
