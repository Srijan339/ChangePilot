"""Change request approval and rejection endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.requests import to_change_request_response
from app.dependencies import get_approval_service, get_store, require_roles
from app.schemas.approvals import ApprovalDecisionRequest
from app.schemas.requests import ChangeRequestResponse
from app.security import (
    APPROVAL_DECISION_ROLES,
    Permission,
    Principal,
    authorize_tenant_resource,
    tenant_list_filter,
)
from app.services.approval_service import ApprovalService
from app.store import RequestNotFoundError, SnapshotStore

router = APIRouter(prefix="/api/v1/requests", tags=["approvals"])


@router.post("/{request_id}/approve", response_model=ChangeRequestResponse)
def approve_change_request(
    request_id: str,
    payload: ApprovalDecisionRequest,
    principal: Principal = Depends(
        require_roles(*APPROVAL_DECISION_ROLES, action="approve change request")
    ),
    service: ApprovalService = Depends(get_approval_service),
    store: SnapshotStore = Depends(get_store),
) -> ChangeRequestResponse:
    request = store.get_change_request(request_id, tenant_id=tenant_list_filter(principal, None))
    if request is None:
        raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
    authorize_tenant_resource(principal, request.tenant_id, permission=Permission.TENANT_APPROVE)
    record, decision = service.approve(request_id, payload, principal=principal)
    return to_change_request_response(record, decision)


@router.post("/{request_id}/reject", response_model=ChangeRequestResponse)
def reject_change_request(
    request_id: str,
    payload: ApprovalDecisionRequest,
    principal: Principal = Depends(
        require_roles(*APPROVAL_DECISION_ROLES, action="reject change request")
    ),
    service: ApprovalService = Depends(get_approval_service),
    store: SnapshotStore = Depends(get_store),
) -> ChangeRequestResponse:
    request = store.get_change_request(request_id, tenant_id=tenant_list_filter(principal, None))
    if request is None:
        raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
    authorize_tenant_resource(principal, request.tenant_id, permission=Permission.TENANT_APPROVE)
    record, decision = service.reject(request_id, payload, principal=principal)
    return to_change_request_response(record, decision)
