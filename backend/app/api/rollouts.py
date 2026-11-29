"""Rollout apply, listing, inspection, verification, and rollback endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, Query

from app.dependencies import (
    get_rollout_orchestration_service,
    get_store,
    require_roles,
)
from app.schemas.rollouts import (
    RollbackRequest,
    RolloutApplyRequest,
    RolloutExecutionResponse,
    RolloutResponse,
    RolloutVerificationResponse,
    RolloutVerifyRequest,
)
from app.security import (
    OPERATOR_ACTION_ROLES,
    READ_ALLOWED_ROLES,
    Permission,
    Principal,
    authorize_tenant_resource,
    tenant_list_filter,
)
from app.services.rollout_orchestration import (
    RolloutOrchestrationService,
    to_rollout_response,
)
from app.store import RequestNotFoundError, SnapshotStore

router = APIRouter(prefix="/api/v1", tags=["rollouts"])


@router.post(
    "/requests/{request_id}/apply",
    response_model=RolloutExecutionResponse,
)
def apply_change_request(
    request_id: str,
    payload: RolloutApplyRequest | None = Body(default=None),
    principal: Principal = Depends(
        require_roles(*OPERATOR_ACTION_ROLES, action="apply approved rollout")
    ),
    service: RolloutOrchestrationService = Depends(get_rollout_orchestration_service),
    store: SnapshotStore = Depends(get_store),
) -> RolloutExecutionResponse:
    request = store.get_change_request(request_id, tenant_id=tenant_list_filter(principal, None))
    if request is None:
        raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
    authorize_tenant_resource(principal, request.tenant_id, permission=Permission.TENANT_OPERATE)
    return service.apply_request(request_id, payload, principal=principal)


@router.get("/rollouts", response_model=list[RolloutResponse])
def list_rollouts(
    tenant_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    principal: Principal = Depends(
        require_roles(*READ_ALLOWED_ROLES, action="list rollouts")
    ),
    store: SnapshotStore = Depends(get_store),
) -> list[RolloutResponse]:
    scoped_tenant_id = tenant_list_filter(principal, tenant_id)
    snapshots = store.list_snapshots(tenant_id=scoped_tenant_id, status=status_filter)
    responses: list[RolloutResponse] = []
    for snap in snapshots:
        linked = store.get_change_request_by_rollout_id(
            snap.rollout_id, tenant_id=snap.tenant_id
        )
        responses.append(
            to_rollout_response(
                snap,
                request_id=linked.request_id if linked else None,
            )
        )
    return responses


@router.get("/rollouts/{rollout_id}", response_model=RolloutResponse)
def get_rollout(
    rollout_id: str,
    principal: Principal = Depends(
        require_roles(*READ_ALLOWED_ROLES, action="retrieve rollout")
    ),
    store: SnapshotStore = Depends(get_store),
) -> RolloutResponse:
    scope = tenant_list_filter(principal, None)
    snap = store.get_snapshot(rollout_id, tenant_id=scope)
    if snap is None:
        raise RequestNotFoundError(f"Rollout {rollout_id!r} was not found.")
    authorize_tenant_resource(principal, snap.tenant_id, allow_cross_tenant_read=True)
    linked = store.get_change_request_by_rollout_id(rollout_id, tenant_id=snap.tenant_id)
    return to_rollout_response(snap, request_id=linked.request_id if linked else None)


@router.post("/rollouts/{rollout_id}/verify", response_model=RolloutVerificationResponse)
def verify_rollout(
    rollout_id: str,
    payload: RolloutVerifyRequest | None = Body(default=None),
    principal: Principal = Depends(
        require_roles(*OPERATOR_ACTION_ROLES, action="verify rollout")
    ),
    service: RolloutOrchestrationService = Depends(get_rollout_orchestration_service),
    store: SnapshotStore = Depends(get_store),
) -> RolloutVerificationResponse:
    snap = store.get_snapshot(rollout_id, tenant_id=tenant_list_filter(principal, None))
    if snap is None:
        raise RequestNotFoundError(f"Rollout {rollout_id!r} was not found.")
    authorize_tenant_resource(principal, snap.tenant_id, permission=Permission.TENANT_OPERATE)
    return service.verify_rollout(rollout_id, payload, principal=principal)


@router.post("/rollouts/{rollout_id}/rollback", response_model=RolloutExecutionResponse)
def rollback_rollout(
    rollout_id: str,
    payload: RollbackRequest,
    principal: Principal = Depends(
        require_roles(*OPERATOR_ACTION_ROLES, action="rollback rollout")
    ),
    service: RolloutOrchestrationService = Depends(get_rollout_orchestration_service),
    store: SnapshotStore = Depends(get_store),
) -> RolloutExecutionResponse:
    snap = store.get_snapshot(rollout_id, tenant_id=tenant_list_filter(principal, None))
    if snap is None:
        raise RequestNotFoundError(f"Rollout {rollout_id!r} was not found.")
    authorize_tenant_resource(principal, snap.tenant_id, permission=Permission.TENANT_OPERATE)
    return service.rollback_rollout(rollout_id, payload, principal=principal)
