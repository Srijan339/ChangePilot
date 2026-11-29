"""Worker inspection and bounded execution endpoints for ChangePilot."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends

from app.dependencies import get_current_principal, get_worker_scheduler, require_roles
from app.schemas.worker import (
    WorkerRunOnceRequest,
    WorkerRunOnceResponse,
    WorkerStatusResponse,
)
from app.security import OPERATOR_ACTION_ROLES, Principal
from app.security import AuthorizationError, Permission
from app.worker.scheduler import ExpiryScheduler

router = APIRouter(prefix="/api/v1/worker", tags=["worker"])


@router.get("/status", response_model=WorkerStatusResponse)
def get_worker_status(
    principal: Principal = Depends(get_current_principal),
    scheduler: ExpiryScheduler = Depends(get_worker_scheduler),
) -> WorkerStatusResponse:
    if not principal.has_permission(Permission.SYSTEM_WORKER_STATUS):
        raise AuthorizationError("Access denied for system worker status.")
    return WorkerStatusResponse(**scheduler.get_status())


@router.post("/run-once", response_model=WorkerRunOnceResponse)
def run_worker_once(
    payload: WorkerRunOnceRequest | None = Body(default=None),
    principal: Principal = Depends(
        require_roles(*OPERATOR_ACTION_ROLES, action="run worker cycle")
    ),
    scheduler: ExpiryScheduler = Depends(get_worker_scheduler),
) -> WorkerRunOnceResponse:
    """Trigger one bounded manual expiry/recovery cycle with verified operator attribution."""
    if not principal.has_permission(Permission.SYSTEM_WORKER_RUN):
        raise AuthorizationError("Access denied for system worker execution.")
    summary = scheduler.run_once(
        control_tenant_id=payload.control_tenant_id if payload else None,
        principal=principal,
        trigger_source="manual_api",
    )
    if not principal.has_permission(Permission.SYSTEM_WORKER_STATUS):
        # Worker execution is system-wide. Return aggregate completion counts while
        # withholding per-tenant, per-rollout, and error details from run-only callers.
        summary = {
            **summary,
            "reconciled": [],
            "results": [],
            "error": None,
            "details_redacted": True,
        }
    return WorkerRunOnceResponse(**summary)
