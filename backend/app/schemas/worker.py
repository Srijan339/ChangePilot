"""Pydantic schemas for ChangePilot expiry worker status and bounded manual runs."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.requests import validate_tenant_identifier


class WorkerRunOnceRequest(BaseModel):
    """Optional parameters for a bounded manual worker execution cycle."""

    model_config = ConfigDict(extra="forbid")

    control_tenant_id: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("control_tenant_id")
    @classmethod
    def _validate_control_tenant(cls, value: str | None) -> str | None:
        return validate_tenant_identifier(value) if value is not None else None


class WorkerRunOnceResponse(BaseModel):
    """Bounded summary returned after executing one recovery + expiry rollback cycle."""

    ran_at: str
    owner_id: str
    triggered_by: str | None = None
    triggered_by_key: str | None = None
    trigger_source: str = "manual_api"
    auth_method: str | None = None
    actor_type: str | None = None
    identity_verified: bool = False
    reconciled_count: int
    reconciled: list[dict[str, Any]]
    processed_count: int
    succeeded_count: int
    failed_count: int
    uncertain_count: int
    db_error_count: int
    results: list[dict[str, Any]]
    error: str | None = None
    details_redacted: bool = False


class WorkerStatusResponse(BaseModel):
    """Sanitized status of the expiry worker scheduler and durable rollout queue."""

    enabled: bool
    running: bool
    in_progress: bool
    owner_id: str
    poll_seconds: int
    max_retries: int
    retry_base_seconds: float
    retry_max_seconds: float
    lease_seconds: int
    started_at: str | None = None
    stopped_at: str | None = None
    last_run_at: str | None = None
    total_cycles: int
    total_rollbacks_succeeded: int
    total_failures: int
    last_error: str | None = None
    last_run_summary: dict[str, Any] | None = None
    active_with_expiry_count: int
    due_expired_count: int
    abandoned_recovery_count: int
    uncertain_count: int
    rollback_failed_count: int
    rollback_pending_count: int
    manual_intervention_count: int
