"""Pydantic schemas for ChangePilot rollout execution, verification, and rollback."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.requests import validate_tenant_identifier


class TenantEvaluationCheck(BaseModel):
    """Result of an independent Flags API evaluation check for a single identity."""

    role: str
    tenant_id: str
    expected_enabled: bool
    actual_enabled: bool | None = None
    matches_expected: bool
    error: str | None = None
    retryable: bool = False
    failure_class: str | None = None


class RolloutApplyRequest(BaseModel):
    """Optional parameters for applying an approved change request."""

    model_config = ConfigDict(extra="forbid")

    control_tenant_id: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, min_length=3, max_length=500)

    @field_validator("control_tenant_id")
    @classmethod
    def _validate_control_tenant(cls, value: str | None) -> str | None:
        return validate_tenant_identifier(value) if value is not None else None


class RolloutVerifyRequest(BaseModel):
    """Optional parameters for independently verifying or reconciling a rollout."""

    model_config = ConfigDict(extra="forbid")

    control_tenant_id: str | None = Field(default=None, min_length=1, max_length=128)
    reconcile: bool = False

    @field_validator("control_tenant_id")
    @classmethod
    def _validate_control_tenant(cls, value: str | None) -> str | None:
        return validate_tenant_identifier(value) if value is not None else None


class RollbackRequest(BaseModel):
    """Explicit authorization payload required to roll back an applied rollout."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=3, max_length=1000)
    confirm_rollback: bool
    control_tenant_id: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("reason")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        clean = value.strip()
        if not clean:
            raise ValueError("Field must not be blank or whitespace-only")
        return clean

    @field_validator("control_tenant_id")
    @classmethod
    def _validate_control_tenant(cls, value: str | None) -> str | None:
        return validate_tenant_identifier(value) if value is not None else None


class RolloutResponse(BaseModel):
    """API view of a persisted ChangePilot rollout and optional linked request."""

    rollout_id: str
    request_id: str | None = None
    project_id: int
    environment_id: int
    feature_id: int
    tenant_id: str
    control_tenant_id: str | None = None
    status: str
    previous_version_uuid: str
    applied_version_uuid: str | None = None
    rollback_version_uuid: str | None = None
    target_segment_id: int | None = None
    operation_phase: str | None = None
    rollback_attempts: int = 0
    requested_expiry_at: str | None = None
    applied_at: str | None = None
    last_error: str | None = None
    last_reconciled_at: str | None = None
    created_at: str
    updated_at: str | None = None
    segment_ownership: dict[str, Any]


class RolloutVerificationResponse(BaseModel):
    """Independent Management API + Flags API verification outcome."""

    rollout_id: str
    status: str
    verified: bool
    management_verified: bool
    live_version_uuid: str | None = None
    target_evaluation: TenantEvaluationCheck
    control_evaluation: TenantEvaluationCheck
    details: dict[str, Any] = Field(default_factory=dict)


class RolloutExecutionResponse(BaseModel):
    """Response returned from applying or rolling back a rollout."""

    rollout: RolloutResponse
    verification: RolloutVerificationResponse
