"""Pydantic schemas for ChangePilot change requests and pre-flight previews."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.approvals import ApprovalDecisionResponse

_TENANT_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_tenant_identifier(value: str) -> str:
    clean = value.strip()
    if not clean or not _TENANT_PATTERN.match(clean):
        raise ValueError(
            "tenant_id must be 1-128 chars matching ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
        )
    return clean


class ChangeRequestCreate(BaseModel):
    """Payload to create a customer-specific feature change request."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=1, max_length=128)
    feature_id: int | None = Field(default=None, gt=0)
    feature_name: str | None = Field(default=None, min_length=1, max_length=150)
    feature: int | str | None = Field(default=None)
    desired_enabled: bool
    requested_expiry_at: datetime | None = None
    requested_duration_seconds: int | None = Field(default=None, gt=0, le=7776000)
    reason: str = Field(..., min_length=3, max_length=1000)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant_id(cls, value: str) -> str:
        return validate_tenant_identifier(value)

    @field_validator("feature_name", "reason", "idempotency_key")
    @classmethod
    def _strip_non_empty(cls, value: str | None) -> str | None:
        if value is None:
            return None
        clean = value.strip()
        if not clean:
            raise ValueError("Field must not be blank or whitespace-only")
        return clean

    @field_validator("requested_expiry_at")
    @classmethod
    def _validate_future_expiry(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("requested_expiry_at must include an explicit timezone offset (e.g. 'Z' or '+00:00')")
        utc_value = value.astimezone(timezone.utc)
        if utc_value <= datetime.now(timezone.utc):
            raise ValueError("requested_expiry_at must be strictly in the future")
        return utc_value

    @model_validator(mode="after")
    def _normalize_feature_and_expiry(self) -> "ChangeRequestCreate":
        if self.requested_expiry_at is not None and self.requested_duration_seconds is not None:
            raise ValueError(
                "Provide either requested_expiry_at or requested_duration_seconds, not both."
            )
        if self.requested_expiry_at is None and self.requested_duration_seconds is None:
            raise ValueError(
                "Provide either requested_expiry_at or requested_duration_seconds."
            )
        if self.feature is not None:
            if isinstance(self.feature, bool):
                raise ValueError("feature must be a feature name string or positive integer ID")
            if isinstance(self.feature, int):
                if self.feature <= 0:
                    raise ValueError("feature integer ID must be positive")
                if self.feature_id is not None and self.feature_id != self.feature:
                    raise ValueError("Conflicting feature and feature_id values supplied")
                self.feature_id = self.feature
            elif isinstance(self.feature, str):
                clean = self.feature.strip()
                if not clean:
                    raise ValueError("feature string must not be blank")
                if self.feature_name is not None and self.feature_name != clean:
                    raise ValueError("Conflicting feature and feature_name values supplied")
                self.feature_name = clean

        if self.feature_id is None and self.feature_name is None:
            raise ValueError("Provide either feature_name, feature_id, or feature")
        return self


class PreviewRequest(BaseModel):
    """Optional read-only preview options."""

    model_config = ConfigDict(extra="forbid")

    control_tenant_id: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("control_tenant_id")
    @classmethod
    def _validate_control_tenant(cls, value: str | None) -> str | None:
        return validate_tenant_identifier(value) if value is not None else None


class PreviewResponse(BaseModel):
    """Read-only pre-flight Flagsmith preview attached to a change request."""

    request_id: str
    tenant_id: str
    feature_id: int
    feature_name: str
    desired_enabled: bool
    live_version_uuid: str
    use_v2_feature_versioning: bool
    change_requests_enabled: bool
    environment_default_enabled: bool
    target_segment_exists: bool
    target_segment_id: int | None
    target_segment_name: str
    existing_target_override_enabled: bool | None
    target_baseline_enabled: bool | None = None
    control_tenant_id: str | None = None
    control_baseline_enabled: bool | None = None
    can_apply: bool
    warnings: list[str]
    blocking_reasons: list[str]
    previewed_at: str


class ChangeRequestResponse(BaseModel):
    """API representation of a ChangePilot change request."""

    request_id: str
    project_id: int
    environment_id: int
    feature_id: int
    feature_name: str
    tenant_id: str
    desired_enabled: bool
    requested_expiry_at: str | None = None
    requested_duration_seconds: int | None = None
    applied_at: str | None = None
    reason: str
    requester_id: str
    actor_type: str | None = None
    actor_key: str | None = None
    actor_subject: str | None = None
    actor_issuer: str | None = None
    actor_roles: list[str] = Field(default_factory=list)
    identity_verified: bool = False
    authentication_method: str | None = None
    status: str
    rollout_id: str | None = None
    idempotency_key: str | None = None
    preview_summary: dict[str, Any] | None = None
    previewed_at: str | None = None
    created_at: str
    updated_at: str
    approval_decision: ApprovalDecisionResponse | None = None
