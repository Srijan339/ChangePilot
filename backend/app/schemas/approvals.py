"""Pydantic schemas for ChangePilot change request approvals and rejections."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ApprovalDecisionRequest(BaseModel):
    """Payload to approve or reject a pending change request."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=3, max_length=1000)

    @field_validator("reason")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        clean = value.strip()
        if not clean:
            raise ValueError("Field must not be blank or whitespace-only")
        return clean


class ApprovalDecisionResponse(BaseModel):
    """API representation of a persisted approval or rejection decision."""

    decision_id: str
    request_id: str
    decision: str
    approver_id: str
    actor_type: str | None = None
    actor_key: str | None = None
    actor_subject: str | None = None
    actor_issuer: str | None = None
    actor_roles: list[str] = Field(default_factory=list)
    identity_verified: bool = False
    authentication_method: str | None = None
    reason: str
    decided_at: str
    policy_self_approval_allowed: bool
