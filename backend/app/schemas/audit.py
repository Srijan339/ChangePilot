"""Pydantic schemas for ChangePilot audit log endpoints."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class AuditEventResponse(BaseModel):
    """Single immutable sanitized audit event record."""

    event_id: str
    event_type: str
    request_id: str | None = None
    rollout_id: str | None = None
    tenant_id: str | None = None
    feature_id: int | None = None
    actor_id: str | None = None
    actor_type: str | None = None
    actor_key: str | None = None
    actor_subject: str | None = None
    actor_issuer: str | None = None
    actor_roles: list[str] = Field(default_factory=list)
    identity_verified: bool = False
    authentication_method: str | None = None
    trigger_source: str | None = None
    outcome: str
    details: dict[str, Any]
    created_at: str
