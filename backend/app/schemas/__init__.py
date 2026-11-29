"""Pydantic request and response schemas for the ChangePilot FastAPI backend."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class ErrorDetail(BaseModel):
    """Consistent error envelope payload."""

    code: str
    message: str
    status_code: int
    details: Any | None = None


class ErrorResponse(BaseModel):
    """Top-level error response returned by all ChangePilot exception handlers."""

    error: ErrorDetail
