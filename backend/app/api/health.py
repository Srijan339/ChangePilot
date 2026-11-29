"""Health and read-only connectivity endpoint for ChangePilot."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from app.config import Settings, mask_text_secrets
from app.dependencies import (
    get_flagsmith_client,
    get_settings,
    get_store,
    require_roles,
)
from app.flagsmith_client import FlagsmithClient
from app.security import READINESS_DIAGNOSTIC_ROLES, Principal
from app.store import SnapshotStore

router = APIRouter(prefix="/api/v1", tags=["health"])


@router.get("/health")
def health_check(
    store: SnapshotStore = Depends(get_store),
) -> dict[str, Any]:
    """Public sanitized liveness probe revealing no counts, URLs, config flags, or errors."""
    try:
        store.check_health()
        return {"status": "ok"}
    except Exception:
        return {"status": "degraded"}


@router.get("/health/ready")
def readiness_diagnostics(
    _principal: Principal = Depends(
        require_roles(*READINESS_DIAGNOSTIC_ROLES, action="view readiness diagnostics")
    ),
    settings: Settings = Depends(get_settings),
    store: SnapshotStore = Depends(get_store),
    client: FlagsmithClient = Depends(get_flagsmith_client),
) -> dict[str, Any]:
    """Authenticated OPERATOR/ADMIN readiness check returning SQLite, Flagsmith, and masked config."""
    secrets = (
        settings.flagsmith_management_api_key,
        settings.flagsmith_environment_key,
        settings.operator_token,
        settings.dev_auth_token,
        settings.flagsmith_environment_api_key,
    )

    try:
        db_status = store.check_health()
        db_status["error"] = None
    except Exception as exc:
        db_status = {
            "connected": False,
            "snapshot_count": 0,
            "request_count": 0,
            "error": mask_text_secrets(f"{type(exc).__name__}: {exc}", secrets),
        }

    mgmt_reachable = False
    flags_reachable = False
    project_name: str | None = None
    env_id: int | None = settings.flagsmith_environment_id
    env_name: str | None = None
    versioning_mode: str | None = None
    change_requests_enabled: bool | None = None
    flagsmith_errors: list[str] = []

    try:
        project = client.get_project()
        environment = client.get_environment()
        project_name = str(project.get("name")) if project.get("name") is not None else None
        env_id = int(environment["id"]) if environment.get("id") is not None else env_id
        env_name = str(environment.get("name")) if environment.get("name") is not None else None
        use_v2 = bool(environment.get("use_v2_feature_versioning", False))
        versioning_mode = "v2" if use_v2 else "v1"
        change_requests_enabled = environment.get("minimum_change_request_approvals") is not None
        mgmt_reachable = True
    except Exception as exc:
        flagsmith_errors.append(
            mask_text_secrets(f"Management API: {type(exc).__name__}: {exc}", secrets)
        )

    try:
        client.verify_flags_api()
        flags_reachable = True
    except Exception as exc:
        flagsmith_errors.append(
            mask_text_secrets(f"Flags API: {type(exc).__name__}: {exc}", secrets)
        )

    flagsmith_connected = mgmt_reachable and flags_reachable
    app_ok = bool(db_status["connected"] and flagsmith_connected)

    return {
        "status": "ok" if app_ok else "degraded",
        "database": db_status,
        "flagsmith": {
            "connected": flagsmith_connected,
            "management_api_reachable": mgmt_reachable,
            "flags_api_reachable": flags_reachable,
            "project_id": settings.flagsmith_project_id,
            "project_name": project_name,
            "environment_id": env_id,
            "environment_name": env_name,
            "versioning_mode": versioning_mode,
            "change_requests_enabled": change_requests_enabled,
            "error": "; ".join(flagsmith_errors) if flagsmith_errors else None,
        },
        "configuration": {
            "configured": True,
            "environment": settings.environment,
            "project_id": settings.flagsmith_project_id,
            "environment_id": settings.flagsmith_environment_id,
            "management_api_url": settings.flagsmith_management_api_url,
            "flags_api_url": settings.flagsmith_flags_api_url,
            "management_api_key_configured": bool(settings.flagsmith_management_api_key),
            "environment_key_configured": bool(settings.flagsmith_environment_key),
            "auth_mode": settings.auth_mode,
            "oidc_configured": bool(
                settings.oidc_issuer and settings.oidc_audience and settings.oidc_jwks_url
            ),
            "allow_self_approval": settings.allow_self_approval,
            "cors_origins": list(settings.cors_origins),
        },
    }
