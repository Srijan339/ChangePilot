"""FastAPI application factory, CORS setup, and secret-safe error handling for ChangePilot."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import httpx
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api import approvals, audit, health, requests, rollouts, worker
from app.config import (
    ConfigurationError,
    Settings,
    load_settings,
    mask_data_secrets,
    mask_exception_summary,
    mask_text_secrets,
)
from app.flagsmith_client import (
    ChangeRequestsEnabledError,
    FlagsmithAPIError,
    FlagsmithAuthError,
    FlagsmithClient,
)
from app.rollout import (
    ConcurrentModificationError,
    EnvironmentSafetyError,
    RolloutUncertainError,
    StaleSnapshotError,
)
from app.schemas import ErrorDetail, ErrorResponse
from app.security import AuthenticationError, AuthorizationError, RequestAuthenticator
from app.security._local_mode import _LOCAL_DEVELOPMENT_CAPABILITY
from app.services.request_service import FeatureNotFoundError, FeatureResolutionError
from app.services.rollout_orchestration import (
    RolloutAuthorizationError,
    RolloutVerificationError,
)
from app.store import (
    ApprovalConflictError,
    ControlTenantMismatchError,
    DuplicateRequestError,
    DuplicateSnapshotError,
    LegacyControlTenantError,
    RequestNotFoundError,
    RolloutStateError,
    SelfApprovalError,
    SnapshotStore,
)
from app.worker.scheduler import ExpiryScheduler

logger = logging.getLogger(__name__)


def _secrets_tuple(settings: Settings) -> tuple[str, ...]:
    return (
        settings.flagsmith_management_api_key,
        settings.flagsmith_environment_key,
        settings.operator_token,
        settings.dev_auth_token,
        settings.flagsmith_environment_api_key,
    )


def _error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    secrets: tuple[str, ...],
    details: Any | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    masked_message = mask_text_secrets(message, secrets)
    masked_details = mask_data_secrets(details, secrets) if details is not None else None
    payload = ErrorResponse(
        error=ErrorDetail(
            code=code,
            message=masked_message,
            status_code=status_code,
            details=masked_details,
        )
    )
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(),
        headers=headers,
    )


def create_app(
    settings: Settings | None = None,
    *,
    client_factory: Callable[[Settings], FlagsmithClient] | None = None,
    start_worker: bool | None = None,
    jwks_transport: httpx.BaseTransport | None = None,
    auth_wall_clock: Callable[[], float] | None = None,
    _local_development_capability: object | None = None,
) -> FastAPI:
    """Construct the ChangePilot FastAPI application."""
    resolved_settings = settings if settings is not None else load_settings()
    if resolved_settings.auth_mode == "development":
        if _local_development_capability is not _LOCAL_DEVELOPMENT_CAPABILITY:
            raise ConfigurationError(
                "Development authentication is blocked in the normal application factory; "
                "use the loopback-only local development runner."
            )
        if (
            not resolved_settings.local_development_enabled
            or resolved_settings.environment not in {"local", "test", "testing"}
            or resolved_settings.is_production
            or not resolved_settings.dev_auth_token
        ):
            raise ConfigurationError(
                "Local development authentication requires explicit local settings and a development token."
            )
        logger.warning(
            "ChangePilot is running with unverified development authentication; local use only."
        )
    if resolved_settings.is_production and "*" in resolved_settings.cors_origins:
        raise ConfigurationError("Wildcard CORS origin '*' is forbidden in production.")

    secrets = _secrets_tuple(resolved_settings)
    store = SnapshotStore(resolved_settings.db_path, secrets=secrets)
    authenticator = RequestAuthenticator(
        resolved_settings,
        jwks_transport=jwks_transport,
        wall_clock=auth_wall_clock,
        local_development_capability=_local_development_capability,
    )
    scheduler = ExpiryScheduler(
        resolved_settings,
        store,
        client_factory=client_factory,
    )
    should_start_worker = (
        resolved_settings.worker_enabled if start_worker is None else bool(start_worker)
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if should_start_worker:
            scheduler.start()
        try:
            yield
        finally:
            scheduler.stop(timeout=10.0)

    application = FastAPI(
        title="ChangePilot Control Plane API",
        version="0.4.0",
        description=(
            "Approval-gated customer-specific feature flag rollout control plane for Flagsmith v2. "
            "Management API and Flags API credentials remain backend-only."
        ),
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.store = store
    application.state.authenticator = authenticator
    application.state.client_factory = client_factory
    application.state.scheduler = scheduler

    allow_headers = ["Authorization", "Content-Type"]
    if resolved_settings.auth_mode == "development":
        allow_headers.extend(
            [
                "X-ChangePilot-Dev-Subject",
                "X-ChangePilot-Dev-Roles",
                "X-ChangePilot-Dev-Email",
                "X-ChangePilot-Dev-Name",
            ]
        )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(resolved_settings.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=allow_headers,
    )

    @application.exception_handler(AuthenticationError)
    async def handle_authentication_error(_request: Request, exc: AuthenticationError) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="UNAUTHORIZED",
            message=str(exc),
            secrets=secrets,
            headers={"WWW-Authenticate": "Bearer"},
        )

    @application.exception_handler(AuthorizationError)
    async def handle_authorization_error(_request: Request, exc: AuthorizationError) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_403_FORBIDDEN,
            code="AUTHORIZATION_FORBIDDEN",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(SelfApprovalError)
    async def handle_self_approval_error(_request: Request, exc: SelfApprovalError) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_403_FORBIDDEN,
            code="SELF_APPROVAL_FORBIDDEN",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(RolloutAuthorizationError)
    async def handle_rollout_auth_error(
        _request: Request, exc: RolloutAuthorizationError
    ) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_403_FORBIDDEN,
            code="ROLLBACK_AUTHORIZATION_REQUIRED",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(RequestNotFoundError)
    @application.exception_handler(FeatureNotFoundError)
    async def handle_not_found_error(_request: Request, exc: Exception) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(DuplicateRequestError)
    @application.exception_handler(DuplicateSnapshotError)
    async def handle_duplicate_error(_request: Request, exc: Exception) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="DUPLICATE_CONFLICT",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(ApprovalConflictError)
    @application.exception_handler(RolloutStateError)
    async def handle_state_conflict_error(_request: Request, exc: Exception) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="STATE_CONFLICT",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(ControlTenantMismatchError)
    async def handle_control_mismatch_error(
        _request: Request, exc: ControlTenantMismatchError
    ) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="CONTROL_TENANT_MISMATCH",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(LegacyControlTenantError)
    async def handle_legacy_control_error(
        _request: Request, exc: LegacyControlTenantError
    ) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="CONTROL_TENANT_MISSING",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(ChangeRequestsEnabledError)
    async def handle_cr_enabled_error(
        _request: Request, exc: ChangeRequestsEnabledError
    ) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="CHANGE_REQUESTS_ENABLED",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(StaleSnapshotError)
    @application.exception_handler(ConcurrentModificationError)
    @application.exception_handler(EnvironmentSafetyError)
    async def handle_safety_conflict_error(_request: Request, exc: Exception) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="SAFETY_CONFLICT",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(RolloutVerificationError)
    async def handle_verification_error(
        _request: Request, exc: RolloutVerificationError
    ) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_502_BAD_GATEWAY,
            code="VERIFICATION_FAILED",
            message=str(exc),
            secrets=secrets,
            details=exc.verification.model_dump(),
        )

    @application.exception_handler(RolloutUncertainError)
    async def handle_uncertain_error(_request: Request, exc: RolloutUncertainError) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_502_BAD_GATEWAY,
            code="ROLLOUT_UNCERTAIN",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(FlagsmithAuthError)
    @application.exception_handler(FlagsmithAPIError)
    async def handle_flagsmith_error(_request: Request, exc: FlagsmithAPIError) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_502_BAD_GATEWAY,
            code="FLAGSMITH_API_ERROR",
            message=str(exc),
            secrets=secrets,
            details=exc.detail,
        )

    @application.exception_handler(FeatureResolutionError)
    @application.exception_handler(ValueError)
    async def handle_value_error(_request: Request, exc: Exception) -> JSONResponse:
        return _error_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message=str(exc),
            secrets=secrets,
        )

    @application.exception_handler(RequestValidationError)
    async def handle_pydantic_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        cleaned_errors = [
            {
                "loc": list(err.get("loc", ())),
                "msg": str(err.get("msg", "")),
                "type": str(err.get("type", "")),
            }
            for err in exc.errors()
        ]
        sanitized_errors = mask_data_secrets(cleaned_errors, secrets)
        return _error_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Request payload validation failed.",
            secrets=secrets,
            details=sanitized_errors,
        )

    @application.exception_handler(StarletteHTTPException)
    @application.exception_handler(HTTPException)
    async def handle_http_exception(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return _error_response(
            status_code=exc.status_code,
            code="HTTP_ERROR",
            message=str(exc.detail),
            secrets=secrets,
        )

    @application.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled ChangePilot API error: %s", mask_exception_summary(exc, secrets))
        return _error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_ERROR",
            message="Internal server error.",
            secrets=secrets,
        )

    application.include_router(health.router)
    application.include_router(requests.router)
    application.include_router(approvals.router)
    application.include_router(rollouts.router)
    application.include_router(audit.router)
    application.include_router(worker.router)
    return application


def _create_local_development_app(
    settings: Settings | None = None,
    *,
    client_factory: Callable[[Settings], FlagsmithClient] | None = None,
    jwks_transport: httpx.BaseTransport | None = None,
) -> FastAPI:
    """Build development-auth app for the loopback-only local runner."""
    return create_app(
        settings=settings,
        client_factory=client_factory,
        start_worker=False,
        jwks_transport=jwks_transport,
        _local_development_capability=_LOCAL_DEVELOPMENT_CAPABILITY,
    )


_DEFAULT_APP: FastAPI | None = None


def __getattr__(name: str) -> Any:
    """Lazily instantiate default ASGI `app` only when accessed (e.g., `uvicorn app.main:app`)."""
    global _DEFAULT_APP
    if name == "app":
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
        return _DEFAULT_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
