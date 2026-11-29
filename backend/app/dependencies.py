"""FastAPI dependency wiring, verified identity extraction, and RBAC authorization."""

from __future__ import annotations

from typing import Callable, Iterator

from fastapi import Depends, Header, Request

from app.config import Settings
from app.flagsmith_client import FlagsmithClient
from app.security import (
    AuthenticationError,
    Principal,
    RequestAuthenticator,
    Role,
    authorize_principal,
)
from app.services.approval_service import ApprovalService
from app.services.request_service import RequestService
from app.services.rollout_orchestration import RolloutOrchestrationService
from app.store import SnapshotStore
from app.worker.scheduler import ExpiryScheduler

OperatorAuthError = AuthenticationError


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_store(request: Request) -> SnapshotStore:
    return request.app.state.store


def get_authenticator(request: Request) -> RequestAuthenticator:
    return request.app.state.authenticator


def get_flagsmith_client(request: Request) -> Iterator[FlagsmithClient]:
    settings: Settings = request.app.state.settings
    factory = getattr(request.app.state, "client_factory", None)
    client = factory(settings) if factory is not None else FlagsmithClient(settings)
    try:
        yield client
    finally:
        client.close()


def get_current_principal(
    request: Request,
    authenticator: RequestAuthenticator = Depends(get_authenticator),
    authorization: str | None = Header(default=None),
) -> Principal:
    """Authenticate caller via configured OIDC JWT or isolated development credential."""
    return authenticator.authenticate_request(
        authorization_header=authorization,
        headers=request.headers,
    )


def require_roles(*allowed_roles: Role, action: str) -> Callable[..., Principal]:
    """Build a centralized RBAC FastAPI dependency enforcing allowed ChangePilot roles."""

    def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        return authorize_principal(principal, allowed_roles, action=action)

    return _dependency


def get_request_service(
    settings: Settings = Depends(get_settings),
    client: FlagsmithClient = Depends(get_flagsmith_client),
    store: SnapshotStore = Depends(get_store),
) -> RequestService:
    return RequestService(settings=settings, client=client, store=store)


def get_approval_service(
    settings: Settings = Depends(get_settings),
    store: SnapshotStore = Depends(get_store),
) -> ApprovalService:
    return ApprovalService(settings=settings, store=store)


def get_rollout_orchestration_service(
    settings: Settings = Depends(get_settings),
    client: FlagsmithClient = Depends(get_flagsmith_client),
    store: SnapshotStore = Depends(get_store),
) -> RolloutOrchestrationService:
    return RolloutOrchestrationService(settings=settings, client=client, store=store)


def get_worker_scheduler(request: Request) -> ExpiryScheduler:
    return request.app.state.scheduler
