"""Change request approval and rejection policy service."""

from __future__ import annotations

from app.config import Settings
from app.schemas.approvals import ApprovalDecisionRequest
from app.security import Principal
from app.store import ApprovalDecisionRecord, ChangeRequestRecord, SnapshotStore


class ApprovalService:
    """Enforces approval rules, self-approval guards, and one-time decision uniqueness."""

    def __init__(self, settings: Settings, store: SnapshotStore) -> None:
        self._settings = settings
        self._store = store
        if hasattr(store, "register_secrets"):
            store.register_secrets(
                (
                    settings.flagsmith_management_api_key,
                    settings.flagsmith_environment_key,
                    settings.operator_token,
                    settings.dev_auth_token,
                    settings.flagsmith_environment_api_key,
                )
            )

    def approve(
        self,
        request_id: str,
        payload: ApprovalDecisionRequest,
        *,
        principal: Principal | None = None,
        approver_id: str | None = None,
        auth_method: str | None = None,
    ) -> tuple[ChangeRequestRecord, ApprovalDecisionRecord]:
        """Approve a pending change request unless blocked by self-approval or conflict."""
        return self._store.record_approval_decision(
            request_id,
            decision="APPROVED",
            approver_id=approver_id,
            principal=principal,
            reason=payload.reason,
            allow_self_approval=self._settings.allow_self_approval,
            require_verified_identity=self._settings.is_production,
            auth_method=auth_method or (principal.authentication_method if principal else None),
        )

    def reject(
        self,
        request_id: str,
        payload: ApprovalDecisionRequest,
        *,
        principal: Principal | None = None,
        approver_id: str | None = None,
        auth_method: str | None = None,
    ) -> tuple[ChangeRequestRecord, ApprovalDecisionRecord]:
        """Reject a pending change request and record decision audit history."""
        return self._store.record_approval_decision(
            request_id,
            decision="REJECTED",
            approver_id=approver_id,
            principal=principal,
            reason=payload.reason,
            allow_self_approval=True,
            require_verified_identity=self._settings.is_production,
            auth_method=auth_method or (principal.authentication_method if principal else None),
        )
