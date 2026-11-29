"""Orchestrates approved rollout execution, independent Flags verification, and authorized rollback."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
import time
from typing import Any, Callable

from app.config import Settings, mask_text_secrets
from app.flagsmith_client import FlagsmithAPIError, FlagsmithClient, FlagsmithTransientError
from app.rollout import (
    ConcurrentModificationError,
    RolloutSafetyError,
    RolloutService,
    RolloutUncertainError,
    _canonical_state_signature,
    _states_match_pre_rollout,
)
from app.schemas.rollouts import (
    RollbackRequest,
    RolloutApplyRequest,
    RolloutExecutionResponse,
    RolloutResponse,
    RolloutVerificationResponse,
    RolloutVerifyRequest,
    TenantEvaluationCheck,
)
from app.services.request_service import FeatureNotFoundError, resolve_control_tenant
from app.security import Principal
from app.snapshot import SnapshotService, _extract_default_and_overrides
from app.store import (
    ApprovalConflictError,
    ChangeRequestRecord,
    ControlTenantMismatchError,
    LegacyControlTenantError,
    RequestNotFoundError,
    RolloutStateError,
    SnapshotRecord,
    SnapshotStore,
)


class RolloutAuthorizationError(PermissionError):
    """Raised when explicit rollback authorization requirements are not met."""


class RolloutVerificationError(RuntimeError):
    """Raised when post-apply or post-rollback verification fails against Flagsmith."""

    def __init__(self, message: str, verification: RolloutVerificationResponse) -> None:
        super().__init__(message)
        self.verification = verification


def to_rollout_response(
    record: SnapshotRecord,
    *,
    request_id: str | None = None,
) -> RolloutResponse:
    return RolloutResponse(
        rollout_id=record.rollout_id,
        request_id=request_id,
        project_id=record.project_id,
        environment_id=record.environment_id,
        feature_id=record.feature_id,
        tenant_id=record.tenant_id,
        control_tenant_id=record.control_tenant_id,
        status=record.status,
        previous_version_uuid=record.previous_version_uuid,
        applied_version_uuid=record.applied_version_uuid,
        rollback_version_uuid=record.rollback_version_uuid,
        target_segment_id=record.target_segment_id,
        operation_phase=record.operation_phase,
        rollback_attempts=record.rollback_attempts,
        requested_expiry_at=record.requested_expiry_at,
        applied_at=record.applied_at,
        last_error=record.last_error,
        last_reconciled_at=record.last_reconciled_at,
        created_at=record.created_at,
        updated_at=record.updated_at,
        segment_ownership=record.segment_ownership,
    )


def enforce_persisted_control_tenant(
    store: SnapshotStore,
    snapshot: SnapshotRecord,
    *,
    supplied_control_tenant_id: str | None = None,
    operation: str,
    actor_id: str | None = None,
    principal: Principal | None = None,
    trigger_source: str | None = None,
    request_id: str | None = None,
    created_at: str | None = None,
    extra_details: dict[str, Any] | None = None,
) -> str:
    """Validate control_tenant_id against the immutable persisted snapshot value.

    Never falls back silently to defaults on legacy records without a persisted
    control tenant, and rejects any caller-supplied value that differs from the
    recorded control tenant.
    """
    persisted = snapshot.control_tenant_id.strip() if snapshot.control_tenant_id else None
    supplied = supplied_control_tenant_id.strip() if supplied_control_tenant_id else None

    if not persisted:
        reason = (
            f"Legacy rollout {snapshot.rollout_id!r} has no persisted control_tenant_id; "
            "original control customer cannot be established reliably and requires manual intervention."
        )
        store.upsert_worker_rollout_state(
            snapshot.rollout_id,
            manual_intervention_required=True,
            manual_intervention_reason=reason,
            last_worker_error=reason,
        )
        details: dict[str, Any] = {
            "operation": operation,
            "supplied_control_tenant_id": supplied,
            "legacy_missing_control_tenant": True,
            "manual_intervention_required": True,
        }
        if extra_details:
            details.update(extra_details)
        store.record_audit_event(
            event_type="CONTROL_TENANT_MISSING",
            outcome="FAILURE",
            request_id=request_id,
            rollout_id=snapshot.rollout_id,
            tenant_id=snapshot.tenant_id,
            feature_id=snapshot.feature_id,
            actor_id=principal.actor_key if principal is not None else actor_id,
            principal=principal,
            trigger_source=trigger_source,
            details=details,
            created_at=created_at,
        )
        raise LegacyControlTenantError(reason)

    if supplied is not None and supplied != persisted:
        details = {
            "operation": operation,
            "persisted_control_tenant_id": persisted,
            "supplied_control_tenant_id": supplied,
        }
        if extra_details:
            details.update(extra_details)
        store.record_audit_event(
            event_type="CONTROL_TENANT_MISMATCH",
            outcome="FAILURE",
            request_id=request_id,
            rollout_id=snapshot.rollout_id,
            tenant_id=snapshot.tenant_id,
            feature_id=snapshot.feature_id,
            actor_id=principal.actor_key if principal is not None else actor_id,
            principal=principal,
            trigger_source=trigger_source,
            details=details,
            created_at=created_at,
        )
        raise ControlTenantMismatchError(
            f"Supplied control_tenant_id={supplied!r} does not match persisted "
            f"rollout control_tenant_id={persisted!r}."
        )

    return persisted


def _api_attribution(
    auth_method: str | None,
    actor_id: str | None,
    *,
    principal: Principal | None = None,
) -> dict[str, Any]:
    """Build operator-attribution metadata for authenticated API audit events."""
    if principal is not None:
        return {
            "auth_method": principal.authentication_method,
            "actor_identity_verified": principal.identity_verified,
            "trigger_source": "manual_api",
            "triggered_by": principal.actor_key,
            "actor_type": principal.actor_type,
            "actor_key": principal.actor_key,
            "actor_subject": principal.subject_id,
            "actor_issuer": principal.issuer,
            "actor_roles": list(principal.role_values),
        }
    if auth_method is None:
        return {}
    clean_actor = actor_id.strip() if actor_id and actor_id.strip() else "unknown_operator"
    return {
        "auth_method": auth_method,
        "actor_identity_verified": False,
        "trigger_source": "manual_api",
        "triggered_by": clean_actor,
    }


class RolloutOrchestrationService:
    """Connects approved change requests with SnapshotService, RolloutService, and Flags verification."""

    def __init__(
        self,
        settings: Settings,
        client: FlagsmithClient,
        store: SnapshotStore,
        *,
        monotonic_clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self._settings = settings
        self._client = client
        self._store = store
        self._monotonic_clock = monotonic_clock or time.monotonic
        self._sleeper = sleeper or time.sleep
        if hasattr(store, "register_secrets"):
            store.register_secrets(
                (
                    settings.flagsmith_management_api_key,
                    settings.flagsmith_environment_key,
                    settings.operator_token,
                    settings.flagsmith_environment_api_key,
                )
            )
        self._snapshots = SnapshotService(client, store)
        self._rollouts = RolloutService(client, store)

    def _mask(self, text: str) -> str:
        secrets = (
            self._settings.flagsmith_management_api_key,
            self._settings.flagsmith_environment_key,
            self._settings.operator_token,
            self._settings.flagsmith_environment_api_key,
        )
        return mask_text_secrets(text, secrets)

    def _resolve_feature_name(self, snapshot: SnapshotRecord, linked_req: ChangeRequestRecord | None) -> str:
        if linked_req is not None:
            return linked_req.feature_name
        features = self._client.list_features(environment_id=snapshot.environment_id)
        for feat in features:
            if isinstance(feat, dict) and feat.get("id") == snapshot.feature_id and isinstance(feat.get("name"), str):
                return str(feat["name"])
        raise FeatureNotFoundError(
            f"Could not resolve feature name for feature_id={snapshot.feature_id}."
        )

    def _evaluate_tenant_check(
        self,
        *,
        role: str,
        tenant_id: str,
        feature_name: str,
        expected_enabled: bool,
        timeout_seconds: float | None = None,
    ) -> TenantEvaluationCheck:
        if timeout_seconds is not None and timeout_seconds <= 0:
            return TenantEvaluationCheck(
                role=role,
                tenant_id=tenant_id,
                expected_enabled=expected_enabled,
                actual_enabled=None,
                matches_expected=False,
                error="Verification time budget exhausted before evaluation.",
                retryable=True,
                failure_class="time_budget_exhausted",
            )
        try:
            result = self._client.evaluate_flag_for_identity(
                identifier=tenant_id,
                feature_name=feature_name,
                traits={"tenant_id": tenant_id},
                timeout_seconds=timeout_seconds,
            )
            matches_expected = result.enabled is expected_enabled
            return TenantEvaluationCheck(
                role=role,
                tenant_id=tenant_id,
                expected_enabled=expected_enabled,
                actual_enabled=result.enabled,
                matches_expected=matches_expected,
                error=None,
                retryable=not matches_expected,
                failure_class=None if matches_expected else "evaluation_mismatch",
            )
        except Exception as exc:
            is_retryable = isinstance(exc, FlagsmithTransientError)
            return TenantEvaluationCheck(
                role=role,
                tenant_id=tenant_id,
                expected_enabled=expected_enabled,
                actual_enabled=None,
                matches_expected=False,
                error=self._mask(f"{type(exc).__name__}: {exc}"),
                retryable=is_retryable,
                failure_class=(
                    "transient_flags_api" if is_retryable else "permanent_evaluation_error"
                ),
            )

    def _verify_live_rollout(
        self,
        snapshot: SnapshotRecord,
        *,
        linked_req: ChangeRequestRecord | None,
        control_tenant_id: str | None = None,
        expect_restored: bool | None = None,
    ) -> RolloutVerificationResponse:
        if expect_restored is None:
            expect_restored = snapshot.status in ("ROLLED_BACK", "ROLLBACK_FAILED", "ROLLBACK_UNCERTAIN", "ROLLBACK_PENDING", "ROLLING_BACK")

        feature_name = self._resolve_feature_name(snapshot, linked_req)
        resolved_control = (
            snapshot.control_tenant_id
            if snapshot.control_tenant_id is not None
            else control_tenant_id
        )
        if not resolved_control:
            raise LegacyControlTenantError(
                f"Rollout {snapshot.rollout_id!r} lacks a persisted control_tenant_id."
            )
        snap_default, _ = _extract_default_and_overrides(snapshot.previous_feature_states)
        expected_control_enabled = bool(snap_default["enabled"])

        if expect_restored:
            expected_target_enabled = (
                bool(snapshot.previous_segment_override["enabled"])
                if snapshot.previous_segment_override is not None
                else expected_control_enabled
            )
        else:
            expected_target_enabled = linked_req.desired_enabled if linked_req is not None else True

        mgmt_verified = False
        live_uuid: str | None = None
        mgmt_error: str | None = None
        try:
            live_version = self._client.get_live_feature_version(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
            )
            live_uuid = str(live_version["uuid"])
            live_states = self._client.get_version_feature_states(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
                version_uuid=live_uuid,
            )
            if expect_restored:
                mgmt_verified = _states_match_pre_rollout(live_states, snapshot.previous_feature_states) and (
                    snapshot.rollback_version_uuid is None or live_uuid == snapshot.rollback_version_uuid
                )
            else:
                live_default, live_overrides = _extract_default_and_overrides(live_states)
                target_override = (
                    next(
                        (
                            fs
                            for fs in live_overrides
                            if fs["feature_segment"]["segment"] == snapshot.target_segment_id
                        ),
                        None,
                    )
                    if snapshot.target_segment_id is not None
                    else None
                )
                mgmt_verified = (
                    bool(snapshot.applied_version_uuid)
                    and live_uuid == snapshot.applied_version_uuid
                    and _canonical_state_signature(live_default) == _canonical_state_signature(snap_default)
                    and target_override is not None
                    and bool(target_override["enabled"]) is expected_target_enabled
                )
        except Exception as exc:
            mgmt_error = self._mask(f"{type(exc).__name__}: {exc}")

        verification_started_at = self._monotonic_clock()
        verification_deadline = (
            verification_started_at + self._settings.verification_max_total_seconds
        )
        verification_attempts: list[dict[str, Any]] = []
        target_eval: TenantEvaluationCheck | None = None
        control_eval: TenantEvaluationCheck | None = None
        retry_exhausted = False
        verification_outcome = "management_state_mismatch" if not mgmt_verified else "not_verified"

        for attempt_number in range(1, self._settings.verification_max_attempts + 1):
            remaining = verification_deadline - self._monotonic_clock()
            if remaining <= 0:
                retry_exhausted = True
                verification_outcome = "time_budget_exhausted"
                break

            evaluation_timeout = min(self._settings.request_timeout_seconds, remaining)
            target_eval = self._evaluate_tenant_check(
                role="target",
                tenant_id=snapshot.tenant_id,
                feature_name=feature_name,
                expected_enabled=expected_target_enabled,
                timeout_seconds=evaluation_timeout,
            )
            remaining = verification_deadline - self._monotonic_clock()
            control_eval = self._evaluate_tenant_check(
                role="control",
                tenant_id=resolved_control,
                feature_name=feature_name,
                expected_enabled=expected_control_enabled,
                timeout_seconds=min(self._settings.request_timeout_seconds, remaining),
            )

            failed_checks = [check for check in (target_eval, control_eval) if not check.matches_expected]
            retryable_failure = bool(failed_checks) and all(
                check.retryable for check in failed_checks
            )
            candidate_retry = bool(mgmt_verified and retryable_failure)
            retry_allowed = (
                candidate_retry
                and attempt_number < self._settings.verification_max_attempts
                and verification_deadline - self._monotonic_clock() > 0
            )
            verification_attempts.append(
                {
                    "attempt": attempt_number,
                    "elapsed_seconds": round(
                        max(0.0, self._monotonic_clock() - verification_started_at), 6
                    ),
                    "management_verified": mgmt_verified,
                    "target_matches": target_eval.matches_expected,
                    "target_failure_class": target_eval.failure_class,
                    "control_matches": control_eval.matches_expected,
                    "control_failure_class": control_eval.failure_class,
                    "retryable": candidate_retry,
                    "will_retry": retry_allowed,
                }
            )

            if mgmt_verified and target_eval.matches_expected and control_eval.matches_expected:
                verification_outcome = "verified"
                break
            if not mgmt_verified:
                # A Management API mismatch/error is authoritative; identity evaluations
                # cannot conceal it and must not cause a retry loop.
                verification_outcome = "management_state_mismatch"
                break
            if not candidate_retry:
                verification_outcome = "permanent_evaluation_failure"
                break
            if not retry_allowed:
                retry_exhausted = True
                verification_outcome = (
                    "time_budget_exhausted"
                    if verification_deadline - self._monotonic_clock() <= 0
                    else "retry_limit_exhausted"
                )
                break

            remaining = verification_deadline - self._monotonic_clock()
            delay = min(self._settings.verification_retry_delay_seconds, max(0.0, remaining))
            if delay > 0:
                self._sleeper(delay)

        if target_eval is None or control_eval is None:
            # The budget can expire before the first edge call (for example after a slow
            # Management API read). Preserve independent failure evidence without a request.
            target_eval = target_eval or self._evaluate_tenant_check(
                role="target",
                tenant_id=snapshot.tenant_id,
                feature_name=feature_name,
                expected_enabled=expected_target_enabled,
                timeout_seconds=0,
            )
            control_eval = control_eval or self._evaluate_tenant_check(
                role="control",
                tenant_id=resolved_control,
                feature_name=feature_name,
                expected_enabled=expected_control_enabled,
                timeout_seconds=0,
            )
            retry_exhausted = mgmt_verified
            verification_outcome = (
                "time_budget_exhausted" if mgmt_verified else "management_state_mismatch"
            )

        verified = bool(
            mgmt_verified and target_eval.matches_expected and control_eval.matches_expected
        )
        details: dict[str, Any] = {
            "feature_name": feature_name,
            "verification_mode": "restoration" if expect_restored else "rollout",
            "verification_attempt_count": len(verification_attempts),
            "verification_attempts": verification_attempts,
            "verification_outcome": verification_outcome,
            "verification_retry_exhausted": retry_exhausted,
        }
        if mgmt_error:
            details["management_error"] = mgmt_error

        return RolloutVerificationResponse(
            rollout_id=snapshot.rollout_id,
            status=snapshot.status,
            verified=verified,
            management_verified=mgmt_verified,
            live_version_uuid=live_uuid,
            target_evaluation=target_eval,
            control_evaluation=control_eval,
            details=details,
        )

    def apply_request(
        self,
        request_id: str,
        payload: RolloutApplyRequest | None = None,
        *,
        principal: Principal | None = None,
        actor_id: str | None = None,
        auth_method: str | None = None,
    ) -> RolloutExecutionResponse:
        req = self._store.get_change_request(request_id)
        if req is None:
            raise RequestNotFoundError(f"Change request {request_id!r} was not found.")
        if req.status != "APPROVED":
            raise ApprovalConflictError(
                f"Change request {request_id!r} cannot be applied from status {req.status!r}; approval is required."
            )
        approval = self._store.get_approval_decision(request_id)
        if approval is None or approval.decision != "APPROVED":
            raise ApprovalConflictError(
                f"Change request {request_id!r} has no valid APPROVED decision record."
            )

        actor = (
            principal.actor_key
            if principal is not None
            else (actor_id.strip() if actor_id and actor_id.strip() else approval.approver_id)
        )
        resolved_auth_method = (
            principal.authentication_method if principal is not None else auth_method
        )
        trigger_source = "manual_api" if (principal is not None or resolved_auth_method is not None) else None
        attr = _api_attribution(resolved_auth_method, actor, principal=principal)

        if req.requested_expiry_at is not None:
            expiry_dt = datetime.fromisoformat(req.requested_expiry_at)
            if expiry_dt.astimezone(timezone.utc) <= datetime.now(timezone.utc):
                self._store.update_request_status(request_id, status="FAILED")
                self._store.record_audit_event(
                    event_type="ROLLOUT_APPLY_FAILED",
                    outcome="FAILURE",
                    request_id=request_id,
                    tenant_id=req.tenant_id,
                    feature_id=req.feature_id,
                    actor_id=actor,
                    principal=principal,
                    trigger_source=trigger_source,
                    details={
                        "reason": "Change request expired before apply.",
                        **attr,
                    },
                )
                raise ApprovalConflictError(
                    f"Change request {request_id!r} expired at {req.requested_expiry_at}; create a new request."
                )

        control_tenant = resolve_control_tenant(
            req.tenant_id, payload.control_tenant_id if payload else None
        )
        rollout_id = f"cp-{uuid.uuid4().hex[:16]}"

        # Atomically claim the approved request for this brand-new rollout_id (never reuses Stage 1 snapshot).
        self._store.link_request_rollout(request_id, rollout_id=rollout_id)

        try:
            snap_summary = self._snapshots.capture_snapshot(
                project_id=req.project_id,
                environment_id=req.environment_id,
                feature_id=req.feature_id,
                tenant_id=req.tenant_id,
                rollout_id=rollout_id,
                requested_expiry_at=req.requested_expiry_at,
                idempotent=False,
                control_tenant_id=control_tenant,
            )
        except Exception as exc:
            self._store.update_request_status(request_id, status="FAILED")
            self._store.record_audit_event(
                event_type="SNAPSHOT_CAPTURE_FAILED",
                outcome="FAILURE",
                request_id=request_id,
                rollout_id=rollout_id,
                tenant_id=req.tenant_id,
                feature_id=req.feature_id,
                actor_id=actor,
                principal=principal,
                trigger_source=trigger_source,
                details={"error": self._mask(f"{type(exc).__name__}: {exc}"), **attr},
            )
            raise

        self._store.record_audit_event(
            event_type="SNAPSHOT_CAPTURED",
            outcome="SUCCESS",
            request_id=request_id,
            rollout_id=rollout_id,
            tenant_id=req.tenant_id,
            feature_id=req.feature_id,
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            details={
                "previous_version_uuid": snap_summary.previous_version_uuid,
                "control_tenant_id": snap_summary.control_tenant_id,
                **attr,
            },
        )
        self._store.record_audit_event(
            event_type="ROLLOUT_APPLY_ATTEMPTED",
            outcome="INFO",
            request_id=request_id,
            rollout_id=rollout_id,
            tenant_id=req.tenant_id,
            feature_id=req.feature_id,
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            details={"desired_enabled": req.desired_enabled, **attr},
        )

        try:
            apply_result = self._rollouts.apply_rollout(
                rollout_id,
                target_enabled=req.desired_enabled,
                description=(
                    payload.description
                    if payload and payload.description
                    else f"ChangePilot request {request_id}: set {req.feature_name}={req.desired_enabled} for tenant_id={req.tenant_id}"
                ),
            )
        except (RolloutSafetyError, FlagsmithAPIError, RolloutStateError) as exc:
            snap = self._store.get_snapshot(rollout_id)
            snap_status = snap.status if snap is not None else "FAILED"
            req_status = "UNCERTAIN" if snap_status == "APPLY_UNCERTAIN" else "FAILED"
            self._store.update_request_status(request_id, status=req_status)
            self._store.record_audit_event(
                event_type="ROLLOUT_APPLY_UNCERTAIN" if req_status == "UNCERTAIN" else "ROLLOUT_APPLY_FAILED",
                outcome="UNCERTAIN" if req_status == "UNCERTAIN" else "FAILURE",
                request_id=request_id,
                rollout_id=rollout_id,
                tenant_id=req.tenant_id,
                feature_id=req.feature_id,
                actor_id=actor,
                principal=principal,
                trigger_source=trigger_source,
                details={
                    "rollout_status": snap_status,
                    "error": self._mask(f"{type(exc).__name__}: {exc}"),
                    **attr,
                },
            )
            raise

        snap = self._store.get_snapshot(rollout_id)
        assert snap is not None
        verification = self._verify_live_rollout(
            snap,
            linked_req=req,
            control_tenant_id=control_tenant,
            expect_restored=False,
        )
        if not verification.verified:
            # Never silently mark ACTIVE/APPLIED when independent target/control verification fails.
            snap = self._store.update_rollout_state(
                rollout_id,
                status="ROLLBACK_PENDING",
                expected_statuses=("ACTIVE",),
                operation_phase="FLAGS_VERIFICATION_FAILED",
                last_error=(
                    "Independent target/control Flags verification failed after version publish: "
                    f"target={verification.target_evaluation.actual_enabled}, "
                    f"control={verification.control_evaluation.actual_enabled}."
                ),
            )
            self._store.update_request_status(request_id, status="UNCERTAIN")
            self._store.record_audit_event(
                event_type="ROLLOUT_VERIFICATION_FAILED",
                outcome="FAILURE",
                request_id=request_id,
                rollout_id=rollout_id,
                tenant_id=req.tenant_id,
                feature_id=req.feature_id,
                actor_id=actor,
                principal=principal,
                trigger_source=trigger_source,
                details={**verification.model_dump(), **attr},
            )
            failed_verification = verification.model_copy(update={"status": snap.status})
            raise RolloutVerificationError(
                f"Rollout {rollout_id} published version {apply_result.applied_version_uuid}, "
                "but independent target/control verification failed; marked ROLLBACK_PENDING.",
                verification=failed_verification,
            )

        applied_at_dt = datetime.now(timezone.utc)
        applied_at_iso = applied_at_dt.isoformat()
        computed_expiry_iso: str | None = None
        if req.requested_expiry_at is None and req.requested_duration_seconds is not None:
            computed_expiry_iso = (
                applied_at_dt + timedelta(seconds=req.requested_duration_seconds)
            ).isoformat()

        snap, _ = self._store.finalize_applied_expiry(
            rollout_id,
            request_id=request_id,
            applied_at=applied_at_iso,
            requested_expiry_at=computed_expiry_iso,
        )
        self._store.record_audit_event(
            event_type="ROLLOUT_APPLIED",
            outcome="SUCCESS",
            request_id=request_id,
            rollout_id=rollout_id,
            tenant_id=req.tenant_id,
            feature_id=req.feature_id,
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            details={
                "applied_version_uuid": apply_result.applied_version_uuid,
                "target_segment_id": apply_result.target_segment_id,
                "operation": apply_result.operation,
                "applied_at": applied_at_iso,
                "effective_expiry_at": snap.requested_expiry_at,
                "requested_duration_seconds": req.requested_duration_seconds,
                **attr,
            },
        )
        self._store.record_audit_event(
            event_type="ROLLOUT_VERIFIED",
            outcome="SUCCESS",
            request_id=request_id,
            rollout_id=rollout_id,
            tenant_id=req.tenant_id,
            feature_id=req.feature_id,
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            details={**verification.model_dump(), **attr},
        )
        return RolloutExecutionResponse(
            rollout=to_rollout_response(snap, request_id=request_id),
            verification=verification,
        )

    def verify_rollout(
        self,
        rollout_id: str,
        payload: RolloutVerifyRequest | None = None,
        *,
        principal: Principal | None = None,
        actor_id: str | None = None,
        auth_method: str | None = None,
    ) -> RolloutVerificationResponse:
        snap = self._store.get_snapshot(rollout_id)
        if snap is None:
            raise RequestNotFoundError(f"Rollout {rollout_id!r} was not found.")
        linked_req = self._store.get_change_request_by_rollout_id(rollout_id)
        actor = principal.actor_key if principal is not None else actor_id
        resolved_auth_method = (
            principal.authentication_method if principal is not None else auth_method
        )
        trigger_source = "manual_api" if (principal is not None or resolved_auth_method is not None) else None
        attr = _api_attribution(resolved_auth_method, actor, principal=principal)
        supplied_control = payload.control_tenant_id if payload else None
        request_id = linked_req.request_id if linked_req else None

        persisted_control: str | None = None
        legacy_error: str | None = None
        try:
            persisted_control = enforce_persisted_control_tenant(
                self._store,
                snap,
                supplied_control_tenant_id=supplied_control,
                operation="verify",
                actor_id=actor,
                principal=principal,
                trigger_source=trigger_source,
                request_id=request_id,
                extra_details=attr,
            )
        except LegacyControlTenantError as exc:
            if supplied_control is not None:
                raise
            legacy_error = str(exc)

        if payload and payload.reconcile and snap.status in (
            "APPLYING",
            "APPLY_UNCERTAIN",
            "ROLLING_BACK",
            "ROLLBACK_PENDING",
            "ROLLBACK_FAILED",
            "ROLLBACK_UNCERTAIN",
        ):
            target_enabled = linked_req.desired_enabled if linked_req is not None else True
            snap = self._rollouts.reconcile_rollout(rollout_id, target_enabled=target_enabled)
            if linked_req is not None:
                if snap.status == "ACTIVE":
                    self._store.update_request_status(linked_req.request_id, status="APPLIED")
                elif snap.status == "ROLLED_BACK":
                    self._store.update_request_status(linked_req.request_id, status="ROLLED_BACK")
                elif snap.status == "FAILED":
                    self._store.update_request_status(linked_req.request_id, status="FAILED")
                else:
                    self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
            self._store.record_audit_event(
                event_type="ROLLOUT_RECONCILED",
                outcome="INFO",
                request_id=linked_req.request_id if linked_req else None,
                rollout_id=rollout_id,
                tenant_id=snap.tenant_id,
                feature_id=snap.feature_id,
                actor_id=actor,
                principal=principal,
                trigger_source=trigger_source,
                details={
                    "reconciled_status": snap.status,
                    "operation_phase": snap.operation_phase,
                    **attr,
                },
            )

        expect_restored = snap.status in (
            "ROLLED_BACK",
            "ROLLBACK_PENDING",
            "ROLLING_BACK",
            "ROLLBACK_FAILED",
            "ROLLBACK_UNCERTAIN",
        )
        if persisted_control is None:
            # Legacy record without persisted control identity: verify Management & target state
            # conservatively, but never claim control identity or overall verification passed.
            snap_default, _ = _extract_default_and_overrides(snap.previous_feature_states)
            expected_control_enabled = bool(snap_default["enabled"])
            expected_target_enabled = (
                (
                    bool(snap.previous_segment_override["enabled"])
                    if snap.previous_segment_override is not None
                    else expected_control_enabled
                )
                if expect_restored
                else (linked_req.desired_enabled if linked_req is not None else True)
            )
            feature_name = self._resolve_feature_name(snap, linked_req)
            target_eval = self._evaluate_tenant_check(
                role="target",
                tenant_id=snap.tenant_id,
                feature_name=feature_name,
                expected_enabled=expected_target_enabled,
            )
            verification = RolloutVerificationResponse(
                rollout_id=snap.rollout_id,
                status=snap.status,
                verified=False,
                management_verified=False,
                live_version_uuid=None,
                target_evaluation=target_eval,
                control_evaluation=TenantEvaluationCheck(
                    role="control",
                    tenant_id="UNKNOWN_LEGACY",
                    expected_enabled=expected_control_enabled,
                    actual_enabled=None,
                    matches_expected=False,
                    error=legacy_error or "Legacy rollout lacks persisted control_tenant_id.",
                ),
                details={
                    "feature_name": feature_name,
                    "verification_mode": "restoration" if expect_restored else "rollout",
                    "legacy_missing_control_tenant": True,
                    "manual_intervention_required": True,
                },
            )
        else:
            verification = self._verify_live_rollout(
                snap,
                linked_req=linked_req,
                control_tenant_id=persisted_control,
                expect_restored=expect_restored,
            )
        event_type = (
            ("RESTORATION_VERIFIED" if verification.verified else "RESTORATION_VERIFICATION_FAILED")
            if expect_restored
            else ("ROLLOUT_VERIFIED" if verification.verified else "ROLLOUT_VERIFICATION_FAILED")
        )
        self._store.record_audit_event(
            event_type=event_type,
            outcome="SUCCESS" if verification.verified else "FAILURE",
            request_id=linked_req.request_id if linked_req else None,
            rollout_id=rollout_id,
            tenant_id=snap.tenant_id,
            feature_id=snap.feature_id,
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            details={**verification.model_dump(), **attr},
        )
        return verification

    def rollback_rollout(
        self,
        rollout_id: str,
        payload: RollbackRequest,
        *,
        principal: Principal | None = None,
        operator_id: str | None = None,
        auth_method: str | None = None,
    ) -> RolloutExecutionResponse:
        if payload.confirm_rollback is not True:
            raise RolloutAuthorizationError(
                "Explicit rollback authorization required: confirm_rollback must be true."
            )

        snap = self._store.get_snapshot(rollout_id)
        if snap is None:
            raise RequestNotFoundError(f"Rollout {rollout_id!r} was not found.")
        linked_req = self._store.get_change_request_by_rollout_id(rollout_id)
        actor = (
            principal.actor_key
            if principal is not None
            else (operator_id.strip() if operator_id and operator_id.strip() else "unknown_operator")
        )
        resolved_auth_method = (
            principal.authentication_method if principal is not None else auth_method
        )
        trigger_source = "manual_api" if (principal is not None or resolved_auth_method is not None) else None
        attr = _api_attribution(resolved_auth_method, actor, principal=principal)
        persisted_control = enforce_persisted_control_tenant(
            self._store,
            snap,
            supplied_control_tenant_id=payload.control_tenant_id,
            operation="manual_rollback",
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            request_id=linked_req.request_id if linked_req else None,
            extra_details=attr,
        )

        self._store.record_audit_event(
            event_type="ROLLBACK_ATTEMPTED",
            outcome="INFO",
            request_id=linked_req.request_id if linked_req else None,
            rollout_id=rollout_id,
            tenant_id=snap.tenant_id,
            feature_id=snap.feature_id,
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            details={"reason": payload.reason, "prior_status": snap.status, **attr},
        )

        try:
            self._rollouts.rollback_rollout(
                rollout_id,
                description=f"ChangePilot rollback by {actor}: {payload.reason}",
            )
        except (RolloutSafetyError, FlagsmithAPIError, RolloutStateError) as exc:
            updated_snap = self._store.get_snapshot(rollout_id)
            snap_status = updated_snap.status if updated_snap is not None else snap.status
            if linked_req is not None and snap_status in (
                "ROLLBACK_FAILED",
                "ROLLBACK_UNCERTAIN",
                "ROLLBACK_PENDING",
            ):
                self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
            event_type = (
                "ROLLBACK_UNCERTAIN"
                if snap_status == "ROLLBACK_UNCERTAIN" or isinstance(exc, RolloutUncertainError)
                else "ROLLBACK_FAILED"
            )
            self._store.record_audit_event(
                event_type=event_type,
                outcome="UNCERTAIN" if event_type == "ROLLBACK_UNCERTAIN" else "FAILURE",
                request_id=linked_req.request_id if linked_req else None,
                rollout_id=rollout_id,
                tenant_id=snap.tenant_id,
                feature_id=snap.feature_id,
                actor_id=actor,
                principal=principal,
                trigger_source=trigger_source,
                details={
                    "rollout_status": snap_status,
                    "error": self._mask(f"{type(exc).__name__}: {exc}"),
                    **attr,
                },
            )
            raise

        restored_snap = self._store.get_snapshot(rollout_id)
        assert restored_snap is not None
        verification = self._verify_live_rollout(
            restored_snap,
            linked_req=linked_req,
            control_tenant_id=persisted_control,
            expect_restored=True,
        )
        if not verification.verified:
            unresolved_snap = self._store.update_rollout_state(
                rollout_id,
                status="ROLLBACK_UNCERTAIN",
                expected_statuses=("ROLLED_BACK",),
                operation_phase="FLAGS_RESTORATION_VERIFICATION_FAILED",
                last_error=(
                    "Management API restoration completed, but independent target/control "
                    "Flags verification did not confirm restoration."
                ),
            )
            if linked_req is not None:
                self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
            self._store.record_audit_event(
                event_type="RESTORATION_VERIFICATION_FAILED",
                outcome="FAILURE",
                request_id=linked_req.request_id if linked_req else None,
                rollout_id=rollout_id,
                tenant_id=restored_snap.tenant_id,
                feature_id=restored_snap.feature_id,
                actor_id=actor,
                principal=principal,
                trigger_source=trigger_source,
                details={
                    **verification.model_copy(update={"status": unresolved_snap.status}).model_dump(),
                    **attr,
                },
            )
            verification = verification.model_copy(update={"status": unresolved_snap.status})
            raise RolloutVerificationError(
                f"Rollback {rollout_id} completed on Management API, but independent Flags verification failed.",
                verification=verification,
            )

        if linked_req is not None:
            self._store.update_request_status(linked_req.request_id, status="ROLLED_BACK")
        self._store.record_audit_event(
            event_type="ROLLBACK_SUCCEEDED",
            outcome="SUCCESS",
            request_id=linked_req.request_id if linked_req else None,
            rollout_id=rollout_id,
            tenant_id=restored_snap.tenant_id,
            feature_id=restored_snap.feature_id,
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            details={"rollback_version_uuid": restored_snap.rollback_version_uuid, **attr},
        )
        self._store.record_audit_event(
            event_type="RESTORATION_VERIFIED",
            outcome="SUCCESS",
            request_id=linked_req.request_id if linked_req else None,
            rollout_id=rollout_id,
            tenant_id=restored_snap.tenant_id,
            feature_id=restored_snap.feature_id,
            actor_id=actor,
            principal=principal,
            trigger_source=trigger_source,
            details={**verification.model_dump(), **attr},
        )
        return RolloutExecutionResponse(
            rollout=to_rollout_response(
                restored_snap,
                request_id=linked_req.request_id if linked_req else None,
            ),
            verification=verification,
        )
