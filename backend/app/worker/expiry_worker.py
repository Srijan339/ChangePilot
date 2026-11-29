"""Bounded automatic expiry discovery and restoration worker for ChangePilot."""

from __future__ import annotations

import logging
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from app.config import Settings, mask_text_secrets
from app.flagsmith_client import FlagsmithAPIError, FlagsmithClient
from app.rollout import (
    ConcurrentModificationError,
    RolloutSafetyError,
    RolloutService,
    RolloutUncertainError,
)
from app.services.rollout_orchestration import (
    RolloutOrchestrationService,
    enforce_persisted_control_tenant,
)
from app.security import WORKER_SERVICE_PRINCIPAL, Principal
from app.store import (
    ControlTenantMismatchError,
    LegacyControlTenantError,
    RolloutStateError,
    SnapshotRecord,
    SnapshotStore,
    SnapshotStoreError,
    WorkerRolloutStateRecord,
)
from app.worker.recovery import (
    StartupRecoveryService,
    WorkerEventClock,
    build_worker_attribution,
    compute_backoff_seconds,
)

logger = logging.getLogger(__name__)


class ExpiryWorker:
    """Discovers expired active rollouts and safely restores Flagsmith state via RolloutService."""

    def __init__(
        self,
        settings: Settings,
        store: SnapshotStore,
        *,
        client_factory: Callable[[Settings], FlagsmithClient] | None = None,
        owner_id: str | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        if hasattr(store, "register_secrets"):
            store.register_secrets(
                (
                    settings.flagsmith_management_api_key,
                    settings.flagsmith_environment_key,
                    settings.operator_token,
                    settings.flagsmith_environment_api_key,
                )
            )
        self._client_factory = client_factory
        self._owner_id = owner_id or f"expiry-worker-{uuid.uuid4().hex[:8]}"
        self._recovery = StartupRecoveryService(
            settings,
            store,
            client_factory=client_factory,
            owner_id=f"{self._owner_id}:recovery",
        )

    @property
    def owner_id(self) -> str:
        return self._owner_id

    def _mask(self, text: str) -> str:
        secrets = (
            self._settings.flagsmith_management_api_key,
            self._settings.flagsmith_environment_key,
            self._settings.operator_token,
            self._settings.dev_auth_token,
            self._settings.flagsmith_environment_api_key,
        )
        return mask_text_secrets(text, secrets)

    def _new_client(self) -> FlagsmithClient:
        if self._client_factory is not None:
            return self._client_factory(self._settings)
        return FlagsmithClient(self._settings)

    def _safe_sync_request_status(self, request_id: str | None, *, status: str) -> None:
        if request_id is None:
            return
        try:
            self._store.update_request_status(request_id, status=status)
        except Exception as exc:
            logger.warning(
                "Failed to sync change_request=%s status=%s: %s",
                request_id,
                status,
                self._mask(f"{type(exc).__name__}: {exc}"),
            )

    def _safe_record_audit(self, **kwargs: Any) -> None:
        try:
            kwargs.setdefault("principal", WORKER_SERVICE_PRINCIPAL)
            kwargs["actor_id"] = WORKER_SERVICE_PRINCIPAL.actor_key
            self._store.record_audit_event(**kwargs)
        except Exception as exc:
            logger.warning(
                "Failed to record audit event %s: %s",
                kwargs.get("event_type"),
                self._mask(f"{type(exc).__name__}: {exc}"),
            )

    def run_once(
        self,
        *,
        now: datetime | None = None,
        control_tenant_id: str | None = None,
        principal: Principal | None = None,
        actor_id: str | None = None,
        trigger_source: str = "expiry_worker",
        auth_method: str | None = None,
    ) -> dict[str, Any]:
        """Execute one bounded reconciliation + expiry discovery/rollback cycle."""
        clock = WorkerEventClock(now)
        now_dt = clock.start_dt
        now_iso = clock.start_iso
        attribution = build_worker_attribution(
            worker_instance_id=self._owner_id,
            trigger_source=trigger_source,
            triggered_by=actor_id,
            auth_method=auth_method,
            principal=principal,
        )
        resolved_trigger = str(attribution["trigger_source"])
        triggered_by = principal.actor_key if principal is not None else actor_id
        resolved_auth = (
            principal.authentication_method
            if principal is not None
            else (auth_method or WORKER_SERVICE_PRINCIPAL.authentication_method)
        )

        reconciled_items = self._recovery.reconcile_abandoned_operations(
            now=now_dt,
            control_tenant_id=control_tenant_id,
            principal=principal,
            actor_id=actor_id,
            trigger_source=trigger_source,
            auth_method=auth_method,
            clock=clock,
        )

        expiry_items: list[dict[str, Any]] = []
        db_errors = sum(1 for item in reconciled_items if item.get("outcome") == "db_error")

        try:
            due_rollouts = self._store.list_due_expired_rollouts(now=now_dt)
        except (sqlite3.Error, SnapshotStoreError) as exc:
            masked = self._mask(f"{type(exc).__name__}: {exc}")
            logger.error("Expiry discovery failed due to SQLite error: %s", masked)
            return {
                "ran_at": now_iso,
                "owner_id": self._owner_id,
                "triggered_by": triggered_by,
                "triggered_by_key": principal.actor_key if principal is not None else None,
                "trigger_source": resolved_trigger,
                "auth_method": resolved_auth,
                "actor_type": principal.actor_type if principal is not None else WORKER_SERVICE_PRINCIPAL.actor_type,
                "identity_verified": principal.identity_verified if principal is not None else False,
                "reconciled_count": len(reconciled_items),
                "reconciled": reconciled_items,
                "processed_count": 0,
                "succeeded_count": 0,
                "failed_count": 0,
                "uncertain_count": 0,
                "db_error_count": db_errors + 1,
                "results": [],
                "error": masked,
            }

        for snapshot, worker_state in due_rollouts:
            rollout_id = snapshot.rollout_id
            try:
                claimed = self._store.try_claim_worker_rollout(
                    rollout_id,
                    owner_id=self._owner_id,
                    lease_seconds=self._settings.worker_lease_seconds,
                    now=now_dt,
                )
            except (sqlite3.Error, SnapshotStoreError) as exc:
                db_errors += 1
                expiry_items.append(
                    {
                        "rollout_id": rollout_id,
                        "tenant_id": snapshot.tenant_id,
                        "status": snapshot.status,
                        "outcome": "db_error",
                        "verified": False,
                        "error": self._mask(f"{type(exc).__name__}: {exc}"),
                    }
                )
                continue

            if not claimed:
                continue

            try:
                item_result = self._process_single_expired(
                    rollout_id=rollout_id,
                    initial_snapshot=snapshot,
                    worker_state=worker_state,
                    clock=clock,
                    attribution=attribution,
                    control_tenant_id=control_tenant_id,
                )
                if item_result.get("outcome") == "db_error":
                    db_errors += 1
                expiry_items.append(item_result)
            finally:
                try:
                    self._store.release_worker_rollout_claim(rollout_id, owner_id=self._owner_id)
                except (sqlite3.Error, SnapshotStoreError):
                    logger.warning("Failed to release expiry worker lease for rollout_id=%s", rollout_id)

        succeeded_count = sum(1 for item in expiry_items if item.get("outcome") == "rolled_back")
        uncertain_count = sum(
            1
            for item in expiry_items
            if item.get("status") == "ROLLBACK_UNCERTAIN" or item.get("outcome") == "uncertain"
        )
        failed_count = sum(
            1
            for item in expiry_items
            if item.get("outcome") in ("failed_retry_scheduled", "conflict_manual_intervention", "manual_intervention_required", "db_error")
        )

        return {
            "ran_at": now_iso,
            "owner_id": self._owner_id,
            "triggered_by": triggered_by,
            "triggered_by_key": principal.actor_key if principal is not None else None,
            "trigger_source": resolved_trigger,
            "auth_method": resolved_auth,
            "actor_type": principal.actor_type if principal is not None else WORKER_SERVICE_PRINCIPAL.actor_type,
            "identity_verified": principal.identity_verified if principal is not None else False,
            "reconciled_count": len(reconciled_items),
            "reconciled": reconciled_items,
            "processed_count": len(expiry_items),
            "succeeded_count": succeeded_count,
            "failed_count": failed_count,
            "uncertain_count": uncertain_count,
            "db_error_count": db_errors,
            "results": expiry_items,
            "error": None,
        }

    def _process_single_expired(
        self,
        *,
        rollout_id: str,
        initial_snapshot: SnapshotRecord,
        worker_state: WorkerRolloutStateRecord | None,
        clock: WorkerEventClock,
        attribution: dict[str, Any],
        control_tenant_id: str | None,
    ) -> dict[str, Any]:
        snapshot = self._store.get_snapshot(rollout_id) or initial_snapshot
        if snapshot.status not in ("ACTIVE", "ROLLBACK_PENDING", "ROLLBACK_FAILED"):
            return {
                "rollout_id": rollout_id,
                "tenant_id": snapshot.tenant_id,
                "status": snapshot.status,
                "outcome": "skipped_not_eligible",
                "verified": snapshot.status == "ROLLED_BACK",
            }

        linked_req = self._store.get_change_request_by_rollout_id(rollout_id)
        request_id = linked_req.request_id if linked_req is not None else None
        refreshed_ws = self._store.get_worker_rollout_state(rollout_id) or worker_state
        current_retries = refreshed_ws.retry_count if refreshed_ws is not None else 0

        # Record EXPIRY_DETECTED once when expiry is first observed.
        if refreshed_ws is None or refreshed_ws.expiry_detected_at is None:
            detected_iso = clock.next_iso()
            self._store.upsert_worker_rollout_state(
                rollout_id,
                expiry_detected_at=detected_iso,
            )
            self._safe_record_audit(
                event_type="EXPIRY_DETECTED",
                outcome="INFO",
                request_id=request_id,
                rollout_id=rollout_id,
                tenant_id=snapshot.tenant_id,
                feature_id=snapshot.feature_id,
                actor_id=self._owner_id,
                details={
                    "requested_expiry_at": snapshot.requested_expiry_at,
                    "detected_at": detected_iso,
                    "rollout_status": snapshot.status,
                    **attribution,
                },
                created_at=detected_iso,
            )

        if refreshed_ws is not None and refreshed_ws.manual_intervention_required:
            return {
                "rollout_id": rollout_id,
                "tenant_id": snapshot.tenant_id,
                "status": snapshot.status,
                "outcome": "manual_intervention_required",
                "verified": False,
            }

        try:
            persisted_control = enforce_persisted_control_tenant(
                self._store,
                snapshot,
                supplied_control_tenant_id=control_tenant_id,
                operation="expiry_rollback",
                actor_id=WORKER_SERVICE_PRINCIPAL.actor_key,
                principal=WORKER_SERVICE_PRINCIPAL,
                request_id=request_id,
                created_at=clock.next_iso(),
                extra_details=attribution,
            )
        except LegacyControlTenantError as exc:
            err_msg = self._mask(str(exc))
            fail_iso = clock.next_iso()
            self._safe_sync_request_status(request_id, status="UNCERTAIN")
            self._safe_record_audit(
                event_type="EXPIRY_ROLLBACK_FAILED",
                outcome="FAILURE",
                request_id=request_id,
                rollout_id=rollout_id,
                tenant_id=snapshot.tenant_id,
                feature_id=snapshot.feature_id,
                actor_id=self._owner_id,
                details={
                    "rollout_status": snapshot.status,
                    "legacy_missing_control_tenant": True,
                    "manual_intervention_required": True,
                    "error": err_msg,
                    "timestamp": fail_iso,
                    **attribution,
                },
                created_at=fail_iso,
            )
            return {
                "rollout_id": rollout_id,
                "tenant_id": snapshot.tenant_id,
                "status": snapshot.status,
                "outcome": "manual_intervention_required",
                "verified": False,
                "error": err_msg,
            }
        except ControlTenantMismatchError as exc:
            return {
                "rollout_id": rollout_id,
                "tenant_id": snapshot.tenant_id,
                "status": snapshot.status,
                "outcome": "control_tenant_mismatch",
                "verified": False,
                "error": self._mask(str(exc)),
            }

        if current_retries >= self._settings.worker_max_retries:
            fail_iso = clock.next_iso()
            reason = (
                f"Reached maximum automatic expiry rollback retries ({self._settings.worker_max_retries}); "
                "manual intervention required."
            )
            self._store.upsert_worker_rollout_state(
                rollout_id,
                manual_intervention_required=True,
                manual_intervention_reason=reason,
                last_worker_error=reason,
                next_retry_at=None,
                last_attempt_at=fail_iso,
                clear_owner_id=self._owner_id,
            )
            self._safe_sync_request_status(request_id, status="UNCERTAIN")
            self._safe_record_audit(
                event_type="EXPIRY_ROLLBACK_FAILED",
                outcome="FAILURE",
                request_id=request_id,
                rollout_id=rollout_id,
                tenant_id=snapshot.tenant_id,
                feature_id=snapshot.feature_id,
                actor_id=self._owner_id,
                details={
                    "retry_count": current_retries,
                    "manual_intervention_required": True,
                    "error": reason,
                    "timestamp": fail_iso,
                    **attribution,
                },
                created_at=fail_iso,
            )
            return {
                "rollout_id": rollout_id,
                "tenant_id": snapshot.tenant_id,
                "status": snapshot.status,
                "outcome": "manual_intervention_required",
                "verified": False,
                "error": reason,
            }

        started_iso = clock.next_iso()
        self._safe_record_audit(
            event_type="EXPIRY_ROLLBACK_STARTED",
            outcome="INFO",
            request_id=request_id,
            rollout_id=rollout_id,
            tenant_id=snapshot.tenant_id,
            feature_id=snapshot.feature_id,
            actor_id=self._owner_id,
            details={
                "attempt": current_retries + 1,
                "prior_status": snapshot.status,
                "requested_expiry_at": snapshot.requested_expiry_at,
                "started_at": started_iso,
                **attribution,
            },
            created_at=started_iso,
        )

        client = self._new_client()
        try:
            rollout_svc = RolloutService(client, self._store)
            orch_svc = RolloutOrchestrationService(self._settings, client, self._store)

            try:
                rollout_svc.rollback_rollout(
                    rollout_id,
                    description=(
                        f"ChangePilot automatic expiry rollback ({rollout_id}): "
                        f"expired at {snapshot.requested_expiry_at}"
                    ),
                )
            except RolloutStateError as exc:
                # Another worker/operator already transitioned the lock (e.g. ROLLING_BACK / ROLLED_BACK).
                latest = self._store.get_snapshot(rollout_id) or snapshot
                return {
                    "rollout_id": rollout_id,
                    "tenant_id": snapshot.tenant_id,
                    "status": latest.status,
                    "outcome": "skipped_concurrent_lock",
                    "verified": latest.status == "ROLLED_BACK",
                    "error": self._mask(str(exc)),
                }
            except ConcurrentModificationError as exc:
                latest = self._store.get_snapshot(rollout_id) or snapshot
                masked_err = self._mask(f"{type(exc).__name__}: {exc}")
                next_retries = current_retries + 1
                fail_iso = clock.next_iso()
                reason = (
                    "External Flagsmith modification detected during automatic expiry rollback; "
                    "manual review required before retry."
                )
                self._store.upsert_worker_rollout_state(
                    rollout_id,
                    retry_count=next_retries,
                    next_retry_at=None,
                    manual_intervention_required=True,
                    manual_intervention_reason=reason,
                    last_worker_error=masked_err,
                    last_attempt_at=fail_iso,
                    clear_owner_id=self._owner_id,
                )
                self._safe_sync_request_status(request_id, status="UNCERTAIN")
                self._safe_record_audit(
                    event_type="EXPIRY_ROLLBACK_FAILED",
                    outcome="FAILURE",
                    request_id=request_id,
                    rollout_id=rollout_id,
                    tenant_id=snapshot.tenant_id,
                    feature_id=snapshot.feature_id,
                    actor_id=self._owner_id,
                    details={
                        "rollout_status": latest.status,
                        "conflict": True,
                        "manual_intervention_required": True,
                        "retry_count": next_retries,
                        "error": masked_err,
                        "timestamp": fail_iso,
                        **attribution,
                    },
                    created_at=fail_iso,
                )
                return {
                    "rollout_id": rollout_id,
                    "tenant_id": snapshot.tenant_id,
                    "status": latest.status,
                    "outcome": "conflict_manual_intervention",
                    "verified": False,
                    "error": masked_err,
                }
            except (RolloutUncertainError, RolloutSafetyError, FlagsmithAPIError) as exc:
                latest = self._store.get_snapshot(rollout_id) or snapshot
                masked_err = self._mask(f"{type(exc).__name__}: {exc}")
                next_retries = current_retries + 1
                exhausted = next_retries >= self._settings.worker_max_retries
                backoff_sec = compute_backoff_seconds(
                    next_retries,
                    base_seconds=self._settings.worker_retry_base_seconds,
                    max_seconds=self._settings.worker_retry_max_seconds,
                )
                fail_dt = clock.next_dt()
                fail_iso = fail_dt.isoformat()
                next_retry_iso = None if exhausted else (fail_dt + timedelta(seconds=backoff_sec)).isoformat()
                is_uncertain = isinstance(exc, RolloutUncertainError) or latest.status == "ROLLBACK_UNCERTAIN"
                self._store.upsert_worker_rollout_state(
                    rollout_id,
                    retry_count=next_retries,
                    next_retry_at=next_retry_iso,
                    manual_intervention_required=exhausted,
                    manual_intervention_reason=(
                        f"Exceeded max expiry rollback retries ({self._settings.worker_max_retries})."
                        if exhausted
                        else None
                    ),
                    last_worker_error=masked_err,
                    last_attempt_at=fail_iso,
                    clear_owner_id=self._owner_id,
                )
                self._safe_sync_request_status(request_id, status="UNCERTAIN")
                self._safe_record_audit(
                    event_type="EXPIRY_ROLLBACK_UNCERTAIN" if is_uncertain else "EXPIRY_ROLLBACK_FAILED",
                    outcome="UNCERTAIN" if is_uncertain else "FAILURE",
                    request_id=request_id,
                    rollout_id=rollout_id,
                    tenant_id=snapshot.tenant_id,
                    feature_id=snapshot.feature_id,
                    actor_id=self._owner_id,
                    details={
                        "rollout_status": latest.status,
                        "retry_count": next_retries,
                        "next_retry_at": next_retry_iso,
                        "manual_intervention_required": exhausted,
                        "error": masked_err,
                        "timestamp": fail_iso,
                        **attribution,
                    },
                    created_at=fail_iso,
                )
                return {
                    "rollout_id": rollout_id,
                    "tenant_id": snapshot.tenant_id,
                    "status": latest.status,
                    "outcome": (
                        "manual_intervention_required"
                        if exhausted
                        else ("uncertain" if is_uncertain else "failed_retry_scheduled")
                    ),
                    "verified": False,
                    "error": masked_err,
                }
            except (sqlite3.Error, SnapshotStoreError) as exc:
                masked_err = self._mask(f"{type(exc).__name__}: {exc}")
                return {
                    "rollout_id": rollout_id,
                    "tenant_id": snapshot.tenant_id,
                    "status": snapshot.status,
                    "outcome": "db_error",
                    "verified": False,
                    "error": masked_err,
                }

            # RolloutService verified Management API restoration (ROLLED_BACK).
            # Now independently verify target customer and control customer via Flags API.
            restored = self._store.get_snapshot(rollout_id) or snapshot
            verification = orch_svc._verify_live_rollout(
                restored,
                linked_req=linked_req,
                control_tenant_id=persisted_control,
                expect_restored=True,
            )
            if not verification.verified:
                restored = self._store.update_rollout_state(
                    rollout_id,
                    status="ROLLBACK_UNCERTAIN",
                    expected_statuses=("ROLLED_BACK",),
                    operation_phase="FLAGS_RESTORATION_VERIFICATION_FAILED",
                    last_error=(
                        "Management API restoration completed, but independent target/control "
                        "Flags verification did not confirm restoration."
                    ),
                )
                verification = verification.model_copy(update={"status": restored.status})
                verify_fail_iso = clock.next_iso()
                uncertain_iso = clock.next_iso()
                masked_err = (
                    "Post-expiry Flags verification failed after Management API rollback: "
                    f"target={verification.target_evaluation.actual_enabled}, "
                    f"control={verification.control_evaluation.actual_enabled}."
                )
                next_retries = current_retries + 1
                self._store.upsert_worker_rollout_state(
                    rollout_id,
                    retry_count=next_retries,
                    manual_intervention_required=True,
                    manual_intervention_reason=masked_err,
                    last_worker_error=masked_err,
                    last_attempt_at=verify_fail_iso,
                    clear_owner_id=self._owner_id,
                )
                self._safe_sync_request_status(request_id, status="UNCERTAIN")
                self._safe_record_audit(
                    event_type="RESTORATION_VERIFICATION_FAILED",
                    outcome="FAILURE",
                    request_id=request_id,
                    rollout_id=rollout_id,
                    tenant_id=restored.tenant_id,
                    feature_id=restored.feature_id,
                    actor_id=self._owner_id,
                    details={**verification.model_dump(), **attribution},
                    created_at=verify_fail_iso,
                )
                self._safe_record_audit(
                    event_type="EXPIRY_ROLLBACK_UNCERTAIN",
                    outcome="UNCERTAIN",
                    request_id=request_id,
                    rollout_id=rollout_id,
                    tenant_id=restored.tenant_id,
                    feature_id=restored.feature_id,
                    actor_id=self._owner_id,
                    details={"error": masked_err, "timestamp": uncertain_iso, **attribution},
                    created_at=uncertain_iso,
                )
                return {
                    "rollout_id": rollout_id,
                    "tenant_id": restored.tenant_id,
                    "status": restored.status,
                    "outcome": "uncertain",
                    "verified": False,
                    "error": masked_err,
                }

            completed_iso = clock.next_iso()
            verified_iso = clock.next_iso()
            self._safe_sync_request_status(request_id, status="ROLLED_BACK")
            self._store.upsert_worker_rollout_state(
                rollout_id,
                next_retry_at=None,
                manual_intervention_required=False,
                manual_intervention_reason=None,
                last_worker_error=None,
                last_attempt_at=completed_iso,
                clear_owner_id=self._owner_id,
            )
            self._safe_record_audit(
                event_type="EXPIRY_ROLLBACK_SUCCEEDED",
                outcome="SUCCESS",
                request_id=request_id,
                rollout_id=rollout_id,
                tenant_id=restored.tenant_id,
                feature_id=restored.feature_id,
                actor_id=self._owner_id,
                details={
                    "rollback_version_uuid": restored.rollback_version_uuid,
                    "completed_at": completed_iso,
                    **attribution,
                },
                created_at=completed_iso,
            )
            self._safe_record_audit(
                event_type="RESTORATION_VERIFIED",
                outcome="SUCCESS",
                request_id=request_id,
                rollout_id=rollout_id,
                tenant_id=restored.tenant_id,
                feature_id=restored.feature_id,
                actor_id=self._owner_id,
                details={**verification.model_dump(), **attribution},
                created_at=verified_iso,
            )
            return {
                "rollout_id": rollout_id,
                "tenant_id": restored.tenant_id,
                "status": restored.status,
                "outcome": "rolled_back",
                "verified": True,
            }
        except (sqlite3.Error, SnapshotStoreError) as exc:
            masked = self._mask(f"{type(exc).__name__}: {exc}")
            logger.error("Database failure processing expiry for rollout_id=%s: %s", rollout_id, masked)
            return {
                "rollout_id": rollout_id,
                "tenant_id": snapshot.tenant_id,
                "status": snapshot.status,
                "outcome": "db_error",
                "verified": False,
                "error": masked,
            }
        finally:
            client.close()
