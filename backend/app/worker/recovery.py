"""Startup and cycle-level reconciliation for abandoned or uncertain ChangePilot rollouts."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from app.config import Settings, mask_text_secrets
from app.flagsmith_client import FlagsmithAPIError, FlagsmithClient
from app.rollout import RolloutService
from app.services.rollout_orchestration import (
    RolloutOrchestrationService,
    enforce_persisted_control_tenant,
)
from app.security import WORKER_SERVICE_PRINCIPAL, Principal
from app.store import (
    ControlTenantMismatchError,
    LegacyControlTenantError,
    SnapshotStore,
    SnapshotStoreError,
    WorkerRolloutStateRecord,
)

logger = logging.getLogger(__name__)


def compute_backoff_seconds(
    attempt_number: int,
    *,
    base_seconds: float,
    max_seconds: float,
) -> float:
    """Compute bounded exponential backoff delay in seconds."""
    exponent = max(0, int(attempt_number) - 1)
    return min(float(base_seconds) * (2**exponent), float(max_seconds))


class WorkerEventClock:
    """Provide consistent UTC timestamps for worker and recovery audit events.

    When ``now`` is explicitly injected (e.g., deterministic tests), every event
    in the cycle uses that exact injected UTC timestamp with zero artificial time
    increments; SQLite ``audit_events.seq`` preserves exact execution order. When
    ``now`` is None, fresh UTC wall-clock time is captured at each event.
    """

    def __init__(self, now: datetime | None = None) -> None:
        self._injected = now is not None
        self._start_dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    @property
    def start_dt(self) -> datetime:
        return self._start_dt

    @property
    def start_iso(self) -> str:
        return self._start_dt.isoformat()

    def next_dt(self) -> datetime:
        if self._injected:
            return self._start_dt
        return datetime.now(timezone.utc)

    def next_iso(self) -> str:
        return self.next_dt().isoformat()


def build_worker_attribution(
    *,
    worker_instance_id: str,
    trigger_source: str,
    triggered_by: str | None = None,
    auth_method: str | None = None,
    principal: Principal | None = None,
) -> dict[str, Any]:
    """Build structured worker service attribution without conflating human trigger and service actor."""
    resolved_triggered_by = principal.actor_key if principal is not None else triggered_by
    resolved_trigger_auth = (
        principal.authentication_method if principal is not None else auth_method
    )
    resolved_trigger_source = (
        "expiry_worker" if trigger_source == "scheduled" else trigger_source
    )
    return {
        "worker_instance_id": worker_instance_id,
        "trigger_source": resolved_trigger_source,
        "triggered_by": resolved_triggered_by,
        "triggered_by_key": principal.actor_key if principal is not None else None,
        "triggered_by_identity_verified": (
            principal.identity_verified if principal is not None else False
        ),
        "trigger_auth_method": resolved_trigger_auth,
        "auth_method": WORKER_SERVICE_PRINCIPAL.authentication_method,
        "actor_type": WORKER_SERVICE_PRINCIPAL.actor_type,
        "actor_key": WORKER_SERVICE_PRINCIPAL.actor_key,
        "actor_identity_verified": False,
    }


class StartupRecoveryService:
    """Safely reconciles interrupted/uncertain rollouts without issuing blind duplicate writes."""

    def __init__(
        self,
        settings: Settings,
        store: SnapshotStore,
        *,
        client_factory: Callable[[Settings], FlagsmithClient] | None = None,
        owner_id: str = "changepilot-recovery",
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
        self._owner_id = owner_id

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

    def _record_service_audit(self, **kwargs: Any) -> Any:
        kwargs.setdefault("principal", WORKER_SERVICE_PRINCIPAL)
        return self._store.record_audit_event(**kwargs)

    def reconcile_abandoned_operations(
        self,
        *,
        now: datetime | None = None,
        control_tenant_id: str | None = None,
        principal: Principal | None = None,
        actor_id: str | None = None,
        trigger_source: str = "expiry_worker",
        auth_method: str | None = None,
        clock: WorkerEventClock | None = None,
    ) -> list[dict[str, Any]]:
        """Inspect abandoned/uncertain rollouts against Flagsmith and update durable state safely."""
        resolved_clock = clock or WorkerEventClock(now)
        now_dt = resolved_clock.start_dt
        now_iso = resolved_clock.start_iso
        attribution = build_worker_attribution(
            worker_instance_id=self._owner_id,
            trigger_source=trigger_source,
            triggered_by=actor_id,
            auth_method=auth_method,
            principal=principal,
        )
        results: list[dict[str, Any]] = []

        try:
            candidates = self._store.list_abandoned_rollouts(now=now_dt)
        except (sqlite3.Error, SnapshotStoreError) as exc:
            masked = self._mask(f"{type(exc).__name__}: {exc}")
            logger.error("Recovery failed to query abandoned rollouts: %s", masked)
            return [{"outcome": "db_error", "error": masked}]

        for snapshot, worker_state in candidates:
            rollout_id = snapshot.rollout_id
            try:
                claimed = self._store.try_claim_worker_rollout(
                    rollout_id,
                    owner_id=self._owner_id,
                    lease_seconds=self._settings.worker_lease_seconds,
                    now=now_dt,
                )
            except (sqlite3.Error, SnapshotStoreError) as exc:
                results.append(
                    {
                        "rollout_id": rollout_id,
                        "outcome": "db_error",
                        "error": self._mask(f"{type(exc).__name__}: {exc}"),
                    }
                )
                continue

            if not claimed:
                continue

            try:
                item_result = self._reconcile_single(
                    rollout_id=rollout_id,
                    prior_status=snapshot.status,
                    worker_state=worker_state,
                    clock=resolved_clock,
                    attribution=attribution,
                    control_tenant_id=control_tenant_id,
                )
                results.append(item_result)
            finally:
                try:
                    self._store.release_worker_rollout_claim(rollout_id, owner_id=self._owner_id)
                except (sqlite3.Error, SnapshotStoreError):
                    logger.warning("Failed to release recovery lease for rollout_id=%s", rollout_id)

        return results

    def _reconcile_single(
        self,
        *,
        rollout_id: str,
        prior_status: str,
        worker_state: WorkerRolloutStateRecord | None,
        clock: WorkerEventClock,
        attribution: dict[str, Any],
        control_tenant_id: str | None,
    ) -> dict[str, Any]:
        linked_req = self._store.get_change_request_by_rollout_id(rollout_id)
        request_id = linked_req.request_id if linked_req is not None else None
        target_enabled = linked_req.desired_enabled if linked_req is not None else True
        current_retries = worker_state.retry_count if worker_state is not None else 0
        current_snap = self._store.get_snapshot(rollout_id)

        if current_snap is not None and control_tenant_id is not None:
            try:
                enforce_persisted_control_tenant(
                    self._store,
                    current_snap,
                    supplied_control_tenant_id=control_tenant_id,
                    operation="reconciliation",
                    actor_id=WORKER_SERVICE_PRINCIPAL.actor_key,
                    principal=WORKER_SERVICE_PRINCIPAL,
                    request_id=request_id,
                    created_at=clock.next_iso(),
                    extra_details=attribution,
                )
            except ControlTenantMismatchError as exc:
                return {
                    "rollout_id": rollout_id,
                    "prior_status": prior_status,
                    "reconciled_status": prior_status,
                    "outcome": "control_tenant_mismatch",
                    "error": self._mask(str(exc)),
                }
            except LegacyControlTenantError as exc:
                if linked_req is not None:
                    self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
                return {
                    "rollout_id": rollout_id,
                    "prior_status": prior_status,
                    "reconciled_status": prior_status,
                    "outcome": "manual_intervention_required",
                    "error": self._mask(str(exc)),
                }

        client = self._new_client()
        try:
            rollout_svc = RolloutService(client, self._store)
            orch_svc = RolloutOrchestrationService(self._settings, client, self._store)

            try:
                reconciled = rollout_svc.reconcile_rollout(rollout_id, target_enabled=target_enabled)
            except FlagsmithAPIError as exc:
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
                masked_err = self._mask(f"{type(exc).__name__}: {exc}")
                self._store.upsert_worker_rollout_state(
                    rollout_id,
                    retry_count=next_retries,
                    next_retry_at=next_retry_iso,
                    manual_intervention_required=exhausted,
                    manual_intervention_reason=(
                        f"Exceeded max recovery retries ({self._settings.worker_max_retries}) during Flagsmith outage."
                        if exhausted
                        else None
                    ),
                    last_worker_error=masked_err,
                    last_attempt_at=fail_iso,
                    clear_owner_id=self._owner_id,
                )
                self._record_service_audit(
                    event_type="EXPIRY_RECONCILIATION_COMPLETED",
                    outcome="FAILURE",
                    request_id=linked_req.request_id if linked_req else None,
                    rollout_id=rollout_id,
                    tenant_id=linked_req.tenant_id if linked_req else None,
                    feature_id=linked_req.feature_id if linked_req else None,
                    actor_id=self._owner_id,
                    details={
                        "prior_status": prior_status,
                        "reconciled_status": prior_status,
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
                    "prior_status": prior_status,
                    "reconciled_status": prior_status,
                    "outcome": "reconciliation_retry_scheduled",
                    "error": masked_err,
                }

            if reconciled.status == "ROLLED_BACK":
                try:
                    persisted_control = enforce_persisted_control_tenant(
                        self._store,
                        reconciled,
                        supplied_control_tenant_id=control_tenant_id,
                        operation="reconciliation",
                        actor_id=self._owner_id,
                        request_id=request_id,
                        created_at=clock.next_iso(),
                        extra_details=attribution,
                    )
                except (LegacyControlTenantError, ControlTenantMismatchError) as exc:
                    if linked_req is not None:
                        self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
                    err_msg = self._mask(str(exc))
                    event_iso = clock.next_iso()
                    self._record_service_audit(
                        event_type="EXPIRY_RECONCILIATION_COMPLETED",
                        outcome="UNCERTAIN",
                        request_id=request_id,
                        rollout_id=rollout_id,
                        tenant_id=reconciled.tenant_id,
                        feature_id=reconciled.feature_id,
                        actor_id=self._owner_id,
                        details={
                            "prior_status": prior_status,
                            "reconciled_status": reconciled.status,
                            "verified": False,
                            "legacy_missing_control_tenant": isinstance(exc, LegacyControlTenantError),
                            "manual_intervention_required": True,
                            "error": err_msg,
                            "timestamp": event_iso,
                            **attribution,
                        },
                        created_at=event_iso,
                    )
                    return {
                        "rollout_id": rollout_id,
                        "prior_status": prior_status,
                        "reconciled_status": reconciled.status,
                        "verified": False,
                        "outcome": "manual_intervention_required",
                        "error": err_msg,
                    }

                verification = orch_svc._verify_live_rollout(
                    reconciled,
                    linked_req=linked_req,
                    control_tenant_id=persisted_control,
                    expect_restored=True,
                )
                if verification.verified:
                    completed_iso = clock.next_iso()
                    verified_iso = clock.next_iso()
                    reconcile_iso = clock.next_iso()
                    if linked_req is not None:
                        self._store.update_request_status(linked_req.request_id, status="ROLLED_BACK")
                    self._store.upsert_worker_rollout_state(
                        rollout_id,
                        next_retry_at=None,
                        manual_intervention_required=False,
                        manual_intervention_reason=None,
                        last_worker_error=None,
                        last_attempt_at=completed_iso,
                        clear_owner_id=self._owner_id,
                    )
                    self._record_service_audit(
                        event_type="EXPIRY_ROLLBACK_SUCCEEDED",
                        outcome="SUCCESS",
                        request_id=linked_req.request_id if linked_req else None,
                        rollout_id=rollout_id,
                        tenant_id=reconciled.tenant_id,
                        feature_id=reconciled.feature_id,
                        actor_id=self._owner_id,
                        details={
                            "reconciled_from": prior_status,
                            "rollback_version_uuid": reconciled.rollback_version_uuid,
                            "completed_at": completed_iso,
                            **attribution,
                        },
                        created_at=completed_iso,
                    )
                    self._record_service_audit(
                        event_type="RESTORATION_VERIFIED",
                        outcome="SUCCESS",
                        request_id=linked_req.request_id if linked_req else None,
                        rollout_id=rollout_id,
                        tenant_id=reconciled.tenant_id,
                        feature_id=reconciled.feature_id,
                        actor_id=self._owner_id,
                        details={**verification.model_dump(), **attribution},
                        created_at=verified_iso,
                    )
                    self._record_service_audit(
                        event_type="EXPIRY_RECONCILIATION_COMPLETED",
                        outcome="SUCCESS",
                        request_id=linked_req.request_id if linked_req else None,
                        rollout_id=rollout_id,
                        tenant_id=reconciled.tenant_id,
                        feature_id=reconciled.feature_id,
                        actor_id=self._owner_id,
                        details={
                            "prior_status": prior_status,
                            "reconciled_status": "ROLLED_BACK",
                            "verified": True,
                            "completed_at": reconcile_iso,
                            **attribution,
                        },
                        created_at=reconcile_iso,
                    )
                    return {
                        "rollout_id": rollout_id,
                        "prior_status": prior_status,
                        "reconciled_status": "ROLLED_BACK",
                        "verified": True,
                        "outcome": "reconciled_rolled_back",
                    }

                # Management API looked restored, but independent Flags check failed!
                if linked_req is not None:
                    self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
                verify_fail_iso = clock.next_iso()
                reconcile_iso = clock.next_iso()
                err_msg = (
                    "Reconciliation confirmed Management API baseline, but independent Flags verification "
                    f"mismatched (target={verification.target_evaluation.actual_enabled}, "
                    f"control={verification.control_evaluation.actual_enabled})."
                )
                self._store.upsert_worker_rollout_state(
                    rollout_id,
                    manual_intervention_required=True,
                    manual_intervention_reason=err_msg,
                    last_worker_error=err_msg,
                    last_attempt_at=verify_fail_iso,
                    clear_owner_id=self._owner_id,
                )
                self._record_service_audit(
                    event_type="RESTORATION_VERIFICATION_FAILED",
                    outcome="FAILURE",
                    request_id=linked_req.request_id if linked_req else None,
                    rollout_id=rollout_id,
                    tenant_id=reconciled.tenant_id,
                    feature_id=reconciled.feature_id,
                    actor_id=self._owner_id,
                    details={**verification.model_dump(), **attribution},
                    created_at=verify_fail_iso,
                )
                self._record_service_audit(
                    event_type="EXPIRY_RECONCILIATION_COMPLETED",
                    outcome="UNCERTAIN",
                    request_id=linked_req.request_id if linked_req else None,
                    rollout_id=rollout_id,
                    tenant_id=reconciled.tenant_id,
                    feature_id=reconciled.feature_id,
                    actor_id=self._owner_id,
                    details={
                        "prior_status": prior_status,
                        "reconciled_status": reconciled.status,
                        "verified": False,
                        "manual_intervention_required": True,
                        "timestamp": reconcile_iso,
                        **attribution,
                    },
                    created_at=reconcile_iso,
                )
                return {
                    "rollout_id": rollout_id,
                    "prior_status": prior_status,
                    "reconciled_status": reconciled.status,
                    "verified": False,
                    "outcome": "verification_mismatch",
                }

            if reconciled.status in ("ROLLBACK_UNCERTAIN", "APPLY_UNCERTAIN"):
                if linked_req is not None:
                    self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
                uncertain_iso = clock.next_iso()
                reconcile_iso = clock.next_iso()
                reason = (
                    f"Reconciliation left rollout in {reconciled.status}: live Flagsmith state "
                    "requires manual operator inspection; active lock preserved."
                )
                self._store.upsert_worker_rollout_state(
                    rollout_id,
                    manual_intervention_required=True,
                    manual_intervention_reason=reason,
                    last_worker_error=reconciled.last_error or reason,
                    last_attempt_at=uncertain_iso,
                    clear_owner_id=self._owner_id,
                )
                self._record_service_audit(
                    event_type="EXPIRY_ROLLBACK_UNCERTAIN",
                    outcome="UNCERTAIN",
                    request_id=linked_req.request_id if linked_req else None,
                    rollout_id=rollout_id,
                    tenant_id=reconciled.tenant_id,
                    feature_id=reconciled.feature_id,
                    actor_id=self._owner_id,
                    details={
                        "prior_status": prior_status,
                        "reconciled_status": reconciled.status,
                        "manual_intervention_required": True,
                        "error": reconciled.last_error,
                        "timestamp": uncertain_iso,
                        **attribution,
                    },
                    created_at=uncertain_iso,
                )
                self._record_service_audit(
                    event_type="EXPIRY_RECONCILIATION_COMPLETED",
                    outcome="UNCERTAIN",
                    request_id=linked_req.request_id if linked_req else None,
                    rollout_id=rollout_id,
                    tenant_id=reconciled.tenant_id,
                    feature_id=reconciled.feature_id,
                    actor_id=self._owner_id,
                    details={
                        "prior_status": prior_status,
                        "reconciled_status": reconciled.status,
                        "manual_intervention_required": True,
                        "timestamp": reconcile_iso,
                        **attribution,
                    },
                    created_at=reconcile_iso,
                )
                return {
                    "rollout_id": rollout_id,
                    "prior_status": prior_status,
                    "reconciled_status": reconciled.status,
                    "outcome": "manual_intervention_required",
                }

            if reconciled.status == "ROLLBACK_FAILED":
                # Previous timed-out/crashed rollback did NOT publish on Flagsmith; check control identity before retry.
                if reconciled.control_tenant_id is None:
                    try:
                        enforce_persisted_control_tenant(
                            self._store,
                            reconciled,
                            supplied_control_tenant_id=control_tenant_id,
                            operation="reconciliation",
                            actor_id=self._owner_id,
                            request_id=request_id,
                            created_at=clock.next_iso(),
                            extra_details=attribution,
                        )
                    except LegacyControlTenantError as exc:
                        if linked_req is not None:
                            self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
                        err_msg = self._mask(str(exc))
                        event_iso = clock.next_iso()
                        self._record_service_audit(
                            event_type="EXPIRY_RECONCILIATION_COMPLETED",
                            outcome="UNCERTAIN",
                            request_id=request_id,
                            rollout_id=rollout_id,
                            tenant_id=reconciled.tenant_id,
                            feature_id=reconciled.feature_id,
                            actor_id=self._owner_id,
                            details={
                                "prior_status": prior_status,
                                "reconciled_status": "ROLLBACK_FAILED",
                                "legacy_missing_control_tenant": True,
                                "manual_intervention_required": True,
                                "error": err_msg,
                                "timestamp": event_iso,
                                **attribution,
                            },
                            created_at=event_iso,
                        )
                        return {
                            "rollout_id": rollout_id,
                            "prior_status": prior_status,
                            "reconciled_status": "ROLLBACK_FAILED",
                            "outcome": "manual_intervention_required",
                            "error": err_msg,
                        }
                if linked_req is not None:
                    self._store.update_request_status(linked_req.request_id, status="UNCERTAIN")
                exhausted = current_retries >= self._settings.worker_max_retries
                retry_iso = clock.next_iso()
                self._store.upsert_worker_rollout_state(
                    rollout_id,
                    next_retry_at=retry_iso if not exhausted else None,
                    manual_intervention_required=exhausted,
                    manual_intervention_reason=(
                        f"Exceeded max rollback retries ({self._settings.worker_max_retries}) before reconciliation."
                        if exhausted
                        else None
                    ),
                    last_worker_error=reconciled.last_error,
                    last_attempt_at=retry_iso,
                    clear_owner_id=self._owner_id,
                )
                self._record_service_audit(
                    event_type="EXPIRY_RECONCILIATION_COMPLETED",
                    outcome="INFO",
                    request_id=linked_req.request_id if linked_req else None,
                    rollout_id=rollout_id,
                    tenant_id=reconciled.tenant_id,
                    feature_id=reconciled.feature_id,
                    actor_id=self._owner_id,
                    details={
                        "prior_status": prior_status,
                        "reconciled_status": "ROLLBACK_FAILED",
                        "operation_phase": reconciled.operation_phase,
                        "eligible_for_retry": not exhausted,
                        "timestamp": retry_iso,
                        **attribution,
                    },
                    created_at=retry_iso,
                )
                return {
                    "rollout_id": rollout_id,
                    "prior_status": prior_status,
                    "reconciled_status": "ROLLBACK_FAILED",
                    "outcome": "reconciled_ready_for_retry" if not exhausted else "manual_intervention_required",
                }

            # Reconciled APPLYING/APPLY_UNCERTAIN -> ACTIVE or FAILED
            if linked_req is not None:
                if reconciled.status == "ACTIVE":
                    self._store.update_request_status(linked_req.request_id, status="APPLIED")
                elif reconciled.status == "FAILED":
                    self._store.update_request_status(linked_req.request_id, status="FAILED")

            completed_iso = clock.next_iso()
            self._record_service_audit(
                event_type="EXPIRY_RECONCILIATION_COMPLETED",
                outcome="SUCCESS",
                request_id=linked_req.request_id if linked_req else None,
                rollout_id=rollout_id,
                tenant_id=reconciled.tenant_id,
                feature_id=reconciled.feature_id,
                actor_id=self._owner_id,
                details={
                    "prior_status": prior_status,
                    "reconciled_status": reconciled.status,
                    "operation_phase": reconciled.operation_phase,
                    "completed_at": completed_iso,
                    **attribution,
                },
                created_at=completed_iso,
            )
            return {
                "rollout_id": rollout_id,
                "prior_status": prior_status,
                "reconciled_status": reconciled.status,
                "outcome": f"reconciled_{reconciled.status.lower()}",
            }
        except (sqlite3.Error, SnapshotStoreError) as exc:
            masked = self._mask(f"{type(exc).__name__}: {exc}")
            logger.error("SQLite error during reconciliation of rollout_id=%s: %s", rollout_id, masked)
            return {
                "rollout_id": rollout_id,
                "prior_status": prior_status,
                "outcome": "db_error",
                "error": masked,
            }
        finally:
            client.close()
