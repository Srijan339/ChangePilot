"""Customer-specific Flagsmith v2 segment targeting, rollback, and reconciliation service."""

from __future__ import annotations

import copy
import logging
from dataclasses import dataclass
from typing import Any

from app.config import mask_exception_summary, mask_text_secrets
from app.flagsmith_client import (
    ChangeRequestsEnabledError,
    FlagsmithAPIError,
    FlagsmithClient,
    is_revision_segment,
    segment_may_match_tenant,
)
from app.snapshot import _extract_default_and_overrides
from app.store import RolloutStateError, SnapshotRecord, SnapshotStore, utc_now_iso

logger = logging.getLogger(__name__)


class RolloutSafetyError(RuntimeError):
    """Base error raised when pre-write, post-write, or rollback safety checks fail."""


class StaleSnapshotError(RolloutSafetyError):
    """Raised when the live Flagsmith state changed after the snapshot was captured."""


class ConcurrentModificationError(RolloutSafetyError):
    """Raised when Flagsmith was modified externally after ChangePilot applied a version."""


class EnvironmentSafetyError(RolloutSafetyError):
    """Raised when target environment invariants or priority rules fail safety checks."""


class RolloutUncertainError(RolloutSafetyError):
    """Raised when Flagsmith state could not be confirmed after an interrupted/ambiguous write."""


@dataclass(frozen=True)
class RolloutApplyResult:
    """Result of applying and verifying a customer-specific v2 segment override."""

    rollout_id: str
    status: str
    project_id: int
    environment_id: int
    feature_id: int
    tenant_id: str
    target_segment_id: int
    segment_created_by_changepilot: bool
    previous_version_uuid: str
    applied_version_uuid: str
    operation: str


@dataclass(frozen=True)
class RolloutRollbackResult:
    """Result of rolling back and verifying restoration of a customer-specific override."""

    rollout_id: str
    status: str
    project_id: int
    environment_id: int
    feature_id: int
    tenant_id: str
    target_segment_id: int
    applied_version_uuid: str
    rollback_version_uuid: str
    operation: str


def _canonical_mv_tuple(mv_list: Any) -> tuple[tuple[Any, float], ...]:
    items: list[tuple[Any, float]] = []
    for mv in mv_list or []:
        if isinstance(mv, dict):
            opt = mv.get("multivariate_feature_option")
            pct = mv.get("percentage_allocation")
            pct_val = float(pct) if isinstance(pct, (int, float)) and not isinstance(pct, bool) else 0.0
            items.append((opt, pct_val))
    items.sort(key=lambda pair: (str(pair[0]), pair[1]))
    return tuple(items)


def _canonical_state_signature(state: dict[str, Any]) -> tuple[Any, ...]:
    feature_segment = state.get("feature_segment")
    segment_key = (
        (
            int(feature_segment["segment"]),
            feature_segment.get("priority"),
        )
        if isinstance(feature_segment, dict)
        else None
    )
    return (
        segment_key,
        bool(state["enabled"]),
        state.get("feature_state_value"),
        _canonical_mv_tuple(state.get("multivariate_feature_state_values")),
    )


def _strip_writable_mv_values(mv_list: Any) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in mv_list or []:
        if isinstance(item, dict):
            result.append(
                {
                    "multivariate_feature_option": item["multivariate_feature_option"],
                    "percentage_allocation": item["percentage_allocation"],
                }
            )
    return sorted(result, key=lambda d: (str(d["multivariate_feature_option"]), float(d["percentage_allocation"])))


def _states_match_pre_rollout(
    live_states: list[dict[str, Any]],
    snapshot_states: list[dict[str, Any]],
) -> bool:
    try:
        live_default, live_overrides = _extract_default_and_overrides(live_states)
        snap_default, snap_overrides = _extract_default_and_overrides(snapshot_states)
    except FlagsmithAPIError:
        return False

    if _canonical_state_signature(live_default) != _canonical_state_signature(snap_default):
        return False
    live_sigs = sorted(_canonical_state_signature(fs) for fs in live_overrides)
    snap_sigs = sorted(_canonical_state_signature(fs) for fs in snap_overrides)
    return live_sigs == snap_sigs


class RolloutService:
    """Orchestrates durable locking, pre/post-write checks, v2 overrides, rollback, and reconciliation."""

    def __init__(self, client: FlagsmithClient, store: SnapshotStore) -> None:
        self._client = client
        self._store = store
        if hasattr(store, "register_secrets") and hasattr(client, "_secrets"):
            store.register_secrets(client._secrets())

    def _mask(self, text: str) -> str:
        secrets = self._client._secrets() if hasattr(self._client, "_secrets") else ()
        return mask_text_secrets(text, secrets)

    def _verify_environment_writable_v2(self, snapshot: SnapshotRecord) -> None:
        environment = self._client.get_environment()
        if environment.get("id") != snapshot.environment_id:
            raise EnvironmentSafetyError(
                f"Configured environment id {environment.get('id')} does not match "
                f"snapshot environment_id={snapshot.environment_id}."
            )
        if environment.get("project") != snapshot.project_id:
            raise EnvironmentSafetyError(
                f"Environment {snapshot.environment_id} belongs to project {environment.get('project')}, "
                f"expected project_id={snapshot.project_id}."
            )
        if not bool(environment.get("use_v2_feature_versioning", False)):
            raise EnvironmentSafetyError(
                f"Environment {snapshot.environment_id} does not have v2 feature versioning enabled."
            )
        if environment.get("minimum_change_request_approvals") is not None:
            raise ChangeRequestsEnabledError(
                f"Change Requests are enabled on environment {snapshot.environment_id} "
                f"(minimum_change_request_approvals={environment.get('minimum_change_request_approvals')}). "
                "Refusing direct version publish.",
                status_code=409,
            )

    def _check_priority_shadowing(
        self,
        *,
        project_id: int,
        current_overrides: list[dict[str, Any]],
        target_segment_id: int,
        target_priority: int,
        tenant_id: str,
    ) -> None:
        higher_or_equal = [
            fs
            for fs in current_overrides
            if fs["feature_segment"]["segment"] != target_segment_id
            and int(fs["feature_segment"].get("priority", 0)) <= target_priority
        ]
        if not higher_or_equal:
            return

        project_segments = self._client.list_project_segments(project_id=project_id)
        by_id = {
            int(seg["id"]): seg for seg in project_segments if not is_revision_segment(seg)
        }
        for fs in higher_or_equal:
            other_seg_id = int(fs["feature_segment"]["segment"])
            other_priority = int(fs["feature_segment"].get("priority", 0))
            if other_priority == target_priority:
                raise EnvironmentSafetyError(
                    f"Existing override for segment {other_seg_id} already occupies priority={target_priority}."
                )
            seg = by_id.get(other_seg_id)
            if seg is None:
                raise EnvironmentSafetyError(
                    f"Conflicting higher-priority segment id={other_seg_id} (priority={other_priority}) "
                    "was not found among active project segments; its matching behavior cannot be safely determined."
                )
            may_match, reason = segment_may_match_tenant(seg, tenant_id)
            if may_match:
                raise EnvironmentSafetyError(
                    f"Higher-priority segment {seg.get('name')!r} (id={other_seg_id}, priority={other_priority}) "
                    f"would shadow ChangePilot override at priority={target_priority}: its matching behavior "
                    f"for tenant_id={tenant_id!r} cannot be safely determined or ruled out ({reason})."
                )

    def _verify_applied_live_state(
        self,
        *,
        snapshot: SnapshotRecord,
        applied_version_uuid: str,
        target_segment_id: int,
        target_enabled: bool,
        expected_priority: int,
        expected_value: Any,
        expected_mv: list[dict[str, Any]],
    ) -> None:
        live_version = self._client.get_live_feature_version(
            environment_id=snapshot.environment_id,
            feature_id=snapshot.feature_id,
        )
        live_uuid = str(live_version["uuid"])
        if live_uuid != applied_version_uuid:
            raise RolloutUncertainError(
                f"Expected applied version {applied_version_uuid} to be live, found {live_uuid}."
            )

        live_states = self._client.get_version_feature_states(
            environment_id=snapshot.environment_id,
            feature_id=snapshot.feature_id,
            version_uuid=applied_version_uuid,
        )
        live_default, live_overrides = _extract_default_and_overrides(live_states)
        snap_default, snap_overrides = _extract_default_and_overrides(snapshot.previous_feature_states)

        if live_default["enabled"] is not False or (
            _canonical_state_signature(live_default) != _canonical_state_signature(snap_default)
        ):
            raise RolloutUncertainError(
                "Post-write verification detected unexpected change to environment default."
            )

        live_unrelated = sorted(
            _canonical_state_signature(fs)
            for fs in live_overrides
            if fs["feature_segment"]["segment"] != target_segment_id
        )
        snap_unrelated = sorted(
            _canonical_state_signature(fs)
            for fs in snap_overrides
            if fs["feature_segment"]["segment"] != target_segment_id
        )
        if live_unrelated != snap_unrelated:
            raise RolloutUncertainError(
                "Post-write verification detected unexpected change to unrelated segment overrides."
            )

        target_override = next(
            (fs for fs in live_overrides if fs["feature_segment"]["segment"] == target_segment_id),
            None,
        )
        if target_override is None:
            raise RolloutUncertainError(
                f"Post-write verification could not find override for segment {target_segment_id}."
            )
        if (
            bool(target_override["enabled"]) is not target_enabled
            or int(target_override["feature_segment"].get("priority", 0)) != expected_priority
            or target_override.get("feature_state_value") != expected_value
            or _canonical_mv_tuple(target_override.get("multivariate_feature_state_values"))
            != _canonical_mv_tuple(expected_mv)
        ):
            raise RolloutUncertainError(
                "Post-write verification found target override state mismatch after publish."
            )

    def apply_rollout(
        self,
        rollout_id: str,
        *,
        target_enabled: bool = True,
        description: str | None = None,
        publish_immediately: bool = True,
    ) -> RolloutApplyResult:
        """Acquire durable lock, run pre-write checks, ensure segment, and publish v2 override."""
        # 1. Acquire durable per-target lock BEFORE any Flagsmith network calls.
        snapshot = self._store.acquire_apply_lock(rollout_id)

        target_segment_id: int | None = None
        updated_ownership: dict[str, Any] | None = None
        created_by_changepilot = False
        write_sent = False
        applied_version_uuid: str | None = None

        try:
            # 2. Verify v2 mode and Change Requests disabled.
            self._verify_environment_writable_v2(snapshot)

            # 3. Check live version UUID matches snapshot.
            live_version = self._client.get_live_feature_version(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
            )
            live_version_uuid = str(live_version["uuid"])
            if live_version_uuid != snapshot.previous_version_uuid:
                raise StaleSnapshotError(
                    f"Live version UUID {live_version_uuid} does not match snapshot "
                    f"previous_version_uuid {snapshot.previous_version_uuid}."
                )

            # 4. Re-read current feature states and verify default & overrides.
            current_states = self._client.get_version_feature_states(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
                version_uuid=live_version_uuid,
            )
            current_default, current_overrides = _extract_default_and_overrides(current_states)
            snapshot_default, _ = _extract_default_and_overrides(snapshot.previous_feature_states)

            if current_default["enabled"] is not False:
                raise EnvironmentSafetyError(
                    "Environment default is already ON; refusing customer-specific rollout."
                )
            if _canonical_state_signature(current_default) != _canonical_state_signature(snapshot_default):
                raise StaleSnapshotError(
                    "Environment default feature state changed since snapshot was captured."
                )

            # 5. Find or create exact-tenant segment (tenant_id EQUAL <tenant_id>).
            target_segment_name = str(snapshot.segment_ownership["target_segment_name"])
            segment, created_by_changepilot = self._client.ensure_tenant_segment(
                tenant_id=snapshot.tenant_id,
                project_id=snapshot.project_id,
                feature_id=snapshot.feature_id,
                segment_name=target_segment_name,
            )
            target_segment_id = int(segment["id"])

            existing_target_override = next(
                (fs for fs in current_overrides if fs["feature_segment"]["segment"] == target_segment_id),
                None,
            )
            if snapshot.previous_segment_override is None and existing_target_override is not None:
                raise EnvironmentSafetyError(
                    f"Target segment {target_segment_id} already has an unexpected override in Flagsmith."
                )
            if snapshot.previous_segment_override is not None:
                if existing_target_override is None or (
                    _canonical_state_signature(existing_target_override)
                    != _canonical_state_signature(snapshot.previous_segment_override)
                ):
                    raise StaleSnapshotError(
                        f"Existing override for segment {target_segment_id} changed since snapshot was captured."
                    )

            updated_ownership = {
                **copy.deepcopy(snapshot.segment_ownership),
                "target_segment_name": str(segment["name"]),
                "segment_exists": True,
                "segment_id": target_segment_id,
                "segment_uuid": segment.get("uuid"),
                "owned_by_changepilot": created_by_changepilot,
                "existing_segment": None if created_by_changepilot else copy.deepcopy(segment),
            }
            self._store.update_rollout_state(
                rollout_id,
                expected_statuses=("APPLYING",),
                target_segment_id=target_segment_id,
                segment_ownership=updated_ownership,
                operation_phase="SEGMENT_ENSURED",
            )

            # 6. Build v2 feature version payload and check priority shadowing.
            if existing_target_override is None:
                target_priority = (
                    0
                    if not current_overrides
                    else max(int(fs["feature_segment"].get("priority", 0)) for fs in current_overrides) + 1
                )
                expected_value = copy.deepcopy(current_default["feature_state_value"])
                expected_mv = _strip_writable_mv_values(current_default.get("multivariate_feature_state_values"))
                override_payload: dict[str, Any] = {
                    "enabled": target_enabled,
                    "feature_state_value": expected_value,
                    "feature_segment": {"segment": target_segment_id, "priority": target_priority},
                }
                if expected_mv:
                    override_payload["multivariate_feature_state_values"] = expected_mv
                feature_states_to_create = [override_payload]
                feature_states_to_update = None
                operation = "create_override"
            else:
                target_priority = int(existing_target_override["feature_segment"].get("priority", 0))
                expected_value = copy.deepcopy(existing_target_override["feature_state_value"])
                expected_mv = _strip_writable_mv_values(
                    existing_target_override.get("multivariate_feature_state_values")
                )
                override_payload = {
                    "enabled": target_enabled,
                    "feature_state_value": expected_value,
                    "feature_segment": {"segment": target_segment_id, "priority": target_priority},
                }
                if expected_mv:
                    override_payload["multivariate_feature_state_values"] = expected_mv
                feature_states_to_create = None
                feature_states_to_update = [override_payload]
                operation = "update_override"

            self._check_priority_shadowing(
                project_id=snapshot.project_id,
                current_overrides=current_overrides,
                target_segment_id=target_segment_id,
                target_priority=target_priority,
                tenant_id=snapshot.tenant_id,
            )

            # 7. Immediate pre-write live-version recheck before issuing POST .../versions/.
            recheck_version = self._client.get_live_feature_version(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
            )
            if str(recheck_version["uuid"]) != snapshot.previous_version_uuid:
                raise StaleSnapshotError(
                    f"Live version changed to {recheck_version['uuid']} immediately before write."
                )

            self._store.update_rollout_state(
                rollout_id,
                expected_statuses=("APPLYING",),
                operation_phase="VERSION_PUBLISH_SENT",
            )
            write_sent = True

            created_version = self._client.create_feature_version(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
                description=description
                or f"ChangePilot ({rollout_id}): enable for tenant_id={snapshot.tenant_id}",
                feature_states_to_create=feature_states_to_create,
                feature_states_to_update=feature_states_to_update,
                publish_immediately=publish_immediately,
            )
            applied_version_uuid = str(created_version["uuid"])

            if not publish_immediately:
                pre_pub_version = self._client.get_live_feature_version(
                    environment_id=snapshot.environment_id,
                    feature_id=snapshot.feature_id,
                )
                if str(pre_pub_version["uuid"]) != snapshot.previous_version_uuid:
                    raise StaleSnapshotError(
                        f"Live version changed to {pre_pub_version['uuid']} before draft publish."
                    )
                self._client.publish_feature_version(
                    environment_id=snapshot.environment_id,
                    feature_id=snapshot.feature_id,
                    version_uuid=applied_version_uuid,
                )

            # 8. Fresh verification of live Flagsmith state before marking ACTIVE.
            self._verify_applied_live_state(
                snapshot=snapshot,
                applied_version_uuid=applied_version_uuid,
                target_segment_id=target_segment_id,
                target_enabled=target_enabled,
                expected_priority=target_priority,
                expected_value=expected_value,
                expected_mv=expected_mv,
            )
        except (RolloutSafetyError, ChangeRequestsEnabledError) as exc:
            target_status = "APPLY_UNCERTAIN" if isinstance(exc, RolloutUncertainError) else "FAILED"
            self._safe_mark_apply_outcome(
                rollout_id,
                status=target_status,
                applied_version_uuid=applied_version_uuid,
                target_segment_id=target_segment_id,
                segment_ownership=updated_ownership,
                last_error=self._mask(str(exc)),
            )
            raise
        except FlagsmithAPIError as exc:
            # Timeout / connection error after write_sent leaves Flagsmith state uncertain.
            is_uncertain = write_sent and exc.status_code is None
            self._safe_mark_apply_outcome(
                rollout_id,
                status="APPLY_UNCERTAIN" if is_uncertain else "FAILED",
                applied_version_uuid=applied_version_uuid,
                target_segment_id=target_segment_id,
                segment_ownership=updated_ownership,
                last_error=self._mask(str(exc)),
            )
            raise
        except Exception as exc:
            self._safe_mark_apply_outcome(
                rollout_id,
                status="APPLY_UNCERTAIN" if write_sent else "FAILED",
                applied_version_uuid=applied_version_uuid,
                target_segment_id=target_segment_id,
                segment_ownership=updated_ownership,
                last_error=self._mask(f"{type(exc).__name__}: {exc}"),
            )
            raise

        try:
            self._store.update_rollout_state(
                rollout_id,
                status="ACTIVE",
                expected_statuses=("APPLYING",),
                applied_version_uuid=applied_version_uuid,
                target_segment_id=target_segment_id,
                operation_phase="APPLY_VERIFIED",
                last_error=None,
            )
        except Exception as exc:
            self._safe_mark_apply_outcome(
                rollout_id,
                status="APPLY_UNCERTAIN",
                applied_version_uuid=applied_version_uuid,
                target_segment_id=target_segment_id,
                segment_ownership=updated_ownership,
                last_error=self._mask(
                    f"Rollout verified on Flagsmith but failed to persist ACTIVE status: {exc}"
                ),
            )
            raise
        logger.info(
            "Applied and verified v2 rollout rollout_id=%s tenant=%s segment_id=%s version=%s operation=%s",
            rollout_id,
            snapshot.tenant_id,
            target_segment_id,
            applied_version_uuid,
            operation,
        )
        return RolloutApplyResult(
            rollout_id=rollout_id,
            status="ACTIVE",
            project_id=snapshot.project_id,
            environment_id=snapshot.environment_id,
            feature_id=snapshot.feature_id,
            tenant_id=snapshot.tenant_id,
            target_segment_id=target_segment_id,
            segment_created_by_changepilot=created_by_changepilot,
            previous_version_uuid=snapshot.previous_version_uuid,
            applied_version_uuid=applied_version_uuid,
            operation=operation,
        )

    def _safe_mark_apply_outcome(
        self,
        rollout_id: str,
        *,
        status: str,
        applied_version_uuid: str | None,
        target_segment_id: int | None,
        segment_ownership: dict[str, Any] | None,
        last_error: str,
    ) -> None:
        kwargs: dict[str, Any] = {
            "status": status,
            "expected_statuses": ("APPLYING",),
            "applied_version_uuid": applied_version_uuid,
            "last_error": last_error,
        }
        if target_segment_id is not None:
            kwargs["target_segment_id"] = target_segment_id
        if segment_ownership is not None:
            kwargs["segment_ownership"] = segment_ownership
        try:
            self._store.update_rollout_state(rollout_id, **kwargs)
        except Exception as exc:
            secrets = self._client._secrets() if hasattr(self._client, "_secrets") else ()
            logger.error(
                "Failed to persist apply outcome status=%s for rollout_id=%s: %s",
                status,
                rollout_id,
                mask_exception_summary(exc, secrets),
            )

    def rollback_rollout(
        self,
        rollout_id: str,
        *,
        description: str | None = None,
        publish_immediately: bool = True,
    ) -> RolloutRollbackResult:
        """Acquire rollback lock, check external changes, restore pre-rollout state, and verify live."""
        prior_status, snapshot = self._store.acquire_rollback_lock(rollout_id)
        assert snapshot.applied_version_uuid is not None
        assert snapshot.target_segment_id is not None

        target_segment_id = int(snapshot.target_segment_id)
        write_sent = False
        rollback_version_uuid: str | None = None

        try:
            self._verify_environment_writable_v2(snapshot)

            live_version = self._client.get_live_feature_version(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
            )
            live_version_uuid = str(live_version["uuid"])
            if live_version_uuid != snapshot.applied_version_uuid:
                raise ConcurrentModificationError(
                    f"Live version UUID {live_version_uuid} differs from applied version "
                    f"{snapshot.applied_version_uuid}; refusing to overwrite external changes."
                )

            current_states = self._client.get_version_feature_states(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
                version_uuid=live_version_uuid,
            )
            current_default, current_overrides = _extract_default_and_overrides(current_states)
            snapshot_default, snapshot_overrides = _extract_default_and_overrides(
                snapshot.previous_feature_states
            )

            if _canonical_state_signature(current_default) != _canonical_state_signature(snapshot_default):
                raise ConcurrentModificationError(
                    "Environment default changed externally after ChangePilot rollout; refusing rollback."
                )

            current_unrelated = sorted(
                _canonical_state_signature(fs)
                for fs in current_overrides
                if fs["feature_segment"]["segment"] != target_segment_id
            )
            snapshot_unrelated = sorted(
                _canonical_state_signature(fs)
                for fs in snapshot_overrides
                if fs["feature_segment"]["segment"] != target_segment_id
            )
            if current_unrelated != snapshot_unrelated:
                raise ConcurrentModificationError(
                    "Unrelated segment overrides changed externally after ChangePilot rollout; refusing rollback."
                )

            if snapshot.previous_segment_override is None:
                segment_ids_to_delete_overrides = [target_segment_id]
                feature_states_to_update = None
                operation = "delete_override"
            else:
                prev = snapshot.previous_segment_override
                prev_priority = int(prev["feature_segment"].get("priority", 0))
                restore_payload: dict[str, Any] = {
                    "enabled": bool(prev["enabled"]),
                    "feature_state_value": copy.deepcopy(prev["feature_state_value"]),
                    "feature_segment": {"segment": target_segment_id, "priority": prev_priority},
                }
                mv_values = _strip_writable_mv_values(prev.get("multivariate_feature_state_values"))
                if mv_values:
                    restore_payload["multivariate_feature_state_values"] = mv_values
                segment_ids_to_delete_overrides = None
                feature_states_to_update = [restore_payload]
                operation = "restore_override"

            # Immediate pre-write live-version recheck before issuing POST .../versions/.
            recheck_version = self._client.get_live_feature_version(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
            )
            if str(recheck_version["uuid"]) != snapshot.applied_version_uuid:
                raise ConcurrentModificationError(
                    f"Live version changed to {recheck_version['uuid']} immediately before rollback write."
                )

            self._store.update_rollout_state(
                rollout_id,
                expected_statuses=("ROLLING_BACK",),
                operation_phase="ROLLBACK_PUBLISH_SENT",
            )
            write_sent = True

            created_version = self._client.create_feature_version(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
                description=description
                or f"ChangePilot rollback ({rollout_id}): restore tenant_id={snapshot.tenant_id}",
                feature_states_to_update=feature_states_to_update,
                segment_ids_to_delete_overrides=segment_ids_to_delete_overrides,
                publish_immediately=publish_immediately,
            )
            rollback_version_uuid = str(created_version["uuid"])

            if not publish_immediately:
                pre_pub_version = self._client.get_live_feature_version(
                    environment_id=snapshot.environment_id,
                    feature_id=snapshot.feature_id,
                )
                if str(pre_pub_version["uuid"]) != snapshot.applied_version_uuid:
                    raise ConcurrentModificationError(
                        f"Live version changed to {pre_pub_version['uuid']} before rollback draft publish."
                    )
                self._client.publish_feature_version(
                    environment_id=snapshot.environment_id,
                    feature_id=snapshot.feature_id,
                    version_uuid=rollback_version_uuid,
                )

            # Fresh verification of live Flagsmith state BEFORE marking ROLLED_BACK.
            verified_live = self._client.get_live_feature_version(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
            )
            if str(verified_live["uuid"]) != rollback_version_uuid:
                raise RolloutUncertainError(
                    f"Expected rollback version {rollback_version_uuid} to be live, "
                    f"found {verified_live['uuid']}."
                )
            verified_states = self._client.get_version_feature_states(
                environment_id=snapshot.environment_id,
                feature_id=snapshot.feature_id,
                version_uuid=rollback_version_uuid,
            )
            if not _states_match_pre_rollout(verified_states, snapshot.previous_feature_states):
                raise RolloutUncertainError(
                    "Post-rollback verification detected live feature states do not match pre-rollout snapshot."
                )
        except ConcurrentModificationError as exc:
            # Conflict aborted before publishing -> restore prior active/recoverable status cleanly.
            self._safe_mark_rollback_outcome(
                rollout_id,
                status="ROLLBACK_UNCERTAIN" if write_sent else prior_status,
                rollback_version_uuid=rollback_version_uuid,
                operation_phase="ROLLBACK_ABORTED_CONFLICT" if not write_sent else "ROLLBACK_UNCERTAIN",
                last_error=self._mask(str(exc)),
            )
            raise
        except RolloutUncertainError as exc:
            self._safe_mark_rollback_outcome(
                rollout_id,
                status="ROLLBACK_UNCERTAIN",
                rollback_version_uuid=rollback_version_uuid,
                operation_phase="ROLLBACK_VERIFICATION_FAILED",
                last_error=self._mask(str(exc)),
            )
            raise
        except FlagsmithAPIError as exc:
            # Definitive HTTP rejection -> ROLLBACK_FAILED (retains lock, allows safe retry).
            # Timeout/connection drop after write_sent -> ROLLBACK_UNCERTAIN.
            is_uncertain = write_sent and exc.status_code is None
            self._safe_mark_rollback_outcome(
                rollout_id,
                status="ROLLBACK_UNCERTAIN" if is_uncertain else "ROLLBACK_FAILED",
                rollback_version_uuid=rollback_version_uuid,
                operation_phase="ROLLBACK_UNCERTAIN" if is_uncertain else "ROLLBACK_FAILED",
                last_error=self._mask(str(exc)),
            )
            raise
        except Exception as exc:
            self._safe_mark_rollback_outcome(
                rollout_id,
                status="ROLLBACK_UNCERTAIN" if write_sent else "ROLLBACK_FAILED",
                rollback_version_uuid=rollback_version_uuid,
                operation_phase="ROLLBACK_UNCERTAIN" if write_sent else "ROLLBACK_FAILED",
                last_error=self._mask(f"{type(exc).__name__}: {exc}"),
            )
            raise

        try:
            self._store.update_rollout_state(
                rollout_id,
                status="ROLLED_BACK",
                expected_statuses=("ROLLING_BACK",),
                rollback_version_uuid=rollback_version_uuid,
                operation_phase="ROLLBACK_VERIFIED",
                last_error=None,
            )
        except Exception:
            self._safe_mark_rollback_outcome(
                rollout_id,
                status="ROLLBACK_UNCERTAIN",
                rollback_version_uuid=rollback_version_uuid,
                operation_phase="ROLLBACK_PERSISTENCE_FAILED",
                last_error="Rollback verified on Flagsmith but failed to persist ROLLED_BACK status.",
            )
            raise

        logger.info(
            "Rolled back and verified v2 rollout rollout_id=%s tenant=%s segment_id=%s version=%s operation=%s",
            rollout_id,
            snapshot.tenant_id,
            target_segment_id,
            rollback_version_uuid,
            operation,
        )
        return RolloutRollbackResult(
            rollout_id=rollout_id,
            status="ROLLED_BACK",
            project_id=snapshot.project_id,
            environment_id=snapshot.environment_id,
            feature_id=snapshot.feature_id,
            tenant_id=snapshot.tenant_id,
            target_segment_id=target_segment_id,
            applied_version_uuid=snapshot.applied_version_uuid,
            rollback_version_uuid=rollback_version_uuid,
            operation=operation,
        )

    def _safe_mark_rollback_outcome(
        self,
        rollout_id: str,
        *,
        status: str,
        rollback_version_uuid: str | None,
        operation_phase: str,
        last_error: str,
    ) -> None:
        try:
            self._store.update_rollout_state(
                rollout_id,
                status=status,
                expected_statuses=("ROLLING_BACK",),
                rollback_version_uuid=rollback_version_uuid,
                operation_phase=operation_phase,
                last_error=last_error,
            )
        except Exception as exc:
            secrets = self._client._secrets() if hasattr(self._client, "_secrets") else ()
            logger.error(
                "Failed to persist rollback outcome status=%s for rollout_id=%s: %s",
                status,
                rollout_id,
                mask_exception_summary(exc, secrets),
            )

    def reconcile_rollout(
        self,
        rollout_id: str,
        *,
        target_enabled: bool = True,
    ) -> SnapshotRecord:
        """Read-only reconciliation between live Flagsmith state and an interrupted/uncertain rollout."""
        snapshot = self._store.get_snapshot(rollout_id)
        if snapshot is None:
            raise RolloutStateError(f"Snapshot not found for rollout_id={rollout_id!r}.")
        if snapshot.status in ("ROLLED_BACK", "FAILED"):
            return snapshot

        now_iso = utc_now_iso()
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

        if snapshot.status in ("APPLYING", "APPLY_UNCERTAIN"):
            if live_uuid == snapshot.previous_version_uuid and _states_match_pre_rollout(
                live_states, snapshot.previous_feature_states
            ):
                return self._store.update_rollout_state(
                    rollout_id,
                    status="FAILED",
                    expected_statuses=("APPLYING", "APPLY_UNCERTAIN"),
                    operation_phase="RECONCILED_NO_APPLY",
                    last_reconciled_at=now_iso,
                    last_error=snapshot.last_error or "Reconciled: live version unchanged from snapshot.",
                )

            if snapshot.target_segment_id is not None:
                try:
                    live_default, live_overrides = _extract_default_and_overrides(live_states)
                    snap_default, snap_overrides = _extract_default_and_overrides(
                        snapshot.previous_feature_states
                    )
                except FlagsmithAPIError as exc:
                    return self._store.update_rollout_state(
                        rollout_id,
                        status="APPLY_UNCERTAIN",
                        expected_statuses=("APPLYING", "APPLY_UNCERTAIN"),
                        operation_phase="RECONCILE_UNEXPECTED_STATE",
                        last_reconciled_at=now_iso,
                        last_error=self._mask(str(exc)),
                    )

                target_seg_id = int(snapshot.target_segment_id)
                target_override = next(
                    (fs for fs in live_overrides if fs["feature_segment"]["segment"] == target_seg_id),
                    None,
                )
                live_unrelated = sorted(
                    _canonical_state_signature(fs)
                    for fs in live_overrides
                    if fs["feature_segment"]["segment"] != target_seg_id
                )
                snap_unrelated = sorted(
                    _canonical_state_signature(fs)
                    for fs in snap_overrides
                    if fs["feature_segment"]["segment"] != target_seg_id
                )
                if (
                    target_override is not None
                    and bool(target_override["enabled"]) is target_enabled
                    and live_default["enabled"] is False
                    and _canonical_state_signature(live_default) == _canonical_state_signature(snap_default)
                    and live_unrelated == snap_unrelated
                ):
                    return self._store.update_rollout_state(
                        rollout_id,
                        status="ACTIVE",
                        expected_statuses=("APPLYING", "APPLY_UNCERTAIN"),
                        applied_version_uuid=live_uuid,
                        operation_phase="RECONCILED_ACTIVE",
                        last_reconciled_at=now_iso,
                        last_error=None,
                    )

            return self._store.update_rollout_state(
                rollout_id,
                status="APPLY_UNCERTAIN",
                expected_statuses=("APPLYING", "APPLY_UNCERTAIN"),
                operation_phase="RECONCILE_REQUIRES_REVIEW",
                last_reconciled_at=now_iso,
                last_error=f"Live version {live_uuid} does not match expected applied or baseline state.",
            )

        if snapshot.status in ("ROLLING_BACK", "ROLLBACK_PENDING", "ROLLBACK_FAILED", "ROLLBACK_UNCERTAIN"):
            if snapshot.applied_version_uuid and live_uuid == snapshot.applied_version_uuid:
                return self._store.update_rollout_state(
                    rollout_id,
                    status="ROLLBACK_FAILED",
                    expected_statuses=(
                        "ROLLING_BACK",
                        "ROLLBACK_PENDING",
                        "ROLLBACK_FAILED",
                        "ROLLBACK_UNCERTAIN",
                    ),
                    operation_phase="RECONCILED_ROLLBACK_NOT_LIVE",
                    last_reconciled_at=now_iso,
                    last_error=snapshot.last_error or "Reconciled: applied version is still live on Flagsmith.",
                )

            if _states_match_pre_rollout(live_states, snapshot.previous_feature_states):
                return self._store.update_rollout_state(
                    rollout_id,
                    status="ROLLED_BACK",
                    expected_statuses=(
                        "ROLLING_BACK",
                        "ROLLBACK_PENDING",
                        "ROLLBACK_FAILED",
                        "ROLLBACK_UNCERTAIN",
                    ),
                    rollback_version_uuid=live_uuid,
                    operation_phase="RECONCILED_ROLLED_BACK",
                    last_reconciled_at=now_iso,
                    last_error=None,
                )

            return self._store.update_rollout_state(
                rollout_id,
                status="ROLLBACK_UNCERTAIN",
                expected_statuses=(
                    "ROLLING_BACK",
                    "ROLLBACK_PENDING",
                    "ROLLBACK_FAILED",
                    "ROLLBACK_UNCERTAIN",
                ),
                operation_phase="RECONCILE_REQUIRES_REVIEW",
                last_reconciled_at=now_iso,
                last_error=f"Live version {live_uuid} does not match applied or pre-rollout snapshot state.",
            )

        return snapshot
