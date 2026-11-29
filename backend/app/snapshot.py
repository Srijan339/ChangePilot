"""Read-only pre-rollout snapshot service for ChangePilot."""

from __future__ import annotations

import copy
import logging
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from app.config import mask_data_secrets
from app.flagsmith_client import (
    FlagsmithAPIError,
    FlagsmithClient,
    is_exact_tenant_segment,
    is_revision_segment,
)
from app.store import DuplicateSnapshotError, SnapshotRecord, SnapshotStore, utc_now_iso

logger = logging.getLogger(__name__)


def default_tenant_segment_name(tenant_id: str) -> str:
    """Return canonical ChangePilot segment name for a tenant identifier."""
    normalized = tenant_id.strip()
    if not normalized:
        raise ValueError("tenant_id must be a non-empty string")
    return f"changepilot-tenant-{normalized}"


def _parse_expiry_timestamp(requested_expiry_at: datetime | str | None) -> str | None:
    if requested_expiry_at is None:
        return None
    if isinstance(requested_expiry_at, datetime):
        dt = (
            requested_expiry_at.replace(tzinfo=timezone.utc)
            if requested_expiry_at.tzinfo is None
            else requested_expiry_at.astimezone(timezone.utc)
        )
        return dt.isoformat()
    if isinstance(requested_expiry_at, str):
        raw = requested_expiry_at.strip()
        if not raw:
            return None
        normalized_input = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            parsed = datetime.fromisoformat(normalized_input)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 requested_expiry_at timestamp: {requested_expiry_at!r}") from exc
        dt = (
            parsed.replace(tzinfo=timezone.utc)
            if parsed.tzinfo is None
            else parsed.astimezone(timezone.utc)
        )
        return dt.isoformat()
    raise TypeError("requested_expiry_at must be datetime, ISO-8601 str, or None")


def _extract_default_and_overrides(
    feature_states: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    defaults: list[dict[str, Any]] = []
    overrides: list[dict[str, Any]] = []
    for state in feature_states:
        feature_segment = state.get("feature_segment")
        identity = state.get("identity")
        if feature_segment is None and identity is None:
            defaults.append(copy.deepcopy(state))
        elif feature_segment is not None:
            overrides.append(copy.deepcopy(state))

    if len(defaults) != 1:
        raise FlagsmithAPIError(
            f"Expected exactly 1 environment default feature state, found {len(defaults)}."
        )
    return defaults[0], overrides


@dataclass(frozen=True)
class SnapshotSummary:
    """Sanitized pre-rollout snapshot summary safe for logs and API responses."""

    rollout_id: str
    status: str
    project_id: int
    environment_id: int
    feature_id: int
    tenant_id: str
    previous_version_uuid: str
    environment_default: dict[str, Any]
    existing_segment_overrides: list[dict[str, Any]]
    previous_segment_override: dict[str, Any] | None
    segment_ownership: dict[str, Any]
    requested_expiry_at: str | None
    created_at: str
    control_tenant_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_sanitized_summary(
    record: SnapshotRecord,
    secrets: tuple[str, ...] = (),
) -> SnapshotSummary:
    """Build a sanitized summary from a persisted SnapshotRecord without dropping state fields."""
    env_default, segment_overrides = _extract_default_and_overrides(record.previous_feature_states)
    summary = SnapshotSummary(
        rollout_id=record.rollout_id,
        status=record.status,
        project_id=record.project_id,
        environment_id=record.environment_id,
        feature_id=record.feature_id,
        tenant_id=record.tenant_id,
        previous_version_uuid=record.previous_version_uuid,
        environment_default=mask_data_secrets(env_default, secrets),
        existing_segment_overrides=mask_data_secrets(segment_overrides, secrets),
        previous_segment_override=mask_data_secrets(
            copy.deepcopy(record.previous_segment_override), secrets
        ),
        segment_ownership=mask_data_secrets(copy.deepcopy(record.segment_ownership), secrets),
        requested_expiry_at=record.requested_expiry_at,
        created_at=record.created_at,
        control_tenant_id=record.control_tenant_id,
    )
    return summary


class SnapshotService:
    """Read-only service that captures and persists Flagsmith state before any rollout."""

    def __init__(self, client: FlagsmithClient, store: SnapshotStore) -> None:
        self._client = client
        self._store = store
        if hasattr(store, "register_secrets") and hasattr(client, "_secrets"):
            store.register_secrets(client._secrets())

    def capture_snapshot(
        self,
        *,
        project_id: int,
        environment_id: int,
        feature_id: int,
        tenant_id: str,
        rollout_id: str | None = None,
        segment_name: str | None = None,
        requested_expiry_at: datetime | str | None = None,
        idempotent: bool = False,
        control_tenant_id: str | None = None,
    ) -> SnapshotSummary:
        """Capture live v2 feature state and segment ownership into SQLite without writing to Flagsmith."""
        normalized_tenant = tenant_id.strip()
        if not normalized_tenant:
            raise ValueError("tenant_id must be a non-empty string")
        clean_control_tenant = (
            control_tenant_id.strip() if control_tenant_id is not None else None
        )
        if clean_control_tenant is not None:
            if not clean_control_tenant:
                raise ValueError("control_tenant_id must be a non-empty string")
            if clean_control_tenant == normalized_tenant:
                raise ValueError("control_tenant_id must be distinct from tenant_id")
        resolved_rollout_id = rollout_id.strip() if rollout_id is not None else str(uuid.uuid4())
        if not resolved_rollout_id:
            raise ValueError("rollout_id must be a non-empty string")
        target_segment_name = (
            segment_name.strip() if segment_name is not None else default_tenant_segment_name(normalized_tenant)
        )
        if not target_segment_name:
            raise ValueError("segment_name must be a non-empty string")
        expiry_iso = _parse_expiry_timestamp(requested_expiry_at)

        secrets = self._client._secrets() if hasattr(self._client, "_secrets") else ()

        # Reject duplicates early without overwriting or modifying existing snapshots.
        existing_by_id = self._store.get_snapshot(resolved_rollout_id)
        if existing_by_id is not None:
            if (
                idempotent
                and existing_by_id.status == "SNAPSHOT_CAPTURED"
                and existing_by_id.project_id == project_id
                and existing_by_id.environment_id == environment_id
                and existing_by_id.feature_id == feature_id
                and existing_by_id.tenant_id == normalized_tenant
                and existing_by_id.requested_expiry_at == expiry_iso
                and existing_by_id.control_tenant_id == clean_control_tenant
            ):
                return build_sanitized_summary(existing_by_id, secrets=secrets)
            raise DuplicateSnapshotError(
                f"Snapshot already exists for rollout_id={resolved_rollout_id!r}."
            )
        if (
            self._store.get_active_snapshot_for_tenant(
                project_id=project_id,
                environment_id=environment_id,
                feature_id=feature_id,
                tenant_id=normalized_tenant,
            )
            is not None
        ):
            raise DuplicateSnapshotError(
                f"An active snapshot already exists for project_id={project_id}, "
                f"environment_id={environment_id}, feature_id={feature_id}, tenant_id={normalized_tenant!r}."
            )

        # 1. Read the current live v2 feature version.
        live_version = self._client.get_live_feature_version(
            environment_id=environment_id,
            feature_id=feature_id,
        )
        previous_version_uuid = str(live_version["uuid"])

        # 2. Read all feature states in that live version (preserving all fields verbatim).
        feature_states = self._client.get_version_feature_states(
            environment_id=environment_id,
            feature_id=feature_id,
            version_uuid=previous_version_uuid,
        )

        # 3 & 4. Validate and identify environment default and existing segment overrides.
        _, segment_overrides = _extract_default_and_overrides(feature_states)

        # 5. Check whether a valid, reusable exact-tenant segment already exists (read-only).
        project_segments = self._client.list_project_segments(project_id=project_id)
        active_segments = [seg for seg in project_segments if not is_revision_segment(seg)]
        exact_name_segments = [seg for seg in active_segments if seg.get("name") == target_segment_name]
        if len(exact_name_segments) > 1:
            raise FlagsmithAPIError(
                f"Multiple Flagsmith segments found with exact name {target_segment_name!r}."
            )
        exact_name_segment = exact_name_segments[0] if exact_name_segments else None
        if exact_name_segment is not None and not is_exact_tenant_segment(
            exact_name_segment, normalized_tenant, feature_id=feature_id
        ):
            raise FlagsmithAPIError(
                f"Existing segment {target_segment_name!r} (id={exact_name_segment['id']}) "
                f"does not strictly match tenant_id EQUAL {normalized_tenant!r} for feature_id={feature_id}."
            )

        rule_matching_segments = [
            copy.deepcopy(seg)
            for seg in active_segments
            if is_exact_tenant_segment(seg, normalized_tenant, feature_id=feature_id)
        ]

        matched_segment = exact_name_segment or (rule_matching_segments[0] if rule_matching_segments else None)
        matched_segment_id = int(matched_segment["id"]) if matched_segment is not None else None

        previous_segment_override: dict[str, Any] | None = None
        if matched_segment_id is not None:
            previous_segment_override = next(
                (
                    copy.deepcopy(fs)
                    for fs in segment_overrides
                    if fs["feature_segment"]["segment"] == matched_segment_id
                ),
                None,
            )

        # Never assume a pre-existing segment belongs to ChangePilot.
        segment_ownership: dict[str, Any] = {
            "target_segment_name": target_segment_name,
            "segment_exists": matched_segment is not None,
            "segment_id": matched_segment_id,
            "segment_uuid": matched_segment.get("uuid") if matched_segment is not None else None,
            "matched_by": (
                "exact_name"
                if exact_name_segment is not None
                else ("tenant_id_rule" if matched_segment is not None else None)
            ),
            "owned_by_changepilot": False,
            "existing_segment": copy.deepcopy(matched_segment) if matched_segment is not None else None,
            "matching_tenant_segment_ids": [int(seg["id"]) for seg in rule_matching_segments],
        }

        # 6. Persist complete snapshot inside a transaction (rejecting duplicates).
        record = SnapshotRecord(
            rollout_id=resolved_rollout_id,
            project_id=project_id,
            environment_id=environment_id,
            feature_id=feature_id,
            tenant_id=normalized_tenant,
            previous_version_uuid=previous_version_uuid,
            previous_feature_states=copy.deepcopy(feature_states),
            previous_segment_override=previous_segment_override,
            segment_ownership=segment_ownership,
            requested_expiry_at=expiry_iso,
            created_at=utc_now_iso(),
            status="SNAPSHOT_CAPTURED",
            control_tenant_id=clean_control_tenant,
        )
        saved = self._store.save_snapshot(record)

        logger.info(
            "Captured read-only snapshot rollout_id=%s project=%s env=%s feature=%s tenant=%s "
            "version=%s segment_exists=%s",
            saved.rollout_id,
            saved.project_id,
            saved.environment_id,
            saved.feature_id,
            saved.tenant_id,
            saved.previous_version_uuid,
            segment_ownership["segment_exists"],
        )

        # 7. Return sanitized snapshot summary.
        secrets = self._client._secrets() if hasattr(self._client, "_secrets") else ()
        return build_sanitized_summary(saved, secrets=secrets)

    def get_snapshot_summary(self, rollout_id: str) -> SnapshotSummary | None:
        """Retrieve a persisted snapshot and return its sanitized summary."""
        record = self._store.get_snapshot(rollout_id)
        if record is None:
            return None
        secrets = self._client._secrets() if hasattr(self._client, "_secrets") else ()
        return build_sanitized_summary(record, secrets=secrets)
