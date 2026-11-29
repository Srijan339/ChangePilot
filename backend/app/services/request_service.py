"""Change request creation, feature resolution, and read-only pre-flight preview."""

from __future__ import annotations

import uuid
from typing import Any

from app.config import Settings
from app.flagsmith_client import (
    FlagsmithAPIError,
    FlagsmithClient,
    is_exact_tenant_segment,
    is_revision_segment,
    segment_may_match_tenant,
)
from app.schemas.requests import ChangeRequestCreate, PreviewResponse
from app.security import Principal
from app.snapshot import _extract_default_and_overrides, default_tenant_segment_name
from app.store import ChangeRequestRecord, RequestNotFoundError, SnapshotStore, utc_now_iso


class FeatureResolutionError(ValueError):
    """Raised when requested feature identifiers conflict or cannot be resolved."""


class FeatureNotFoundError(LookupError):
    """Raised when the requested feature does not exist in the configured environment."""


def resolve_control_tenant(target_tenant_id: str, explicit_control: str | None = None) -> str:
    """Resolve an independent control tenant ID distinct from the target tenant."""
    if explicit_control is not None:
        clean = explicit_control.strip()
        if clean == target_tenant_id:
            raise ValueError("control_tenant_id must be distinct from target tenant_id")
        return clean
    return "northstar-ai" if target_tenant_id != "northstar-ai" else "changepilot-control-tenant"


class RequestService:
    """Handles validated change requests and purely read-only Flagsmith previews."""

    def __init__(self, settings: Settings, client: FlagsmithClient, store: SnapshotStore) -> None:
        self._settings = settings
        self._client = client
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

    def _resolve_environment_id(self) -> int:
        if self._settings.flagsmith_environment_id is not None:
            return self._settings.flagsmith_environment_id
        env = self._client.get_environment()
        if env.get("project") != self._settings.flagsmith_project_id:
            raise FeatureResolutionError(
                f"Configured environment belongs to project {env.get('project')}, "
                f"expected project_id={self._settings.flagsmith_project_id}."
            )
        return int(env["id"])

    def _resolve_feature(
        self,
        *,
        environment_id: int,
        feature_id: int | None,
        feature_name: str | None,
    ) -> tuple[int, str]:
        features = self._client.list_features(environment_id=environment_id)
        by_id: dict[int, dict[str, Any]] = {}
        by_name: dict[str, dict[str, Any]] = {}
        for feat in features:
            if isinstance(feat, dict) and isinstance(feat.get("id"), int) and isinstance(feat.get("name"), str):
                by_id[int(feat["id"])] = feat
                by_name[str(feat["name"])] = feat

        matched_by_id = by_id.get(feature_id) if feature_id is not None else None
        matched_by_name = by_name.get(feature_name) if feature_name is not None else None

        if feature_id is not None and feature_name is not None:
            if matched_by_id is None and matched_by_name is None:
                raise FeatureNotFoundError(
                    f"Feature id={feature_id} / name={feature_name!r} was not found in environment {environment_id}."
                )
            if matched_by_id is None or matched_by_name is None or matched_by_id["id"] != matched_by_name["id"]:
                raise FeatureResolutionError(
                    f"Conflicting feature_id={feature_id} and feature_name={feature_name!r}."
                )
            return int(matched_by_id["id"]), str(matched_by_id["name"])

        if feature_id is not None:
            if matched_by_id is None:
                raise FeatureNotFoundError(
                    f"Feature id={feature_id} was not found in environment {environment_id}."
                )
            return int(matched_by_id["id"]), str(matched_by_id["name"])

        assert feature_name is not None
        if matched_by_name is None:
            raise FeatureNotFoundError(
                f"Feature {feature_name!r} was not found in environment {environment_id}."
            )
        return int(matched_by_name["id"]), str(matched_by_name["name"])

    def create_request(
        self,
        payload: ChangeRequestCreate,
        *,
        principal: Principal | None = None,
        requester_id: str | None = None,
        auth_method: str | None = None,
    ) -> ChangeRequestRecord:
        """Validate target feature in Flagsmith (read-only) and persist PENDING_APPROVAL request."""
        env_id = self._resolve_environment_id()
        resolved_feature_id, resolved_feature_name = self._resolve_feature(
            environment_id=env_id,
            feature_id=payload.feature_id,
            feature_name=payload.feature_name,
        )
        return self._store.create_change_request(
            project_id=self._settings.flagsmith_project_id,
            environment_id=env_id,
            feature_id=resolved_feature_id,
            feature_name=resolved_feature_name,
            tenant_id=payload.tenant_id,
            desired_enabled=payload.desired_enabled,
            requested_expiry_at=(
                payload.requested_expiry_at.isoformat() if payload.requested_expiry_at else None
            ),
            requested_duration_seconds=payload.requested_duration_seconds,
            reason=payload.reason,
            requester_id=requester_id,
            principal=principal,
            request_id=str(uuid.uuid4()),
            idempotency_key=payload.idempotency_key,
            auth_method=auth_method or (principal.authentication_method if principal else None),
        )

    def preview_request(
        self,
        request_id: str,
        *,
        principal: Principal | None = None,
        actor_id: str | None = None,
        control_tenant_id: str | None = None,
        auth_method: str | None = None,
    ) -> PreviewResponse:
        """Inspect live Flagsmith state without modifying Flagsmith or creating rollout snapshots."""
        req = self._store.get_change_request(request_id)
        if req is None:
            raise RequestNotFoundError(f"Change request {request_id!r} was not found.")

        resolved_control = resolve_control_tenant(req.tenant_id, control_tenant_id)
        env = self._client.get_environment()
        use_v2 = bool(env.get("use_v2_feature_versioning", False))
        cr_enabled = env.get("minimum_change_request_approvals") is not None

        live_version = self._client.get_live_feature_version(
            environment_id=req.environment_id,
            feature_id=req.feature_id,
        )
        live_version_uuid = str(live_version["uuid"])
        live_states = self._client.get_version_feature_states(
            environment_id=req.environment_id,
            feature_id=req.feature_id,
            version_uuid=live_version_uuid,
        )
        env_default, overrides = _extract_default_and_overrides(live_states)
        env_default_enabled = bool(env_default["enabled"])

        warnings: list[str] = []
        blocking_reasons: list[str] = []

        if not use_v2:
            blocking_reasons.append(f"Environment {req.environment_id} does not use v2 feature versioning.")
        if cr_enabled:
            blocking_reasons.append(
                f"Flagsmith Change Requests are enabled on environment {req.environment_id}."
            )
        if env_default_enabled:
            blocking_reasons.append("Environment default feature state is already enabled (true).")
        if env.get("id") != req.environment_id or env.get("project") != req.project_id:
            blocking_reasons.append("Environment metadata does not match change request scope.")

        target_segment_name = default_tenant_segment_name(req.tenant_id)
        project_segments = self._client.list_project_segments(project_id=req.project_id)
        active_segments = [seg for seg in project_segments if not is_revision_segment(seg)]
        by_id = {int(seg["id"]): seg for seg in active_segments}

        exact_by_name = [seg for seg in active_segments if seg.get("name") == target_segment_name]
        exact_by_rule = [
            seg
            for seg in active_segments
            if is_exact_tenant_segment(seg, req.tenant_id, feature_id=req.feature_id)
        ]

        target_segment_id: int | None = None
        target_segment_exists = False
        if len(exact_by_name) > 1:
            blocking_reasons.append(f"Multiple project segments match name {target_segment_name!r}.")
        elif exact_by_name:
            seg = exact_by_name[0]
            if is_exact_tenant_segment(seg, req.tenant_id, feature_id=req.feature_id):
                target_segment_id = int(seg["id"])
                target_segment_exists = True
            else:
                blocking_reasons.append(
                    f"Existing segment {target_segment_name!r} (id={seg['id']}) does not strictly match tenant_id={req.tenant_id!r}."
                )
        elif len(exact_by_rule) == 1:
            seg = exact_by_rule[0]
            target_segment_id = int(seg["id"])
            target_segment_name = str(seg["name"])
            target_segment_exists = True
            warnings.append(
                f"Will reuse existing exact-tenant segment {target_segment_name!r} (id={target_segment_id})."
            )
        elif len(exact_by_rule) > 1:
            blocking_reasons.append(
                f"Multiple existing segments match tenant_id={req.tenant_id!r}; refusing ambiguous reuse."
            )

        existing_override = (
            next(
                (fs for fs in overrides if fs["feature_segment"]["segment"] == target_segment_id),
                None,
            )
            if target_segment_id is not None
            else None
        )
        existing_override_enabled = bool(existing_override["enabled"]) if existing_override else None

        if existing_override is not None:
            target_priority = int(existing_override["feature_segment"].get("priority", 0))
        else:
            target_priority = (
                0 if not overrides else max(int(fs["feature_segment"].get("priority", 0)) for fs in overrides) + 1
            )

        for fs in overrides:
            other_seg_id = int(fs["feature_segment"]["segment"])
            if target_segment_id is not None and other_seg_id == target_segment_id:
                continue
            other_priority = int(fs["feature_segment"].get("priority", 0))
            if other_priority <= target_priority:
                if other_priority == target_priority:
                    blocking_reasons.append(
                        f"Existing override for segment {other_seg_id} already occupies priority={target_priority}."
                    )
                else:
                    other_seg = by_id.get(other_seg_id)
                    if other_seg is None:
                        blocking_reasons.append(
                            f"Higher-priority segment id={other_seg_id} (priority={other_priority}) not found."
                        )
                    else:
                        may_match, reason = segment_may_match_tenant(other_seg, req.tenant_id)
                        if may_match:
                            blocking_reasons.append(
                                f"Higher-priority segment {other_seg.get('name')!r} (id={other_seg_id}, "
                                f"priority={other_priority}) would shadow ChangePilot override ({reason})."
                            )

        target_baseline_enabled: bool | None = None
        control_baseline_enabled: bool | None = None
        try:
            target_eval = self._client.evaluate_flag_for_identity(
                identifier=req.tenant_id,
                feature_name=req.feature_name,
                traits={"tenant_id": req.tenant_id},
            )
            target_baseline_enabled = target_eval.enabled
        except FlagsmithAPIError as exc:
            warnings.append(f"Flags API baseline lookup failed for target tenant: {exc}")

        try:
            control_eval = self._client.evaluate_flag_for_identity(
                identifier=resolved_control,
                feature_name=req.feature_name,
                traits={"tenant_id": resolved_control},
            )
            control_baseline_enabled = control_eval.enabled
        except FlagsmithAPIError as exc:
            warnings.append(f"Flags API baseline lookup failed for control tenant: {exc}")

        if req.status != "APPROVED":
            warnings.append(f"Request status is {req.status}; approval is required before apply.")

        previewed_at = utc_now_iso()
        preview_dict: dict[str, Any] = {
            "request_id": req.request_id,
            "tenant_id": req.tenant_id,
            "feature_id": req.feature_id,
            "feature_name": req.feature_name,
            "desired_enabled": req.desired_enabled,
            "live_version_uuid": live_version_uuid,
            "use_v2_feature_versioning": use_v2,
            "change_requests_enabled": cr_enabled,
            "environment_default_enabled": env_default_enabled,
            "target_segment_exists": target_segment_exists,
            "target_segment_id": target_segment_id,
            "target_segment_name": target_segment_name,
            "existing_target_override_enabled": existing_override_enabled,
            "target_baseline_enabled": target_baseline_enabled,
            "control_tenant_id": resolved_control,
            "control_baseline_enabled": control_baseline_enabled,
            "can_apply": len(blocking_reasons) == 0,
            "warnings": warnings,
            "blocking_reasons": blocking_reasons,
            "previewed_at": previewed_at,
        }
        self._store.save_request_preview(
            req.request_id,
            preview_dict,
            actor_id=actor_id,
            principal=principal,
            auth_method=auth_method or (principal.authentication_method if principal else None),
        )
        return PreviewResponse(**preview_dict)
