"""Read-only Stage 5A live Flagsmith Cloud preflight & safety verification script."""

from __future__ import annotations

import json
import logging
import sqlite3
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.baseline import evaluate_baseline
from app.config import ConfigurationError, load_settings, mask_data_secrets, mask_text_secrets
from app.flagsmith_client import (
    FlagsmithAPIError,
    FlagsmithClient,
    is_exact_tenant_segment,
    is_revision_segment,
    segment_may_match_tenant,
)
from app.snapshot import _extract_default_and_overrides, default_tenant_segment_name

EXPECTED_ORG_ID = 42572
EXPECTED_PROJECT_ID = 56933
EXPECTED_ENV_ID = 121804
EXPECTED_FEATURE_ID = 308080
EXPECTED_FEATURE_NAME = "ai_assistant_enabled"
TARGET_TENANT_ID = "acme-corp"
CONTROL_TENANT_ID = "northstar-ai"
STAGE1_ROLLOUT_ID = "stage1-live-validation-20261128T164421Z"


def _read_only_sqlite_inspect(db_path: Path) -> dict[str, Any]:
    if not db_path.exists():
        return {"exists": False, "stage1_record_present": False, "active_target_locks": []}
    ro_uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    conn = sqlite3.connect(ro_uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = [
            str(r["name"])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
        ]
        stage1_row = None
        if "rollout_snapshots" in tables:
            row = conn.execute(
                """
                SELECT rollout_id, project_id, environment_id, feature_id, tenant_id,
                       previous_version_uuid, status, requested_expiry_at, created_at
                FROM rollout_snapshots
                WHERE rollout_id = ?
                """,
                (STAGE1_ROLLOUT_ID,),
            ).fetchone()
            if row is not None:
                stage1_row = {k: row[k] for k in row.keys()}
            active_locks = [
                {k: r[k] for k in r.keys()}
                for r in conn.execute(
                    """
                    SELECT rollout_id, tenant_id, feature_id, status, requested_expiry_at
                    FROM rollout_snapshots
                    WHERE status IN (
                        'SNAPSHOT_CAPTURED', 'APPLYING', 'APPLY_UNCERTAIN', 'ACTIVE',
                        'ROLLBACK_PENDING', 'ROLLING_BACK', 'ROLLBACK_FAILED', 'ROLLBACK_UNCERTAIN'
                    )
                    """
                ).fetchall()
            ]
        else:
            active_locks = []
        return {
            "exists": True,
            "tables": tables,
            "stage1_record_present": stage1_row is not None,
            "stage1_record": stage1_row,
            "active_target_locks": active_locks,
        }
    finally:
        conn.close()


def main() -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")

    try:
        settings = load_settings()
    except ConfigurationError as exc:
        print(json.dumps({"status": "aborted", "abort_reasons": [str(exc)]}, indent=2))
        return 1

    secrets = (
        settings.flagsmith_management_api_key,
        settings.flagsmith_environment_key,
        settings.operator_token,
        settings.flagsmith_environment_api_key,
    )
    abort_reasons: list[str] = []
    warnings: list[str] = []

    if settings.worker_enabled:
        abort_reasons.append("CHANGEPILOT_WORKER_ENABLED must be false during Stage 5A preflight.")
    if settings.flagsmith_project_id != EXPECTED_PROJECT_ID:
        abort_reasons.append(
            f"Configured FLAGSMITH_PROJECT_ID={settings.flagsmith_project_id}, expected {EXPECTED_PROJECT_ID}."
        )
    if (
        settings.flagsmith_environment_id is not None
        and settings.flagsmith_environment_id != EXPECTED_ENV_ID
    ):
        abort_reasons.append(
            f"Configured FLAGSMITH_ENVIRONMENT_ID={settings.flagsmith_environment_id}, expected {EXPECTED_ENV_ID}."
        )

    resolved_db_path = (
        settings.db_path
        if settings.db_path.is_absolute() or settings.db_path.exists()
        else (Path(__file__).resolve().parent.parent / settings.db_path)
    )
    db_info = _read_only_sqlite_inspect(resolved_db_path)
    if not db_info.get("stage1_record_present"):
        warnings.append(
            f"Stage 1 validation record {STAGE1_ROLLOUT_ID!r} not found in {resolved_db_path.name}."
        )
    if any(
        lock.get("tenant_id") == TARGET_TENANT_ID and lock.get("feature_id") == EXPECTED_FEATURE_ID
        for lock in db_info.get("active_target_locks", [])
    ):
        warnings.append(
            f"{resolved_db_path.name} holds an active target lock on {TARGET_TENANT_ID} "
            "(Stage 1 snapshot status=SNAPSHOT_CAPTURED). Stage 5B live validation should use a "
            "separate SQLite DB path (e.g. ./changepilot_stage5_live.db) to avoid altering changepilot.db "
            "or colliding with the Stage 1 lock."
        )

    report: dict[str, Any] = {
        "preflight_mode": "read_only",
        "config": {
            "environment": settings.environment,
            "project_id": settings.flagsmith_project_id,
            "environment_id": settings.flagsmith_environment_id,
            "management_api_url": settings.flagsmith_management_api_url,
            "flags_api_url": settings.flagsmith_flags_api_url,
            "management_api_key_set": bool(settings.flagsmith_management_api_key),
            "environment_key_set": bool(settings.flagsmith_environment_key),
            "operator_token_set": bool(settings.operator_token),
            "worker_enabled": settings.worker_enabled,
            "allow_self_approval": settings.allow_self_approval,
        },
        "database_readonly": db_info,
    }

    try:
        with FlagsmithClient(settings) as client:
            project = client.get_project()
            env = client.get_environment()

            org_id = project.get("organisation")
            proj_id = project.get("id")
            proj_name = project.get("name")
            env_id = env.get("id")
            env_name = env.get("name")
            env_proj = env.get("project")
            use_v2 = bool(env.get("use_v2_feature_versioning", False))
            min_cr = env.get("minimum_change_request_approvals")

            if org_id is not None and org_id != EXPECTED_ORG_ID:
                abort_reasons.append(f"Organisation ID mismatch: got {org_id}, expected {EXPECTED_ORG_ID}.")
            if proj_id != EXPECTED_PROJECT_ID:
                abort_reasons.append(f"Project ID mismatch: got {proj_id}, expected {EXPECTED_PROJECT_ID}.")
            if env_id != EXPECTED_ENV_ID or env_proj != EXPECTED_PROJECT_ID:
                abort_reasons.append(
                    f"Environment mismatch: id={env_id}, project={env_proj}, expected id={EXPECTED_ENV_ID}, project={EXPECTED_PROJECT_ID}."
                )
            if not use_v2:
                abort_reasons.append("Environment does not have v2 feature versioning enabled.")
            if min_cr is not None:
                abort_reasons.append(
                    f"Flagsmith Change Requests are enabled (minimum_change_request_approvals={min_cr}); "
                    "ChangePilot Stage 2 direct v2 publish requires minimum_change_request_approvals to be null."
                )

            features = client.list_features(environment_id=int(env_id))
            target_feature = next(
                (f for f in features if f.get("id") == EXPECTED_FEATURE_ID or f.get("name") == EXPECTED_FEATURE_NAME),
                None,
            )
            if target_feature is None:
                abort_reasons.append(
                    f"Feature {EXPECTED_FEATURE_NAME!r} (id={EXPECTED_FEATURE_ID}) not found."
                )
            elif target_feature.get("id") != EXPECTED_FEATURE_ID or target_feature.get("name") != EXPECTED_FEATURE_NAME:
                abort_reasons.append(
                    f"Feature mismatch: got id={target_feature.get('id')}, name={target_feature.get('name')!r}."
                )

            live_version = client.get_live_feature_version(
                environment_id=EXPECTED_ENV_ID,
                feature_id=EXPECTED_FEATURE_ID,
            )
            live_version_uuid = str(live_version.get("uuid") or "")
            if not live_version_uuid:
                abort_reasons.append("Current live version UUID could not be determined.")

            live_states = client.get_version_feature_states(
                environment_id=EXPECTED_ENV_ID,
                feature_id=EXPECTED_FEATURE_ID,
                version_uuid=live_version_uuid,
            )
            env_default, overrides = _extract_default_and_overrides(live_states)
            if bool(env_default["enabled"]) is not False:
                abort_reasons.append(
                    f"Environment default for {EXPECTED_FEATURE_NAME!r} is {env_default['enabled']!r}, expected False (OFF)."
                )

            project_segments = client.list_project_segments(project_id=EXPECTED_PROJECT_ID)
            active_segments = [s for s in project_segments if not is_revision_segment(s)]
            expected_seg_name = default_tenant_segment_name(TARGET_TENANT_ID)
            exact_name_seg = next((s for s in active_segments if s.get("name") == expected_seg_name), None)
            if exact_name_seg is not None and not is_exact_tenant_segment(
                exact_name_seg, TARGET_TENANT_ID, feature_id=EXPECTED_FEATURE_ID
            ):
                abort_reasons.append(
                    f"Existing segment {expected_seg_name!r} fails strict exact-tenant validation."
                )

            for fs in overrides:
                seg_id = int(fs["feature_segment"]["segment"])
                seg_def = next((s for s in active_segments if int(s["id"]) == seg_id), None)
                if seg_def is None:
                    abort_reasons.append(f"Existing override references unknown segment id={seg_id}.")
                else:
                    may_match, reason = segment_may_match_tenant(seg_def, TARGET_TENANT_ID)
                    if may_match:
                        abort_reasons.append(
                            f"Existing segment {seg_def.get('name')!r} (id={seg_id}) may shadow or conflict with {TARGET_TENANT_ID}: {reason}"
                        )

            baseline = evaluate_baseline(client, feature_name=EXPECTED_FEATURE_NAME)
            if not baseline.baseline_matched:
                abort_reasons.append(
                    "Live Flagsmith baseline mismatch: expected Acme=OFF and Northstar=OFF."
                )

            report["flagsmith"] = {
                "organisation_id": org_id,
                "project_id": proj_id,
                "project_name": proj_name,
                "environment_id": env_id,
                "environment_name": env_name,
                "use_v2_feature_versioning": use_v2,
                "minimum_change_request_approvals": min_cr,
                "feature": {
                    "id": target_feature.get("id") if target_feature else None,
                    "name": target_feature.get("name") if target_feature else None,
                    "type": target_feature.get("type") if target_feature else None,
                    "default_enabled": target_feature.get("default_enabled") if target_feature else None,
                },
                "live_version_uuid": live_version_uuid,
                "live_version_published_at": live_version.get("live_from"),
                "environment_default_state": {
                    "enabled": env_default["enabled"],
                    "feature_state_value": env_default.get("feature_state_value"),
                },
                "existing_project_segments": [
                    {"id": s["id"], "name": s["name"], "rules": s.get("rules")} for s in active_segments
                ],
                "existing_feature_segment_overrides": overrides,
                "target_segment_name": expected_seg_name,
                "target_segment_exists": exact_name_seg is not None,
                "baseline_evaluation": {
                    "baseline_matched": baseline.baseline_matched,
                    "evaluations": [
                        {
                            "label": ev.label,
                            "identifier": ev.identifier,
                            "traits": ev.traits,
                            "expected": ev.expected,
                            "enabled": ev.enabled,
                            "matches_expected": ev.matches_expected,
                            "feature_state_value": ev.feature_state_value,
                        }
                        for ev in baseline.evaluations
                    ],
                },
            }
    except FlagsmithAPIError as exc:
        abort_reasons.append(mask_text_secrets(f"Flagsmith API error: {exc}", secrets))
    except Exception as exc:
        abort_reasons.append(mask_text_secrets(f"Unexpected preflight error: {type(exc).__name__}: {exc}", secrets))

    report["warnings"] = warnings
    report["abort_reasons"] = abort_reasons
    report["ready_for_controlled_live_test"] = len(abort_reasons) == 0
    report["status"] = "ready" if len(abort_reasons) == 0 else "aborted"

    safe_report = mask_data_secrets(report, secrets)
    print(json.dumps(safe_report, indent=2))
    return 0 if len(abort_reasons) == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
