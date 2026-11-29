"""Stage 4.1 tests: durable control_tenant_id persistence, conflict guards, legacy handling, and migration."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.flagsmith_client import FlagsmithClient
from app.main import create_app
from app.snapshot import SnapshotService
from app.store import RolloutStateError, SnapshotRecord, SnapshotStore
from app.worker.expiry_worker import ExpiryWorker
from tests.test_stage2_targeting_and_rollback import (
    ENV_ID,
    FEATURE_ID,
    INITIAL_VERSION_UUID,
    PROJECT_ID,
    _default_state,
)
from tests.oidc_test_helpers import (
    SHARED_MOCK_OIDC,
    approver_headers,
    operator_headers,
    requester_headers,
)
from tests.test_stage3_fastapi_backend import FEATURE_NAME, _auth_headers
from tests.test_stage4_expiry_worker import (
    Stage4MockFlagsmithServer,
    _client_factory,
    _worker_settings,
)


def _create_approve_apply(
    client: TestClient,
    *,
    tenant_id: str = "acme-corp",
    control_tenant_id: str | None = None,
    expiry_dt: datetime | None = None,
) -> tuple[str, str, dict[str, Any]]:
    expiry = (expiry_dt or (datetime.now(timezone.utc) + timedelta(hours=2))).isoformat()
    req_resp = client.post(
        "/api/v1/requests",
        json={
            "tenant_id": tenant_id,
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": expiry,
            "reason": f"Rollout for {tenant_id}",
        },
        headers=requester_headers(tenant_id=tenant_id),
    )
    assert req_resp.status_code == 201
    req_id = req_resp.json()["request_id"]

    app_resp = client.post(
        f"/api/v1/requests/{req_id}/approve",
        json={"reason": "Approved"},
        headers=approver_headers(tenant_id=tenant_id),
    )
    assert app_resp.status_code == 200

    apply_body: dict[str, Any] = {}
    if control_tenant_id is not None:
        apply_body["control_tenant_id"] = control_tenant_id

    apply_resp = client.post(
        f"/api/v1/requests/{req_id}/apply",
        json=apply_body,
        headers=operator_headers(tenant_id=tenant_id),
    )
    assert apply_resp.status_code == 200
    data = apply_resp.json()
    return req_id, data["rollout"]["rollout_id"], data


def _evaluated_identifiers(server: Stage4MockFlagsmithServer) -> list[str]:
    return [
        str(body["identifier"])
        for method, path, body in server.flags_requests
        if method == "POST" and path == "/api/v1/identities/" and body is not None
    ]


def test_custom_control_tenant_persisted_across_restart_and_used_by_automatic_expiry(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "custom_control_expiry.db"
    settings = _worker_settings(db_path)
    server = Stage4MockFlagsmithServer()

    # 1. Supply custom control tenant during apply -> must NOT fall back to 'northstar-ai'
    app1 = create_app(settings=settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    client1 = TestClient(app1)
    expiry_dt = datetime.now(timezone.utc) + timedelta(seconds=30)
    req_id, rollout_id, apply_data = _create_approve_apply(
        client1,
        tenant_id="acme-corp",
        control_tenant_id="beta-control",
        expiry_dt=expiry_dt,
    )
    assert apply_data["rollout"]["control_tenant_id"] == "beta-control"
    assert apply_data["verification"]["control_evaluation"]["tenant_id"] == "beta-control"

    # Simulate process restart with fresh SnapshotStore + ExpiryWorker instance
    server.flags_requests.clear()
    restarted_store = SnapshotStore(db_path)
    persisted = restarted_store.get_snapshot(rollout_id)
    assert persisted is not None
    assert persisted.control_tenant_id == "beta-control"

    # 2. Automatic expiry uses exact persisted 'beta-control' (never default 'northstar-ai')
    worker = ExpiryWorker(settings, restarted_store, client_factory=_client_factory(server))
    summary = worker.run_once(now=expiry_dt + timedelta(seconds=5))
    assert summary["succeeded_count"] == 1
    assert summary["results"][0]["verified"] is True

    eval_ids = _evaluated_identifiers(server)
    assert "acme-corp" in eval_ids
    assert "beta-control" in eval_ids
    assert "northstar-ai" not in eval_ids

    events = restarted_store.list_audit_events_for_rollout(rollout_id)
    restored_evt = next(e for e in events if e.event_type == "RESTORATION_VERIFIED")
    assert restored_evt.details["control_evaluation"]["tenant_id"] == "beta-control"
    assert restarted_store.get_change_request(req_id).status == "ROLLED_BACK"


def test_restart_recovery_uses_persisted_custom_control_tenant(tmp_path: Path) -> None:
    db_path = tmp_path / "recovery_custom_control.db"
    settings = _worker_settings(db_path)
    server = Stage4MockFlagsmithServer()

    app = create_app(settings=settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    client = TestClient(app)
    expiry_dt = datetime.now(timezone.utc) + timedelta(seconds=20)
    _, rollout_id, _ = _create_approve_apply(
        client,
        tenant_id="acme-corp",
        control_tenant_id="gamma-control",
        expiry_dt=expiry_dt,
    )

    # Trigger publish timeout after commit -> ROLLBACK_UNCERTAIN
    server.timeout_after_commit_on_rollback = True
    worker_before_crash = ExpiryWorker(settings, SnapshotStore(db_path), client_factory=_client_factory(server))
    r1 = worker_before_crash.run_once(now=expiry_dt + timedelta(seconds=5))
    assert r1["uncertain_count"] == 1
    assert SnapshotStore(db_path).get_snapshot(rollout_id).status == "ROLLBACK_UNCERTAIN"

    # Restarted recovery worker reconciles without caller context -> MUST verify 'gamma-control'
    server.flags_requests.clear()
    restarted_store = SnapshotStore(db_path)
    restarted_worker = ExpiryWorker(settings, restarted_store, client_factory=_client_factory(server))
    r2 = restarted_worker.run_once(now=expiry_dt + timedelta(seconds=30))

    assert r2["reconciled_count"] == 1
    assert r2["reconciled"][0]["reconciled_status"] == "ROLLED_BACK"
    assert r2["reconciled"][0]["verified"] is True

    eval_ids = _evaluated_identifiers(server)
    assert "gamma-control" in eval_ids
    assert "northstar-ai" not in eval_ids

    reconciled_evt = next(
        e for e in restarted_store.list_audit_events_for_rollout(rollout_id) if e.event_type == "RESTORATION_VERIFIED"
    )
    assert reconciled_evt.details["control_evaluation"]["tenant_id"] == "gamma-control"


def test_manual_rollback_uses_persisted_control_tenant_without_resupply(tmp_path: Path) -> None:
    db_path = tmp_path / "manual_rb_control.db"
    settings = _worker_settings(db_path)
    server = Stage4MockFlagsmithServer()
    app = create_app(settings=settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    client = TestClient(app)

    _, rollout_id, _ = _create_approve_apply(
        client,
        tenant_id="acme-corp",
        control_tenant_id="delta-control",
    )

    server.flags_requests.clear()
    rb_resp = client.post(
        f"/api/v1/rollouts/{rollout_id}/rollback",
        json={
            "reason": "Manual restore omitting control_tenant_id",
            "confirm_rollback": True,
        },
        headers=operator_headers(),
    )
    assert rb_resp.status_code == 200
    data = rb_resp.json()
    assert data["rollout"]["control_tenant_id"] == "delta-control"
    assert data["verification"]["control_evaluation"]["tenant_id"] == "delta-control"
    assert data["verification"]["verified"] is True
    assert "northstar-ai" not in _evaluated_identifiers(server)


def test_mismatched_control_tenant_rejected_and_audited_without_overwriting(tmp_path: Path) -> None:
    db_path = tmp_path / "mismatch_guard.db"
    settings = _worker_settings(db_path)
    server = Stage4MockFlagsmithServer()
    app = create_app(settings=settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    client = TestClient(app)
    store: SnapshotStore = app.state.store

    expiry_dt = datetime.now(timezone.utc) + timedelta(seconds=10)
    _, rollout_id, _ = _create_approve_apply(
        client,
        tenant_id="acme-corp",
        control_tenant_id="delta-control",
        expiry_dt=expiry_dt,
    )

    # 1. Verify endpoint with mismatched control_tenant_id -> 409 + audit event
    bad_verify = client.post(
        f"/api/v1/rollouts/{rollout_id}/verify",
        json={"control_tenant_id": "wrong-control"},
        headers=operator_headers(),
    )
    assert bad_verify.status_code == 409
    assert bad_verify.json()["error"]["code"] == "CONTROL_TENANT_MISMATCH"
    assert store.get_snapshot(rollout_id).control_tenant_id == "delta-control"

    # 2. Rollback endpoint with mismatched control_tenant_id -> 409 BEFORE Flagsmith write
    version_posts_before = sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p)
    bad_rb = client.post(
        f"/api/v1/rollouts/{rollout_id}/rollback",
        json={
            "reason": "Attempt with wrong control tenant",
            "confirm_rollback": True,
            "control_tenant_id": "wrong-control",
        },
        headers=operator_headers(),
    )
    assert bad_rb.status_code == 409
    assert bad_rb.json()["error"]["code"] == "CONTROL_TENANT_MISMATCH"
    assert sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p) == version_posts_before
    assert store.get_snapshot(rollout_id).status == "ACTIVE"
    assert store.get_snapshot(rollout_id).control_tenant_id == "delta-control"

    # 3. Worker run-once API with mismatched control_tenant_id -> skipped & audited without write
    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))
    bad_worker = worker.run_once(
        now=expiry_dt + timedelta(seconds=5),
        control_tenant_id="wrong-control",
    )
    assert bad_worker["results"][0]["outcome"] == "control_tenant_mismatch"
    assert sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p) == version_posts_before
    assert store.get_snapshot(rollout_id).control_tenant_id == "delta-control"

    mismatch_events = [
        e for e in store.list_audit_events_for_rollout(rollout_id) if e.event_type == "CONTROL_TENANT_MISMATCH"
    ]
    assert len(mismatch_events) == 3
    for evt in mismatch_events:
        assert evt.details["persisted_control_tenant_id"] == "delta-control"
        assert evt.details["supplied_control_tenant_id"] == "wrong-control"


def test_default_control_tenant_persisted_when_custom_omitted(tmp_path: Path) -> None:
    db_path = tmp_path / "default_control.db"
    settings = _worker_settings(db_path)
    server = Stage4MockFlagsmithServer()
    app = create_app(settings=settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    client = TestClient(app)

    _, rollout_id_1, data_1 = _create_approve_apply(client, tenant_id="acme-corp", control_tenant_id=None)
    assert data_1["rollout"]["control_tenant_id"] == "northstar-ai"
    assert app.state.store.get_snapshot(rollout_id_1).control_tenant_id == "northstar-ai"

    _, rollout_id_2, data_2 = _create_approve_apply(client, tenant_id="northstar-ai", control_tenant_id=None)
    assert data_2["rollout"]["control_tenant_id"] == "changepilot-control-tenant"
    assert app.state.store.get_snapshot(rollout_id_2).control_tenant_id == "changepilot-control-tenant"


def test_legacy_records_without_control_tenant_require_manual_intervention_everywhere(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_records.db"
    settings = _worker_settings(db_path)
    server = Stage4MockFlagsmithServer()
    app = create_app(settings=settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    client = TestClient(app)
    store: SnapshotStore = app.state.store

    past_expiry = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    legacy_record = SnapshotRecord(
        rollout_id="cp-legacy-active",
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        tenant_id="acme-corp",
        previous_version_uuid=INITIAL_VERSION_UUID,
        previous_feature_states=[_default_state(False)],
        previous_segment_override=None,
        segment_ownership={"target_segment_name": "changepilot-tenant-acme-corp", "segment_exists": False},
        requested_expiry_at=past_expiry,
        created_at="2026-11-28T16:44:21+00:00",
        status="ACTIVE",
        applied_version_uuid="ver-legacy-applied",
        target_segment_id=500,
        control_tenant_id=None,
    )
    store.save_snapshot(legacy_record)

    # 1. Verify without control_tenant_id: must NOT silently verify 'northstar-ai' or report verified=True
    v_resp = client.post("/api/v1/rollouts/cp-legacy-active/verify", json={}, headers=operator_headers())
    assert v_resp.status_code == 200
    v_data = v_resp.json()
    assert v_data["verified"] is False
    assert v_data["control_evaluation"]["matches_expected"] is False
    assert v_data["details"]["legacy_missing_control_tenant"] is True
    assert v_data["details"]["manual_intervention_required"] is True

    # 2. Verify/rollback supplying retroactive control_tenant_id -> rejected 409 (cannot backfill silently)
    rb_resp = client.post(
        "/api/v1/rollouts/cp-legacy-active/rollback",
        json={
            "reason": "Legacy revert",
            "confirm_rollback": True,
            "control_tenant_id": "northstar-ai",
        },
        headers=operator_headers(),
    )
    assert rb_resp.status_code == 409
    assert rb_resp.json()["error"]["code"] == "CONTROL_TENANT_MISSING"
    assert store.get_snapshot("cp-legacy-active").status == "ACTIVE"

    # 3. Reset manual flag to inspect automatic expiry worker behavior on a legacy record
    store.upsert_worker_rollout_state("cp-legacy-active", manual_intervention_required=False)
    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))
    exp_summary = worker.run_once()
    assert exp_summary["results"][0]["outcome"] == "manual_intervention_required"
    assert store.get_snapshot("cp-legacy-active").status == "ACTIVE"
    ws = store.get_worker_rollout_state("cp-legacy-active")
    assert ws is not None and ws.manual_intervention_required is True
    assert not [r for r in server.requests if r[0] == "POST" and "/versions/" in r[1]]

    # 4. Crashed legacy ROLLBACK_UNCERTAIN record reconciles Mgmt state, still requires manual intervention
    legacy_crashed = SnapshotRecord(
        rollout_id="cp-legacy-crashed",
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        tenant_id="other-legacy-tenant",
        previous_version_uuid=INITIAL_VERSION_UUID,
        previous_feature_states=[_default_state(False)],
        previous_segment_override=None,
        segment_ownership={"target_segment_name": "changepilot-tenant-other-legacy-tenant", "segment_exists": False},
        requested_expiry_at=past_expiry,
        created_at="2026-11-28T16:44:22+00:00",
        status="ROLLBACK_UNCERTAIN",
        applied_version_uuid="ver-legacy-crashed",
        target_segment_id=501,
        control_tenant_id=None,
    )
    store.save_snapshot(legacy_crashed)
    rec_summary = worker.run_once()
    rec_item = next(item for item in rec_summary["reconciled"] if item["rollout_id"] == "cp-legacy-crashed")
    assert rec_item["outcome"] == "manual_intervention_required"
    assert rec_item["verified"] is False
    assert store.get_worker_rollout_state("cp-legacy-crashed").manual_intervention_required is True


def test_database_migration_preserves_stage1_record_and_enforces_control_immutability(
    tmp_path: Path,
) -> None:
    legacy_db = tmp_path / "pre_stage4_1.db"
    # Create an exact Stage 2.1 / Stage 4 pre-4.1 schema WITHOUT control_tenant_id
    with sqlite3.connect(legacy_db) as conn:
        conn.execute(
            """
            CREATE TABLE rollout_snapshots (
                rollout_id TEXT PRIMARY KEY CHECK (length(trim(rollout_id)) > 0),
                project_id INTEGER NOT NULL CHECK (project_id > 0),
                environment_id INTEGER NOT NULL CHECK (environment_id > 0),
                feature_id INTEGER NOT NULL CHECK (feature_id > 0),
                tenant_id TEXT NOT NULL CHECK (length(trim(tenant_id)) > 0),
                previous_version_uuid TEXT NOT NULL CHECK (length(trim(previous_version_uuid)) > 0),
                previous_feature_states_json TEXT NOT NULL,
                previous_segment_override_json TEXT,
                segment_ownership_json TEXT NOT NULL,
                requested_expiry_at TEXT,
                created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0),
                status TEXT NOT NULL CHECK (status IN (
                    'SNAPSHOT_CAPTURED', 'APPLYING', 'APPLY_UNCERTAIN', 'ACTIVE',
                    'ROLLBACK_PENDING', 'ROLLING_BACK', 'ROLLBACK_FAILED',
                    'ROLLBACK_UNCERTAIN', 'ROLLED_BACK', 'FAILED'
                )),
                applied_version_uuid TEXT,
                rollback_version_uuid TEXT,
                target_segment_id INTEGER,
                last_error TEXT,
                updated_at TEXT,
                operation_phase TEXT,
                rollback_attempts INTEGER NOT NULL DEFAULT 0 CHECK (rollback_attempts >= 0),
                last_reconciled_at TEXT
            )
            """
        )
        conn.execute(
            """
            INSERT INTO rollout_snapshots (
                rollout_id, project_id, environment_id, feature_id, tenant_id,
                previous_version_uuid, previous_feature_states_json,
                previous_segment_override_json, segment_ownership_json,
                requested_expiry_at, created_at, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?)
            """,
            (
                "stage1-live-validation-20261128T164421Z",
                PROJECT_ID,
                ENV_ID,
                FEATURE_ID,
                "acme-corp",
                INITIAL_VERSION_UUID,
                json.dumps([_default_state(False)]),
                json.dumps({"target_segment_name": "changepilot-tenant-acme-corp", "segment_exists": False}),
                "2026-11-28T16:44:21+00:00",
                "SNAPSHOT_CAPTURED",
            ),
        )

    # Opening SnapshotStore migrates schema safely via ALTER TABLE without losing Stage 1 row
    migrated_store = SnapshotStore(legacy_db)
    stage1_rec = migrated_store.get_snapshot("stage1-live-validation-20261128T164421Z")
    assert stage1_rec is not None
    assert stage1_rec.status == "SNAPSHOT_CAPTURED"
    assert stage1_rec.previous_version_uuid == INITIAL_VERSION_UUID
    assert stage1_rec.control_tenant_id is None

    # Save a new post-4.1 snapshot with control_tenant_id and verify SQL trigger prevents tampering
    new_rec = SnapshotRecord(
        rollout_id="cp-post-41",
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        tenant_id="globex-inc",
        control_tenant_id="omega-control",
        previous_version_uuid=INITIAL_VERSION_UUID,
        previous_feature_states=[_default_state(False)],
        previous_segment_override=None,
        segment_ownership={"target_segment_name": "changepilot-tenant-globex-inc", "segment_exists": False},
        requested_expiry_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        created_at="2026-11-29T00:00:00+00:00",
        status="SNAPSHOT_CAPTURED",
    )
    migrated_store.save_snapshot(new_rec)
    assert migrated_store.get_snapshot("cp-post-41").control_tenant_id == "omega-control"

    with sqlite3.connect(legacy_db) as check_conn:
        cols = {str(r[1]) for r in check_conn.execute("PRAGMA table_info(rollout_snapshots)").fetchall()}
        assert "control_tenant_id" in cols
        with pytest.raises(sqlite3.DatabaseError, match="Immutable snapshot fields"):
            check_conn.execute(
                "UPDATE rollout_snapshots SET control_tenant_id = 'tampered' WHERE rollout_id = 'cp-post-41'"
            )
        with pytest.raises(sqlite3.DatabaseError, match="Immutable snapshot fields"):
            check_conn.execute(
                "UPDATE rollout_snapshots SET control_tenant_id = 'retroactive' WHERE rollout_id = 'stage1-live-validation-20261128T164421Z'"
            )
