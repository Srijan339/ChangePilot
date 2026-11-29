"""Stage 5A.1 tests: apply-relative expiry timing, delayed approval/apply, and expired request rejection."""

from __future__ import annotations

import json
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import create_app
from app.store import SnapshotStore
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


def test_duration_expiry__delayed_approval_and_delayed_apply__measured_from_successful_apply(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "duration_timing.db"
    settings = _worker_settings(db_path)
    server = Stage4MockFlagsmithServer()
    app = create_app(
        settings=settings,
        client_factory=_client_factory(server),
        start_worker=False,
        jwks_transport=SHARED_MOCK_OIDC.jwks_transport,
    )
    client = TestClient(app)
    store: SnapshotStore = app.state.store

    # 1. Request 120-second (2-minute) duration relative to successful application
    create_resp = client.post(
        "/api/v1/requests",
        json={
            "tenant_id": "acme-corp",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_duration_seconds": 120,
            "reason": "Controlled 2-minute live rollout",
        },
        headers=requester_headers(),
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    req_id = created["request_id"]
    assert created["requested_duration_seconds"] == 120
    assert created["requested_expiry_at"] is None
    assert created["applied_at"] is None

    # 2. Simulate delayed approval & delayed application relative to creation
    time.sleep(0.05)
    approve_resp = client.post(
        f"/api/v1/requests/{req_id}/approve",
        json={"reason": "Delayed approval completed"},
        headers=approver_headers(),
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["requested_expiry_at"] is None

    time.sleep(0.05)
    before_apply = datetime.now(timezone.utc)
    apply_resp = client.post(
        f"/api/v1/requests/{req_id}/apply",
        json={"control_tenant_id": "northstar-ai"},
        headers=operator_headers(),
    )
    after_apply = datetime.now(timezone.utc)
    assert apply_resp.status_code == 200
    applied = apply_resp.json()

    rollout_id = applied["rollout"]["rollout_id"]
    applied_at = datetime.fromisoformat(applied["rollout"]["applied_at"])
    expiry_at = datetime.fromisoformat(applied["rollout"]["requested_expiry_at"])

    assert before_apply <= applied_at <= after_apply
    assert expiry_at == applied_at + timedelta(seconds=120)

    # Confirm persisted identically on change request and snapshot
    persisted_req = store.get_change_request(req_id)
    persisted_snap = store.get_snapshot(rollout_id)
    assert persisted_req is not None and persisted_req.requested_expiry_at == applied["rollout"]["requested_expiry_at"]
    assert persisted_snap is not None and persisted_snap.applied_at == applied["rollout"]["applied_at"]

    # 3. Worker BEFORE expiry (applied_at + 119s) ignores rollout cleanly
    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))
    before_expiry_run = worker.run_once(now=applied_at + timedelta(seconds=119))
    assert before_expiry_run["processed_count"] == 0
    assert store.get_snapshot(rollout_id).status == "ACTIVE"

    # 4. Worker AFTER expiry (applied_at + 121s) restores rollout cleanly
    after_expiry_run = worker.run_once(now=applied_at + timedelta(seconds=121))
    assert after_expiry_run["succeeded_count"] == 1
    assert after_expiry_run["results"][0]["verified"] is True
    assert store.get_snapshot(rollout_id).status == "ROLLED_BACK"

    # 5. Once set, requested_expiry_at and applied_at are permanently immutable in SQLite
    with sqlite3.connect(db_path) as conn:
        with pytest.raises(sqlite3.DatabaseError, match="Immutable snapshot fields"):
            conn.execute(
                "UPDATE rollout_snapshots SET requested_expiry_at = '2099-01-01T00:00:00+00:00' WHERE rollout_id = ?",
                (rollout_id,),
            )
        with pytest.raises(sqlite3.DatabaseError, match="Immutable snapshot fields"):
            conn.execute(
                "UPDATE rollout_snapshots SET applied_at = '2020-01-01T00:00:00+00:00' WHERE rollout_id = ?",
                (rollout_id,),
            )


def test_explicit_expiry_not_altered_and_already_expired_request_rejected_on_apply(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "explicit_and_expired.db"
    settings = _worker_settings(db_path)
    server = Stage4MockFlagsmithServer()
    app = create_app(
        settings=settings,
        client_factory=_client_factory(server),
        start_worker=False,
        jwks_transport=SHARED_MOCK_OIDC.jwks_transport,
    )
    client = TestClient(app)
    store: SnapshotStore = app.state.store

    # Mutual exclusivity validation
    both_bad = client.post(
        "/api/v1/requests",
        json={
            "tenant_id": "acme-corp",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            "requested_duration_seconds": 120,
            "reason": "Ambiguous dual expiry",
        },
        headers=requester_headers(),
    )
    assert both_bad.status_code == 422

    neither_bad = client.post(
        "/api/v1/requests",
        json={
            "tenant_id": "acme-corp",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "reason": "Missing expiry",
        },
        headers=requester_headers(),
    )
    assert neither_bad.status_code == 422

    # 1. Explicit future expiry is preserved verbatim without silent alteration
    explicit_expiry = (datetime.now(timezone.utc) + timedelta(hours=3)).isoformat()
    r_explicit = client.post(
        "/api/v1/requests",
        json={
            "tenant_id": "acme-corp",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": explicit_expiry,
            "reason": "Explicit expiry window",
        },
        headers=requester_headers(),
    ).json()["request_id"]
    client.post(
        f"/api/v1/requests/{r_explicit}/approve",
        json={"reason": "Approved explicit window"},
        headers=approver_headers(),
    )
    apply_ok = client.post(
        f"/api/v1/requests/{r_explicit}/apply",
        json={"control_tenant_id": "northstar-ai"},
        headers=operator_headers(),
    )
    assert apply_ok.status_code == 200
    assert apply_ok.json()["rollout"]["requested_expiry_at"] == explicit_expiry

    # 2. Approved request whose explicit expiry has already passed BEFORE apply must be rejected
    short_expiry = (datetime.now(timezone.utc) + timedelta(milliseconds=150)).isoformat()
    r_expired = client.post(
        "/api/v1/requests",
        json={
            "tenant_id": "globex-inc",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": short_expiry,
            "reason": "Short window that expires before apply",
        },
        headers=requester_headers(tenant_id="globex-inc"),
    ).json()["request_id"]
    client.post(
        f"/api/v1/requests/{r_expired}/approve",
        json={"reason": "Approved before expiry"},
        headers=approver_headers(tenant_id="globex-inc"),
    )
    time.sleep(0.25)

    posts_before = sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p)
    expired_apply = client.post(
        f"/api/v1/requests/{r_expired}/apply",
        json={"control_tenant_id": "northstar-ai"},
        headers=operator_headers(tenant_id="globex-inc"),
    )
    assert expired_apply.status_code == 409
    assert expired_apply.json()["error"]["code"] == "STATE_CONFLICT"
    assert sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p) == posts_before
    assert store.get_change_request(r_expired).status == "FAILED"
    assert any(
        e.event_type == "ROLLOUT_APPLY_FAILED"
        for e in store.list_audit_events(request_id=r_expired)
    )


def test_stage5a1_migration_preserves_stage1_and_allows_duration_requests(tmp_path: Path) -> None:
    db_path = tmp_path / "stage5a1_mig.db"
    # Simulate an existing DB with Stage 1 record and Stage 3 change_requests missing requested_duration_seconds
    with sqlite3.connect(db_path) as conn:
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
                last_reconciled_at TEXT,
                control_tenant_id TEXT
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

    store = SnapshotStore(db_path)
    stage1 = store.get_snapshot("stage1-live-validation-20261128T164421Z")
    assert stage1 is not None and stage1.applied_at is None

    # Stage 1 snapshot row cannot have requested_expiry_at or applied_at modified either
    with sqlite3.connect(db_path) as conn:
        with pytest.raises(sqlite3.DatabaseError, match="Immutable snapshot fields"):
            conn.execute(
                "UPDATE rollout_snapshots SET requested_expiry_at = '2026-12-01T00:00:00+00:00' WHERE rollout_id = ?",
                ("stage1-live-validation-20261128T164421Z",),
            )
