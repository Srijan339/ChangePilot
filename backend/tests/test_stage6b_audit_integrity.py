"""Stage 6B tests: audit immutability triggers, operator attribution, monotonic timestamps,
failure/conflict audit coverage, lease-expiry recovery takeover, concurrency, and secret protection.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings, load_settings
from app.flagsmith_client import FlagsmithClient
from app.main import create_app
from app.rollout import RolloutService
from app.snapshot import SnapshotService
from app.store import SnapshotRecord, SnapshotStore, utc_now_iso
from app.worker.expiry_worker import ExpiryWorker
from tests.test_stage2_targeting_and_rollback import (
    ENV_API_KEY,
    ENV_ID,
    FEATURE_ID,
    INITIAL_VERSION_UUID,
    MGMT_KEY,
    OPERATOR_TOKEN,
    PROJECT_ID,
    SERVER_ENV_KEY,
    _default_state,
)
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_ISSUER,
    SHARED_MOCK_OIDC,
    approver_headers,
    operator_headers,
    requester_headers,
)
from tests.test_stage3_fastapi_backend import FEATURE_NAME, _auth_headers
from tests.test_stage4_expiry_worker import (
    Stage4MockFlagsmithServer,
    _client_factory,
    _seed_active_rollout,
    _worker_settings,
)


def _seed_legacy_snapshot_only_expired(
    db_path: Path,
    *,
    rollout_id: str,
    tenant_id: str = "acme-corp",
) -> None:
    """Insert a legacy-style table row into change_requests/approval_decisions/audit_events without triggers."""
    conn = sqlite3.connect(db_path)
    now_iso = utc_now_iso()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS rollout_snapshots (
            rollout_id TEXT PRIMARY KEY,
            project_id INTEGER NOT NULL,
            environment_id INTEGER NOT NULL,
            feature_id INTEGER NOT NULL,
            tenant_id TEXT NOT NULL,
            previous_version_uuid TEXT NOT NULL,
            previous_feature_states_json TEXT NOT NULL,
            previous_segment_override_json TEXT,
            segment_ownership_json TEXT NOT NULL,
            requested_expiry_at TEXT,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL,
            applied_version_uuid TEXT,
            rollback_version_uuid TEXT,
            target_segment_id INTEGER,
            last_error TEXT,
            updated_at TEXT,
            operation_phase TEXT,
            rollback_attempts INTEGER NOT NULL DEFAULT 0,
            last_reconciled_at TEXT,
            control_tenant_id TEXT,
            applied_at TEXT
        );
        CREATE TABLE IF NOT EXISTS change_requests (
            request_id TEXT PRIMARY KEY,
            project_id INTEGER NOT NULL,
            environment_id INTEGER NOT NULL,
            feature_id INTEGER NOT NULL,
            feature_name TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            desired_enabled INTEGER NOT NULL,
            requested_expiry_at TEXT,
            requested_duration_seconds INTEGER,
            applied_at TEXT,
            reason TEXT NOT NULL,
            requester_id TEXT NOT NULL,
            status TEXT NOT NULL,
            rollout_id TEXT UNIQUE,
            idempotency_key TEXT,
            preview_json TEXT,
            previewed_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS approval_decisions (
            decision_id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL UNIQUE,
            decision TEXT NOT NULL,
            approver_id TEXT NOT NULL,
            reason TEXT NOT NULL,
            decided_at TEXT NOT NULL,
            policy_self_approval_allowed INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL,
            request_id TEXT,
            rollout_id TEXT,
            tenant_id TEXT,
            feature_id INTEGER,
            actor_id TEXT,
            outcome TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        INSERT INTO change_requests (
            request_id, project_id, environment_id, feature_id, feature_name,
            tenant_id, desired_enabled, requested_expiry_at, requested_duration_seconds,
            applied_at, reason, requester_id, status, rollout_id, idempotency_key,
            preview_json, previewed_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 1, NULL, 120, NULL, 'legacy', 'legacy-req', 'APPROVED', ?, NULL, NULL, NULL, ?, ?)
        """,
        ("legacy-req-1", PROJECT_ID, ENV_ID, FEATURE_ID, FEATURE_NAME, tenant_id, rollout_id, now_iso, now_iso),
    )
    conn.execute(
        """
        INSERT INTO approval_decisions (
            decision_id, request_id, decision, approver_id, reason, decided_at, policy_self_approval_allowed
        ) VALUES ('legacy-dec-1', 'legacy-req-1', 'APPROVED', 'legacy-approver', 'legacy approval', ?, 0)
        """,
        (now_iso,),
    )
    conn.execute(
        """
        INSERT INTO audit_events (
            event_id, event_type, request_id, rollout_id, tenant_id, feature_id,
            actor_id, outcome, details_json, created_at
        ) VALUES ('legacy-evt-1', 'REQUEST_APPROVED', 'legacy-req-1', NULL, ?, ?, 'legacy-approver', 'SUCCESS', '{}', ?)
        """,
        (tenant_id, FEATURE_ID, now_iso),
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# 7A. Database Audit & Approval Immutability
# ---------------------------------------------------------------------------


def test_audit_events_and_approval_decisions_immutability_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "immutability.db"
    store = SnapshotStore(db_path)

    future_expiry = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    req = store.create_change_request(
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        feature_name=FEATURE_NAME,
        tenant_id="acme-corp",
        desired_enabled=True,
        requested_expiry_at=future_expiry,
        reason="Immutability check",
        requester_id="alice@acme.io",
    )
    store.record_approval_decision(
        req.request_id,
        decision="APPROVED",
        approver_id="bob@platform.io",
        reason="Approved",
    )

    conn = sqlite3.connect(db_path)
    try:
        triggers = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger'"
            ).fetchall()
        }
        assert {
            "trg_audit_events_no_update",
            "trg_audit_events_no_delete",
            "trg_approval_decisions_no_update",
            "trg_approval_decisions_no_delete",
        }.issubset(triggers)

        with pytest.raises(sqlite3.DatabaseError, match="Audit events are append-only"):
            conn.execute("UPDATE audit_events SET outcome = 'TAMPERED'")

        with pytest.raises(sqlite3.DatabaseError, match="Audit events are append-only"):
            conn.execute("DELETE FROM audit_events")

        with pytest.raises(sqlite3.DatabaseError, match="Approval decisions are immutable"):
            conn.execute("UPDATE approval_decisions SET approver_id = 'mallory'")

        with pytest.raises(sqlite3.DatabaseError, match="Approval decisions are immutable"):
            conn.execute("DELETE FROM approval_decisions")
    finally:
        conn.close()


def test_existing_database_migration_installs_immutability_triggers_nondestructively(
    tmp_path: Path,
) -> None:
    legacy_db = tmp_path / "legacy_stage3.db"
    _seed_legacy_snapshot_only_expired(legacy_db, rollout_id="cp-legacy-1")

    # Opening an existing DB without triggers must install them idempotently without modifying existing rows.
    store = SnapshotStore(legacy_db)
    _ = SnapshotStore(legacy_db)

    events = store.list_audit_events(request_id="legacy-req-1")
    assert len(events) == 1
    assert events[0].event_id == "legacy-evt-1"
    decision = store.get_approval_decision("legacy-req-1")
    assert decision is not None
    assert decision.decision_id == "legacy-dec-1"

    conn = sqlite3.connect(legacy_db)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="Audit events are append-only"):
            conn.execute("UPDATE audit_events SET outcome = 'TAMPERED'")
        with pytest.raises(sqlite3.DatabaseError, match="Audit events are append-only"):
            conn.execute("DELETE FROM audit_events")
        with pytest.raises(sqlite3.DatabaseError, match="Approval decisions are immutable"):
            conn.execute("UPDATE approval_decisions SET decision = 'REJECTED'")
        with pytest.raises(sqlite3.DatabaseError, match="Approval decisions are immutable"):
            conn.execute("DELETE FROM approval_decisions")
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 7B. Duplicate Event & Ordering Integrity
# ---------------------------------------------------------------------------


def test_no_duplicate_event_ids_and_single_expiry_detected_across_retries(tmp_path: Path) -> None:
    db_path = tmp_path / "retry_audit.db"
    server = Stage4MockFlagsmithServer()
    server.fail_on_rollback_once = True
    settings = _worker_settings(db_path, max_retries=3, retry_base_seconds=10.0)
    store = SnapshotStore(db_path)

    expiry_dt = datetime.now(timezone.utc) - timedelta(seconds=10)
    _seed_active_rollout(
        store,
        settings,
        server,
        rollout_id="cp-retry-audit",
        request_id="req-retry-audit",
        expiry_dt=expiry_dt,
    )

    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server), owner_id="worker-retry")
    t1 = datetime.now(timezone.utc) + timedelta(seconds=5)
    res1 = worker.run_once(now=t1)
    assert res1["failed_count"] == 1

    # Advance past 10s exponential backoff -> Attempt 2 succeeds
    t2 = t1 + timedelta(seconds=15)
    res2 = worker.run_once(now=t2)
    assert res2["succeeded_count"] == 1

    app = create_app(settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    with TestClient(app) as client:
        resp = client.get("/api/v1/audit/cp-retry-audit", headers=_auth_headers())
        assert resp.status_code == 200
        api_events = resp.json()

    db_events = store.list_audit_events_for_rollout("cp-retry-audit")
    assert len(api_events) == len(db_events)
    assert [e["event_id"] for e in api_events] == [e.event_id for e in db_events]

    conn = sqlite3.connect(db_path)
    try:
        seq_rows = conn.execute(
            "SELECT seq, event_id FROM audit_events WHERE rollout_id = ? OR request_id = ? ORDER BY seq ASC",
            ("cp-retry-audit", "req-retry-audit"),
        ).fetchall()
    finally:
        conn.close()
    seqs = [row[0] for row in seq_rows]
    assert seqs == sorted(seqs)
    assert len(set(seqs)) == len(seqs) == len(db_events)
    assert len({e.event_id for e in db_events}) == len(db_events)

    event_types = [e.event_type for e in db_events]
    assert event_types.count("EXPIRY_DETECTED") == 1
    assert event_types.count("EXPIRY_ROLLBACK_STARTED") == 2
    assert event_types.count("EXPIRY_ROLLBACK_FAILED") == 1
    assert event_types.count("EXPIRY_ROLLBACK_SUCCEEDED") == 1
    assert event_types.count("RESTORATION_VERIFIED") == 1

    started = [e for e in db_events if e.event_type == "EXPIRY_ROLLBACK_STARTED"]
    assert [e.details["attempt"] for e in started] == [1, 2]
    failed = [e for e in db_events if e.event_type == "EXPIRY_ROLLBACK_FAILED"][0]
    assert failed.details["retry_count"] == 1


# ---------------------------------------------------------------------------
# 7C. Timestamp Monotonicity & Consistency
# ---------------------------------------------------------------------------


def test_worker_audit_timestamps_real_clock_and_injected_clock(tmp_path: Path) -> None:
    # 1. Real wall-clock execution (`now=None`) with simulated Flagsmith rollback delay
    db_real = tmp_path / "real_clock.db"
    server = Stage4MockFlagsmithServer()
    orig_handler = server.mgmt_handler

    def delayed_mgmt(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and "/versions/" in request.url.path:
            body = json.loads(request.content.decode("utf-8")) if request.content else {}
            if body.get("segment_ids_to_delete_overrides"):
                time.sleep(0.03)
        return orig_handler(request)

    server.mgmt_handler = delayed_mgmt  # type: ignore[method-assign]
    settings_real = _worker_settings(db_real)
    store_real = SnapshotStore(db_real)
    _seed_active_rollout(
        store_real,
        settings_real,
        server,
        rollout_id="cp-real-clock",
        request_id="req-real-clock",
        expiry_dt=datetime.now(timezone.utc) - timedelta(seconds=5),
    )

    worker_real = ExpiryWorker(
        settings_real,
        store_real,
        client_factory=_client_factory(server),
        owner_id="worker-real",
    )
    summary_real = worker_real.run_once(
        actor_id="alice@ops.io",
        trigger_source="manual_api",
        auth_method="shared_operator_token",
    )
    assert summary_real["succeeded_count"] == 1

    worker_events = [
        e
        for e in store_real.list_audit_events_for_rollout("cp-real-clock")
        if e.event_type in ("EXPIRY_DETECTED", "EXPIRY_ROLLBACK_STARTED", "EXPIRY_ROLLBACK_SUCCEEDED", "RESTORATION_VERIFIED")
    ]
    assert [e.event_type for e in worker_events] == [
        "EXPIRY_DETECTED",
        "EXPIRY_ROLLBACK_STARTED",
        "EXPIRY_ROLLBACK_SUCCEEDED",
        "RESTORATION_VERIFIED",
    ]
    created_dts = [datetime.fromisoformat(e.created_at) for e in worker_events]
    assert created_dts == sorted(created_dts)

    started_evt = worker_events[1]
    succeeded_evt = worker_events[2]
    assert succeeded_evt.details["completed_at"] == succeeded_evt.created_at
    assert succeeded_evt.details["completed_at"] != summary_real["ran_at"]
    assert datetime.fromisoformat(succeeded_evt.details["completed_at"]) > datetime.fromisoformat(
        started_evt.details["started_at"]
    )
    assert started_evt.details["started_at"] == started_evt.created_at

    # 2. Injected clock (`now` provided) -> created_at and JSON details must share injected timeline
    db_inj = tmp_path / "injected_clock.db"
    server_inj = Stage4MockFlagsmithServer()
    settings_inj = _worker_settings(db_inj)
    store_inj = SnapshotStore(db_inj)
    injected_now = datetime(2030, 5, 1, 14, 30, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store_inj,
        settings_inj,
        server_inj,
        rollout_id="cp-inj-clock",
        request_id="req-inj-clock",
        expiry_dt=injected_now - timedelta(minutes=1),
    )

    worker_inj = ExpiryWorker(
        settings_inj,
        store_inj,
        client_factory=_client_factory(server_inj),
        owner_id="worker-inj",
    )
    summary_inj = worker_inj.run_once(now=injected_now)
    assert summary_inj["succeeded_count"] == 1

    inj_events = [
        e
        for e in store_inj.list_audit_events_for_rollout("cp-inj-clock")
        if e.event_type.startswith("EXPIRY_") or e.event_type == "RESTORATION_VERIFIED"
    ]
    for evt in inj_events:
        assert evt.created_at == injected_now.isoformat()
    inj_succ = [e for e in inj_events if e.event_type == "EXPIRY_ROLLBACK_SUCCEEDED"][0]
    inj_start = [e for e in inj_events if e.event_type == "EXPIRY_ROLLBACK_STARTED"][0]
    assert inj_succ.details["completed_at"] == inj_succ.created_at == injected_now.isoformat()
    assert inj_start.details["started_at"] == inj_start.created_at == injected_now.isoformat()


# ---------------------------------------------------------------------------
# 7D. Operator Attribution & Self-Approval Limitation
# ---------------------------------------------------------------------------


def test_worker_run_once_operator_attribution_and_self_approval_gap(tmp_path: Path) -> None:
    db_path = tmp_path / "attribution.db"
    server = Stage4MockFlagsmithServer()
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path)

    # Seed expired rollout #1 -> trigger via manual_api WITH actor_id
    _seed_active_rollout(
        store,
        settings,
        server,
        rollout_id="cp-attr-1",
        request_id="req-attr-1",
        expiry_dt=datetime.now(timezone.utc) - timedelta(seconds=10),
    )

    app = create_app(settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    with TestClient(app) as client:
        # Deprecated client-supplied actor_id rejected with 422
        bad = client.post(
            "/api/v1/worker/run-once",
            headers=operator_headers("charlie-sub", system_worker=True),
            json={"actor_id": "   "},
        )
        assert bad.status_code == 422

        # Manual run derives operator attribution strictly from verified JWT Principal
        r1 = client.post(
            "/api/v1/worker/run-once",
            headers=operator_headers("charlie-sub", system_worker=True),
            json={},
        )
        assert r1.status_code == 200
        body1 = r1.json()
        expected_op = f"{DEFAULT_OIDC_ISSUER}|charlie-sub"
        assert body1["triggered_by"] == expected_op
        assert body1["triggered_by_key"] == expected_op
        assert body1["trigger_source"] == "manual_api"
        assert body1["auth_method"] == "oidc_jwt"
        assert body1["identity_verified"] is True
        assert body1["succeeded_count"] == 1
        worker_instance_id = body1["owner_id"]

    # Worker audit events record service principal + worker_instance_id + human trigger separately
    worker_events = [
        e
        for e in store.list_audit_events_for_rollout("cp-attr-1")
        if e.event_type in ("EXPIRY_DETECTED", "EXPIRY_ROLLBACK_STARTED", "EXPIRY_ROLLBACK_SUCCEEDED", "RESTORATION_VERIFIED")
    ]
    assert len(worker_events) == 4
    for evt in worker_events:
        assert evt.actor_id == "service:changepilot-expiry-worker"
        assert evt.actor_type == "service"
        assert evt.identity_verified is False
        assert evt.authentication_method == "service"
        assert evt.details["worker_instance_id"] == worker_instance_id
        assert evt.details["triggered_by"] == expected_op
        assert evt.details["trigger_source"] == "manual_api"
        assert evt.details["auth_method"] == "service"

    # Scheduled run attribution stays clearly distinct from manual_api
    sched_res = app.state.scheduler.run_once(trigger_source="expiry_worker")
    assert sched_res["trigger_source"] == "expiry_worker"
    assert sched_res["triggered_by"] is None
    assert sched_res["auth_method"] == "service"

    # Stage 7B verified self-approval check compares (issuer, subject_id), blocking email/name changes
    alice_dual_a = SHARED_MOCK_OIDC.headers_for("alice-sub", ["REQUESTER", "APPROVER"], email="alice1@acme.io", name="Alice A", tenant_id="delta-tenant")
    alice_dual_b = SHARED_MOCK_OIDC.headers_for("alice-sub", ["REQUESTER", "APPROVER"], email="alice2@acme.io", name="Alice Renamed", tenant_id="delta-tenant")
    with TestClient(app) as client:
        req_resp = client.post(
            "/api/v1/requests",
            headers=alice_dual_a,
            json={
                "tenant_id": "delta-tenant",
                "feature_name": FEATURE_NAME,
                "desired_enabled": True,
                "requested_expiry_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                "reason": "Self approval test",
            },
        )
        assert req_resp.status_code == 201
        req_id = req_resp.json()["request_id"]

        same_sub_diff_email_approve = client.post(
            f"/api/v1/requests/{req_id}/approve",
            headers=alice_dual_b,
            json={"reason": "Self-approve attempt with different email/name"},
        )
        assert same_sub_diff_email_approve.status_code == 403
        assert same_sub_diff_email_approve.json()["error"]["code"] == "SELF_APPROVAL_FORBIDDEN"

        distinct_sub_approve = client.post(
            f"/api/v1/requests/{req_id}/approve",
            headers=approver_headers("bob-sub", tenant_id="delta-tenant"),
            json={"reason": "Distinct verified approver identity"},
        )
        assert distinct_sub_approve.status_code == 200


# ---------------------------------------------------------------------------
# 7E. Missing Failure-Path Audit Coverage
# ---------------------------------------------------------------------------


def test_failure_path_audit_events_and_external_conflict_api(tmp_path: Path) -> None:
    # 1. SNAPSHOT_CAPTURE_FAILED during apply
    db_cap = tmp_path / "capture_fail.db"
    server_cap = Stage4MockFlagsmithServer()
    settings_cap = _worker_settings(db_cap)
    app_cap = create_app(settings_cap, client_factory=_client_factory(server_cap), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)

    with TestClient(app_cap) as client:
        cr = client.post(
            "/api/v1/requests",
            headers=requester_headers(),
            json={
                "tenant_id": "acme-corp",
                "feature_name": FEATURE_NAME,
                "desired_enabled": True,
                "requested_expiry_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                "reason": "Capture fail test",
            },
        )
        req_id = cr.json()["request_id"]
        app_resp1 = client.post(
            f"/api/v1/requests/{req_id}/approve",
            headers=approver_headers(),
            json={"reason": "Approved capture fail test"},
        )
        assert app_resp1.status_code == 200

        # Inject 503 during snapshot capture
        orig_mgmt = server_cap.mgmt_handler

        def fail_states_read(request: httpx.Request) -> httpx.Response:
            if "/featurestates/" in request.url.path and request.method == "GET":
                return httpx.Response(503, text=f"Failure exposing {MGMT_KEY}")
            return orig_mgmt(request)

        server_cap.mgmt_handler = fail_states_read  # type: ignore[method-assign]
        apply_resp = client.post(
            f"/api/v1/requests/{req_id}/apply",
            headers=operator_headers(),
            json={},
        )
        assert apply_resp.status_code == 502

        audit_list = client.get(f"/api/v1/audit?request_id={req_id}", headers=operator_headers())
        assert audit_list.status_code == 200
        cap_events = audit_list.json()
        assert any(
            e["event_type"] == "SNAPSHOT_CAPTURE_FAILED" and e["outcome"] == "FAILURE"
            for e in cap_events
        )
        assert MGMT_KEY not in json.dumps(cap_events)

    # 2. ROLLOUT_VERIFICATION_FAILED when Flags API reports mismatch after publish
    db_ver = tmp_path / "verify_fail.db"
    server_ver = Stage4MockFlagsmithServer()
    settings_ver = _worker_settings(db_ver)
    app_ver = create_app(settings_ver, client_factory=_client_factory(server_ver), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)

    with TestClient(app_ver) as client:
        cr = client.post(
            "/api/v1/requests",
            headers=requester_headers(),
            json={
                "tenant_id": "acme-corp",
                "feature_name": FEATURE_NAME,
                "desired_enabled": True,
                "requested_expiry_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                "reason": "Verification fail test",
            },
        )
        req_id2 = cr.json()["request_id"]
        app_resp2 = client.post(
            f"/api/v1/requests/{req_id2}/approve",
            headers=approver_headers(),
            json={"reason": "Approved verification fail test"},
        )
        assert app_resp2.status_code == 200
        server_ver.forced_identity_results["acme-corp"] = False
        apply_ver = client.post(
            f"/api/v1/requests/{req_id2}/apply",
            headers=operator_headers(),
            json={},
        )
        assert apply_ver.status_code == 502
        audit_ver = client.get(f"/api/v1/audit?request_id={req_id2}", headers=operator_headers()).json()
        assert any(
            e["event_type"] == "ROLLOUT_VERIFICATION_FAILED" and e["outcome"] == "FAILURE"
            for e in audit_ver
        )

    # 3. External Flagsmith modification during expiry rollback -> GET /api/v1/audit/{rollout_id} shows conflict=True
    db_ext = tmp_path / "ext_conflict.db"
    server_ext = Stage4MockFlagsmithServer()
    settings_ext = _worker_settings(db_ext)
    store_ext = SnapshotStore(db_ext)
    _seed_active_rollout(
        store_ext,
        settings_ext,
        server_ext,
        rollout_id="cp-ext-conflict",
        request_id="req-ext-conflict",
        expiry_dt=datetime.now(timezone.utc) - timedelta(seconds=10),
    )

    # Externally modify live Flagsmith version before worker runs
    ext_uuid = str(uuid.uuid4())
    for v in server_ext.versions.values():
        v["is_live"] = False
    server_ext.versions[ext_uuid] = {
        "uuid": ext_uuid,
        "published": True,
        "is_live": True,
        "live_from": utc_now_iso(),
        "feature_states": copy.deepcopy(server_ext.versions[server_ext.live_version_uuid]["feature_states"]),
    }
    server_ext.live_version_uuid = ext_uuid

    app_ext = create_app(settings_ext, client_factory=_client_factory(server_ext), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    with TestClient(app_ext) as client:
        run_res = client.post(
            "/api/v1/worker/run-once",
            headers=operator_headers(
                "ops-ext-sub", system_worker=True, system_worker_status=True
            ),
            json={},
        )
        assert run_res.status_code == 200
        assert run_res.json()["results"][0]["outcome"] == "conflict_manual_intervention"

        audit_ext = client.get("/api/v1/audit/cp-ext-conflict", headers=operator_headers("ops-ext-sub"))
        assert audit_ext.status_code == 200
        conflict_events = [
            e for e in audit_ext.json() if e["event_type"] == "EXPIRY_ROLLBACK_FAILED"
        ]
        assert len(conflict_events) == 1
        assert conflict_events[0]["details"]["conflict"] is True
        assert conflict_events[0]["details"]["manual_intervention_required"] is True
        assert conflict_events[0]["details"]["triggered_by"] == f"{DEFAULT_OIDC_ISSUER}|ops-ext-sub"


# ---------------------------------------------------------------------------
# 7F. Expired Worker Lease Takeover
# ---------------------------------------------------------------------------


def test_expired_lease_worker_recovery_takeover(tmp_path: Path) -> None:
    db_path = tmp_path / "lease_takeover.db"
    server = Stage4MockFlagsmithServer()
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path)

    t0 = datetime.now(timezone.utc) - timedelta(minutes=2)
    _seed_active_rollout(
        store,
        settings,
        server,
        rollout_id="cp-lease-1",
        request_id="req-lease-1",
        expiry_dt=t0 - timedelta(seconds=10),
    )

    # Worker A acquires lease at t0 then "crashes" (never releases)
    assert store.try_claim_worker_rollout("cp-lease-1", owner_id="worker-a", lease_seconds=60, now=t0)

    worker_b = ExpiryWorker(
        settings,
        store,
        client_factory=_client_factory(server),
        owner_id="worker-b",
    )

    # Before lease TTL expires (t0 + 30s): Worker B MUST NOT steal active lease
    res_early = worker_b.run_once(now=t0 + timedelta(seconds=30))
    assert res_early["processed_count"] == 0
    assert store.get_snapshot("cp-lease-1").status == "ACTIVE"

    # After lease TTL expires (t0 + 61s): Worker B takes over and restores safely
    res_takeover = worker_b.run_once(now=t0 + timedelta(seconds=61))
    assert res_takeover["succeeded_count"] == 1
    assert res_takeover["results"][0]["outcome"] == "rolled_back"

    snap = store.get_snapshot("cp-lease-1")
    assert snap is not None and snap.status == "ROLLED_BACK"
    ws = store.get_worker_rollout_state("cp-lease-1")
    assert ws is not None
    assert ws.processing_owner is None
    assert ws.lease_expires_at is None

    events = store.list_audit_events_for_rollout("cp-lease-1")
    succeeded = [e for e in events if e.event_type == "EXPIRY_ROLLBACK_SUCCEEDED"]
    assert len(succeeded) == 1
    assert succeeded[0].actor_id == "service:changepilot-expiry-worker"
    assert succeeded[0].actor_type == "service"
    assert succeeded[0].details["worker_instance_id"] == "worker-b"


# ---------------------------------------------------------------------------
# 7G. Concurrency & Trigger Idempotency
# ---------------------------------------------------------------------------


def test_concurrent_http_worker_run_once_and_repeat_idempotency(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_http.db"
    server = Stage4MockFlagsmithServer()
    slow_entered = threading.Event()
    slow_release = threading.Event()
    orig_mgmt = server.mgmt_handler

    def synchronized_mgmt(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and "/versions/" in request.url.path:
            body = json.loads(request.content.decode("utf-8")) if request.content else {}
            if body.get("segment_ids_to_delete_overrides"):
                slow_entered.set()
                slow_release.wait(timeout=5.0)
        return orig_mgmt(request)

    server.mgmt_handler = synchronized_mgmt  # type: ignore[method-assign]
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path)
    _seed_active_rollout(
        store,
        settings,
        server,
        rollout_id="cp-conc-http",
        request_id="req-conc-http",
        expiry_dt=datetime.now(timezone.utc) - timedelta(seconds=10),
    )

    app = create_app(settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)
    with TestClient(app) as client:

        def invoke_run_once(actor: str) -> httpx.Response:
            return client.post(
                "/api/v1/worker/run-once",
                headers=operator_headers(actor, system_worker=True),
                json={},
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(invoke_run_once, "operator-1")
            assert slow_entered.wait(timeout=3.0)
            f2 = pool.submit(invoke_run_once, "operator-2")
            time.sleep(0.05)
            slow_release.set()
            resp1 = f1.result(timeout=5.0)
            resp2 = f2.result(timeout=5.0)

        assert resp1.status_code == 200
        assert resp2.status_code == 200
        bodies = [resp1.json(), resp2.json()]
        assert sum(b["succeeded_count"] for b in bodies) == 1
        assert sum(b["processed_count"] for b in bodies) == 1
        assert all(b["db_error_count"] == 0 for b in bodies)

        events_before = client.get("/api/v1/audit/cp-conc-http", headers=operator_headers()).json()

        # Sequential 3rd call must be a clean no-op with zero new audit events
        resp3 = invoke_run_once("operator-3")
        assert resp3.status_code == 200
        assert resp3.json()["processed_count"] == 0
        assert resp3.json()["succeeded_count"] == 0

        events_after = client.get("/api/v1/audit/cp-conc-http", headers=operator_headers()).json()
        assert len(events_after) == len(events_before)
        assert sum(1 for e in events_after if e["event_type"] == "EXPIRY_ROLLBACK_SUCCEEDED") == 1


# ---------------------------------------------------------------------------
# 7H. Secret Protection Across Error Responses & Store
# ---------------------------------------------------------------------------


def test_secret_masking_env_api_key_500_worker_and_store_guard(tmp_path: Path) -> None:
    # 1. Store rejects "flagsmith_environment_api_key" credential key
    store = SnapshotStore(tmp_path / "secret_guard.db")
    with pytest.raises(ValueError, match="flagsmith_environment_api_key"):
        store.record_audit_event(
            event_type="TEST_SECRET_GUARD",
            outcome="INFO",
            details={"flagsmith_environment_api_key": ENV_API_KEY},
        )

    # 2. Standalone ExpiryWorker registers secrets automatically onto plain SnapshotStore(db_path)
    db_worker = tmp_path / "worker_secret_mask.db"
    server = Stage4MockFlagsmithServer()
    settings = _worker_settings(db_worker)
    plain_store = SnapshotStore(db_worker)
    _seed_active_rollout(
        plain_store,
        settings,
        server,
        rollout_id="cp-secret-worker",
        request_id="req-secret-worker",
        expiry_dt=datetime.now(timezone.utc) - timedelta(seconds=10),
    )

    orig_mgmt = server.mgmt_handler

    def env_key_error_mgmt(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/api/v1/environments/{ENV_API_KEY}/" and request.method == "GET":
            return httpx.Response(500, text=f"Upstream leak {ENV_API_KEY} {MGMT_KEY} {SERVER_ENV_KEY}")
        return orig_mgmt(request)

    server.mgmt_handler = env_key_error_mgmt  # type: ignore[method-assign]
    app = create_app(settings, client_factory=_client_factory(server), start_worker=False, jwks_transport=SHARED_MOCK_OIDC.jwks_transport)

    with TestClient(app, raise_server_exceptions=False) as client:
        # Health exposing ENV_API_KEY
        server.health_fail = True
        orig_health = server.mgmt_handler

        def health_leak(request: httpx.Request) -> httpx.Response:
            if request.url.path == f"/api/v1/projects/{PROJECT_ID}/":
                return httpx.Response(503, text=f"Leaked {ENV_API_KEY} and {MGMT_KEY}")
            return orig_health(request)

        server.mgmt_handler = health_leak  # type: ignore[method-assign]
        h_resp = client.get("/api/v1/health")
        assert h_resp.status_code == 200
        assert h_resp.json() == {"status": "ok"}

        ready_resp = client.get("/api/v1/health/ready", headers=operator_headers())
        assert ready_resp.status_code == 200
        h_text = ready_resp.text
        for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
            assert secret not in h_text

        # Restore env_key_error_mgmt for worker run-once error masking
        server.mgmt_handler = env_key_error_mgmt  # type: ignore[method-assign]
        w_resp = client.post(
            "/api/v1/worker/run-once",
            headers=operator_headers(system_worker=True),
            json={},
        )
        assert w_resp.status_code == 200
        s_resp = client.get(
            "/api/v1/worker/status",
            headers=operator_headers(system_worker_status=True),
        )
        assert s_resp.status_code == 200
        for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
            assert secret not in w_resp.text
            assert secret not in s_resp.text

        # Unhandled 500 handler must mask all secrets (including ENV_API_KEY & OPERATOR_TOKEN)
        @app.get("/api/v1/_test-unhandled-500")
        def _boom() -> None:
            raise RuntimeError(
                f"Boom exposing {MGMT_KEY} {SERVER_ENV_KEY} {OPERATOR_TOKEN} {ENV_API_KEY}"
            )

        boom_resp = client.get("/api/v1/_test-unhandled-500")
        assert boom_resp.status_code == 500
        assert boom_resp.json()["error"]["code"] == "INTERNAL_ERROR"
        for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
            assert secret not in boom_resp.text

    # Confirm persisted DB audit rows contain zero leaked secrets
    db_dump = json.dumps([e.details for e in plain_store.list_audit_events_for_rollout("cp-secret-worker")])
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
        assert secret not in db_dump
