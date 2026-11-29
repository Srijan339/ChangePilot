"""Stage 6D tests: consistent API operator attribution, safe exception logging without
traceback secret leaks, exact injected-clock backoff & failure/reconciliation timestamp
equality, post-migration valid inserts, and standalone SnapshotStore credential guards.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.flagsmith_client import FlagsmithAPIError, FlagsmithClient
from app.main import create_app
from app.rollout import RolloutService
from app.store import SnapshotStore
from app.worker.expiry_worker import ExpiryWorker
from app.worker.recovery import StartupRecoveryService
from tests.test_stage2_targeting_and_rollback import (
    ENV_API_KEY,
    ENV_ID,
    FEATURE_ID,
    MGMT_KEY,
    OPERATOR_TOKEN,
    PROJECT_ID,
    SERVER_ENV_KEY,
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
from tests.test_stage6b_audit_integrity import _seed_legacy_snapshot_only_expired


# ---------------------------------------------------------------------------
# 1. Consistent API Operator Attribution Across All Authenticated Endpoints
# ---------------------------------------------------------------------------


def test_api_operator_attribution_across_all_operation_families(tmp_path: Path) -> None:
    db_path = tmp_path / "full_attribution.db"
    server = Stage4MockFlagsmithServer()
    settings = _worker_settings(db_path)
    app = create_app(
        settings,
        client_factory=_client_factory(server),
        start_worker=False,
        jwks_transport=SHARED_MOCK_OIDC.jwks_transport,
    )

    future_expiry = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    with TestClient(app) as client:
        # 1a. Reject flow: create -> preview -> reject with distinct verified OIDC identities
        c_rej = client.post(
            "/api/v1/requests",
            headers=requester_headers("alice-req", tenant_id="reject-tenant"),
            json={
                "tenant_id": "reject-tenant",
                "feature_name": FEATURE_NAME,
                "desired_enabled": True,
                "requested_expiry_at": future_expiry,
                "reason": "Rejection attribution test",
            },
        )
        assert c_rej.status_code == 201
        rej_id = c_rej.json()["request_id"]

        p_rej = client.post(
            f"/api/v1/requests/{rej_id}/preview",
            headers=requester_headers("alice-req", tenant_id="reject-tenant"),
        )
        assert p_rej.status_code == 200

        r_rej = client.post(
            f"/api/v1/requests/{rej_id}/reject",
            headers=approver_headers("bob-rejector", tenant_id="reject-tenant"),
            json={"reason": "Not ready yet"},
        )
        assert r_rej.status_code == 200

        rej_events = client.get(f"/api/v1/audit?request_id={rej_id}", headers=operator_headers(tenant_id="reject-tenant")).json()
        by_type_rej = {e["event_type"]: e for e in rej_events}
        assert by_type_rej["REQUEST_CREATED"]["details"]["auth_method"] == "oidc_jwt"
        assert by_type_rej["REQUEST_CREATED"]["details"]["actor_identity_verified"] is True
        assert by_type_rej["REQUEST_CREATED"]["actor_id"] == f"{DEFAULT_OIDC_ISSUER}|alice-req"
        assert by_type_rej["REQUEST_CREATED"]["identity_verified"] is True

        # Preview derives server-side actor identity without ever trusting body actor_id
        assert by_type_rej["REQUEST_PREVIEWED"]["actor_id"] == f"{DEFAULT_OIDC_ISSUER}|alice-req"
        assert by_type_rej["REQUEST_PREVIEWED"]["details"]["triggered_by"] == f"{DEFAULT_OIDC_ISSUER}|alice-req"
        assert by_type_rej["REQUEST_PREVIEWED"]["details"]["auth_method"] == "oidc_jwt"
        assert by_type_rej["REQUEST_PREVIEWED"]["details"]["actor_identity_verified"] is True

        assert by_type_rej["REQUEST_REJECTED"]["details"]["auth_method"] == "oidc_jwt"
        assert by_type_rej["REQUEST_REJECTED"]["details"]["actor_identity_verified"] is True
        assert by_type_rej["REQUEST_REJECTED"]["actor_id"] == f"{DEFAULT_OIDC_ISSUER}|bob-rejector"

        # 1b. Apply + verify + manual rollback flow
        c_ok = client.post(
            "/api/v1/requests",
            headers=requester_headers("alice-req", tenant_id="acme-corp"),
            json={
                "tenant_id": "acme-corp",
                "feature_name": FEATURE_NAME,
                "desired_enabled": True,
                "requested_expiry_at": future_expiry,
                "reason": "Full apply and rollback attribution test",
            },
        )
        assert c_ok.status_code == 201
        req_id = c_ok.json()["request_id"]

        assert (
            client.post(
                f"/api/v1/requests/{req_id}/preview",
                headers=operator_headers("preview-op", tenant_id="acme-corp"),
                json={},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/v1/requests/{req_id}/approve",
                headers=approver_headers("bob-approver", tenant_id="acme-corp"),
                json={"reason": "Approved for attribution"},
            ).status_code
            == 200
        )
        ap_resp = client.post(
            f"/api/v1/requests/{req_id}/apply",
            headers=operator_headers("charlie-deployer", tenant_id="acme-corp"),
            json={"control_tenant_id": "northstar-ai"},
        )
        assert ap_resp.status_code == 200
        rollout_id = ap_resp.json()["rollout"]["rollout_id"]

        ver_resp = client.post(
            f"/api/v1/rollouts/{rollout_id}/verify",
            headers=operator_headers("charlie-verifier", tenant_id="acme-corp"),
        )
        assert ver_resp.status_code == 200

        rb_resp = client.post(
            f"/api/v1/rollouts/{rollout_id}/rollback",
            headers=operator_headers("dana-oncall", tenant_id="acme-corp"),
            json={
                "reason": "Manual attribution verification",
                "confirm_rollback": True,
            },
        )
        assert rb_resp.status_code == 200

        all_events = client.get(f"/api/v1/audit/{rollout_id}", headers=operator_headers(tenant_id="acme-corp")).json()
        expected_types = {
            "REQUEST_CREATED",
            "REQUEST_PREVIEWED",
            "REQUEST_APPROVED",
            "SNAPSHOT_CAPTURED",
            "ROLLOUT_APPLY_ATTEMPTED",
            "ROLLOUT_APPLIED",
            "ROLLOUT_VERIFIED",
            "ROLLBACK_ATTEMPTED",
            "ROLLBACK_SUCCEEDED",
            "RESTORATION_VERIFIED",
        }
        observed_types = {e["event_type"] for e in all_events}
        assert expected_types.issubset(observed_types)

        for evt in all_events:
            assert evt["details"]["auth_method"] == "oidc_jwt"
            assert evt["details"]["actor_identity_verified"] is True
            assert evt["details"]["trigger_source"] == "manual_api"
            assert evt["actor_type"] == "human"
            assert evt["identity_verified"] is True

        verify_events = [e for e in all_events if e["event_type"] == "ROLLOUT_VERIFIED"]
        assert any(
            e["actor_id"] == f"{DEFAULT_OIDC_ISSUER}|charlie-verifier"
            and e["details"]["triggered_by"] == f"{DEFAULT_OIDC_ISSUER}|charlie-verifier"
            for e in verify_events
        )

        # Ensure zero raw secrets/tokens appear anywhere in audit JSON
        serialized = json.dumps(all_events)
        for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
            assert secret not in serialized

    # 1c. Scheduled worker cycle is attributed strictly to service identity, never a human user
    store: SnapshotStore = app.state.store
    _seed_active_rollout(
        store,
        settings,
        server,
        rollout_id="cp-sched-only",
        request_id="req-sched-only",
        expiry_dt=datetime.now(timezone.utc) - timedelta(seconds=10),
    )
    sched_summary = app.state.scheduler.run_once(trigger_source="expiry_worker")
    assert sched_summary["succeeded_count"] == 1
    assert sched_summary["triggered_by"] is None
    assert sched_summary["auth_method"] == "service"
    assert sched_summary["trigger_source"] == "expiry_worker"

    sched_events = [
        e
        for e in store.list_audit_events_for_rollout("cp-sched-only")
        if e.event_type.startswith("EXPIRY_") or e.event_type == "RESTORATION_VERIFIED"
    ]
    for evt in sched_events:
        assert evt.actor_id == "service:changepilot-expiry-worker"
        assert evt.actor_type == "service"
        assert evt.identity_verified is False
        assert evt.authentication_method == "service"
        assert evt.details["worker_instance_id"] == sched_summary["owner_id"]
        assert evt.details["trigger_source"] == "expiry_worker"
        assert evt.details["triggered_by"] is None
        assert evt.details["auth_method"] == "service"


# ---------------------------------------------------------------------------
# 2. Safe Exception Logging (HTTP 500 & Workers) Without Traceback Secret Leaks
# ---------------------------------------------------------------------------


def test_exception_logging_and_http_500_mask_all_secrets_without_tracebacks(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    db_path = tmp_path / "safe_logs.db"
    server = Stage4MockFlagsmithServer()
    settings = _worker_settings(db_path)
    app = create_app(
        settings,
        client_factory=_client_factory(server),
        start_worker=False,
        jwks_transport=SHARED_MOCK_OIDC.jwks_transport,
    )

    sensitive_msg = (
        f"Leak {ENV_API_KEY} {MGMT_KEY} {OPERATOR_TOKEN} {SERVER_ENV_KEY} "
        "flagsmith_environment_api_key"
    )

    @app.get("/api/v1/_test-sensitive-500")
    def _sensitive_boom() -> None:
        raise RuntimeError(sensitive_msg)

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.get("/api/v1/_test-sensitive-500")
        assert resp.status_code == 500
        assert resp.json()["error"]["code"] == "INTERNAL_ERROR"
        for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
            assert secret not in resp.text

    # Confirm error was logged diagnostically (class name preserved) with zero secrets or raw traceback
    api_logs = [r for r in caplog.records if r.name == "app.main"]
    assert any("RuntimeError" in r.getMessage() for r in api_logs)
    for rec in api_logs:
        assert rec.exc_info is None
        for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
            assert secret not in rec.getMessage()

    # Worker discovery SQLite failure containing raw secrets
    caplog.clear()
    store = SnapshotStore(tmp_path / "worker_log_mask.db", secrets=(MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY))
    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server), owner_id="worker-log-test")

    def boom_due(*, now: datetime | None = None) -> list[Any]:
        raise sqlite3.OperationalError(sensitive_msg)

    store.list_due_expired_rollouts = boom_due  # type: ignore[method-assign]
    summary = worker.run_once()
    assert summary["db_error_count"] == 1
    assert "OperationalError" in (summary["error"] or "")
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
        assert secret not in (summary["error"] or "")

    # Recovery discovery SQLite failure containing raw secrets
    recovery = StartupRecoveryService(settings, store, client_factory=_client_factory(server))

    def boom_abandoned(*, now: datetime | None = None) -> list[Any]:
        raise sqlite3.OperationalError(sensitive_msg)

    store.list_abandoned_rollouts = boom_abandoned  # type: ignore[method-assign]
    rec_items = recovery.reconcile_abandoned_operations()
    assert rec_items[0]["outcome"] == "db_error"
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
        assert secret not in rec_items[0]["error"]

    # RolloutService persistence failure containing raw secrets
    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(server.mgmt_handler),
        flags_transport=httpx.MockTransport(server.flags_handler),
    ) as fclient:
        rsvc = RolloutService(fclient, store)

        def boom_update(*args: Any, **kwargs: Any) -> Any:
            raise sqlite3.OperationalError(sensitive_msg)

        store.update_rollout_state = boom_update  # type: ignore[method-assign]
        rsvc._safe_mark_apply_outcome(
            "cp-fake",
            status="FAILED",
            applied_version_uuid=None,
            target_segment_id=None,
            segment_ownership=None,
            last_error="err",
        )

    # ExpiryScheduler unhandled cycle error logging
    from app.worker.scheduler import ExpiryScheduler

    scheduler = ExpiryScheduler(settings, store, client_factory=_client_factory(server), worker=worker)

    def boom_worker(**kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(sensitive_msg)

    worker.run_once = boom_worker  # type: ignore[method-assign]
    scheduler._stop_event.set()
    # Exercise exception catch inside _poll_loop cleanly via one loop iteration
    scheduler._stop_event.clear()
    orig_wait = scheduler._stop_event.wait

    def stop_after_one(timeout: float | None = None) -> bool:
        scheduler._stop_event.set()
        return True

    scheduler._stop_event.wait = stop_after_one  # type: ignore[method-assign]
    scheduler._poll_loop()

    assert len(caplog.records) >= 4
    for rec in caplog.records:
        assert rec.exc_info is None
        msg = rec.getMessage()
        for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
            assert secret not in msg
    assert any("OperationalError" in r.getMessage() for r in caplog.records)
    assert any("Unhandled error in expiry worker cycle: RuntimeError:" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------------------
# 3. Injected-Clock Exact Backoff & Failure / Reconciliation Timestamp Equality
# ---------------------------------------------------------------------------


def test_injected_clock_backoff_exact_boundary_and_failure_reconciliation_timestamps(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "exact_backoff.db"
    server = Stage4MockFlagsmithServer()
    server.fail_on_rollback_once = True
    settings = _worker_settings(db_path, max_retries=3, retry_base_seconds=10.0)
    store = SnapshotStore(db_path)

    t0 = datetime(2031, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store,
        settings,
        server,
        rollout_id="cp-exact-backoff",
        request_id="req-exact-backoff",
        expiry_dt=t0 - timedelta(seconds=30),
    )

    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server), owner_id="worker-backoff")

    # Attempt 1 fails at injected clock t0 -> next_retry_at MUST be exactly t0 + 10s (zero drift)
    res1 = worker.run_once(now=t0)
    assert res1["failed_count"] == 1
    ws = store.get_worker_rollout_state("cp-exact-backoff")
    assert ws is not None
    expected_next_retry = (t0 + timedelta(seconds=10)).isoformat()
    assert ws.next_retry_at == expected_next_retry
    assert ws.last_attempt_at == t0.isoformat()

    events_after_fail = [
        e
        for e in store.list_audit_events_for_rollout("cp-exact-backoff")
        if e.event_type in ("EXPIRY_DETECTED", "EXPIRY_ROLLBACK_STARTED", "EXPIRY_ROLLBACK_FAILED")
    ]
    assert [e.event_type for e in events_after_fail] == [
        "EXPIRY_DETECTED",
        "EXPIRY_ROLLBACK_STARTED",
        "EXPIRY_ROLLBACK_FAILED",
    ]
    assert events_after_fail[0].details["detected_at"] == events_after_fail[0].created_at == t0.isoformat()
    assert events_after_fail[1].details["started_at"] == events_after_fail[1].created_at == t0.isoformat()
    assert events_after_fail[2].details["timestamp"] == events_after_fail[2].created_at == t0.isoformat()

    # 1 microsecond before backoff deadline -> must NOT retry
    res_too_early = worker.run_once(now=t0 + timedelta(seconds=10) - timedelta(microseconds=1))
    assert res_too_early["processed_count"] == 0

    # Exact backoff boundary t0 + 10s -> executes and succeeds
    t_exact = t0 + timedelta(seconds=10)
    res_exact = worker.run_once(now=t_exact)
    assert res_exact["succeeded_count"] == 1
    succ = [
        e for e in store.list_audit_events_for_rollout("cp-exact-backoff") if e.event_type == "EXPIRY_ROLLBACK_SUCCEEDED"
    ][0]
    assert succ.details["completed_at"] == succ.created_at == t_exact.isoformat()

    # Reconciliation failure and success timestamps match audit_events.created_at under injected clock
    db_rec = tmp_path / "rec_timestamps.db"
    server_rec = Stage4MockFlagsmithServer()
    settings_rec = _worker_settings(db_rec, retry_base_seconds=15.0)
    store_rec = SnapshotStore(db_rec)
    t_rec = datetime(2031, 2, 1, 8, 0, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store_rec,
        settings_rec,
        server_rec,
        rollout_id="cp-rec-ts",
        request_id="req-rec-ts",
        expiry_dt=t_rec - timedelta(seconds=20),
    )
    store_rec.acquire_rollback_lock("cp-rec-ts")

    # Failure reconciliation under Flagsmith outage
    orig_mgmt = server_rec.mgmt_handler

    def outage(request: httpx.Request) -> httpx.Response:
        if "/versions/" in request.url.path:
            raise httpx.ReadTimeout(f"Timeout {MGMT_KEY}", request=request)
        return orig_mgmt(request)

    server_rec.mgmt_handler = outage  # type: ignore[method-assign]
    rec_svc = StartupRecoveryService(settings_rec, store_rec, client_factory=_client_factory(server_rec))
    out1 = rec_svc.reconcile_abandoned_operations(now=t_rec)
    assert out1[0]["outcome"] == "reconciliation_retry_scheduled"

    rec_fail_evt = [
        e
        for e in store_rec.list_audit_events_for_rollout("cp-rec-ts")
        if e.event_type == "EXPIRY_RECONCILIATION_COMPLETED"
    ][-1]
    assert rec_fail_evt.details["timestamp"] == rec_fail_evt.created_at == t_rec.isoformat()
    assert rec_fail_evt.details["next_retry_at"] == (t_rec + timedelta(seconds=15)).isoformat()

    # Recovery sees Flagsmith unchanged on applied version -> reconciled_ready_for_retry
    server_rec.mgmt_handler = orig_mgmt  # type: ignore[method-assign]
    t_rec_retry = t_rec + timedelta(seconds=15)
    out2 = rec_svc.reconcile_abandoned_operations(now=t_rec_retry)
    assert out2[0]["outcome"] == "reconciled_ready_for_retry"
    rec_retry_evt = [
        e
        for e in store_rec.list_audit_events_for_rollout("cp-rec-ts")
        if e.event_type == "EXPIRY_RECONCILIATION_COMPLETED" and e.outcome == "INFO"
    ][0]
    assert rec_retry_evt.details["timestamp"] == rec_retry_evt.created_at == t_rec_retry.isoformat()

    # Now simulate Flagsmith already committed rollback before worker crash -> reconciled_rolled_back
    db_rec_ok = tmp_path / "rec_ok_ts.db"
    server_rec_ok = Stage4MockFlagsmithServer()
    server_rec_ok.timeout_after_commit_on_rollback = True
    settings_rec_ok = _worker_settings(db_rec_ok, retry_base_seconds=10.0)
    store_rec_ok = SnapshotStore(db_rec_ok)
    _seed_active_rollout(
        store_rec_ok,
        settings_rec_ok,
        server_rec_ok,
        rollout_id="cp-rec-ok-ts",
        request_id="req-rec-ok-ts",
        expiry_dt=t_rec - timedelta(seconds=20),
    )
    # Publish rollback on Flagsmith while crashing before client sees response
    worker_ok = ExpiryWorker(settings_rec_ok, store_rec_ok, client_factory=_client_factory(server_rec_ok))
    out_uncertain = worker_ok.run_once(now=t_rec)
    assert out_uncertain["uncertain_count"] == 1

    # Reconciliation at exact backoff t_rec + 10s detects live baseline restored -> SUCCESS completed_at == created_at
    t_rec_done = t_rec + timedelta(seconds=10)
    out_done = worker_ok.run_once(now=t_rec_done)
    assert out_done["reconciled"][0]["outcome"] == "reconciled_rolled_back"
    rec_ok_evt = [
        e
        for e in store_rec_ok.list_audit_events_for_rollout("cp-rec-ok-ts")
        if e.event_type == "EXPIRY_RECONCILIATION_COMPLETED" and e.outcome == "SUCCESS"
    ][0]
    assert rec_ok_evt.details["completed_at"] == rec_ok_evt.created_at == t_rec_done.isoformat()


# ---------------------------------------------------------------------------
# 4. Legacy DB Migration Trigger Init + Post-Migration Inserts + Store Guard
# ---------------------------------------------------------------------------


def test_legacy_migration_allows_valid_inserts_and_standalone_store_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    legacy_db = tmp_path / "legacy_insert.db"
    _seed_legacy_snapshot_only_expired(legacy_db, rollout_id="cp-leg-ins")

    # Initialize triggers idempotently on existing DB
    store = SnapshotStore(legacy_db)
    store = SnapshotStore(legacy_db)

    # Confirm immutability blocks UPDATE/DELETE
    conn = sqlite3.connect(legacy_db)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="Audit events are append-only"):
            conn.execute("UPDATE audit_events SET outcome = 'TAMPERED'")
        with pytest.raises(sqlite3.DatabaseError, match="Approval decisions are immutable"):
            conn.execute("DELETE FROM approval_decisions")
    finally:
        conn.close()

    # Confirm valid INSERTs work cleanly AFTER trigger migration & failed updates
    new_evt = store.record_audit_event(
        event_type="POST_MIGRATION_CHECK",
        outcome="SUCCESS",
        rollout_id="cp-leg-ins",
        actor_id="auditor",
        details={"note": "post-migration insert succeeds"},
    )
    assert new_evt.event_type == "POST_MIGRATION_CHECK"

    future_expiry = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    new_req = store.create_change_request(
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        feature_name=FEATURE_NAME,
        tenant_id="post-mig-tenant",
        desired_enabled=True,
        requested_expiry_at=future_expiry,
        reason="Post migration approval test",
        requester_id="req-post",
    )
    _, new_dec = store.record_approval_decision(
        new_req.request_id,
        decision="APPROVED",
        approver_id="app-post",
        reason="Approved post migration",
    )
    assert new_dec.decision == "APPROVED"

    # Standalone SnapshotStore inherits secret masking from environment vars and rejects Api-Key strings
    fake_env_key = "fake-standalone-env-api-key-999"
    fake_mgmt = "fake-standalone-mgmt-key-888"
    monkeypatch.setenv("FLAGSMITH_ENVIRONMENT_API_KEY", fake_env_key)
    monkeypatch.setenv("FLAGSMITH_MANAGEMENT_API_KEY", fake_mgmt)
    standalone_store = SnapshotStore(tmp_path / "standalone_env.db")
    masked_evt = standalone_store.record_audit_event(
        event_type="STANDALONE_GUARD",
        outcome="INFO",
        details={"error": f"Failed using {fake_env_key} and {fake_mgmt}"},
    )
    assert fake_env_key not in masked_evt.details["error"]
    assert fake_mgmt not in masked_evt.details["error"]

    with pytest.raises(ValueError, match="credential-like string"):
        standalone_store.record_audit_event(
            event_type="STANDALONE_API_KEY_REJECT",
            outcome="INFO",
            details={"header": "Failed with Api-Key raw_secret_value"},
        )
