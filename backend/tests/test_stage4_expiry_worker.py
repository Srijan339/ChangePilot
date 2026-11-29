"""Stage 4 tests: durable automatic expiry worker, scheduler, recovery, and worker API."""

from __future__ import annotations

import copy
import json
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import load_settings
from app.flagsmith_client import FlagsmithClient
from app.main import create_app
from app.rollout import RolloutService
from app.services.request_service import resolve_control_tenant
from app.snapshot import SnapshotService
from app.store import RolloutStateError, SnapshotRecord, SnapshotStore
from app.worker.expiry_worker import ExpiryWorker
from app.worker.recovery import StartupRecoveryService
from app.worker.scheduler import ExpiryScheduler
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
from tests.test_stage3_fastapi_backend import (
    FEATURE_NAME,
    FullMockFlagsmithServer,
    _auth_headers,
)
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_AUDIENCE,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_JWKS_URL,
    SHARED_MOCK_OIDC,
    operator_headers,
)


class Stage4MockFlagsmithServer(FullMockFlagsmithServer):
    """Extends FullMockFlagsmithServer with publish-timeout and outage simulation."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.timeout_after_commit_on_rollback = False
        self.timeout_before_commit_on_rollback = False
        self.slow_rollback_event: threading.Event | None = None
        self.slow_rollback_entered: threading.Event | None = None

    def mgmt_handler(self, request: httpx.Request) -> httpx.Response:
        if (
            self.timeout_before_commit_on_rollback
            and request.url.path == f"/api/v1/environments/{ENV_API_KEY}/"
            and request.method == "GET"
        ):
            raise httpx.ReadTimeout(
                f"Timed out before Flagsmith write using {MGMT_KEY}",
                request=request,
            )

        versions_path = f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/"
        if request.url.path == versions_path and request.method == "POST":
            body = json.loads(request.content.decode("utf-8")) if request.content else {}
            is_rollback = bool(body.get("segment_ids_to_delete_overrides")) or (
                "rollback" in str(body.get("description", "")).lower()
            )
            if is_rollback:
                if self.slow_rollback_entered is not None:
                    self.slow_rollback_entered.set()
                if self.slow_rollback_event is not None:
                    self.slow_rollback_event.wait(timeout=5.0)
                if self.timeout_after_commit_on_rollback:
                    # Commit on Flagsmith side FIRST, then simulate network drop before client receives 201!
                    super().mgmt_handler(request)
                    self.timeout_after_commit_on_rollback = False
                    raise httpx.ReadTimeout(
                        f"Network dropped after Flagsmith commit using {MGMT_KEY}",
                        request=request,
                    )
        return super().mgmt_handler(request)


def _worker_settings(
    db_path: Path,
    *,
    poll_seconds: int = 1,
    max_retries: int = 3,
    retry_base_seconds: float = 10.0,
    retry_max_seconds: float = 60.0,
    worker_enabled: bool = False,
) -> Any:
    return load_settings(
        environ={
            "FLAGSMITH_MANAGEMENT_API_URL": "https://api.flagsmith.com",
            "FLAGSMITH_FLAGS_API_URL": "https://edge.api.flagsmith.com/api/v1",
            "FLAGSMITH_MANAGEMENT_API_KEY": MGMT_KEY,
            "FLAGSMITH_ENVIRONMENT_KEY": SERVER_ENV_KEY,
            "FLAGSMITH_PROJECT_ID": str(PROJECT_ID),
            "FLAGSMITH_ENVIRONMENT_API_KEY": ENV_API_KEY,
            "FLAGSMITH_ENVIRONMENT_ID": str(ENV_ID),
            "CHANGEPILOT_DB_PATH": str(db_path),
            "CHANGEPILOT_OPERATOR_TOKEN": OPERATOR_TOKEN,
            "CHANGEPILOT_EXPIRY_POLL_SECONDS": str(poll_seconds),
            "CHANGEPILOT_WORKER_ENABLED": "true" if worker_enabled else "false",
            "CHANGEPILOT_WORKER_MAX_RETRIES": str(max_retries),
            "CHANGEPILOT_WORKER_RETRY_BASE_SECONDS": str(retry_base_seconds),
            "CHANGEPILOT_WORKER_RETRY_MAX_SECONDS": str(retry_max_seconds),
            "CHANGEPILOT_WORKER_LEASE_SECONDS": "60",
            "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
            "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
            "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
        }
    )


def _client_factory(server: Stage4MockFlagsmithServer):
    def _make(settings: Any) -> FlagsmithClient:
        return FlagsmithClient(
            settings,
            management_transport=httpx.MockTransport(server.mgmt_handler),
            flags_transport=httpx.MockTransport(server.flags_handler),
        )

    return _make


def _seed_active_rollout(
    store: SnapshotStore,
    settings: Any,
    server: Stage4MockFlagsmithServer,
    *,
    tenant_id: str = "acme-corp",
    rollout_id: str = "cp-rollout-1",
    request_id: str | None = "req-1",
    expiry_dt: datetime,
    expiry_raw_override: str | None = None,
    control_tenant_id: str | None = None,
) -> None:
    expiry_str = expiry_raw_override or expiry_dt.isoformat()
    resolved_control = resolve_control_tenant(tenant_id, control_tenant_id)
    if request_id is not None:
        future_create_expiry = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        store.create_change_request(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            feature_name=FEATURE_NAME,
            tenant_id=tenant_id,
            desired_enabled=True,
            requested_expiry_at=future_create_expiry,
            reason=f"Temporary access for {tenant_id}",
            requester_id="alice@acme.io",
            request_id=request_id,
        )
        store.record_approval_decision(
            request_id,
            decision="APPROVED",
            approver_id="bob@platform.io",
            reason="Approved temporary trial",
        )
        store.link_request_rollout(request_id, rollout_id=rollout_id)

    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(server.mgmt_handler),
        flags_transport=httpx.MockTransport(server.flags_handler),
    ) as client:
        SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id=tenant_id,
            rollout_id=rollout_id,
            requested_expiry_at=expiry_str,
            control_tenant_id=resolved_control,
        )
        RolloutService(client, store).apply_rollout(rollout_id, target_enabled=True)

    if request_id is not None:
        store.update_request_status(request_id, status="APPLIED")


def test_expiry_detection__future_ignored_and_expired_restored_with_control_unchanged(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "expiry_basic.db"
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path, secrets=(MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN))
    server = Stage4MockFlagsmithServer()

    base_now = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    # 1. Future rollout must be ignored!
    future_expiry = base_now + timedelta(hours=3)
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="globex-inc",
        rollout_id="cp-future",
        request_id="req-future",
        expiry_dt=future_expiry,
    )

    # 2. Expired rollout using non-UTC offset (+05:30) that converts cleanly to <= base_now UTC
    ist_tz = timezone(timedelta(hours=5, minutes=30))
    expired_ist = (base_now - timedelta(minutes=5)).astimezone(ist_tz).isoformat()
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-expired-acme",
        request_id="req-expired-acme",
        expiry_dt=base_now - timedelta(minutes=5),
        expiry_raw_override=expired_ist,
    )

    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(server.mgmt_handler),
        flags_transport=httpx.MockTransport(server.flags_handler),
    ) as verify_client:
        assert verify_client.evaluate_flag_for_identity("acme-corp", FEATURE_NAME, {"tenant_id": "acme-corp"}).enabled is True
        assert verify_client.evaluate_flag_for_identity("northstar-ai", FEATURE_NAME, {"tenant_id": "northstar-ai"}).enabled is False

    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))
    summary = worker.run_once(now=base_now)

    assert summary["processed_count"] == 1
    assert summary["succeeded_count"] == 1
    assert summary["results"][0]["rollout_id"] == "cp-expired-acme"
    assert summary["results"][0]["status"] == "ROLLED_BACK"
    assert summary["results"][0]["verified"] is True

    # Future rollout untouched; expired rollout restored cleanly
    assert store.get_snapshot("cp-future").status == "ACTIVE"
    assert store.get_snapshot("cp-expired-acme").status == "ROLLED_BACK"
    assert store.get_change_request("req-expired-acme").status == "ROLLED_BACK"
    assert store.get_change_request("req-future").status == "APPLIED"

    # Independent Flags API verification: acme restored OFF, northstar unaffected OFF, globex still ON
    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(server.mgmt_handler),
        flags_transport=httpx.MockTransport(server.flags_handler),
    ) as verify_client:
        assert verify_client.evaluate_flag_for_identity("acme-corp", FEATURE_NAME, {"tenant_id": "acme-corp"}).enabled is False
        assert verify_client.evaluate_flag_for_identity("northstar-ai", FEATURE_NAME, {"tenant_id": "northstar-ai"}).enabled is False
        assert verify_client.evaluate_flag_for_identity("globex-inc", FEATURE_NAME, {"tenant_id": "globex-inc"}).enabled is True

    # Exact previous Flagsmith state restored (only future globex override remains; acme override removed)
    live_states = server.versions[server.live_version_uuid]["feature_states"]
    assert len(live_states) == 2

    # Second run does NOT re-process already rolled back rollout (zero new writes)
    version_posts_before = sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p)
    second_summary = worker.run_once(now=base_now + timedelta(seconds=10))
    assert second_summary["processed_count"] == 0
    assert sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p) == version_posts_before

    # Audit events include timestamp, rollout_id, request_id, tenant_id
    events = store.list_audit_events_for_rollout("cp-expired-acme")
    evt_types = [e.event_type for e in events]
    for expected in (
        "EXPIRY_DETECTED",
        "EXPIRY_ROLLBACK_STARTED",
        "EXPIRY_ROLLBACK_SUCCEEDED",
        "RESTORATION_VERIFIED",
    ):
        assert expected in evt_types
        matching = next(e for e in events if e.event_type == expected)
        assert matching.rollout_id == "cp-expired-acme"
        assert matching.request_id == "req-expired-acme"
        assert matching.tenant_id == "acme-corp"
        assert matching.created_at


def test_expiry_restoration__preserves_exact_previous_segment_override_when_present(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "restore_prev_override.db"
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path)

    prior_segment = {
        "id": 450,
        "uuid": "seg-450",
        "name": "changepilot-tenant-acme-corp",
        "rules": [
            {
                "type": "ALL",
                "rules": [
                    {
                        "type": "ANY",
                        "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}],
                    }
                ],
            }
        ],
    }
    prior_override = {
        "id": 9450,
        "uuid": "ov-450",
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": {"id": 8450, "segment": 450, "priority": 2},
        "enabled": False,
        "feature_state_value": {
            "type": "unicode",
            "string_value": "legacy-disabled-value",
            "integer_value": None,
            "boolean_value": None,
        },
        "multivariate_feature_state_values": [],
    }
    server = Stage4MockFlagsmithServer(
        initial_states=[_default_state(False), prior_override],
        initial_segments=[prior_segment],
    )

    now_dt = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-restore-existing",
        request_id="req-restore-existing",
        expiry_dt=now_dt - timedelta(minutes=1),
    )

    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))
    result = worker.run_once(now=now_dt)
    assert result["succeeded_count"] == 1

    live_states = server.versions[server.live_version_uuid]["feature_states"]
    restored_ov = next(
        fs for fs in live_states if fs["feature_segment"] and fs["feature_segment"]["segment"] == 450
    )
    assert restored_ov["enabled"] is False
    assert restored_ov["feature_segment"]["priority"] == 2
    assert restored_ov["feature_state_value"]["string_value"] == "legacy-disabled-value"


def test_concurrent_workers__cannot_double_process_same_expired_rollout(tmp_path: Path) -> None:
    db_path = tmp_path / "concurrent_workers.db"
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path)
    server = Stage4MockFlagsmithServer()

    now_dt = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-concurrent-exp",
        request_id="req-concurrent-exp",
        expiry_dt=now_dt - timedelta(minutes=1),
    )

    posts_before = sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p)

    def _run_worker(idx: int) -> dict[str, Any]:
        worker_store = SnapshotStore(db_path)
        w = ExpiryWorker(
            settings,
            worker_store,
            client_factory=_client_factory(server),
            owner_id=f"worker-{idx}",
        )
        return w.run_once(now=now_dt)

    with ThreadPoolExecutor(max_workers=4) as pool:
        summaries = list(pool.map(_run_worker, range(4)))

    total_succeeded = sum(s["succeeded_count"] for s in summaries)
    assert total_succeeded == 1
    assert sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p) == posts_before + 1
    assert store.get_snapshot("cp-concurrent-exp").status == "ROLLED_BACK"


def test_timeout_and_retry_with_backoff_then_max_retries_manual_intervention(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "retry_backoff.db"
    settings = _worker_settings(
        db_path,
        max_retries=3,
        retry_base_seconds=30.0,
        retry_max_seconds=120.0,
    )
    store = SnapshotStore(db_path, secrets=(MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN))
    server = Stage4MockFlagsmithServer()

    t0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-retry",
        request_id="req-retry",
        expiry_dt=t0 - timedelta(minutes=1),
    )

    # Simulate timeout BEFORE write on Flagsmith -> leaves ROLLBACK_FAILED and schedules backoff
    server.timeout_before_commit_on_rollback = True
    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))

    r1 = worker.run_once(now=t0)
    assert r1["failed_count"] == 1
    assert r1["results"][0]["status"] == "ROLLBACK_FAILED"
    ws1 = store.get_worker_rollout_state("cp-retry")
    assert ws1 is not None and ws1.retry_count == 1
    assert ws1.manual_intervention_required is False
    assert MGMT_KEY not in (ws1.last_worker_error or "")

    # Active-target lock MUST remain protected during ROLLBACK_FAILED
    assert store.get_active_snapshot_for_tenant(PROJECT_ID, ENV_ID, FEATURE_ID, "acme-corp") is not None

    # Immediate tick inside backoff window (t0 + 5s < 30s) must skip cleanly without hammering Flagsmith
    r_backoff = worker.run_once(now=t0 + timedelta(seconds=5))
    assert r_backoff["processed_count"] == 0

    # Once backoff expires and Flagsmith recovers, worker retries and restores!
    server.timeout_before_commit_on_rollback = False
    r2 = worker.run_once(now=t0 + timedelta(seconds=35))
    assert r2["succeeded_count"] == 1
    assert store.get_snapshot("cp-retry").status == "ROLLED_BACK"

    # Separate rollout exceeding max_retries transitions to manual_intervention_required=True
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="northstar-ai",
        rollout_id="cp-exhaust",
        request_id="req-exhaust",
        expiry_dt=t0 - timedelta(minutes=1),
    )
    server.timeout_before_commit_on_rollback = True
    settings_max2 = _worker_settings(db_path, max_retries=2, retry_base_seconds=5.0)
    worker2 = ExpiryWorker(settings_max2, store, client_factory=_client_factory(server))
    worker2.run_once(now=t0)
    res_exhaust = worker2.run_once(now=t0 + timedelta(seconds=10))
    assert res_exhaust["results"][0]["outcome"] == "manual_intervention_required"
    ws_exhaust = store.get_worker_rollout_state("cp-exhaust")
    assert ws_exhaust is not None
    assert ws_exhaust.manual_intervention_required is True
    assert store.get_snapshot("cp-exhaust").status == "ROLLBACK_FAILED"
    # Subsequent run does not keep retrying manual-intervention item
    assert worker2.run_once(now=t0 + timedelta(hours=1))["processed_count"] == 0


def test_publish_timeout_triggers_reconciliation_instead_of_blind_second_rollback(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "publish_timeout.db"
    settings = _worker_settings(db_path, max_retries=4, retry_base_seconds=10.0)
    store = SnapshotStore(db_path)
    server = Stage4MockFlagsmithServer()

    t0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-timeout-commit",
        request_id="req-timeout-commit",
        expiry_dt=t0 - timedelta(minutes=1),
    )

    # Timeout occurs AFTER Flagsmith committed rollback version -> client enters ROLLBACK_UNCERTAIN
    server.timeout_after_commit_on_rollback = True
    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))

    r1 = worker.run_once(now=t0)
    assert r1["uncertain_count"] == 1
    assert store.get_snapshot("cp-timeout-commit").status == "ROLLBACK_UNCERTAIN"
    # Lock remains held while uncertain
    assert store.get_active_snapshot_for_tenant(PROJECT_ID, ENV_ID, FEATURE_ID, "acme-corp") is not None

    version_posts_after_timeout = sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p)

    # Next cycle after backoff reconciles via GET live Flagsmith state -> NEVER sends a second POST /versions/!
    r2 = worker.run_once(now=t0 + timedelta(seconds=15))
    assert r2["reconciled_count"] == 1
    assert r2["reconciled"][0]["reconciled_status"] == "ROLLED_BACK"
    assert r2["reconciled"][0]["verified"] is True
    assert sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p) == version_posts_after_timeout
    assert store.get_snapshot("cp-timeout-commit").status == "ROLLED_BACK"
    assert store.get_change_request("req-timeout-commit").status == "ROLLED_BACK"

    ev_types = [e.event_type for e in store.list_audit_events_for_rollout("cp-timeout-commit")]
    assert "EXPIRY_ROLLBACK_UNCERTAIN" in ev_types
    assert "EXPIRY_RECONCILIATION_COMPLETED" in ev_types
    assert "RESTORATION_VERIFIED" in ev_types


def test_restart_recovery__reconciles_abandoned_applying_and_rolling_back_on_startup(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "restart_recovery.db"
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path)
    server = Stage4MockFlagsmithServer()

    t0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    # 1. Simulate crash mid-ROLLING_BACK before rollback POST reached Flagsmith -> Flagsmith still on applied version
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-crashed-rb",
        request_id="req-crashed-rb",
        expiry_dt=t0 - timedelta(minutes=2),
    )
    store.acquire_rollback_lock("cp-crashed-rb")
    assert store.get_snapshot("cp-crashed-rb").status == "ROLLING_BACK"

    # 2. Simulate crash mid-APPLYING before apply POST reached Flagsmith -> Flagsmith still on baseline version
    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(server.mgmt_handler),
        flags_transport=httpx.MockTransport(server.flags_handler),
    ) as client:
        SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="northstar-ai",
            rollout_id="cp-crashed-apply",
            requested_expiry_at=(t0 + timedelta(hours=1)).isoformat(),
        )
    store.acquire_apply_lock("cp-crashed-apply")

    # Fresh worker after process restart reconciles abandoned states AND completes due expiry rollback!
    restarted_worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))
    summary = restarted_worker.run_once(now=t0)

    assert summary["reconciled_count"] == 2
    assert store.get_snapshot("cp-crashed-apply").status == "FAILED"
    assert store.get_snapshot("cp-crashed-rb").status == "ROLLED_BACK"
    assert store.get_change_request("req-crashed-rb").status == "ROLLED_BACK"


def test_external_version_conflict_preserves_recoverable_state_and_requires_manual_intervention(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "external_conflict.db"
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path)
    server = Stage4MockFlagsmithServer()

    t0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-conflict",
        request_id="req-conflict",
        expiry_dt=t0 - timedelta(minutes=1),
    )

    # Operator/external user publishes another version directly in Flagsmith!
    external_uuid = "external-manual-version-999"
    for v in server.versions.values():
        v["is_live"] = False
    server.versions[external_uuid] = {
        "uuid": external_uuid,
        "published": True,
        "is_live": True,
        "live_from": "2026-11-29T11:55:00Z",
        "feature_states": copy.deepcopy(server.versions[server.live_version_uuid]["feature_states"]),
    }
    server.live_version_uuid = external_uuid

    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))
    posts_before = sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p)
    summary = worker.run_once(now=t0)

    assert summary["results"][0]["outcome"] == "conflict_manual_intervention"
    # Zero overwrite writes occurred on Flagsmith
    assert sum(1 for m, p, _ in server.requests if m == "POST" and "/versions/" in p) == posts_before
    # Recoverable state & lock preserved
    assert store.get_snapshot("cp-conflict").status == "ACTIVE"
    assert store.get_change_request("req-conflict").status == "UNCERTAIN"
    ws = store.get_worker_rollout_state("cp-conflict")
    assert ws is not None and ws.manual_intervention_required is True
    assert store.get_active_snapshot_for_tenant(PROJECT_ID, ENV_ID, FEATURE_ID, "acme-corp") is not None


def test_database_failure_handled_gracefully_and_recovers_on_next_cycle(tmp_path: Path) -> None:
    db_path = tmp_path / "db_failure.db"
    settings = _worker_settings(db_path)
    store = SnapshotStore(db_path, secrets=(MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN))
    server = Stage4MockFlagsmithServer()

    t0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-db-fail",
        request_id="req-db-fail",
        expiry_dt=t0 - timedelta(minutes=1),
    )

    worker = ExpiryWorker(settings, store, client_factory=_client_factory(server))
    original_list_due = store.list_due_expired_rollouts

    def _failing_query(**_kwargs: Any) -> Any:
        raise sqlite3.OperationalError(f"database is locked while accessing {MGMT_KEY}")

    store.list_due_expired_rollouts = _failing_query  # type: ignore[method-assign]
    failed_cycle = worker.run_once(now=t0)
    assert failed_cycle["db_error_count"] >= 1
    assert failed_cycle["error"] is not None
    assert MGMT_KEY not in failed_cycle["error"]

    # DB recovers -> next cycle restores normally
    store.list_due_expired_rollouts = original_list_due  # type: ignore[method-assign]
    ok_cycle = worker.run_once(now=t0 + timedelta(seconds=5))
    assert ok_cycle["db_error_count"] == 0
    assert ok_cycle["succeeded_count"] == 1
    assert store.get_snapshot("cp-db-fail").status == "ROLLED_BACK"


def test_scheduler_graceful_shutdown_waits_for_inflight_rollback(tmp_path: Path) -> None:
    db_path = tmp_path / "graceful_shutdown.db"
    settings = _worker_settings(db_path, poll_seconds=60)
    store = SnapshotStore(db_path)
    server = Stage4MockFlagsmithServer()

    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-shutdown",
        request_id="req-shutdown",
        expiry_dt=datetime.now(timezone.utc) - timedelta(minutes=1),
    )

    entered = threading.Event()
    release_gate = threading.Event()
    server.slow_rollback_entered = entered
    server.slow_rollback_event = release_gate

    scheduler = ExpiryScheduler(settings, store, client_factory=_client_factory(server))
    scheduler.start()
    assert entered.wait(timeout=3.0), "Background scheduler did not start rollback cycle in time"

    stop_result: dict[str, bool] = {}

    def _call_stop() -> None:
        stop_result["clean"] = scheduler.stop(timeout=5.0)

    stopper = threading.Thread(target=_call_stop)
    stopper.start()
    time.sleep(0.15)
    # While rollback is still executing, stop waits gracefully without interrupting it
    assert stopper.is_alive()

    release_gate.set()
    stopper.join(timeout=5.0)
    assert not stopper.is_alive()
    assert stop_result.get("clean") is True
    assert scheduler.running is False
    assert store.get_snapshot("cp-shutdown").status == "ROLLED_BACK"


def test_worker_api_endpoints_auth_status_and_bounded_run_once(tmp_path: Path) -> None:
    db_path = tmp_path / "worker_api.db"
    settings = _worker_settings(db_path, worker_enabled=False)
    server = Stage4MockFlagsmithServer()

    app = create_app(
        settings=settings,
        client_factory=_client_factory(server),
        start_worker=False,
        jwks_transport=SHARED_MOCK_OIDC.jwks_transport,
    )
    client = TestClient(app)
    store: SnapshotStore = app.state.store

    # Unauthorized requests rejected
    assert client.get("/api/v1/worker/status").status_code == 401
    assert client.post("/api/v1/worker/run-once").status_code == 401
    assert client.get("/api/v1/worker/status", headers=_auth_headers("bad")).status_code == 401

    # Seed one expired rollout (through store + RolloutService)
    _seed_active_rollout(
        store,
        settings,
        server,
        tenant_id="acme-corp",
        rollout_id="cp-api-exp",
        request_id="req-api-exp",
        expiry_dt=datetime.now(timezone.utc) - timedelta(minutes=1),
    )

    status_before = client.get(
        "/api/v1/worker/status", headers=operator_headers(system_worker_status=True)
    )
    assert status_before.status_code == 200
    sb = status_before.json()
    assert sb["enabled"] is False
    assert sb["running"] is False
    assert sb["due_expired_count"] == 1
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
        assert secret not in json.dumps(sb)

    # POST /run-once executes exactly one bounded cycle synchronously
    run_resp = client.post(
        "/api/v1/worker/run-once",
        json={},
        headers=operator_headers(system_worker=True, system_worker_status=True),
    )
    assert run_resp.status_code == 200
    run_data = run_resp.json()
    assert run_data["processed_count"] == 1
    assert run_data["succeeded_count"] == 1
    assert run_data["results"][0]["rollout_id"] == "cp-api-exp"
    assert run_data["results"][0]["verified"] is True

    status_after = client.get(
        "/api/v1/worker/status", headers=operator_headers(system_worker_status=True)
    ).json()
    assert status_after["due_expired_count"] == 0
    assert status_after["total_cycles"] == 1
    assert status_after["total_rollbacks_succeeded"] == 1
    assert status_after["running"] is False
