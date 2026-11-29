"""Tests for Stage 2.1: safety audit corrections, state machine, concurrency, and recovery."""

from __future__ import annotations

import copy
import sqlite3
import sys
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.flagsmith_client import (
    FlagsmithAPIError,
    FlagsmithClient,
    is_exact_tenant_segment,
)
from app.rollout import (
    ConcurrentModificationError,
    EnvironmentSafetyError,
    RolloutService,
    RolloutUncertainError,
    StaleSnapshotError,
)
from app.snapshot import SnapshotService
from app.store import (
    DuplicateSnapshotError,
    InvalidStateTransitionError,
    RolloutStateError,
    SnapshotRecord,
    SnapshotStore,
)
from tests.test_stage2_targeting_and_rollback import (
    ENV_API_KEY,
    ENV_ID,
    FEATURE_ID,
    INITIAL_VERSION_UUID,
    MGMT_KEY,
    PROJECT_ID,
    MockFlagsmithV2Server,
    _default_state,
    _settings,
)


def test_rollback_api_failure__marks_rollback_failed_retains_lock_and_allows_retry_to_rolled_back(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)
    server = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        snap_svc = SnapshotService(client, store)
        rollout_svc = RolloutService(client, store)
        snap_svc.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-rb-retry",
        )
        applied = rollout_svc.apply_rollout("r-rb-retry")

        # Fail rollback version creation with 500
        server.fail_on_version_create = True
        with pytest.raises(FlagsmithAPIError):
            rollout_svc.rollback_rollout("r-rb-retry")

        failed_rec = store.get_snapshot("r-rb-retry")
        assert failed_rec is not None
        assert failed_rec.status == "ROLLBACK_FAILED"
        assert failed_rec.rollback_attempts == 1
        assert failed_rec.applied_version_uuid == applied.applied_version_uuid
        assert failed_rec.last_error is not None and MGMT_KEY not in failed_rec.last_error

        # Target lock MUST remain held while status is ROLLBACK_FAILED
        with pytest.raises(DuplicateSnapshotError):
            snap_svc.capture_snapshot(
                project_id=PROJECT_ID,
                environment_id=ENV_ID,
                feature_id=FEATURE_ID,
                tenant_id="acme-corp",
                rollout_id="r-rb-new-blocked",
            )

        # Recover Flagsmith and retry rollback -> succeeds and verifies live state
        server.fail_on_version_create = False
        rolled_back = rollout_svc.rollback_rollout("r-rb-retry")
        assert rolled_back.status == "ROLLED_BACK"
        final_rec = store.get_snapshot("r-rb-retry")
        assert final_rec is not None
        assert final_rec.status == "ROLLED_BACK"
        assert final_rec.rollback_attempts == 2
        assert final_rec.operation_phase == "ROLLBACK_VERIFIED"

        # Lock is now released after confirmed ROLLED_BACK
        next_snap = snap_svc.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-after-rb",
        )
        assert next_snap.status == "SNAPSHOT_CAPTURED"


def test_rollback_timeout_or_verification_mismatch__marks_rollback_uncertain_never_rolled_back(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)
    server = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-rb-timeout",
        )
        rollout_svc = RolloutService(client, store)
        rollout_svc.apply_rollout("r-rb-timeout")

        # Simulate timeout during rollback POST .../versions/ (Flagsmith actually applied it!)
        versions_path = f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/"

        def timeout_after_commit_handler(request: httpx.Request) -> httpx.Response:
            if request.method == "POST" and request.url.path == versions_path:
                resp = server.handler(request)
                assert resp.status_code == 201
                raise httpx.ReadTimeout(f"Socket timeout after commit {MGMT_KEY}", request=request)
            return server.handler(request)

        with FlagsmithClient(
            settings, management_transport=httpx.MockTransport(timeout_after_commit_handler)
        ) as timeout_client:
            with pytest.raises(FlagsmithAPIError):
                RolloutService(timeout_client, store).rollback_rollout("r-rb-timeout")

        uncertain_rec = store.get_snapshot("r-rb-timeout")
        assert uncertain_rec is not None
        assert uncertain_rec.status == "ROLLBACK_UNCERTAIN"
        assert MGMT_KEY not in (uncertain_rec.last_error or "")

        # Reconcile confirms Flagsmith live state is restored without repeating POST
        writes_before = len([r for r in server.requests if r[0] != "GET"])
        reconciled = rollout_svc.reconcile_rollout("r-rb-timeout")
        writes_after = len([r for r in server.requests if r[0] != "GET"])
        assert writes_after == writes_before
        assert reconciled.status == "ROLLED_BACK"
        assert reconciled.rollback_version_uuid == server.live_version_uuid

    # Also test verification mismatch when rollback POST returns a version that is NOT live
    server2 = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store2 = SnapshotStore(tmp_path / "cp2.db")
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server2.handler)) as c2:
        SnapshotService(c2, store2).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-rb-verify-fail",
        )
        RolloutService(c2, store2).apply_rollout("r-rb-verify-fail")

        def mismatch_handler(request: httpx.Request) -> httpx.Response:
            resp = server2.handler(request)
            if request.method == "POST" and request.url.path == versions_path:
                # Pretend another version became live immediately before verification GET
                server2.versions["external-sneak"] = {
                    "uuid": "external-sneak",
                    "published": True,
                    "is_live": True,
                    "feature_states": [_default_state(False)],
                }
                for k, v in server2.versions.items():
                    v["is_live"] = k == "external-sneak"
                server2.live_version_uuid = "external-sneak"
            return resp

        with FlagsmithClient(settings, management_transport=httpx.MockTransport(mismatch_handler)) as c2_bad:
            with pytest.raises(RolloutUncertainError):
                RolloutService(c2_bad, store2).rollback_rollout("r-rb-verify-fail")
        assert store2.get_snapshot("r-rb-verify-fail").status == "ROLLBACK_UNCERTAIN"


def test_apply_uses_publish_immediately_true_and_external_change_at_each_boundary(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)

    # Boundary 1: happy path uses publish_immediately=True (single POST .../versions/ and zero .../publish/)
    server = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store = SnapshotStore(db_path)
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-atomic-1",
        )
        res = RolloutService(client, store).apply_rollout("r-atomic-1")
        assert res.status == "ACTIVE"

    post_versions = [
        body
        for m, p, body in server.requests
        if m == "POST" and p == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/"
    ]
    assert len(post_versions) == 1
    assert post_versions[0] is not None and post_versions[0]["publish_immediately"] is True
    assert not any("/publish/" in p for _, p, _ in server.requests)

    # Boundary 2: external change occurs AFTER segment creation, caught by immediate pre-write recheck
    server2 = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store2 = SnapshotStore(tmp_path / "cp2.db")
    versions_path = f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/"

    def sneak_after_segment_handler(request: httpx.Request) -> httpx.Response:
        resp = server2.handler(request)
        if request.method == "POST" and request.url.path == f"/api/v1/projects/{PROJECT_ID}/segments/":
            server2.versions["ext-after-seg"] = {
                "uuid": "ext-after-seg",
                "published": True,
                "is_live": True,
                "feature_states": [_default_state(False)],
            }
            server2.versions[INITIAL_VERSION_UUID]["is_live"] = False
            server2.live_version_uuid = "ext-after-seg"
        return resp

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(sneak_after_segment_handler)) as c2:
        SnapshotService(c2, store2).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-boundary-2",
        )
        with pytest.raises(StaleSnapshotError, match="immediately before write"):
            RolloutService(c2, store2).apply_rollout("r-boundary-2")
    assert not any(m == "POST" and p == versions_path for m, p, _ in server2.requests)
    rec2 = store2.get_snapshot("r-boundary-2")
    assert rec2 is not None and rec2.status == "FAILED"
    assert rec2.target_segment_id == 500

    # Boundary 3: 2-step mode catches external change between draft creation and publish
    server3 = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store3 = SnapshotStore(tmp_path / "cp3.db")

    def sneak_before_publish_handler(request: httpx.Request) -> httpx.Response:
        resp = server3.handler(request)
        if request.method == "POST" and request.url.path == versions_path:
            server3.versions["ext-before-pub"] = {
                "uuid": "ext-before-pub",
                "published": True,
                "is_live": True,
                "feature_states": [_default_state(False)],
            }
            server3.versions[INITIAL_VERSION_UUID]["is_live"] = False
            server3.live_version_uuid = "ext-before-pub"
        return resp

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(sneak_before_publish_handler)) as c3:
        SnapshotService(c3, store3).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-boundary-3",
        )
        with pytest.raises(StaleSnapshotError, match="before draft publish"):
            RolloutService(c3, store3).apply_rollout("r-boundary-3", publish_immediately=False)
    assert not any("/publish/" in p for _, p, _ in server3.requests)


def test_concurrent_apply_threads__only_one_acquires_lock_and_zero_duplicate_segments(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "concurrent.db"
    settings = _settings(db_path)
    server = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    lock = threading.Lock()

    def thread_safe_handler(request: httpx.Request) -> httpx.Response:
        with lock:
            return server.handler(request)

    store_init = SnapshotStore(db_path)
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(thread_safe_handler)) as init_client:
        SnapshotService(init_client, store_init).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-concurrent-apply",
        )

    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    outcomes_lock = threading.Lock()

    def worker() -> None:
        worker_store = SnapshotStore(db_path)
        with FlagsmithClient(settings, management_transport=httpx.MockTransport(thread_safe_handler)) as wc:
            svc = RolloutService(wc, worker_store)
            barrier.wait(timeout=5.0)
            try:
                svc.apply_rollout("r-concurrent-apply")
                result = "SUCCESS"
            except RolloutStateError:
                result = "LOCK_REJECTED"
            with outcomes_lock:
                outcomes.append(result)

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)

    assert sorted(outcomes) == ["LOCK_REJECTED", "SUCCESS"]
    seg_creates = [
        r for r in server.requests if r[0] == "POST" and r[1] == f"/api/v1/projects/{PROJECT_ID}/segments/"
    ]
    assert len(seg_creates) == 1
    assert len(server.segments) == 1


def test_idempotent_snapshot_and_abandoned_applying_recovery_without_blind_retry(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)
    server = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        snap_svc = SnapshotService(client, store)
        rollout_svc = RolloutService(client, store)

        s1 = snap_svc.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-idem",
            idempotent=True,
        )
        req_count = len(server.requests)
        s2 = snap_svc.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-idem",
            idempotent=True,
        )
        assert s2 == s1
        assert len(server.requests) == req_count  # Zero Flagsmith calls on idempotent repeat

        # Simulate abandoned APPLYING state when Flagsmith never changed
        store.acquire_apply_lock("r-idem")
        reconciled_no_change = rollout_svc.reconcile_rollout("r-idem")
        assert reconciled_no_change.status == "FAILED"
        assert reconciled_no_change.operation_phase == "RECONCILED_NO_APPLY"

        # Now test abandoned APPLYING when Flagsmith DID publish before crash
        snap_svc.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-abandoned-live",
        )
        store.acquire_apply_lock("r-abandoned-live")
        seg = client.create_project_segment(
            name="changepilot-tenant-acme-corp",
            rules=[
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
        )
        store.update_rollout_state(
            "r-abandoned-live",
            expected_statuses=("APPLYING",),
            target_segment_id=seg["id"],
            operation_phase="VERSION_PUBLISH_SENT",
        )
        published_v = client.create_feature_version(
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            feature_states_to_create=[
                {
                    "enabled": True,
                    "feature_state_value": _default_state(False)["feature_state_value"],
                    "feature_segment": {"segment": seg["id"], "priority": 0},
                }
            ],
            publish_immediately=True,
        )
        writes_before = len([r for r in server.requests if r[0] != "GET"])
        reconciled_live = rollout_svc.reconcile_rollout("r-abandoned-live")
        writes_after = len([r for r in server.requests if r[0] != "GET"])
        assert writes_after == writes_before
        assert reconciled_live.status == "ACTIVE"
        assert reconciled_live.applied_version_uuid == published_v["uuid"]


def test_store_state_machine_immutability_trigger_and_stage1_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "sm.db"
    store = SnapshotStore(db_path)
    rec = SnapshotRecord(
        rollout_id="r-sm-1",
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        tenant_id="acme-corp",
        previous_version_uuid=INITIAL_VERSION_UUID,
        previous_feature_states=[_default_state(False)],
        previous_segment_override=None,
        segment_ownership={"target_segment_name": "changepilot-tenant-acme-corp", "segment_exists": False},
        requested_expiry_at=None,
        created_at="2026-11-28T16:44:27+00:00",
        status="SNAPSHOT_CAPTURED",
    )
    store.save_snapshot(rec)

    # Disallowed transitions rejected even when expected_statuses is omitted!
    for bad_status in ("ACTIVE", "ROLLED_BACK", "ROLLING_BACK", "ROLLBACK_FAILED"):
        with pytest.raises(InvalidStateTransitionError):
            store.update_rollout_state("r-sm-1", status=bad_status)

    store.update_rollout_state("r-sm-1", status="APPLYING")
    store.update_rollout_state("r-sm-1", status="ACTIVE", applied_version_uuid="v2", target_segment_id=500)
    with pytest.raises(InvalidStateTransitionError):
        store.update_rollout_state("r-sm-1", status="ROLLED_BACK")  # Must go via ROLLING_BACK

    store.update_rollout_state("r-sm-1", status="ROLLING_BACK")
    store.update_rollout_state("r-sm-1", status="ROLLED_BACK", rollback_version_uuid="v3")
    # Terminal state cannot transition anywhere
    for next_status in ("ACTIVE", "FAILED", "ROLLING_BACK", "SNAPSHOT_CAPTURED"):
        with pytest.raises(InvalidStateTransitionError):
            store.update_rollout_state("r-sm-1", status=next_status)

    # SQLite BEFORE UPDATE trigger blocks mutating immutable snapshot fields directly
    with sqlite3.connect(db_path) as conn:
        with pytest.raises(sqlite3.DatabaseError, match="Immutable snapshot fields"):
            conn.execute("UPDATE rollout_snapshots SET previous_version_uuid = 'hacked' WHERE rollout_id = 'r-sm-1'")
        with pytest.raises(sqlite3.DatabaseError, match="Immutable snapshot fields"):
            conn.execute("UPDATE rollout_snapshots SET previous_feature_states_json = '[]' WHERE rollout_id = 'r-sm-1'")
        with pytest.raises(sqlite3.DatabaseError, match="Immutable snapshot fields"):
            conn.execute("UPDATE rollout_snapshots SET tenant_id = 'other' WHERE rollout_id = 'r-sm-1'")

    # Stage 1 -> Stage 2.1 migration preserves existing Stage 1 validation record intact
    migrated_db = tmp_path / "stage1_copy.db"
    with sqlite3.connect(migrated_db) as s1_conn:
        s1_conn.execute(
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
                status TEXT NOT NULL CHECK (status IN ('SNAPSHOT_CAPTURED', 'APPLYING', 'ACTIVE', 'ROLLING_BACK', 'ROLLED_BACK', 'FAILED'))
            )
            """
        )
        s1_conn.execute(
            """
            INSERT INTO rollout_snapshots VALUES (
                'stage1-live-validation-20261128T164421Z',
                56933, 121804, 308080, 'acme-corp',
                '26190d94-af66-48d0-8aa4-6a82c8235e1d',
                '[{"enabled": false, "feature_segment": null}]',
                NULL,
                '{"segment_exists": false}',
                NULL,
                '2026-11-28T16:44:27.244096+00:00',
                'SNAPSHOT_CAPTURED'
            )
            """
        )
        s1_conn.commit()

    migrated_store = SnapshotStore(migrated_db)
    preserved = migrated_store.get_snapshot("stage1-live-validation-20261128T164421Z")
    assert preserved is not None
    assert preserved.previous_version_uuid == "26190d94-af66-48d0-8aa4-6a82c8235e1d"
    assert preserved.status == "SNAPSHOT_CAPTURED"
    assert preserved.rollback_attempts == 0
    # Migrated DB accepts new Stage 2.1 statuses
    migrated_store.update_rollout_state("stage1-live-validation-20261128T164421Z", status="APPLYING")
    migrated_store.update_rollout_state("stage1-live-validation-20261128T164421Z", status="APPLY_UNCERTAIN")


def test_segment_validator__rejects_invalid_rules_bound_feature_and_revisions(tmp_path: Path) -> None:
    invalid_segments = [
        {"id": 1, "name": "none_rule", "rules": [{"type": "NONE", "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}]}]},
        {"id": 2, "name": "empty_rules", "rules": []},
        {"id": 3, "name": "empty_subrule", "rules": [{"type": "ALL", "rules": [{"type": "ANY", "conditions": []}, {"type": "ANY", "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}]}]}]},
        {"id": 4, "name": "dup_conditions", "rules": [{"type": "ALL", "rules": [{"type": "ANY", "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}, {"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}]}]}]},
        {"id": 5, "name": "too_deep", "rules": [{"type": "ALL", "rules": [{"type": "ALL", "rules": [{"type": "ANY", "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}]}]}]}]},
        {"id": 6, "name": "other_feature", "feature": 999999, "rules": [{"type": "ALL", "rules": [{"type": "ANY", "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}]}]}]},
        {"id": 7, "name": "revision_seg", "version_of": 10, "rules": [{"type": "ALL", "rules": [{"type": "ANY", "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}]}]}]},
    ]
    for seg in invalid_segments:
        assert is_exact_tenant_segment(seg, "acme-corp", feature_id=FEATURE_ID) is False

    # SnapshotService + ensure_tenant_segment stay consistent: broad OR override is preserved, not hijacked
    broad_seg = {
        "id": 777,
        "name": "acme_and_northstar",
        "rules": [
            {
                "type": "ALL",
                "rules": [
                    {
                        "type": "ANY",
                        "conditions": [
                            {"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"},
                            {"operator": "EQUAL", "property": "tenant_id", "value": "northstar-ai"},
                        ],
                    }
                ],
            }
        ],
    }
    broad_override = {
        "id": 888,
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": {"id": 889, "segment": 777, "priority": 0},
        "enabled": False,
        "feature_state_value": _default_state(False)["feature_state_value"],
        "multivariate_feature_state_values": [],
    }
    db_path = tmp_path / "seg.db"
    settings = _settings(db_path)
    server = MockFlagsmithV2Server(initial_states=[_default_state(False), broad_override], initial_segments=[broad_seg])
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        summary = SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-broad-1",
        )
        assert summary.segment_ownership["segment_exists"] is False
        assert summary.previous_segment_override is None
        assert len(summary.existing_segment_overrides) == 1


def test_priority_shadowing_multivariate_canonicalization_and_unknown_fields(tmp_path: Path) -> None:
    db_path = tmp_path / "prio.db"
    settings = _settings(db_path)

    # Higher-priority segment matching tenant_id via CONTAINS shadows ChangePilot -> must abort!
    shadow_seg = {
        "id": 310,
        "name": "all_acme_contains",
        "rules": [
            {
                "type": "ALL",
                "rules": [{"type": "ANY", "conditions": [{"operator": "CONTAINS", "property": "tenant_id", "value": "acme"}]}],
            }
        ],
    }
    shadow_override = {
        "id": 910,
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": {"id": 911, "segment": 310, "priority": 0},
        "enabled": False,
        "feature_state_value": _default_state(False)["feature_state_value"],
        "multivariate_feature_state_values": [],
    }
    server_shadow = MockFlagsmithV2Server(
        initial_states=[_default_state(False), shadow_override],
        initial_segments=[shadow_seg],
    )
    store_shadow = SnapshotStore(db_path)
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server_shadow.handler)) as client:
        SnapshotService(client, store_shadow).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-shadow",
        )
        with pytest.raises(EnvironmentSafetyError, match="shadow"):
            RolloutService(client, store_shadow).apply_rollout("r-shadow")
        assert not any(
            m == "POST" and "/versions/" in p for m, p, _ in server_shadow.requests
        )

    # Reordered multivariate options + unknown FeatureState fields preserved across apply & rollback
    default_with_unknown = {
        **_default_state(False),
        "multivariate_feature_state_values": [
            {"id": 1, "multivariate_feature_option": 20, "percentage_allocation": 30},
            {"id": 2, "multivariate_feature_option": 10, "percentage_allocation": 70},
        ],
        "unknown_default_field": {"keep": True},
    }
    server_mv = MockFlagsmithV2Server(initial_states=[default_with_unknown])
    store_mv = SnapshotStore(tmp_path / "mv.db")
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server_mv.handler)) as client:
        SnapshotService(client, store_mv).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-mv",
        )
        # Reorder MV list in live Flagsmith before apply -> canonical comparison must NOT treat as stale
        live_fs = server_mv.versions[INITIAL_VERSION_UUID]["feature_states"][0]
        live_fs["multivariate_feature_state_values"] = list(reversed(live_fs["multivariate_feature_state_values"]))

        RolloutService(client, store_mv).apply_rollout("r-mv")
        live_default = next(
            fs for fs in server_mv.versions[server_mv.live_version_uuid]["feature_states"] if fs["feature_segment"] is None
        )
        assert live_default["unknown_default_field"] == {"keep": True}

        RolloutService(client, store_mv).rollback_rollout("r-mv")
        rb_default = next(
            fs for fs in server_mv.versions[server_mv.live_version_uuid]["feature_states"] if fs["feature_segment"] is None
        )
        assert rb_default["unknown_default_field"] == {"keep": True}


def test_partial_operation_recovery__post_publish_sqlite_failure_for_apply_and_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "recover.db"
    settings = _settings(db_path)
    server = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-sqlite-fail",
        )
        rollout_svc = RolloutService(client, store)

        original_update = store.update_rollout_state

        def fail_on_active(rollout_id: str, **kwargs: Any) -> SnapshotRecord:
            if kwargs.get("status") == "ACTIVE":
                raise sqlite3.OperationalError("disk I/O error during ACTIVE commit")
            return original_update(rollout_id, **kwargs)

        monkeypatch.setattr(store, "update_rollout_state", fail_on_active)
        with pytest.raises(sqlite3.OperationalError):
            rollout_svc.apply_rollout("r-sqlite-fail")
        monkeypatch.undo()

        # Flagsmith IS live, SQLite retained lock in APPLY_UNCERTAIN
        stuck = store.get_snapshot("r-sqlite-fail")
        assert stuck is not None
        assert stuck.status == "APPLY_UNCERTAIN"

        # Reconcile promotes to ACTIVE with zero writes
        writes_before = len([r for r in server.requests if r[0] != "GET"])
        reconciled_active = rollout_svc.reconcile_rollout("r-sqlite-fail")
        assert len([r for r in server.requests if r[0] != "GET"]) == writes_before
        assert reconciled_active.status == "ACTIVE"
        assert reconciled_active.applied_version_uuid == server.live_version_uuid

        # Now fail SQLite persistence on ROLLED_BACK after Flagsmith rollback succeeds
        def fail_on_rolled_back(rollout_id: str, **kwargs: Any) -> SnapshotRecord:
            if kwargs.get("status") == "ROLLED_BACK":
                raise sqlite3.OperationalError("disk I/O error during ROLLED_BACK commit")
            return original_update(rollout_id, **kwargs)

        monkeypatch.setattr(store, "update_rollout_state", fail_on_rolled_back)
        with pytest.raises(sqlite3.OperationalError):
            rollout_svc.rollback_rollout("r-sqlite-fail")
        monkeypatch.undo()

        stuck_rb = store.get_snapshot("r-sqlite-fail")
        assert stuck_rb is not None
        assert stuck_rb.status == "ROLLBACK_UNCERTAIN"

        writes_before_rb_rec = len([r for r in server.requests if r[0] != "GET"])
        reconciled_rb = rollout_svc.reconcile_rollout("r-sqlite-fail")
        assert len([r for r in server.requests if r[0] != "GET"]) == writes_before_rb_rec
        assert reconciled_rb.status == "ROLLED_BACK"
        assert reconciled_rb.rollback_version_uuid == server.live_version_uuid


def test_rollback_publish_failure_in_two_step_mode_and_segment_created_version_fail(
    tmp_path: Path,
) -> None:
    # Case A: Segment created, then version creation fails -> target_segment_id & ownership saved
    db1 = tmp_path / "seg_fail.db"
    settings1 = _settings(db1)
    server1 = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    server1.fail_on_version_create = True
    store1 = SnapshotStore(db1)
    with FlagsmithClient(settings1, management_transport=httpx.MockTransport(server1.handler)) as c1:
        SnapshotService(c1, store1).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-seg-created-ver-fail",
        )
        with pytest.raises(FlagsmithAPIError):
            RolloutService(c1, store1).apply_rollout("r-seg-created-ver-fail")

    rec1 = store1.get_snapshot("r-seg-created-ver-fail")
    assert rec1 is not None
    assert rec1.status == "FAILED"
    assert rec1.target_segment_id == 500
    assert rec1.segment_ownership["owned_by_changepilot"] is True
    assert rec1.applied_version_uuid is None

    # Case B: Rollback draft created, publish fails -> ROLLBACK_FAILED retains lock, then retry succeeds
    db2 = tmp_path / "rb_pub_fail.db"
    settings2 = _settings(db2)
    server2 = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    store2 = SnapshotStore(db2)
    with FlagsmithClient(settings2, management_transport=httpx.MockTransport(server2.handler)) as c2:
        SnapshotService(c2, store2).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-rb-pub-fail",
        )
        svc2 = RolloutService(c2, store2)
        svc2.apply_rollout("r-rb-pub-fail")

        server2.fail_on_publish_status = 500
        with pytest.raises(FlagsmithAPIError):
            svc2.rollback_rollout("r-rb-pub-fail", publish_immediately=False)

        failed = store2.get_snapshot("r-rb-pub-fail")
        assert failed is not None
        assert failed.status == "ROLLBACK_FAILED"
        assert failed.rollback_version_uuid is not None
        assert failed.rollback_attempts == 1

        server2.fail_on_publish_status = None
        recovered = svc2.rollback_rollout("r-rb-pub-fail")
        assert recovered.status == "ROLLED_BACK"
        assert store2.get_snapshot("r-rb-pub-fail").rollback_attempts == 2


def test_concurrent_different_rollout_ids_and_concurrent_state_transitions(tmp_path: Path) -> None:
    db_path = tmp_path / "threads.db"
    settings = _settings(db_path)
    server = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    lock = threading.Lock()

    def thread_safe_handler(request: httpx.Request) -> httpx.Response:
        with lock:
            return server.handler(request)

    SnapshotStore(db_path)  # Initialize schema upfront
    barrier = threading.Barrier(2)
    snap_outcomes: list[str] = []
    outcomes_lock = threading.Lock()

    def capture_worker(rid: str) -> None:
        ws = SnapshotStore(db_path)
        with FlagsmithClient(settings, management_transport=httpx.MockTransport(thread_safe_handler)) as wc:
            svc = SnapshotService(wc, ws)
            barrier.wait(timeout=5.0)
            try:
                svc.capture_snapshot(
                    project_id=PROJECT_ID,
                    environment_id=ENV_ID,
                    feature_id=FEATURE_ID,
                    tenant_id="acme-corp",
                    rollout_id=rid,
                )
                outcome = "CAPTURED"
            except DuplicateSnapshotError:
                outcome = "DUPLICATE_REJECTED"
            with outcomes_lock:
                snap_outcomes.append(outcome)

    t1 = threading.Thread(target=capture_worker, args=("r-race-a",))
    t2 = threading.Thread(target=capture_worker, args=("r-race-b",))
    t1.start()
    t2.start()
    t1.join(timeout=10.0)
    t2.join(timeout=10.0)
    assert sorted(snap_outcomes) == ["CAPTURED", "DUPLICATE_REJECTED"]

    # Concurrent state transitions from ACTIVE -> ROLLING_BACK: strictly 1 succeeds
    store = SnapshotStore(db_path)
    winner = next(s.rollout_id for s in store.list_snapshots(tenant_id="acme-corp"))
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(thread_safe_handler)) as c:
        RolloutService(c, store).apply_rollout(winner)

    rb_barrier = threading.Barrier(2)
    rb_outcomes: list[str] = []

    def rb_lock_worker() -> None:
        ws = SnapshotStore(db_path)
        rb_barrier.wait(timeout=5.0)
        try:
            ws.acquire_rollback_lock(winner)
            res = "LOCKED"
        except RolloutStateError:
            res = "REJECTED"
        with outcomes_lock:
            rb_outcomes.append(res)

    r1 = threading.Thread(target=rb_lock_worker)
    r2 = threading.Thread(target=rb_lock_worker)
    r1.start()
    r2.start()
    r1.join(timeout=10.0)
    r2.join(timeout=10.0)
    assert sorted(rb_outcomes) == ["LOCKED", "REJECTED"]
