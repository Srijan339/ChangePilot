"""Tests for Stage 2: mocked customer-specific Flagsmith v2 targeting and rollback."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import load_settings
from app.flagsmith_client import (
    ChangeRequestsEnabledError,
    FlagsmithAPIError,
    FlagsmithClient,
    is_exact_tenant_segment,
)
from app.rollout import (
    ConcurrentModificationError,
    EnvironmentSafetyError,
    RolloutService,
    StaleSnapshotError,
)
from app.snapshot import SnapshotService
from app.store import DuplicateSnapshotError, RolloutStateError, SnapshotStore
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_AUDIENCE,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_JWKS_URL,
)

MGMT_KEY = "org_master_key_secret_1234"
SERVER_ENV_KEY = "ser.server_env_key_secret_5678"
ENV_API_KEY = "test_flagsmith_environment_key_NOT_REAL_123456789"
OPERATOR_TOKEN = "demo-operator-token-secret"

PROJECT_ID = 56933
ENV_ID = 121804
FEATURE_ID = 308080
INITIAL_VERSION_UUID = "26190d94-af66-48d0-8aa4-6a82c8235e1d"


def _settings(db_path: Path) -> Any:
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
            "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
            "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
            "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
        }
    )


def _default_state(enabled: bool = False) -> dict[str, Any]:
    return {
        "id": 1896992,
        "uuid": "8864e984-8be3-4405-abe6-2e05e5f963bf",
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": None,
        "enabled": enabled,
        "feature_state_value": {
            "type": "unicode",
            "string_value": "Boolean / standard",
            "integer_value": None,
            "boolean_value": None,
        },
        "multivariate_feature_state_values": [],
    }


class MockFlagsmithV2Server:
    """In-memory Flagsmith v2 API simulator for deterministic Stage 2 tests."""

    def __init__(
        self,
        *,
        initial_states: list[dict[str, Any]] | None = None,
        initial_segments: list[dict[str, Any]] | None = None,
        min_cr_approvals: int | None = None,
        use_v2: bool = True,
    ) -> None:
        self.min_cr_approvals = min_cr_approvals
        self.use_v2 = use_v2
        self.segments: list[dict[str, Any]] = copy.deepcopy(initial_segments or [])
        self.next_segment_id = 500
        self.version_counter = 1
        self.live_version_uuid = INITIAL_VERSION_UUID
        self.versions: dict[str, dict[str, Any]] = {
            INITIAL_VERSION_UUID: {
                "uuid": INITIAL_VERSION_UUID,
                "published": True,
                "is_live": True,
                "live_from": "2026-11-28T11:32:45Z",
                "feature_states": copy.deepcopy(initial_states or [_default_state(False)]),
            }
        }
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self.fail_on_version_create = False
        self.fail_on_publish_status: int | None = None
        self.fail_on_publish_body: dict[str, Any] | None = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        self.requests.append((request.method, request.url.path, body))

        if request.url.path == f"/api/v1/environments/{ENV_API_KEY}/" and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": ENV_ID,
                    "name": "Development",
                    "api_key": ENV_API_KEY,
                    "project": PROJECT_ID,
                    "use_v2_feature_versioning": self.use_v2,
                    "minimum_change_request_approvals": self.min_cr_approvals,
                },
            )

        if request.url.path == f"/api/v1/projects/{PROJECT_ID}/segments/":
            if request.method == "GET":
                return httpx.Response(200, json={"results": copy.deepcopy(self.segments), "next": None})
            if request.method == "POST":
                assert body is not None
                seg_id = self.next_segment_id
                self.next_segment_id += 1
                created = {
                    "id": seg_id,
                    "uuid": f"seg-uuid-{seg_id}",
                    "name": body["name"],
                    "description": body.get("description"),
                    "project": PROJECT_ID,
                    "rules": body["rules"],
                }
                self.segments.append(created)
                return httpx.Response(201, json=created)

        versions_path = f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/"
        if request.url.path == versions_path:
            if request.method == "GET":
                live = [v for v in self.versions.values() if v["is_live"]]
                return httpx.Response(200, json={"results": copy.deepcopy(live), "next": None})
            if request.method == "POST":
                if self.fail_on_version_create:
                    return httpx.Response(500, text=f"Internal failure leaking {MGMT_KEY}")
                assert body is not None
                self.version_counter += 1
                new_uuid = f"ver-uuid-{self.version_counter:04d}"
                cloned_states = copy.deepcopy(self.versions[self.live_version_uuid]["feature_states"])

                for seg_id in body.get("segment_ids_to_delete_overrides", []):
                    cloned_states = [
                        fs
                        for fs in cloned_states
                        if not (fs.get("feature_segment") and fs["feature_segment"]["segment"] == seg_id)
                    ]

                for fs_create in body.get("feature_states_to_create", []):
                    cloned_states.append(
                        {
                            "id": 9000 + len(cloned_states),
                            "uuid": f"fs-uuid-{self.version_counter}-{len(cloned_states)}",
                            "feature": FEATURE_ID,
                            "environment": ENV_ID,
                            "identity": None,
                            "enabled": fs_create["enabled"],
                            "feature_state_value": copy.deepcopy(fs_create["feature_state_value"]),
                            "feature_segment": {
                                "id": 7000 + len(cloned_states),
                                "segment": fs_create["feature_segment"]["segment"],
                                "priority": fs_create["feature_segment"].get("priority", 0),
                            },
                            "multivariate_feature_state_values": copy.deepcopy(
                                fs_create.get("multivariate_feature_state_values", [])
                            ),
                        }
                    )

                for fs_update in body.get("feature_states_to_update", []):
                    seg_id = fs_update["feature_segment"]["segment"] if fs_update.get("feature_segment") else None
                    for existing in cloned_states:
                        existing_seg = (
                            existing["feature_segment"]["segment"] if existing.get("feature_segment") else None
                        )
                        if existing_seg == seg_id:
                            existing["enabled"] = fs_update["enabled"]
                            existing["feature_state_value"] = copy.deepcopy(fs_update["feature_state_value"])
                            if fs_update.get("feature_segment") and existing.get("feature_segment"):
                                existing["feature_segment"]["priority"] = fs_update["feature_segment"].get(
                                    "priority", existing["feature_segment"]["priority"]
                                )
                            if "multivariate_feature_state_values" in fs_update:
                                existing["multivariate_feature_state_values"] = copy.deepcopy(
                                    fs_update["multivariate_feature_state_values"]
                                )

                publish_now = bool(body.get("publish_immediately", False))
                if publish_now and self.fail_on_publish_status is not None:
                    return httpx.Response(
                        self.fail_on_publish_status,
                        json=self.fail_on_publish_body or {"detail": "Publish failed"},
                    )
                if publish_now:
                    for v in self.versions.values():
                        v["is_live"] = False
                    self.live_version_uuid = new_uuid

                new_version = {
                    "uuid": new_uuid,
                    "published": publish_now,
                    "is_live": publish_now,
                    "live_from": "2026-11-28T12:00:00Z" if publish_now else None,
                    "description": body.get("description"),
                    "feature_states": cloned_states,
                }
                self.versions[new_uuid] = new_version
                return httpx.Response(201, json=copy.deepcopy(new_version))

        for ver_uuid, ver in list(self.versions.items()):
            if request.url.path == f"{versions_path}{ver_uuid}/featurestates/" and request.method == "GET":
                return httpx.Response(200, json=copy.deepcopy(ver["feature_states"]))
            if request.url.path == f"{versions_path}{ver_uuid}/publish/" and request.method == "POST":
                if self.fail_on_publish_status is not None:
                    return httpx.Response(
                        self.fail_on_publish_status,
                        json=self.fail_on_publish_body or {"detail": "Publish failed"},
                    )
                for v in self.versions.values():
                    v["is_live"] = False
                ver["published"] = True
                ver["is_live"] = True
                ver["live_from"] = "2026-11-28T12:00:00Z"
                self.live_version_uuid = ver_uuid
                return httpx.Response(200, json={"live_from": ver["live_from"]})

        return httpx.Response(404, json={"detail": f"Unhandled {request.method} {request.url.path}"})


def test_segment_creation_exact_matching_version_creation_and_rollback(tmp_path: Path) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)
    unrelated_override = {
        "id": 1897001,
        "uuid": "unrelated-fs-uuid",
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": {"id": 801, "segment": 301, "priority": 0},
        "enabled": True,
        "feature_state_value": {
            "type": "unicode",
            "string_value": "beta-cohort",
            "integer_value": None,
            "boolean_value": None,
        },
        "multivariate_feature_state_values": [],
    }
    unrelated_segment = {
        "id": 301,
        "uuid": "seg-301",
        "name": "other_tenant_cohort",
        "rules": [
            {
                "type": "ALL",
                "rules": [
                    {
                        "type": "ANY",
                        "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "other-tenant"}],
                    }
                ],
            }
        ],
    }
    server = MockFlagsmithV2Server(
        initial_states=[_default_state(False), unrelated_override],
        initial_segments=[unrelated_segment],
    )
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="rollout-acme-1",
        )
        rollout_svc = RolloutService(client, store)
        applied = rollout_svc.apply_rollout("rollout-acme-1")

        assert applied.status == "ACTIVE"
        assert applied.operation == "create_override"
        assert applied.segment_created_by_changepilot is True
        assert applied.target_segment_id == 500
        assert applied.previous_version_uuid == INITIAL_VERSION_UUID
        assert applied.applied_version_uuid != INITIAL_VERSION_UUID

        # Segment uses exact EQUAL matching on tenant_id and deterministic name
        created_seg = next(s for s in server.segments if s["id"] == 500)
        assert created_seg["name"] == "changepilot-tenant-acme-corp"
        assert is_exact_tenant_segment(created_seg, "acme-corp") is True
        assert is_exact_tenant_segment(created_seg, "northstar-ai") is False

        # Live version keeps default OFF, preserves unrelated override, adds Acme ON with original value
        live_states = server.versions[server.live_version_uuid]["feature_states"]
        env_default = next(fs for fs in live_states if fs["feature_segment"] is None)
        unrelated = next(fs for fs in live_states if fs["feature_segment"] and fs["feature_segment"]["segment"] == 301)
        acme_override = next(
            fs for fs in live_states if fs["feature_segment"] and fs["feature_segment"]["segment"] == 500
        )
        assert env_default["enabled"] is False
        assert unrelated["enabled"] is True
        assert unrelated["feature_segment"]["priority"] == 0
        assert acme_override["enabled"] is True
        assert acme_override["feature_segment"]["priority"] == 1
        assert acme_override["feature_state_value"] == _default_state(False)["feature_state_value"]

        # Duplicate apply on ACTIVE rollout is rejected
        with pytest.raises(RolloutStateError):
            rollout_svc.apply_rollout("rollout-acme-1")

        # Rollback publishes new v2 version deleting ONLY Acme override, keeping default OFF & unrelated override
        rolled_back = rollout_svc.rollback_rollout("rollout-acme-1")
        assert rolled_back.status == "ROLLED_BACK"
        assert rolled_back.operation == "delete_override"
        assert rolled_back.rollback_version_uuid != applied.applied_version_uuid

        post_rb_states = server.versions[server.live_version_uuid]["feature_states"]
        assert len(post_rb_states) == 2
        assert next(fs for fs in post_rb_states if fs["feature_segment"] is None)["enabled"] is False
        assert any(fs["feature_segment"] and fs["feature_segment"]["segment"] == 301 for fs in post_rb_states)
        assert not any(fs["feature_segment"] and fs["feature_segment"]["segment"] == 500 for fs in post_rb_states)

        persisted = store.get_snapshot("rollout-acme-1")
        assert persisted is not None
        assert persisted.status == "ROLLED_BACK"
        assert persisted.applied_version_uuid == applied.applied_version_uuid
        assert persisted.rollback_version_uuid == rolled_back.rollback_version_uuid


def test_existing_segment_reuse_and_existing_override_update_and_restore(tmp_path: Path) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)
    existing_acme_seg = {
        "id": 404,
        "uuid": "seg-404",
        "name": "existing_acme_segment",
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
    mv_values = [{"id": 10, "multivariate_feature_option": 77, "percentage_allocation": 50.0}]
    existing_override = {
        "id": 9003,
        "uuid": "fs-9003",
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": {"id": 7003, "segment": 404, "priority": 2},
        "enabled": False,
        "feature_state_value": {
            "type": "unicode",
            "string_value": "Boolean / standard",
            "integer_value": None,
            "boolean_value": None,
        },
        "multivariate_feature_state_values": mv_values,
    }
    server = MockFlagsmithV2Server(
        initial_states=[_default_state(False), existing_override],
        initial_segments=[existing_acme_seg],
    )
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="rollout-reuse-1",
        )
        rollout_svc = RolloutService(client, store)
        applied = rollout_svc.apply_rollout("rollout-reuse-1")

        # Existing segment reused (no POST /segments/) and ownership recorded as False
        assert applied.segment_created_by_changepilot is False
        assert applied.target_segment_id == 404
        assert applied.operation == "update_override"
        assert not any(
            m == "POST" and p == f"/api/v1/projects/{PROJECT_ID}/segments/" for m, p, _ in server.requests
        )

        # Rollback restores exact prior disabled override, priority=2, and multivariate values
        rolled_back = rollout_svc.rollback_rollout("rollout-reuse-1")
        assert rolled_back.operation == "restore_override"
        restored = next(
            fs
            for fs in server.versions[server.live_version_uuid]["feature_states"]
            if fs["feature_segment"] and fs["feature_segment"]["segment"] == 404
        )
        assert restored["enabled"] is False
        assert restored["feature_segment"]["priority"] == 2
        assert restored["multivariate_feature_state_values"] == [
            {"multivariate_feature_option": 77, "percentage_allocation": 50.0}
        ]


def test_exact_tenant_matching_rejects_broad_or_non_equal_segments(tmp_path: Path) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)
    broad_segment = {
        "id": 601,
        "name": "changepilot-tenant-acme-corp",
        "rules": [
            {
                "type": "ALL",
                "rules": [
                    {
                        "type": "ANY",
                        "conditions": [{"operator": "CONTAINS", "property": "tenant_id", "value": "acme"}],
                    }
                ],
            }
        ],
    }
    assert is_exact_tenant_segment(broad_segment, "acme-corp") is False

    multi_tenant_segment = {
        "id": 602,
        "name": "multi",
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
    assert is_exact_tenant_segment(multi_tenant_segment, "acme-corp") is False

    server = MockFlagsmithV2Server(initial_segments=[broad_segment])
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        with pytest.raises(FlagsmithAPIError, match="does not strictly match"):
            client.ensure_tenant_segment(tenant_id="acme-corp")


def test_duplicate_prevention_stale_snapshot_and_default_protection(tmp_path: Path) -> None:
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
            rollout_id="r-dup-1",
        )
        # Duplicate active snapshot rejected
        with pytest.raises(DuplicateSnapshotError):
            snap_svc.capture_snapshot(
                project_id=PROJECT_ID,
                environment_id=ENV_ID,
                feature_id=FEATURE_ID,
                tenant_id="acme-corp",
                rollout_id="r-dup-2",
            )

        # Simulate external change advancing live version UUID -> stale snapshot rejected with zero writes
        server.versions["external-ver-2"] = {
            "uuid": "external-ver-2",
            "published": True,
            "is_live": True,
            "feature_states": [_default_state(False)],
        }
        server.versions[INITIAL_VERSION_UUID]["is_live"] = False
        server.live_version_uuid = "external-ver-2"
        writes_before = [r for r in server.requests if r[0] != "GET"]
        assert writes_before == []

        with pytest.raises(StaleSnapshotError):
            rollout_svc.apply_rollout("r-dup-1")
        assert [r for r in server.requests if r[0] != "GET"] == []

        # Environment default already ON -> EnvironmentSafetyError with zero writes
        server_on = MockFlagsmithV2Server(initial_states=[_default_state(True)])
        store_on = SnapshotStore(tmp_path / "on.db")
        with FlagsmithClient(settings, management_transport=httpx.MockTransport(server_on.handler)) as client_on:
            SnapshotService(client_on, store_on).capture_snapshot(
                project_id=PROJECT_ID,
                environment_id=ENV_ID,
                feature_id=FEATURE_ID,
                tenant_id="acme-corp",
                rollout_id="r-on-1",
            )
            with pytest.raises(EnvironmentSafetyError, match="Environment default is already ON"):
                RolloutService(client_on, store_on).apply_rollout("r-on-1")
            assert [r for r in server_on.requests if r[0] != "GET"] == []

        # Direct create_feature_version refuses modifying environment default (feature_segment=None)
        with pytest.raises(ValueError, match="environment default"):
            client.create_feature_version(
                environment_id=ENV_ID,
                feature_id=FEATURE_ID,
                feature_states_to_update=[
                    {
                        "enabled": True,
                        "feature_state_value": _default_state(False)["feature_state_value"],
                        "feature_segment": None,
                    }
                ],
            )


def test_concurrent_modification_detection_during_rollback(tmp_path: Path) -> None:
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
            rollout_id="r-concurrent-1",
        )
        rollout_svc = RolloutService(client, store)
        applied = rollout_svc.apply_rollout("r-concurrent-1")

        # External user publishes another version after ChangePilot applied its version
        server.versions[applied.applied_version_uuid]["is_live"] = False
        server.versions["external-ver-99"] = {
            "uuid": "external-ver-99",
            "published": True,
            "is_live": True,
            "feature_states": copy.deepcopy(server.versions[applied.applied_version_uuid]["feature_states"]),
        }
        server.live_version_uuid = "external-ver-99"

        requests_before = len(server.requests)
        with pytest.raises(ConcurrentModificationError):
            rollout_svc.rollback_rollout("r-concurrent-1")
        assert all(m == "GET" for m, _, _ in server.requests[requests_before:])
        assert store.get_snapshot("r-concurrent-1").status == "ACTIVE"


def test_api_failure_during_creation_and_publishing_masks_secrets(tmp_path: Path) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)

    # Failure during version creation
    server_create_fail = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    server_create_fail.fail_on_version_create = True
    store1 = SnapshotStore(db_path)
    with FlagsmithClient(
        settings, management_transport=httpx.MockTransport(server_create_fail.handler)
    ) as client1:
        SnapshotService(client1, store1).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-fail-create",
        )
        with pytest.raises(FlagsmithAPIError) as exc1:
            RolloutService(client1, store1).apply_rollout("r-fail-create")
    assert MGMT_KEY not in str(exc1.value)
    rec1 = store1.get_snapshot("r-fail-create")
    assert rec1 is not None
    assert rec1.status == "FAILED"
    assert rec1.applied_version_uuid is None
    assert rec1.last_error is not None and MGMT_KEY not in rec1.last_error

    # Failure during publishing
    server_pub_fail = MockFlagsmithV2Server(initial_states=[_default_state(False)])
    server_pub_fail.fail_on_publish_status = 500
    server_pub_fail.fail_on_publish_body = {"detail": f"Publish error {MGMT_KEY}"}
    store2 = SnapshotStore(tmp_path / "cp2.db")
    with FlagsmithClient(
        settings, management_transport=httpx.MockTransport(server_pub_fail.handler)
    ) as client2:
        SnapshotService(client2, store2).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-fail-pub",
        )
        with pytest.raises(FlagsmithAPIError) as exc2:
            RolloutService(client2, store2).apply_rollout("r-fail-pub", publish_immediately=False)
    assert MGMT_KEY not in str(exc2.value)
    rec2 = store2.get_snapshot("r-fail-pub")
    assert rec2 is not None
    assert rec2.status == "FAILED"
    assert rec2.applied_version_uuid is not None
    assert server_pub_fail.live_version_uuid == INITIAL_VERSION_UUID


def test_change_requests_unexpectedly_enabled__blocks_prewrite_and_publish(tmp_path: Path) -> None:
    db_path = tmp_path / "cp.db"
    settings = _settings(db_path)

    # Case A: Pre-write check sees minimum_change_request_approvals != None
    server_pre = MockFlagsmithV2Server(initial_states=[_default_state(False)], min_cr_approvals=1)
    store_pre = SnapshotStore(db_path)
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server_pre.handler)) as client:
        SnapshotService(client, store_pre).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-cr-pre",
        )
        with pytest.raises(ChangeRequestsEnabledError):
            RolloutService(client, store_pre).apply_rollout("r-cr-pre")
        assert [r for r in server_pre.requests if r[0] != "GET"] == []

    # Case B: Change Requests turned on between pre-write check and publish -> 409 change_requests_enabled
    server_race = MockFlagsmithV2Server(initial_states=[_default_state(False)], min_cr_approvals=None)
    server_race.fail_on_publish_status = 409
    server_race.fail_on_publish_body = {"detail": "change_requests_enabled"}
    store_race = SnapshotStore(tmp_path / "cp_race.db")
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server_race.handler)) as client2:
        SnapshotService(client2, store_race).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="r-cr-race",
        )
        with pytest.raises(ChangeRequestsEnabledError):
            RolloutService(client2, store_race).apply_rollout("r-cr-race")
    assert store_race.get_snapshot("r-cr-race").status == "FAILED"
    assert server_race.live_version_uuid == INITIAL_VERSION_UUID
