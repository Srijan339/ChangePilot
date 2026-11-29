"""Tests for Stage 1: read-only Flagsmith v2 snapshot capture and SQLite persistence."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import load_settings
from app.flagsmith_client import FlagsmithAPIError, FlagsmithAuthError, FlagsmithClient
from app.snapshot import SnapshotService
from app.store import DuplicateSnapshotError, SnapshotRecord, SnapshotStore
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_AUDIENCE,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_JWKS_URL,
)

MGMT_KEY = "org_master_key_secret_1234"
SERVER_ENV_KEY = "ser.server_env_key_secret_5678"
OPERATOR_TOKEN = "demo-operator-token-secret"

PROJECT_ID = 56933
ENV_ID = 121804
FEATURE_ID = 308080
LIVE_VERSION_UUID = "11111111-2222-3333-4444-555555555555"


def _settings(db_path: Path) -> Any:
    return load_settings(
        environ={
            "FLAGSMITH_MANAGEMENT_API_URL": "https://api.flagsmith.com",
            "FLAGSMITH_FLAGS_API_URL": "https://edge.api.flagsmith.com/api/v1",
            "FLAGSMITH_MANAGEMENT_API_KEY": MGMT_KEY,
            "FLAGSMITH_ENVIRONMENT_KEY": SERVER_ENV_KEY,
            "FLAGSMITH_PROJECT_ID": str(PROJECT_ID),
            "FLAGSMITH_ENVIRONMENT_API_KEY": "test_flagsmith_environment_key_NOT_REAL_123456789",
            "FLAGSMITH_ENVIRONMENT_ID": str(ENV_ID),
            "CHANGEPILOT_DB_PATH": str(db_path),
            "CHANGEPILOT_OPERATOR_TOKEN": OPERATOR_TOKEN,
            "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
            "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
            "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
        }
    )


def _default_feature_state(enabled: bool = False) -> dict[str, Any]:
    return {
        "id": 9001,
        "uuid": "aaaa0000-0000-0000-0000-000000000001",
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
        "custom_unknown_flagsmith_field": {"preserve": "me", "nested": [1, 2]},
    }


def _segment_override_state(
    *,
    state_id: int,
    segment_id: int,
    priority: int,
    enabled: bool,
    string_value: str = "Boolean / standard",
    mv_values: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "id": state_id,
        "uuid": f"bbbb0000-0000-0000-0000-{state_id:012d}",
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": {
            "id": 7000 + state_id,
            "segment": segment_id,
            "priority": priority,
            "uuid": f"cccc0000-0000-0000-0000-{segment_id:012d}",
        },
        "enabled": enabled,
        "feature_state_value": {
            "type": "unicode",
            "string_value": string_value,
            "integer_value": None,
            "boolean_value": None,
        },
        "multivariate_feature_state_values": mv_values if mv_values is not None else [],
        "extra_override_metadata": f"keep-{segment_id}",
    }


def _acme_segment(segment_id: int = 404, name: str = "changepilot-tenant-acme-corp") -> dict[str, Any]:
    return {
        "id": segment_id,
        "uuid": "dddd0000-0000-0000-0000-000000000404",
        "name": name,
        "description": "Existing segment",
        "project": PROJECT_ID,
        "rules": [
            {
                "type": "ALL",
                "rules": [
                    {
                        "type": "ANY",
                        "conditions": [
                            {
                                "operator": "EQUAL",
                                "property": "tenant_id",
                                "value": "acme-corp",
                            }
                        ],
                    }
                ],
            }
        ],
    }


def test_get_live_feature_version__paginated_response__returns_live_version(tmp_path: Path) -> None:
    settings = _settings(tmp_path / "cp.db")
    methods_seen: list[str] = []

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        methods_seen.append(request.method)
        assert request.method == "GET"
        if request.url.path == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/":
            if request.url.params.get("page") == "2":
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {
                                "uuid": LIVE_VERSION_UUID,
                                "published": True,
                                "is_live": True,
                                "live_from": "2026-11-28T10:00:00Z",
                            }
                        ],
                        "next": None,
                    },
                )
            assert request.url.params.get("is_live") == "true"
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"uuid": "00000000-0000-0000-0000-000000000000", "published": False, "is_live": False}
                    ],
                    "next": f"https://api.flagsmith.com/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/?page=2",
                },
            )
        return httpx.Response(404)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(mgmt_handler)) as client:
        version = client.get_live_feature_version(ENV_ID, FEATURE_ID)

    assert version["uuid"] == LIVE_VERSION_UUID
    assert version["is_live"] is True
    assert methods_seen == ["GET", "GET"]


def test_get_live_feature_version__missing_live_version__raises_api_error(tmp_path: Path) -> None:
    settings = _settings(tmp_path / "cp.db")

    def mgmt_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": [], "next": None})

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(mgmt_handler)) as client:
        with pytest.raises(FlagsmithAPIError, match="No live v2 feature version found"):
            client.get_live_feature_version(ENV_ID, FEATURE_ID)


def test_get_segment_by_name__substring_and_paginated__returns_exact_match_only(tmp_path: Path) -> None:
    settings = _settings(tmp_path / "cp.db")

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == f"/api/v1/projects/{PROJECT_ID}/segments/"
        if request.url.params.get("page") == "2":
            return httpx.Response(
                200,
                json={"results": [_acme_segment(segment_id=404)], "next": None},
            )
        return httpx.Response(
            200,
            json={
                "results": [_acme_segment(segment_id=403, name="changepilot-tenant-acme-corp-legacy")],
                "next": f"https://api.flagsmith.com/api/v1/projects/{PROJECT_ID}/segments/?page=2",
            },
        )

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(mgmt_handler)) as client:
        seg = client.get_segment_by_name("changepilot-tenant-acme-corp")
        missing = client.get_segment_by_name("nonexistent-segment")

    assert seg is not None
    assert seg["id"] == 404
    assert seg["name"] == "changepilot-tenant-acme-corp"
    assert missing is None


def test_capture_snapshot__multiple_overrides_and_existing_acme_segment__persists_and_retrieves(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "changepilot.db"
    settings = _settings(db_path)
    methods_seen: list[str] = []

    mv_payload = [{"id": 1, "multivariate_feature_option": 88, "percentage_allocation": 25.0}]
    feature_states = [
        _default_feature_state(enabled=False),
        _segment_override_state(state_id=9002, segment_id=301, priority=0, enabled=True, string_value="beta"),
        _segment_override_state(
            state_id=9003,
            segment_id=404,
            priority=1,
            enabled=False,
            string_value="Boolean / standard",
            mv_values=mv_payload,
        ),
    ]
    segments = [
        {
            "id": 301,
            "name": "beta_users",
            "rules": [{"type": "ALL", "rules": [], "conditions": []}],
        },
        _acme_segment(segment_id=404),
    ]

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        methods_seen.append(request.method)
        assert request.method == "GET"
        if request.url.path == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/":
            return httpx.Response(
                200,
                json={"results": [{"uuid": LIVE_VERSION_UUID, "published": True, "is_live": True}], "next": None},
            )
        if (
            request.url.path
            == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/{LIVE_VERSION_UUID}/featurestates/"
        ):
            return httpx.Response(200, json=feature_states)
        if request.url.path == f"/api/v1/projects/{PROJECT_ID}/segments/":
            return httpx.Response(200, json={"results": segments, "next": None})
        return httpx.Response(404)

    def flags_handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Unexpected Flags API call during Stage 1 snapshot: {request.method} {request.url}")

    store = SnapshotStore(db_path)
    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(mgmt_handler),
        flags_transport=httpx.MockTransport(flags_handler),
    ) as client:
        service = SnapshotService(client=client, store=store)
        summary = service.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="rollout-acme-001",
            requested_expiry_at="2026-11-28T22:00:00Z",
        )

    assert all(m == "GET" for m in methods_seen)
    assert summary.rollout_id == "rollout-acme-001"
    assert summary.status == "SNAPSHOT_CAPTURED"
    assert summary.previous_version_uuid == LIVE_VERSION_UUID
    assert summary.environment_default["enabled"] is False
    assert summary.environment_default["feature_state_value"]["string_value"] == "Boolean / standard"
    assert summary.environment_default["custom_unknown_flagsmith_field"] == {"preserve": "me", "nested": [1, 2]}
    assert len(summary.existing_segment_overrides) == 2

    # Existing segment must NOT be assumed to belong to ChangePilot
    assert summary.segment_ownership["segment_exists"] is True
    assert summary.segment_ownership["segment_id"] == 404
    assert summary.segment_ownership["owned_by_changepilot"] is False

    # Previous segment override for segment 404 captured verbatim
    assert summary.previous_segment_override is not None
    assert summary.previous_segment_override["id"] == 9003
    assert summary.previous_segment_override["feature_segment"]["priority"] == 1
    assert summary.previous_segment_override["multivariate_feature_state_values"] == mv_payload
    assert summary.previous_segment_override["extra_override_metadata"] == "keep-404"

    # Retrieve from a fresh SnapshotStore instance pointing at the same SQLite file
    reopened_store = SnapshotStore(db_path)
    loaded = reopened_store.get_snapshot("rollout-acme-001")
    assert loaded is not None
    assert loaded.previous_version_uuid == LIVE_VERSION_UUID
    assert loaded.previous_feature_states == feature_states
    assert loaded.previous_segment_override == feature_states[2]
    assert loaded.requested_expiry_at == "2026-11-28T22:00:00+00:00"

    reopened_service = SnapshotService(client=client, store=reopened_store)
    loaded_summary = reopened_service.get_snapshot_summary("rollout-acme-001")
    assert loaded_summary == summary

    # Verify zero secrets were written into SQLite anywhere
    with sqlite3.connect(db_path) as raw_conn:
        raw_db_text = json.dumps(raw_conn.execute("SELECT * FROM rollout_snapshots").fetchall())
    assert MGMT_KEY not in raw_db_text
    assert SERVER_ENV_KEY not in raw_db_text
    assert OPERATOR_TOKEN not in raw_db_text


def test_capture_snapshot__missing_acme_segment__records_none_override_and_not_existing(tmp_path: Path) -> None:
    db_path = tmp_path / "changepilot.db"
    settings = _settings(db_path)

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/":
            return httpx.Response(
                200,
                json={"results": [{"uuid": LIVE_VERSION_UUID, "published": True, "is_live": True}], "next": None},
            )
        if (
            request.url.path
            == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/{LIVE_VERSION_UUID}/featurestates/"
        ):
            return httpx.Response(200, json=[_default_feature_state(enabled=False)])
        if request.url.path == f"/api/v1/projects/{PROJECT_ID}/segments/":
            return httpx.Response(200, json={"results": [], "next": None})
        return httpx.Response(404)

    store = SnapshotStore(db_path)
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(mgmt_handler)) as client:
        service = SnapshotService(client=client, store=store)
        summary = service.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="rollout-acme-missing-seg",
        )

    assert summary.segment_ownership["segment_exists"] is False
    assert summary.segment_ownership["segment_id"] is None
    assert summary.segment_ownership["owned_by_changepilot"] is False
    assert summary.segment_ownership["target_segment_name"] == "changepilot-tenant-acme-corp"
    assert summary.previous_segment_override is None
    assert summary.existing_segment_overrides == []


def test_snapshot_store__duplicate_protection_and_credential_rejection(tmp_path: Path) -> None:
    db_path = tmp_path / "changepilot.db"
    settings = _settings(db_path)

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/":
            return httpx.Response(
                200,
                json={"results": [{"uuid": LIVE_VERSION_UUID, "published": True, "is_live": True}], "next": None},
            )
        if (
            request.url.path
            == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/{LIVE_VERSION_UUID}/featurestates/"
        ):
            return httpx.Response(200, json=[_default_feature_state(enabled=False)])
        if request.url.path == f"/api/v1/projects/{PROJECT_ID}/segments/":
            return httpx.Response(200, json={"results": [], "next": None})
        return httpx.Response(404)

    store = SnapshotStore(db_path)
    with FlagsmithClient(settings, management_transport=httpx.MockTransport(mgmt_handler)) as client:
        service = SnapshotService(client=client, store=store)
        first = service.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id="rollout-1",
        )

        # Duplicate rollout_id must fail without overwriting
        with pytest.raises(DuplicateSnapshotError):
            service.capture_snapshot(
                project_id=PROJECT_ID,
                environment_id=ENV_ID,
                feature_id=FEATURE_ID,
                tenant_id="acme-corp",
                rollout_id="rollout-1",
            )

        # Duplicate active target (same project/env/feature/tenant) with new rollout_id must also fail
        with pytest.raises(DuplicateSnapshotError):
            service.capture_snapshot(
                project_id=PROJECT_ID,
                environment_id=ENV_ID,
                feature_id=FEATURE_ID,
                tenant_id="acme-corp",
                rollout_id="rollout-2",
            )

        # Store-level direct insert of duplicate rollout_id must also fail
        original_record = store.get_snapshot("rollout-1")
        assert original_record is not None
        with pytest.raises(DuplicateSnapshotError):
            store.save_snapshot(original_record)

        # Separate tenant (northstar-ai) is unaffected and can capture its own snapshot
        second = service.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="northstar-ai",
            rollout_id="rollout-northstar-1",
        )
        assert second.tenant_id == "northstar-ai"
        assert store.get_snapshot("rollout-1") == original_record
        assert first.rollout_id == "rollout-1"

    # Reject saving credential-like values into SQLite
    bad_record = SnapshotRecord(
        rollout_id="rollout-bad-cred",
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        tenant_id="acme-corp",
        previous_version_uuid=LIVE_VERSION_UUID,
        previous_feature_states=[_default_feature_state(enabled=False)],
        previous_segment_override=None,
        segment_ownership={"flagsmith_environment_key": SERVER_ENV_KEY},
        requested_expiry_at=None,
        created_at="2026-11-28T10:00:00+00:00",
        status="ROLLED_BACK",
    )
    with pytest.raises(ValueError, match="forbidden credential field"):
        store.save_snapshot(bad_record)


@pytest.mark.parametrize(
    "scenario",
    [
        "non_json_versions",
        "bad_paginated_shape",
        "missing_version_uuid",
        "malformed_feature_state",
        "missing_env_default",
    ],
)
def test_snapshot_and_client__malformed_flagsmith_responses__raise_api_error(
    tmp_path: Path, scenario: str
) -> None:
    settings = _settings(tmp_path / "cp.db")
    store = SnapshotStore(tmp_path / "cp.db")

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/":
            if scenario == "non_json_versions":
                return httpx.Response(200, text="<html>not json</html>")
            if scenario == "bad_paginated_shape":
                return httpx.Response(200, json={"unexpected": "shape"})
            if scenario == "missing_version_uuid":
                return httpx.Response(200, json={"results": [{"is_live": True, "uuid": ""}], "next": None})
            return httpx.Response(
                200,
                json={"results": [{"uuid": LIVE_VERSION_UUID, "published": True, "is_live": True}], "next": None},
            )
        if (
            request.url.path
            == f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/{LIVE_VERSION_UUID}/featurestates/"
        ):
            if scenario == "malformed_feature_state":
                return httpx.Response(200, json=[{"enabled": "not-a-bool"}])
            if scenario == "missing_env_default":
                return httpx.Response(
                    200,
                    json=[_segment_override_state(state_id=9002, segment_id=301, priority=0, enabled=True)],
                )
        return httpx.Response(200, json={"results": [], "next": None})

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(mgmt_handler)) as client:
        service = SnapshotService(client=client, store=store)
        with pytest.raises(FlagsmithAPIError):
            service.capture_snapshot(
                project_id=PROJECT_ID,
                environment_id=ENV_ID,
                feature_id=FEATURE_ID,
                tenant_id="acme-corp",
            )


def test_flagsmith_client__timeout_and_auth_failure__masks_credentials(tmp_path: Path) -> None:
    settings = _settings(tmp_path / "cp.db")

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"Timed out calling Flagsmith with {MGMT_KEY}", request=request)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(timeout_handler)) as client:
        with pytest.raises(FlagsmithAPIError) as exc_info:
            client.get_live_feature_version(ENV_ID, FEATURE_ID)
    assert MGMT_KEY not in str(exc_info.value)
    assert "org_...1234" in str(exc_info.value)

    def auth_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"detail": f"Invalid key {MGMT_KEY}"})

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(auth_handler)) as client:
        with pytest.raises(FlagsmithAuthError) as auth_exc:
            client.list_project_segments()
    assert MGMT_KEY not in str(auth_exc.value)
    assert MGMT_KEY not in json.dumps(auth_exc.value.detail)
