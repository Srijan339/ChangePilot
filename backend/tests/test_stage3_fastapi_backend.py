"""Stage 3 FastAPI backend tests (TestClient + mocked Flagsmith Management & Flags APIs)."""

from __future__ import annotations

import copy
import json
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import ConfigurationError, load_settings
from app.flagsmith_client import FlagsmithClient, segment_may_match_tenant
from app.main import create_app
from app.store import SnapshotRecord, SnapshotStore
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_AUDIENCE,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_JWKS_URL,
    SHARED_MOCK_OIDC,
    approver_headers,
    operator_headers,
    requester_headers,
)
from tests.test_stage2_targeting_and_rollback import (
    ENV_API_KEY,
    ENV_ID,
    FEATURE_ID,
    INITIAL_VERSION_UUID,
    MGMT_KEY,
    OPERATOR_TOKEN,
    PROJECT_ID,
    SERVER_ENV_KEY,
    MockFlagsmithV2Server,
    _default_state,
)

FEATURE_NAME = "ai_assistant_enabled"
EXPLICIT_CORS_ORIGIN = "https://console.changepilot.local"


class FullMockFlagsmithServer(MockFlagsmithV2Server):
    """Extends MockFlagsmithV2Server with Project, Features, and live-state Flags API simulation."""

    def __init__(
        self,
        *,
        initial_states: list[dict[str, Any]] | None = None,
        initial_segments: list[dict[str, Any]] | None = None,
        min_cr_approvals: int | None = None,
        use_v2: bool = True,
    ) -> None:
        super().__init__(
            initial_states=initial_states,
            initial_segments=initial_segments,
            min_cr_approvals=min_cr_approvals,
            use_v2=use_v2,
        )
        self.flags_requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self.health_fail = False
        self.flags_health_fail = False
        self.forced_identity_results: dict[str, bool] = {}
        self.fail_on_rollback_once = False
        self.timeout_on_rollback = False

    def mgmt_handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/api/v1/projects/{PROJECT_ID}/" and request.method == "GET":
            if self.health_fail:
                return httpx.Response(503, text=f"Upstream error exposing {MGMT_KEY}")
            return httpx.Response(
                200,
                json={"id": PROJECT_ID, "name": "ChangePilot Demo Project"},
            )

        if (
            request.url.path == f"/api/v1/projects/{PROJECT_ID}/features/"
            and request.method == "GET"
        ):
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "id": FEATURE_ID,
                            "name": FEATURE_NAME,
                            "type": "STANDARD",
                            "project": PROJECT_ID,
                        }
                    ],
                    "next": None,
                },
            )

        versions_path = f"/api/v1/environments/{ENV_ID}/features/{FEATURE_ID}/versions/"
        if request.url.path == versions_path and request.method == "POST":
            body = json.loads(request.content.decode("utf-8")) if request.content else {}
            if body.get("segment_ids_to_delete_overrides") or "rollback" in str(body.get("description", "")).lower():
                if self.timeout_on_rollback:
                    raise httpx.ReadTimeout(
                        f"Timed out talking to Flagsmith with key {MGMT_KEY}", request=request
                    )
                if self.fail_on_rollback_once:
                    self.fail_on_rollback_once = False
                    return httpx.Response(
                        500, text=f"Transient Flagsmith rollback error leaking {MGMT_KEY}"
                    )

        return super().handler(request)

    def flags_handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        self.flags_requests.append((request.method, request.url.path, body))

        if request.url.path == "/api/v1/flags/" and request.method == "GET":
            if self.flags_health_fail:
                return httpx.Response(503, text=f"Flags edge outage with {SERVER_ENV_KEY}")
            live_states = self.versions[self.live_version_uuid]["feature_states"]
            env_default = next(fs for fs in live_states if fs.get("feature_segment") is None)
            return httpx.Response(
                200,
                json=[
                    {
                        "feature": {"id": FEATURE_ID, "name": FEATURE_NAME},
                        "enabled": bool(env_default["enabled"]),
                        "feature_state_value": env_default.get("feature_state_value"),
                    }
                ],
            )

        if request.url.path == "/api/v1/identities/" and request.method == "POST":
            assert body is not None
            identifier = str(body["identifier"])
            traits = {
                str(t["trait_key"]): t["trait_value"]
                for t in body.get("traits", [])
                if isinstance(t, dict)
            }
            tenant_val = str(traits.get("tenant_id", identifier))

            if tenant_val in self.forced_identity_results:
                enabled = self.forced_identity_results[tenant_val]
            else:
                enabled = self._evaluate_live_for_tenant(tenant_val)

            return httpx.Response(
                200,
                json={
                    "identifier": identifier,
                    "flags": [
                        {
                            "feature": {"id": FEATURE_ID, "name": FEATURE_NAME},
                            "enabled": enabled,
                            "feature_state_value": None,
                        }
                    ],
                },
            )

        return httpx.Response(404, json={"detail": f"Unmocked flags endpoint {request.url.path}"})

    def _evaluate_live_for_tenant(self, tenant_id: str) -> bool:
        live_states = self.versions[self.live_version_uuid]["feature_states"]
        env_default = next(fs for fs in live_states if fs.get("feature_segment") is None)
        overrides = [fs for fs in live_states if fs.get("feature_segment") is not None]
        overrides.sort(key=lambda fs: int(fs["feature_segment"].get("priority", 0)))
        seg_by_id = {int(s["id"]): s for s in self.segments}
        for fs in overrides:
            seg = seg_by_id.get(int(fs["feature_segment"]["segment"]))
            if seg is None:
                continue
            may_match, _ = segment_may_match_tenant(seg, tenant_id)
            if may_match:
                return bool(fs["enabled"])
        return bool(env_default["enabled"])


def _future_expiry_iso(hours: int = 4) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()


def _past_expiry_iso(hours: int = 2) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


def _build_settings(
    db_path: Path,
    *,
    allow_self_approval: bool = False,
    cors_origins: str = EXPLICIT_CORS_ORIGIN,
    environment: str = "production",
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
            "CHANGEPILOT_CORS_ORIGINS": cors_origins,
            "CHANGEPILOT_ALLOW_SELF_APPROVAL": "true" if allow_self_approval else "false",
            "CHANGEPILOT_ENV": environment,
            "CHANGEPILOT_AUTH_MODE": "oidc",
            "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
            "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
            "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
        }
    )


def _auth_headers(token: str | None = None) -> dict[str, str]:
    if token is not None:
        return {"Authorization": f"Bearer {token}"}
    return operator_headers()


def _make_test_client(
    tmp_path: Path,
    server: FullMockFlagsmithServer,
    *,
    allow_self_approval: bool = False,
) -> tuple[TestClient, SnapshotStore, Any]:
    db_path = tmp_path / "stage3.db"
    settings = _build_settings(db_path, allow_self_approval=allow_self_approval)
    app = create_app(
        settings=settings,
        client_factory=lambda s: FlagsmithClient(
            s,
            management_transport=httpx.MockTransport(server.mgmt_handler),
            flags_transport=httpx.MockTransport(server.flags_handler),
        ),
        jwks_transport=SHARED_MOCK_OIDC.jwks_transport,
    )
    return TestClient(app), app.state.store, settings


def _valid_create_payload(
    *,
    tenant_id: str = "acme-corp",
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "tenant_id": tenant_id,
        "feature_name": FEATURE_NAME,
        "desired_enabled": True,
        "requested_expiry_at": _future_expiry_iso(4),
        "reason": f"Enable AI Assistant trial for {tenant_id}",
    }
    if idempotency_key is not None:
        body["idempotency_key"] = idempotency_key
    return body


def test_health_endpoint__healthy_and_degraded_never_leak_secrets(tmp_path: Path) -> None:
    server = FullMockFlagsmithServer()
    client, _, _ = _make_test_client(tmp_path, server)

    # Public /health exposes sanitized liveness only (zero DB counts, URLs, flags, project/env IDs)
    resp = client.get("/api/v1/health", headers={"Origin": EXPLICIT_CORS_ORIGIN})
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == EXPLICIT_CORS_ORIGIN
    assert resp.json() == {"status": "ok"}

    # Detailed readiness endpoint requires OPERATOR or ADMIN role
    assert client.get("/api/v1/health/ready").status_code == 401
    assert client.get("/api/v1/health/ready", headers=requester_headers()).status_code == 403

    ready_resp = client.get("/api/v1/health/ready", headers=operator_headers())
    assert ready_resp.status_code == 200
    data = ready_resp.json()
    assert data["status"] == "ok"
    assert data["database"]["connected"] is True
    assert data["flagsmith"]["connected"] is True
    assert data["flagsmith"]["versioning_mode"] == "v2"
    assert data["configuration"]["management_api_key_configured"] is True
    assert data["configuration"]["environment_key_configured"] is True
    assert data["configuration"]["auth_mode"] == "oidc"
    assert data["configuration"]["oidc_configured"] is True

    raw_text = json.dumps(data)
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
        assert secret not in raw_text

    # Degraded mode when Flagsmith fails: still returns masked error and zero secrets
    server.health_fail = True
    server.flags_health_fail = True
    degraded = client.get("/api/v1/health/ready", headers=operator_headers())
    assert degraded.status_code == 200
    degraded_data = degraded.json()
    assert degraded_data["status"] == "degraded"
    assert degraded_data["flagsmith"]["connected"] is False
    degraded_text = json.dumps(degraded_data)
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN, ENV_API_KEY):
        assert secret not in degraded_text


def test_cors_wildcard_rejected_in_config(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="Wildcard"):
        _build_settings(tmp_path / "cors.db", cors_origins="*")


def test_request_creation_validation_and_invalid_expiry(tmp_path: Path) -> None:
    server = FullMockFlagsmithServer()
    client, store, _ = _make_test_client(tmp_path, server)

    # Create using feature_name (authenticated REQUESTER principal)
    resp = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(),
        headers=requester_headers(),
    )
    assert resp.status_code == 201
    created = resp.json()
    assert created["status"] == "PENDING_APPROVAL"
    assert created["feature_id"] == FEATURE_ID
    assert created["feature_name"] == FEATURE_NAME
    assert created["tenant_id"] == "acme-corp"
    assert created["actor_key"] == f"{DEFAULT_OIDC_ISSUER}|alice-sub"
    assert created["identity_verified"] is True

    # Creating a request must never write to Flagsmith
    assert not [r for r in server.requests if r[0] != "GET"]

    # Retrieve single & list
    got = client.get(f"/api/v1/requests/{created['request_id']}", headers=requester_headers())
    assert got.status_code == 200
    assert got.json()["request_id"] == created["request_id"]

    listed = client.get("/api/v1/requests?tenant_id=acme-corp", headers=requester_headers())
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    # Invalid expiry dates (past, naive timezone, malformed)
    for bad_expiry in (
        _past_expiry_iso(1),
        "2030-01-01T12:00:00",  # missing timezone offset
        "not-a-timestamp",
    ):
        bad_payload = _valid_create_payload(tenant_id="northstar-ai")
        bad_payload["requested_expiry_at"] = bad_expiry
        bad_resp = client.post("/api/v1/requests", json=bad_payload, headers=requester_headers())
        assert bad_resp.status_code == 422
        assert bad_resp.json()["error"]["code"] == "VALIDATION_ERROR"

    # Nonexistent feature -> 404
    missing_feat = _valid_create_payload(tenant_id="northstar-ai")
    missing_feat["feature_name"] = "nonexistent_flag"
    nf_resp = client.post("/api/v1/requests", json=missing_feat, headers=requester_headers(tenant_id="northstar-ai"))
    assert nf_resp.status_code == 404

    # Bad tenant_id -> 422
    bad_tenant = _valid_create_payload(tenant_id="acme*corp")
    bt_resp = client.post("/api/v1/requests", json=bad_tenant, headers=requester_headers())
    assert bt_resp.status_code == 422

    # Ensure zero rollout snapshots were created just from request creation
    assert store.list_snapshots() == []


def test_preview_readonly_and_detects_priority_shadowing(tmp_path: Path) -> None:
    # Higher-priority enterprise segment blocks safe rollout -> preview must report can_apply=False cleanly
    enterprise_seg = {
        "id": 310,
        "name": "enterprise_plan",
        "rules": [
            {
                "type": "ALL",
                "conditions": [{"operator": "EQUAL", "property": "plan", "value": "enterprise"}],
            }
        ],
    }
    higher_override = {
        "id": 910,
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": {"id": 911, "segment": 310, "priority": 0},
        "enabled": False,
        "feature_state_value": _default_state(False)["feature_state_value"],
        "multivariate_feature_state_values": [],
    }
    server = FullMockFlagsmithServer(
        initial_states=[_default_state(False), higher_override],
        initial_segments=[enterprise_seg],
    )
    client, store, _ = _make_test_client(tmp_path, server)

    create_resp = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(),
        headers=requester_headers(),
    )
    req_id = create_resp.json()["request_id"]

    preview_resp = client.post(
        f"/api/v1/requests/{req_id}/preview",
        json={"control_tenant_id": "northstar-ai"},
        headers=requester_headers(),
    )
    assert preview_resp.status_code == 200
    preview = preview_resp.json()
    assert preview["can_apply"] is False
    assert any("enterprise_plan" in msg for msg in preview["blocking_reasons"])
    assert preview["environment_default_enabled"] is False
    assert preview["live_version_uuid"] == INITIAL_VERSION_UUID
    # Read-only guarantee: zero writes to Flagsmith Management API
    assert not [r for r in server.requests if r[0] != "GET"]
    assert store.list_snapshots() == []


def test_approval_rejection_self_approval_and_conflict_guards(tmp_path: Path) -> None:
    server = FullMockFlagsmithServer()
    client, _, _ = _make_test_client(tmp_path, server, allow_self_approval=False)

    alice_dual = SHARED_MOCK_OIDC.headers_for(
        "alice-sub",
        ["REQUESTER", "APPROVER"],
        email="alice@acme.io",
        name="Alice",
    )
    req_id = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(),
        headers=requester_headers("alice-sub"),
    ).json()["request_id"]

    # Self-approval rejected under default strict policy using verified (issuer, sub)
    self_approve = client.post(
        f"/api/v1/requests/{req_id}/approve",
        json={"reason": "Self approving"},
        headers=alice_dual,
    )
    assert self_approve.status_code == 403
    assert self_approve.json()["error"]["code"] == "SELF_APPROVAL_FORBIDDEN"

    # Different approver succeeds, does NOT touch Flagsmith writes
    approved = client.post(
        f"/api/v1/requests/{req_id}/approve",
        json={"reason": "Verified rollout scope"},
        headers=approver_headers("bob-sub"),
    )
    assert approved.status_code == 200
    approved_data = approved.json()
    assert approved_data["status"] == "APPROVED"
    assert approved_data["approval_decision"]["approver_id"] == f"{DEFAULT_OIDC_ISSUER}|bob-sub"
    assert approved_data["approval_decision"]["identity_verified"] is True
    assert not [r for r in server.requests if r[0] != "GET"]

    # Duplicate approval and conflicting rejection both blocked (409)
    dup_approve = client.post(
        f"/api/v1/requests/{req_id}/approve",
        json={"reason": "Second approve"},
        headers=approver_headers("carol-sub"),
    )
    assert dup_approve.status_code == 409

    conflict_reject = client.post(
        f"/api/v1/requests/{req_id}/reject",
        json={"reason": "Conflicting reject"},
        headers=approver_headers("carol-sub"),
    )
    assert conflict_reject.status_code == 409

    # Rejection workflow works and blocks subsequent approve
    req_id_2 = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(tenant_id="northstar-ai"),
        headers=requester_headers("alice-sub", tenant_id="northstar-ai"),
    ).json()["request_id"]
    rejected = client.post(
        f"/api/v1/requests/{req_id_2}/reject",
        json={"reason": "Outside maintenance window"},
        headers=approver_headers("bob-sub", tenant_id="northstar-ai"),
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "REJECTED"

    # Explicit self-approval policy permits self-approval when configured
    server_sa = FullMockFlagsmithServer()
    sa_client, _, _ = _make_test_client(tmp_path / "sa", server_sa, allow_self_approval=True)
    sa_req_id = sa_client.post(
        "/api/v1/requests",
        json=_valid_create_payload(),
        headers=alice_dual,
    ).json()["request_id"]
    sa_ok = sa_client.post(
        f"/api/v1/requests/{sa_req_id}/approve",
        json={"reason": "Solo on-call override permitted"},
        headers=alice_dual,
    )
    assert sa_ok.status_code == 200
    assert sa_ok.json()["approval_decision"]["policy_self_approval_allowed"] is True


def test_unauthorized_mutations_and_applying_unapproved_request(tmp_path: Path) -> None:
    server = FullMockFlagsmithServer()
    client, _, _ = _make_test_client(tmp_path, server)

    # All mutation endpoints reject missing/bad bearer token
    for method, path, body in (
        ("POST", "/api/v1/requests", _valid_create_payload()),
        ("POST", "/api/v1/requests/fake-id/preview", {}),
        ("POST", "/api/v1/requests/fake-id/approve", {"reason": "ok ok"}),
        ("POST", "/api/v1/requests/fake-id/reject", {"reason": "no no"}),
        ("POST", "/api/v1/requests/fake-id/apply", {}),
        ("POST", "/api/v1/rollouts/fake-rollout/verify", {}),
        (
            "POST",
            "/api/v1/rollouts/fake-rollout/rollback",
            {"reason": "revert", "confirm_rollback": True},
        ),
    ):
        no_auth = client.request(method, path, json=body)
        assert no_auth.status_code == 401
        bad_auth = client.request(method, path, json=body, headers=_auth_headers("wrong-token"))
        assert bad_auth.status_code == 401

    # Create pending request and verify applying unapproved request returns 409
    req_id = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(),
        headers=requester_headers(),
    ).json()["request_id"]
    unapproved_apply = client.post(f"/api/v1/requests/{req_id}/apply", headers=operator_headers())
    assert unapproved_apply.status_code == 409
    assert unapproved_apply.json()["error"]["code"] == "STATE_CONFLICT"
    assert not [r for r in server.requests if r[0] != "GET"]


def test_full_apply_verify_rollback_and_audit_lifecycle(tmp_path: Path) -> None:
    server = FullMockFlagsmithServer()
    client, store, _ = _make_test_client(tmp_path, server)

    # Pre-seed an unrelated Stage 1 snapshot row in DB to confirm apply never reuses it
    store.save_snapshot(
        SnapshotRecord(
            rollout_id="stage1-live-validation-preserved",
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="other-tenant",
            previous_version_uuid=INITIAL_VERSION_UUID,
            previous_feature_states=[_default_state(False)],
            previous_segment_override=None,
            segment_ownership={"target_segment_name": "changepilot-tenant-other-tenant", "segment_exists": False},
            requested_expiry_at=None,
            created_at="2026-11-28T16:44:21+00:00",
            status="ROLLED_BACK",
        )
    )

    # 1. Create -> Preview -> Approve
    req_id = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(),
        headers=requester_headers("alice-sub"),
    ).json()["request_id"]

    preview = client.post(f"/api/v1/requests/{req_id}/preview", headers=requester_headers("alice-sub"))
    assert preview.status_code == 200
    assert preview.json()["can_apply"] is True

    approve = client.post(
        f"/api/v1/requests/{req_id}/approve",
        json={"reason": "Approved for acme-corp"},
        headers=approver_headers("bob-sub"),
    )
    assert approve.status_code == 200

    # 2. Apply -> captures fresh snapshot + publishes v2 + verifies target (True) & control (False)
    apply_resp = client.post(
        f"/api/v1/requests/{req_id}/apply",
        json={"control_tenant_id": "northstar-ai"},
        headers=operator_headers("charlie-sub"),
    )
    assert apply_resp.status_code == 200
    applied = apply_resp.json()
    rollout_id = applied["rollout"]["rollout_id"]
    assert rollout_id != "stage1-live-validation-preserved"
    assert rollout_id.startswith("cp-")
    assert applied["rollout"]["status"] == "ACTIVE"
    assert applied["rollout"]["request_id"] == req_id
    assert applied["verification"]["verified"] is True
    assert applied["verification"]["management_verified"] is True
    assert applied["verification"]["target_evaluation"]["actual_enabled"] is True
    assert applied["verification"]["target_evaluation"]["matches_expected"] is True
    assert applied["verification"]["control_evaluation"]["actual_enabled"] is False
    assert applied["verification"]["control_evaluation"]["matches_expected"] is True

    # 3. Dedicated verify endpoint + rollouts list/get
    verify_resp = client.post(
        f"/api/v1/rollouts/{rollout_id}/verify",
        json={},
        headers=operator_headers("charlie-sub"),
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verified"] is True

    rollout_get = client.get(f"/api/v1/rollouts/{rollout_id}", headers=operator_headers("charlie-sub"))
    assert rollout_get.status_code == 200
    assert rollout_get.json()["status"] == "ACTIVE"

    # 4. Rollback authorization guard: confirm_rollback=False -> 403
    unconfirmed_rb = client.post(
        f"/api/v1/rollouts/{rollout_id}/rollback",
        json={
            "reason": "Testing missing confirmation",
            "confirm_rollback": False,
        },
        headers=operator_headers("charlie-sub"),
    )
    assert unconfirmed_rb.status_code == 403
    assert unconfirmed_rb.json()["error"]["code"] == "ROLLBACK_AUTHORIZATION_REQUIRED"

    # 5. Rollback failure preserves ROLLBACK_FAILED recoverable state, retry succeeds
    server.fail_on_rollback_once = True
    failed_rb = client.post(
        f"/api/v1/rollouts/{rollout_id}/rollback",
        json={
            "reason": "Trial ended early",
            "confirm_rollback": True,
        },
        headers=operator_headers("charlie-sub"),
    )
    assert failed_rb.status_code == 502
    assert store.get_snapshot(rollout_id).status == "ROLLBACK_FAILED"

    retry_rb = client.post(
        f"/api/v1/rollouts/{rollout_id}/rollback",
        json={
            "reason": "Retry rollback after transient Flagsmith error",
            "confirm_rollback": True,
        },
        headers=operator_headers("charlie-sub"),
    )
    assert retry_rb.status_code == 200
    rb_data = retry_rb.json()
    assert rb_data["rollout"]["status"] == "ROLLED_BACK"
    assert rb_data["verification"]["verified"] is True
    assert rb_data["verification"]["target_evaluation"]["actual_enabled"] is False
    assert rb_data["verification"]["control_evaluation"]["actual_enabled"] is False

    # 6. Audit timeline covers entire lifecycle chronologically
    audit_resp = client.get(f"/api/v1/audit/{rollout_id}", headers=operator_headers("charlie-sub"))
    assert audit_resp.status_code == 200
    event_types = [e["event_type"] for e in audit_resp.json()]
    for expected_evt in (
        "REQUEST_CREATED",
        "REQUEST_PREVIEWED",
        "REQUEST_APPROVED",
        "SNAPSHOT_CAPTURED",
        "ROLLOUT_APPLY_ATTEMPTED",
        "ROLLOUT_APPLIED",
        "ROLLOUT_VERIFIED",
        "ROLLBACK_ATTEMPTED",
        "ROLLBACK_FAILED",
        "ROLLBACK_SUCCEEDED",
        "RESTORATION_VERIFIED",
    ):
        assert expected_evt in event_types


def test_verification_failure_never_reports_success_and_preserves_recoverable_state(
    tmp_path: Path,
) -> None:
    server = FullMockFlagsmithServer()
    client, store, _ = _make_test_client(tmp_path, server)

    req_id = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(),
        headers=requester_headers("alice-sub"),
    ).json()["request_id"]
    client.post(
        f"/api/v1/requests/{req_id}/approve",
        json={"reason": "Approve rollout"},
        headers=approver_headers("bob-sub"),
    )

    # Management API returns HTTP 200, but Flags API falsely reports control tenant is True!
    server.forced_identity_results["northstar-ai"] = True
    apply_resp = client.post(f"/api/v1/requests/{req_id}/apply", headers=operator_headers("charlie-sub"))
    assert apply_resp.status_code == 502
    err = apply_resp.json()["error"]
    assert err["code"] == "VERIFICATION_FAILED"
    assert err["details"]["verified"] is False
    assert err["details"]["control_evaluation"]["matches_expected"] is False

    req_after = store.get_change_request(req_id)
    assert req_after is not None and req_after.status == "UNCERTAIN"
    snap_after = store.get_snapshot(req_after.rollout_id)
    assert snap_after is not None and snap_after.status == "ROLLBACK_PENDING"

    # Rollback timeout preserves ROLLBACK_UNCERTAIN
    server.forced_identity_results.clear()
    server.timeout_on_rollback = True
    rb_timeout = client.post(
        f"/api/v1/rollouts/{snap_after.rollout_id}/rollback",
        json={"reason": "Emergency revert", "confirm_rollback": True},
        headers=operator_headers("charlie-sub"),
    )
    assert rb_timeout.status_code == 502
    assert store.get_snapshot(snap_after.rollout_id).status == "ROLLBACK_UNCERTAIN"


def test_secret_leakage_prevention_across_responses_and_sqlite(tmp_path: Path) -> None:
    server = FullMockFlagsmithServer()
    server.fail_on_version_create = True  # Returns MGMT_KEY in mocked upstream HTTP 500 body
    client, _, settings = _make_test_client(tmp_path, server)

    # Attempt to embed secret strings in request metadata and observe masked responses + DB
    payload = _valid_create_payload()
    payload["reason"] = f"Incident check with {SERVER_ENV_KEY} and {MGMT_KEY}"
    create_resp = client.post("/api/v1/requests", json=payload, headers=requester_headers("alice-sub"))
    assert create_resp.status_code == 201
    create_text = json.dumps(create_resp.json())
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN):
        assert secret not in create_text

    req_id = create_resp.json()["request_id"]
    client.post(
        f"/api/v1/requests/{req_id}/approve",
        json={"reason": f"Checked {MGMT_KEY}"},
        headers=approver_headers("bob-sub"),
    )
    apply_resp = client.post(f"/api/v1/requests/{req_id}/apply", headers=operator_headers("charlie-sub"))
    assert apply_resp.status_code == 502
    apply_text = json.dumps(apply_resp.json())
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN):
        assert secret not in apply_text

    audit_resp = client.get("/api/v1/audit", headers=operator_headers("charlie-sub"))
    audit_text = json.dumps(audit_resp.json())
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN):
        assert secret not in audit_text

    # Inspect raw SQLite bytes directly to confirm zero unmasked secrets stored on disk
    with sqlite3.connect(settings.db_path) as conn:
        dump = "\n".join(str(row) for tbl in ("change_requests", "approval_decisions", "audit_events", "rollout_snapshots") for row in conn.execute(f"SELECT * FROM {tbl}").fetchall())
    for secret in (MGMT_KEY, SERVER_ENV_KEY, OPERATOR_TOKEN):
        assert secret not in dump


def test_duplicate_requests_and_concurrent_mutations(tmp_path: Path) -> None:
    server = FullMockFlagsmithServer()
    client, _, _ = _make_test_client(tmp_path, server)

    # Sequential duplicate request for same open tenant/feature scope -> 409
    r1 = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(idempotency_key="idem-key-1"),
        headers=requester_headers("alice-sub"),
    )
    assert r1.status_code == 201
    r_dup = client.post(
        "/api/v1/requests",
        json=_valid_create_payload(idempotency_key="idem-key-2"),
        headers=requester_headers("alice-sub"),
    )
    assert r_dup.status_code == 409
    assert r_dup.json()["error"]["code"] == "DUPLICATE_CONFLICT"

    # Concurrent duplicate creation threads on another tenant
    def _create_parallel(idx: int) -> int:
        resp = client.post(
            "/api/v1/requests",
            json=_valid_create_payload(
                tenant_id="globex-inc",
                idempotency_key=f"globex-{idx}",
            ),
            headers=requester_headers("alice-sub", tenant_id="globex-inc"),
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        create_codes = list(pool.map(_create_parallel, range(4)))
    assert sorted(create_codes) == [201, 409, 409, 409]

    req_id = r1.json()["request_id"]

    # Concurrent conflicting approve vs reject race -> exactly one 200, others 409
    def _decide(action: str) -> int:
        resp = client.post(
            f"/api/v1/requests/{req_id}/{action}",
            json={"reason": f"Concurrent {action}"},
            headers=approver_headers(f"reviewer-{action}-sub"),
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        decision_codes = list(pool.map(_decide, ["approve", "reject", "approve", "reject"]))
    assert decision_codes.count(200) == 1
    assert decision_codes.count(409) == 3

    # Ensure we test concurrent /apply on an APPROVED request
    globex_req = next(
        item
        for item in client.get("/api/v1/requests?tenant_id=globex-inc", headers=requester_headers("alice-sub", tenant_id="globex-inc")).json()
    )
    client.post(
        f"/api/v1/requests/{globex_req['request_id']}/approve",
        json={"reason": "Approved for concurrent apply test"},
        headers=approver_headers("bob-sub", tenant_id="globex-inc"),
    )

    def _apply_parallel(_: int) -> int:
        return client.post(
            f"/api/v1/requests/{globex_req['request_id']}/apply",
            headers=operator_headers("charlie-sub", tenant_id="globex-inc"),
        ).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        apply_codes = list(pool.map(_apply_parallel, range(4)))
    assert sorted(apply_codes) == [200, 409, 409, 409]
    version_posts = [r for r in server.requests if r[0] == "POST" and "/versions/" in r[1]]
    assert len(version_posts) == 1
