"""Stage 7B security tests: OIDC/JWT verification, RBAC, server-derived attribution, and isolation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import sqlite3
import sys
import time
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import ConfigurationError, load_settings
from app.flagsmith_client import FlagsmithClient
from app.main import create_app, _create_local_development_app
from app.security import AuthorizationError, WORKER_SERVICE_PRINCIPAL, make_development_principal, Role
from app.store import (
    SnapshotRecord,
    SnapshotStore,
    _row_to_audit_event,
    _row_to_approval_decision,
    _row_to_change_request,
)
from app.worker.expiry_worker import ExpiryWorker
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_AUDIENCE,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_JWKS_URL,
    MockOIDCProvider,
    SHARED_MOCK_OIDC,
    admin_headers,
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
    _default_state,
)
from tests.test_stage3_fastapi_backend import FEATURE_NAME, FullMockFlagsmithServer
from tests.test_stage4_expiry_worker import (
    Stage4MockFlagsmithServer,
    _client_factory,
    _seed_active_rollout,
)


def _oidc_env(
    db_path: Path,
    *,
    environment: str = "production",
    allow_self_approval: bool = False,
    cors_origins: str = "http://localhost:3000",
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env = {
        "FLAGSMITH_MANAGEMENT_API_URL": "https://api.flagsmith.com",
        "FLAGSMITH_FLAGS_API_URL": "https://edge.api.flagsmith.com/api/v1",
        "FLAGSMITH_MANAGEMENT_API_KEY": MGMT_KEY,
        "FLAGSMITH_ENVIRONMENT_KEY": SERVER_ENV_KEY,
        "FLAGSMITH_PROJECT_ID": str(PROJECT_ID),
        "FLAGSMITH_ENVIRONMENT_API_KEY": ENV_API_KEY,
        "FLAGSMITH_ENVIRONMENT_ID": str(ENV_ID),
        "CHANGEPILOT_DB_PATH": str(db_path),
        "CHANGEPILOT_ENV": environment,
        "CHANGEPILOT_CORS_ORIGINS": cors_origins,
        "CHANGEPILOT_ALLOW_SELF_APPROVAL": "true" if allow_self_approval else "false",
        "CHANGEPILOT_WORKER_ENABLED": "false",
        "CHANGEPILOT_AUTH_MODE": "oidc",
        "CHANGEPILOT_AUTH_REQUIRED": "true",
        "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
        "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
        "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
    }
    if extra:
        env.update(extra)
    return env


def _make_oidc_app_and_client(
    tmp_path: Path,
    *,
    provider: MockOIDCProvider | None = None,
    server: Stage4MockFlagsmithServer | None = None,
    allow_self_approval: bool = False,
    extra_env: dict[str, str] | None = None,
) -> tuple[TestClient, Any, Stage4MockFlagsmithServer, MockOIDCProvider]:
    oidc = provider or MockOIDCProvider()
    srv = server or Stage4MockFlagsmithServer()
    settings = load_settings(
        environ=_oidc_env(
            tmp_path / "stage7b.db",
            allow_self_approval=allow_self_approval,
            extra=extra_env,
        )
    )
    app = create_app(
        settings=settings,
        client_factory=_client_factory(srv),
        start_worker=False,
        jwks_transport=oidc.jwks_transport,
    )
    return TestClient(app), app, srv, oidc


# ---------------------------------------------------------------------------
# 1. JWT / OIDC Signature, Claims, JWKS Caching & Fail-Closed Behavior
# ---------------------------------------------------------------------------


def test_oidc_jwt_validation_algorithms_claims_and_fail_closed(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    client, _, _, oidc = _make_oidc_app_and_client(tmp_path)

    # Valid RS256, PS256, ES256 tokens all authenticate and verify identity
    for alg, use_ec in (("RS256", False), ("PS256", False), ("ES256", True)):
        tok = oidc.sign_jwt(sub=f"user-{alg}", roles=["REQUESTER"], alg=alg, use_ec=use_ec)
        resp = client.get("/api/v1/requests", headers={"Authorization": f"Bearer {tok}"})
        assert resp.status_code == 200

    # JWKS endpoint was cached cleanly across all requests sharing known kids
    assert oidc.jwks_requests == 1

    # Reject missing, malformed, static fallback, and crafted JWT failure vectors
    future_exp = int(time.time()) + 300
    past_exp = int(time.time()) - 120
    future_nbf = int(time.time()) + 120

    bad_tokens = [
        None,
        "",
        "not-even-a-jwt",
        OPERATOR_TOKEN,  # Static token fallback MUST fail in OIDC/production
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], alg="none", header_overrides={"alg": "none"}),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], header_overrides={"alg": "HS256"}),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], typ="Refresh"),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], claims={"token_use": "refresh"}),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], tamper_signature=True),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], exp=past_exp),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], nbf=future_nbf),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], issuer="https://evil.example.com"),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], audience="other-api"),
        oidc.sign_jwt(roles=["OPERATOR"], omit_sub=True),
        oidc.sign_jwt(sub="   ", roles=["OPERATOR"]),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], omit_exp=True),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], kid="missing-kid"),
        oidc.sign_jwt(sub="u1", roles=["OPERATOR"], exp=future_exp, header_overrides={"kid": ""}),
    ]

    for bad_tok in bad_tokens:
        headers = {"Authorization": f"Bearer {bad_tok}"} if bad_tok is not None else {}
        r = client.get("/api/v1/requests", headers=headers)
        assert r.status_code == 401
        assert r.json()["error"]["code"] == "UNAUTHORIZED"
        if bad_tok:
            assert bad_tok not in r.text

    # No raw JWT token leaked in logs
    log_text = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "eyJ" not in log_text


def test_jwks_key_rotation_and_unavailable_endpoint_fail_closed(tmp_path: Path) -> None:
    provider = MockOIDCProvider()
    client, _, _, oidc = _make_oidc_app_and_client(tmp_path, provider=provider)

    # Prime initial cache with kid-1
    tok1 = oidc.sign_jwt(sub="alice-1", roles=["REQUESTER"])
    assert client.get("/api/v1/requests", headers={"Authorization": f"Bearer {tok1}"}).status_code == 200

    # Key rotation at IdP + new fresh cache expiry window -> rotated kid succeeds seamlessly
    oidc.rotate_rsa_key()
    client_rot, _, _, _ = _make_oidc_app_and_client(tmp_path / "rot", provider=oidc)
    tok2 = oidc.sign_jwt(sub="alice-1", roles=["REQUESTER"], use_rotated_rsa=True)
    assert client_rot.get("/api/v1/requests", headers={"Authorization": f"Bearer {tok2}"}).status_code == 200

    # JWKS endpoint HTTP 500 or read timeout with empty cache MUST fail closed -> 401
    for mode in ("http500", "timeout", "bad_json"):
        down_provider = MockOIDCProvider()
        if mode == "http500":
            down_provider.fail_status = 500
        elif mode == "timeout":
            down_provider.timeout_on_fetch = True
        else:
            down_provider.malformed_jwks_body = b"{not-json"

        down_client, _, _, _ = _make_oidc_app_and_client(tmp_path / mode, provider=down_provider)
        tok = down_provider.sign_jwt(sub="alice", roles=["OPERATOR"])
        res = down_client.get("/api/v1/requests", headers={"Authorization": f"Bearer {tok}"})
        assert res.status_code == 401


# ---------------------------------------------------------------------------
# 2. RBAC Role Matrix & Explicit Claim Mapping
# ---------------------------------------------------------------------------


def test_rbac_endpoint_permissions_and_unknown_roles_fail_closed(tmp_path: Path) -> None:
    client, _, _, oidc = _make_oidc_app_and_client(tmp_path)

    req_hdr = oidc.headers_for("alice-sub", ["REQUESTER"])
    app_hdr = oidc.headers_for("bob-sub", ["APPROVER"])
    op_hdr = oidc.headers_for("charlie-sub", ["OPERATOR"])
    adm_hdr = oidc.headers_for("admin-sub", ["ADMIN"])
    none_hdr = oidc.headers_for("nobody-sub", [])
    bogus_hdr = oidc.headers_for("bogus-sub", ["SUPERUSER", "GUEST"])
    malformed_hdr = {
        "Authorization": f"Bearer {oidc.sign_jwt(sub='bad-claims', claims={'roles': {'nested': 123}})}"
    }

    create_body = {
        "tenant_id": "acme-corp",
        "feature_name": FEATURE_NAME,
        "desired_enabled": True,
        "requested_expiry_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
        "reason": "RBAC validation test",
    }

    # POST /requests -> ONLY REQUESTER
    for denied in (app_hdr, op_hdr, adm_hdr, none_hdr, bogus_hdr, malformed_hdr):
        r = client.post("/api/v1/requests", json=create_body, headers=denied)
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "AUTHORIZATION_FORBIDDEN"

    created = client.post("/api/v1/requests", json=create_body, headers=req_hdr)
    assert created.status_code == 201
    req_id = created.json()["request_id"]

    # Read endpoints require a valid recognized role (no-role/unknown/malformed rejected 403)
    for denied in (none_hdr, bogus_hdr, malformed_hdr):
        assert client.get("/api/v1/requests", headers=denied).status_code == 403
        assert client.get("/api/v1/rollouts", headers=denied).status_code == 403
        assert client.get("/api/v1/audit", headers=denied).status_code == 403
    for allowed in (req_hdr, app_hdr, op_hdr, adm_hdr):
        assert client.get("/api/v1/requests", headers=allowed).status_code == 200
        assert client.get(f"/api/v1/requests/{req_id}", headers=allowed).status_code == 200

    # POST /preview -> REQUESTER, APPROVER, OPERATOR allowed; ADMIN & bogus denied
    for allowed in (req_hdr, app_hdr, op_hdr):
        assert client.post(f"/api/v1/requests/{req_id}/preview", headers=allowed).status_code == 200
    for denied in (adm_hdr, none_hdr, bogus_hdr):
        assert client.post(f"/api/v1/requests/{req_id}/preview", headers=denied).status_code == 403

    # POST /approve & /reject -> ONLY APPROVER
    for denied in (req_hdr, op_hdr, adm_hdr, none_hdr, bogus_hdr):
        assert (
            client.post(f"/api/v1/requests/{req_id}/approve", json={"reason": "No"}, headers=denied).status_code
            == 403
        )
        assert (
            client.post(f"/api/v1/requests/{req_id}/reject", json={"reason": "No"}, headers=denied).status_code
            == 403
        )

    assert (
        client.post(
            f"/api/v1/requests/{req_id}/approve",
            json={"reason": "Approved by APPROVER role"},
            headers=app_hdr,
        ).status_code
        == 200
    )

    # POST /apply, /verify, /rollback, GET/POST /worker/* -> ONLY OPERATOR
    for denied in (req_hdr, app_hdr, adm_hdr, none_hdr, bogus_hdr):
        assert client.post(f"/api/v1/requests/{req_id}/apply", headers=denied).status_code == 403
        assert client.get("/api/v1/worker/status", headers=denied).status_code == 403
        assert client.post("/api/v1/worker/run-once", headers=denied).status_code == 403

    applied = client.post(
        f"/api/v1/requests/{req_id}/apply",
        json={"control_tenant_id": "northstar-ai"},
        headers=op_hdr,
    )
    assert applied.status_code == 200
    rollout_id = applied.json()["rollout"]["rollout_id"]

    for denied in (req_hdr, app_hdr, adm_hdr):
        assert client.post(f"/api/v1/rollouts/{rollout_id}/verify", headers=denied).status_code == 403
        assert (
            client.post(
                f"/api/v1/rollouts/{rollout_id}/rollback",
                json={"reason": "Unauthorized attempt", "confirm_rollback": True},
                headers=denied,
            ).status_code
            == 403
        )

    assert client.post(f"/api/v1/rollouts/{rollout_id}/verify", headers=op_hdr).status_code == 200
    assert (
        client.post(
            f"/api/v1/rollouts/{rollout_id}/rollback",
            json={"reason": "Operator cleanup", "confirm_rollback": True},
            headers=op_hdr,
        ).status_code
        == 200
    )


def test_oidc_role_mapping_and_nested_claim_paths(tmp_path: Path) -> None:
    role_map = json.dumps(
        {
            "cp-flag-requesters": "REQUESTER",
            "cp-security-approvers": "APPROVER",
            "cp-sre-operators": "OPERATOR",
        }
    )
    client, _, _, oidc = _make_oidc_app_and_client(
        tmp_path,
        extra_env={
            "CHANGEPILOT_OIDC_ROLES_CLAIM": "realm_access.roles",
            "CHANGEPILOT_OIDC_GROUPS_CLAIM": "groups",
            "CHANGEPILOT_OIDC_ROLE_MAPPING": role_map,
        },
    )

    # Unmapped raw "ADMIN" or "OPERATOR" string is ignored when explicit role mapping is configured
    unmapped_tok = oidc.sign_jwt(
        sub="sneaky-user",
        claims={"realm_access": {"roles": ["ADMIN", "OPERATOR"]}, "groups": ["other-group"]},
    )
    assert client.get("/api/v1/requests", headers={"Authorization": f"Bearer {unmapped_tok}"}).status_code == 403

    # Mapped claim value resolves cleanly
    mapped_tok = oidc.sign_jwt(
        sub="real-req",
        claims={"realm_access": {"roles": ["cp-flag-requesters"]}, "groups": ["eng-core"]},
    )
    res = client.post(
        "/api/v1/requests",
        headers={"Authorization": f"Bearer {mapped_tok}"},
        json={
            "tenant_id": "acme-corp",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            "reason": "Mapped claim role test",
        },
    )
    assert res.status_code == 201
    assert res.json()["actor_roles"] == ["REQUESTER"]


# ---------------------------------------------------------------------------
# 3. Server-Derived Attribution & Client Identity Spoofing Rejection
# ---------------------------------------------------------------------------


def test_spoofed_client_identity_fields_rejected_422(tmp_path: Path) -> None:
    client, _, _, oidc = _make_oidc_app_and_client(tmp_path)
    req_hdr = oidc.headers_for("alice-real-sub", ["REQUESTER"])
    app_hdr = oidc.headers_for("bob-real-sub", ["APPROVER"])
    op_hdr = oidc.headers_for("charlie-real-sub", ["OPERATOR"])

    future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    # Spoofing requester_id on create -> 422
    spoof_create = client.post(
        "/api/v1/requests",
        headers=req_hdr,
        json={
            "tenant_id": "acme-corp",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": future,
            "reason": "Spoof attempt",
            "requester_id": "impersonated-boss",
        },
    )
    assert spoof_create.status_code == 422

    # Valid create derives requester strictly from verified Principal
    valid_create = client.post(
        "/api/v1/requests",
        headers=req_hdr,
        json={
            "tenant_id": "acme-corp",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": future,
            "reason": "Legitimate request",
        },
    )
    assert valid_create.status_code == 201
    data = valid_create.json()
    req_id = data["request_id"]
    assert data["requester_id"] == f"{DEFAULT_OIDC_ISSUER}|alice-real-sub"
    assert data["actor_key"] == f"{DEFAULT_OIDC_ISSUER}|alice-real-sub"
    assert data["actor_subject"] == "alice-real-sub"
    assert data["actor_issuer"] == DEFAULT_OIDC_ISSUER
    assert data["actor_type"] == "human"
    assert data["identity_verified"] is True
    assert data["authentication_method"] == "oidc_jwt"

    # Spoofing actor_id on preview, approver_id on approve/reject, actor_id on apply/verify/worker, operator_id on rollback
    assert (
        client.post(
            f"/api/v1/requests/{req_id}/preview",
            headers=req_hdr,
            json={"actor_id": "spoofed-previewer"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/requests/{req_id}/approve",
            headers=app_hdr,
            json={"approver_id": "spoofed-approver", "reason": "Try spoof"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/requests/{req_id}/approve",
            headers=app_hdr,
            json={"reason": "Clean approval"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/requests/{req_id}/apply",
            headers=op_hdr,
            json={"actor_id": "spoofed-operator"},
        ).status_code
        == 422
    )
    applied = client.post(
        f"/api/v1/requests/{req_id}/apply",
        headers=op_hdr,
        json={"control_tenant_id": "northstar-ai"},
    )
    assert applied.status_code == 200
    rollout_id = applied.json()["rollout"]["rollout_id"]

    assert (
        client.post(
            f"/api/v1/rollouts/{rollout_id}/verify",
            headers=op_hdr,
            json={"actor_id": "spoofed-verifier"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/rollouts/{rollout_id}/rollback",
            headers=op_hdr,
            json={"operator_id": "spoofed-op", "reason": "Revert", "confirm_rollback": True},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/worker/run-once",
            headers=op_hdr,
            json={"actor_id": "spoofed-worker-trigger"},
        ).status_code
        == 422
    )


# ---------------------------------------------------------------------------
# 4. Self-Approval Prevention: All 8 Mandatory Cases
# ---------------------------------------------------------------------------


def test_self_approval_all_eight_security_cases(tmp_path: Path) -> None:
    # Cases 1, 2, 3, 4, 7 via HTTP in strict mode
    client, app, _, oidc = _make_oidc_app_and_client(tmp_path, allow_self_approval=False)
    future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()

    alice_creator = oidc.headers_for("sub-alice", ["REQUESTER", "APPROVER"], email="a1@corp.io", name="Alex Mercer", extra_claims={"tenant_id": "tenant-case1"})
    # Case 2: Different sub ("sub-bob-same-display") even with identical name & email
    bob_same_display = oidc.headers_for("sub-bob-same-display", ["APPROVER"], email="a1@corp.io", name="Alex Mercer", extra_claims={"tenant_id": "tenant-case1"})
    # Case 3: Same sub ("sub-alice") with changed email and display name
    alice_changed_email = oidc.headers_for("sub-alice", ["REQUESTER", "APPROVER"], email="completely-new@corp.io", name="Different Display", extra_claims={"tenant_id": "tenant-case1"})

    r1 = client.post(
        "/api/v1/requests",
        headers=alice_creator,
        json={
            "tenant_id": "tenant-case1",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": future,
            "reason": "Case 1 self approval test",
        },
    ).json()["request_id"]

    # Case 1: Same user A attempts approve -> 403 SELF_APPROVAL_FORBIDDEN
    c1 = client.post(f"/api/v1/requests/{r1}/approve", headers=alice_creator, json={"reason": "Self approve"})
    assert c1.status_code == 403
    assert c1.json()["error"]["code"] == "SELF_APPROVAL_FORBIDDEN"

    # Case 3: Same (iss, sub) with changed email/display_name -> still BLOCKED 403
    c3 = client.post(
        f"/api/v1/requests/{r1}/approve",
        headers=alice_changed_email,
        json={"reason": "Changed email bypass try"},
    )
    assert c3.status_code == 403
    assert c3.json()["error"]["code"] == "SELF_APPROVAL_FORBIDDEN"

    # Case 4: Spoofing approver_id in body -> 422 rejected
    c4 = client.post(
        f"/api/v1/requests/{r1}/approve",
        headers=alice_creator,
        json={"approver_id": "sub-other", "reason": "Spoof approver"},
    )
    assert c4.status_code == 422

    # Case 7: User without APPROVER role -> 403 AUTHORIZATION_FORBIDDEN
    no_appr = oidc.headers_for("sub-charlie", ["OPERATOR"])
    c7 = client.post(f"/api/v1/requests/{r1}/approve", headers=no_appr, json={"reason": "No approver role"})
    assert c7.status_code == 403
    assert c7.json()["error"]["code"] == "AUTHORIZATION_FORBIDDEN"

    # Case 2: Different (iss, sub) sharing display_name/email -> ALLOWED 200
    c2 = client.post(
        f"/api/v1/requests/{r1}/approve",
        headers=bob_same_display,
        json={"reason": "Distinct sub with shared display name"},
    )
    assert c2.status_code == 200
    assert c2.json()["status"] == "APPROVED"

    # Case 5: Self-approval explicitly permitted when policy allows
    sa_client, _, _, sa_oidc = _make_oidc_app_and_client(tmp_path / "allow_sa", allow_self_approval=True)
    sa_hdr = sa_oidc.headers_for("sub-alice", ["REQUESTER", "APPROVER"], extra_claims={"tenant_id": "tenant-sa"})
    r_sa = sa_client.post(
        "/api/v1/requests",
        headers=sa_hdr,
        json={
            "tenant_id": "tenant-sa",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": future,
            "reason": "Allowed self approval",
        },
    ).json()["request_id"]
    c5 = sa_client.post(f"/api/v1/requests/{r_sa}/approve", headers=sa_hdr, json={"reason": "Policy override"})
    assert c5.status_code == 200
    assert c5.json()["approval_decision"]["policy_self_approval_allowed"] is True

    # Case 6: Missing/unverified identity in production fails closed inside store
    store: SnapshotStore = app.state.store
    dev_principal = make_development_principal(subject_id="dev-bob", roles=(Role.APPROVER,))
    with pytest.raises(AuthorizationError, match="Verified human OIDC identity"):
        store.record_approval_decision(
            r1,
            decision="APPROVED",
            principal=dev_principal,
            reason="Unverified identity in production",
            require_verified_identity=True,
        )

    # Case 8: Worker/service identity cannot approve human requests anywhere
    with pytest.raises(AuthorizationError, match="Service principals"):
        store.record_approval_decision(
            r1,
            decision="APPROVED",
            principal=WORKER_SERVICE_PRINCIPAL,
            reason="Worker trying to approve",
            require_verified_identity=False,
        )


# ---------------------------------------------------------------------------
# 5. Development Mode Isolation & Production Config Fail-Closed Guards
# ---------------------------------------------------------------------------


def test_development_auth_mode_isolation_and_config_guards(tmp_path: Path) -> None:
    # Missing OIDC vars in default oidc mode -> fails closed
    base = {
        "FLAGSMITH_MANAGEMENT_API_KEY": MGMT_KEY,
        "FLAGSMITH_ENVIRONMENT_KEY": SERVER_ENV_KEY,
        "FLAGSMITH_PROJECT_ID": str(PROJECT_ID),
        "FLAGSMITH_ENVIRONMENT_API_KEY": ENV_API_KEY,
        "CHANGEPILOT_DB_PATH": str(tmp_path / "cfg.db"),
    }
    with pytest.raises(ConfigurationError, match="CHANGEPILOT_OIDC_ISSUER"):
        load_settings(environ=base)

    # Disabling AUTH_REQUIRED fails closed
    with pytest.raises(ConfigurationError, match="CHANGEPILOT_AUTH_REQUIRED"):
        load_settings(
            environ=_oidc_env(tmp_path / "req.db", extra={"CHANGEPILOT_AUTH_REQUIRED": "false"})
        )

    # Unsafe HS256 / none algorithms rejected at startup
    for unsafe_alg in ("none", "HS256", "RS256,HS256"):
        with pytest.raises(ConfigurationError, match="CHANGEPILOT_OIDC_ALLOWED_ALGORITHMS"):
            load_settings(
                environ=_oidc_env(
                    tmp_path / "alg.db",
                    extra={"CHANGEPILOT_OIDC_ALLOWED_ALGORITHMS": unsafe_alg},
                )
            )

    # Development auth mode requires an explicit local-only marker and local environment.
    with pytest.raises(ConfigurationError, match="CHANGEPILOT_LOCAL_DEVELOPMENT"):
        load_settings(
            environ=_oidc_env(
                tmp_path / "prod_dev.db",
                environment="production",
                extra={"CHANGEPILOT_AUTH_MODE": "development", "CHANGEPILOT_DEV_AUTH_TOKEN": "local-secret-xyz"},
            )
        )
    with pytest.raises(ConfigurationError, match="CHANGEPILOT_LOCAL_DEVELOPMENT"):
        load_settings(
            environ=_oidc_env(
                tmp_path / "stage_dev.db",
                environment="staging",
                extra={"CHANGEPILOT_AUTH_MODE": "development", "CHANGEPILOT_DEV_AUTH_TOKEN": "local-secret-xyz"},
            )
        )
    with pytest.raises(ConfigurationError, match="non-local CORS origin"):
        load_settings(
            environ=_oidc_env(
                tmp_path / "cors_dev.db",
                environment="local",
                cors_origins="https://app.changepilot.io",
                extra={"CHANGEPILOT_AUTH_MODE": "development", "CHANGEPILOT_LOCAL_DEVELOPMENT": "true", "CHANGEPILOT_DEV_AUTH_TOKEN": "local-secret-xyz"},
            )
        )

    # Explicit local development mode works ONLY with explicit local marker and token.
    dev_settings = load_settings(
        environ=_oidc_env(
            tmp_path / "local_dev.db",
            environment="local",
            cors_origins="http://127.0.0.1:5173",
            extra={
                "CHANGEPILOT_AUTH_MODE": "development",
                "CHANGEPILOT_LOCAL_DEVELOPMENT": "true",
                "CHANGEPILOT_DEV_AUTH_TOKEN": "explicit-local-dev-secret-999",
                "CHANGEPILOT_DEV_ACTOR_SUBJECT": "local-alice",
                "CHANGEPILOT_DEV_ACTOR_ROLES": "REQUESTER",
                "CHANGEPILOT_DEV_TENANT_SCOPE": "acme-corp",
            },
        )
    )
    srv = Stage4MockFlagsmithServer()
    with pytest.raises(ConfigurationError, match="loopback-only local development runner"):
        create_app(dev_settings, client_factory=_client_factory(srv), start_worker=False)
    dev_app = _create_local_development_app(dev_settings, client_factory=_client_factory(srv))
    dev_client = TestClient(dev_app)
    resp = dev_client.post(
        "/api/v1/requests",
        headers={"Authorization": "Bearer explicit-local-dev-secret-999"},
        json={
            "tenant_id": "acme-corp",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
            "reason": "Local development test",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["identity_verified"] is False
    assert body["authentication_method"] == "development"
    assert body["actor_key"] == "changepilot:development|local-alice"


def test_development_auth_requires_explicit_local_deployment_and_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    cloud_like = _oidc_env(
        tmp_path / "cloud.db",
        environment="development",
        extra={
            "CHANGEPILOT_AUTH_MODE": "development",
            "CHANGEPILOT_LOCAL_DEVELOPMENT": "true",
            "CHANGEPILOT_DEV_AUTH_TOKEN": "not-a-placeholder-token-123",
        },
    )
    with pytest.raises(ConfigurationError, match="CHANGEPILOT_ENV=local"):
        load_settings(environ=cloud_like)

    local = _oidc_env(
        tmp_path / "warn.db",
        environment="local",
        extra={
            "CHANGEPILOT_AUTH_MODE": "development",
            "CHANGEPILOT_LOCAL_DEVELOPMENT": "true",
            "CHANGEPILOT_DEV_AUTH_TOKEN": "not-a-placeholder-token-123",
        },
    )
    settings = load_settings(environ=local)
    with pytest.raises(ConfigurationError, match="loopback-only local development runner"):
        create_app(settings=settings, start_worker=False)
    _create_local_development_app(settings=settings)
    assert "unverified development authentication" in caplog.text


@pytest.mark.parametrize("environment", ["development", "staging", "production"])
def test_jwks_http_external_and_deceptive_loopback_rejected(
    tmp_path: Path, environment: str
) -> None:
    for url in ("http://idp.example.net/jwks", "http://localhost.attacker.test/jwks"):
        with pytest.raises(ConfigurationError, match="must use HTTPS"):
            load_settings(
                environ=_oidc_env(
                    tmp_path / f"{environment}-{url.split('/')[2]}.db",
                    environment=environment,
                    extra={"CHANGEPILOT_OIDC_JWKS_URL": url},
                )
            )


def test_jwks_http_loopback_only_for_explicit_local_dev_and_rejects_bad_authority(
    tmp_path: Path,
) -> None:
    local = _oidc_env(
        tmp_path / "loopback.db",
        environment="local",
        extra={
            "CHANGEPILOT_LOCAL_DEVELOPMENT": "true",
            "CHANGEPILOT_OIDC_JWKS_URL": "http://127.0.0.1:8765/jwks",
        },
    )
    assert load_settings(environ=local).oidc_jwks_url == "http://127.0.0.1:8765/jwks"
    for environment in ("development", "staging", "production"):
        with pytest.raises(ConfigurationError, match="must use HTTPS"):
            load_settings(
                environ=_oidc_env(
                    tmp_path / f"loopback-{environment}.db",
                    environment=environment,
                    extra={
                        "CHANGEPILOT_LOCAL_DEVELOPMENT": "true",
                        "CHANGEPILOT_OIDC_JWKS_URL": "http://localhost:8765/jwks",
                    },
                )
            )
    for url in (
        "https://user:password@idp.example.com/jwks",
        "https://idp.example.com:bad/jwks",
        "https:///missing-host/jwks",
    ):
        with pytest.raises(ConfigurationError):
            load_settings(
                environ=_oidc_env(
                    tmp_path / "bad-url.db",
                    environment="local",
                    extra={
                        "CHANGEPILOT_LOCAL_DEVELOPMENT": "true",
                        "CHANGEPILOT_OIDC_JWKS_URL": url,
                    },
                )
            )


def test_fresh_identity_verified_columns_default_to_false(tmp_path: Path) -> None:
    store = SnapshotStore(tmp_path / "fresh_identity_defaults.db")
    with store._connection() as conn:
        for table in ("change_requests", "approval_decisions", "audit_events"):
            column = next(
                row for row in conn.execute(f"PRAGMA table_info({table})")
                if row["name"] == "identity_verified"
            )
            assert column["notnull"] == 1
            assert column["dflt_value"] == "0"


def test_nullable_historical_identity_values_are_never_verified() -> None:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        request = conn.execute(
            """SELECT 'r' request_id, 1 project_id, 1 environment_id, 1 feature_id,
            'feature' feature_name, 'tenant' tenant_id, 1 desired_enabled,
            NULL requested_expiry_at, 60 requested_duration_seconds, NULL applied_at,
            'reason' reason, 'requester' requester_id, 'PENDING_APPROVAL' status,
            NULL rollout_id, NULL idempotency_key, NULL preview_json, NULL previewed_at,
            'now' created_at, 'now' updated_at, NULL actor_type, NULL actor_key,
            NULL actor_subject, NULL actor_issuer, NULL actor_roles_json,
            NULL identity_verified, NULL authentication_method"""
        ).fetchone()
        decision = conn.execute(
            """SELECT 'd' decision_id, 'r' request_id, 'APPROVED' decision,
            'approver' approver_id, 'reason' reason, 'now' decided_at,
            0 policy_self_approval_allowed, NULL actor_type, NULL actor_key,
            NULL actor_subject, NULL actor_issuer, NULL actor_roles_json,
            NULL identity_verified, NULL authentication_method"""
        ).fetchone()
        event = conn.execute(
            """SELECT 'e' event_id, 'EVENT' event_type, 'r' request_id,
            NULL rollout_id, 'tenant' tenant_id, 1 feature_id, 'actor' actor_id,
            'INFO' outcome, '{}' details_json, 'now' created_at, NULL actor_type,
            NULL actor_key, NULL actor_subject, NULL actor_issuer,
            NULL actor_roles_json, NULL identity_verified,
            NULL authentication_method, NULL trigger_source"""
        ).fetchone()
        assert _row_to_change_request(request).identity_verified is False
        assert _row_to_approval_decision(decision).identity_verified is False
        assert _row_to_audit_event(event).identity_verified is False
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 6. Public Health Sanitization vs Authenticated Readiness
# ---------------------------------------------------------------------------


def test_public_health_sanitized_and_ready_protected(tmp_path: Path) -> None:
    client, _, _, oidc = _make_oidc_app_and_client(tmp_path)

    pub = client.get("/api/v1/health")
    assert pub.status_code == 200
    pub_json = pub.json()
    assert pub_json == {"status": "ok"}
    pub_text = json.dumps(pub_json)
    for forbidden_key in (
        "snapshot_count",
        "request_count",
        "flagsmith",
        "management_api_url",
        "project_id",
        "environment_id",
    ):
        assert forbidden_key not in pub_text

    assert client.get("/api/v1/health/ready").status_code == 401
    assert client.get("/api/v1/health/ready", headers=oidc.headers_for("r", ["REQUESTER"])).status_code == 403
    assert client.get("/api/v1/health/ready", headers=oidc.headers_for("a", ["APPROVER"])).status_code == 403
    assert client.get("/api/v1/health/ready", headers=oidc.headers_for("adm", ["ADMIN"])).status_code == 200
    assert client.get("/api/v1/health/ready", headers=oidc.headers_for("op", ["OPERATOR"])).status_code == 200


# ---------------------------------------------------------------------------
# 7. Legacy DB Additive Migration & Immutability Triggers Preservation
# ---------------------------------------------------------------------------


def test_additive_migration_preserves_legacy_rows_and_triggers(tmp_path: Path) -> None:
    legacy_db = tmp_path / "legacy_stage6d.db"
    conn = sqlite3.connect(legacy_db)
    try:
        conn.executescript(
            """
            CREATE TABLE rollout_snapshots (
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
            CREATE TABLE change_requests (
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
            CREATE TABLE approval_decisions (
                decision_id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL UNIQUE,
                decision TEXT NOT NULL,
                approver_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                decided_at TEXT NOT NULL,
                policy_self_approval_allowed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE audit_events (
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
            CREATE TRIGGER trg_audit_events_no_update BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'Audit events are append-only'); END;
            CREATE TRIGGER trg_audit_events_no_delete BEFORE DELETE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'Audit events are append-only'); END;
            CREATE TRIGGER trg_approval_decisions_no_update BEFORE UPDATE ON approval_decisions
            BEGIN SELECT RAISE(ABORT, 'Approval decisions are immutable'); END;
            CREATE TRIGGER trg_approval_decisions_no_delete BEFORE DELETE ON approval_decisions
            BEGIN SELECT RAISE(ABORT, 'Approval decisions are immutable'); END;

            INSERT INTO change_requests VALUES (
                'legacy-req-1', 56933, 121804, 308080, 'ai_assistant_enabled', 'acme-corp',
                1, '2026-11-29T12:00:00+00:00', NULL, '2026-11-29T11:58:00+00:00',
                'Legacy live test', 'legacy-requester', 'ROLLED_BACK', 'legacy-rollout-1',
                NULL, NULL, NULL, '2026-11-29T11:57:00+00:00', '2026-11-29T12:00:05+00:00'
            );
            INSERT INTO approval_decisions VALUES (
                'legacy-dec-1', 'legacy-req-1', 'APPROVED', 'legacy-approver',
                'Legacy approve', '2026-11-29T11:57:30+00:00', 0
            );
            INSERT INTO audit_events (
                event_id, event_type, request_id, rollout_id, tenant_id, feature_id,
                actor_id, outcome, details_json, created_at
            ) VALUES (
                'legacy-evt-1', 'REQUEST_CREATED', 'legacy-req-1', NULL, 'acme-corp', 308080,
                'legacy-requester', 'SUCCESS', '{"auth_method":"shared_operator_token"}',
                '2026-11-29T11:57:00+00:00'
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    # Running Stage 7B SnapshotStore cleanly upgrades schema additively
    store = SnapshotStore(legacy_db)

    legacy_req = store.get_change_request("legacy-req-1")
    assert legacy_req is not None
    assert legacy_req.requester_id == "legacy-requester"
    assert legacy_req.identity_verified is False
    assert legacy_req.actor_key is None

    legacy_dec = store.get_approval_decision("legacy-req-1")
    assert legacy_dec is not None
    assert legacy_dec.approver_id == "legacy-approver"
    assert legacy_dec.identity_verified is False

    legacy_evts = store.list_audit_events(request_id="legacy-req-1")
    assert len(legacy_evts) == 1
    assert legacy_evts[0].actor_id == "legacy-requester"
    assert legacy_evts[0].identity_verified is False

    # Append-only and immutability triggers remain strictly enforced
    check_conn = sqlite3.connect(legacy_db)
    try:
        for table in ("change_requests", "approval_decisions", "audit_events"):
            identity_column = next(
                row for row in check_conn.execute(f"PRAGMA table_info({table})")
                if row[1] == "identity_verified"
            )
            assert identity_column[3] == 1
            assert identity_column[4] == "0"
            assert check_conn.execute(
                f"SELECT identity_verified FROM {table} LIMIT 1"
            ).fetchone()[0] == 0
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            check_conn.execute("UPDATE audit_events SET outcome = 'TAMPERED' WHERE event_id = 'legacy-evt-1'")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            check_conn.execute("DELETE FROM audit_events WHERE event_id = 'legacy-evt-1'")
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            check_conn.execute("UPDATE approval_decisions SET approver_id = 'other' WHERE decision_id = 'legacy-dec-1'")
    finally:
        check_conn.close()


def test_tenant_authorization_scopes_reads_and_mutations(tmp_path: Path) -> None:
    mapping = '{"cp-cross-tenant-read":"CROSS_TENANT_READ"}'
    client, app, srv, oidc = _make_oidc_app_and_client(
        tmp_path,
        extra_env={"CHANGEPILOT_OIDC_PERMISSION_MAPPING": mapping},
    )
    store: SnapshotStore = app.state.store
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()

    def create_request(tenant: str, identity: str) -> str:
        hdr = oidc.headers_for(identity, ["REQUESTER"], extra_claims={"tenant_id": tenant})
        response = client.post(
            "/api/v1/requests",
            headers=hdr,
            json={
                "tenant_id": tenant,
                "feature_name": FEATURE_NAME,
                "desired_enabled": True,
                "requested_expiry_at": future,
                "reason": "Tenant boundary test",
            },
        )
        assert response.status_code == 201, response.text
        return response.json()["request_id"]

    acme_req = create_request("acme-corp", "alice-acme")
    north_req = create_request("northstar-ai", "bob-northstar")
    acme = oidc.headers_for("alice-acme", ["REQUESTER"], extra_claims={"tenant_id": "acme-corp"})
    acme_approver = oidc.headers_for("appr-acme", ["APPROVER"], extra_claims={"tenant_id": "acme-corp"})
    acme_operator = oidc.headers_for("op-acme", ["OPERATOR"], extra_claims={"tenant_id": "acme-corp"})
    assert client.get(f"/api/v1/requests/{acme_req}", headers=acme).status_code == 200

    # Query strings can narrow an authorized scope, but cannot select another tenant.
    listed = client.get("/api/v1/requests?tenant_id=northstar-ai", headers=acme)
    assert listed.status_code == 200 and listed.json() == []
    assert client.get(f"/api/v1/requests/{north_req}", headers=acme).status_code == 404
    assert client.post(
        "/api/v1/requests",
        headers=acme,
        json={
            "tenant_id": "northstar-ai",
            "feature_name": FEATURE_NAME,
            "desired_enabled": True,
            "requested_expiry_at": future,
            "reason": "Attempt to override tenant scope",
        },
    ).status_code == 403
    assert client.post(
        f"/api/v1/requests/{north_req}/approve",
        headers=acme_approver,
        json={"reason": "Cross-tenant attempt"},
    ).status_code == 404
    assert client.post(
        f"/api/v1/requests/{north_req}/reject",
        headers=acme_approver,
        json={"reason": "Cross-tenant attempt"},
    ).status_code == 404
    assert client.post(f"/api/v1/requests/{north_req}/preview", headers=acme).status_code == 404

    # Seed customer rollouts through the mocked Flagsmith server only.
    _seed_active_rollout(
        store, app.state.settings, srv, tenant_id="acme-corp",
        rollout_id="tenant-rollout-acme", request_id=None,
        expiry_dt=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    _seed_active_rollout(
        store, app.state.settings, srv, tenant_id="northstar-ai",
        rollout_id="tenant-rollout-northstar", request_id=None,
        expiry_dt=datetime.now(timezone.utc) + timedelta(hours=1),
    )
    assert len(client.get("/api/v1/rollouts", headers=acme).json()) == 1
    assert client.get("/api/v1/rollouts?tenant_id=northstar-ai", headers=acme).json() == []
    assert client.get("/api/v1/rollouts/tenant-rollout-northstar", headers=acme).status_code == 404
    assert client.get("/api/v1/audit?tenant_id=northstar-ai", headers=acme).json() == []
    assert client.get("/api/v1/audit/tenant-rollout-northstar", headers=acme).status_code == 404
    assert client.post(
        f"/api/v1/requests/{north_req}/apply",
        headers=acme_operator,
    ).status_code == 404
    assert client.post(
        "/api/v1/rollouts/tenant-rollout-northstar/verify",
        headers=acme_operator,
    ).status_code == 404
    assert client.post(
        "/api/v1/rollouts/tenant-rollout-northstar/rollback",
        headers=acme_operator,
        json={"reason": "Cross-tenant attempt", "confirm_rollback": True},
    ).status_code == 404

    for role in ("OPERATOR", "ADMIN"):
        no_cross = oidc.headers_for(f"{role.lower()}-acme", [role], extra_claims={"tenant_id": "acme-corp"})
        assert client.get("/api/v1/requests", headers=no_cross).status_code == 200
        assert client.get(f"/api/v1/requests/{north_req}", headers=no_cross).status_code == 404
        assert client.get("/api/v1/rollouts/tenant-rollout-northstar", headers=no_cross).status_code == 404
        assert client.get("/api/v1/audit/tenant-rollout-northstar", headers=no_cross).status_code == 404

    cross = oidc.headers_for(
        "cross-reader", ["OPERATOR"], groups=["cp-cross-tenant-read"],
        extra_claims={"tenant_id": "acme-corp"},
    )
    assert len(client.get("/api/v1/requests", headers=cross).json()) == 2
    assert client.get(f"/api/v1/requests/{north_req}", headers=cross).status_code == 200
    assert client.get("/api/v1/rollouts/tenant-rollout-northstar", headers=cross).status_code == 200
    assert client.get("/api/v1/audit/tenant-rollout-northstar", headers=cross).status_code == 200


def test_missing_and_malformed_tenant_claims_fail_closed(tmp_path: Path) -> None:
    client, _, _, oidc = _make_oidc_app_and_client(tmp_path)
    for tenant_claim in (None, "bad tenant!"):
        token = oidc.sign_jwt(
            sub="missing-tenant",
            roles=["REQUESTER"],
            claims={"tenant_id": tenant_claim},
        )
        response = client.get("/api/v1/requests", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 403


# ---------------------------------------------------------------------------
# 8. Background Worker Service Identity vs Manual API Operator Trigger
# ---------------------------------------------------------------------------


def test_worker_service_attribution_vs_manual_trigger(tmp_path: Path) -> None:
    client, app, srv, oidc = _make_oidc_app_and_client(
        tmp_path,
        extra_env={"CHANGEPILOT_OIDC_PERMISSION_MAPPING": '{"worker-run":"SYSTEM_WORKER_RUN"}'},
    )
    store: SnapshotStore = app.state.store

    # 1. Scheduled / automatic worker run -> purely service identity
    _seed_active_rollout(
        store,
        app.state.settings,
        srv,
        tenant_id="acme-corp",
        rollout_id="cp-svc-auto",
        request_id="req-svc-auto",
        expiry_dt=datetime.now(timezone.utc) - timedelta(seconds=10),
    )
    auto_summary = ExpiryWorker(
        app.state.settings,
        store,
        client_factory=_client_factory(srv),
    ).run_once(trigger_source="expiry_worker")
    assert auto_summary["succeeded_count"] == 1
    assert auto_summary["actor_type"] == "service"
    assert auto_summary["triggered_by"] is None

    auto_evts = store.list_audit_events_for_rollout("cp-svc-auto")
    for evt in [e for e in auto_evts if e.event_type.startswith("EXPIRY_") or e.event_type == "RESTORATION_VERIFIED"]:
        assert evt.actor_type == "service"
        assert evt.actor_key == "service:changepilot-expiry-worker"
        assert evt.identity_verified is False
        assert evt.authentication_method == "service"
        assert evt.trigger_source == "expiry_worker"

    # 2. Manual POST /worker/run-once by verified OPERATOR -> human trigger recorded separately from service execution
    _seed_active_rollout(
        store,
        app.state.settings,
        srv,
        tenant_id="globex-inc",
        rollout_id="cp-svc-manual",
        request_id="req-svc-manual",
        expiry_dt=datetime.now(timezone.utc) - timedelta(seconds=10),
    )
    op_hdr = oidc.headers_for("charlie-op", ["OPERATOR"], extra_claims={"permissions": ["worker-run"]})
    man_resp = client.post("/api/v1/worker/run-once", json={}, headers=op_hdr)
    assert man_resp.status_code == 200
    man_data = man_resp.json()
    assert man_data["triggered_by_key"] == f"{DEFAULT_OIDC_ISSUER}|charlie-op"
    assert man_data["identity_verified"] is True
    assert man_data["trigger_source"] == "manual_api"

    man_evts = store.list_audit_events_for_rollout("cp-svc-manual")
    for evt in [e for e in man_evts if e.event_type.startswith("EXPIRY_") or e.event_type == "RESTORATION_VERIFIED"]:
        assert evt.actor_type == "service"
        assert evt.actor_key == "service:changepilot-expiry-worker"
        assert evt.identity_verified is False
        assert evt.authentication_method == "service"
        assert evt.trigger_source == "manual_api"
        assert evt.details["triggered_by_key"] == f"{DEFAULT_OIDC_ISSUER}|charlie-op"
        assert evt.details["triggered_by_identity_verified"] is True
