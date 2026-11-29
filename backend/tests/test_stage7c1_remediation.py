"""Stage 7C.1 regression coverage for worker permissions and bounded verification."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import ConfigurationError, load_settings
from app.flagsmith_client import (
    FlagsmithAPIError,
    FlagsmithAuthError,
    FlagsmithClient,
    FlagsmithTransientError,
)
from app.main import create_app
from app.schemas.rollouts import RollbackRequest
from app.services.rollout_orchestration import RolloutOrchestrationService, RolloutVerificationError
from app.store import SnapshotRecord, SnapshotStore
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_AUDIENCE,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_JWKS_URL,
    MockOIDCProvider,
    operator_headers,
)
from tests.test_stage2_targeting_and_rollback import (
    ENV_API_KEY,
    ENV_ID,
    FEATURE_ID,
    MGMT_KEY,
    PROJECT_ID,
    SERVER_ENV_KEY,
    _default_state,
)
from tests.test_stage3_fastapi_backend import FEATURE_NAME
from tests.test_stage4_expiry_worker import Stage4MockFlagsmithServer, _worker_settings


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleep_calls: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleep_calls.append(seconds)
        self.now += seconds


class ScriptedVerificationClient:
    """Management state stays correct while identity results/errors are scripted."""

    def __init__(
        self,
        outcomes: dict[str, list[bool | Exception]],
        *,
        clock: FakeClock | None = None,
        evaluation_seconds: float = 0.0,
        management_version: str = "applied-version",
    ) -> None:
        self.outcomes = {key: list(values) for key, values in outcomes.items()}
        self.clock = clock
        self.evaluation_seconds = evaluation_seconds
        self.management_version = management_version
        self.calls: list[tuple[str, float | None]] = []
        self.live_states = [
            _default_state(False),
            {
                **_default_state(True),
                "feature_segment": {"id": 91, "segment": 42, "priority": 0},
            },
        ]

    def get_live_feature_version(self, *, environment_id: int, feature_id: int) -> dict[str, str]:
        return {"uuid": self.management_version}

    def get_version_feature_states(
        self, *, environment_id: int, feature_id: int, version_uuid: str
    ) -> list[dict[str, Any]]:
        return self.live_states

    def evaluate_flag_for_identity(
        self,
        identifier: str,
        feature_name: str,
        traits: dict[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
    ) -> SimpleNamespace:
        self.calls.append((identifier, timeout_seconds))
        outcomes = self.outcomes[identifier]
        result = outcomes.pop(0) if len(outcomes) > 1 else outcomes[0]
        if self.clock is not None:
            self.clock.now += self.evaluation_seconds
        if isinstance(result, Exception):
            raise result
        return SimpleNamespace(enabled=result)


class ScriptedApplyClient:
    """Delegate mocked Management API operations and script only edge evaluations."""

    def __init__(
        self,
        inner: FlagsmithClient,
        outcomes: dict[str, list[bool | Exception]],
        clock: FakeClock,
    ) -> None:
        self.inner = inner
        self.outcomes = {key: list(values) for key, values in outcomes.items()}
        self.clock = clock
        self.evaluation_calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def evaluate_flag_for_identity(
        self,
        identifier: str,
        feature_name: str,
        traits: dict[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
    ) -> SimpleNamespace:
        self.evaluation_calls.append(identifier)
        sequence = self.outcomes[identifier]
        outcome = sequence.pop(0) if len(sequence) > 1 else sequence[0]
        if isinstance(outcome, Exception):
            raise outcome
        return SimpleNamespace(enabled=outcome)


def _apply_with_scripted_edge(
    tmp_path: Path,
    outcomes: dict[str, list[bool | Exception]],
    *,
    max_attempts: int,
) -> tuple[RolloutOrchestrationService, SnapshotStore, Stage4MockFlagsmithServer, str, FakeClock]:
    settings = replace(
        _worker_settings(tmp_path / "apply.db"),
        verification_max_attempts=max_attempts,
        verification_retry_delay_seconds=0.5,
        verification_max_total_seconds=5.0,
    )
    store = SnapshotStore(settings.db_path)
    server = Stage4MockFlagsmithServer()
    inner = FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(server.mgmt_handler),
        flags_transport=httpx.MockTransport(server.flags_handler),
    )
    clock = FakeClock()
    scripted = ScriptedApplyClient(inner, outcomes, clock)
    service = RolloutOrchestrationService(
        settings,
        scripted,  # type: ignore[arg-type]
        store,
        monotonic_clock=clock,
        sleeper=clock.sleep,
    )
    request_id = "stage7c1-approved-request"
    store.create_change_request(
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        feature_name=FEATURE_NAME,
        tenant_id="acme-corp",
        desired_enabled=True,
        requested_expiry_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        reason="Stage 7C.1 verification test",
        requester_id="alice",
        request_id=request_id,
    )
    store.record_approval_decision(
        request_id,
        decision="APPROVED",
        approver_id="bob",
        reason="Stage 7C.1 approval test",
    )
    return service, store, server, request_id, clock


def _verification_snapshot(*, management_version: str = "applied-version") -> SnapshotRecord:
    return SnapshotRecord(
        rollout_id="verification-rollout",
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        tenant_id="acme-corp",
        previous_version_uuid="previous-version",
        previous_feature_states=[_default_state(False)],
        previous_segment_override=None,
        segment_ownership={},
        requested_expiry_at=None,
        created_at="2026-01-01T00:00:00+00:00",
        status="ACTIVE",
        applied_version_uuid="applied-version",
        target_segment_id=42,
        control_tenant_id="northstar-ai",
    )


def _verify(
    tmp_path: Path,
    client: ScriptedVerificationClient,
    *,
    max_attempts: int = 4,
    retry_delay: float = 2.0,
    max_total: float = 15.0,
    clock: FakeClock | None = None,
):
    active_clock = clock or FakeClock()
    settings = replace(
        _worker_settings(tmp_path / "verification.db"),
        verification_max_attempts=max_attempts,
        verification_retry_delay_seconds=retry_delay,
        verification_max_total_seconds=max_total,
    )
    service = RolloutOrchestrationService(
        settings,
        client,  # type: ignore[arg-type]
        SnapshotStore(settings.db_path),
        monotonic_clock=active_clock,
        sleeper=active_clock.sleep,
    )
    result = service._verify_live_rollout(
        _verification_snapshot(),
        linked_req=SimpleNamespace(feature_name=FEATURE_NAME, desired_enabled=True),  # type: ignore[arg-type]
        expect_restored=False,
    )
    return result, settings


def test_worker_status_requires_explicit_separate_permission_and_redacts_run_only(
    tmp_path: Path,
) -> None:
    provider = MockOIDCProvider()
    server = Stage4MockFlagsmithServer()
    settings = load_settings(
        environ={
            "FLAGSMITH_MANAGEMENT_API_URL": "https://api.flagsmith.com",
            "FLAGSMITH_FLAGS_API_URL": "https://edge.api.flagsmith.com/api/v1",
            "FLAGSMITH_MANAGEMENT_API_KEY": MGMT_KEY,
            "FLAGSMITH_ENVIRONMENT_KEY": SERVER_ENV_KEY,
            "FLAGSMITH_PROJECT_ID": str(PROJECT_ID),
            "FLAGSMITH_ENVIRONMENT_API_KEY": ENV_API_KEY,
            "FLAGSMITH_ENVIRONMENT_ID": str(ENV_ID),
            "CHANGEPILOT_DB_PATH": str(tmp_path / "worker-status.db"),
            "CHANGEPILOT_WORKER_ENABLED": "false",
            "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
            "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
            "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
            "CHANGEPILOT_OIDC_PERMISSION_MAPPING": json.dumps(
                {"worker-status-group": "SYSTEM_WORKER_STATUS"}
            ),
        }
    )
    app = create_app(
        settings,
        client_factory=lambda s: FlagsmithClient(
            s,
            management_transport=httpx.MockTransport(server.mgmt_handler),
            flags_transport=httpx.MockTransport(server.flags_handler),
        ),
        start_worker=False,
        jwks_transport=provider.jwks_transport,
    )
    client = TestClient(app)
    app.state.scheduler._last_run_summary = {
        "tenant_id": "northstar-ai",
        "rollout_id": "other-tenant-rollout-secret-marker",
        "results": [{"tenant_id": "northstar-ai", "rollout_id": "other-tenant-rollout-secret-marker"}],
        "error": f"temporary masked failure {MGMT_KEY}",
    }
    app.state.scheduler._last_error = f"temporary masked failure {MGMT_KEY}"

    denied_headers = [
        provider.headers_for("acme-operator", ["OPERATOR"], tenant_id="acme-corp"),
        provider.headers_for("northstar-operator", ["OPERATOR"], tenant_id="northstar-ai"),
        provider.headers_for("admin-only", ["ADMIN"], tenant_id="acme-corp"),
        provider.headers_for(
            "run-only", ["OPERATOR"], extra_claims={"permissions": ["SYSTEM_WORKER_RUN"]}
        ),
        provider.headers_for(
            "cross-read-only", ["OPERATOR"], extra_claims={"permissions": ["CROSS_TENANT_READ"]}
        ),
    ]
    for headers in denied_headers:
        response = client.get("/api/v1/worker/status", headers=headers)
        assert response.status_code == 403
        assert "northstar-ai" not in response.text
        assert "other-tenant-rollout-secret-marker" not in response.text
        assert MGMT_KEY not in response.text

    status_reader = provider.headers_for(
        "worker-status-reader", ["REQUESTER"], groups=["worker-status-group"]
    )
    allowed = client.get("/api/v1/worker/status", headers=status_reader)
    assert allowed.status_code == 200
    assert allowed.json()["last_run_summary"]["rollout_id"] == "other-tenant-rollout-secret-marker"
    assert "northstar-ai" in allowed.text
    assert MGMT_KEY not in allowed.text

    run_only = client.post(
        "/api/v1/worker/run-once",
        headers=provider.headers_for(
            "run-only", ["OPERATOR"], extra_claims={"permissions": ["SYSTEM_WORKER_RUN"]}
        ),
        json={},
    )
    assert run_only.status_code == 200
    assert run_only.json()["details_redacted"] is True
    assert run_only.json()["results"] == []
    assert run_only.json()["reconciled"] == []
    assert "tenant_id" not in run_only.text
    assert "rollout_id" not in run_only.text


@pytest.mark.parametrize(
    ("outcomes", "expected_verified", "attempts", "outcome"),
    [
        ({"acme-corp": [True], "northstar-ai": [False]}, True, 1, "verified"),
        ({"acme-corp": [False, True], "northstar-ai": [False, False]}, True, 2, "verified"),
    ],
)
def test_verification_retries_fresh_independent_target_and_control_evaluations(
    tmp_path: Path,
    outcomes: dict[str, list[bool | Exception]],
    expected_verified: bool,
    attempts: int,
    outcome: str,
) -> None:
    clock = FakeClock()
    client = ScriptedVerificationClient(outcomes)
    result, _ = _verify(tmp_path, client, max_attempts=4, retry_delay=0.25, clock=clock)
    assert result.verified is expected_verified
    assert result.details["verification_attempt_count"] == attempts
    assert result.details["verification_outcome"] == outcome
    assert [tenant for tenant, _ in client.calls] == [
        item for _ in range(attempts) for item in ("acme-corp", "northstar-ai")
    ]
    assert len(clock.sleep_calls) == attempts - 1


def test_verification_exhaustion_is_fail_closed_and_permanent_auth_error_is_not_retried(
    tmp_path: Path,
) -> None:
    exhausted_client = ScriptedVerificationClient(
        {"acme-corp": [False], "northstar-ai": [False]}
    )
    exhausted, _ = _verify(
        tmp_path / "exhausted", exhausted_client, max_attempts=3, retry_delay=0, max_total=4
    )
    assert exhausted.verified is False
    assert exhausted.details["verification_attempt_count"] == 3
    assert exhausted.details["verification_retry_exhausted"] is True
    assert exhausted.details["verification_outcome"] == "retry_limit_exhausted"

    permanent_client = ScriptedVerificationClient(
        {
            "acme-corp": [True],
            "northstar-ai": [FlagsmithAuthError("Flags API rejected credentials", status_code=401)],
        }
    )
    permanent, _ = _verify(tmp_path / "permanent", permanent_client)
    assert permanent.verified is False
    assert permanent.details["verification_attempt_count"] == 1
    assert permanent.details["verification_retry_exhausted"] is False
    assert permanent.control_evaluation.failure_class == "permanent_evaluation_error"
    assert len(permanent_client.calls) == 2

    transient_client = ScriptedVerificationClient(
        {
            "acme-corp": [True],
            "northstar-ai": [FlagsmithTransientError("temporary edge timeout"), False],
        }
    )
    transient, _ = _verify(tmp_path / "transient", transient_client, retry_delay=0.1)
    assert transient.verified is True
    assert transient.details["verification_attempt_count"] == 2


def test_management_mismatch_cannot_be_hidden_by_successful_identity_evaluations(
    tmp_path: Path,
) -> None:
    client = ScriptedVerificationClient(
        {"acme-corp": [True], "northstar-ai": [False]},
        management_version="unexpected-management-version",
    )
    result, _ = _verify(tmp_path, client)
    assert result.management_verified is False
    assert result.verified is False
    assert result.details["verification_attempt_count"] == 1
    assert result.details["verification_outcome"] == "management_state_mismatch"
    assert len(client.calls) == 2


def test_verification_total_budget_and_request_timeouts_are_bounded_without_real_sleep(
    tmp_path: Path,
) -> None:
    clock = FakeClock()
    client = ScriptedVerificationClient(
        {"acme-corp": [False], "northstar-ai": [False]},
        clock=clock,
        evaluation_seconds=0.2,
    )
    result, _ = _verify(
        tmp_path,
        client,
        max_attempts=4,
        retry_delay=3.0,
        max_total=1.0,
        clock=clock,
    )
    assert result.verified is False
    assert result.details["verification_outcome"] == "time_budget_exhausted"
    assert result.details["verification_retry_exhausted"] is True
    assert clock.now <= 1.0
    assert clock.sleep_calls == [pytest.approx(0.6)]
    assert client.calls[0][1] == pytest.approx(1.0)
    assert client.calls[1][1] == pytest.approx(0.8)


def test_apply_retry_audit_and_exhaustion_preserve_state_lock_and_single_publish(
    tmp_path: Path,
) -> None:
    service, store, server, request_id, clock = _apply_with_scripted_edge(
        tmp_path / "success",
        {"acme-corp": [False, True], "northstar-ai": [False, False]},
        max_attempts=3,
    )
    applied = service.apply_request(request_id)
    assert applied.rollout.status == "ACTIVE"
    assert applied.verification.details["verification_attempt_count"] == 2
    assert clock.sleep_calls == [0.5]
    audit = [event for event in store.list_audit_events(request_id=request_id)
             if event.event_type == "ROLLOUT_VERIFIED"]
    assert len(audit) == 1
    assert audit[0].details["details"]["verification_attempt_count"] == 2
    assert [
        item["attempt"] for item in audit[0].details["details"]["verification_attempts"]
    ] == [1, 2]
    assert len(store.list_snapshots()) == 1
    version_posts = [
        item for item in server.requests
        if item[0] == "POST" and "/versions/" in item[1]
    ]
    assert len(version_posts) == 1

    failed_service, failed_store, failed_server, failed_request_id, failed_clock = (
        _apply_with_scripted_edge(
            tmp_path / "exhaustion",
            {"acme-corp": [False], "northstar-ai": [False]},
            max_attempts=2,
        )
    )
    with pytest.raises(RolloutVerificationError) as raised:
        failed_service.apply_request(failed_request_id)
    failed_rollout_id = raised.value.verification.rollout_id
    failed_snapshot = failed_store.get_snapshot(failed_rollout_id)
    assert failed_snapshot is not None and failed_snapshot.status == "ROLLBACK_PENDING"
    failed_request = failed_store.get_change_request(failed_request_id)
    assert failed_request is not None and failed_request.status == "UNCERTAIN"
    assert failed_store.get_active_snapshot_for_tenant(
        project_id=PROJECT_ID,
        environment_id=ENV_ID,
        feature_id=FEATURE_ID,
        tenant_id="acme-corp",
    ) is not None
    failed_events = failed_store.list_audit_events(request_id=failed_request_id)
    failure_event = next(event for event in failed_events if event.event_type == "ROLLOUT_VERIFICATION_FAILED")
    assert failure_event.details["details"]["verification_attempt_count"] == 2
    assert failure_event.details["details"]["verification_retry_exhausted"] is True
    assert failed_clock.sleep_calls == [0.5]
    assert len(failed_store.list_snapshots()) == 1
    failed_version_posts = [
        item for item in failed_server.requests
        if item[0] == "POST" and "/versions/" in item[1]
    ]
    assert len(failed_version_posts) == 1


def test_restoration_verification_exhaustion_never_leaves_rolled_back_status(
    tmp_path: Path,
) -> None:
    service, store, _server, request_id, _clock = _apply_with_scripted_edge(
        tmp_path,
        {"acme-corp": [True, True], "northstar-ai": [False, False]},
        max_attempts=2,
    )
    applied = service.apply_request(request_id)
    with pytest.raises(RolloutVerificationError) as raised:
        service.rollback_rollout(
            applied.rollout.rollout_id,
            RollbackRequest(reason="Stage 7C.1 restoration verification", confirm_rollback=True),
        )
    assert raised.value.verification.status == "ROLLBACK_UNCERTAIN"
    snapshot = store.get_snapshot(applied.rollout.rollout_id)
    assert snapshot is not None and snapshot.status == "ROLLBACK_UNCERTAIN"
    request = store.get_change_request(request_id)
    assert request is not None and request.status == "UNCERTAIN"
    events = store.list_audit_events(request_id=request_id)
    assert not any(event.event_type == "ROLLBACK_SUCCEEDED" for event in events)
    failure = next(event for event in events if event.event_type == "RESTORATION_VERIFICATION_FAILED")
    assert failure.details["details"]["verification_retry_exhausted"] is True


def test_verification_configuration_is_bounded(tmp_path: Path) -> None:
    base = {
        "FLAGSMITH_MANAGEMENT_API_URL": "https://api.flagsmith.com",
        "FLAGSMITH_FLAGS_API_URL": "https://edge.api.flagsmith.com/api/v1",
        "FLAGSMITH_MANAGEMENT_API_KEY": MGMT_KEY,
        "FLAGSMITH_ENVIRONMENT_KEY": SERVER_ENV_KEY,
        "FLAGSMITH_PROJECT_ID": str(PROJECT_ID),
        "FLAGSMITH_ENVIRONMENT_API_KEY": ENV_API_KEY,
        "CHANGEPILOT_DB_PATH": str(tmp_path / "config.db"),
        "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
        "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
        "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
    }
    defaults = load_settings(environ=base)
    assert defaults.verification_max_attempts == 4
    assert defaults.verification_retry_delay_seconds == 2.0
    assert defaults.verification_max_total_seconds == 15.0
    for overrides in (
        {"CHANGEPILOT_VERIFICATION_MAX_ATTEMPTS": "11"},
        {"CHANGEPILOT_VERIFICATION_RETRY_DELAY_SECONDS": "-1"},
        {"CHANGEPILOT_VERIFICATION_MAX_TOTAL_SECONDS": "0"},
        {"CHANGEPILOT_VERIFICATION_MAX_TOTAL_SECONDS": "nan"},
    ):
        with pytest.raises(ConfigurationError):
            load_settings(environ={**base, **overrides})


@pytest.mark.parametrize(
    ("status_code", "expected_error"),
    [
        (503, FlagsmithTransientError),
        (501, FlagsmithAPIError),
        (401, FlagsmithAuthError),
    ],
)
def test_flags_api_status_errors_are_classified_for_safe_retry(
    tmp_path: Path,
    status_code: int,
    expected_error: type[FlagsmithAPIError],
) -> None:
    settings = _worker_settings(tmp_path / f"flags-{status_code}.db")
    client = FlagsmithClient(
        settings,
        flags_transport=httpx.MockTransport(
            lambda _request: httpx.Response(status_code, json={"error": "mocked"})
        ),
    )
    with pytest.raises(expected_error):
        client.evaluate_flag_for_identity("acme-corp", FEATURE_NAME)
    client.close()

