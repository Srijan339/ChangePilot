"""Tests for read-only Flagsmith baseline evaluation in ChangePilot."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.baseline import BASELINE_FEATURE_NAME, evaluate_baseline
from app.config import ConfigurationError, FlagsSettings, load_flags_settings
from app.flagsmith_client import FlagsmithAPIError, FlagsmithAuthError, FlagsmithClient
from scripts import check_baseline

SECRET_ENV_KEY = "ser.server_env_key_secret_5678"


def _flags_settings() -> FlagsSettings:
    return FlagsSettings(
        flagsmith_flags_api_url="https://edge.api.flagsmith.com/api/v1",
        flagsmith_environment_key=SECRET_ENV_KEY,
    )


def _identity_payload(identifier: str, enabled: bool, feature_name: str = BASELINE_FEATURE_NAME) -> dict[str, Any]:
    return {
        "identifier": identifier,
        "flags": [
            {
                "feature": {"id": 42, "name": feature_name, "type": "STANDARD"},
                "enabled": enabled,
                "feature_state_value": None,
            }
        ],
        "traits": [{"trait_key": "tenant_id", "trait_value": identifier}],
    }


def test_load_flags_settings__from_dotenv_file_only_server_key__succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("FLAGSMITH_ENVIRONMENT_KEY", raising=False)
    monkeypatch.delenv("FLAGSMITH_FLAGS_API_URL", raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "FLAGSMITH_FLAGS_API_URL=http://localhost:8000/api/v1/\n"
        f"FLAGSMITH_ENVIRONMENT_KEY={SECRET_ENV_KEY}\n",
        encoding="utf-8",
    )

    settings = load_flags_settings(env_file=env_file)

    assert settings.flagsmith_flags_api_url == "http://localhost:8000/api/v1"
    assert settings.flagsmith_environment_key == SECRET_ENV_KEY
    assert settings.masked_summary["flagsmith_environment_key_set"] is True
    assert SECRET_ENV_KEY not in json.dumps(settings.masked_summary)
    assert SECRET_ENV_KEY not in repr(settings)


def test_load_flags_settings__missing_or_client_key__raises_configuration_error() -> None:
    with pytest.raises(ConfigurationError, match="FLAGSMITH_ENVIRONMENT_KEY"):
        load_flags_settings(environ={})

    client_key = "client_env_key_not_server"
    with pytest.raises(ConfigurationError, match="ser\\.") as exc_info:
        load_flags_settings(environ={"FLAGSMITH_ENVIRONMENT_KEY": client_key})
    assert client_key not in str(exc_info.value)


def test_evaluate_baseline__acme_and_northstar_false__uses_remote_transient_evaluation() -> None:
    settings = _flags_settings()
    recorded_requests: list[tuple[str, str, dict[str, Any]]] = []

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Unexpected Management API call during read-only baseline: {request.method} {request.url}")

    def flags_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Environment-Key"] == SECRET_ENV_KEY
        assert request.headers["Cache-Control"] == "no-cache"
        assert request.method == "POST"
        assert request.url.path == "/api/v1/identities/"
        body = json.loads(request.content.decode("utf-8"))
        recorded_requests.append((request.method, request.url.path, body))
        identifier = body["identifier"]
        return httpx.Response(200, json=_identity_payload(identifier, enabled=False))

    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(mgmt_handler),
        flags_transport=httpx.MockTransport(flags_handler),
    ) as client:
        report = evaluate_baseline(client)

    assert report.baseline_matched is True
    assert report.feature_name == "ai_assistant_enabled"
    assert len(recorded_requests) == 2

    for expected_id, (method, path, body) in zip(["acme-corp", "northstar-ai"], recorded_requests):
        assert method == "POST"
        assert path == "/api/v1/identities/"
        assert body == {
            "identifier": expected_id,
            "transient": True,
            "traits": [
                {
                    "trait_key": "tenant_id",
                    "trait_value": expected_id,
                    "transient": True,
                }
            ],
        }

    by_id = {item.identifier: item for item in report.evaluations}
    assert by_id["acme-corp"].enabled is False
    assert by_id["acme-corp"].flagsmith_response == _identity_payload("acme-corp", enabled=False)
    assert by_id["northstar-ai"].enabled is False
    assert by_id["northstar-ai"].flagsmith_response == _identity_payload("northstar-ai", enabled=False)


def test_evaluate_baseline__unexpected_true_value__reports_actual_and_likely_cause() -> None:
    settings = _flags_settings()

    def flags_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        identifier = body["identifier"]
        enabled = identifier == "northstar-ai"
        return httpx.Response(200, json=_identity_payload(identifier, enabled=enabled))

    with FlagsmithClient(settings, flags_transport=httpx.MockTransport(flags_handler)) as client:
        report = evaluate_baseline(client)

    assert report.baseline_matched is False
    by_id = {item.identifier: item for item in report.evaluations}
    assert by_id["acme-corp"].enabled is False
    assert by_id["acme-corp"].matches_expected is True
    assert by_id["acme-corp"].mismatch_cause is None

    assert by_id["northstar-ai"].enabled is True
    assert by_id["northstar-ai"].matches_expected is False
    assert by_id["northstar-ai"].mismatch_cause is not None
    assert "true" in by_id["northstar-ai"].mismatch_cause
    assert "northstar-ai" in by_id["northstar-ai"].mismatch_cause


def test_evaluate_flag_for_identity__missing_feature__raises_error_without_forcing_false() -> None:
    settings = _flags_settings()

    def flags_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"identifier": "acme-corp", "flags": [], "traits": []})

    with FlagsmithClient(settings, flags_transport=httpx.MockTransport(flags_handler)) as client:
        with pytest.raises(FlagsmithAPIError, match="ai_assistant_enabled"):
            client.evaluate_flag_for_identity(
                identifier="acme-corp",
                feature_name="ai_assistant_enabled",
                traits={"tenant_id": "acme-corp"},
            )


def test_flagsmith_client__masks_credentials_in_logs_and_errors(caplog: pytest.LogCaptureFixture) -> None:
    settings = _flags_settings()

    def auth_error_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": f"Bad key {SECRET_ENV_KEY}"})

    with caplog.at_level(logging.INFO):
        with FlagsmithClient(settings, flags_transport=httpx.MockTransport(auth_error_handler)) as client:
            with pytest.raises(FlagsmithAuthError) as auth_exc:
                client.evaluate_flag_for_identity("acme-corp", "ai_assistant_enabled")

    assert SECRET_ENV_KEY not in str(auth_exc.value)
    assert SECRET_ENV_KEY not in json.dumps(auth_exc.value.detail)
    assert SECRET_ENV_KEY not in caplog.text

    def conn_error_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"Failed connecting with {SECRET_ENV_KEY}", request=request)

    with FlagsmithClient(settings, flags_transport=httpx.MockTransport(conn_error_handler)) as client:
        with pytest.raises(FlagsmithAPIError) as conn_exc:
            client.evaluate_flag_for_identity("acme-corp", "ai_assistant_enabled")

    assert SECRET_ENV_KEY not in str(conn_exc.value)
    assert "ser....5678" in str(conn_exc.value)


def test_check_baseline_script__success_and_mismatch_and_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = _flags_settings()
    monkeypatch.setattr(check_baseline, "load_flags_settings", lambda: settings)

    def make_client(flag_values: dict[str, bool]):
        def flags_handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            identifier = body["identifier"]
            return httpx.Response(200, json=_identity_payload(identifier, enabled=flag_values[identifier]))

        return lambda s: FlagsmithClient(s, flags_transport=httpx.MockTransport(flags_handler))

    # Case 1: Baseline matches (both false)
    monkeypatch.setattr(check_baseline, "FlagsmithClient", make_client({"acme-corp": False, "northstar-ai": False}))
    exit_code = check_baseline.main()
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "- Acme: false" in out
    assert "- Northstar: false" in out
    assert SECRET_ENV_KEY not in out
    payload = json.loads(out.split("\n", 2)[2])
    assert payload["status"] == "ok"
    assert payload["summary"] == {"Acme": False, "Northstar": False}
    assert len(payload["evaluations"]) == 2
    assert payload["evaluations"][0]["flagsmith_response"]["identifier"] == "acme-corp"

    # Case 2: Mismatch (Acme true)
    monkeypatch.setattr(check_baseline, "FlagsmithClient", make_client({"acme-corp": True, "northstar-ai": False}))
    exit_code = check_baseline.main()
    out = capsys.readouterr().out
    assert exit_code == 3
    assert "- Acme: true" in out
    assert "- Northstar: false" in out
    payload = json.loads(out.split("\n", 2)[2])
    assert payload["status"] == "baseline_mismatch"
    assert payload["mismatches"][0]["actual"] is True
    assert payload["mismatches"][0]["likely_cause"]

    # Case 3: API error masks secret
    def failing_client(s: FlagsSettings) -> FlagsmithClient:
        return FlagsmithClient(
            s,
            flags_transport=httpx.MockTransport(
                lambda _: httpx.Response(500, text=f"Server leaked {SECRET_ENV_KEY}")
            ),
        )

    monkeypatch.setattr(check_baseline, "FlagsmithClient", failing_client)
    exit_code = check_baseline.main()
    out = capsys.readouterr().out
    assert exit_code == 2
    assert SECRET_ENV_KEY not in out
    assert "ser....5678" in out
