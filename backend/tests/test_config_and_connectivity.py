"""Tests for Stage A (configuration validation) and Stage B (Flagsmith connectivity & inspection)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import ConfigurationError, load_settings
from app.flagsmith_client import FlagsmithAPIError, FlagsmithAuthError, FlagsmithClient
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_AUDIENCE,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_JWKS_URL,
)


def _valid_env() -> dict[str, str]:
    return {
        "FLAGSMITH_MANAGEMENT_API_URL": "https://api.flagsmith.com",
        "FLAGSMITH_FLAGS_API_URL": "https://edge.api.flagsmith.com/api/v1",
        "FLAGSMITH_MANAGEMENT_API_KEY": "org_master_key_secret_1234",
        "FLAGSMITH_ENVIRONMENT_KEY": "ser.server_env_key_secret_5678",
        "FLAGSMITH_PROJECT_ID": "101",
        "FLAGSMITH_ENVIRONMENT_API_KEY": "client_env_key_abc123",
        "CHANGEPILOT_OPERATOR_TOKEN": "demo-operator-token",
        "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
        "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
        "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
    }


def test_load_settings__valid_env__returns_validated_settings() -> None:
    settings = load_settings(environ=_valid_env())

    assert settings.flagsmith_project_id == 101
    assert settings.flagsmith_environment_api_key == "client_env_key_abc123"
    assert settings.flagsmith_environment_key == "ser.server_env_key_secret_5678"
    assert settings.masked_summary["flagsmith_management_api_key_set"] is True
    assert "org_master_key_secret_1234" not in json.dumps(settings.masked_summary)
    assert "ser.server_env_key_secret_5678" not in json.dumps(settings.masked_summary)


def test_load_settings__missing_management_key__raises_configuration_error() -> None:
    env = _valid_env()
    env.pop("FLAGSMITH_MANAGEMENT_API_KEY")

    with pytest.raises(ConfigurationError, match="FLAGSMITH_MANAGEMENT_API_KEY"):
        load_settings(environ=env)


def test_load_settings__client_key_passed_as_server_key__raises_configuration_error() -> None:
    env = _valid_env()
    env["FLAGSMITH_ENVIRONMENT_KEY"] = "not_a_server_key"

    with pytest.raises(ConfigurationError, match="ser\\."):
        load_settings(environ=env)


def test_load_settings__server_key_passed_as_env_api_key__raises_configuration_error() -> None:
    env = _valid_env()
    env["FLAGSMITH_ENVIRONMENT_API_KEY"] = "ser.wrong_key_type"

    with pytest.raises(ConfigurationError, match="FLAGSMITH_ENVIRONMENT_API_KEY"):
        load_settings(environ=env)


@pytest.mark.parametrize("use_v2,expected_mode", [(False, "v1"), (True, "v2")])
def test_inspect_environment__valid_responses__detects_versioning_mode(
    use_v2: bool, expected_mode: str
) -> None:
    settings = load_settings(environ=_valid_env())

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Api-Key org_master_key_secret_1234"
        if request.url.path == "/api/v1/projects/101/":
            return httpx.Response(200, json={"id": 101, "name": "ChangePilot Demo"})
        if request.url.path == "/api/v1/environments/client_env_key_abc123/":
            return httpx.Response(
                200,
                json={
                    "id": 55,
                    "name": "Production",
                    "api_key": "client_env_key_abc123",
                    "project": 101,
                    "use_v2_feature_versioning": use_v2,
                    "minimum_change_request_approvals": None,
                },
            )
        if request.url.path == "/api/v1/projects/101/features/":
            assert request.url.params.get("environment") == "55"
            return httpx.Response(
                200,
                json={"results": [{"id": 1, "name": "ai_assistant_enabled"}], "next": None},
            )
        if request.url.path == "/api/v1/projects/101/segments/":
            return httpx.Response(
                200,
                json={"results": [{"id": 2, "name": "tenant_acme"}], "next": None},
            )
        return httpx.Response(404, json={"detail": "Not found"})

    def flags_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Environment-Key"] == "ser.server_env_key_secret_5678"
        if request.url.path == "/api/v1/flags/":
            return httpx.Response(200, json=[{"feature": {"name": "ai_assistant_enabled"}, "enabled": False}])
        return httpx.Response(404)

    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(mgmt_handler),
        flags_transport=httpx.MockTransport(flags_handler),
    ) as client:
        inspection = client.inspect_environment()

    assert inspection.project_id == 101
    assert inspection.environment_id == 55
    assert inspection.use_v2_feature_versioning is use_v2
    assert inspection.versioning_mode == expected_mode
    assert inspection.flags_api_reachable is True
    assert inspection.existing_feature_names == ["ai_assistant_enabled"]
    assert inspection.existing_segment_names == ["tenant_acme"]


def test_inspect_environment__invalid_api_key__raises_auth_error() -> None:
    settings = load_settings(environ=_valid_env())

    def mgmt_handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "Invalid token."})

    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(mgmt_handler),
        flags_transport=httpx.MockTransport(lambda _: httpx.Response(200, json=[])),
    ) as client:
        with pytest.raises(FlagsmithAuthError, match="authentication/authorization failed"):
            client.inspect_environment()


def test_inspect_environment__project_mismatch__raises_api_error() -> None:
    settings = load_settings(environ=_valid_env())

    def mgmt_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/projects/101/":
            return httpx.Response(200, json={"id": 101, "name": "ChangePilot Demo"})
        return httpx.Response(
            200,
            json={
                "id": 55,
                "name": "Production",
                "api_key": "client_env_key_abc123",
                "project": 999,
                "use_v2_feature_versioning": False,
            },
        )

    with FlagsmithClient(
        settings,
        management_transport=httpx.MockTransport(mgmt_handler),
        flags_transport=httpx.MockTransport(lambda _: httpx.Response(200, json=[])),
    ) as client:
        with pytest.raises(FlagsmithAPIError, match="belongs to project 999"):
            client.inspect_environment()
