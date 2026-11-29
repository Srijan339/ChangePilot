"""Stage 7A tests: placeholder operator-token rejection, .gitignore hygiene, and non-real fixtures."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import ConfigurationError, load_settings
from tests.oidc_test_helpers import (
    DEFAULT_OIDC_AUDIENCE,
    DEFAULT_OIDC_ISSUER,
    DEFAULT_OIDC_JWKS_URL,
)
from tests.test_stage2_targeting_and_rollback import (
    ENV_API_KEY,
    ENV_ID,
    FEATURE_ID,
    MGMT_KEY,
    OPERATOR_TOKEN,
    PROJECT_ID,
    SERVER_ENV_KEY,
)


def _base_env(db_path: Path, *, operator_token: str, env: str = "development") -> dict[str, str]:
    return {
        "FLAGSMITH_MANAGEMENT_API_URL": "https://api.flagsmith.com",
        "FLAGSMITH_FLAGS_API_URL": "https://edge.api.flagsmith.com/api/v1",
        "FLAGSMITH_MANAGEMENT_API_KEY": MGMT_KEY,
        "FLAGSMITH_ENVIRONMENT_KEY": SERVER_ENV_KEY,
        "FLAGSMITH_PROJECT_ID": str(PROJECT_ID),
        "FLAGSMITH_ENVIRONMENT_API_KEY": ENV_API_KEY,
        "FLAGSMITH_ENVIRONMENT_ID": str(ENV_ID),
        "CHANGEPILOT_DB_PATH": str(db_path),
        "CHANGEPILOT_OPERATOR_TOKEN": operator_token,
        "CHANGEPILOT_ENV": env,
        "CHANGEPILOT_OIDC_ISSUER": DEFAULT_OIDC_ISSUER,
        "CHANGEPILOT_OIDC_AUDIENCE": DEFAULT_OIDC_AUDIENCE,
        "CHANGEPILOT_OIDC_JWKS_URL": DEFAULT_OIDC_JWKS_URL,
    }


def test_example_placeholder_operator_tokens_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "cfg.db"

    # Unedited .env.example placeholder rejected in any environment
    with pytest.raises(ConfigurationError, match="placeholder"):
        load_settings(
            environ=_base_env(
                db_path,
                operator_token="REPLACE_WITH_A_RANDOM_SECRET",
                env="development",
            )
        )

    # Known example/default placeholders rejected in production
    for weak in ("changepilot-demo-token", "changeme", "placeholder", "REPLACE_WITH_A_RANDOM_SECRET"):
        with pytest.raises(ConfigurationError, match="placeholder"):
            load_settings(
                environ=_base_env(db_path, operator_token=weak, env="production")
            )

    # Strong operator token accepted cleanly in production
    settings = load_settings(
        environ=_base_env(db_path, operator_token=OPERATOR_TOKEN, env="production")
    )
    assert settings.operator_token == OPERATOR_TOKEN


def test_gitignore_and_synthetic_fixture_hygiene() -> None:
    root = Path(__file__).resolve().parent.parent
    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    for required_rule in (
        ".env",
        ".env.*",
        "!.env.example",
        "*.db",
        "*.db-wal",
        "*.db-shm",
        "__pycache__/",
        ".pytest_cache/",
    ):
        assert required_rule in gitignore

    env_example = (root / ".env.example").read_text(encoding="utf-8")
    assert "CHANGEPILOT_OPERATOR_TOKEN=REPLACE_WITH_A_RANDOM_SECRET" in env_example
    assert "changepilot-demo-token" not in env_example

    assert ENV_API_KEY == "test_flagsmith_environment_key_NOT_REAL_123456789"
