"""Configuration and environment validation for ChangePilot."""

from __future__ import annotations

import os
import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

from dotenv import load_dotenv

from app.security.jwt_verifier import SAFE_ASYMMETRIC_ALGORITHMS
from app.security.principal import Permission
from app.security.roles import Role, parse_role, parse_role_mapping

DEFAULT_MANAGEMENT_API_URL = "https://api.flagsmith.com"
DEFAULT_FLAGS_API_URL = "https://edge.api.flagsmith.com/api/v1"
DEFAULT_DB_PATH = "./changepilot.db"
DEFAULT_EXPIRY_POLL_SECONDS = 5
DEFAULT_VERIFICATION_MAX_ATTEMPTS = 4
DEFAULT_VERIFICATION_RETRY_DELAY_SECONDS = 2.0
DEFAULT_VERIFICATION_MAX_TOTAL_SECONDS = 15.0
DEFAULT_ENVIRONMENT = "development"
DEFAULT_AUTH_MODE = "oidc"
DEFAULT_OIDC_ALLOWED_ALGORITHMS: tuple[str, ...] = ("RS256", "ES256", "PS256")
DEFAULT_OIDC_ROLES_CLAIM = "roles"
DEFAULT_OIDC_GROUPS_CLAIM = "groups"
DEFAULT_OIDC_JWKS_TIMEOUT_SECONDS = 5.0
DEFAULT_OIDC_JWKS_CACHE_TTL_SECONDS = 300
DEFAULT_OIDC_CLOCK_SKEW_SECONDS = 30
_LOCAL_DEV_ENVIRONMENTS = frozenset({"development", "dev", "local", "test", "testing"})
_PRODUCTION_ENVIRONMENTS = frozenset({"production", "prod"})
_LOCAL_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_CORS_ORIGINS: tuple[str, ...] = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)
_INSECURE_OPERATOR_TOKEN_PLACEHOLDERS = frozenset(
    {
        "replace_with_a_random_secret",
        "changepilot-demo-token",
        "demo-operator-token",
        "your-token-here",
        "changeme",
        "change-me",
        "placeholder",
    }
)


class ConfigurationError(ValueError):
    """Raised when required ChangePilot or Flagsmith configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    """Validated backend-only configuration for ChangePilot."""

    flagsmith_management_api_url: str
    flagsmith_flags_api_url: str
    flagsmith_management_api_key: str = field(repr=False)
    flagsmith_environment_key: str = field(repr=False)
    flagsmith_project_id: int
    flagsmith_environment_api_key: str
    flagsmith_environment_id: int | None
    db_path: Path
    expiry_poll_seconds: int
    operator_token: str = field(default="", repr=False)
    request_timeout_seconds: float = 15.0
    environment: str = DEFAULT_ENVIRONMENT
    cors_origins: tuple[str, ...] = DEFAULT_CORS_ORIGINS
    allow_self_approval: bool = False
    worker_enabled: bool = False
    worker_max_retries: int = 5
    worker_retry_base_seconds: float = 5.0
    worker_retry_max_seconds: float = 300.0
    worker_lease_seconds: int = 60
    verification_max_attempts: int = DEFAULT_VERIFICATION_MAX_ATTEMPTS
    verification_retry_delay_seconds: float = DEFAULT_VERIFICATION_RETRY_DELAY_SECONDS
    verification_max_total_seconds: float = DEFAULT_VERIFICATION_MAX_TOTAL_SECONDS
    auth_mode: str = DEFAULT_AUTH_MODE
    auth_required: bool = True
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_url: str | None = None
    oidc_allowed_algorithms: tuple[str, ...] = DEFAULT_OIDC_ALLOWED_ALGORITHMS
    oidc_roles_claim: str = DEFAULT_OIDC_ROLES_CLAIM
    oidc_groups_claim: str = DEFAULT_OIDC_GROUPS_CLAIM
    oidc_role_mapping: dict[str, Role] = field(default_factory=dict)
    oidc_tenant_claim: str = "tenant_id"
    oidc_permissions_claim: str = "permissions"
    oidc_permission_mapping: dict[str, Permission] = field(default_factory=dict)
    oidc_jwks_timeout_seconds: float = DEFAULT_OIDC_JWKS_TIMEOUT_SECONDS
    oidc_jwks_cache_ttl_seconds: int = DEFAULT_OIDC_JWKS_CACHE_TTL_SECONDS
    oidc_clock_skew_seconds: int = DEFAULT_OIDC_CLOCK_SKEW_SECONDS
    dev_auth_token: str = field(default="", repr=False)
    local_development_enabled: bool = False
    dev_actor_subject: str = "dev-operator"
    dev_actor_roles: tuple[Role, ...] = ()
    dev_tenant_scope: str | None = None
    dev_permissions: tuple[Permission, ...] = ()

    @property
    def is_production(self) -> bool:
        return self.environment in _PRODUCTION_ENVIRONMENTS

    def to_flags_settings(self) -> "FlagsSettings":
        """Return read-only Flags API settings derived from full Settings."""
        return FlagsSettings(
            flagsmith_flags_api_url=self.flagsmith_flags_api_url,
            flagsmith_environment_key=self.flagsmith_environment_key,
            request_timeout_seconds=self.request_timeout_seconds,
        )

    @property
    def masked_summary(self) -> dict[str, object]:
        """Return safe non-secret summary for health/diagnostic output."""
        return {
            "flagsmith_management_api_url": self.flagsmith_management_api_url,
            "flagsmith_flags_api_url": self.flagsmith_flags_api_url,
            "flagsmith_project_id": self.flagsmith_project_id,
            "flagsmith_environment_api_key": mask_secret(self.flagsmith_environment_api_key),
            "flagsmith_environment_id": self.flagsmith_environment_id,
            "flagsmith_management_api_key_set": bool(self.flagsmith_management_api_key),
            "flagsmith_environment_key_set": bool(self.flagsmith_environment_key),
            "flagsmith_environment_key": mask_secret(self.flagsmith_environment_key),
            "operator_token_set": bool(self.operator_token),
            "db_path": str(self.db_path),
            "expiry_poll_seconds": self.expiry_poll_seconds,
            "environment": self.environment,
            "cors_origins": list(self.cors_origins),
            "allow_self_approval": self.allow_self_approval,
            "worker_enabled": self.worker_enabled,
            "worker_max_retries": self.worker_max_retries,
            "worker_retry_base_seconds": self.worker_retry_base_seconds,
            "worker_retry_max_seconds": self.worker_retry_max_seconds,
            "worker_lease_seconds": self.worker_lease_seconds,
            "verification_max_attempts": self.verification_max_attempts,
            "verification_retry_delay_seconds": self.verification_retry_delay_seconds,
            "verification_max_total_seconds": self.verification_max_total_seconds,
            "auth_mode": self.auth_mode,
            "auth_required": self.auth_required,
            "oidc_issuer": self.oidc_issuer,
            "oidc_audience": self.oidc_audience,
            "oidc_jwks_url_configured": bool(self.oidc_jwks_url),
            "oidc_allowed_algorithms": list(self.oidc_allowed_algorithms),
            "oidc_roles_claim": self.oidc_roles_claim,
            "oidc_groups_claim": self.oidc_groups_claim,
            "oidc_tenant_claim": self.oidc_tenant_claim,
            "oidc_permissions_claim": self.oidc_permissions_claim,
        }


@dataclass(frozen=True)
class FlagsSettings:
    """Validated read-only configuration for Flagsmith server-side flag evaluation."""

    flagsmith_flags_api_url: str
    flagsmith_environment_key: str = field(repr=False)
    request_timeout_seconds: float = 15.0

    @property
    def masked_summary(self) -> dict[str, object]:
        """Return safe non-secret summary for health/diagnostic output."""
        return {
            "flagsmith_flags_api_url": self.flagsmith_flags_api_url,
            "flagsmith_environment_key": mask_secret(self.flagsmith_environment_key),
            "flagsmith_environment_key_set": bool(self.flagsmith_environment_key),
        }


def mask_secret(value: str) -> str:
    """Mask a sensitive credential so only minimal prefix/suffix remain visible."""
    if not value:
        return ""
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def _mask_secret(value: str) -> str:
    return mask_secret(value)


def mask_text_secrets(text: str, secrets: Iterable[str]) -> str:
    """Replace any occurrences of non-empty secrets in text with masked values."""
    masked = text
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        if secret in masked:
            masked = masked.replace(secret, mask_secret(secret))
    return masked


def mask_data_secrets(data: Any, secrets: Iterable[str]) -> Any:
    """Recursively mask secret strings inside nested Python structures."""
    secret_list = tuple(sorted({s for s in secrets if s}, key=len, reverse=True))
    if not secret_list:
        return data
    if isinstance(data, str):
        return mask_text_secrets(data, secret_list)
    if isinstance(data, list):
        return [mask_data_secrets(item, secret_list) for item in data]
    if isinstance(data, tuple):
        return tuple(mask_data_secrets(item, secret_list) for item in data)
    if isinstance(data, dict):
        return {
            mask_data_secrets(k, secret_list): mask_data_secrets(v, secret_list)
            for k, v in data.items()
        }
    return data


def mask_exception_summary(exc: BaseException, secrets: Iterable[str] = ()) -> str:
    """Format an exception's type and sanitized message without emitting raw tracebacks."""
    return mask_text_secrets(f"{type(exc).__name__}: {exc}", secrets)


def _require_non_empty(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigurationError(f"Missing required environment variable: {name}")
    return value


def _parse_positive_int(value: str, name: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer, got {value!r}") from exc
    if parsed <= 0:
        raise ConfigurationError(f"{name} must be a positive integer, got {parsed}")
    return parsed


def _parse_positive_float(value: str, name: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be a number, got {value!r}") from exc
    if parsed <= 0:
        raise ConfigurationError(f"{name} must be positive, got {parsed}")
    return parsed


def _parse_bool(value: str, name: str) -> bool:
    normalized = value.strip().lower()
    if normalized in ("1", "true", "yes"):
        return True
    if normalized in ("0", "false", "no", ""):
        return False
    raise ConfigurationError(f"{name} must be a boolean ('true' or 'false'), got {value!r}")


def _parse_cors_origins(raw_value: str | None) -> tuple[str, ...]:
    if raw_value is None or not raw_value.strip():
        return DEFAULT_CORS_ORIGINS
    origins: list[str] = []
    for item in raw_value.split(","):
        origin = item.strip().rstrip("/")
        if not origin:
            continue
        if origin == "*":
            raise ConfigurationError(
                "Wildcard '*' is not allowed in CHANGEPILOT_CORS_ORIGINS; configure explicit frontend origins."
            )
        if not (origin.startswith("http://") or origin.startswith("https://")):
            raise ConfigurationError(
                f"CHANGEPILOT_CORS_ORIGINS entries must start with http:// or https://, got {origin!r}"
            )
        if origin not in origins:
            origins.append(origin)
    if not origins:
        raise ConfigurationError("CHANGEPILOT_CORS_ORIGINS must specify at least one explicit origin.")
    return tuple(origins)


def _normalize_url(value: str, name: str) -> str:
    url = value.strip().rstrip("/")
    if not (url.startswith("https://") or url.startswith("http://")):
        raise ConfigurationError(f"{name} must start with http:// or https://, got {value!r}")
    return url


def _validate_oidc_jwks_url(
    value: str,
    *,
    environment: str,
    local_development_enabled: bool,
) -> str:
    """Validate JWKS transport and authority before constructing the verifier."""
    normalized = _normalize_url(value, "CHANGEPILOT_OIDC_JWKS_URL")
    try:
        parsed = urlparse(normalized)
        hostname = parsed.hostname
        _ = parsed.port  # Forces urllib to reject malformed/out-of-range ports.
    except ValueError as exc:
        raise ConfigurationError("CHANGEPILOT_OIDC_JWKS_URL is malformed.") from exc
    if (
        parsed.scheme not in ("http", "https")
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or "#" in normalized
        or "\\" in parsed.netloc
        or any(character.isspace() for character in normalized)
    ):
        raise ConfigurationError(
            "CHANGEPILOT_OIDC_JWKS_URL must be an absolute HTTP(S) URL without credentials or fragments."
        )
    is_loopback = hostname.lower() in _LOCAL_LOOPBACK_HOSTS
    if parsed.scheme == "https":
        return normalized
    if (
        is_loopback
        and local_development_enabled
        and environment in {"local", "test", "testing"}
    ):
        return normalized
    raise ConfigurationError(
        "CHANGEPILOT_OIDC_JWKS_URL must use HTTPS; HTTP is allowed only for loopback IdPs "
        "in explicitly enabled local development."
    )


def _resolve_source_env(
    env_file: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> Mapping[str, str]:
    if environ is not None:
        return environ
    if env_file is not None:
        load_dotenv(dotenv_path=Path(env_file), override=False)
    else:
        default_env = Path(__file__).resolve().parent.parent / ".env"
        if default_env.exists():
            load_dotenv(dotenv_path=default_env, override=False)
    return os.environ


def _require_server_environment_key(env: Mapping[str, str]) -> str:
    environment_key = _require_non_empty(env, "FLAGSMITH_ENVIRONMENT_KEY")
    if not environment_key.startswith("ser."):
        raise ConfigurationError(
            "FLAGSMITH_ENVIRONMENT_KEY must be a Flagsmith Server-side Environment Key "
            "(prefixed with 'ser.'). Do not pass a client-side environment key."
        )
    return environment_key


def load_flags_settings(
    env_file: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> FlagsSettings:
    """Load and validate server-side Flagsmith Flags API configuration from .env/environ."""
    source_env = _resolve_source_env(env_file=env_file, environ=environ)
    flags_url = _normalize_url(
        source_env.get("FLAGSMITH_FLAGS_API_URL", DEFAULT_FLAGS_API_URL),
        "FLAGSMITH_FLAGS_API_URL",
    )
    environment_key = _require_server_environment_key(source_env)
    return FlagsSettings(
        flagsmith_flags_api_url=flags_url,
        flagsmith_environment_key=environment_key,
    )


def load_settings(
    env_file: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """Load and strictly validate configuration from environment variables and optional .env file."""
    source_env = _resolve_source_env(env_file=env_file, environ=environ)

    management_url = _normalize_url(
        source_env.get("FLAGSMITH_MANAGEMENT_API_URL", DEFAULT_MANAGEMENT_API_URL),
        "FLAGSMITH_MANAGEMENT_API_URL",
    )
    flags_url = _normalize_url(
        source_env.get("FLAGSMITH_FLAGS_API_URL", DEFAULT_FLAGS_API_URL),
        "FLAGSMITH_FLAGS_API_URL",
    )

    management_api_key = _require_non_empty(source_env, "FLAGSMITH_MANAGEMENT_API_KEY")
    environment_key = _require_server_environment_key(source_env)

    project_id = _parse_positive_int(
        _require_non_empty(source_env, "FLAGSMITH_PROJECT_ID"),
        "FLAGSMITH_PROJECT_ID",
    )
    environment_api_key = _require_non_empty(source_env, "FLAGSMITH_ENVIRONMENT_API_KEY")
    if environment_api_key.startswith("ser."):
        raise ConfigurationError(
            "FLAGSMITH_ENVIRONMENT_API_KEY must be the environment's client-side API key "
            "(used in Management API paths), not a 'ser.' server-side key."
        )

    raw_env_id = source_env.get("FLAGSMITH_ENVIRONMENT_ID", "").strip()
    environment_id = _parse_positive_int(raw_env_id, "FLAGSMITH_ENVIRONMENT_ID") if raw_env_id else None

    db_path = Path(source_env.get("CHANGEPILOT_DB_PATH", DEFAULT_DB_PATH).strip() or DEFAULT_DB_PATH)
    operator_token = source_env.get("CHANGEPILOT_OPERATOR_TOKEN", "").strip()

    environment = source_env.get("CHANGEPILOT_ENV", DEFAULT_ENVIRONMENT).strip().lower() or DEFAULT_ENVIRONMENT
    is_prod = environment in _PRODUCTION_ENVIRONMENTS
    normalized_op_token = operator_token.lower()
    if normalized_op_token == "replace_with_a_random_secret":
        raise ConfigurationError(
            "CHANGEPILOT_OPERATOR_TOKEN is still set to the .env.example placeholder; "
            "generate a unique random secret or remove it before running ChangePilot."
        )
    if is_prod and normalized_op_token in _INSECURE_OPERATOR_TOKEN_PLACEHOLDERS:
        raise ConfigurationError(
            "CHANGEPILOT_OPERATOR_TOKEN uses a known insecure example placeholder; "
            "configure OIDC authentication in production."
        )

    raw_poll = source_env.get("CHANGEPILOT_EXPIRY_POLL_SECONDS", str(DEFAULT_EXPIRY_POLL_SECONDS)).strip()
    expiry_poll_seconds = _parse_positive_int(raw_poll, "CHANGEPILOT_EXPIRY_POLL_SECONDS")

    cors_origins = _parse_cors_origins(source_env.get("CHANGEPILOT_CORS_ORIGINS"))
    allow_self_approval = _parse_bool(
        source_env.get("CHANGEPILOT_ALLOW_SELF_APPROVAL", "false"),
        "CHANGEPILOT_ALLOW_SELF_APPROVAL",
    )
    worker_enabled = _parse_bool(
        source_env.get("CHANGEPILOT_WORKER_ENABLED", "false"),
        "CHANGEPILOT_WORKER_ENABLED",
    )
    worker_max_retries = _parse_positive_int(
        source_env.get("CHANGEPILOT_WORKER_MAX_RETRIES", "5").strip(),
        "CHANGEPILOT_WORKER_MAX_RETRIES",
    )
    worker_retry_base_seconds = _parse_positive_float(
        source_env.get("CHANGEPILOT_WORKER_RETRY_BASE_SECONDS", "5.0").strip(),
        "CHANGEPILOT_WORKER_RETRY_BASE_SECONDS",
    )
    worker_retry_max_seconds = _parse_positive_float(
        source_env.get("CHANGEPILOT_WORKER_RETRY_MAX_SECONDS", "300.0").strip(),
        "CHANGEPILOT_WORKER_RETRY_MAX_SECONDS",
    )
    if worker_retry_max_seconds < worker_retry_base_seconds:
        raise ConfigurationError(
            "CHANGEPILOT_WORKER_RETRY_MAX_SECONDS must be >= CHANGEPILOT_WORKER_RETRY_BASE_SECONDS"
        )
    worker_lease_seconds = _parse_positive_int(
        source_env.get("CHANGEPILOT_WORKER_LEASE_SECONDS", "60").strip(),
        "CHANGEPILOT_WORKER_LEASE_SECONDS",
    )
    verification_max_attempts = _parse_positive_int(
        source_env.get(
            "CHANGEPILOT_VERIFICATION_MAX_ATTEMPTS",
            str(DEFAULT_VERIFICATION_MAX_ATTEMPTS),
        ).strip(),
        "CHANGEPILOT_VERIFICATION_MAX_ATTEMPTS",
    )
    if verification_max_attempts > 10:
        raise ConfigurationError("CHANGEPILOT_VERIFICATION_MAX_ATTEMPTS must be between 1 and 10.")
    raw_verification_retry_delay = source_env.get(
        "CHANGEPILOT_VERIFICATION_RETRY_DELAY_SECONDS",
        str(DEFAULT_VERIFICATION_RETRY_DELAY_SECONDS),
    ).strip()
    try:
        verification_retry_delay_seconds = float(raw_verification_retry_delay)
    except ValueError as exc:
        raise ConfigurationError(
            "CHANGEPILOT_VERIFICATION_RETRY_DELAY_SECONDS must be a number."
        ) from exc
    if (
        not math.isfinite(verification_retry_delay_seconds)
        or verification_retry_delay_seconds < 0
        or verification_retry_delay_seconds > 30
    ):
        raise ConfigurationError(
            "CHANGEPILOT_VERIFICATION_RETRY_DELAY_SECONDS must be between 0 and 30 seconds."
        )
    raw_verification_total = source_env.get(
        "CHANGEPILOT_VERIFICATION_MAX_TOTAL_SECONDS",
        str(DEFAULT_VERIFICATION_MAX_TOTAL_SECONDS),
    ).strip()
    try:
        verification_max_total_seconds = float(raw_verification_total)
    except ValueError as exc:
        raise ConfigurationError(
            "CHANGEPILOT_VERIFICATION_MAX_TOTAL_SECONDS must be a number."
        ) from exc
    if (
        not math.isfinite(verification_max_total_seconds)
        or verification_max_total_seconds <= 0
        or verification_max_total_seconds > 120
    ):
        raise ConfigurationError(
            "CHANGEPILOT_VERIFICATION_MAX_TOTAL_SECONDS must be greater than 0 and at most 120 seconds."
        )

    auth_mode = source_env.get("CHANGEPILOT_AUTH_MODE", DEFAULT_AUTH_MODE).strip().lower() or DEFAULT_AUTH_MODE
    local_development_enabled = _parse_bool(
        source_env.get("CHANGEPILOT_LOCAL_DEVELOPMENT", "false"),
        "CHANGEPILOT_LOCAL_DEVELOPMENT",
    )
    if auth_mode not in ("oidc", "development"):
        raise ConfigurationError(
            f"CHANGEPILOT_AUTH_MODE must be 'oidc' or 'development', got {auth_mode!r}"
        )
    auth_required = _parse_bool(
        source_env.get("CHANGEPILOT_AUTH_REQUIRED", "true"),
        "CHANGEPILOT_AUTH_REQUIRED",
    )
    if not auth_required:
        raise ConfigurationError(
            "CHANGEPILOT_AUTH_REQUIRED cannot be disabled; ChangePilot enforces fail-closed authentication."
        )

    oidc_issuer = source_env.get("CHANGEPILOT_OIDC_ISSUER", "").strip() or None
    oidc_audience = source_env.get("CHANGEPILOT_OIDC_AUDIENCE", "").strip() or None
    raw_jwks_url = source_env.get("CHANGEPILOT_OIDC_JWKS_URL", "").strip()
    oidc_jwks_url = _normalize_url(raw_jwks_url, "CHANGEPILOT_OIDC_JWKS_URL") if raw_jwks_url else None

    raw_algs = source_env.get("CHANGEPILOT_OIDC_ALLOWED_ALGORITHMS", "")
    if raw_algs.strip():
        algs = tuple(a.strip() for a in raw_algs.split(",") if a.strip())
    else:
        algs = DEFAULT_OIDC_ALLOWED_ALGORITHMS
    if not algs:
        raise ConfigurationError("CHANGEPILOT_OIDC_ALLOWED_ALGORITHMS cannot be empty.")
    for alg in algs:
        if alg.lower() == "none" or alg.upper().startswith("HS") or alg not in SAFE_ASYMMETRIC_ALGORITHMS:
            raise ConfigurationError(
                f"Unsafe or unsupported CHANGEPILOT_OIDC_ALLOWED_ALGORITHMS entry: {alg!r}"
            )

    oidc_roles_claim = source_env.get("CHANGEPILOT_OIDC_ROLES_CLAIM", DEFAULT_OIDC_ROLES_CLAIM).strip()
    oidc_groups_claim = source_env.get("CHANGEPILOT_OIDC_GROUPS_CLAIM", DEFAULT_OIDC_GROUPS_CLAIM).strip()
    oidc_tenant_claim = source_env.get("CHANGEPILOT_OIDC_TENANT_CLAIM", "tenant_id").strip()
    oidc_permissions_claim = source_env.get("CHANGEPILOT_OIDC_PERMISSIONS_CLAIM", "permissions").strip()
    if not oidc_roles_claim:
        raise ConfigurationError("CHANGEPILOT_OIDC_ROLES_CLAIM cannot be empty.")
    if not oidc_groups_claim:
        raise ConfigurationError("CHANGEPILOT_OIDC_GROUPS_CLAIM cannot be empty.")
    if not oidc_tenant_claim or not oidc_permissions_claim:
        raise ConfigurationError("OIDC tenant and permissions claim paths cannot be empty.")

    try:
        oidc_role_mapping = parse_role_mapping(source_env.get("CHANGEPILOT_OIDC_ROLE_MAPPING"))
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    raw_permission_mapping = source_env.get("CHANGEPILOT_OIDC_PERMISSION_MAPPING", "")
    try:
        parsed_permission_mapping = json.loads(raw_permission_mapping) if raw_permission_mapping.strip() else {}
    except json.JSONDecodeError as exc:
        raise ConfigurationError("CHANGEPILOT_OIDC_PERMISSION_MAPPING must be valid JSON.") from exc
    if not isinstance(parsed_permission_mapping, dict):
        raise ConfigurationError("CHANGEPILOT_OIDC_PERMISSION_MAPPING must be a JSON object.")
    oidc_permission_mapping: dict[str, Permission] = {}
    for raw_key, raw_permission in parsed_permission_mapping.items():
        if not isinstance(raw_key, str) or not raw_key.strip() or not isinstance(raw_permission, str):
            raise ConfigurationError("OIDC permission mapping keys and values must be non-empty strings.")
        try:
            oidc_permission_mapping[raw_key.strip()] = Permission(raw_permission.strip().upper())
        except ValueError as exc:
            raise ConfigurationError(f"Unknown permission {raw_permission!r} in OIDC permission mapping.") from exc

    oidc_jwks_timeout_seconds = _parse_positive_float(
        source_env.get(
            "CHANGEPILOT_OIDC_JWKS_TIMEOUT_SECONDS", str(DEFAULT_OIDC_JWKS_TIMEOUT_SECONDS)
        ).strip(),
        "CHANGEPILOT_OIDC_JWKS_TIMEOUT_SECONDS",
    )
    oidc_jwks_cache_ttl_seconds = _parse_positive_int(
        source_env.get(
            "CHANGEPILOT_OIDC_JWKS_CACHE_TTL_SECONDS", str(DEFAULT_OIDC_JWKS_CACHE_TTL_SECONDS)
        ).strip(),
        "CHANGEPILOT_OIDC_JWKS_CACHE_TTL_SECONDS",
    )
    raw_skew = source_env.get(
        "CHANGEPILOT_OIDC_CLOCK_SKEW_SECONDS", str(DEFAULT_OIDC_CLOCK_SKEW_SECONDS)
    ).strip()
    try:
        oidc_clock_skew_seconds = int(raw_skew)
    except ValueError as exc:
        raise ConfigurationError(
            f"CHANGEPILOT_OIDC_CLOCK_SKEW_SECONDS must be an integer, got {raw_skew!r}"
        ) from exc
    if oidc_clock_skew_seconds < 0 or oidc_clock_skew_seconds > 120:
        raise ConfigurationError(
            "CHANGEPILOT_OIDC_CLOCK_SKEW_SECONDS must be between 0 and 120 seconds."
        )

    dev_auth_token = source_env.get("CHANGEPILOT_DEV_AUTH_TOKEN", "").strip()
    dev_tenant_scope = source_env.get("CHANGEPILOT_DEV_TENANT_SCOPE", "").strip() or None
    dev_actor_subject = source_env.get("CHANGEPILOT_DEV_ACTOR_SUBJECT", "dev-operator").strip() or "dev-operator"
    raw_dev_permissions = source_env.get("CHANGEPILOT_DEV_PERMISSIONS", "").strip()
    dev_permissions: list[Permission] = []
    for item in filter(None, (part.strip().upper() for part in raw_dev_permissions.split(","))):
        try:
            permission = Permission(item)
        except ValueError as exc:
            raise ConfigurationError(f"Unknown permission {item!r} in CHANGEPILOT_DEV_PERMISSIONS.") from exc
        if permission not in dev_permissions:
            dev_permissions.append(permission)
    raw_dev_roles = source_env.get("CHANGEPILOT_DEV_ACTOR_ROLES", "").strip()
    parsed_dev_roles: list[Role] = []
    if raw_dev_roles:
        for item in raw_dev_roles.split(","):
            role = parse_role(item)
            if role is None:
                raise ConfigurationError(
                    f"Invalid role {item!r} in CHANGEPILOT_DEV_ACTOR_ROLES."
                )
            if role not in parsed_dev_roles:
                parsed_dev_roles.append(role)

    if auth_mode == "oidc":
        if not oidc_issuer:
            raise ConfigurationError(
                "Missing required OIDC configuration in oidc auth mode: CHANGEPILOT_OIDC_ISSUER"
            )
        if not oidc_audience:
            raise ConfigurationError(
                "Missing required OIDC configuration in oidc auth mode: CHANGEPILOT_OIDC_AUDIENCE"
            )
        if not oidc_jwks_url:
            raise ConfigurationError(
                "Missing required OIDC configuration in oidc auth mode: CHANGEPILOT_OIDC_JWKS_URL"
            )
        oidc_jwks_url = _validate_oidc_jwks_url(
            oidc_jwks_url,
            environment=environment,
            local_development_enabled=local_development_enabled,
        )
    else:
        if (
            not local_development_enabled
            or is_prod
            or environment not in {"local", "test", "testing"}
        ):
            raise ConfigurationError(
                "CHANGEPILOT_AUTH_MODE=development requires CHANGEPILOT_LOCAL_DEVELOPMENT=true "
                "and CHANGEPILOT_ENV=local (or test/testing)."
            )
        for origin in cors_origins:
            parsed_origin = urlparse(origin)
            host = (parsed_origin.hostname or "").lower()
            if host not in _LOCAL_LOOPBACK_HOSTS:
                raise ConfigurationError(
                    f"CHANGEPILOT_AUTH_MODE=development is forbidden with non-local CORS origin {origin!r}."
                )
        if not dev_auth_token:
            raise ConfigurationError(
                "CHANGEPILOT_AUTH_MODE=development requires an explicit non-empty CHANGEPILOT_DEV_AUTH_TOKEN."
            )
        if dev_auth_token.lower() in _INSECURE_OPERATOR_TOKEN_PLACEHOLDERS:
            raise ConfigurationError(
                "CHANGEPILOT_DEV_AUTH_TOKEN cannot use a known insecure placeholder."
            )

    return Settings(
        flagsmith_management_api_url=management_url,
        flagsmith_flags_api_url=flags_url,
        flagsmith_management_api_key=management_api_key,
        flagsmith_environment_key=environment_key,
        flagsmith_project_id=project_id,
        flagsmith_environment_api_key=environment_api_key,
        flagsmith_environment_id=environment_id,
        db_path=db_path,
        operator_token=operator_token,
        expiry_poll_seconds=expiry_poll_seconds,
        environment=environment,
        cors_origins=cors_origins,
        allow_self_approval=allow_self_approval,
        worker_enabled=worker_enabled,
        worker_max_retries=worker_max_retries,
        worker_retry_base_seconds=worker_retry_base_seconds,
        worker_retry_max_seconds=worker_retry_max_seconds,
        worker_lease_seconds=worker_lease_seconds,
        verification_max_attempts=verification_max_attempts,
        verification_retry_delay_seconds=verification_retry_delay_seconds,
        verification_max_total_seconds=verification_max_total_seconds,
        auth_mode=auth_mode,
        auth_required=auth_required,
        oidc_issuer=oidc_issuer,
        oidc_audience=oidc_audience,
        oidc_jwks_url=oidc_jwks_url,
        oidc_allowed_algorithms=algs,
        oidc_roles_claim=oidc_roles_claim,
        oidc_groups_claim=oidc_groups_claim,
        oidc_role_mapping=oidc_role_mapping,
        oidc_tenant_claim=oidc_tenant_claim,
        oidc_permissions_claim=oidc_permissions_claim,
        oidc_permission_mapping=oidc_permission_mapping,
        oidc_jwks_timeout_seconds=oidc_jwks_timeout_seconds,
        oidc_jwks_cache_ttl_seconds=oidc_jwks_cache_ttl_seconds,
        oidc_clock_skew_seconds=oidc_clock_skew_seconds,
        dev_auth_token=dev_auth_token,
        local_development_enabled=local_development_enabled,
        dev_actor_subject=dev_actor_subject,
        dev_actor_roles=tuple(parsed_dev_roles),
        dev_tenant_scope=dev_tenant_scope,
        dev_permissions=tuple(dev_permissions),
    )
