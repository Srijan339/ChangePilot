"""Request authenticator bridging OIDC JWT verification and isolated development mode."""

from __future__ import annotations

import hmac
import re
from typing import TYPE_CHECKING, Any, Callable, Mapping

import httpx

from app.security.jwt_verifier import (
    AuthenticationError,
    JWKSCacheClient,
    OIDCJWTVerifier,
)
from app.security._local_mode import _LOCAL_DEVELOPMENT_CAPABILITY
from app.security.principal import (
    Permission,
    Principal,
    build_human_actor_key,
    make_development_principal,
    parse_permission,
)
from app.security.roles import Role, map_claims_to_roles, parse_role

if TYPE_CHECKING:
    from app.config import Settings


def extract_bearer_token(authorization_header: str | None) -> str:
    """Strictly extract the bearer credential from an HTTP Authorization header."""
    if authorization_header is None or not authorization_header.strip():
        raise AuthenticationError("Missing Authorization bearer header.")
    scheme, _, raw_token = authorization_header.strip().partition(" ")
    if scheme.lower() != "bearer" or not raw_token.strip() or " " in raw_token.strip():
        raise AuthenticationError("Invalid Authorization header; expected 'Bearer <token>'.")
    return raw_token.strip()


def _optional_clean_str(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    clean = value.strip()
    return clean if clean else None


class RequestAuthenticator:
    """Authenticates incoming HTTP requests into immutable server-derived Principals."""

    def __init__(
        self,
        settings: "Settings",
        *,
        jwks_transport: httpx.BaseTransport | None = None,
        wall_clock: Callable[[], float] | None = None,
        local_development_capability: object | None = None,
    ) -> None:
        self._settings = settings
        if (
            settings.auth_mode == "development"
            and local_development_capability is not _LOCAL_DEVELOPMENT_CAPABILITY
        ):
            raise AuthenticationError(
                "Development authentication is only available through the loopback local runner."
            )
        self._verifier: OIDCJWTVerifier | None = None
        if settings.auth_mode == "oidc":
            assert settings.oidc_issuer and settings.oidc_audience and settings.oidc_jwks_url
            jwks_client = JWKSCacheClient(
                jwks_url=settings.oidc_jwks_url,
                timeout_seconds=settings.oidc_jwks_timeout_seconds,
                cache_ttl_seconds=settings.oidc_jwks_cache_ttl_seconds,
                transport=jwks_transport,
            )
            self._verifier = OIDCJWTVerifier(
                issuer=settings.oidc_issuer,
                audience=settings.oidc_audience,
                jwks_client=jwks_client,
                allowed_algorithms=settings.oidc_allowed_algorithms,
                clock_skew_seconds=settings.oidc_clock_skew_seconds,
                wall_clock=wall_clock,
            )

    def authenticate_request(
        self,
        *,
        authorization_header: str | None,
        headers: Mapping[str, str] | None = None,
    ) -> Principal:
        """Authenticate an HTTP request using the active fail-closed auth mode."""
        if not self._settings.auth_required:
            if self._settings.environment == "production":
                raise AuthenticationError("Authentication cannot be disabled in production.")
        token = extract_bearer_token(authorization_header)

        if self._settings.auth_mode == "oidc":
            return self._authenticate_oidc(token)
        if self._settings.auth_mode == "development":
            return self._authenticate_development(token, headers=headers or {})
        raise AuthenticationError("Unsupported authentication mode.")

    def _authenticate_oidc(self, token: str) -> Principal:
        if self._verifier is None:
            raise AuthenticationError("OIDC verifier is not configured.")
        verified = self._verifier.verify(token)
        claims = verified.claims
        issuer = str(claims["iss"]).strip()
        subject_id = str(claims["sub"]).strip()
        roles, groups = map_claims_to_roles(
            claims,
            roles_claim=self._settings.oidc_roles_claim,
            groups_claim=self._settings.oidc_groups_claim,
            role_mapping=self._settings.oidc_role_mapping,
        )
        tenant_scope = _optional_clean_str(
            _claim_at_path(claims, self._settings.oidc_tenant_claim)
        )
        if tenant_scope is not None and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", tenant_scope) is None:
            tenant_scope = None
        permission_values = _claim_string_values(
            _claim_at_path(claims, self._settings.oidc_permissions_claim)
        )
        permission_values = tuple(
            dict.fromkeys(
                (
                    *permission_values,
                    *_claim_string_values(_claim_at_path(claims, self._settings.oidc_roles_claim)),
                    *groups,
                )
            )
        )
        permissions: list[Permission] = []
        role_defaults = {
            Role.REQUESTER: (Permission.TENANT_READ, Permission.TENANT_REQUEST_CREATE),
            Role.APPROVER: (Permission.TENANT_READ, Permission.TENANT_APPROVE),
            Role.OPERATOR: (Permission.TENANT_READ, Permission.TENANT_OPERATE),
            Role.ADMIN: (Permission.TENANT_READ,),
        }
        for role in roles:
            for permission in role_defaults[role]:
                if permission not in permissions:
                    permissions.append(permission)
        for value in permission_values:
            permission = self._settings.oidc_permission_mapping.get(value) or parse_permission(value)
            if permission is not None and permission not in permissions:
                permissions.append(permission)
        return Principal(
            actor_type="human",
            subject_id=subject_id,
            issuer=issuer,
            actor_key=build_human_actor_key(issuer, subject_id),
            authentication_method="oidc_jwt",
            identity_verified=True,
            roles=roles,
            permissions=tuple(permissions),
            tenant_scope=tenant_scope,
            groups=groups,
            email=_optional_clean_str(claims.get("email")),
            display_name=_optional_clean_str(claims.get("name"))
            or _optional_clean_str(claims.get("preferred_username")),
        )

    def _authenticate_development(
        self,
        token: str,
        *,
        headers: Mapping[str, str],
    ) -> Principal:
        if (
            not self._settings.local_development_enabled
            or self._settings.environment not in {"local", "test", "testing"}
        ):
            raise AuthenticationError(
                "Development authentication is only available in explicitly enabled local mode."
            )
        expected = self._settings.dev_auth_token
        if not expected or not hmac.compare_digest(token, expected):
            raise AuthenticationError("Invalid development authentication token.")

        lower_headers = {k.lower(): v for k, v in headers.items()}
        subject_id = (
            _optional_clean_str(lower_headers.get("x-changepilot-dev-subject"))
            or self._settings.dev_actor_subject
        )
        raw_roles_header = _optional_clean_str(lower_headers.get("x-changepilot-dev-roles"))
        if raw_roles_header is not None:
            parsed_roles: list[Role] = []
            for part in raw_roles_header.split(","):
                role = parse_role(part)
                if role is not None and role not in parsed_roles:
                    parsed_roles.append(role)
            roles = tuple(parsed_roles)
        else:
            roles = self._settings.dev_actor_roles

        return make_development_principal(
            subject_id=subject_id,
            roles=roles,
            email=_optional_clean_str(lower_headers.get("x-changepilot-dev-email")),
            display_name=_optional_clean_str(lower_headers.get("x-changepilot-dev-name")),
            tenant_scope=self._settings.dev_tenant_scope,
            permissions=tuple(
                dict.fromkeys(
                    (
                        *self._settings.dev_permissions,
                        *(
                            permission
                            for role in roles
                            for permission in {
                                Role.REQUESTER: (Permission.TENANT_READ, Permission.TENANT_REQUEST_CREATE),
                                Role.APPROVER: (Permission.TENANT_READ, Permission.TENANT_APPROVE),
                                Role.OPERATOR: (Permission.TENANT_READ, Permission.TENANT_OPERATE),
                                Role.ADMIN: (Permission.TENANT_READ,),
                            }[role]
                        ),
                    )
                )
            ),
        )


def _claim_at_path(claims: Mapping[str, Any], path: str) -> Any:
    current: Any = claims
    for segment in path.split("."):
        if not isinstance(current, Mapping) or not segment or segment not in current:
            return None
        current = current[segment]
    return current


def _claim_string_values(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if isinstance(value, (tuple, list)):
        return tuple(dict.fromkeys(item.strip() for item in value if isinstance(item, str) and item.strip()))
    return ()
