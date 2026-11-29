"""ChangePilot Stage 7B security package: verified identity, JWT/OIDC, and RBAC."""

from app.security.authentication import RequestAuthenticator, extract_bearer_token
from app.security.authorization import (
    APPROVAL_DECISION_ROLES,
    OPERATOR_ACTION_ROLES,
    READINESS_DIAGNOSTIC_ROLES,
    READ_ALLOWED_ROLES,
    REQUEST_CREATE_ROLES,
    REQUEST_PREVIEW_ROLES,
    AuthorizationError,
    authorize_principal,
    authorize_tenant_resource,
    tenant_list_filter,
)
from app.security.jwt_verifier import (
    ALLOWED_JWT_TYPES,
    SAFE_ASYMMETRIC_ALGORITHMS,
    AuthenticationError,
    JWKSCacheClient,
    OIDCJWTVerifier,
    VerifiedJWT,
)
from app.security.principal import (
    WORKER_SERVICE_PRINCIPAL,
    Principal,
    Permission,
    build_human_actor_key,
    make_development_principal,
)
from app.security.roles import (
    ALL_RECOGNIZED_ROLES,
    Role,
    map_claims_to_roles,
    parse_role,
    parse_role_mapping,
)

__all__ = [
    "ALL_RECOGNIZED_ROLES",
    "ALLOWED_JWT_TYPES",
    "APPROVAL_DECISION_ROLES",
    "AuthenticationError",
    "AuthorizationError",
    "JWKSCacheClient",
    "OIDCJWTVerifier",
    "OPERATOR_ACTION_ROLES",
    "Principal",
    "Permission",
    "READINESS_DIAGNOSTIC_ROLES",
    "READ_ALLOWED_ROLES",
    "REQUEST_CREATE_ROLES",
    "REQUEST_PREVIEW_ROLES",
    "RequestAuthenticator",
    "Role",
    "SAFE_ASYMMETRIC_ALGORITHMS",
    "VerifiedJWT",
    "WORKER_SERVICE_PRINCIPAL",
    "authorize_principal",
    "authorize_tenant_resource",
    "tenant_list_filter",
    "build_human_actor_key",
    "extract_bearer_token",
    "make_development_principal",
    "map_claims_to_roles",
    "parse_role",
    "parse_role_mapping",
]
