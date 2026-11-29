"""Role definitions and explicit IdP claim-to-role mapping for ChangePilot RBAC."""

from __future__ import annotations

from enum import Enum
import json
from typing import Any, Mapping


class Role(str, Enum):
    """Canonical ChangePilot authorization roles enforcing separation of duties."""

    REQUESTER = "REQUESTER"
    APPROVER = "APPROVER"
    OPERATOR = "OPERATOR"
    ADMIN = "ADMIN"


ALL_RECOGNIZED_ROLES: frozenset[Role] = frozenset(Role)
_CANONICAL_ROLE_VALUES: dict[str, Role] = {role.value: role for role in Role}


def parse_role(value: Any) -> Role | None:
    """Strictly parse a canonical ChangePilot role string; return None if unrecognized."""
    if not isinstance(value, str):
        return None
    normalized = value.strip().upper()
    return _CANONICAL_ROLE_VALUES.get(normalized)


def parse_role_mapping(raw_json: str | None) -> dict[str, Role]:
    """Parse and validate CHANGEPILOT_OIDC_ROLE_MAPPING JSON dictionary."""
    if raw_json is None or not raw_json.strip():
        return {}
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"CHANGEPILOT_OIDC_ROLE_MAPPING must be valid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("CHANGEPILOT_OIDC_ROLE_MAPPING must be a JSON object mapping claim -> role.")

    mapping: dict[str, Role] = {}
    for raw_key, raw_target in parsed.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise ValueError("CHANGEPILOT_OIDC_ROLE_MAPPING keys must be non-empty strings.")
        role = parse_role(raw_target)
        if role is None:
            valid = ", ".join(r.value for r in Role)
            raise ValueError(
                f"Invalid ChangePilot role {raw_target!r} for claim key {raw_key!r}; expected one of: {valid}."
            )
        mapping[raw_key.strip()] = role
    return mapping


def _lookup_dotted_claim(claims: Mapping[str, Any], claim_path: str) -> Any:
    current: Any = claims
    for segment in claim_path.split("."):
        key = segment.strip()
        if not key or not isinstance(current, Mapping) or key not in current:
            return None
        current = current[key]
    return current


def extract_claim_values(claims: Mapping[str, Any], claim_path: str) -> tuple[str, ...]:
    """Safely extract clean string values from a flat or nested JWT claim."""
    if not claim_path or not claim_path.strip():
        return ()
    raw = _lookup_dotted_claim(claims, claim_path)
    if raw is None:
        return ()
    if isinstance(raw, str):
        stripped = raw.strip()
        return (stripped,) if stripped else ()
    if isinstance(raw, (list, tuple)):
        seen: list[str] = []
        for item in raw:
            if not isinstance(item, str):
                # Malformed claim element: fail closed for that element without throwing.
                continue
            val = item.strip()
            if val and val not in seen:
                seen.append(val)
        return tuple(seen)
    # Non-string, non-list claim types (bool, int, dict) are malformed and grant nothing.
    return ()


def map_claims_to_roles(
    claims: Mapping[str, Any],
    *,
    roles_claim: str = "roles",
    groups_claim: str = "groups",
    role_mapping: Mapping[str, Role] | None = None,
) -> tuple[tuple[Role, ...], tuple[str, ...]]:
    """Map JWT claims into canonical ChangePilot roles with zero default privilege escalation."""
    raw_roles = extract_claim_values(claims, roles_claim)
    raw_groups = extract_claim_values(claims, groups_claim)
    mapping = role_mapping or {}

    resolved: list[Role] = []
    if mapping:
        for candidate in (*raw_roles, *raw_groups):
            mapped = mapping.get(candidate)
            if mapped is not None and mapped not in resolved:
                resolved.append(mapped)
    else:
        for candidate in raw_roles:
            direct = _CANONICAL_ROLE_VALUES.get(candidate.strip())
            if direct is not None and direct not in resolved:
                resolved.append(direct)

    return tuple(resolved), raw_groups
