"""In-memory RS256/ES256 OIDC & JWKS test provider (zero network calls) for Stage 7B tests."""

from __future__ import annotations

import base64
import json
import time
from typing import Any, Iterable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
import httpx

DEFAULT_OIDC_ISSUER = "https://idp.example.com"
DEFAULT_OIDC_AUDIENCE = "changepilot-api"
DEFAULT_OIDC_JWKS_URL = "https://idp.example.com/.well-known/jwks.json"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _uint_b64url(value: int, length: int | None = None) -> str:
    byte_len = length or max(1, (value.bit_length() + 7) // 8)
    return _b64url_encode(value.to_bytes(byte_len, "big"))


# Generate fast deterministic-for-session asymmetric test keypairs once per pytest run.
_RSA_PRIVATE_KEY_1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_RSA_PRIVATE_KEY_2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_EC_PRIVATE_KEY_1 = ec.generate_private_key(ec.SECP256R1())


def _rsa_to_jwk(priv_key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    nums = priv_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "kid": kid,
        "n": _uint_b64url(nums.n),
        "e": _uint_b64url(nums.e),
    }


def _ec_to_jwk(priv_key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
    nums = priv_key.public_key().public_numbers()
    return {
        "kty": "EC",
        "use": "sig",
        "crv": "P-256",
        "kid": kid,
        "x": _uint_b64url(nums.x, 32),
        "y": _uint_b64url(nums.y, 32),
    }


class MockOIDCProvider:
    """Offline OIDC token minter and mocked JWKS HTTP endpoint."""

    def __init__(
        self,
        *,
        issuer: str = DEFAULT_OIDC_ISSUER,
        audience: str = DEFAULT_OIDC_AUDIENCE,
        jwks_url: str = DEFAULT_OIDC_JWKS_URL,
    ) -> None:
        self.issuer = issuer
        self.audience = audience
        self.jwks_url = jwks_url
        self.rsa_kid = "rsa-key-1"
        self.rotated_rsa_kid = "rsa-key-2"
        self.ec_kid = "ec-key-1"
        self.active_keys: list[dict[str, Any]] = [
            _rsa_to_jwk(_RSA_PRIVATE_KEY_1, self.rsa_kid),
            _ec_to_jwk(_EC_PRIVATE_KEY_1, self.ec_kid),
        ]
        self.jwks_requests: int = 0
        self.fail_status: int | None = None
        self.timeout_on_fetch: bool = False
        self.malformed_jwks_body: bytes | None = None

    def rotate_rsa_key(self) -> None:
        self.active_keys = [
            _rsa_to_jwk(_RSA_PRIVATE_KEY_2, self.rotated_rsa_kid),
            _ec_to_jwk(_EC_PRIVATE_KEY_1, self.ec_kid),
        ]

    def jwks_handler(self, request: httpx.Request) -> httpx.Response:
        self.jwks_requests += 1
        if self.timeout_on_fetch:
            raise httpx.ReadTimeout("Simulated JWKS endpoint timeout", request=request)
        if self.fail_status is not None:
            return httpx.Response(self.fail_status, json={"error": "jwks_unavailable"})
        if self.malformed_jwks_body is not None:
            return httpx.Response(200, content=self.malformed_jwks_body)
        return httpx.Response(200, json={"keys": self.active_keys})

    @property
    def jwks_transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.jwks_handler)

    def sign_jwt(
        self,
        claims: dict[str, Any] | None = None,
        *,
        sub: str = "user-default",
        roles: Iterable[str] = (),
        groups: Iterable[str] = (),
        issuer: str | None = None,
        audience: str | list[str] | None = None,
        exp: float | int | None = None,
        nbf: float | int | None = None,
        alg: str = "RS256",
        kid: str | None = None,
        typ: str | None = "JWT",
        header_overrides: dict[str, Any] | None = None,
        use_rotated_rsa: bool = False,
        use_ec: bool = False,
        tamper_signature: bool = False,
        omit_sub: bool = False,
        omit_exp: bool = False,
    ) -> str:
        now = int(time.time())
        payload: dict[str, Any] = {
            "iss": issuer if issuer is not None else self.issuer,
            "aud": audience if audience is not None else self.audience,
            "iat": now,
            "tenant_id": "acme-corp",
        }
        if not omit_sub:
            payload["sub"] = sub
        if not omit_exp:
            payload["exp"] = exp if exp is not None else (now + 600)
        if nbf is not None:
            payload["nbf"] = nbf
        role_list = list(roles)
        if role_list:
            payload["roles"] = role_list
        group_list = list(groups)
        if group_list:
            payload["groups"] = group_list
        if claims:
            payload.update(claims)

        resolved_kid = kid
        if resolved_kid is None:
            if use_ec:
                resolved_kid = self.ec_kid
            elif use_rotated_rsa:
                resolved_kid = self.rotated_rsa_kid
            else:
                resolved_kid = self.rsa_kid

        header: dict[str, Any] = {"alg": alg, "kid": resolved_kid}
        if typ is not None:
            header["typ"] = typ
        if header_overrides:
            header.update(header_overrides)

        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        if header.get("alg") == "none":
            return f"{header_b64}.{payload_b64}."

        if use_ec or alg == "ES256":
            der_sig = _EC_PRIVATE_KEY_1.sign(signing_input, ec.ECDSA(hashes.SHA256()))
            r_val, s_val = decode_dss_signature(der_sig)
            sig = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
        else:
            priv_key = _RSA_PRIVATE_KEY_2 if use_rotated_rsa else _RSA_PRIVATE_KEY_1
            if alg == "PS256":
                sig = priv_key.sign(
                    signing_input,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                    hashes.SHA256(),
                )
            else:
                sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())

        if tamper_signature:
            mutated = bytearray(sig)
            mutated[-1] ^= 0xFF
            sig = bytes(mutated)

        return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"

    def headers_for(
        self,
        sub: str,
        roles: Iterable[str],
        *,
        email: str | None = None,
        name: str | None = None,
        groups: Iterable[str] = (),
        tenant_id: str = "acme-corp",
        extra_claims: dict[str, Any] | None = None,
    ) -> dict[str, str]:
        claims: dict[str, Any] = dict(extra_claims or {})
        claims.setdefault("tenant_id", tenant_id)
        if email is not None:
            claims["email"] = email
        if name is not None:
            claims["name"] = name
        token = self.sign_jwt(claims, sub=sub, roles=roles, groups=groups)
        return {"Authorization": f"Bearer {token}"}


SHARED_MOCK_OIDC = MockOIDCProvider()


def requester_headers(sub: str = "alice-sub", *, tenant_id: str = "acme-corp", **kwargs: Any) -> dict[str, str]:
    return SHARED_MOCK_OIDC.headers_for(sub, ["REQUESTER"], tenant_id=tenant_id, email="alice@acme.io", name="Alice Requester", **kwargs)


def approver_headers(sub: str = "bob-sub", *, tenant_id: str = "acme-corp", **kwargs: Any) -> dict[str, str]:
    return SHARED_MOCK_OIDC.headers_for(sub, ["APPROVER"], tenant_id=tenant_id, email="bob@platform.io", name="Bob Approver", **kwargs)


def operator_headers(
    sub: str = "charlie-sub",
    *,
    tenant_id: str = "acme-corp",
    system_worker: bool = False,
    system_worker_status: bool = False,
    **kwargs: Any,
) -> dict[str, str]:
    extra_claims = dict(kwargs.pop("extra_claims", {}) or {})
    permissions = list(extra_claims.get("permissions", []))
    if system_worker:
        permissions.append("SYSTEM_WORKER_RUN")
    if system_worker_status:
        permissions.append("SYSTEM_WORKER_STATUS")
    if permissions:
        extra_claims["permissions"] = list(dict.fromkeys(permissions))
    return SHARED_MOCK_OIDC.headers_for(sub, ["OPERATOR"], tenant_id=tenant_id, email="charlie@platform.io", name="Charlie Operator", extra_claims=extra_claims, **kwargs)


def admin_headers(sub: str = "admin-sub", *, tenant_id: str = "acme-corp", **kwargs: Any) -> dict[str, str]:
    return SHARED_MOCK_OIDC.headers_for(sub, ["ADMIN"], tenant_id=tenant_id, email="admin@platform.io", name="Admin User", **kwargs)
