"""Provider-neutral OIDC/JWT cryptographic verifier and bounded JWKS client."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import threading
import time
from typing import Any, Callable, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
import httpx

ALLOWED_JWT_TYPES: frozenset[str] = frozenset(
    {"jwt", "at+jwt", "application/jwt", "application/at+jwt"}
)
SAFE_ASYMMETRIC_ALGORITHMS: frozenset[str] = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}
)
_MAX_JWT_CHARS = 16384
_MAX_JWKS_BYTES = 512 * 1024


class AuthenticationError(PermissionError):
    """Raised when credentials are missing, malformed, expired, untrusted, or unverifiable."""


_HASH_BY_ALG: dict[str, hashes.HashAlgorithm] = {
    "RS256": hashes.SHA256(),
    "RS384": hashes.SHA384(),
    "RS512": hashes.SHA512(),
    "PS256": hashes.SHA256(),
    "PS384": hashes.SHA384(),
    "PS512": hashes.SHA512(),
    "ES256": hashes.SHA256(),
    "ES384": hashes.SHA384(),
    "ES512": hashes.SHA512(),
}

_EC_PARAMS_BY_ALG: dict[str, tuple[str, type[ec.EllipticCurve], int]] = {
    "ES256": ("P-256", ec.SECP256R1, 32),
    "ES384": ("P-384", ec.SECP384R1, 48),
    "ES512": ("P-521", ec.SECP521R1, 66),
}


def _b64url_decode(segment: str, *, label: str) -> bytes:
    if not segment or not isinstance(segment, str):
        raise AuthenticationError(f"Malformed JWT {label}.")
    padded = segment + ("=" * ((4 - len(segment) % 4) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise AuthenticationError(f"Malformed base64url encoding in JWT {label}.") from exc


def _b64url_uint(value: Any, *, label: str) -> int:
    if not isinstance(value, str) or not value:
        raise AuthenticationError(f"Invalid JWK integer component {label!r}.")
    raw = _b64url_decode(value, label=f"jwk.{label}")
    parsed = int.from_bytes(raw, "big")
    if parsed <= 0:
        raise AuthenticationError(f"Invalid positive JWK integer component {label!r}.")
    return parsed


def _parse_json_object(raw: bytes, *, label: str) -> dict[str, Any]:
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise AuthenticationError(f"Malformed JSON in JWT {label}.") from exc
    if not isinstance(decoded, dict):
        raise AuthenticationError(f"JWT {label} must be a JSON object.")
    return decoded


def _is_numeric_timestamp(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _public_key_from_jwk(jwk: Mapping[str, Any], alg: str) -> Any:
    jwk_alg = jwk.get("alg")
    if jwk_alg is not None and str(jwk_alg).strip() != alg:
        raise AuthenticationError("JWK algorithm does not match token header algorithm.")
    kty = str(jwk.get("kty", "")).strip()
    if alg.startswith(("RS", "PS")):
        if kty != "RSA":
            raise AuthenticationError("JWK key type mismatch for RSA algorithm.")
        n_val = _b64url_uint(jwk.get("n"), label="n")
        e_val = _b64url_uint(jwk.get("e"), label="e")
        if n_val.bit_length() < 2048:
            raise AuthenticationError("RSA signing key size must be at least 2048 bits.")
        return rsa.RSAPublicNumbers(e=e_val, n=n_val).public_key()
    if alg.startswith("ES"):
        if kty != "EC":
            raise AuthenticationError("JWK key type mismatch for EC algorithm.")
        expected_crv, curve_cls, coord_size = _EC_PARAMS_BY_ALG[alg]
        if str(jwk.get("crv", "")).strip() != expected_crv:
            raise AuthenticationError("JWK elliptic curve does not match token algorithm.")
        x_bytes = _b64url_decode(str(jwk.get("x", "")), label="jwk.x")
        y_bytes = _b64url_decode(str(jwk.get("y", "")), label="jwk.y")
        if len(x_bytes) > coord_size or len(y_bytes) > coord_size:
            raise AuthenticationError("JWK EC coordinates exceed curve size.")
        x_val = int.from_bytes(x_bytes, "big")
        y_val = int.from_bytes(y_bytes, "big")
        return ec.EllipticCurvePublicNumbers(x=x_val, y=y_val, curve=curve_cls()).public_key()
    raise AuthenticationError("Unsupported JWT signing algorithm.")


def _verify_signature(*, public_key: Any, alg: str, signing_input: bytes, signature: bytes) -> None:
    hash_alg = _HASH_BY_ALG[alg]
    try:
        if alg.startswith("RS"):
            public_key.verify(signature, signing_input, padding.PKCS1v15(), hash_alg)
        elif alg.startswith("PS"):
            public_key.verify(
                signature,
                signing_input,
                padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=hash_alg.digest_size),
                hash_alg,
            )
        elif alg.startswith("ES"):
            _, _, coord_size = _EC_PARAMS_BY_ALG[alg]
            if len(signature) != 2 * coord_size:
                raise AuthenticationError("Invalid ECDSA signature length.")
            r_val = int.from_bytes(signature[:coord_size], "big")
            s_val = int.from_bytes(signature[coord_size:], "big")
            der_sig = encode_dss_signature(r_val, s_val)
            public_key.verify(der_sig, signing_input, ec.ECDSA(hash_alg))
        else:
            raise AuthenticationError("Unsupported JWT signing algorithm.")
    except AuthenticationError:
        raise
    except InvalidSignature as exc:
        raise AuthenticationError("JWT signature verification failed.") from exc
    except Exception as exc:
        raise AuthenticationError("JWT signature verification failed.") from exc


@dataclass(frozen=True)
class VerifiedJWT:
    """Validated JWT header and claims returned after signature & policy checks."""

    header: dict[str, Any]
    claims: dict[str, Any]


class JWKSCacheClient:
    """Thread-safe JWKS HTTP client with bounded timeouts, TTL caching, and fail-closed lookup."""

    def __init__(
        self,
        *,
        jwks_url: str,
        timeout_seconds: float = 5.0,
        cache_ttl_seconds: int = 300,
        refresh_cooldown_seconds: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._jwks_url = jwks_url.strip()
        self._timeout_seconds = max(0.5, float(timeout_seconds))
        self._cache_ttl_seconds = max(1, int(cache_ttl_seconds))
        self._refresh_cooldown_seconds = max(0.0, float(refresh_cooldown_seconds))
        self._transport = transport
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        self._cache_expires_at: float = 0.0
        self._last_refresh_at: float = -1e9

    def get_signing_key(self, kid: str) -> dict[str, Any]:
        """Resolve an active signing JWK by kid, refreshing safely when expired or rotating."""
        clean_kid = kid.strip()
        if not clean_kid:
            raise AuthenticationError("JWT header is missing required 'kid'.")

        now = self._clock()
        with self._lock:
            cache_valid = bool(self._keys_by_kid) and now < self._cache_expires_at
            if cache_valid and clean_kid in self._keys_by_kid:
                return dict(self._keys_by_kid[clean_kid])

            cooldown_elapsed = (now - self._last_refresh_at) >= self._refresh_cooldown_seconds
            if not cache_valid or cooldown_elapsed:
                self._refresh_locked(now)
                if clean_kid in self._keys_by_kid:
                    return dict(self._keys_by_kid[clean_kid])

        raise AuthenticationError("Signing key identifier is unknown or unavailable.")

    def _refresh_locked(self, now: float) -> None:
        self._last_refresh_at = now
        try:
            client_kwargs: dict[str, Any] = {
                "timeout": self._timeout_seconds,
                "follow_redirects": False,
            }
            if self._transport is not None:
                client_kwargs["transport"] = self._transport
            with httpx.Client(**client_kwargs) as client:
                response = client.get(
                    self._jwks_url,
                    headers={"Accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise AuthenticationError("OIDC signing key verification service is unavailable.") from exc

        if response.status_code != 200:
            raise AuthenticationError("OIDC signing key endpoint returned an error.")
        if len(response.content) > _MAX_JWKS_BYTES:
            raise AuthenticationError("OIDC JWKS response exceeded maximum safe size.")

        try:
            payload = response.json()
        except Exception as exc:
            raise AuthenticationError("OIDC JWKS response was not valid JSON.") from exc

        raw_keys = payload.get("keys") if isinstance(payload, dict) else None
        if not isinstance(raw_keys, list) or not raw_keys:
            raise AuthenticationError("OIDC JWKS payload contained no signing keys.")

        parsed: dict[str, dict[str, Any]] = {}
        for entry in raw_keys:
            if not isinstance(entry, dict):
                continue
            entry_use = entry.get("use")
            if entry_use is not None and str(entry_use).strip() != "sig":
                continue
            entry_kid = entry.get("kid")
            if isinstance(entry_kid, str) and entry_kid.strip():
                parsed[entry_kid.strip()] = dict(entry)

        if not parsed:
            raise AuthenticationError("OIDC JWKS contained no usable signing keys.")

        self._keys_by_kid = parsed
        self._cache_expires_at = self._clock() + self._cache_ttl_seconds


class OIDCJWTVerifier:
    """Strict OIDC/JWT bearer token verifier using JWKS asymmetric signatures."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_client: JWKSCacheClient,
        allowed_algorithms: Iterable[str] = ("RS256", "ES256", "PS256"),
        clock_skew_seconds: int = 30,
        wall_clock: Callable[[], float] | None = None,
    ) -> None:
        self._issuer = issuer.strip()
        self._audience = audience.strip()
        self._jwks_client = jwks_client
        algs = tuple(a.strip() for a in allowed_algorithms if a and a.strip())
        if not algs:
            raise ValueError("At least one safe asymmetric OIDC algorithm is required.")
        for alg in algs:
            if alg not in SAFE_ASYMMETRIC_ALGORITHMS:
                raise ValueError(f"Unsafe or unsupported JWT algorithm configured: {alg!r}")
        self._allowed_algorithms = frozenset(algs)
        self._clock_skew_seconds = max(0, min(int(clock_skew_seconds), 120))
        self._wall_clock = wall_clock or time.time

    def verify(self, token: str) -> VerifiedJWT:
        """Verify JWT syntax, header, cryptographic signature, and standard OIDC claims."""
        if not isinstance(token, str) or not token.strip() or len(token) > _MAX_JWT_CHARS:
            raise AuthenticationError("Invalid or oversized bearer token.")

        parts = token.strip().split(".")
        if len(parts) != 3:
            raise AuthenticationError("Malformed JWT structure.")

        header_b64, payload_b64, sig_b64 = parts
        header = _parse_json_object(_b64url_decode(header_b64, label="header"), label="header")
        claims = _parse_json_object(_b64url_decode(payload_b64, label="claims"), label="claims")
        signature = _b64url_decode(sig_b64, label="signature")

        raw_typ = header.get("typ")
        if raw_typ is not None:
            if not isinstance(raw_typ, str) or raw_typ.strip().lower() not in ALLOWED_JWT_TYPES:
                raise AuthenticationError("Unsupported JWT token type.")

        raw_alg = header.get("alg")
        if not isinstance(raw_alg, str) or not raw_alg.strip():
            raise AuthenticationError("JWT header is missing signing algorithm.")
        alg = raw_alg.strip()
        if alg.lower() == "none" or alg not in self._allowed_algorithms:
            raise AuthenticationError("JWT signing algorithm is not permitted.")

        raw_kid = header.get("kid")
        if not isinstance(raw_kid, str) or not raw_kid.strip():
            raise AuthenticationError("JWT header is missing required 'kid'.")

        jwk = self._jwks_client.get_signing_key(raw_kid)
        public_key = _public_key_from_jwk(jwk, alg)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        _verify_signature(
            public_key=public_key,
            alg=alg,
            signing_input=signing_input,
            signature=signature,
        )

        self._validate_claims(claims)
        return VerifiedJWT(header=header, claims=claims)

    def _validate_claims(self, claims: Mapping[str, Any]) -> None:
        now_ts = float(self._wall_clock())

        iss = claims.get("iss")
        if not isinstance(iss, str) or iss != self._issuer:
            raise AuthenticationError("JWT issuer does not match trusted OIDC issuer.")

        aud = claims.get("aud")
        aud_valid = (isinstance(aud, str) and aud == self._audience) or (
            isinstance(aud, list) and all(isinstance(x, str) for x in aud) and self._audience in aud
        )
        if not aud_valid:
            raise AuthenticationError("JWT audience does not match ChangePilot audience.")

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise AuthenticationError("JWT is missing required non-empty 'sub' claim.")

        exp = claims.get("exp")
        if not _is_numeric_timestamp(exp):
            raise AuthenticationError("JWT is missing valid 'exp' claim.")
        if float(exp) <= (now_ts - self._clock_skew_seconds):
            raise AuthenticationError("JWT token has expired.")

        if "nbf" in claims:
            nbf = claims["nbf"]
            if not _is_numeric_timestamp(nbf):
                raise AuthenticationError("JWT contains invalid 'nbf' claim.")
            if float(nbf) > (now_ts + self._clock_skew_seconds):
                raise AuthenticationError("JWT token is not yet valid.")

        if "iat" in claims and not _is_numeric_timestamp(claims["iat"]):
            raise AuthenticationError("JWT contains invalid 'iat' claim.")

        if "token_use" in claims:
            token_use = claims["token_use"]
            if not isinstance(token_use, str) or token_use.strip() not in ("access", "id"):
                raise AuthenticationError("JWT 'token_use' claim is not permitted.")
