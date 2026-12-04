"""Cloudflare Access JWT verification (RS256 against team JWKS)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import threading
import time
from typing import Callable
from urllib.error import URLError
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

JWKS_REFRESH_INTERVAL_SECONDS = 3600
JWKS_MIN_REFRESH_GAP_SECONDS = 30
JWT_CLOCK_SKEW_SECONDS = 60
JWKS_HTTP_TIMEOUT_SECONDS = 10


class AccessAuthError(ValueError):
    """Raised when Cf-Access-Jwt-Assertion is missing or invalid."""


@dataclass(frozen=True)
class AccessIdentity:
    email: str
    subject: str
    expires_at: int


def _b64url_decode(segment: str) -> bytes:
    if not segment or any(ch.isspace() for ch in segment):
        raise AccessAuthError("Malformed base64url segment")
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise AccessAuthError("Invalid base64url encoding") from exc


def _rsa_public_key_from_jwk(jwk: dict) -> rsa.RSAPublicKey:
    if jwk.get("kty") != "RSA" or not jwk.get("n") or not jwk.get("e"):
        raise AccessAuthError("Unsupported JWK entry")
    n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
    e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
    return rsa.RSAPublicNumbers(e, n).public_key()


def _fetch_jwks_http(certs_url: str) -> dict:
    req = Request(certs_url, headers={"Accept": "application/json", "User-Agent": "linear-mcp-proxy/1"})
    try:
        with urlopen(req, timeout=JWKS_HTTP_TIMEOUT_SECONDS) as resp:
            if resp.status != 200:
                raise AccessAuthError(f"JWKS endpoint returned HTTP {resp.status}")
            return json.loads(resp.read(262144).decode("utf-8"))
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        raise AccessAuthError(f"Failed to fetch Cloudflare Access JWKS: {exc}") from exc


class AccessJWTVerifier:
    """Validates Cf-Access-Jwt-Assertion tokens against Cloudflare Access JWKS."""

    def __init__(
        self,
        issuer: str,
        audience: str,
        allowed_email: str,
        *,
        jwks_fetcher: Callable[[str], dict] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.certs_url = f"{self.issuer}/cdn-cgi/access/certs"
        self.audience = audience
        self.allowed_email = allowed_email.lower()
        self._fetch_jwks = jwks_fetcher or _fetch_jwks_http
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._keys: dict[str, rsa.RSAPublicKey] = {}
        self._last_refresh = 0.0

    def _load_keys(self, *, force: bool = False) -> dict[str, rsa.RSAPublicKey]:
        now = self._clock()
        with self._lock:
            age = now - self._last_refresh
            if self._keys and not force and age < JWKS_REFRESH_INTERVAL_SECONDS:
                return dict(self._keys)
            if force and self._keys and age < JWKS_MIN_REFRESH_GAP_SECONDS:
                return dict(self._keys)

        payload = self._fetch_jwks(self.certs_url)
        raw_keys = payload.get("keys")
        if not isinstance(raw_keys, list) or not raw_keys:
            raise AccessAuthError("JWKS response contained no keys")

        parsed: dict[str, rsa.RSAPublicKey] = {}
        for entry in raw_keys:
            if not isinstance(entry, dict) or not isinstance(entry.get("kid"), str):
                continue
            if entry.get("kty") != "RSA":
                continue
            parsed[entry["kid"]] = _rsa_public_key_from_jwk(entry)
        if not parsed:
            raise AccessAuthError("JWKS response contained no usable RSA keys")

        with self._lock:
            self._keys = parsed
            self._last_refresh = now
            return dict(self._keys)

    def _get_key(self, kid: str) -> rsa.RSAPublicKey:
        keys = self._load_keys(force=False)
        key = keys.get(kid)
        if key is not None:
            return key
        keys = self._load_keys(force=True)
        key = keys.get(kid)
        if key is None:
            raise AccessAuthError("Unknown JWT signing key id")
        return key

    def verify(self, token: str | None) -> AccessIdentity:
        if not token or not isinstance(token, str):
            raise AccessAuthError("Missing Cf-Access-Jwt-Assertion header")
        token = token.strip()
        parts = token.split(".")
        if len(parts) != 3:
            raise AccessAuthError("Malformed JWT")
        header_b64, payload_b64, sig_b64 = parts

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise AccessAuthError("Invalid JWT JSON encoding") from exc

        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise AccessAuthError("Invalid JWT structure")
        if header.get("alg") != "RS256":
            raise AccessAuthError("Unsupported JWT algorithm")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise AccessAuthError("Missing JWT kid")

        public_key = self._get_key(kid)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = _b64url_decode(sig_b64)
        try:
            public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as exc:
            raise AccessAuthError("Invalid JWT signature") from exc

        if claims.get("iss") != self.issuer:
            raise AccessAuthError("JWT issuer mismatch")

        aud = claims.get("aud")
        aud_matches = (aud == self.audience) if isinstance(aud, str) else (
            isinstance(aud, list) and self.audience in aud
        )
        if not aud_matches:
            raise AccessAuthError("JWT audience mismatch")

        now = self._clock()
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or now > exp + JWT_CLOCK_SKEW_SECONDS:
            raise AccessAuthError("JWT expired")

        nbf = claims.get("nbf")
        if nbf is not None:
            if not isinstance(nbf, (int, float)) or now < nbf - JWT_CLOCK_SKEW_SECONDS:
                raise AccessAuthError("JWT not yet valid")

        email = claims.get("email")
        if not isinstance(email, str) or email.lower() != self.allowed_email:
            raise AccessAuthError("JWT email is not authorized")

        sub = claims.get("sub")
        subject = sub if isinstance(sub, str) else ""
        return AccessIdentity(email=email.lower(), subject=subject, expires_at=int(exp))
