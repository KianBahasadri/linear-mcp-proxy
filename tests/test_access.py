"""Tests for Cloudflare Access RS256 JWT verification."""

from __future__ import annotations

import base64
import json
import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from linear_mcp.access import AccessAuthError, AccessJWTVerifier


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64u(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return _b64u(n.to_bytes(length, "big"))


def make_rsa_jwk_and_signer(kid: str = "k1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64u(pub_nums.n), "e": _int_b64u(pub_nums.e)}

    def sign(claims: dict, *, alg: str = "RS256", header_kid: str | None = kid) -> str:
        header = {"alg": alg, "typ": "JWT"}
        if header_kid is not None:
            header["kid"] = header_kid
        h = _b64u(json.dumps(header, separators=(",", ":")).encode())
        p = _b64u(json.dumps(claims, separators=(",", ":")).encode())
        sig = priv.sign(f"{h}.{p}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{h}.{p}.{_b64u(sig)}"

    return jwk, sign


def test_valid_jwt_and_case_insensitive_email():
    jwk, sign = make_rsa_jwk_and_signer("kid-1")
    now = 1_800_000_000.0
    verifier = AccessJWTVerifier(
        "https://team.cloudflareaccess.com",
        "aud-123",
        "owner@example.com",
        jwks_fetcher=lambda _url: {"keys": [jwk]},
        clock=lambda: now,
    )
    tok = sign({
        "iss": "https://team.cloudflareaccess.com",
        "aud": ["aud-123"],
        "exp": int(now) + 300,
        "nbf": int(now) - 10,
        "email": "Owner@Example.com",
        "sub": "user-1",
    })
    ident = verifier.verify(tok)
    assert ident.email == "owner@example.com"
    assert ident.subject == "user-1"


def test_rejects_bad_alg_wrong_email_aud_iss_exp_and_tampered_sig():
    jwk, sign = make_rsa_jwk_and_signer("kid-1")
    now = 1_800_000_000.0
    verifier = AccessJWTVerifier(
        "https://team.cloudflareaccess.com",
        "aud-123",
        "owner@example.com",
        jwks_fetcher=lambda _url: {"keys": [jwk]},
        clock=lambda: now,
    )
    base = {
        "iss": "https://team.cloudflareaccess.com",
        "aud": ["aud-123"],
        "exp": int(now) + 300,
        "email": "owner@example.com",
    }

    with pytest.raises(AccessAuthError):
        verifier.verify(None)
    with pytest.raises(AccessAuthError):
        verifier.verify(sign(base, alg="none"))
    with pytest.raises(AccessAuthError):
        verifier.verify(sign({**base, "email": "other@example.com"}))
    with pytest.raises(AccessAuthError):
        verifier.verify(sign({**base, "aud": ["wrong-aud"]}))
    with pytest.raises(AccessAuthError):
        verifier.verify(sign({**base, "iss": "https://evil.cloudflareaccess.com"}))
    with pytest.raises(AccessAuthError):
        verifier.verify(sign({**base, "exp": int(now) - 120}))
    with pytest.raises(AccessAuthError):
        verifier.verify(sign({**base, "nbf": int(now) + 120}))

    good = sign(base)
    tampered = good[:-4] + ("AAAA" if not good.endswith("AAAA") else "BBBB")
    with pytest.raises(AccessAuthError):
        verifier.verify(tampered)


def test_jwks_key_rotation_refreshes_on_unknown_kid():
    jwk1, sign1 = make_rsa_jwk_and_signer("kid-1")
    jwk2, sign2 = make_rsa_jwk_and_signer("kid-2")
    now = [1_800_000_000.0]
    active_keys = [[jwk1]]

    verifier = AccessJWTVerifier(
        "https://team.cloudflareaccess.com",
        "aud-123",
        "owner@example.com",
        jwks_fetcher=lambda _url: {"keys": active_keys[0]},
        clock=lambda: now[0],
    )
    claims = {
        "iss": "https://team.cloudflareaccess.com",
        "aud": "aud-123",
        "exp": int(now[0]) + 300,
        "email": "owner@example.com",
    }
    assert verifier.verify(sign1(claims)).email == "owner@example.com"

    active_keys[0] = [jwk2]
    now[0] += 60.0
    assert verifier.verify(sign2(claims)).email == "owner@example.com"
