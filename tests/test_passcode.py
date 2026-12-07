"""Tests for ECDSA P-256 asymmetric rolling passcodes and WebCrypto bookmarklet interop."""

from __future__ import annotations

import shutil
import subprocess
import pytest

from linear_mcp.config import Config
from linear_mcp.passcode import (
    PasscodeStatus,
    PasscodeVerifier,
    build_bookmarklet,
    build_mint_html,
    build_signer_js,
    generate_keypair,
    mint_passcode,
)


def test_twelve_hour_window_from_first_use_and_monotonic_invalidation():
    priv, pub = generate_keypair()
    now = [1_800_000_000.0]
    verifier = PasscodeVerifier(
        pub,
        max_mint_age_seconds=900,
        clock=lambda: now[0],
    )
    assert verifier.ttl_seconds == 43200

    cfg = Config.from_env(
        {
            "OPAQUE_PATH_TOKEN": "a" * 32,
            "LINEAR_API_KEY": "test-key",
            "ACCESS_ISSUER": "https://team.cloudflareaccess.com",
            "ACCESS_AUDIENCE": "aud-123",
            "ALLOWED_EMAIL": "owner@example.com",
            "PASSCODE_PUBLIC_KEY_PEM": pub,
        }
    )
    assert cfg.passcode_ttl_seconds == 43200

    # Missing passcode is distinct from invalid signature.
    assert verifier.verify(None).status == PasscodeStatus.MISSING
    assert verifier.verify("   ").status == PasscodeStatus.MISSING

    # Mint at t=0, first use 10 minutes later (within 15m mint age).
    tok1 = mint_passcode(priv, now_ms=int(now[0] * 1000))
    now[0] += 600.0
    res1 = verifier.verify(tok1)
    assert res1.status == PasscodeStatus.VALID
    assert res1.newly_activated is True

    # Valid right up to 12 hours after first use (even though mint age is now > 12h).
    now[0] += 43199.0
    res2 = verifier.verify(tok1)
    assert res2.status == PasscodeStatus.VALID
    assert res2.newly_activated is False

    # Past 12 hours from first use -> expired.
    now[0] += 2.0
    assert verifier.verify(tok1).status == PasscodeStatus.EXPIRED


def test_newer_token_immediately_invalidates_prior_active_token():
    priv, pub = generate_keypair()
    now = [1_800_000_000.0]
    verifier = PasscodeVerifier(pub, ttl_seconds=43200, clock=lambda: now[0])

    tok1 = mint_passcode(priv, now_ms=int(now[0] * 1000))
    assert verifier.verify(tok1).status == PasscodeStatus.VALID

    # Click bookmarklet 50ms later -> strictly monotonic timestamp.
    tok2 = mint_passcode(priv, now_ms=int(now[0] * 1000) + 50)
    res2 = verifier.verify(tok2)
    assert res2.status == PasscodeStatus.VALID
    assert res2.newly_activated is True

    # Prior token is immediately dead even within its original 12h window.
    assert verifier.verify(tok1).status == PasscodeStatus.EXPIRED


def test_rejects_forged_stale_and_future_tokens():
    priv, pub = generate_keypair()
    other_priv, _ = generate_keypair()
    now = 1_800_000_000.0
    verifier = PasscodeVerifier(pub, max_mint_age_seconds=900, max_future_skew_seconds=60, clock=lambda: now)

    wrong_key_tok = mint_passcode(other_priv, now_ms=int(now * 1000))
    assert verifier.verify(wrong_key_tok).status == PasscodeStatus.INVALID
    assert verifier.verify("not-a-valid-token").status == PasscodeStatus.INVALID

    stale_tok = mint_passcode(priv, now_ms=int((now - 901) * 1000))
    assert verifier.verify(stale_tok).status == PasscodeStatus.EXPIRED

    future_tok = mint_passcode(priv, now_ms=int((now + 120) * 1000))
    assert verifier.verify(future_tok).status == PasscodeStatus.INVALID


def test_bookmarklet_is_trusted_types_safe_and_webcrypto_compatible():
    priv, pub = generate_keypair()
    bm = build_bookmarklet(priv)
    assert bm.startswith("javascript:")
    assert "innerHTML" not in bm
    assert "localStorage" not in bm
    assert "eval(" not in bm

    html = build_mint_html(priv)
    assert "<!doctype html>" in html.lower()
    assert "innerHTML" not in html

    if not shutil.which("node"):
        pytest.skip("node not installed")

    signer_js = build_signer_js(priv)
    script = f"const f = {signer_js}; f().then(t => process.stdout.write(t));"
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=10, check=True)
    js_token = proc.stdout.strip()
    verifier = PasscodeVerifier(pub)
    res = verifier.verify(js_token)
    assert res.status == PasscodeStatus.VALID
    assert res.newly_activated is True
