"""Asymmetric ECDSA P-256 rolling session passcodes (public-key only on server)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import threading
import time
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

SIGNING_PREFIX = "linear-mcp-passcode:v1:"
BASE36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


class PasscodeStatus(str, Enum):
    VALID = "valid"
    MISSING = "missing"
    INVALID = "invalid"
    EXPIRED = "expired"


@dataclass(frozen=True)
class PasscodeResult:
    status: PasscodeStatus
    message: str
    expires_at: float | None = None
    newly_activated: bool = False


def _int_to_base36(value: int) -> str:
    if value < 0:
        raise ValueError("Timestamp must be non-negative")
    if value == 0:
        return "0"
    digits: list[str] = []
    n = value
    while n:
        n, rem = divmod(n, 36)
        digits.append(BASE36_ALPHABET[rem])
    return "".join(reversed(digits))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padded = data + "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _signing_message(ts_ms: int) -> bytes:
    return f"{SIGNING_PREFIX}{ts_ms}".encode("ascii")


def generate_keypair() -> tuple[str, str]:
    """Generate a fresh ECDSA P-256 (private_pem, public_pem) pair."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return private_pem, public_pem


def load_p256_public_key(public_pem: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(public_pem.encode("ascii"))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Passcode public key must be an ECDSA P-256 key")
    return key


def load_p256_private_key(private_pem: str) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Passcode private key must be an ECDSA P-256 key")
    return key


def mint_passcode(private_pem: str, *, now_ms: int | None = None) -> str:
    """Mint a rolling passcode matching the WebCrypto P1363 bookmarklet format."""
    private_key = load_p256_private_key(private_pem)
    ts_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    der_sig = private_key.sign(_signing_message(ts_ms), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_sig)
    raw_p1363 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{_int_to_base36(ts_ms)}.{_b64url_encode(raw_p1363)}"


def _pkcs8_b64(private_pem: str) -> str:
    private_key = load_p256_private_key(private_pem)
    der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return base64.b64encode(der).decode("ascii")


def build_signer_js(private_pem: str) -> str:
    """Return a pure-WebCrypto JS async expression returning a fresh passcode string."""
    key_b64 = _pkcs8_b64(private_pem)
    return (
        "async()=>{"
        "if(!globalThis.crypto||!crypto.subtle)throw new Error('Requires HTTPS or localhost secure context');"
        f"const b=Uint8Array.from(atob('{key_b64}'),c=>c.charCodeAt(0));"
        "const k=await crypto.subtle.importKey('pkcs8',b,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);"
        "const t=Date.now();"
        f"const m=new TextEncoder().encode('{SIGNING_PREFIX}'+t);"
        "const s=new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},k,m));"
        "let u='';for(let i=0;i<s.length;i++)u+=String.fromCharCode(s[i]);"
        "return t.toString(36)+'.'+btoa(u).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');"
        "}"
    )


def build_bookmarklet(private_pem: str) -> str:
    """Build a Trusted-Types-safe browser bookmarklet (no innerHTML, no localStorage)."""
    signer = build_signer_js(private_pem)
    body = (
        f"javascript:(async()=>{{try{{const f={signer};const tok=await f();"
        "let ok=false;try{await navigator.clipboard.writeText(tok);ok=true;}catch(_){}"
        "window.prompt(ok?'Copied 12h Linear MCP passcode (paste into Gemini):':'Copy 12h Linear MCP passcode (paste into Gemini):',tok);"
        "}catch(e){window.alert('Linear MCP passcode error: '+e.message);}})();"
    )
    return body


def build_mint_html(private_pem: str) -> str:
    """Build a self-contained offline local HTML minter (never touches any website context)."""
    signer = build_signer_js(private_pem)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Linear MCP Passcode Minter</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 640px; margin: 48px auto; padding: 0 16px; background: #111; color: #eee; }}
  button {{ font-size: 16px; padding: 12px 20px; border-radius: 8px; border: 0; background: #4f46e5; color: #fff; cursor: pointer; }}
  button:hover {{ background: #6366f1; }}
  textarea {{ width: 100%; height: 96px; margin-top: 16px; font-family: monospace; font-size: 14px; background: #1d1d1d; color: #9ef; border: 1px solid #333; border-radius: 8px; padding: 10px; }}
  p {{ color: #aaa; }}
</style>
</head>
<body>
  <h1>Linear MCP 12h Passcode</h1>
  <p>Offline ECDSA P-256 signer. Click to mint a fresh rolling passcode; using it immediately invalidates any prior passcode.</p>
  <button id="mint" type="button">Mint &amp; Copy Passcode</button>
  <p id="status"></p>
  <textarea id="out" readonly placeholder="Click the button to mint a passcode..."></textarea>
  <script>
    const sign = {signer};
    const btn = document.getElementById('mint');
    const out = document.getElementById('out');
    const status = document.getElementById('status');
    btn.addEventListener('click', async () => {{
      try {{
        const tok = await sign();
        out.value = tok;
        out.focus();
        out.select();
        try {{
          await navigator.clipboard.writeText(tok);
          status.textContent = 'Minted and copied to clipboard. Valid for 12 hours from first use.';
        }} catch (_) {{
          status.textContent = 'Minted (press Ctrl+C to copy). Valid for 12 hours from first use.';
        }}
      }} catch (err) {{
        status.textContent = 'Error: ' + err.message;
      }}
    }});
  </script>
</body>
</html>
"""


class PasscodeVerifier:
    """Verifies asymmetric rolling passcodes with 12h TTL from first use and monotonic superseding."""

    def __init__(
        self,
        public_pem: str,
        *,
        ttl_seconds: int = 43200,
        max_mint_age_seconds: int = 900,
        max_future_skew_seconds: int = 60,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._public_key = load_p256_public_key(public_pem)
        self.ttl_seconds = ttl_seconds
        self.max_mint_age_seconds = max_mint_age_seconds
        self.max_future_skew_seconds = max_future_skew_seconds
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._active_hash: bytes | None = None
        self._active_expires_at: float = 0.0
        self._last_accepted_ts_ms: int = 0

    def _verify_signature(self, token: str) -> int | None:
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return None
        ts_part, sig_part = parts
        if len(ts_part) > 16 or len(sig_part) > 128:
            return None
        try:
            ts_ms = int(ts_part, 36)
            raw_sig = _b64url_decode(sig_part)
        except (ValueError, UnicodeEncodeError):
            return None
        if ts_ms <= 0 or len(raw_sig) != 64:
            return None

        r = int.from_bytes(raw_sig[:32], "big")
        s = int.from_bytes(raw_sig[32:], "big")
        der_sig = utils.encode_dss_signature(r, s)
        try:
            self._public_key.verify(der_sig, _signing_message(ts_ms), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return None
        return ts_ms

    def verify(self, raw_token: object) -> PasscodeResult:
        if raw_token is None or (isinstance(raw_token, str) and not raw_token.strip()):
            return PasscodeResult(
                PasscodeStatus.MISSING,
                "Passcode required. Ask the user to click their bookmarklet and paste a fresh 12-hour passcode.",
            )
        if not isinstance(raw_token, str):
            return PasscodeResult(PasscodeStatus.INVALID, "Passcode must be a string.")

        token = raw_token.strip()
        token_hash = hashlib.sha256(token.encode("utf-8")).digest()
        now = self._clock()

        with self._lock:
            if self._active_hash is not None and hmac.compare_digest(token_hash, self._active_hash):
                if now <= self._active_expires_at:
                    return PasscodeResult(
                        PasscodeStatus.VALID,
                        "Active session passcode verified.",
                        expires_at=self._active_expires_at,
                    )
                self._active_hash = None
                return PasscodeResult(
                    PasscodeStatus.EXPIRED,
                    "Passcode expired (12h limit reached). Ask the user to mint a new passcode.",
                )

            ts_ms = self._verify_signature(token)
            if ts_ms is None:
                return PasscodeResult(PasscodeStatus.INVALID, "Invalid passcode signature.")

            if ts_ms <= self._last_accepted_ts_ms:
                return PasscodeResult(
                    PasscodeStatus.EXPIRED,
                    "Passcode has been superseded or already expired. Ask the user to mint a new passcode.",
                )

            ts_seconds = ts_ms / 1000.0
            if ts_seconds > now + self.max_future_skew_seconds:
                return PasscodeResult(PasscodeStatus.INVALID, "Passcode timestamp is too far in the future.")
            if now - ts_seconds > self.max_mint_age_seconds:
                return PasscodeResult(
                    PasscodeStatus.EXPIRED,
                    "Passcode was minted too long ago before first use. Ask the user to mint a fresh passcode.",
                )

            expires_at = now + self.ttl_seconds
            self._active_hash = token_hash
            self._active_expires_at = expires_at
            self._last_accepted_ts_ms = ts_ms
            return PasscodeResult(
                PasscodeStatus.VALID,
                "New rolling passcode activated for 12 hours.",
                expires_at=expires_at,
                newly_activated=True,
            )
