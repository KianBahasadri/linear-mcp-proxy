# Rolling Session Passcodes

Every `tools/call` invocation requires a `passcode` argument verified by `PasscodeVerifier` (`src/linear_mcp/passcode.py`). Unlike shared-secret HOTP/TOTP or counter-based hash chains, passcodes use **asymmetric ECDSA P-256 signatures** so the server never holds minting material and browser bookmarklets stay completely stateless.

## Cryptographic Properties

- **Public-key only on the server:** Kubernetes `Secret/linear-mcp-secrets` contains only `PASSCODE_PUBLIC_KEY_PEM`. Compromising the pod, Secrets, or RAM cannot mint future passcodes or recover raw active passcodes.
- **Private key stays on the operator device:** Stored only in `~/.local/state/linear-mcp/passcode-private.pem` (`0600`) and embedded into the operator's local bookmarklet / `mint.html`.
- **Signed payload:** UTF-8 bytes of `linear-mcp-passcode:v1:<unix_ms>`.
- **Wire format:** `<base36_unix_ms>.<base64url_nopad_64byte_p1363_sig>` (~94 URL-safe characters, single dot, no whitespace).
  - Browser WebCrypto `crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, ...)` outputs 64-byte IEEE P1363 `(r || s)`.
  - `PasscodeVerifier` converts `(r, s)` to ASN.1 DER via `cryptography`'s `encode_dss_signature` before verifying against the P-256 public key.

## Session Window and Monotonic Revocation

Because the server runs as a single replica (`replicas: 1`) with in-memory state:

1. **Missing passcode (`PasscodeStatus.MISSING`):** Returns an MCP tool error instructing the client to ask the user to mint a passcode; does not trip the auth-failure circuit breaker.
2. **Active session match:** Computes `SHA-256(token)` and compares in constant time against `_active_hash` (raw passcodes are never stored). Valid while `now <= first_used_at + PASSCODE_TTL_SECONDS` (default **12 hours from first use**); once elapsed, clears `_active_hash` and returns `EXPIRED`.
3. **New token activation:** Verifies the ECDSA P-256 signature against the public key (`INVALID` increments the rate-limiter auth-failure counter). Requires:
   - `ts_ms > _last_accepted_ts_ms` (strictly monotonic millisecond timestamp).
   - `ts_ms / 1000 <= now + PASSCODE_MAX_FUTURE_SKEW_SECONDS` (default 60s).
   - `now - ts_ms / 1000 <= PASSCODE_MAX_MINT_AGE_SECONDS` (default 15 minutes).
   - On acceptance, updates `_active_hash`, sets `_active_expires_at = now + ttl_seconds`, and advances `_last_accepted_ts_ms = ts_ms`. Any previous active passcode is immediately invalidated.
4. **Pod restart:** Clears active session state (fail-closed); minting a fresh passcode resumes immediately.

## Minting Interfaces

All three produce identical tokens verified identically by `PasscodeVerifier`:

- **Browser bookmarklet (`./linear-mcp bookmarklet`):** Pure WebCrypto JS closure embedding the PKCS#8 DER private key. Uses no `innerHTML`, `eval`, or `localStorage` so it works under `gemini.google.com`'s Trusted Types policy. Attempts `navigator.clipboard.writeText` and displays `window.prompt` as a reliable fallback. Requires an HTTPS or localhost secure context.
- **Offline HTML minter (`~/.local/state/linear-mcp/mint.html`):** Self-contained local page written by `init`, `bookmarklet`, and `rotate-passcode-key` so passcodes can be minted outside any third-party webpage context.
- **Terminal minter (`./linear-mcp mint`):** Signs locally in Python and copies to clipboard via `wl-copy` or `xclip` when available (`--no-copy` to suppress clipboard access).

## Key Rotation

Run `./linear-mcp rotate-passcode-key` to generate a fresh ECDSA P-256 keypair and regenerate `mint.html`, then run `./linear-mcp deploy` (to update the cluster public key) and `./linear-mcp bookmarklet` (to replace the browser bookmark).
