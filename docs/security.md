# Security Model

Defense-in-depth is split across Cloudflare's edge, the in-pod origin server, and Kubernetes confinement. No auth-bypass environment variable exists in production code.

## Layer 1: Obfuscated Address and Cloudflare Edge

- **Single-level random subdomain + opaque path:** `./linear-mcp init` generates a random 16-character lowercase single-label subdomain (staying under Cloudflare's wildcard Universal SSL certificate so the hostname is not published as a dedicated Certificate Transparency entry) paired with a 32-byte URL-safe path token (`/{token}/mcp`), which is encrypted inside TLS and never appears in DNS or CT logs.
- **Cloudflare Access Managed OAuth:** Configured on the self-hosted Access application (`oauth_configuration.enabled = true`, `allow_any_on_localhost: false`, `allow_any_on_loopback: false`, and `dynamic_client_registration.allowed_uris` locked to the operator's exact client redirect URI) with a single-email Allow policy, 8-hour session duration, and Google SSO (`allowed_idps` pinned to the account's `google` IdP with `auto_redirect_to_identity: true` when enabled, avoiding email-OTP fallback). Unauthenticated requests receive `401` with `WWW-Authenticate` discovery headers at the edge and never traverse the tunnel.
- **Cloudflare Tunnel origin check:** Tunnel ingress rules set `originRequest.access` (`required: true`, `teamName`, `audTag`) routing only the obfuscated host to `http://127.0.0.1:8080` and returning `http_status:404` for everything else.
- **Cloudflare Custom WAF rule:** `scripts/cloudflare.py` builds a block rule in the zone's `http_request_firewall_custom` ruleset blocking any request to the obfuscated host whose path is not `/{token}/mcp`, `/cdn-cgi/access/*`, or `/.well-known/*`, blocking HTTP methods outside `POST`/`GET`/`DELETE`/`OPTIONS` on the MCP path, and optionally enforcing `ip.src.asnum eq 15169` on the MCP path while leaving `/cdn-cgi/access/*` and `/.well-known/*` reachable from the operator's browser during OAuth login.

## Layer 2: In-Pod Cloudflare Access JWT Verification (`access.py`)

Because `linear-mcp` listens only on `127.0.0.1:8080` alongside `cloudflared` with no Kubernetes `Service`, no other pod can reach it directly. Every request still independently verifies `Cf-Access-Jwt-Assertion`:

- Rejects any JWT whose header `alg != "RS256"` or missing `kid`.
- Fetches and caches RSA public keys from `{ACCESS_ISSUER}/cdn-cgi/access/certs` (`timeout=10s`, 1-hour TTL, 30-second minimum gap between forced refreshes on unknown `kid`).
- Verifies the `RS256` signature, exact `iss`, `aud` membership (string or array), `exp`/`nbf` (±60s clock skew), and exact case-insensitive `email == ALLOWED_EMAIL`.

## Layer 3: Google IP Allowlist (`ratelimit.py`)

`GoogleIPAllowlist` downloads `https://www.gstatic.com/ipranges/goog.json` and `https://www.gstatic.com/ipranges/cloud.json` (`timeout=10s`, refreshed every 6 hours by a daemon thread stopped cleanly on shutdown) and computes exact CIDR subtraction `goog.json \ cloud.json` via stdlib `ipaddress.address_exclude()` + `collapse_addresses()`.

- Excludes Google Cloud customer VM ranges (`cloud.json` / AS396982) while permitting Google core infrastructure (`goog.json` minus `cloud.json`) and optional `EXTRA_ALLOWED_CIDRS`.
- Supports `observe` mode (logs classification `google-core`, `google-cloud`, or `external` without blocking—recommended for verifying Gemini's first live call) and `enforce` mode (blocks non-matching IPs with `403`, failing closed if the allowlist has not loaded).

## Layer 4: Sliding-Window Rate Limiter and Circuit Breakers (`ratelimit.py`)

`RateLimiter` tracks sliding windows in memory under a lock:

- **Per-IP RPM** (`PER_IP_RPM_LIMIT`, default `30`) and **global RPM** (`GLOBAL_RPM_LIMIT`, default `60`).
- **Distinct-IP tripwire:** Exceeding `MAX_DISTINCT_IPS` (default `15`) or `MAX_DISTINCT_SUBNETS` (default `5`, bucketed by IPv4 `/16` and IPv6 `/32`) within `DISTINCT_IP_WINDOW_SECONDS` (`600s`) trips a global circuit-breaker lockout for `LOCKOUT_SECONDS` (`1800s`).
- **Auth-failure tripwire:** Reaching `MAX_AUTH_FAILURES` (default `5`) invalid `Cf-Access-Jwt-Assertion` headers or invalid ECDSA passcode signatures within the window trips the same lockout. Missing passcodes (e.g., before the user pastes one into chat) do not count as cryptographic auth failures.

## Layer 5: Rolling Session Passcode and Linear Guardrails

- Per-tool asymmetric rolling passcodes are documented in [rolling-passcode.md](rolling-passcode.md).
- Non-destructive Linear GraphQL scoping, safe link formatting, and the Symphony `Todo` confirmation guard are documented in [mcp-tools.md](mcp-tools.md).

## Secrets Boundary and Logging

- Private operator state lives in `~/.local/state/linear-mcp` (`chmod 0700`, secret files `chmod 0600`). `scripts/cli.py` refuses any operator path inside the git checkout and refuses reading secret files with group/other permission bits set or symlinks.
- Use a dedicated Linear Personal API Key scoped to `read` + `write` (no `admin`), separate from Symphony's key.
- Audit logs emit structured JSON lines to stdout containing events, tool names, client IPs, and classifications—never API keys, tunnel tokens, JWTs, or raw passcodes.
