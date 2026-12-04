# Architecture

## Module Layout

The runtime uses Python 3.12+ standard library plus a single third-party package (`cryptography==51.0.1` in `requirements.txt`).

- `src/linear_mcp/__main__.py` — Process entrypoint, `SIGINT`/`SIGTERM` shutdown, background IP feed startup, and `--healthcheck` loopback TCP probe.
- `src/linear_mcp/config.py` — Strict `Config` dataclass parsed and validated at startup via `Config.from_env()`.
- `src/linear_mcp/server.py` — `LinearMcpHTTPServer` (`ThreadingHTTPServer` bound to `127.0.0.1:8080`) enforcing the HTTP gate pipeline and structured stdout JSON audit logging.
- `src/linear_mcp/access.py` — `AccessJWTVerifier` (Cloudflare Access `Cf-Access-Jwt-Assertion` RS256 JWKS verification).
- `src/linear_mcp/passcode.py` — `PasscodeVerifier`, keypair generation, CLI minter, Trusted-Types-safe bookmarklet builder, and offline `mint.html` builder.
- `src/linear_mcp/ratelimit.py` — `GoogleIPAllowlist` (`goog.json \ cloud.json`) and sliding-window `RateLimiter` with circuit breakers.
- `src/linear_mcp/mcp.py` — `McpHandler` implementing Streamable HTTP MCP JSON-RPC 2.0 dispatch.
- `src/linear_mcp/linear_api.py` — `LinearClient` executing hardcoded non-destructive GraphQL queries and mutations against Linear (`timeout=15s`).
- `src/linear_mcp/links.py` — Pure string server-side HTTPS link assembly and shortcode expansion.
- `scripts/cli.py` and `scripts/cloudflare.py` — Operator CLI (`./linear-mcp`) and idempotent Cloudflare API automation.

## HTTP Request Pipeline

Every request arriving at `127.0.0.1:8080` passes through these ordered checks in `server.py` before reaching MCP dispatch:

1. **Opaque path check** — Constant-time match against `/{OPAQUE_PATH_TOKEN}/mcp` on every HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`); non-matching paths receive uniform `404 {"error": "not_found"}`.
2. **Client IP check** — Extracts `CF-Connecting-IP` (when `TRUST_CF_CONNECTING_IP=true`) and evaluates `GoogleIPAllowlist` (`403` on block).
3. **Rate limit and circuit breaker** — Evaluates global RPM, per-IP RPM, distinct IPs, distinct subnets, and lockout state (`429` with `Retry-After`).
4. **Cloudflare Access JWT verification** — Verifies `Cf-Access-Jwt-Assertion` (`401` and increments auth-failure counter on failure).
5. **Streamable HTTP method handling**:
   - `OPTIONS`: `204` with `Allow: POST, DELETE, OPTIONS`.
   - `DELETE`: `204` (session close).
   - `GET`, `PUT`, `PATCH`: `405` (this server does not open unsolicited SSE streams).
   - `POST`: requires `Content-Type: application/json`, supports both `Content-Length` and bounded `Transfer-Encoding: chunked` up to `MAX_BODY_BYTES` (`413` if exceeded), parses strict JSON (rejecting `NaN`/`Infinity`), and dispatches single or batch (up to 20) JSON-RPC 2.0 messages to `McpHandler`.

## Streamable HTTP MCP Lifecycle

`McpHandler` accepts protocol versions `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` (defaulting to `2025-06-18`):

- `initialize` — Returns server capabilities (`tools.listChanged: false`) and emits an `Mcp-Session-Id` response header. Subsequent requests do not require `Mcp-Session-Id` so both stateful and stateless MCP clients work.
- `notifications/*` — Returns `202 Accepted` with empty body.
- `ping` — Returns `{}`.
- `tools/list` — Returns static tool schemas and annotations (no Linear API call).
- `tools/call` — Requires a valid rolling session passcode (see [rolling-passcode.md](rolling-passcode.md)) before calling `LinearClient`.

## Configuration Environment Variables

Required variables (server fails fast on startup if missing or malformed):

| Variable | Validation / Meaning |
| --- | --- |
| `OPAQUE_PATH_TOKEN` | 32–128 URL-safe chars (`[A-Za-z0-9_-]`) forming `/{token}/mcp`. |
| `LINEAR_API_KEY` | Non-empty Linear Personal API Key without whitespace. |
| `ACCESS_ISSUER` | `https://<team>.cloudflareaccess.com` issuer URL. |
| `ACCESS_AUDIENCE` | Cloudflare Access application AUD tag. |
| `ALLOWED_EMAIL` | Single authorized email address (compared case-insensitively). |
| `PASSCODE_PUBLIC_KEY_PEM` | ECDSA P-256 PEM public key (`\n` escapes supported). |

Optional variables and defaults:

| Variable | Default |
| --- | --- |
| `BIND_HOST` / `BIND_PORT` | `127.0.0.1` / `8080` |
| `LINEAR_API_URL` | `https://api.linear.app/graphql` |
| `PASSCODE_TTL_SECONDS` | `28800` (8 hours from first use) |
| `PASSCODE_MAX_MINT_AGE_SECONDS` | `900` (15 minutes) |
| `PASSCODE_MAX_FUTURE_SKEW_SECONDS` | `60` |
| `GOOGLE_IP_ALLOWLIST_MODE` | `enforce` (`enforce`, `observe`, or `off`) |
| `EXTRA_ALLOWED_CIDRS` | empty CSV |
| `GLOBAL_RPM_LIMIT` / `PER_IP_RPM_LIMIT` | `60` / `30` |
| `MAX_DISTINCT_IPS` / `MAX_DISTINCT_SUBNETS` | `15` / `5` |
| `DISTINCT_IP_WINDOW_SECONDS` | `600` (10 minutes) |
| `MAX_AUTH_FAILURES` / `LOCKOUT_SECONDS` | `5` / `1800` (30 minutes) |
| `MAX_BODY_BYTES` / `MAX_BATCH_OPS` | `262144` (256 KiB) / `25` |
| `ALLOWED_LINK_HOSTS` | empty CSV (when empty, allows any valid public HTTPS hostname) |
| `GUARD_SYMPHONY_TODO` | `true` |
| `TRUST_CF_CONNECTING_IP` | `true` |

## Healthcheck

`python -m linear_mcp --healthcheck` attempts a 2-second TCP connect to `BIND_HOST:BIND_PORT` (`127.0.0.1:8080`). No `/healthz` HTTP route exists, keeping the surface reachable from `cloudflared` strictly limited to the opaque MCP path.
