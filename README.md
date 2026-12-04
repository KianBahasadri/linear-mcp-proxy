# linear-mcp-proxy

A thin, hardened Streamable HTTP Model Context Protocol (MCP) proxy for Linear, designed for self-hosting (e.g., on Kubernetes behind Cloudflare Tunnel and Cloudflare Access).

## Goals

- **Server-side link assembly:** Accept structured link fields or shortcodes and assemble clickable `https://` Markdown links and Linear attachments server-side.
- **Clean MCP tool annotations:** Mark read tools `readOnlyHint: true`, create/update/patch tools `destructiveHint: false`, and omit destructive delete/admin operations.
- **Batched mutations:** Collapse multi-issue schedule/project updates into single-call `batch_mutate_issues` requests.
- **Defense-in-depth authentication:**
  1. **Obfuscated public path** (opaque URL token not leaked in DNS/CT logs, uniform `404` for unknown paths).
  2. **Cloudflare Access Managed OAuth** at the edge + **in-pod `Cf-Access-Jwt-Assertion` verification** (`RS256` JWKS, `iss`, `aud`, `exp`, exact allowed email).
  3. **Per-request rolling session passcode** minted locally via a browser bookmarklet (asymmetric signed timestamp token where the server holds only the public key; valid for 8 hours from first use and immediately invalidated when superseded).
  4. **Google egress IP allowlisting + request/distinct-IP rate limiting** and circuit breaking.
  5. **Scoped Linear Personal API Key** (`read` + `write`, no `admin`), stored outside Git in cluster Secrets.

## Status

Initial repository setup — implementation and Kubernetes manifests coming next.
