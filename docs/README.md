# Documentation Index

- [architecture.md](architecture.md) — Module layout, HTTP request pipeline, Streamable HTTP lifecycle, configuration environment variables, and healthcheck.
- [security.md](security.md) — Obfuscated path gating, Cloudflare Access RS256 JWKS verification, Google IP allowlisting, rate limits, distinct-subnet/auth circuit breakers, and secrets boundaries.
- [rolling-passcode.md](rolling-passcode.md) — Asymmetric ECDSA P-256 rolling session passcodes, 12-hour first-use window, monotonic revocation, WebCrypto bookmarklet, offline HTML minter, and CLI minter.
- [mcp-tools.md](mcp-tools.md) — Exposed MCP tools, annotations, server-side HTTPS link expansion and shortcodes, Linear GraphQL operations, and the Symphony `Todo` confirmation guard.
- [deployment.md](deployment.md) — Operator CLI (`./linear-mcp`), Cloudflare Tunnel/Access/WAF automation, Guaranine Kubernetes manifests, GitHub Actions CI/GHCR image builds, and Gemini web setup.
- [gemini-permissions.md](gemini-permissions.md) — Investigation notes on Gemini Web's `Always allow` confirmation loop, `tools/list` schema-drift resets, and options to revisit.

_Generated from commit `ce743aa` on 2026-12-04._

## Notes

- Docs are AI-generated, after-the-fact, implementation-accurate records of how the repo currently works—not aspirational specs.
- Information should not be repeated across files; each topic owns its facts and other docs reference it.
- Experiments, dead-ends, and reverted approaches should get their own doc files when they occur.
- Keep each doc file under ~400 lines; split by sub-topic and update this index if a topic outgrows that size.
