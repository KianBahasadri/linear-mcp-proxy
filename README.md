# linear-mcp-proxy

A thin, hardened Streamable HTTP Model Context Protocol (MCP) proxy for Linear designed for Guaranine K3s behind Cloudflare Tunnel and Cloudflare Access.

## Quickstart

```bash
uv venv .venv && uv pip install --python .venv/bin/python -r requirements.txt -r requirements-dev.txt
.venv/bin/pytest -v

./linear-mcp init --zone <your-zone> --email <your-email>
# Save Cloudflare API token to ~/.local/state/linear-mcp/cloudflare-api-token (chmod 600)
# Save scoped Linear API key to ~/.local/state/linear-mcp/linear-api-key (chmod 600)
./linear-mcp cloudflare-setup
./linear-mcp deploy --image ghcr.io/kianbahasadri/linear-mcp-proxy@sha256:<digest>
./linear-mcp bookmarklet
./linear-mcp status
```

See [docs/README.md](docs/README.md) for architecture, security layers, rolling passcodes, MCP tools, and deployment details.
