# Deployment and Operations

## Operator CLI (`./linear-mcp`)

The `./linear-mcp` shell wrapper runs `scripts/cli.py` (preferring `.venv/bin/python` when present). Private state defaults to `~/.local/state/linear-mcp` (override via `LINEAR_MCP_OPERATOR_DIR`, which must stay outside the git checkout).

1. **Initialize operator state:**
   ```bash
   ./linear-mcp init --zone <your-domain> --email <your-email>
   ```
   Generates a single-label random subdomain, a 32-byte URL-safe opaque path token, an ECDSA P-256 keypair, `config.json`, and `mint.html`. Initial `google_ip_allowlist_mode` defaults to `observe` so the first live Gemini session logs the exact egress IP classification before tightening to `enforce`.
2. **Add API credentials (mode `0600`, outside Git):**
   - `~/.local/state/linear-mcp/cloudflare-api-token` — Cloudflare API token with Zone DNS Edit, Cloudflare Tunnel Edit, Access Apps & Policies Write, and (for WAF automation) Zone Firewall/WAF Edit.
   - `~/.local/state/linear-mcp/linear-api-key` — Dedicated Linear Personal API Key (`read` + `write`, no `admin`).
3. **Provision Cloudflare Tunnel, Access Managed OAuth, DNS, and WAF:**
   ```bash
   ./linear-mcp cloudflare-setup --oauth-redirect-uri "<client-redirect-uri>"
   # Later, once Google ASN 15169 egress is confirmed:
   ./linear-mcp cloudflare-setup --enforce-google-asn
   ```
   Saves the allowlisted redirect URI(s) in `config.json`, writes `cloudflare.json` (`issuer`, `audience`, resource IDs) and `tunnel-token` (`0600`) in the operator directory. Pass `--skip-waf` if managing WAF rules manually.
4. **Deploy to Guaranine K3s:**
   ```bash
   ./linear-mcp deploy --image ghcr.io/kianbahasadri/linear-mcp-proxy@sha256:<digest>
   ```
   Applies `kubernetes/namespace.yaml`, `serviceaccount.yaml`, and `networkpolicy.yaml`, streams `Secret/linear-mcp-secrets` and `Secret/linear-mcp-tunnel` to `kubectl apply -f -` over stdin (never writing secrets to YAML files), applies `deployment.yaml` with the pinned digest, and waits up to 180s for rollout completion. Pass `--google-ip-mode enforce` once you've verified Google's egress IP in pod logs.
5. **Verify and mint passcodes:**
   ```bash
   ./linear-mcp status
   ./linear-mcp bookmarklet
   ```
   `status` checks pod readiness and probes the public root URL (`403`/`404`) and unauthenticated MCP URL (`401` with `WWW-Authenticate`).

## Guaranine Kubernetes Manifests (`kubernetes/`)

- `namespace.yaml` — Dedicated `linear-mcp` namespace enforcing `pod-security.kubernetes.io/{enforce,audit,warn}: restricted`.
- `serviceaccount.yaml` — `ServiceAccount/linear-mcp` with `automountServiceAccountToken: false` and zero RBAC roles.
- `networkpolicy.yaml` — `default-deny` (Ingress + Egress) plus `linear-mcp-egress` allowing only `kube-dns` (UDP/TCP 53), Cloudflare Tunnel IPv4 edges (`198.41.192.0/24`, `198.41.200.0/24` TCP 7844), and public TCP 443 excluding RFC1918/CGNAT/loopback/link-local/multicast CIDRs. No Ingress and no Kubernetes API egress.
- `deployment.yaml` — Single stateless replica (`strategy: Recreate`, no PVC) running `linear-mcp` (`127.0.0.1:8080`, UID/GID `10001`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`) beside the digest-pinned `cloudflared` sidecar (`--protocol http2`, `--edge-ip-version 4`).

## CI and Container Publishing (`.github/workflows/`)

- `test.yml` — Runs on every push/PR: `bash -n linear-mcp`, `py_compile`, and `timeout 120s pytest -v` (including the Node WebCrypto bookmarklet-to-Python ECDSA interop test).
- `image.yml` — Runs on `main` after `test.yml` succeeds (or manual dispatch): builds `Dockerfile`, smoke-tests it under `--user 10001:10001 --network none --read-only --cap-drop ALL --security-opt no-new-privileges`, pushes `ghcr.io/kianbahasadri/linear-mcp-proxy:<sha>` and `:main`, and prints the pinned `@sha256:...` digest.

## Connecting Gemini Web

1. In `gemini.google.com` → **Connected Apps** → **Add custom app**, enter the printed obfuscated URL `https://<host>/<opaque-token>/mcp`.
2. Complete the Cloudflare Access Managed OAuth sign-in flow with your authorized email.
3. Verify `tools/list` annotations (`destructiveHint: false`).
4. Click your bookmarklet (or open `mint.html` / run `./linear-mcp mint`) and paste the 12-hour passcode into your Gemini chat.
5. Inspect `kubectl -n linear-mcp logs deploy/linear-mcp -c linear-mcp` to confirm Google's egress IP classification, then redeploy with `--google-ip-mode enforce` and re-run `./linear-mcp cloudflare-setup --enforce-google-asn`.
