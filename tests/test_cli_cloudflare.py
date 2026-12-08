"""Tests for CLI operator state, Cloudflare Managed OAuth setup, and K8s hardening."""

from __future__ import annotations

import json
from pathlib import Path
import stat
import pytest

import cli
import cloudflare as cf
from linear_mcp.passcode import PasscodeStatus, PasscodeVerifier

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_cli_init_mint_bookmarklet_and_rotate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys):
    op_dir = tmp_path / "op-state"
    monkeypatch.setenv("LINEAR_MCP_OPERATOR_DIR", str(op_dir))

    assert cli.main(["init", "--zone", "example.com", "--email", "owner@example.com"]) == 0
    assert stat.S_IMODE(op_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((op_dir / "passcode-private.pem").stat().st_mode) == 0o600
    assert stat.S_IMODE((op_dir / "config.json").stat().st_mode) == 0o600

    cfg = json.loads((op_dir / "config.json").read_text())
    assert cfg["host"].endswith(".example.com")
    assert len(cfg["host"].split(".")) == 3  # single-level subdomain under wildcard Universal SSL
    assert len(cfg["opaque_path_token"]) >= 32

    capsys.readouterr()
    assert cli.main(["mint", "--no-copy"]) == 0
    minted = capsys.readouterr().out.strip()
    pub_pem = (op_dir / "passcode-public.pem").read_text()
    assert PasscodeVerifier(pub_pem).verify(minted).status == PasscodeStatus.VALID

    assert cli.main(["bookmarklet"]) == 0
    bm_out = capsys.readouterr().out
    assert "javascript:" in bm_out

    old_pub = pub_pem
    assert cli.main(["rotate-passcode-key"]) == 0
    new_pub = (op_dir / "passcode-public.pem").read_text()
    assert new_pub != old_pub
    assert PasscodeVerifier(new_pub).verify(minted).status == PasscodeStatus.INVALID


def test_cli_refuses_operator_dir_inside_repo(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("LINEAR_MCP_OPERATOR_DIR", str(REPO_ROOT / ".tmp-bad-op"))
    with pytest.raises(ValueError, match="outside the git checkout"):
        cli.operator_dir()


def test_cloudflare_setup_managed_oauth_tunnel_and_waf():
    calls: list[tuple[str, str, dict | None]] = []

    class FakeCF:
        def list(self, path: str, **_filters):
            if path == "/zones":
                return [{"id": "zone-1", "name": "example.com", "status": "active", "account": {"id": "a" * 32}}]
            if path.endswith("/access/identity_providers"):
                return [{"id": "idp-otp", "type": "onetimepin"}, {"id": "idp-google", "type": "google"}]
            return []

        def call(self, method: str, path: str, body=None):
            calls.append((method, path, body))
            if path.endswith("/access/organizations"):
                return {"auth_domain": "myteam.cloudflareaccess.com"}
            if path.endswith("/access/policies"):
                return {"id": "pol-1", "name": cf.POLICY_NAME}
            if path.endswith("/access/apps"):
                return {"id": "app-1", "aud": "f" * 64, "name": cf.APP_NAME}
            if path.endswith("/cfd_tunnel"):
                return {"id": "tun-1", "config_src": "cloudflare"}
            if path.endswith("/configurations"):
                return {}
            if path.endswith("/token"):
                return "cf-tunnel-secret-token"
            if path.endswith("/dns_records"):
                return {"id": "dns-1"}
            if path.endswith("/entrypoint") and method == "GET":
                raise cf.CloudflareError(path, 404)
            if path.endswith("/entrypoint") and method == "PUT":
                return {"id": "rs-1"}
            raise AssertionError(f"Unexpected call: {method} {path}")

    meta, token = cf.setup(
        FakeCF(),  # type: ignore[arg-type]
        zone_name="example.com",
        host="abc12345def67890.example.com",
        opaque_path_token="x" * 40,
        allowed_email="Owner@Example.com",
        allowed_oauth_redirect_uris=("https://oauth-redirect.example.com/r/abc",),
        enforce_google_asn=True,
        configure_waf=True,
    )
    assert token == "cf-tunnel-secret-token"
    assert meta["issuer"] == "https://myteam.cloudflareaccess.com"
    assert meta["audience"] == "f" * 64

    policy_post = next(body for m, p, body in calls if m == "POST" and p.endswith("/access/policies"))
    assert policy_post["session_duration"] == "720h"

    app_post = next(body for m, p, body in calls if m == "POST" and p.endswith("/access/apps"))
    assert app_post["session_duration"] == "720h"
    assert app_post["oauth_configuration"] == {
        "enabled": True,
        "dynamic_client_registration": {
            "enabled": True,
            "allow_any_on_localhost": False,
            "allow_any_on_loopback": False,
            "allowed_uris": ["https://oauth-redirect.example.com/r/abc"],
        },
    }
    assert app_post["type"] == "self_hosted"
    assert app_post["allowed_idps"] == ["idp-google"]
    assert app_post["auto_redirect_to_identity"] is True

    waf_expr = meta["waf"]["expression"]
    assert "ip.src.asnum ne 15169" in waf_expr
    assert "/cdn-cgi/access/" in waf_expr
    assert "/.well-known/" in waf_expr
    assert f"/{'x' * 40}/mcp" in waf_expr


def test_kubernetes_manifests_enforce_guaranine_restricted_hardening():
    ns_text = (REPO_ROOT / "kubernetes" / "namespace.yaml").read_text()
    assert "pod-security.kubernetes.io/enforce: restricted" in ns_text

    sa_text = (REPO_ROOT / "kubernetes" / "serviceaccount.yaml").read_text()
    assert "automountServiceAccountToken: false" in sa_text

    netpol_text = (REPO_ROOT / "kubernetes" / "networkpolicy.yaml").read_text()
    assert "policyTypes: [Ingress, Egress]" in netpol_text
    assert "198.41.192.0/24" in netpol_text
    assert "6443" not in netpol_text

    dep_text = (REPO_ROOT / "kubernetes" / "deployment.yaml").read_text()
    assert "automountServiceAccountToken: false" in dep_text
    assert "runAsNonRoot: true" in dep_text
    assert dep_text.count("readOnlyRootFilesystem: true") == 2
    assert dep_text.count("allowPrivilegeEscalation: false") == 2
    assert dep_text.count("capabilities: {drop: [ALL]}") == 2
    assert "docker.io/cloudflare/cloudflared:2026.11.0@sha256:" in dep_text
    assert "lin_api_" not in dep_text
