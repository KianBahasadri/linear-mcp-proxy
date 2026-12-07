"""Operator CLI for initializing, minting passcodes, configuring Cloudflare, and deploying."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import string
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import cloudflare as cf  # noqa: E402
from linear_mcp.passcode import (  # noqa: E402
    build_bookmarklet,
    build_mint_html,
    generate_keypair,
    mint_passcode,
)

DEFAULT_OPERATOR_DIR = Path.home() / ".local" / "state" / "linear-mcp"
SUBDOMAIN_ALPHABET = string.ascii_lowercase + string.digits
NAMESPACE = "linear-mcp"


def operator_dir() -> Path:
    raw = os.environ.get("LINEAR_MCP_OPERATOR_DIR", "").strip()
    path = Path(raw).expanduser().resolve() if raw else DEFAULT_OPERATOR_DIR.resolve()
    try:
        path.relative_to(REPO_ROOT.resolve())
    except ValueError:
        return path
    raise ValueError(f"Operator directory must live outside the git checkout: {path}")


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def write_private_file(path: Path, content: str, *, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to write through symlink: {path}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(path, mode)


def read_private_file(path: Path, *, require_private: bool = True) -> str:
    if not path.exists() or path.is_symlink():
        raise ValueError(f"Missing or invalid file: {path}")
    if require_private:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise ValueError(f"File {path} has loose permissions ({oct(mode)}); run chmod 600")
    return path.read_text(encoding="utf-8")


def random_subdomain(length: int = 16) -> str:
    first = secrets.choice(string.ascii_lowercase)
    rest = "".join(secrets.choice(SUBDOMAIN_ALPHABET) for _ in range(length - 1))
    return first + rest


def load_config(op_dir: Path) -> dict:
    return json.loads(read_private_file(op_dir / "config.json"))


def cmd_init(args: argparse.Namespace) -> int:
    op_dir = operator_dir()
    cfg_path = op_dir / "config.json"
    if cfg_path.exists() and not args.force:
        raise ValueError(f"{cfg_path} already exists (pass --force to overwrite)")
    ensure_private_dir(op_dir)

    zone = args.zone.strip().lower().rstrip(".")
    email = args.email.strip().lower()
    sub = (args.subdomain or random_subdomain()).strip().lower()
    if "." in sub or not sub:
        raise ValueError("Subdomain must be a single DNS label (no dots) to stay under wildcard Universal SSL")
    host = f"{sub}.{zone}"
    opaque_token = secrets.token_urlsafe(32)
    private_pem, public_pem = generate_keypair()

    config = {
        "zone": zone,
        "host": host,
        "opaque_path_token": opaque_token,
        "allowed_email": email,
        "google_ip_allowlist_mode": args.google_ip_mode,
        "guard_symphony_todo": not args.disable_symphony_todo_guard,
    }
    write_private_file(cfg_path, json.dumps(config, indent=2) + "\n", mode=0o600)
    write_private_file(op_dir / "passcode-private.pem", private_pem, mode=0o600)
    write_private_file(op_dir / "passcode-public.pem", public_pem, mode=0o644)
    write_private_file(op_dir / "mint.html", build_mint_html(private_pem), mode=0o600)

    print(f"Initialized operator state in {op_dir}")
    print(f"Obfuscated MCP URL: https://{host}/{opaque_token}/mcp")
    print(f"Offline minter HTML: {op_dir / 'mint.html'}")
    print("\nNext steps:")
    print(f"  1. Save your Cloudflare API token to {op_dir / 'cloudflare-api-token'} (chmod 600)")
    print(f"  2. Save your scoped Linear API key to {op_dir / 'linear-api-key'} (chmod 600)")
    print("  3. Run: ./linear-mcp cloudflare-setup")
    print("  4. Run: ./linear-mcp deploy --image ghcr.io/kianbahasadri/linear-mcp-proxy@sha256:<digest>")
    print("  5. Run: ./linear-mcp bookmarklet")
    return 0


def cmd_bookmarklet(_args: argparse.Namespace) -> int:
    op_dir = operator_dir()
    private_pem = read_private_file(op_dir / "passcode-private.pem")
    html_path = op_dir / "mint.html"
    write_private_file(html_path, build_mint_html(private_pem), mode=0o600)
    print("Bookmarklet URL (create a browser bookmark with this as the Location/URL):\n")
    print(build_bookmarklet(private_pem))
    print(f"\nOffline local HTML minter refreshed at: file://{html_path}")
    return 0


def cmd_mint(args: argparse.Namespace) -> int:
    op_dir = operator_dir()
    private_pem = read_private_file(op_dir / "passcode-private.pem")
    token = mint_passcode(private_pem)
    copied = False
    if not args.no_copy:
        for tool in (["wl-copy"], ["xclip", "-selection", "clipboard"]):
            if shutil.which(tool[0]):
                try:
                    subprocess.run(tool, input=token.encode("utf-8"), check=True, timeout=5)
                    copied = True
                    break
                except (OSError, subprocess.SubprocessError):
                    pass
    print(token)
    if copied:
        print("(Copied to clipboard; valid for 12 hours from first use.)", file=sys.stderr)
    return 0


def cmd_rotate_passcode_key(_args: argparse.Namespace) -> int:
    op_dir = operator_dir()
    ensure_private_dir(op_dir)
    private_pem, public_pem = generate_keypair()
    write_private_file(op_dir / "passcode-private.pem", private_pem, mode=0o600)
    write_private_file(op_dir / "passcode-public.pem", public_pem, mode=0o644)
    write_private_file(op_dir / "mint.html", build_mint_html(private_pem), mode=0o600)
    print("Rotated ECDSA P-256 passcode keypair.")
    print("Run `./linear-mcp deploy` to update the cluster public key, and `./linear-mcp bookmarklet` to update your bookmark.")
    return 0


def cmd_cloudflare_setup(args: argparse.Namespace) -> int:
    op_dir = operator_dir()
    cfg = load_config(op_dir)
    uris = list(cfg.get("allowed_oauth_redirect_uris") or [])
    if args.oauth_redirect_uri:
        uris = [u.strip() for u in args.oauth_redirect_uri if u.strip()]
        cfg["allowed_oauth_redirect_uris"] = uris
        write_private_file(op_dir / "config.json", json.dumps(cfg, indent=2) + "\n", mode=0o600)
    cf_token = read_private_file(op_dir / "cloudflare-api-token").strip()
    api = cf.CloudflareAPI(cf_token)
    metadata, tunnel_token = cf.setup(
        api,
        zone_name=cfg["zone"],
        host=cfg["host"],
        opaque_path_token=cfg["opaque_path_token"],
        allowed_email=cfg["allowed_email"],
        allowed_oauth_redirect_uris=tuple(uris),
        enforce_google_asn=args.enforce_google_asn,
        configure_waf=not args.skip_waf,
    )
    write_private_file(op_dir / "cloudflare.json", json.dumps(metadata, indent=2) + "\n", mode=0o600)
    write_private_file(op_dir / "tunnel-token", tunnel_token + "\n", mode=0o600)
    print(f"Cloudflare Access (Managed OAuth), Tunnel, DNS, and WAF configured for https://{cfg['host']}/{cfg['opaque_path_token']}/mcp")
    if metadata["waf"].get("configured"):
        print("WAF rule active.")
    return 0


def _kubectl(args: list[str], *, stdin_text: str | None = None, timeout: int = 60) -> str:
    proc = subprocess.run(
        ["kubectl", *args],
        input=None if stdin_text is None else stdin_text.encode("utf-8"),
        capture_output=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {err}")
    return proc.stdout.decode("utf-8", errors="replace")


def _secret_manifest(name: str, data: dict[str, str]) -> str:
    obj = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "type": "Opaque",
        "stringData": data,
    }
    return json.dumps(obj)


def cmd_deploy(args: argparse.Namespace) -> int:
    op_dir = operator_dir()
    cfg = load_config(op_dir)
    cf_meta = json.loads(read_private_file(op_dir / "cloudflare.json"))
    tunnel_token = read_private_file(op_dir / "tunnel-token").strip()
    linear_key = read_private_file(op_dir / "linear-api-key").strip()
    public_pem = read_private_file(op_dir / "passcode-public.pem", require_private=False)

    k8s_dir = REPO_ROOT / "kubernetes"
    for filename in ("namespace.yaml", "serviceaccount.yaml", "networkpolicy.yaml"):
        _kubectl(["apply", "-f", str(k8s_dir / filename)])

    app_secret = _secret_manifest(
        "linear-mcp-secrets",
        {
            "OPAQUE_PATH_TOKEN": cfg["opaque_path_token"],
            "LINEAR_API_KEY": linear_key,
            "ACCESS_ISSUER": cf_meta["issuer"],
            "ACCESS_AUDIENCE": cf_meta["audience"],
            "ALLOWED_EMAIL": cfg["allowed_email"],
            "PASSCODE_PUBLIC_KEY_PEM": public_pem,
            "GOOGLE_IP_ALLOWLIST_MODE": args.google_ip_mode or cfg.get("google_ip_allowlist_mode", "enforce"),
            "GUARD_SYMPHONY_TODO": "true" if cfg.get("guard_symphony_todo", True) else "false",
        },
    )
    tunnel_secret = _secret_manifest("linear-mcp-tunnel", {"token": tunnel_token})
    _kubectl(["apply", "-f", "-"], stdin_text=app_secret)
    _kubectl(["apply", "-f", "-"], stdin_text=tunnel_secret)

    deploy_yaml = (k8s_dir / "deployment.yaml").read_text(encoding="utf-8")
    if args.image:
        deploy_yaml = deploy_yaml.replace(
            "ghcr.io/kianbahasadri/linear-mcp-proxy:main", args.image.strip()
        )
    _kubectl(["apply", "-f", "-"], stdin_text=deploy_yaml)
    _kubectl(["-n", NAMESPACE, "rollout", "status", "deployment/linear-mcp", "--timeout=180s"], timeout=200)
    print(f"Deployed linear-mcp to namespace {NAMESPACE}.")
    print(f"Connect Gemini to: https://{cfg['host']}/{cfg['opaque_path_token']}/mcp")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    op_dir = operator_dir()
    cfg = load_config(op_dir)
    print(_kubectl(["-n", NAMESPACE, "get", "deploy,pods", "-o", "wide"]).strip())
    root_url = f"https://{cfg['host']}/"
    mcp_url = f"https://{cfg['host']}/{cfg['opaque_path_token']}/mcp"
    for label, url, method in (("Root probe", root_url, "GET"), ("Unauth MCP probe", mcp_url, "POST")):
        headers = {
            "User-Agent": "linear-mcp-proxy-probe/1",
            "Accept": "application/json, text/event-stream",
        }
        if method == "POST":
            headers["Content-Type"] = "application/json"
        req = Request(url, method=method, data=b"{}" if method == "POST" else None, headers=headers)
        try:
            with urlopen(req, timeout=10) as resp:
                print(f"{label}: HTTP {resp.status} (unexpected open response!)")
        except HTTPError as err:
            www = err.headers.get("WWW-Authenticate", "")
            extra = f" WWW-Authenticate={www[:80]}" if www else ""
            print(f"{label}: HTTP {err.code}{extra}")
        except (URLError, TimeoutError, OSError) as err:
            print(f"{label}: network error: {err}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="linear-mcp", description="Operator CLI for linear-mcp-proxy on Guaranine")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate obfuscated hostname/path and ECDSA P-256 passcode keypair")
    p_init.add_argument("--zone", required=True, help="Cloudflare DNS zone (e.g. example.com)")
    p_init.add_argument("--email", required=True, help="Exact authorized email address")
    p_init.add_argument("--subdomain", default="", help="Optional single-label subdomain (random 16-char default)")
    p_init.add_argument("--google-ip-mode", choices=("enforce", "observe", "off"), default="observe",
                        help="Initial Google IP allowlist mode (default: observe for first live test, then switch to enforce)")
    p_init.add_argument("--disable-symphony-todo-guard", action="store_true")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_bm = sub.add_parser("bookmarklet", help="Print the browser bookmarklet URL and refresh mint.html")
    p_bm.set_defaults(func=cmd_bookmarklet)

    p_mint = sub.add_parser("mint", help="Mint a fresh 12h rolling passcode in the terminal")
    p_mint.add_argument("--no-copy", action="store_true")
    p_mint.set_defaults(func=cmd_mint)

    p_rot = sub.add_parser("rotate-passcode-key", help="Rotate the ECDSA P-256 passcode keypair")
    p_rot.set_defaults(func=cmd_rotate_passcode_key)

    p_cf = sub.add_parser("cloudflare-setup", help="Configure Cloudflare Access Managed OAuth, Tunnel, DNS, and WAF")
    p_cf.add_argument("--oauth-redirect-uri", action="append", default=[],
                      help="Allowlisted OAuth redirect URI for Managed OAuth DCR (repeatable; saved to config.json)")
    p_cf.add_argument("--enforce-google-asn", action="store_true", help="Also enforce Google AS15169 in Cloudflare WAF")
    p_cf.add_argument("--skip-waf", action="store_true", help="Skip Cloudflare custom WAF rule setup")
    p_cf.set_defaults(func=cmd_cloudflare_setup)

    p_dep = sub.add_parser("deploy", help="Create cluster Secrets from operator dir and apply Kubernetes manifests")
    p_dep.add_argument("--image", default="", help="Digest-pinned image reference (ghcr.io/.../linear-mcp-proxy@sha256:...)")
    p_dep.add_argument("--google-ip-mode", choices=("enforce", "observe", "off"), default="")
    p_dep.set_defaults(func=cmd_deploy)

    p_st = sub.add_parser("status", help="Show pod status and run unauthenticated edge probes")
    p_st.set_defaults(func=cmd_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
