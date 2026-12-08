"""Idempotent Cloudflare Tunnel, Access (Managed OAuth), DNS, and WAF setup."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ORIGIN = "http://127.0.0.1:8080"
TUNNEL_NAME = "linear-mcp-guaranine"
APP_NAME = "Linear MCP Proxy"
POLICY_NAME = "Linear MCP Proxy owner"
WAF_RULE_PREFIX = "linear-mcp-proxy:"
CLOUDFLARE_TIMEOUT_SECONDS = 25


class CloudflareError(RuntimeError):
    def __init__(self, endpoint: str, status: int, errors: list[str] | tuple[str, ...] = ()) -> None:
        suffix = f" (API errors: {', '.join(errors)})" if errors else ""
        super().__init__(f"Cloudflare {endpoint}: HTTP {status}{suffix}")
        self.status = status


class CloudflareAPI:
    def __init__(self, token: str) -> None:
        self.token = token.strip()
        if not self.token or any(ch.isspace() for ch in self.token):
            raise ValueError("Invalid Cloudflare API token")

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = "https://api.cloudflare.com/client/v4" + path
        if query:
            url += "?" + urlencode(query)
        req = Request(
            url,
            method=method,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "User-Agent": "linear-mcp-proxy-cli/1",
            },
        )
        status = 200
        try:
            with urlopen(req, timeout=CLOUDFLARE_TIMEOUT_SECONDS) as resp:
                envelope = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
                status = resp.status
        except HTTPError as err:
            status = err.code
            with err:
                try:
                    envelope = json.loads(err.read(262144).decode("utf-8"))
                except ValueError:
                    envelope = {}
        except (URLError, TimeoutError, OSError) as err:
            raise RuntimeError(f"Cloudflare request failed for {path}: {err}") from None

        if status >= 400 or not envelope.get("success"):
            errs = [
                f"{e.get('code')}:{e.get('message', '')}".strip(":")
                for e in envelope.get("errors", [])
                if isinstance(e, dict)
            ]
            raise CloudflareError(path, status, errs)
        return envelope

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        return self.request(method, path, body=body).get("result")

    def list(self, path: str, **filters: Any):
        page = 1
        while True:
            resp = self.request("GET", path, query={**filters, "page": page, "per_page": 50})
            yield from resp.get("result") or []
            total_pages = (resp.get("result_info") or {}).get("total_pages", 1)
            if page >= total_pages:
                return
            page += 1


def _one(items, description: str):
    found = list(items)
    if len(found) > 1:
        raise ValueError(f"Multiple Cloudflare resources match {description}")
    return found[0] if found else None


def build_waf_expression(host: str, opaque_path_token: str, *, enforce_google_asn: bool) -> str:
    """Build a Cloudflare custom WAF block expression protecting the obfuscated MCP endpoint."""
    mcp_path = f"/{opaque_path_token}/mcp"
    allowed_paths = (
        f'(http.request.uri.path eq "{mcp_path}" '
        'or starts_with(http.request.uri.path, "/cdn-cgi/access/") '
        'or starts_with(http.request.uri.path, "/.well-known/"))'
    )
    bad_path = f"(not {allowed_paths})"
    bad_method = f'(http.request.uri.path eq "{mcp_path}" and not http.request.method in {{"POST" "GET" "DELETE" "OPTIONS"}})'
    clauses = [bad_path, bad_method]
    if enforce_google_asn:
        clauses.append(f'(http.request.uri.path eq "{mcp_path}" and ip.src.asnum ne 15169)')
    return f'(http.host eq "{host}" and ({" or ".join(clauses)}))'


def _upsert_waf_rule(
    api: CloudflareAPI,
    zone_id: str,
    host: str,
    opaque_path_token: str,
    *,
    enforce_google_asn: bool,
) -> dict[str, Any]:
    expression = build_waf_expression(host, opaque_path_token, enforce_google_asn=enforce_google_asn)
    description = f"{WAF_RULE_PREFIX} {host}"
    ruleset_path = f"/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint"
    try:
        ruleset = api.call("GET", ruleset_path)
    except CloudflareError as err:
        if err.status != 404:
            raise
        ruleset = None

    new_rule = {
        "action": "block",
        "description": description,
        "enabled": True,
        "expression": expression,
    }
    if not ruleset:
        created = api.call("PUT", ruleset_path, {"rules": [new_rule]})
        return {"ruleset_id": created.get("id", ""), "expression": expression}

    existing_rules = list(ruleset.get("rules") or [])
    updated_rules: list[dict[str, Any]] = []
    replaced = False
    for rule in existing_rules:
        if isinstance(rule, dict) and str(rule.get("description", "")).startswith(WAF_RULE_PREFIX):
            if not replaced:
                updated_rules.append(new_rule)
                replaced = True
            continue
        updated_rules.append(rule)
    if not replaced:
        updated_rules.append(new_rule)

    api.call("PUT", f"/zones/{zone_id}/rulesets/{ruleset['id']}", {"rules": updated_rules})
    return {"ruleset_id": ruleset["id"], "expression": expression}


def setup(
    api: CloudflareAPI,
    *,
    zone_name: str,
    host: str,
    opaque_path_token: str,
    allowed_email: str,
    allowed_oauth_redirect_uris: tuple[str, ...] = (),
    enforce_google_asn: bool = False,
    configure_waf: bool = True,
) -> tuple[dict[str, Any], str]:
    """Configure Access (Managed OAuth + exact email), Tunnel, DNS CNAME, and optional WAF rule."""
    zone = _one(api.list("/zones", name=zone_name), zone_name)
    if not zone or zone.get("status") != "active":
        raise ValueError(f"An active Cloudflare DNS zone is required for {zone_name}")
    zone_id = zone["id"]
    account_id = zone["account"]["id"]
    if not re.fullmatch(r"[a-f0-9]{32}", account_id):
        raise ValueError("Invalid Cloudflare account ID")
    account = f"/accounts/{account_id}"

    org = api.call("GET", f"{account}/access/organizations") or {}
    auth_domain = org.get("auth_domain", "")
    if not re.fullmatch(r"[a-z0-9-]+\.cloudflareaccess\.com", auth_domain):
        raise ValueError("Set up Cloudflare Zero Trust (auth_domain) for this account first")

    idps = list(api.list(f"{account}/access/identity_providers"))
    google_idp = next((p for p in idps if p.get("type") == "google" and p.get("id")), None)
    allowed_idps = [google_idp["id"]] if google_idp else []

    policies_path = f"{account}/access/policies"
    desired_policy = {
        "name": POLICY_NAME,
        "decision": "allow",
        "include": [{"email": {"email": allowed_email.lower()}}],
        "session_duration": "720h",
    }
    policy = _one((p for p in api.list(policies_path) if p.get("name") == POLICY_NAME), POLICY_NAME)
    if not policy:
        policy = api.call("POST", policies_path, desired_policy)
    else:
        policy = api.call("PUT", f"{policies_path}/{policy['id']}", desired_policy)

    dcr_config: dict[str, Any] = {
        "enabled": True,
        "allow_any_on_localhost": False,
        "allow_any_on_loopback": False,
    }
    if allowed_oauth_redirect_uris:
        dcr_config["allowed_uris"] = list(allowed_oauth_redirect_uris)

    apps_path = f"{account}/access/apps"
    app_settings: dict[str, Any] = {
        "name": APP_NAME,
        "domain": host,
        "type": "self_hosted",
        "session_duration": "720h",
        "app_launcher_visible": False,
        "http_only_cookie_attribute": True,
        "oauth_configuration": {
            "enabled": True,
            "dynamic_client_registration": dcr_config,
        },
        "policies": [{"id": policy["id"]}],
    }
    if allowed_idps:
        app_settings["allowed_idps"] = allowed_idps
        app_settings["auto_redirect_to_identity"] = True
    app = _one((a for a in api.list(apps_path) if a.get("domain") == host), host)
    if not app:
        app = api.call("POST", apps_path, app_settings)
    else:
        if app.get("name") != APP_NAME:
            raise ValueError(f"Existing Cloudflare Access app for {host} has unexpected name {app.get('name')!r}")
        app = api.call("PUT", f"{apps_path}/{app['id']}", app_settings)

    aud = str(app.get("aud") or "")
    if not re.fullmatch(r"[a-f0-9]{64}", aud):
        raise ValueError("Cloudflare Access application did not return a valid 64-hex AUD tag")

    tunnels_path = f"{account}/cfd_tunnel"
    tunnel = _one(api.list(tunnels_path, name=TUNNEL_NAME, is_deleted="false"), TUNNEL_NAME)
    if not tunnel:
        tunnel = api.call("POST", tunnels_path, {"name": TUNNEL_NAME, "config_src": "cloudflare"})
    if tunnel.get("config_src") != "cloudflare" and not tunnel.get("remote_config"):
        raise ValueError(f"Tunnel {TUNNEL_NAME} must be remotely managed")

    tunnel_path = f"{tunnels_path}/{tunnel['id']}"
    expected_ingress = [
        {
            "hostname": host,
            "service": ORIGIN,
            "originRequest": {
                "access": {
                    "required": True,
                    "teamName": auth_domain.split(".")[0],
                    "audTag": [aud],
                }
            },
        },
        {"service": "http_status:404"},
    ]
    api.call("PUT", f"{tunnel_path}/configurations", {"config": {"ingress": expected_ingress}})
    tunnel_token = str(api.call("GET", f"{tunnel_path}/token"))

    records_path = f"/zones/{zone_id}/dns_records"
    target = f"{tunnel['id']}.cfargotunnel.com"
    dns = _one(api.list(records_path, name=host), host)
    if not dns:
        api.call("POST", records_path, {"name": host, "type": "CNAME", "content": target, "proxied": True, "ttl": 1})
    elif dns.get("content") != target or dns.get("type") != "CNAME" or not dns.get("proxied"):
        raise ValueError(f"Existing DNS record for {host} points to a different target")

    waf_expr = build_waf_expression(host, opaque_path_token, enforce_google_asn=enforce_google_asn)
    waf_info: dict[str, Any] = {"configured": False, "expression": waf_expr}
    if configure_waf:
        waf_result = _upsert_waf_rule(
            api, zone_id, host, opaque_path_token, enforce_google_asn=enforce_google_asn
        )
        waf_info = {"configured": True, **waf_result}

    metadata = {
        "account_id": account_id,
        "zone_id": zone_id,
        "application_id": app["id"],
        "policy_id": policy["id"],
        "tunnel_id": tunnel["id"],
        "issuer": f"https://{auth_domain}",
        "audience": aud,
        "allowed_idps": allowed_idps,
        "waf": waf_info,
    }
    return metadata, tunnel_token
