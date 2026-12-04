"""Strict environment configuration for linear-mcp-proxy."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
import re

OPAQUE_PATH_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VALID_IP_MODES = ("enforce", "observe", "off")


def _require_env(env: dict[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ValueError(f"Missing required environment variable: {name}")
    return value


def _parse_int(env: dict[str, str], name: str, default: int, *, minimum: int = 1) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer") from exc
    if value < minimum:
        raise ValueError(f"Environment variable {name} must be >= {minimum}")
    return value


def _parse_bool(env: dict[str, str], name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Environment variable {name} must be a boolean")


def _parse_csv(env: dict[str, str], name: str) -> tuple[str, ...]:
    raw = env.get(name, "").strip()
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Config:
    bind_host: str
    bind_port: int
    opaque_path_token: str
    linear_api_key: str
    linear_api_url: str
    access_issuer: str
    access_audience: str
    allowed_email: str
    passcode_public_key_pem: str
    passcode_ttl_seconds: int = 28800
    passcode_max_mint_age_seconds: int = 900
    passcode_max_future_skew_seconds: int = 60
    google_ip_allowlist_mode: str = "enforce"
    extra_allowed_cidrs: tuple[str, ...] = ()
    global_rpm_limit: int = 60
    per_ip_rpm_limit: int = 30
    max_distinct_ips: int = 15
    max_distinct_subnets: int = 5
    distinct_ip_window_seconds: int = 600
    max_auth_failures: int = 5
    lockout_seconds: int = 1800
    max_body_bytes: int = 262144
    max_batch_ops: int = 25
    allowed_link_hosts: tuple[str, ...] = ()
    guard_symphony_todo: bool = True
    trust_cf_connecting_ip: bool = True

    @property
    def mcp_path(self) -> str:
        return f"/{self.opaque_path_token}/mcp"

    def validate(self) -> None:
        if not OPAQUE_PATH_RE.fullmatch(self.opaque_path_token):
            raise ValueError("OPAQUE_PATH_TOKEN must be 32-128 URL-safe characters ([A-Za-z0-9_-])")
        if not self.linear_api_key or any(ch.isspace() for ch in self.linear_api_key):
            raise ValueError("LINEAR_API_KEY must be a non-empty token without whitespace")
        if not self.linear_api_url.startswith("https://"):
            raise ValueError("LINEAR_API_URL must start with https://")
        if not self.access_issuer.startswith("https://"):
            raise ValueError("ACCESS_ISSUER must start with https://")
        if not self.access_audience or any(ch.isspace() for ch in self.access_audience):
            raise ValueError("ACCESS_AUDIENCE must be non-empty without whitespace")
        if not EMAIL_RE.fullmatch(self.allowed_email):
            raise ValueError("ALLOWED_EMAIL must be a valid email address")
        if "BEGIN PUBLIC KEY" not in self.passcode_public_key_pem:
            raise ValueError("PASSCODE_PUBLIC_KEY_PEM must contain a PEM public key")
        if self.google_ip_allowlist_mode not in VALID_IP_MODES:
            raise ValueError(f"GOOGLE_IP_ALLOWLIST_MODE must be one of {', '.join(VALID_IP_MODES)}")
        for cidr in self.extra_allowed_cidrs:
            ipaddress.ip_network(cidr, strict=False)
        if not (1 <= self.bind_port <= 65535):
            raise ValueError("BIND_PORT must be between 1 and 65535")

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> Config:
        env = os.environ if environ is None else environ
        pub_key = _require_env(env, "PASSCODE_PUBLIC_KEY_PEM").replace("\\n", "\n")
        cfg = cls(
            bind_host=env.get("BIND_HOST", "127.0.0.1").strip() or "127.0.0.1",
            bind_port=_parse_int(env, "BIND_PORT", 8080, minimum=1),
            opaque_path_token=_require_env(env, "OPAQUE_PATH_TOKEN"),
            linear_api_key=_require_env(env, "LINEAR_API_KEY"),
            linear_api_url=(env.get("LINEAR_API_URL", "https://api.linear.app/graphql").strip()
                            or "https://api.linear.app/graphql"),
            access_issuer=_require_env(env, "ACCESS_ISSUER").rstrip("/"),
            access_audience=_require_env(env, "ACCESS_AUDIENCE"),
            allowed_email=_require_env(env, "ALLOWED_EMAIL").lower(),
            passcode_public_key_pem=pub_key,
            passcode_ttl_seconds=_parse_int(env, "PASSCODE_TTL_SECONDS", 28800, minimum=60),
            passcode_max_mint_age_seconds=_parse_int(env, "PASSCODE_MAX_MINT_AGE_SECONDS", 900, minimum=30),
            passcode_max_future_skew_seconds=_parse_int(env, "PASSCODE_MAX_FUTURE_SKEW_SECONDS", 60, minimum=0),
            google_ip_allowlist_mode=(env.get("GOOGLE_IP_ALLOWLIST_MODE", "enforce").strip().lower() or "enforce"),
            extra_allowed_cidrs=_parse_csv(env, "EXTRA_ALLOWED_CIDRS"),
            global_rpm_limit=_parse_int(env, "GLOBAL_RPM_LIMIT", 60, minimum=1),
            per_ip_rpm_limit=_parse_int(env, "PER_IP_RPM_LIMIT", 30, minimum=1),
            max_distinct_ips=_parse_int(env, "MAX_DISTINCT_IPS", 15, minimum=1),
            max_distinct_subnets=_parse_int(env, "MAX_DISTINCT_SUBNETS", 5, minimum=1),
            distinct_ip_window_seconds=_parse_int(env, "DISTINCT_IP_WINDOW_SECONDS", 600, minimum=10),
            max_auth_failures=_parse_int(env, "MAX_AUTH_FAILURES", 5, minimum=1),
            lockout_seconds=_parse_int(env, "LOCKOUT_SECONDS", 1800, minimum=10),
            max_body_bytes=_parse_int(env, "MAX_BODY_BYTES", 262144, minimum=1024),
            max_batch_ops=_parse_int(env, "MAX_BATCH_OPS", 25, minimum=1),
            allowed_link_hosts=tuple(h.lower() for h in _parse_csv(env, "ALLOWED_LINK_HOSTS")),
            guard_symphony_todo=_parse_bool(env, "GUARD_SYMPHONY_TODO", True),
            trust_cf_connecting_ip=_parse_bool(env, "TRUST_CF_CONNECTING_IP", True),
        )
        cfg.validate()
        return cfg
