"""Google IP allowlist (goog.json minus cloud.json) and rate/distinct-IP circuit breaker."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import ipaddress
import json
import sys
import threading
import time
from typing import Callable
from urllib.error import URLError
from urllib.request import Request, urlopen

GOOG_IP_RANGES_URL = "https://www.gstatic.com/ipranges/goog.json"
CLOUD_IP_RANGES_URL = "https://www.gstatic.com/ipranges/cloud.json"
IP_FEED_TIMEOUT_SECONDS = 10
IP_FEED_REFRESH_SECONDS = 21600

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _fetch_json(url: str) -> dict:
    req = Request(url, headers={"Accept": "application/json", "User-Agent": "linear-mcp-proxy/1"})
    try:
        with urlopen(req, timeout=IP_FEED_TIMEOUT_SECONDS) as resp:
            if resp.status != 200:
                raise RuntimeError(f"{url} returned HTTP {resp.status}")
            return json.loads(resp.read(2 * 1024 * 1024).decode("utf-8"))
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        raise RuntimeError(f"Failed fetching {url}: {exc}") from exc


def parse_google_prefixes(payload: dict) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for entry in payload.get("prefixes", []):
        if not isinstance(entry, dict):
            continue
        if "ipv4Prefix" in entry:
            v4.append(ipaddress.IPv4Network(entry["ipv4Prefix"], strict=False))
        elif "ipv6Prefix" in entry:
            v6.append(ipaddress.IPv6Network(entry["ipv6Prefix"], strict=False))
    return list(ipaddress.collapse_addresses(v4)), list(ipaddress.collapse_addresses(v6))


def subtract_networks(allowed: list[IPNetwork], excluded: list[IPNetwork]) -> list[IPNetwork]:
    """Return collapsed CIDRs in `allowed` with every CIDR in `excluded` removed."""
    remaining = list(allowed)
    for ex in excluded:
        next_remaining: list[IPNetwork] = []
        for net in remaining:
            if not net.overlaps(ex):
                next_remaining.append(net)
            elif ex.supernet_of(net):
                continue
            else:
                next_remaining.extend(net.address_exclude(ex))
        remaining = next_remaining
    return list(ipaddress.collapse_addresses(remaining))


@dataclass(frozen=True)
class IPCheckResult:
    allowed: bool
    classification: str


class GoogleIPAllowlist:
    """Allows Google core egress IPs (goog.json minus cloud.json) plus optional extra CIDRs."""

    def __init__(
        self,
        mode: str = "enforce",
        *,
        extra_cidrs: tuple[str, ...] = (),
        fetcher: Callable[[str], dict] | None = None,
        refresh_interval_seconds: int = IP_FEED_REFRESH_SECONDS,
    ) -> None:
        self.mode = mode
        self._fetcher = fetcher or _fetch_json
        self._refresh_interval = refresh_interval_seconds
        self._extra_v4: list[ipaddress.IPv4Network] = []
        self._extra_v6: list[ipaddress.IPv6Network] = []
        for cidr in extra_cidrs:
            net = ipaddress.ip_network(cidr, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                self._extra_v4.append(net)
            else:
                self._extra_v6.append(net)

        self._lock = threading.Lock()
        self._core_v4: list[ipaddress.IPv4Network] = []
        self._core_v6: list[ipaddress.IPv6Network] = []
        self._cloud_v4: list[ipaddress.IPv4Network] = []
        self._cloud_v6: list[ipaddress.IPv6Network] = []
        self._loaded = False
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def refresh(self) -> None:
        goog_v4, goog_v6 = parse_google_prefixes(self._fetcher(GOOG_IP_RANGES_URL))
        cloud_v4, cloud_v6 = parse_google_prefixes(self._fetcher(CLOUD_IP_RANGES_URL))
        core_v4 = subtract_networks(goog_v4, cloud_v4)
        core_v6 = subtract_networks(goog_v6, cloud_v6)
        with self._lock:
            self._core_v4 = core_v4
            self._core_v6 = core_v6
            self._cloud_v4 = cloud_v4
            self._cloud_v6 = cloud_v6
            self._loaded = True

    def start_background_refresh(self) -> None:
        if self.mode == "off" or self._thread is not None:
            return
        self.refresh()

        def _loop() -> None:
            while not self._stop_event.wait(self._refresh_interval):
                try:
                    self.refresh()
                except Exception as exc:  # pragma: no cover - defensive runtime log
                    print(json.dumps({"event": "google_ip_refresh_failed", "error": str(exc)}), file=sys.stderr, flush=True)

        self._thread = threading.Thread(target=_loop, name="google-ip-refresh", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def check(self, raw_ip: str) -> IPCheckResult:
        if self.mode == "off":
            return IPCheckResult(True, "allowlist-off")
        try:
            addr = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            return IPCheckResult(False, "invalid-ip")

        with self._lock:
            loaded = self._loaded
            if isinstance(addr, ipaddress.IPv4Address):
                if any(addr in net for net in self._extra_v4):
                    return IPCheckResult(True, "extra-allowlist")
                if any(addr in net for net in self._core_v4):
                    return IPCheckResult(True, "google-core")
                if any(addr in net for net in self._cloud_v4):
                    return IPCheckResult(self.mode == "observe", "google-cloud")
            else:
                if any(addr in net for net in self._extra_v6):
                    return IPCheckResult(True, "extra-allowlist")
                if any(addr in net for net in self._core_v6):
                    return IPCheckResult(True, "google-core")
                if any(addr in net for net in self._cloud_v6):
                    return IPCheckResult(self.mode == "observe", "google-cloud")

        if not loaded:
            return IPCheckResult(False, "allowlist-unloaded")
        return IPCheckResult(self.mode == "observe", "external")


def _subnet_bucket(raw_ip: str) -> str:
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return "invalid"
    if isinstance(addr, ipaddress.IPv4Address):
        return str(ipaddress.IPv4Network(f"{addr}/16", strict=False))
    return str(ipaddress.IPv6Network(f"{addr}/32", strict=False))


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    reason: str
    retry_after_seconds: int = 0
    distinct_ips: int = 0
    distinct_subnets: int = 0


class RateLimiter:
    """Sliding-window global/per-IP rate limiter + distinct-IP/auth-failure circuit breaker."""

    def __init__(
        self,
        *,
        global_rpm_limit: int = 60,
        per_ip_rpm_limit: int = 30,
        max_distinct_ips: int = 15,
        max_distinct_subnets: int = 5,
        distinct_ip_window_seconds: int = 600,
        max_auth_failures: int = 5,
        lockout_seconds: int = 1800,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.global_rpm_limit = global_rpm_limit
        self.per_ip_rpm_limit = per_ip_rpm_limit
        self.max_distinct_ips = max_distinct_ips
        self.max_distinct_subnets = max_distinct_subnets
        self.distinct_ip_window_seconds = distinct_ip_window_seconds
        self.max_auth_failures = max_auth_failures
        self.lockout_seconds = lockout_seconds
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._global_hits: deque[float] = deque()
        self._per_ip_hits: dict[str, deque[float]] = {}
        self._ip_last_seen: dict[str, float] = {}
        self._subnet_last_seen: dict[str, float] = {}
        self._auth_failures: deque[float] = deque()
        self._lockout_until: float = 0.0
        self._lockout_reason: str = ""

    def _prune(self, now: float) -> None:
        minute_cutoff = now - 60.0
        while self._global_hits and self._global_hits[0] <= minute_cutoff:
            self._global_hits.popleft()
        stale_ips: list[str] = []
        for ip, hits in self._per_ip_hits.items():
            while hits and hits[0] <= minute_cutoff:
                hits.popleft()
            if not hits:
                stale_ips.append(ip)
        for ip in stale_ips:
            del self._per_ip_hits[ip]

        window_cutoff = now - self.distinct_ip_window_seconds
        self._ip_last_seen = {ip: ts for ip, ts in self._ip_last_seen.items() if ts > window_cutoff}
        self._subnet_last_seen = {sn: ts for sn, ts in self._subnet_last_seen.items() if ts > window_cutoff}
        while self._auth_failures and self._auth_failures[0] <= window_cutoff:
            self._auth_failures.popleft()

    def check_request(self, client_ip: str) -> RateLimitDecision:
        now = self._clock()
        with self._lock:
            self._prune(now)
            if now < self._lockout_until:
                retry = max(1, int(self._lockout_until - now))
                return RateLimitDecision(
                    False,
                    f"circuit_breaker:{self._lockout_reason}",
                    retry_after_seconds=retry,
                    distinct_ips=len(self._ip_last_seen),
                    distinct_subnets=len(self._subnet_last_seen),
                )

            self._ip_last_seen[client_ip] = now
            self._subnet_last_seen[_subnet_bucket(client_ip)] = now
            distinct_ips = len(self._ip_last_seen)
            distinct_subnets = len(self._subnet_last_seen)

            if distinct_ips > self.max_distinct_ips:
                self._lockout_until = now + self.lockout_seconds
                self._lockout_reason = "too_many_distinct_ips"
                return RateLimitDecision(
                    False,
                    "circuit_breaker:too_many_distinct_ips",
                    retry_after_seconds=self.lockout_seconds,
                    distinct_ips=distinct_ips,
                    distinct_subnets=distinct_subnets,
                )

            if distinct_subnets > self.max_distinct_subnets:
                self._lockout_until = now + self.lockout_seconds
                self._lockout_reason = "too_many_distinct_subnets"
                return RateLimitDecision(
                    False,
                    "circuit_breaker:too_many_distinct_subnets",
                    retry_after_seconds=self.lockout_seconds,
                    distinct_ips=distinct_ips,
                    distinct_subnets=distinct_subnets,
                )

            if len(self._global_hits) >= self.global_rpm_limit:
                return RateLimitDecision(
                    False,
                    "global_rate_limit",
                    retry_after_seconds=60,
                    distinct_ips=distinct_ips,
                    distinct_subnets=distinct_subnets,
                )

            ip_hits = self._per_ip_hits.setdefault(client_ip, deque())
            if len(ip_hits) >= self.per_ip_rpm_limit:
                return RateLimitDecision(
                    False,
                    "per_ip_rate_limit",
                    retry_after_seconds=60,
                    distinct_ips=distinct_ips,
                    distinct_subnets=distinct_subnets,
                )

            self._global_hits.append(now)
            ip_hits.append(now)
            return RateLimitDecision(
                True,
                "ok",
                distinct_ips=distinct_ips,
                distinct_subnets=distinct_subnets,
            )

    def record_auth_failure(self) -> bool:
        """Record a cryptographic auth failure; returns True if the circuit breaker tripped."""
        now = self._clock()
        with self._lock:
            self._prune(now)
            self._auth_failures.append(now)
            if len(self._auth_failures) >= self.max_auth_failures:
                self._lockout_until = now + self.lockout_seconds
                self._lockout_reason = "too_many_auth_failures"
                return True
            return False
