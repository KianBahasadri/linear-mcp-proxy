"""Tests for Google IP allowlist subtraction and distinct-subnet circuit breaker."""

from __future__ import annotations

from linear_mcp.ratelimit import (
    CLOUD_IP_RANGES_URL,
    GOOG_IP_RANGES_URL,
    GoogleIPAllowlist,
    RateLimiter,
)


def _fake_feeds(url: str) -> dict:
    if url == GOOG_IP_RANGES_URL:
        return {
            "prefixes": [
                {"ipv4Prefix": "34.0.0.0/16"},
                {"ipv4Prefix": "66.249.64.0/19"},
                {"ipv6Prefix": "2607:f8b0::/32"},
            ]
        }
    if url == CLOUD_IP_RANGES_URL:
        return {
            "prefixes": [
                {"ipv4Prefix": "34.0.0.0/16"},
            ]
        }
    raise AssertionError(f"Unexpected URL: {url}")


def test_google_ip_allowlist_subtracts_gcp_customer_ranges():
    allowlist = GoogleIPAllowlist("enforce", extra_cidrs=("198.51.100.42/32",), fetcher=_fake_feeds)
    allowlist.refresh()

    # Core Google (AS15169) allowed.
    res_core = allowlist.check("66.249.64.10")
    assert res_core.allowed is True
    assert res_core.classification == "google-core"

    # IPv6 Google core allowed.
    assert allowlist.check("2607:f8b0:4005:800::200e").allowed is True

    # Customer GCP range excluded!
    res_cloud = allowlist.check("34.0.1.5")
    assert res_cloud.allowed is False
    assert res_cloud.classification == "google-cloud"

    # Random internet blocked.
    res_ext = allowlist.check("203.0.113.9")
    assert res_ext.allowed is False
    assert res_ext.classification == "external"

    # Explicit extra CIDR allowed.
    res_extra = allowlist.check("198.51.100.42")
    assert res_extra.allowed is True
    assert res_extra.classification == "extra-allowlist"


def test_observe_mode_allows_but_classifies():
    allowlist = GoogleIPAllowlist("observe", fetcher=_fake_feeds)
    allowlist.refresh()
    res = allowlist.check("203.0.113.9")
    assert res.allowed is True
    assert res.classification == "external"


def test_rate_limiter_per_ip_global_and_distinct_subnet_circuit_breaker():
    now = [1000.0]
    limiter = RateLimiter(
        global_rpm_limit=50,
        per_ip_rpm_limit=3,
        max_distinct_subnets=2,
        distinct_ip_window_seconds=600,
        max_auth_failures=2,
        lockout_seconds=300,
        clock=lambda: now[0],
    )

    # 3 requests from same IP succeed, 4th hits per-IP RPM cap.
    for _ in range(3):
        assert limiter.check_request("66.249.64.1").allowed is True
    denied = limiter.check_request("66.249.64.1")
    assert denied.allowed is False
    assert denied.reason == "per_ip_rate_limit"

    # Many distinct IPs rotating within the same /16 subnets do NOT trip the circuit breaker.
    for host in range(2, 22):
        assert limiter.check_request(f"66.249.64.{host}").allowed is True
    assert limiter.check_request("108.177.68.10").allowed is True

    # Exceeding max_distinct_subnets within the window trips the circuit breaker.
    tripped = limiter.check_request("142.250.1.1")
    assert tripped.allowed is False
    assert tripped.reason == "circuit_breaker:too_many_distinct_subnets"

    # Still locked out during lockout period even for an earlier IP.
    now[0] += 100.0
    assert limiter.check_request("66.249.64.1").allowed is False

    # After lockout + window expires, traffic resumes cleanly.
    now[0] += 601.0
    assert limiter.check_request("66.249.64.1").allowed is True


def test_auth_failure_circuit_breaker():
    now = [2000.0]
    limiter = RateLimiter(max_auth_failures=2, lockout_seconds=600, clock=lambda: now[0])
    assert limiter.record_auth_failure() is False
    assert limiter.record_auth_failure() is True
    decision = limiter.check_request("66.249.64.1")
    assert decision.allowed is False
    assert decision.reason == "circuit_breaker:too_many_auth_failures"
