"""Hardened Streamable HTTP server wiring all security layers together."""

from __future__ import annotations

from dataclasses import dataclass
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
from typing import Any
from urllib.parse import urlsplit

from linear_mcp.access import AccessAuthError, AccessJWTVerifier
from linear_mcp.config import Config
from linear_mcp.linear_api import LinearClient
from linear_mcp.mcp import McpHandler
from linear_mcp.passcode import PasscodeVerifier
from linear_mcp.ratelimit import GoogleIPAllowlist, RateLimiter


def emit_audit(event: dict[str, Any]) -> None:
    print(json.dumps(event, sort_keys=True), file=sys.stdout, flush=True)


@dataclass
class ServerContext:
    config: Config
    access_verifier: AccessJWTVerifier
    ip_allowlist: GoogleIPAllowlist
    rate_limiter: RateLimiter
    mcp_handler: McpHandler


def _parse_strict_json(raw: bytes) -> Any:
    def _reject_constant(val: str) -> Any:
        raise ValueError(f"Non-standard JSON constant not allowed: {val}")

    return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)


class LinearMcpHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], context: ServerContext) -> None:
        self.context = context
        super().__init__(server_address, _RequestHandler)


class _RequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: LinearMcpHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(
        self,
        status: int,
        payload: Any,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status: int, *, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()

    def _client_ip(self) -> str:
        ctx = self.server.context
        if ctx.config.trust_cf_connecting_ip:
            cf_ip = self.headers.get("CF-Connecting-IP")
            if cf_ip and cf_ip.strip():
                return cf_ip.strip()
        return str(self.client_address[0])

    def _check_security_gates(self) -> tuple[bool, str]:
        ctx = self.server.context
        path = urlsplit(self.path).path
        if not hmac.compare_digest(path, ctx.config.mcp_path):
            self._send_json(404, {"error": "not_found"})
            return False, ""

        client_ip = self._client_ip()
        ip_check = ctx.ip_allowlist.check(client_ip)
        if not ip_check.allowed:
            emit_audit({
                "event": "ip_blocked",
                "ip": client_ip,
                "classification": ip_check.classification,
            })
            self._send_json(403, {"error": "forbidden"})
            return False, client_ip

        if ctx.config.google_ip_allowlist_mode == "observe" and ip_check.classification != "google-core":
            emit_audit({
                "event": "ip_observed",
                "ip": client_ip,
                "classification": ip_check.classification,
            })

        decision = ctx.rate_limiter.check_request(client_ip)
        if not decision.allowed:
            emit_audit({
                "event": "rate_limited",
                "ip": client_ip,
                "reason": decision.reason,
                "distinct_ips": decision.distinct_ips,
                "distinct_subnets": decision.distinct_subnets,
            })
            self._send_json(
                429,
                {"error": "rate_limited"},
                extra_headers={"Retry-After": str(decision.retry_after_seconds)},
            )
            return False, client_ip

        try:
            ctx.access_verifier.verify(self.headers.get("Cf-Access-Jwt-Assertion"))
        except AccessAuthError as exc:
            tripped = ctx.rate_limiter.record_auth_failure()
            emit_audit({
                "event": "access_jwt_rejected",
                "ip": client_ip,
                "reason": str(exc),
                "circuit_breaker_tripped": tripped,
            })
            self._send_json(401, {"error": "unauthorized"})
            return False, client_ip

        return True, client_ip

    def _read_chunked_body(self, max_bytes: int) -> bytes | None:
        chunks: list[bytes] = []
        total = 0
        while True:
            size_line = self.rfile.readline(128)
            if not size_line:
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None
            raw_size = size_line.split(b";", 1)[0].strip()
            try:
                chunk_size = int(raw_size, 16)
            except ValueError:
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None
            if chunk_size < 0:
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None
            if chunk_size == 0:
                while True:
                    trailer = self.rfile.readline(256)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                return b"".join(chunks)
            total += chunk_size
            if total > max_bytes:
                self._send_json(413, {"error": "payload_too_large"})
                return None
            data = self.rfile.read(chunk_size)
            if len(data) != chunk_size:
                self._send_json(400, {"error": "truncated_chunked_body"})
                return None
            crlf = self.rfile.readline(4)
            if crlf not in (b"\r\n", b"\n"):
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None
            chunks.append(data)

    def _read_bounded_body(self) -> bytes | None:
        max_bytes = self.server.context.config.max_body_bytes
        te = (self.headers.get("Transfer-Encoding") or "").strip().lower()
        if te:
            if te != "chunked":
                self._send_json(501, {"error": "unsupported_transfer_encoding"})
                return None
            return self._read_chunked_body(max_bytes)
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(411, {"error": "length_required"})
            return None
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return None
        if length < 0 or length > max_bytes:
            self._send_json(413, {"error": "payload_too_large"})
            return None
        return self.rfile.read(length)

    def do_OPTIONS(self) -> None:  # noqa: N802
        ok, _ = self._check_security_gates()
        if not ok:
            return
        self._send_empty(204, extra_headers={"Allow": "POST, DELETE, OPTIONS"})

    def do_GET(self) -> None:  # noqa: N802
        ok, _ = self._check_security_gates()
        if not ok:
            return
        self._send_json(405, {"error": "method_not_allowed"}, extra_headers={"Allow": "POST, DELETE, OPTIONS"})

    def do_DELETE(self) -> None:  # noqa: N802
        ok, _ = self._check_security_gates()
        if not ok:
            return
        self._send_empty(204)

    def do_POST(self) -> None:  # noqa: N802
        ok, _ = self._check_security_gates()
        if not ok:
            return

        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._send_json(415, {"error": "unsupported_media_type"})
            return

        body = self._read_bounded_body()
        if body is None:
            return

        try:
            parsed = _parse_strict_json(body)
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            return

        handler = self.server.context.mcp_handler
        if isinstance(parsed, list):
            if not parsed or len(parsed) > 20:
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid batch"}})
                return
            responses = []
            session_id = None
            for item in parsed:
                resp, sid = handler.handle_message(item)
                if sid:
                    session_id = sid
                if resp is not None:
                    responses.append(resp)
            extra = {"Mcp-Session-Id": session_id} if session_id else None
            if not responses:
                self._send_empty(202, extra_headers=extra)
                return
            self._send_json(200, responses, extra_headers=extra)
            return

        resp, session_id = handler.handle_message(parsed)
        extra = {"Mcp-Session-Id": session_id} if session_id else None
        if resp is None:
            self._send_empty(202, extra_headers=extra)
            return
        self._send_json(200, resp, extra_headers=extra)

    def do_PUT(self) -> None:  # noqa: N802
        ok, _ = self._check_security_gates()
        if not ok:
            return
        self._send_json(405, {"error": "method_not_allowed"}, extra_headers={"Allow": "POST, DELETE, OPTIONS"})

    def do_PATCH(self) -> None:  # noqa: N802
        ok, _ = self._check_security_gates()
        if not ok:
            return
        self._send_json(405, {"error": "method_not_allowed"}, extra_headers={"Allow": "POST, DELETE, OPTIONS"})


def build_server(
    config: Config,
    *,
    access_verifier: AccessJWTVerifier | None = None,
    ip_allowlist: GoogleIPAllowlist | None = None,
    rate_limiter: RateLimiter | None = None,
    linear_client: LinearClient | None = None,
    passcode_verifier: PasscodeVerifier | None = None,
) -> LinearMcpHTTPServer:
    verifier = access_verifier or AccessJWTVerifier(
        config.access_issuer, config.access_audience, config.allowed_email
    )
    allowlist = ip_allowlist or GoogleIPAllowlist(
        config.google_ip_allowlist_mode, extra_cidrs=config.extra_allowed_cidrs
    )
    limiter = rate_limiter or RateLimiter(
        global_rpm_limit=config.global_rpm_limit,
        per_ip_rpm_limit=config.per_ip_rpm_limit,
        max_distinct_ips=config.max_distinct_ips,
        max_distinct_subnets=config.max_distinct_subnets,
        distinct_ip_window_seconds=config.distinct_ip_window_seconds,
        max_auth_failures=config.max_auth_failures,
        lockout_seconds=config.lockout_seconds,
    )
    linear = linear_client or LinearClient(
        config.linear_api_key,
        config.linear_api_url,
        allowed_link_hosts=config.allowed_link_hosts,
        guard_symphony_todo=config.guard_symphony_todo,
    )
    passcode = passcode_verifier or PasscodeVerifier(
        config.passcode_public_key_pem,
        ttl_seconds=config.passcode_ttl_seconds,
        max_mint_age_seconds=config.passcode_max_mint_age_seconds,
        max_future_skew_seconds=config.passcode_max_future_skew_seconds,
    )
    mcp_handler = McpHandler(
        linear,
        passcode,
        max_batch_ops=config.max_batch_ops,
        on_invalid_passcode=limiter.record_auth_failure,
        on_audit=emit_audit,
    )
    ctx = ServerContext(
        config=config,
        access_verifier=verifier,
        ip_allowlist=allowlist,
        rate_limiter=limiter,
        mcp_handler=mcp_handler,
    )
    return LinearMcpHTTPServer((config.bind_host, config.bind_port), ctx)
