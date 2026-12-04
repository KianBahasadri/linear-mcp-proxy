"""Process entrypoint for linear-mcp-proxy."""

from __future__ import annotations

import os
import signal
import socket
import sys
import threading

from linear_mcp.config import Config
from linear_mcp.server import build_server, emit_audit


def _run_healthcheck() -> int:
    host = os.environ.get("BIND_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("BIND_PORT", "8080"))
    try:
        with socket.create_connection((host, port), timeout=2):
            return 0
    except OSError:
        return 1


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["--healthcheck"]:
        return _run_healthcheck()

    config = Config.from_env()
    server = build_server(config)
    server.context.ip_allowlist.start_background_refresh()

    def _handle_signal(signum: int, _frame: object) -> None:
        emit_audit({"event": "shutdown_requested", "signal": signum})
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    emit_audit({
        "event": "server_started",
        "bind": f"{config.bind_host}:{config.bind_port}",
        "google_ip_mode": config.google_ip_allowlist_mode,
        "guard_symphony_todo": config.guard_symphony_todo,
    })
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.context.ip_allowlist.stop()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
