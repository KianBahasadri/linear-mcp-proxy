"""Streamable HTTP MCP JSON-RPC 2.0 handler with clean tool annotations and rolling passcode gate."""

from __future__ import annotations

import json
import secrets
from typing import Any, Callable

from linear_mcp.linear_api import LinearAPIError, LinearClient
from linear_mcp.passcode import PasscodeStatus, PasscodeVerifier

SERVER_NAME = "linear-mcp-proxy"
SERVER_VERSION = "0.1.0"
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}

PASSCODE_SCHEMA = {
    "type": "string",
    "description": (
        "Rolling 12-hour session passcode minted by the user's bookmarklet. "
        "Required on every call. If missing or expired, ask the user for a fresh passcode."
    ),
}

LINK_ITEM_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "host": {"type": "string", "description": "Hostname without scheme, e.g. onq.queensu.ca"},
        "path": {"type": "string", "description": "Path starting with /, e.g. /d2l/home/1173640"},
        "shortcode": {"type": "string", "description": "Alternative to host+path, e.g. onq:1173640 or ventus:student"},
        "subtitle": {"type": "string"},
    },
    "required": ["title"],
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "read_workspace",
        "description": (
            "List Linear teams (with workflow states and labels), active projects, and optionally filtered issues "
            "(including each issue's attachments and descriptionUrls) in one call."
        ),
        "annotations": {
            "title": "Read Linear Workspace",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "passcode": PASSCODE_SCHEMA,
                "project": {"type": "string", "description": "Filter issues by project name or UUID."},
                "state": {"type": "string", "description": "Filter issues by workflow state name."},
                "label": {"type": "string", "description": "Filter issues by label name."},
                "query": {"type": "string", "description": "Case-insensitive substring search across title/description."},
                "includeIssues": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50},
            },
            "required": ["passcode"],
        },
    },
    {
        "name": "get_issue",
        "description": "Fetch full details for a single Linear issue by identifier (e.g. KIAN-123) or UUID.",
        "annotations": {
            "title": "Get Linear Issue",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "passcode": PASSCODE_SCHEMA,
                "id": {"type": "string", "description": "Issue identifier (e.g. KIAN-123) or UUID."},
            },
            "required": ["passcode", "id"],
        },
    },
    {
        "name": "get_document",
        "description": "Fetch a Linear document by ID/slug, or list documents when id is omitted.",
        "annotations": {
            "title": "Get or List Linear Documents",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "passcode": PASSCODE_SCHEMA,
                "id": {"type": "string", "description": "Document UUID or slugId; omit to list documents."},
                "project": {"type": "string", "description": "Filter listed documents by project name or UUID."},
                "query": {"type": "string", "description": "Filter listed documents by title substring."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            },
            "required": ["passcode"],
        },
    },
    {
        "name": "batch_mutate_issues",
        "description": (
            "Create or update multiple Linear issues in a single call (including attachments, comments, and blocking "
            "relations). Supports server-side link expansion via [[Label|host|/path]], [[Label|onq:1234]], or "
            "structured links: [{title, host, path}] so login-gated URLs work cleanly."
        ),
        "annotations": {
            "title": "Batch Create or Update Linear Issues",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "passcode": PASSCODE_SCHEMA,
                "operations": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 25,
                    "items": {
                        "type": "object",
                        "properties": {
                            "action": {"type": "string", "enum": ["create", "update"]},
                            "id": {"type": "string", "description": "Issue identifier or UUID (required for update)."},
                            "team": {"type": "string", "description": "Team key/name/UUID (optional if single team)."},
                            "title": {"type": "string"},
                            "description": {"type": "string"},
                            "appendDescription": {"type": "string"},
                            "project": {"type": "string"},
                            "state": {"type": "string"},
                            "priority": {"type": "integer", "minimum": 0, "maximum": 4},
                            "estimate": {"type": "integer"},
                            "dueDate": {"type": "string", "description": "YYYY-MM-DD or empty string to clear."},
                            "labels": {"type": "array", "items": {"type": "string"}},
                            "parentId": {"type": "string"},
                            "links": {"type": "array", "items": LINK_ITEM_SCHEMA},
                            "comment": {"type": "string"},
                            "blockedBy": {"type": "array", "items": {"type": "string"}},
                            "blocks": {"type": "array", "items": {"type": "string"}},
                            "confirmSymphonyDispatch": {
                                "type": "boolean",
                                "description": "Set true only after user confirms moving a Symphony-enrolled repo issue to Todo.",
                            },
                        },
                        "required": ["action"],
                    },
                },
            },
            "required": ["passcode", "operations"],
        },
    },
    {
        "name": "upsert_document",
        "description": (
            "Create or update/patch a Linear document (supports full replacement, appendContent, or targeted "
            "replacements: [{old, new}]). Expands [[Label|host|/path]] and shortcodes server-side."
        ),
        "annotations": {
            "title": "Create or Patch Linear Document",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "passcode": PASSCODE_SCHEMA,
                "id": {"type": "string", "description": "Existing document ID to update; omit to create."},
                "title": {"type": "string"},
                "project": {"type": "string"},
                "content": {"type": "string"},
                "appendContent": {"type": "string"},
                "replacements": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old": {"type": "string"},
                            "new": {"type": "string"},
                        },
                        "required": ["old", "new"],
                    },
                },
            },
            "required": ["passcode"],
        },
    },
    {
        "name": "add_comment",
        "description": "Add a Markdown comment to a Linear issue, with server-side [[Label|host|/path]] link expansion.",
        "annotations": {
            "title": "Add Linear Comment",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "passcode": PASSCODE_SCHEMA,
                "issueId": {"type": "string", "description": "Issue identifier (e.g. KIAN-123) or UUID."},
                "body": {"type": "string"},
            },
            "required": ["passcode", "issueId", "body"],
        },
    },
    {
        "name": "upsert_project",
        "description": (
            "Create a new Linear project (omit id) or update an existing project (pass id or exact project name). "
            "Non-destructive: does not delete or archive projects. Supports [[Label|host|/path]] and shortcodes in "
            "description/content."
        ),
        "annotations": {
            "title": "Create or Update Linear Project",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "passcode": PASSCODE_SCHEMA,
                "id": {"type": "string", "description": "Existing project name or UUID to update; omit to create."},
                "name": {"type": "string", "description": "Project name (required when creating)."},
                "team": {"type": "string", "description": "Team key/name/UUID (optional on create if single team)."},
                "description": {
                    "type": "string",
                    "description": "Short plain-text summary (<= 255 chars). Use content for the full Markdown overview.",
                },
                "content": {"type": "string", "description": "Full Markdown project overview."},
                "status": {
                    "type": "string",
                    "description": "Project status name or UUID (e.g. Backlog, Planned, In Progress, Paused, Completed, Canceled).",
                },
                "priority": {"type": "integer", "minimum": 0, "maximum": 4},
                "startDate": {"type": "string", "description": "YYYY-MM-DD or empty string to clear on update."},
                "targetDate": {"type": "string", "description": "YYYY-MM-DD or empty string to clear on update."},
                "icon": {"type": "string", "description": "Optional Linear icon name (e.g. Compass)."},
                "color": {"type": "string", "description": "Optional hex color string (e.g. #5E6AD2)."},
            },
            "required": ["passcode"],
        },
    },
]


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _tool_text_response(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, sort_keys=True)
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


class McpHandler:
    """Dispatches MCP JSON-RPC 2.0 messages."""

    def __init__(
        self,
        linear: LinearClient,
        passcode_verifier: PasscodeVerifier,
        *,
        max_batch_ops: int = 25,
        on_invalid_passcode: Callable[[], None] | None = None,
        on_audit: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._linear = linear
        self._passcode = passcode_verifier
        self._max_batch_ops = max_batch_ops
        self._on_invalid_passcode = on_invalid_passcode
        self._on_audit = on_audit

    def _audit(self, event: dict[str, Any]) -> None:
        if self._on_audit is not None:
            self._on_audit(event)

    def handle_message(self, msg: Any) -> tuple[dict[str, Any] | None, str | None]:
        """Handle one JSON-RPC message; returns (response_or_None_for_notification, optional_session_id)."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request"), None

        method = msg.get("method")
        if not isinstance(method, str):
            return _jsonrpc_error(msg.get("id"), -32600, "Missing method"), None

        is_notification = "id" not in msg
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if method.startswith("notifications/"):
            return None, None

        if method == "initialize":
            requested = str(params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
            version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
            session_id = secrets.token_urlsafe(24)
            result = {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }
            return (None if is_notification else _jsonrpc_result(req_id, result)), session_id

        if method == "ping":
            return (None if is_notification else _jsonrpc_result(req_id, {})), None

        if method == "tools/list":
            return (None if is_notification else _jsonrpc_result(req_id, {"tools": TOOLS})), None

        if method == "tools/call":
            if is_notification:
                return None, None
            return _jsonrpc_result(req_id, self._handle_tool_call(params)), None

        if is_notification:
            return None, None
        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}"), None

    def _handle_tool_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        args = params.get("arguments")
        if not isinstance(name, str) or not isinstance(args, dict):
            return _tool_text_response("tools/call requires string 'name' and object 'arguments'", is_error=True)

        check = self._passcode.verify(args.get("passcode"))
        if check.status != PasscodeStatus.VALID:
            if check.status == PasscodeStatus.INVALID and self._on_invalid_passcode is not None:
                self._on_invalid_passcode()
            self._audit({"event": "passcode_rejected", "tool": name, "status": check.status.value})
            return _tool_text_response(check.message, is_error=True)

        if check.newly_activated:
            self._audit({"event": "passcode_activated", "expires_at": int(check.expires_at or 0)})

        try:
            if name == "read_workspace":
                data = self._linear.read_workspace(
                    project=args.get("project"),
                    state=args.get("state"),
                    label=args.get("label"),
                    query=args.get("query"),
                    include_issues=bool(args.get("includeIssues", True)),
                    limit=int(args.get("limit", 50)),
                )
            elif name == "get_issue":
                data = self._linear.get_issue(str(args.get("id", "")))
            elif name == "get_document":
                data = self._linear.get_document(
                    document_id=args.get("id"),
                    project=args.get("project"),
                    query=args.get("query"),
                    limit=int(args.get("limit", 30)),
                )
            elif name == "batch_mutate_issues":
                ops = args.get("operations")
                data = self._linear.batch_mutate_issues(ops, max_ops=self._max_batch_ops)
            elif name == "upsert_document":
                data = self._linear.upsert_document(
                    document_id=args.get("id"),
                    title=args.get("title"),
                    project=args.get("project"),
                    content=args.get("content"),
                    append_content=args.get("appendContent"),
                    replacements=args.get("replacements"),
                )
            elif name == "add_comment":
                data = self._linear.add_comment(str(args.get("issueId", "")), str(args.get("body", "")))
            elif name == "upsert_project":
                data = self._linear.upsert_project(
                    project_id=args.get("id"),
                    name=args.get("name"),
                    team=args.get("team"),
                    description=args.get("description"),
                    content=args.get("content"),
                    status=args.get("status"),
                    priority=args.get("priority"),
                    start_date=args.get("startDate"),
                    target_date=args.get("targetDate"),
                    icon=args.get("icon"),
                    color=args.get("color"),
                )
            else:
                return _tool_text_response(f"Unknown tool: {name}", is_error=True)
        except (ValueError, LinearAPIError) as exc:
            self._audit({"event": "tool_error", "tool": name, "error": str(exc)})
            return _tool_text_response(str(exc), is_error=True)

        self._audit({"event": "tool_ok", "tool": name})
        return _tool_text_response(data, is_error=False)
