"""End-to-end HTTP tests for the hardened Streamable HTTP MCP server."""

from __future__ import annotations

import http.client
import json
import threading
import pytest

from linear_mcp.access import AccessJWTVerifier
from linear_mcp.config import Config
from linear_mcp.linear_api import LinearClient
from linear_mcp.passcode import PasscodeVerifier, generate_keypair, mint_passcode
from linear_mcp.ratelimit import CLOUD_IP_RANGES_URL, GOOG_IP_RANGES_URL, GoogleIPAllowlist, RateLimiter
from linear_mcp.server import build_server
from test_access import make_rsa_jwk_and_signer

OPAQUE_TOKEN = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2"


class FakeLinearTransport:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.doc_content = "# Master State\n\n- Old item"

    def __call__(self, gql: str, variables: dict) -> dict:
        self.calls.append((gql, variables))
        if "teams(first: 25)" in gql:
            return {
                "data": {
                    "teams": {
                        "nodes": [
                            {
                                "id": "team-1",
                                "key": "KIAN",
                                "name": "Kian",
                                "states": {
                                    "nodes": [
                                        {"id": "st-backlog", "name": "Backlog", "type": "backlog", "position": 1},
                                        {"id": "st-todo", "name": "Todo", "type": "unstarted", "position": 2},
                                        {"id": "st-prog", "name": "In Progress", "type": "started", "position": 3},
                                    ]
                                },
                                "labels": {"nodes": [{"id": "lb-hw", "name": "Homework"}]},
                            }
                        ]
                    },
                    "projects": {
                        "nodes": [
                            {
                                "id": "proj-course",
                                "name": "CISC 497",
                                "state": "started",
                                "description": "Coursework",
                                "archivedAt": None,
                                "status": {"name": "In Progress", "type": "started"},
                                "externalLinks": {"nodes": []},
                            },
                            {
                                "id": "proj-symphony",
                                "name": "Clusterfork",
                                "state": "started",
                                "description": "Repo",
                                "archivedAt": None,
                                "status": {"name": "In Progress", "type": "started"},
                                "externalLinks": {"nodes": [{"id": "el-1", "label": "GitHub", "url": "https://github.com/KianBahasadri/clusterfork"}]},
                            },
                        ]
                    },
                }
            }
        if "issues(first: $first" in gql:
            return {
                "data": {
                    "issues": {
                        "nodes": [
                            {
                                "id": "iss-833",
                                "identifier": "KIAN-833",
                                "title": "LAW 206 Group Licensing Check-In",
                                "description": (
                                    "Join [Teams Chat](https://teams.microsoft.com/l/chat/19:abc@thread.v2/conversations?tenantId=123) "
                                    "and check [Ventus](https://ventus.queensu.ca/student/)."
                                ),
                                "priority": 2,
                                "estimate": 1,
                                "dueDate": "2026-12-04",
                                "updatedAt": "2026-12-04T08:00:00Z",
                                "url": "https://linear.app/kian/issue/KIAN-833",
                                "state": {"id": "st-todo", "name": "Todo", "type": "unstarted"},
                                "project": {"id": "proj-course", "name": "CISC 497"},
                                "labels": {"nodes": [{"id": "lb-hw", "name": "Homework"}]},
                                "attachments": {
                                    "nodes": [
                                        {"title": "Ventus Student Portal", "url": "https://ventus.queensu.ca/student/"},
                                        {"title": "Course Shell", "url": "https://onq.queensu.ca/d2l/home/1173640"},
                                    ]
                                },
                            }
                        ]
                    }
                }
            }
        if "mutation($input: IssueCreateInput!)" in gql:
            inp = variables["input"]
            return {
                "data": {
                    "issueCreate": {
                        "success": True,
                        "issue": {
                            "id": "iss-new-1",
                            "identifier": "KIAN-900",
                            "title": inp["title"],
                            "url": "https://linear.app/kian/issue/KIAN-900",
                            "state": {"name": "Backlog"},
                            "project": {"name": "CISC 497"},
                        },
                    }
                }
            }
        if "mutation($input: AttachmentCreateInput!)" in gql:
            inp = variables["input"]
            return {
                "data": {
                    "attachmentCreate": {
                        "success": True,
                        "attachment": {"id": "att-1", "title": inp["title"], "url": inp["url"]},
                    }
                }
            }
        if "query($id: String!)" in gql and "document(id: $id)" in gql:
            return {
                "data": {
                    "document": {
                        "id": "doc-1",
                        "title": "Master State",
                        "content": self.doc_content,
                        "url": "https://linear.app/kian/document/doc-1",
                        "slugId": "master-state",
                        "createdAt": "2026-12-01T00:00:00Z",
                        "updatedAt": "2026-12-04T00:00:00Z",
                        "project": {"id": "proj-course", "name": "CISC 497"},
                    }
                }
            }
        if "mutation($id: String!, $input: DocumentUpdateInput!)" in gql:
            self.doc_content = variables["input"].get("content", self.doc_content)
            return {
                "data": {
                    "documentUpdate": {
                        "success": True,
                        "document": {
                            "id": "doc-1",
                            "title": "Master State",
                            "url": "https://linear.app/kian/document/doc-1",
                            "updatedAt": "2026-12-04T08:00:00Z",
                            "project": {"id": "proj-course", "name": "CISC 497"},
                        },
                    }
                }
            }
        if "projectStatuses(first: 25)" in gql:
            return {
                "data": {
                    "projectStatuses": {
                        "nodes": [
                            {"id": "pst-backlog", "name": "Backlog", "type": "backlog"},
                            {"id": "pst-paused", "name": "Paused", "type": "backlog"},
                            {"id": "pst-planned", "name": "Planned", "type": "planned"},
                            {"id": "pst-prog", "name": "In Progress", "type": "started"},
                            {"id": "pst-done", "name": "Completed", "type": "completed"},
                        ]
                    }
                }
            }
        if "mutation($input: ProjectCreateInput!)" in gql:
            inp = variables["input"]
            return {
                "data": {
                    "projectCreate": {
                        "success": True,
                        "project": {
                            "id": "proj-new-1",
                            "name": inp["name"],
                            "description": inp.get("description", ""),
                            "url": "https://linear.app/kian/project/proj-new-1",
                            "priority": inp.get("priority", 0),
                            "startDate": inp.get("startDate"),
                            "targetDate": inp.get("targetDate"),
                            "updatedAt": "2026-12-11T13:55:00Z",
                            "status": {"id": inp.get("statusId", "pst-backlog"), "name": "In Progress", "type": "started"},
                        },
                    }
                }
            }
        if "mutation($id: String!, $input: ProjectUpdateInput!)" in gql:
            inp = variables["input"]
            return {
                "data": {
                    "projectUpdate": {
                        "success": True,
                        "project": {
                            "id": variables["id"],
                            "name": inp.get("name", "CISC 497"),
                            "description": inp.get("description", "Coursework"),
                            "url": "https://linear.app/kian/project/proj-course",
                            "priority": inp.get("priority", 0),
                            "startDate": inp.get("startDate"),
                            "targetDate": inp.get("targetDate"),
                            "updatedAt": "2026-12-11T13:56:00Z",
                            "status": {"id": inp.get("statusId", "pst-prog"), "name": "Paused", "type": "backlog"},
                        },
                    }
                }
            }
        raise AssertionError(f"Unhandled GraphQL query: {gql}")


@pytest.fixture()
def live_server():
    priv_ec, pub_ec = generate_keypair()
    jwk, sign_jwt = make_rsa_jwk_and_signer("kid-test")
    now = 1_800_000_000.0

    cfg = Config(
        bind_host="127.0.0.1",
        bind_port=0,
        opaque_path_token=OPAQUE_TOKEN,
        linear_api_key="lin_api_test_token",
        linear_api_url="https://api.linear.app/graphql",
        access_issuer="https://team.cloudflareaccess.com",
        access_audience="aud-test",
        allowed_email="owner@example.com",
        passcode_public_key_pem=pub_ec,
        google_ip_allowlist_mode="enforce",
        max_auth_failures=3,
        max_body_bytes=4096,
    )

    def fake_feeds(url: str) -> dict:
        if url == GOOG_IP_RANGES_URL:
            return {"prefixes": [{"ipv4Prefix": "66.249.64.0/19"}]}
        if url == CLOUD_IP_RANGES_URL:
            return {"prefixes": []}
        raise AssertionError(url)

    allowlist = GoogleIPAllowlist("enforce", fetcher=fake_feeds)
    allowlist.refresh()
    verifier = AccessJWTVerifier(
        cfg.access_issuer, cfg.access_audience, cfg.allowed_email,
        jwks_fetcher=lambda _u: {"keys": [jwk]}, clock=lambda: now,
    )
    limiter = RateLimiter(max_auth_failures=3, lockout_seconds=600)
    transport = FakeLinearTransport()
    linear = LinearClient(cfg.linear_api_key, transport=transport, guard_symphony_todo=True)
    passcode_verifier = PasscodeVerifier(pub_ec, clock=lambda: now)

    srv = build_server(
        cfg,
        access_verifier=verifier,
        ip_allowlist=allowlist,
        rate_limiter=limiter,
        linear_client=linear,
        passcode_verifier=passcode_verifier,
    )
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    valid_jwt = sign_jwt({
        "iss": cfg.access_issuer,
        "aud": [cfg.access_audience],
        "exp": int(now) + 3600,
        "email": cfg.allowed_email,
    })
    try:
        yield {
            "port": srv.server_address[1],
            "path": cfg.mcp_path,
            "jwt": valid_jwt,
            "priv_ec": priv_ec,
            "now": now,
            "transport": transport,
        }
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def _request(port: int, method: str, path: str, *, headers: dict | None = None, body: bytes | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


def test_security_gates_opaque_path_ip_and_jwt(live_server):
    port = live_server["port"]
    path = live_server["path"]

    # Wrong paths return uniform 404 across methods.
    for method in ("GET", "POST", "PUT", "DELETE"):
        status, _, _ = _request(port, method, "/mcp", body=b"{}" if method == "POST" else None)
        assert status == 404

    # Non-Google IP blocked with 403.
    status, _, _ = _request(
        port, "POST", path,
        headers={"CF-Connecting-IP": "203.0.113.5", "Content-Type": "application/json"},
        body=b"{}",
    )
    assert status == 403

    # Google IP without valid Cloudflare JWT returns 401 and trips circuit breaker after 3 failures.
    for expected in (401, 401, 401, 429):
        status, _, _ = _request(
            port, "POST", path,
            headers={"CF-Connecting-IP": "66.249.64.20", "Content-Type": "application/json"},
            body=b"{}",
        )
        assert status == expected


def test_mcp_lifecycle_tools_list_batch_links_todo_guard_and_chunked(live_server):
    port = live_server["port"]
    path = live_server["path"]
    base_headers = {
        "CF-Connecting-IP": "66.249.64.20",
        "Cf-Access-Jwt-Assertion": live_server["jwt"],
        "Content-Type": "application/json",
    }

    # Initialize
    init_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}).encode()
    status, hdrs, raw = _request(port, "POST", path, headers=base_headers, body=init_body)
    assert status == 200
    assert "Mcp-Session-Id" in hdrs
    assert json.loads(raw)["result"]["protocolVersion"] == "2025-06-18"

    # Notification -> 202
    notif_body = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode()
    status, _, _ = _request(port, "POST", path, headers=base_headers, body=notif_body)
    assert status == 202

    # GET -> 405, DELETE -> 204
    assert _request(port, "GET", path, headers=base_headers)[0] == 405
    assert _request(port, "DELETE", path, headers=base_headers)[0] == 204

    # tools/list annotations check (no destructiveHint: true, no delete tools!)
    list_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode()
    status, _, raw = _request(port, "POST", path, headers=base_headers, body=list_body)
    assert status == 200
    tools = json.loads(raw)["result"]["tools"]
    names = {t["name"] for t in tools}
    assert "batch_mutate_issues" in names
    assert "upsert_project" in names
    assert all("delete" not in n for n in names)
    for t in tools:
        assert t["annotations"]["destructiveHint"] is False

    # Missing passcode returns clean isError=True
    no_pass = json.dumps({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "batch_mutate_issues", "arguments": {"operations": []}},
    }).encode()
    status, _, raw = _request(port, "POST", path, headers=base_headers, body=no_pass)
    assert status == 200
    assert json.loads(raw)["result"]["isError"] is True

    # Valid rolling passcode + batch_mutate_issues with link expansion + attachments + Symphony Todo guard
    passcode = mint_passcode(live_server["priv_ec"], now_ms=int(live_server["now"] * 1000))
    batch_payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "batch_mutate_issues",
            "arguments": {
                "passcode": passcode,
                "operations": [
                    {
                        "action": "create",
                        "title": "Finish CISC 497 review",
                        "project": "CISC 497",
                        "state": "Todo",
                        "description": "See [[OnQ|onq:1173640]]",
                        "links": [{"title": "Ventus", "host": "ventus.queensu.ca", "path": "/student"}],
                    },
                    {
                        "action": "create",
                        "title": "Accidental Symphony trigger",
                        "project": "Clusterfork",
                        "state": "Todo",
                    },
                ],
            },
        },
    }).encode()
    status, _, raw = _request(port, "POST", path, headers=base_headers, body=batch_payload)
    assert status == 200
    tool_res = json.loads(raw)["result"]
    assert tool_res["isError"] is False
    parsed_text = json.loads(tool_res["content"][0]["text"])
    assert parsed_text["succeeded"] == 1
    assert parsed_text["failed"] == 1
    assert "enrolled in Symphony" in parsed_text["results"][1]["error"]

    # Confirm server-side URL expansion ran before Linear GraphQL call
    create_calls = [v["input"] for q, v in live_server["transport"].calls if "issueCreate" in q]
    assert create_calls[0]["description"] == "See [OnQ](https://onq.queensu.ca/d2l/home/1173640)"
    att_calls = [v["input"] for q, v in live_server["transport"].calls if "attachmentCreate" in q]
    assert att_calls[0]["url"] == "https://ventus.queensu.ca/student"

    # Chunked transfer encoding (used by cloudflared HTTP/2->HTTP/1.1 forwarding) works seamlessly!
    patch_json = json.dumps({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "upsert_document",
            "arguments": {
                "passcode": passcode,
                "id": "doc-1",
                "replacements": [{"old": "- Old item", "new": "- New [[Link|onq.queensu.ca|/d2l/p/home/1173640]]"}],
            },
        },
    }).encode()
    chunked_body = f"{len(patch_json):x}\r\n".encode() + patch_json + b"\r\n0\r\n\r\n"
    chunked_headers = {**base_headers, "Transfer-Encoding": "chunked"}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest("POST", path)
        for k, v in chunked_headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        conn.send(chunked_body)
        resp = conn.getresponse()
        body = resp.read()
        assert resp.status == 200
        assert json.loads(body)["result"]["isError"] is False
        assert "https://onq.queensu.ca/d2l/p/home/1173640" in live_server["transport"].doc_content
    finally:
        conn.close()

    # Oversized body rejected with 413
    big_body = b"{" + b" " * 5000 + b"}"
    status, _, _ = _request(port, "POST", path, headers=base_headers, body=big_body)
    assert status == 413


def test_read_workspace_returns_issue_attachments_and_description_urls(live_server):
    port = live_server["port"]
    path = live_server["path"]
    headers = {
        "CF-Connecting-IP": "66.249.64.20",
        "Cf-Access-Jwt-Assertion": live_server["jwt"],
        "Content-Type": "application/json",
    }
    passcode = mint_passcode(live_server["priv_ec"], now_ms=int(live_server["now"] * 1000))
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "read_workspace",
            "arguments": {"passcode": passcode, "limit": 25},
        },
    }).encode()

    status, _, raw = _request(port, "POST", path, headers=headers, body=payload)
    assert status == 200
    tool_res = json.loads(raw)["result"]
    assert tool_res["isError"] is False
    parsed = json.loads(tool_res["content"][0]["text"])
    assert len(parsed["issues"]) == 1
    issue = parsed["issues"][0]
    assert issue["identifier"] == "KIAN-833"
    assert "description" not in issue
    assert issue["attachments"] == [
        {"title": "Ventus Student Portal", "url": "https://ventus.queensu.ca/student/"},
        {"title": "Course Shell", "url": "https://onq.queensu.ca/d2l/home/1173640"},
    ]
    # Ventus is already in attachments so only the non-duplicate description URL is returned.
    assert issue["descriptionUrls"] == [
        "https://teams.microsoft.com/l/chat/19:abc@thread.v2/conversations?tenantId=123",
    ]
    issues_queries = [q for q, _ in live_server["transport"].calls if "issues(first: $first" in q]
    assert issues_queries and "attachments(first: 20) { nodes { title url } }" in issues_queries[0]


def test_upsert_project_creates_updates_and_validates(live_server):
    port = live_server["port"]
    path = live_server["path"]
    headers = {
        "CF-Connecting-IP": "66.249.64.20",
        "Cf-Access-Jwt-Assertion": live_server["jwt"],
        "Content-Type": "application/json",
    }
    passcode = mint_passcode(live_server["priv_ec"], now_ms=int(live_server["now"] * 1000))

    # Create project (single-team default, status resolution, server-side link expansion in content)
    create_payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "upsert_project",
            "arguments": {
                "passcode": passcode,
                "name": "Long-Term Life",
                "description": "Multi-year goals and Odyssey Plan prototypes.",
                "content": "See [[Portal|onq:1173640]]",
                "status": "In Progress",
                "priority": 3,
                "startDate": "2026-12-11",
                "icon": "Compass",
                "color": "#5E6AD2",
            },
        },
    }).encode()
    status, _, raw = _request(port, "POST", path, headers=headers, body=create_payload)
    assert status == 200
    res = json.loads(raw)["result"]
    assert res["isError"] is False
    created = json.loads(res["content"][0]["text"])
    assert created["id"] == "proj-new-1"
    assert created["name"] == "Long-Term Life"

    proj_creates = [v["input"] for q, v in live_server["transport"].calls if "projectCreate" in q]
    assert len(proj_creates) == 1
    assert proj_creates[0]["teamIds"] == ["team-1"]
    assert proj_creates[0]["statusId"] == "pst-prog"
    assert proj_creates[0]["content"] == "See [Portal](https://onq.queensu.ca/d2l/home/1173640)"
    assert proj_creates[0]["priority"] == 3
    assert proj_creates[0]["startDate"] == "2026-12-11"
    assert proj_creates[0]["icon"] == "Compass"
    assert proj_creates[0]["color"] == "#5E6AD2"

    # Update existing project by name (resolves project ID, clears targetDate, updates status)
    update_payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": {
            "name": "upsert_project",
            "arguments": {
                "passcode": passcode,
                "id": "CISC 497",
                "status": "Paused",
                "targetDate": "",
            },
        },
    }).encode()
    status, _, raw = _request(port, "POST", path, headers=headers, body=update_payload)
    assert status == 200
    res = json.loads(raw)["result"]
    assert res["isError"] is False
    proj_updates = [(v["id"], v["input"]) for q, v in live_server["transport"].calls if "projectUpdate" in q]
    assert proj_updates == [("proj-course", {"statusId": "pst-paused", "targetDate": None})]

    # Validation errors return clean MCP tool errors (isError=True)
    for req_id, bad_args, expected_substr in (
        (22, {"passcode": passcode}, "requires 'name'"),
        (23, {"passcode": passcode, "name": "Too Long", "description": "x" * 256}, "<= 255"),
        (24, {"passcode": passcode, "id": "CISC 497"}, "Provide at least one"),
    ):
        bad_payload = json.dumps({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": "upsert_project", "arguments": bad_args},
        }).encode()
        status, _, raw = _request(port, "POST", path, headers=headers, body=bad_payload)
        assert status == 200
        err_res = json.loads(raw)["result"]
        assert err_res["isError"] is True
        assert expected_substr in err_res["content"][0]["text"]
