"""Thin Linear GraphQL client (read + non-destructive write mutations only)."""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from linear_mcp.links import assemble_structured_link, expand_markdown_links, extract_https_urls

LINEAR_HTTP_TIMEOUT_SECONDS = 15
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
GITHUB_REPO_RE = re.compile(r"https?://github\.com/[^/\s]+/[^/\s#?]+", re.IGNORECASE)


class LinearAPIError(RuntimeError):
    """Raised when Linear's GraphQL API returns an error or is unreachable."""


def _is_uuid(value: str) -> bool:
    return bool(UUID_RE.fullmatch(value.strip()))


def _project_has_github_repo(project: dict[str, Any]) -> bool:
    links = (project.get("externalLinks") or {}).get("nodes") or []
    for link in links:
        if isinstance(link, dict) and GITHUB_REPO_RE.search(str(link.get("url") or "")):
            return True
    return bool(GITHUB_REPO_RE.search(str(project.get("description") or "")))


class LinearClient:
    """Explicit, non-destructive Linear GraphQL client."""

    def __init__(
        self,
        api_key: str,
        api_url: str = "https://api.linear.app/graphql",
        *,
        allowed_link_hosts: tuple[str, ...] = (),
        guard_symphony_todo: bool = True,
        transport: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self._api_key = api_key
        self._api_url = api_url
        self._allowed_link_hosts = allowed_link_hosts
        self._guard_symphony_todo = guard_symphony_todo
        self._transport = transport

    def query(self, gql: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        vars_dict = variables or {}
        if self._transport is not None:
            envelope = self._transport(gql, vars_dict)
        else:
            body = json.dumps({"query": gql, "variables": vars_dict}).encode("utf-8")
            req = Request(
                self._api_url,
                method="POST",
                data=body,
                headers={
                    "Authorization": self._api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "linear-mcp-proxy/1",
                },
            )
            try:
                with urlopen(req, timeout=LINEAR_HTTP_TIMEOUT_SECONDS) as resp:
                    envelope = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8"))
            except HTTPError as exc:
                detail = ""
                try:
                    err_body = json.loads(exc.read(65536).decode("utf-8"))
                    errs = err_body.get("errors") or []
                    detail = "; ".join(str(e.get("message", "")) for e in errs if isinstance(e, dict))
                except Exception:
                    pass
                msg = f"Linear HTTP {exc.code}" + (f": {detail}" if detail else "")
                raise LinearAPIError(msg) from None
            except (URLError, TimeoutError, OSError, ValueError) as exc:
                raise LinearAPIError(f"Linear request failed: {exc}") from None

        if not isinstance(envelope, dict):
            raise LinearAPIError("Linear returned non-object JSON response")
        if envelope.get("errors"):
            msgs = "; ".join(
                str(err.get("message", "Unknown GraphQL error"))
                for err in envelope["errors"]
                if isinstance(err, dict)
            )
            raise LinearAPIError(f"Linear GraphQL error: {msgs}")
        data = envelope.get("data")
        if not isinstance(data, dict):
            raise LinearAPIError("Linear response missing data object")
        return data

    def _workspace_metadata(self) -> dict[str, Any]:
        data = self.query(
            """
            query {
              teams(first: 25) {
                nodes {
                  id key name
                  states(first: 50) { nodes { id name type position } }
                  labels(first: 100) { nodes { id name } }
                }
              }
              projects(first: 100) {
                nodes {
                  id name state description archivedAt
                  status { name type }
                  externalLinks(first: 25) { nodes { id label url } }
                }
              }
            }
            """
        )
        teams = (data.get("teams") or {}).get("nodes") or []
        projects = [
            p for p in ((data.get("projects") or {}).get("nodes") or [])
            if not p.get("archivedAt")
        ]
        for project in projects:
            project["symphonyEnrolled"] = _project_has_github_repo(project)
        return {"teams": teams, "projects": projects}

    def read_workspace(
        self,
        *,
        project: str | None = None,
        state: str | None = None,
        label: str | None = None,
        query: str | None = None,
        include_issues: bool = True,
        limit: int = 50,
    ) -> dict[str, Any]:
        meta = self._workspace_metadata()
        result: dict[str, Any] = {
            "teams": [
                {
                    "id": t["id"],
                    "key": t["key"],
                    "name": t["name"],
                    "states": [
                        {"id": s["id"], "name": s["name"], "type": s["type"]}
                        for s in (t.get("states") or {}).get("nodes") or []
                    ],
                    "labels": [
                        {"id": lb["id"], "name": lb["name"]}
                        for lb in (t.get("labels") or {}).get("nodes") or []
                    ],
                }
                for t in meta["teams"]
            ],
            "projects": [
                {
                    "id": p["id"],
                    "name": p["name"],
                    "status": (p.get("status") or {}).get("name") or p.get("state") or "",
                    "symphonyEnrolled": p["symphonyEnrolled"],
                    "externalLinks": [
                        {"label": ln.get("label", ""), "url": ln.get("url", "")}
                        for ln in (p.get("externalLinks") or {}).get("nodes") or []
                    ],
                }
                for p in meta["projects"]
            ],
        }
        if not include_issues:
            return result

        capped_limit = max(1, min(int(limit), 100))
        flt: dict[str, Any] = {}
        if project:
            resolved_proj = _resolve_project(meta["projects"], project)
            flt["project"] = {"id": {"eq": resolved_proj["id"]}}
        if state:
            flt["state"] = {"name": {"eqIgnoreCase": state.strip()}}
        if label:
            flt["labels"] = {"some": {"name": {"eqIgnoreCase": label.strip()}}}
        if query:
            flt["or"] = [
                {"title": {"containsIgnoreCase": query.strip()}},
                {"description": {"containsIgnoreCase": query.strip()}},
            ]

        data = self.query(
            """
            query($first: Int!, $filter: IssueFilter) {
              issues(first: $first, filter: $filter, orderBy: updatedAt) {
                nodes {
                  id identifier title description priority estimate dueDate updatedAt url
                  state { id name type }
                  project { id name }
                  labels(first: 20) { nodes { id name } }
                  attachments(first: 20) { nodes { title url } }
                }
              }
            }
            """,
            {"first": capped_limit, "filter": flt or None},
        )
        issues = (data.get("issues") or {}).get("nodes") or []
        formatted_issues: list[dict[str, Any]] = []
        for item in issues:
            attachments = [
                {"title": att.get("title") or "", "url": att["url"]}
                for att in (item.get("attachments") or {}).get("nodes") or []
                if isinstance(att, dict) and att.get("url")
            ]
            attached_urls = {att["url"] for att in attachments}
            description_urls = [
                u for u in extract_https_urls(item.get("description") or "")
                if u not in attached_urls
            ]
            formatted_issues.append(
                {
                    "id": item["id"],
                    "identifier": item["identifier"],
                    "title": item["title"],
                    "state": (item.get("state") or {}).get("name"),
                    "priority": item.get("priority"),
                    "estimate": item.get("estimate"),
                    "dueDate": item.get("dueDate"),
                    "project": (item.get("project") or {}).get("name"),
                    "labels": [lb["name"] for lb in (item.get("labels") or {}).get("nodes") or []],
                    "attachments": attachments,
                    "descriptionUrls": description_urls,
                    "updatedAt": item.get("updatedAt"),
                    "url": item.get("url"),
                }
            )
        result["issues"] = formatted_issues
        return result

    def get_issue(self, issue_id: str) -> dict[str, Any]:
        cleaned = issue_id.strip()
        if not cleaned:
            raise ValueError("issue_id cannot be empty")
        data = self.query(
            """
            query($id: String!) {
              issue(id: $id) {
                id identifier title description priority estimate dueDate url createdAt updatedAt
                team { id key name }
                state { id name type }
                project { id name }
                parent { id identifier title }
                children(first: 50) { nodes { id identifier title state { name } } }
                labels(first: 50) { nodes { id name } }
                attachments(first: 50) { nodes { id title subtitle url } }
                comments(first: 50) { nodes { id body createdAt user { name } } }
                relations(first: 50) { nodes { type relatedIssue { id identifier title } } }
                inverseRelations(first: 50) { nodes { type issue { id identifier title } } }
              }
            }
            """,
            {"id": cleaned},
        )
        issue = data.get("issue")
        if not isinstance(issue, dict):
            raise LinearAPIError(f"Issue not found: {cleaned}")
        return issue

    def get_document(
        self,
        *,
        document_id: str | None = None,
        project: str | None = None,
        query: str | None = None,
        limit: int = 30,
    ) -> dict[str, Any]:
        if document_id and document_id.strip():
            data = self.query(
                """
                query($id: String!) {
                  document(id: $id) {
                    id title content url slugId createdAt updatedAt
                    project { id name }
                  }
                }
                """,
                {"id": document_id.strip()},
            )
            doc = data.get("document")
            if not isinstance(doc, dict):
                raise LinearAPIError(f"Document not found: {document_id}")
            return doc

        capped = max(1, min(int(limit), 100))
        flt: dict[str, Any] = {}
        if project:
            meta = self._workspace_metadata()
            resolved_proj = _resolve_project(meta["projects"], project)
            flt["project"] = {"id": {"eq": resolved_proj["id"]}}
        if query:
            flt["title"] = {"containsIgnoreCase": query.strip()}

        data = self.query(
            """
            query($first: Int!, $filter: DocumentFilter) {
              documents(first: $first, filter: $filter) {
                nodes {
                  id title slugId url updatedAt
                  project { id name }
                }
              }
            }
            """,
            {"first": capped, "filter": flt or None},
        )
        return {"documents": (data.get("documents") or {}).get("nodes") or []}

    def add_comment(self, issue_id: str, body: str) -> dict[str, Any]:
        cleaned_id = issue_id.strip()
        if not cleaned_id:
            raise ValueError("issueId cannot be empty")
        if not body or not body.strip():
            raise ValueError("comment body cannot be empty")
        expanded = expand_markdown_links(body, allowed_hosts=self._allowed_link_hosts)
        resolved_uuid = self._resolve_issue_uuid(cleaned_id)
        data = self.query(
            """
            mutation($input: CommentCreateInput!) {
              commentCreate(input: $input) {
                success
                comment { id body url createdAt }
              }
            }
            """,
            {"input": {"issueId": resolved_uuid, "body": expanded}},
        )
        payload = data.get("commentCreate") or {}
        if not payload.get("success"):
            raise LinearAPIError("commentCreate returned success=false")
        return payload.get("comment") or {}

    def upsert_document(
        self,
        *,
        document_id: str | None = None,
        title: str | None = None,
        project: str | None = None,
        content: str | None = None,
        append_content: str | None = None,
        replacements: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        if document_id and document_id.strip():
            existing = self.get_document(document_id=document_id.strip())
            current_content = existing.get("content") or ""
            new_content: str | None = None
            if content is not None:
                new_content = expand_markdown_links(content, allowed_hosts=self._allowed_link_hosts)
            elif replacements:
                updated = current_content
                for rep in replacements:
                    if not isinstance(rep, dict) or "old" not in rep or "new" not in rep:
                        raise ValueError("Each replacement requires 'old' and 'new' strings")
                    old_text = str(rep["old"])
                    new_text = expand_markdown_links(str(rep["new"]), allowed_hosts=self._allowed_link_hosts)
                    if not old_text or old_text not in updated:
                        raise ValueError(f"Replacement target not found in document: {old_text[:80]!r}")
                    updated = updated.replace(old_text, new_text, 1)
                new_content = updated
            if append_content:
                base = current_content if new_content is None else new_content
                expanded_append = expand_markdown_links(append_content, allowed_hosts=self._allowed_link_hosts)
                new_content = (base.rstrip() + "\n\n" + expanded_append) if base.strip() else expanded_append

            update_input: dict[str, Any] = {}
            if title is not None and title.strip():
                update_input["title"] = title.strip()
            if new_content is not None:
                update_input["content"] = new_content
            if project:
                meta = self._workspace_metadata()
                update_input["projectId"] = _resolve_project(meta["projects"], project)["id"]
            if not update_input:
                raise ValueError("Provide at least one of title, content, appendContent, replacements, or project")

            data = self.query(
                """
                mutation($id: String!, $input: DocumentUpdateInput!) {
                  documentUpdate(id: $id, input: $input) {
                    success
                    document { id title url updatedAt project { id name } }
                  }
                }
                """,
                {"id": existing["id"], "input": update_input},
            )
            payload = data.get("documentUpdate") or {}
            if not payload.get("success"):
                raise LinearAPIError("documentUpdate returned success=false")
            return payload.get("document") or {}

        if not title or not title.strip():
            raise ValueError("Creating a document requires 'title'")
        create_input: dict[str, Any] = {"title": title.strip()}
        if content is not None:
            create_input["content"] = expand_markdown_links(content, allowed_hosts=self._allowed_link_hosts)
        if project:
            meta = self._workspace_metadata()
            create_input["projectId"] = _resolve_project(meta["projects"], project)["id"]
        data = self.query(
            """
            mutation($input: DocumentCreateInput!) {
              documentCreate(input: $input) {
                success
                document { id title url updatedAt project { id name } }
              }
            }
            """,
            {"input": create_input},
        )
        payload = data.get("documentCreate") or {}
        if not payload.get("success"):
            raise LinearAPIError("documentCreate returned success=false")
        return payload.get("document") or {}

    def _resolve_project_status_id(self, status_ref: str) -> str:
        cleaned = status_ref.strip()
        if not cleaned:
            raise ValueError("Project status cannot be empty")
        if _is_uuid(cleaned):
            return cleaned
        data = self.query("query { projectStatuses(first: 25) { nodes { id name type } } }")
        statuses = (data.get("projectStatuses") or {}).get("nodes") or []
        target = cleaned.lower()
        for st in statuses:
            if target in (str(st.get("id", "")).lower(), str(st.get("name", "")).lower()):
                return str(st["id"])
        type_matches = [st for st in statuses if str(st.get("type", "")).lower() == target]
        if len(type_matches) == 1:
            return str(type_matches[0]["id"])
        raise ValueError(f"Unknown Linear project status: {status_ref!r}")

    def upsert_project(
        self,
        *,
        project_id: str | None = None,
        name: str | None = None,
        team: str | None = None,
        description: str | None = None,
        content: str | None = None,
        status: str | None = None,
        priority: int | None = None,
        start_date: str | None = None,
        target_date: str | None = None,
        icon: str | None = None,
        color: str | None = None,
    ) -> dict[str, Any]:
        is_update = bool(project_id and project_id.strip())
        meta = self._workspace_metadata()
        fields: dict[str, Any] = {}

        if is_update:
            assert project_id is not None
            resolved_project = _resolve_project(meta["projects"], project_id)
            if name is not None:
                cleaned_name = name.strip()
                if not cleaned_name:
                    raise ValueError("Project name cannot be empty")
                fields["name"] = cleaned_name
        else:
            cleaned_name = (name or "").strip()
            if not cleaned_name:
                raise ValueError("Creating a project requires 'name'")
            resolved_team = _resolve_team(meta["teams"], team)
            fields["name"] = cleaned_name
            fields["teamIds"] = [resolved_team["id"]]

        if description is not None:
            expanded_desc = expand_markdown_links(description, allowed_hosts=self._allowed_link_hosts)
            if len(expanded_desc) > 255:
                raise ValueError(
                    "Project description (short summary) must be <= 255 characters; put longer Markdown in 'content'"
                )
            fields["description"] = expanded_desc

        if content is not None:
            fields["content"] = expand_markdown_links(content, allowed_hosts=self._allowed_link_hosts)

        if status is not None and status.strip():
            fields["statusId"] = self._resolve_project_status_id(status)

        if priority is not None:
            prio = int(priority)
            if not (0 <= prio <= 4):
                raise ValueError("priority must be an integer 0..4")
            fields["priority"] = prio

        if start_date is not None:
            cleaned_start = start_date.strip()
            if cleaned_start or is_update:
                fields["startDate"] = cleaned_start if cleaned_start else None

        if target_date is not None:
            cleaned_target = target_date.strip()
            if cleaned_target or is_update:
                fields["targetDate"] = cleaned_target if cleaned_target else None

        if icon is not None:
            cleaned_icon = icon.strip()
            if cleaned_icon or is_update:
                fields["icon"] = cleaned_icon if cleaned_icon else None

        if color is not None:
            cleaned_color = color.strip()
            if cleaned_color or is_update:
                fields["color"] = cleaned_color if cleaned_color else None

        if is_update:
            if not fields:
                raise ValueError(
                    "Provide at least one of name, description, content, status, priority, startDate, targetDate, icon, or color"
                )
            data = self.query(
                """
                mutation($id: String!, $input: ProjectUpdateInput!) {
                  projectUpdate(id: $id, input: $input) {
                    success
                    project { id name description url priority startDate targetDate updatedAt status { id name type } }
                  }
                }
                """,
                {"id": resolved_project["id"], "input": fields},
            )
            payload = data.get("projectUpdate") or {}
            if not payload.get("success") or not payload.get("project"):
                raise LinearAPIError("projectUpdate returned success=false")
            return payload["project"]

        data = self.query(
            """
            mutation($input: ProjectCreateInput!) {
              projectCreate(input: $input) {
                success
                project { id name description url priority startDate targetDate updatedAt status { id name type } }
              }
            }
            """,
            {"input": fields},
        )
        payload = data.get("projectCreate") or {}
        if not payload.get("success") or not payload.get("project"):
            raise LinearAPIError("projectCreate returned success=false")
        return payload["project"]

    def _resolve_issue_uuid(self, issue_ref: str) -> str:
        cleaned = issue_ref.strip()
        if _is_uuid(cleaned):
            return cleaned
        data = self.query("query($id: String!) { issue(id: $id) { id } }", {"id": cleaned})
        issue = data.get("issue")
        if not isinstance(issue, dict) or not issue.get("id"):
            raise LinearAPIError(f"Issue not found: {cleaned}")
        return str(issue["id"])

    def _create_attachments(self, issue_uuid: str, links: list[dict[str, Any]]) -> list[dict[str, Any]]:
        created: list[dict[str, Any]] = []
        for item in links:
            assembled = assemble_structured_link(item, allowed_hosts=self._allowed_link_hosts)
            payload_input: dict[str, Any] = {
                "issueId": issue_uuid,
                "title": assembled["title"],
                "url": assembled["url"],
            }
            if "subtitle" in assembled:
                payload_input["subtitle"] = assembled["subtitle"]
            data = self.query(
                """
                mutation($input: AttachmentCreateInput!) {
                  attachmentCreate(input: $input) {
                    success
                    attachment { id title url }
                  }
                }
                """,
                {"input": payload_input},
            )
            res = data.get("attachmentCreate") or {}
            if not res.get("success"):
                raise LinearAPIError(f"attachmentCreate failed for {assembled['title']}")
            created.append(res.get("attachment") or assembled)
        return created

    def _create_relations(
        self,
        issue_uuid: str,
        *,
        blocked_by: list[str] | None,
        blocks: list[str] | None,
    ) -> list[dict[str, str]]:
        created: list[dict[str, str]] = []
        for blocker_ref in blocked_by or ():
            blocker_uuid = self._resolve_issue_uuid(str(blocker_ref))
            self.query(
                """
                mutation($input: IssueRelationCreateInput!) {
                  issueRelationCreate(input: $input) { success }
                }
                """,
                {"input": {"issueId": blocker_uuid, "relatedIssueId": issue_uuid, "type": "blocks"}},
            )
            created.append({"type": "blockedBy", "target": str(blocker_ref)})
        for target_ref in blocks or ():
            target_uuid = self._resolve_issue_uuid(str(target_ref))
            self.query(
                """
                mutation($input: IssueRelationCreateInput!) {
                  issueRelationCreate(input: $input) { success }
                }
                """,
                {"input": {"issueId": issue_uuid, "relatedIssueId": target_uuid, "type": "blocks"}},
            )
            created.append({"type": "blocks", "target": str(target_ref)})
        return created

    def batch_mutate_issues(self, operations: list[dict[str, Any]], *, max_ops: int = 25) -> dict[str, Any]:
        if not isinstance(operations, list) or not operations:
            raise ValueError("operations must be a non-empty array")
        if len(operations) > max_ops:
            raise ValueError(f"Too many operations in one batch ({len(operations)} > {max_ops})")

        meta = self._workspace_metadata()
        teams = meta["teams"]
        projects = meta["projects"]
        projects_by_id = {p["id"]: p for p in projects}
        results: list[dict[str, Any]] = []

        for idx, op in enumerate(operations):
            try:
                results.append(self._run_single_issue_op(op, teams, projects, projects_by_id))
            except Exception as exc:
                results.append({"index": idx, "ok": False, "error": str(exc)})

        succeeded = sum(1 for r in results if r.get("ok"))
        return {
            "total": len(results),
            "succeeded": succeeded,
            "failed": len(results) - succeeded,
            "results": results,
        }

    def _run_single_issue_op(
        self,
        op: dict[str, Any],
        teams: list[dict[str, Any]],
        projects: list[dict[str, Any]],
        projects_by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        if not isinstance(op, dict):
            raise ValueError("Each operation must be an object")
        action = str(op.get("action", "")).strip().lower()
        if action not in ("create", "update"):
            raise ValueError("Operation action must be 'create' or 'update'")

        existing_issue: dict[str, Any] | None = None
        if action == "update":
            issue_ref = str(op.get("id") or op.get("identifier") or "").strip()
            if not issue_ref:
                raise ValueError("Update operation requires 'id' or 'identifier'")
            existing_issue = self.get_issue(issue_ref)
            team = _resolve_team(teams, (existing_issue.get("team") or {}).get("id"))
        else:
            team = _resolve_team(teams, op.get("team"))

        input_fields: dict[str, Any] = {}
        if action == "create":
            title = str(op.get("title", "")).strip()
            if not title:
                raise ValueError("Create operation requires 'title'")
            input_fields["teamId"] = team["id"]
            input_fields["title"] = title
        elif op.get("title") is not None:
            title = str(op["title"]).strip()
            if not title:
                raise ValueError("Issue title cannot be empty")
            input_fields["title"] = title

        if op.get("description") is not None:
            input_fields["description"] = expand_markdown_links(
                str(op["description"]), allowed_hosts=self._allowed_link_hosts
            )
        elif action == "update" and op.get("appendDescription"):
            existing_desc = (existing_issue or {}).get("description") or ""
            addition = expand_markdown_links(str(op["appendDescription"]), allowed_hosts=self._allowed_link_hosts)
            input_fields["description"] = (existing_desc.rstrip() + "\n\n" + addition) if existing_desc.strip() else addition

        target_project_id: str | None = None
        if op.get("project") is not None:
            proj_val = str(op["project"]).strip()
            if proj_val:
                target_project_id = _resolve_project(projects, proj_val)["id"]
                input_fields["projectId"] = target_project_id
        elif existing_issue and isinstance(existing_issue.get("project"), dict):
            target_project_id = existing_issue["project"].get("id")

        if op.get("state") is not None:
            state_obj = _resolve_state(team, str(op["state"]))
            if (
                self._guard_symphony_todo
                and state_obj["name"].lower() == "todo"
                and target_project_id
                and projects_by_id.get(target_project_id, {}).get("symphonyEnrolled")
                and not bool(op.get("confirmSymphonyDispatch"))
            ):
                proj_name = projects_by_id[target_project_id]["name"]
                raise ValueError(
                    f"Project '{proj_name}' is enrolled in Symphony: moving to 'Todo' dispatches an autonomous worker. "
                    "Confirm with the user and pass confirmSymphonyDispatch: true if intended."
                )
            input_fields["stateId"] = state_obj["id"]

        if op.get("priority") is not None:
            prio = int(op["priority"])
            if not (0 <= prio <= 4):
                raise ValueError("priority must be an integer 0..4")
            input_fields["priority"] = prio

        if op.get("estimate") is not None:
            input_fields["estimate"] = int(op["estimate"])

        if op.get("dueDate") is not None:
            due = str(op["dueDate"]).strip()
            input_fields["dueDate"] = due if due else None

        if op.get("labels") is not None:
            label_list = op["labels"]
            if not isinstance(label_list, list):
                raise ValueError("labels must be an array of label names or IDs")
            input_fields["labelIds"] = [_resolve_label(team, str(lb))["id"] for lb in label_list]

        if op.get("parentId") is not None:
            parent_ref = str(op["parentId"]).strip()
            input_fields["parentId"] = self._resolve_issue_uuid(parent_ref) if parent_ref else None

        if action == "create":
            data = self.query(
                """
                mutation($input: IssueCreateInput!) {
                  issueCreate(input: $input) {
                    success
                    issue { id identifier title url state { name } project { name } }
                  }
                }
                """,
                {"input": input_fields},
            )
            payload = data.get("issueCreate") or {}
            if not payload.get("success") or not payload.get("issue"):
                raise LinearAPIError("issueCreate returned success=false")
            issue = payload["issue"]
        else:
            assert existing_issue is not None
            issue_uuid = existing_issue["id"]
            if input_fields:
                data = self.query(
                    """
                    mutation($id: String!, $input: IssueUpdateInput!) {
                      issueUpdate(id: $id, input: $input) {
                        success
                        issue { id identifier title url state { name } project { name } }
                      }
                    }
                    """,
                    {"id": issue_uuid, "input": input_fields},
                )
                payload = data.get("issueUpdate") or {}
                if not payload.get("success") or not payload.get("issue"):
                    raise LinearAPIError("issueUpdate returned success=false")
                issue = payload["issue"]
            else:
                issue = {
                    "id": existing_issue["id"],
                    "identifier": existing_issue["identifier"],
                    "title": existing_issue["title"],
                    "url": existing_issue.get("url"),
                    "state": existing_issue.get("state"),
                    "project": existing_issue.get("project"),
                }

        attachments = self._create_attachments(issue["id"], op.get("links") or [])
        relations = self._create_relations(
            issue["id"],
            blocked_by=op.get("blockedBy"),
            blocks=op.get("blocks"),
        )
        comment_res = None
        if op.get("comment"):
            comment_res = self.add_comment(issue["id"], str(op["comment"]))

        return {
            "ok": True,
            "action": action,
            "issue": issue,
            "attachmentsCreated": len(attachments),
            "relationsCreated": len(relations),
            "commentCreated": comment_res is not None,
        }


def _resolve_team(teams: list[dict[str, Any]], team_ref: Any) -> dict[str, Any]:
    if not teams:
        raise LinearAPIError("No Linear teams found")
    if not team_ref:
        if len(teams) == 1:
            return teams[0]
        raise ValueError("Multiple teams exist; specify 'team'")
    target = str(team_ref).strip().lower()
    for team in teams:
        if target in (team["id"].lower(), team["key"].lower(), team["name"].lower()):
            return team
    raise ValueError(f"Unknown Linear team: {team_ref!r}")


def _resolve_project(projects: list[dict[str, Any]], project_ref: str) -> dict[str, Any]:
    target = project_ref.strip().lower()
    for project in projects:
        if target in (project["id"].lower(), project["name"].lower()):
            return project
    raise ValueError(f"Unknown Linear project: {project_ref!r}")


def _resolve_state(team: dict[str, Any], state_ref: str) -> dict[str, Any]:
    target = state_ref.strip().lower()
    for state in (team.get("states") or {}).get("nodes") or []:
        if target in (state["id"].lower(), state["name"].lower()):
            return state
    raise ValueError(f"Unknown workflow state {state_ref!r} for team {team['name']!r}")


def _resolve_label(team: dict[str, Any], label_ref: str) -> dict[str, Any]:
    target = label_ref.strip().lower()
    for label in (team.get("labels") or {}).get("nodes") or []:
        if target in (label["id"].lower(), label["name"].lower()):
            return label
    raise ValueError(f"Unknown label {label_ref!r} for team {team['name']!r}")
