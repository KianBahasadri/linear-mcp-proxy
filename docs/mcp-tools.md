# MCP Tools and Linear Mapping

`src/linear_mcp/mcp.py` exposes seven tools backed by explicit GraphQL operations in `src/linear_mcp/linear_api.py`. Every tool sets `destructiveHint: false` and `openWorldHint: false`, and requires `passcode`. Delete and workspace-admin mutations are intentionally omitted.

## Tool Summary

| Tool | `readOnlyHint` | `idempotentHint` | Purpose |
| --- | --- | --- | --- |
| `read_workspace` | `true` | `true` | Returns teams (states + labels), active projects (with `symphonyEnrolled` flag), and optionally filtered issues (including `attachments` and non-duplicate `descriptionUrls` extracted from each issue's description for client tool-output URL provenance) in one round-trip. |
| `get_issue` | `true` | `true` | Full issue details by UUID or identifier (`KIAN-123`): description, metadata, parent/children, relations, attachments, and comments. |
| `get_document` | `true` | `true` | Fetches one document by ID/slug, or lists documents filtered by `project`/`query` when `id` is omitted. |
| `batch_mutate_issues` | `false` | `false` | Runs up to `MAX_BATCH_OPS` (default 25) `create`/`update` operations in one call, resolving team/project/state/label names, creating attachments (`links`), comments, and `blockedBy`/`blocks` relations. Individual operation failures are reported inline without aborting the batch. |
| `upsert_document` | `false` | `false` | Creates a document or updates an existing one via full `content`, `appendContent`, or targeted `replacements: [{old, new}]` patches. |
| `add_comment` | `false` | `false` | Adds a Markdown comment to an issue (resolving identifiers like `KIAN-123` to UUIDs). |
| `upsert_project` | `false` | `false` | Creates a new Linear project (defaulting to the single team when omitted) or updates an existing project by UUID/name (`name`, short `description` <= 255 chars, Markdown `content`, `status`, `priority`, `startDate`, `targetDate`, `icon`, `color`). Non-destructive (no delete/archive). |

## Server-Side Link Assembly (`src/linear_mcp/links.py`)

To avoid Gemini's client-side URL reachability blocks on login-gated sites (`PERMISSION_DENIED: website is inaccessible`), clients pass structured link fields or inline tokens and the proxy assembles `https://` links server-side before calling Linear's GraphQL API.

- **Inline Markdown tokens** (expanded in issue `description`, `appendDescription`, `comment`, document `content`/`appendContent`/`replacements`, and project `description`/`content`):
  - `[[Label|host|/path]]` → `[Label](https://host/path)`
  - `[[Label|shortcode:target]]` → `[Label](https://...)`
- **Structured attachment links** (on `batch_mutate_issues` `links` array → Linear `attachmentCreate`):
  - `{"title": "...", "host": "onq.queensu.ca", "path": "/d2l/home/1173640", "subtitle": "..."}`
  - `{"title": "...", "shortcode": "onq:1173640"}`
- **Built-in shortcodes:**
  - `onq:<id>` → `https://onq.queensu.ca/d2l/home/<id>`
  - `onq-content:<path>` → `https://onq.queensu.ca/d2l/le/content/<path>`
  - `onq-dropbox:<ou>` → `https://onq.queensu.ca/d2l/lms/dropbox/user/folders_list.d2l?ou=<ou>`
  - `ventus:<path>` → `https://ventus.queensu.ca/<path>`
  - `zoom:<id>` → `https://queensu.zoom.us/j/<id>`
- **Sanitization (zero SSRF):** Forces `https://`, validates DNS labels, rejects IP literals, `localhost`, `.local`/`.internal`/`.lan`/`.home`/`.arpa`/`.invalid`, `@` credentials, `..` path traversal, whitespace/control chars, and Markdown breakout characters (`]`, `)`, `<`, `>`). If `ALLOWED_LINK_HOSTS` is non-empty, only listed hostnames are accepted. The server never fetches or resolves URLs.

## Symphony `Todo` Confirmation Guard

When `GUARD_SYMPHONY_TODO=true` (default), `LinearClient` checks whether a project's `externalLinks` or `description` contains a `github.com/<owner>/<repo>` URL (`symphonyEnrolled`).

- Moving an issue in a **non-enrolled** project (such as coursework) to `Todo` succeeds with no extra flag.
- Creating or moving an issue in a **Symphony-enrolled** project to `Todo` is rejected unless the operation explicitly sets `confirmSymphonyDispatch: true`, preventing accidental autonomous worker dispatch from an unconfirmed chat turn.
