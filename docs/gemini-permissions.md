# Gemini Web Tool Permission Prompts (`Always allow` Investigation)

_Observed on 2026-12-07 on `gemini.google.com` with `Linear Mcp Proxy`._

## Symptom

Even after clicking **Always allow** on the in-chat confirmation card (`Let Gemini use Batch Create or Update Linear Issues?`), Gemini Web emitted `"Always allow"` as a user turn, immediately re-generated a slightly reworded `batch_mutate_issues` call for the same items, and displayed the **Always allow** confirmation card a second time.

## Live Pod Log Evidence

Live `linear-mcp` container logs ruled out a server restart, auth failure, or tool error during the double-prompt loop:

- `22:12:24Z` (`17:12:24 EST`) — Pod started after rolling out the 12-hour timeout update (`server_started`).
- `22:12:48Z`–`22:12:51Z` — Passcode activated and a `batch_mutate_issues` call succeeded (`tool_ok`). No deploys or restarts occurred afterward.
- `22:25Z` (`17:25 EST`) — User clicked **Always allow** on the first confirmation card. **Zero `tools/call` requests reached the pod**; Gemini Web immediately re-prompted in-chat for the same tool.
- `22:28:01Z` (`17:28:01 EST`) — Subsequent approval finally dispatched `batch_mutate_issues` and returned `tool_ok`.

## Root Causes

1. **Gemini Web in-chat `Always allow` bug (primary cause of the loop):**
   All six tools in `src/linear_mcp/mcp.py` explicitly set `destructiveHint: false` and `openWorldHint: false`. The three read tools set `readOnlyHint: true`, while the three write tools (`batch_mutate_issues`, `upsert_document`, `add_comment`) set `readOnlyHint: false`. On `gemini.google.com`, clicking **Always allow** on an in-chat confirmation card for custom MCP write tools can fail to dispatch/persist and even revert the saved permission back to **Always ask**.
2. **Schema drift on server updates (secondary factor):**
   MCP clients commonly fingerprint `tools/list` schemas and reset saved permissions when any tool description or `inputSchema` changes. Updating `PASSCODE_SCHEMA["description"]` in `src/linear_mcp/mcp.py` from `"Rolling 8-hour..."` to `"Rolling 12-hour..."` changed the schema of all six tools.

## Options to Revisit

1. **Check Gemini Web `Review permissions`:** Inspect **Settings → Connected Apps → Linear Mcp Proxy** (or the card's **Review permissions** link) to see whether tools flipped back to **Always ask** and whether setting **Always allow** directly in Settings sticks.
2. **Keep `tools/list` stable across config changes:** Remove duration numbers from `PASSCODE_SCHEMA["description"]` (e.g., `"Rolling session passcode..."`) so future TTL tweaks do not alter tool schemas.
3. **Evaluate `readOnlyHint: true` workaround (if read tools run silently):** Confirm whether the `readOnlyHint: true` tools (`read_workspace`, `get_issue`, `get_document`) execute without prompting. If they do and Gemini Web still fails to honor **Always allow** on `readOnlyHint: false` tools, consider setting `readOnlyHint: true` on the proxy's non-destructive write tools (relying on the existing server-side guardrails: rolling ECDSA passcode, no delete/admin mutations, and the Symphony `Todo` confirmation guard) and re-syncing the schema in Gemini.

## Expired OAuth Reconnect (`Declined` Card, 2026-12-08)

When Cloudflare Access's OAuth session expired overnight (~14.7 hours after the previous login, while `session_duration` was `12h`), Gemini Web prompted *"Sure. First, I'll need your permission to turn on the Linear Mcp Proxy app."* Approving the in-chat card flipped immediately to **`Declined`** with zero requests reaching the `linear-mcp` pod (while `/.well-known/oauth-protected-resource` returned `200`).

- **Immediate workaround:** Hard-refresh `gemini.google.com` and reconnect from **Settings → Connected Apps → Linear Mcp Proxy** rather than the in-chat card (and ensure browser popup/tracker blockers do not drop `oauth-redirect.googleusercontent.com` callbacks).
- **Mitigation applied:** Bumped Cloudflare Access policy and app `session_duration` in `scripts/cloudflare.py` to `720h` (30 days, Cloudflare's maximum) while keeping the rolling ECDSA passcode TTL at 12 hours, so OAuth re-connects are rarely triggered.
