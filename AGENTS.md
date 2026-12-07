# AGENTS.md

A hardened, single-dependency Streamable HTTP MCP proxy for Linear hosted on Guaranine K3s behind Cloudflare Tunnel and Cloudflare Access.

## Rules

- **Keep this repo KISS as fuck: stupid easy to use and boring to maintain. Complexity alone is enough to veto an idea.**
  - **Push back before coding:** If a requested feature introduces disproportionate architectural complexity or state, flag it and propose the simplest viable alternative before writing code.
  - **No legacy support:** Replace old behavior cleanly—never keep fallback paths, shims, or backwards-compatibility layers. If compatibility is actually needed, ask me first.
  - **Prefer stdlib and existing dependencies:** Do not introduce a new package for something solvable in under 50 lines of straightforward code.
  - **Flat and explicit over clever:** Use plain functions, direct control flow, and concrete types. Do not create wrappers, factories, or interfaces that only have one implementation.
  - **No speculative extensibility:** Do not add config flags, plugin hooks, or abstraction layers for hypothetical future use cases.
- **Fail fast—never ship time-wasting hangs, silent stalls, or unbounded waits.**
  - **Bound every external call and test:** Always set explicit timeouts on subprocesses, HTTP/network calls, locks, and test runners so broken code fails in seconds instead of hanging silently.
  - **Clean up background timers and loops:** In tests, stubs, and app code, stop or mock polling loops, intervals, child processes, and servers so nothing keeps a process alive past completion.
  - **Surface stalls early:** Never wait indefinitely on a background command or job without a timeout or progress check; if something takes far longer than expected, inspect and kill it rather than letting it burn time.
- **Public repo secrets boundary:** Never commit API keys, tunnel tokens, private keys, personal email addresses, obfuscated hostnames/paths, or operator state. Keep all private material in `~/.local/state/linear-mcp` (mode `0700`/`0600`).
- **Preserve defense-in-depth:** Never add auth-bypass environment variables, never put the ECDSA passcode private key on the server, never expose Linear delete/admin mutations, and keep container manifests compliant with Guaranine's `restricted` PodSecurity policy.
- **Verify before pushing:** Run `bash -n linear-mcp`, `py_compile`, and `pytest -v` before committing or pushing changes.
- **Always deploy live after major changes:** After runtime, security, timeout, or Cloudflare changes, don't stop at local edits—commit and push to `main`, wait for CI to publish the new image digest, roll out live (re-run `./linear-mcp cloudflare-setup` preserving active WAF/ASN flags when Cloudflare config changed, deploy the pinned digest via `./linear-mcp deploy`, and verify with `./linear-mcp status`), and refresh local minter output when needed.

## Documentation (read/write)

- **Read first:** For how this repo works, start at `docs/README.md`, then
  open only the topic files you need. Do not re-derive behavior from
  filenames alone when a doc covers it.
- **Before non-trivial changes:** Check the relevant doc so you match
  existing patterns.
- **After behavior changes:** Update the **one** topic file under `docs/`
  that owns that fact. Do not copy the same detail into AGENTS.md,
  README.md, or multiple docs.
- **Regenerate vs patch:** `docs/README.md` records the commit it was
  generated from; `git diff <sha>..HEAD --stat` shows what changed since.
  Prefer the `generate_docs` skill when docs are broadly stale or many
  topics shifted; for small, targeted edits, patch the single topic file
  (and `docs/README.md` if you add/remove a topic).
- `CLAUDE.md` is a symlink to this file.

Do not put implementation detail in this file — it lives under `docs/`.
