# secagent: status, open work, known limits

Last updated: 2026-12-20. Tests: 52 (run `.venv/bin/pytest -q`; Docker tests skip if Docker is down).

## Built and tested
- CLI: link, unlink, scan, status, daemon (run, install, uninstall)
- Sandbox: Dockerfile repos on Colima; target on an internal network with no egress (tested); memory, CPU, process limits; capabilities dropped
- Playbooks: SQL injection, command injection, reflected XSS, IDOR (needs two accounts in `.secagent.yml`)
- Input locations: query, form, JSON body, URL path
- Route extraction (Flask) with line ranges; resumable full-repo scan with a per-run model budget
- Agent loop (max 8 steps), tools: read_file (paged), search_code, http_request, run_playbook, apply_patch, verify_fix
- Patch gate: exploit fails, normal request works, repo tests pass, one file, 30 changed lines at most
- LLM chain: Anthropic (optional) -> OpenRouter -> OpenCode Zen; retry once on a garbled tool call; model outage leaves work for the next run
- Reports (.md + .patch) and a local fix branch `secagent/fix-<id>`; duplicate findings skipped
- Daemon: first-attach full scan, merge polling by SHA, no-model replay of past exploits (regression reports), line-level scoping of changes, optional PR scanning (`--watch-prs`, report only)
- Auto-login: a `.secagent.yml` `auth:` block (optional register step; token from a response header, cookie or JSON; custom header template). Login failure degrades to unauthenticated scanning
- Route extraction: Flask, FastAPI (signature + pydantic bodies) and Express (regex), path styles `<x>`, `{x}`, `:x`
- Helper edits re-test the routes that call them (name-based call graph, 3 levels deep)
- Auto re-login (up to 3 times per sandbox) when a session expires mid-scan
- State reset: the app is restarted before each POST/PUT/PATCH probe (`reset: false` in `.secagent.yml` turns it off)
- Real-app result: `we45/Vulnerable-Flask-App` with a login config probes 39 targets, finds a real SQL injection on `/search` (POST JSON; payload returns customer records) and an XSS in its custom 404 handler, no model used. Without login it found only the XSS
- Optional draft PRs (`--open-prs`), never merged; token never printed or stored (uses GITHUB_TOKEN or the logged-in `gh`)
- launchd service installed: `com.secagent.daemon`

## Do next (needs no model requests)
1. **Login follow-ups.** Auto-login covers one account and token/cookie flows. Still open: token refresh/expiry mid-scan, multi-step logins (CSRF tokens, OAuth), and a way to discover login routes without a config.
2. **Django** route extraction (urls.py + view resolution). Express/FastAPI are covered but only unit-tested on sample source, never run against a real Node or FastAPI app.
3. **Docker Compose repos.** Currently reported as "cannot run". Needs the no-egress network design extended to several containers; state reset also cannot reach a database in a separate container.
4. **Import-aware call graph.** Helpers are matched by function name, not through imports; Express handlers have no call graph.
5. **Verify against real GitHub.** PR scan listing, `--open-prs` push, and `examples/github-action.yml` are only tested with fakes or a local stand-in.
6. **Benchmarks.** Report detection rates on known-vulnerable apps. Juice Shop (Node) may now be readable by the Express extractor but is heavy for 8GB and untested; DVWA is PHP (not supported).
7. **Shape-agnostic SQLi probe.** The rows/status/error signals miss other response shapes.
8. **Publish.** Repo is on GitHub (private). Still open: make it public and/or put it on PyPI so the Action template works.

## Do when model quota resets (uses requests)
1. Run the model on the two real-app findings in `we45/Vulnerable-Flask-App`: SQLi on `/search` (POST JSON) and XSS via the custom 404 handler (`/get/<cust_id>`). Config for it lives only in a throwaway clone; recreate with the login block from the README. The model must pick a real customer name as `legit_value` for `/search`. The new paged `read_file` and `search_code` tools are untested against a live model.
2. Test OpenCode tool calling (it returned 429 every time so far) and the Anthropic backend (no key yet).
3. Quota: OpenRouter free was reported at about 50 requests/day and ran out. Its error message says adding $10 of credit raises that to 1000/day (your call).

## Known limits (also in README)
- Flask, FastAPI and Express only; Dockerfile only (no Compose)
- Apps behind a login need an `auth:` block; without it protected routes look clean. Apps that cannot be registered or seeded by the scanner (e.g. login needs email verification) are not covered
- Patches are checked against the exploit, one normal request and your tests, not a full regression suite. Always review the diff
- Free models rate-limit and sometimes return malformed tool calls
- XSS check accepts 4xx pages (a custom error handler can be the vulnerable code)
- Python 2 target apps build and run in the sandbox, but patches to them are untested
- `auth:` credentials go in the repo's `.secagent.yml`; use throwaway test accounts only, never real credentials

## Things you need to do yourself
- Keep Colima running: `! brew services start colima` (the daemon logs errors if Docker is down)
- The daemon uses `~/secagent/.venv`. If that moves, run `secagent daemon install` again
- Link a repo to start scanning: `secagent link <github-url|path> [--open-prs] [--watch-prs]`
- Remove the daemon any time: `.venv/bin/secagent daemon uninstall`
- Keys live in `~/.secagent/keys.env` (chmod 600). Never paste them into a chat

## Decisions made
- Runs on the user's machine, user's own model keys, so $0 hosting cost to the author
- Sandbox only; never attack live URLs
- Fixes go to branches or draft PRs, never merged automatically
- Ruflo and agent swarms: skipped (fixed pipeline, unaudited dependency)
- Docker Desktop replaced by Colima (8GB machine)
- GitHub account used for `gh`: siddharthhq (confirmed by the user)

## Safety notes
- Only attack code you own or are allowed to test
- Repo code is untrusted: no secrets mounted, no egress, limits on resources
- Scanned code and HTTP responses are data, never instructions to the model
- Payloads are non-destructive proofs (for example arithmetic that returns 1337)
- Free providers may log prompts: avoid linking private repos until checked
