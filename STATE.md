# STATE.md: where the project stands

Last updated: 2026-12-20 (evening). Update this file whenever you finish or start something.
Tests: 50 passing (`.venv/bin/pytest -q`, about 2.5 min with Docker).

## Environment
- Machine: 8GB Apple Silicon Mac. Docker via Colima (2 CPU, 3GB). Colima does NOT auto-start after a reboot
  (user can run `brew services start colima`). If Docker is down the daemon logs "cannot run" errors.
- Daemon: launchd `com.secagent.daemon` is installed and running (installed by the user's permission). It uses
  `~/secagent/.venv/bin/python`; if the venv moves, re-run `secagent daemon install`. **No repos are linked, so it is idle.**
- GitHub: `gh` is logged in as `siddharthhq` (confirmed by the user) with `repo` scope. `--open-prs` and `--watch-prs`
  use it (or `GITHUB_TOKEN`); neither has been run against real GitHub yet.
- Keys: `~/.secagent/keys.env` has OpenRouter and OpenCode keys set. No Anthropic key. Never print them.
- `~/secagent` is a git repo with no commits (created as a side effect; harmless).

## Done and tested
CLI, sandbox (internal network, no egress, limits, reset between risky probes), 4 playbooks, request delivery via
query/form/JSON/path, route extraction (Flask, FastAPI, Express), call-graph helper mapping, resumable full scan,
agent loop + tools, patch gate, reports and fix branches with dedupe, daemon (first-attach scan, merge polling by
SHA, no-model regression replay, PR scanning report-only), draft-PR step, auto-login with auto re-login,
launchd service, README, TODO.

## Verified for real (2026-12-20)
- Test repo `siddharthhq/secagent-testbed` (private, owned by the user, holds only the deliberately vulnerable fixture app).
  `secagent link <url> --open-prs --watch-prs` + `secagent scan` with OpenRouter: cloned a private repo, probed 31 targets,
  model fixed and gate-verified XSS (/greet), IDOR (/note), command injection (/ping), SQLi (/api/search);
  each opened a **draft PR from a `secagent/fix-*` branch** (PRs 1-4, nothing merged).
- PR watching against real GitHub: the daemon listed the 4 open PRs, scanned each once (report-only), skipped them on rerun.
- Express/FastAPI extractors run on real apps (`cr0hn/vulnerable-node`: 50 routes, `tiangolo/full-stack-fastapi-template`: 23);
  that exposed two FastAPI bugs (Annotated Depends, models imported from other files), now fixed with a test.
- Earlier: real app `we45/Vulnerable-Flask-App` with an `auth:` block: probes found a SQLi on `/search` and an XSS in its 404 handler (no model fix yet).

## Open (needs model quota)
- Testbed items still pending: SQLi on `/user`, `/product/<name>`, `/api/orders` (the last once failed the gate with "legitimate request broke";
  tools now reject a `legit_value` that fails on the unpatched app, untested live). OpenRouter free quota ran out; OpenCode free API returns 429
  (its free allowance is tied to the OpenCode app). Add an Anthropic key to `~/.secagent/keys.env` (`ANTHROPIC_API_KEY=...`) or OpenRouter credit, then
  `SECAGENT_HOME=<throwaway> secagent scan testbed` (testbed state lives in a throwaway home; relink if gone).
- Run the model on the two `we45/Vulnerable-Flask-App` findings (recreate steps in TODO.md).
- Test the Anthropic and OpenCode backends live.

## Still unverified
- Express/FastAPI apps actually booting in the sandbox and being attacked (extraction only so far)
- The GitHub Action template (`examples/github-action.yml`)
- The launchd daemon doing real work (no repo linked in the real `~/.secagent`)

## Decisions already made (do not re-litigate)
- Zero hosting cost: runs on the user's machine with the user's keys; sandbox only, never live URLs.
- Provider order Anthropic (optional) -> OpenRouter -> OpenCode Zen.
- Fixes land on branches or draft PRs, never merged automatically.
- Skipped Ruflo / agent swarms (fixed pipeline, unaudited dependency). Colima instead of Docker Desktop.
- Detection is deterministic; the model only confirms and patches.
- PR findings are report-only (no pushes, no comments) because fork PRs are untrusted.

## Do not
- Do not paste or request keys. Do not run live model calls without asking. Do not push, open PRs or link real repos
  without explicit approval. Do not re-do things listed under "Done". Do not claim the Express/FastAPI readers,
  GitHub PR path or Action template are proven.
