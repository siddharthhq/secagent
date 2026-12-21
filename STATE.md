# STATE.md: where the project stands

Last updated: 2026-12-20 (evening). Update this file whenever you finish or start something.
Tests: 85 passing (`.venv/bin/pytest -q`, about 2.5 min with Docker).

## Environment
- Machine: 8GB Apple Silicon Mac. Docker via Colima (2 CPU, 3GB). Colima does NOT auto-start after a reboot
  (user can run `brew services start colima`). If Docker is down the daemon logs "cannot run" errors.
- Daemon: launchd `com.secagent.daemon` is installed and running (installed by the user's permission). It uses
  `~/secagent/.venv/bin/python`; if the venv moves, re-run `secagent daemon install`. **No repos are linked, so it is idle.**
- GitHub: `gh` is logged in as `siddharthhq` (confirmed by the user) with `repo` scope. `--open-prs` and `--watch-prs`
  use it (or `GITHUB_TOKEN`); neither has been run against real GitHub yet.
- Keys: `~/.secagent/keys.env` has OpenRouter, OpenCode and Gemini keys set. No Anthropic key. Never print them.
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

## Testbed result (complete)
All 31 targets on `siddharthhq/secagent-testbed` done: 7 findings (XSS, IDOR, cmdi, 4x SQLi) fixed and gate-verified, 7 draft PRs
(#1-#7), none merged. Models used: OpenRouter free (PRs 1-4), Gemini (PRs 5-7). Provider chain is now
Anthropic -> gemini (`gemini-flash-latest`) -> gemini-lite (`gemini-flash-lite-latest`) -> groq -> openrouter -> opencode.
Gemini flash 503s under load, so the lite model is its fallback. Gemini 3 tool calls carry a `thought_signature` that must be echoed
back (`extra_content`); handled in `llm._to_openai`. Model names come from the live `/models` list on 2026-12-20; they may change.
Testbed state lives in a throwaway `SECAGENT_HOME` in the scratchpad; relink to rescan.

## Test on a repo with no Dockerfile (2026-12-20, `AntonyNRM/vulnerable-flask-app`, 27 targets, local report only)
A plain Flask repo with `requirements.txt` now gets a generated throwaway Dockerfile (`detect._flask_module`, Flask apps whose
entry file is app/wsgi/main/server/run/application.py). Findings from this run, all fixed with tests:
- `/query` SQLi was missed because it returns `{"result": [...]}`; the row counter now counts lists wrapped in objects.
- The model's patch failed the gate (233 changed lines) because the file used CRLF and `apply_patch` rewrote every line; it now keeps line endings.
- A sandbox failure (`SandboxError`) crashed `scan` with a traceback; it now prints `cannot run: <reason>`.
Result: `/query` SQLi fixed and verified (2-line patch, local branch only). **Missed at first**: `/login` SQLi (401 either way; still missed) and `/ping` command injection (blind `os.system`). Time-based probes
(`base.slower`, `sleep 3` payloads, cmdi + MySQL/Postgres SQLi; SQLite has no sleep) now find the `/ping` one; the model fixed it, **but the patch
removed the real `ping` call and returns a fake message**: the gate passes it (attack gone, route still answers) yet the feature is disabled.
Known weakness: the gate cannot tell a safe fix from a removed feature. Humans must review every PR.
Also tried and unsupported: `manuelz120/extremely-vulnerable-flask-app` (nginx+uwsgi, compose, DB seeding) and the user's own repos (no Docker, not web apps).

## Productionisation pass (2026-12-21)
Done: MIT license, pyproject metadata (wheel builds and installs in a clean venv, smoke-run link+scan with no keys), `secagent doctor`,
`--version`, `--max-fixes`, per-repo scan lock, clean errors for git/docker failures, gate warns when a patch deletes the sink (low confidence),
CI workflow, SECURITY/CONTRIBUTING/CHANGELOG, README rewritten for users. Security fixes found by reviewing own code: `link --name ../x` could
delete an arbitrary folder, a source starting with `-` was parsed as a git option, `http_request` and route paths like `@evil.com/x` could send
requests off the sandbox (SSRF). All fixed with tests.
Not done: PyPI upload (needs the owner's PyPI account), making the repo public, a tagged release.

## 0.2 plan, Milestone 1 (done 2026-12-21)
`secagent probe` (model-free, stateless), `secagent report` (HTML + SARIF, `secagent/export.py`), composite GitHub Action (`action.yml`, verified for real
on testbed PR #8: comment posted, no key needed), benchmark (`benchmarks/run.py`, 11/12 known, 0 false positives; pinned commits). NOTE: the earlier
"videvelopers/Vulnerable-Flask-App" runs were really `AntonyNRM/vulnerable-flask-app` (names differ only in case, folders collided on macOS); corrected.
Skipped: animated demo (no recorder here; README has real captured output instead).
Next per plan: Milestone 2 (static layer: OSV deps, secrets, Dockerfile rules; more playbooks; Django/Compose/live Express+FastAPI), then Milestone 3.

## 0.2 plan, Milestone 2 progress (2026-12-21)
Done: static layer (`secagent/static/`: secrets with masked output, Dockerfile rules, OSV dependency advisories grouped per package; no sandbox or model;
works on non-web repos; `secagent probe --static-only`), two more playbooks (`pathtrav`, `redirect`; proven and fixed on the fixture).
Verified on real data: OSV against we45's requirements gave 15 grouped findings (was 163 before grouping). Privacy guard (Milestone 3 #10) done early: private GitHub repos -> Anthropic only unless `allow_providers`; verified against real GitHub. Live attack on Express and FastAPI fixtures done (`tests/test_live_frameworks.py`); benchmark now 20/21, 0 FP (a shell-error-as-SQL-error false positive was found and fixed). Not done yet: SSRF, JWT bypass, stored XSS,
Django extractor, Docker Compose, live Express/FastAPI attack, dependency-bump fix PRs.

## Open
- `we45/Vulnerable-Flask-App` model run (2026-12-20, Gemini chain, third-party code, scan finished 39/39): SQLi on `/search` **fixed and gate-verified** (local report + fix branch only, nothing pushed upstream). The 404-handler XSS stayed `unfixed` with no gate reason recorded (likely the loop ended before a verified patch); next step is to read that run's transcript. Slow: the Python 2.7 image rebuilds on every verify.
- Blind SQLi on SQLite and boolean-based blind SQLi are not detected (no sleep function; `/login` of the test app is such a case).
- 404-handler XSS in `we45/Vulnerable-Flask-App` still unfixed. Transcripts of failed items are saved to `reports/<repo>/failed-*.txt`. Last run: the Gemini flash daily quota was gone, so weak `gemini-lite` used all 8 steps reading code. Retry with a stronger model (Anthropic key or quota reset).
- Anthropic and OpenCode backends not tested live (no Anthropic key yet; OpenCode free API returns 429).
- The model once answered `no_vuln` on a flagged path-param SQLi (`/product/<name>`) when providers were failing; it was fixed on retry.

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
