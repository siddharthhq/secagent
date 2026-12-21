# STATE.md: where the project stands

Last updated: 2026-12-21. Update this file whenever you finish or start something. Backlog is in `TODO.md`, rules in `AGENTS.md`.
Release: **0.2.0**, public at github.com/siddharthhq/secagent (MIT), CI green (Ubuntu, Python 3.10 and 3.12, includes Docker tests).
Tests: 89 (`.venv/bin/pytest -q`, about 7 min with Docker; non-Docker tests take seconds). Benchmark: 20/21 known vulns, 0 false positives.

## What it is
Link a repo (or just `probe` a folder/URL) -> read routes -> attack the app in a no-egress Docker sandbox -> a model writes a minimal fix ->
replay the attack to verify -> report + local fix branch or draft PR. Plus a static layer (secrets, Dockerfile rules, OSV dependencies) that needs no
sandbox or model. Local, bring-your-own-key, zero hosting cost. Detection is deterministic; the model only confirms and patches.

## Done (all tested; most also verified on real apps or real GitHub)
- **Core**: CLI (`link unlink scan status daemon probe report doctor`, `--version`, `--max-fixes`), SQLite state, per-repo scan lock, clean errors.
- **Sandbox**: internal Docker network + socat proxy (no egress, tested), resource limits, cap-drop, app restart before POST/PUT/PATCH probes, auto Dockerfile for plain Flask apps.
- **Attacks (7 + blind)**: SQLi, command injection, reflected XSS, IDOR, path traversal, open redirect, JWT auth bypass (`alg: none` forgery of the real bearer token from `auth:`, one probe per route regardless of params); SQLi/cmdi also found blind by timing (`sleep 3`; SQLi timing needs MySQL/Postgres, not SQLite).
- **Static layer** (`secagent/static/`): masked secrets, Dockerfile misconfig rules, OSV advisories grouped per package. `probe --static-only`; works on non-web repos.
- **Routes**: Flask, FastAPI (signature + pydantic, models across files, `Annotated[..., Depends()]`), Express (regex); inputs in query/form/JSON/path; handler line ranges and a name-based helper call graph.
- **Auth for protected routes**: `.secagent.yml` `auth:` block (register optional; token from header/cookie/JSON), auto re-login on 401.
- **Agent**: bounded loop (8 steps), tools (paged read_file, search_code, http_request with host-escape guard, run_playbook, apply_patch keeps CRLF, verify_fix). Gate: exploit fails, legit request works, repo tests pass, one file, 30 lines max; warns (low confidence) when a patch deletes the sink call.
- **Providers**: Anthropic -> Gemini (flash) -> Gemini lite -> Groq -> OpenRouter -> OpenCode, fall-through on 429/5xx/malformed output; Gemini 3 `thought_signature` echoed back.
- **Privacy guard**: private GitHub repos go to Anthropic only unless `allow_providers` in `.secagent.yml`.
- **Daemon**: first-attach full scan, merge polling by SHA, line-scoped incremental scans, model-free regression replay, PR watching (report-only), launchd service (installed, idle).
- **Outputs**: `.md` + `.patch` reports, local `secagent/fix-*` branch, opt-in draft PRs (never merges), HTML + SARIF export, failed-attempt transcripts in `reports/<repo>/failed-*.txt`.
- **Delivery**: composite GitHub Action (`action.yml`, no key needed: PR comment + SARIF + HTML artifact), benchmark (`benchmarks/`), README/SECURITY/CONTRIBUTING/CHANGELOG, CI, wheel + GitHub release.
- Security fixes from reviewing own code: `link --name ../x` deleted arbitrary folders, git option injection via source, SSRF via `@host` paths. All fixed with tests.

## Verified for real
- `siddharthhq/secagent-testbed` (private, owner's, deliberately vulnerable app): 7 fixes verified, 7 draft PRs (#1-#7), none merged. PR #8 is a regular PR that tried the Action (comment posted, 7 findings).
- we45/Vulnerable-Flask-App: SQLi `/search` fixed and verified; 404-handler XSS **still unfixed** (weak `gemini-lite` ran out of steps when flash quota was gone).
- AntonyNRM/vulnerable-flask-app @7a12a015: `/query` SQLi fixed; `/ping` blind cmdi found and "fixed", but the patch **removed the real ping call** (gate passed it, flagged low confidence now); `/login` SQLi **missed** (answers 401 either way).
- OSV against real requirements files; private/public detection against real GitHub; PR watching on real GitHub.

## Not verified / known weak spots
- JWT playbook (`secagent/playbooks/jwt.py`) is verified only against its own fixture (`tests/fixtures/jwtapp`, Docker tests), not a real app: alg=none forgery is the classic attack but no real vulnerable JWT app has been tried yet.
- Anthropic and OpenCode backends never run live (no Anthropic key; OpenCode free API returns 429, its free allowance is tied to the app).
- Gate cannot tell a safe fix from a disabled feature; humans must review every PR.
- Flask-only auto Dockerfile; no Django/Compose; Express handlers have no call graph; free tiers are tiny (OpenRouter about 50/day, Gemini flash daily cap hit).
- The launchd daemon has never done real work (nothing linked in the real `~/.secagent`).
- One flake seen once in `tests/test_probe_export.py::test_probe_finds_the_planted_bugs...` (cause unknown, passed 4 times since): suspect Colima slowness.
- Benchmark is small and partly self-authored; the we45 list is only the two hand-verified findings.

## Environment (this Mac, 8GB Apple Silicon)
- Docker via Colima (`colima start --cpu 2 --memory 3`; does not auto-start after reboot). Python venv `~/secagent/.venv` (3.15). `docker pull` is broken (credential helper), `docker build` works.
- Keys in `~/.secagent/keys.env` (chmod 600): OpenRouter, OpenCode, Gemini. Never print them. User said they may add an Anthropic key.
- `gh` is logged in as `siddharthhq` (user confirmed). Repo commits are authored with the GitHub noreply address (set in this repo's local git config). The private testbed repo still has commits under the user's Gmail: rewrite before ever making it public.
- Throwaway scan homes (`SECAGENT_HOME=...`) lived in the Claude scratchpad and may be gone; recreate rather than rely on them.
- Not done and needs the owner: PyPI upload (their account), closing/cleaning the 8 open PRs on the testbed.

## Decisions already made (do not re-litigate)
Zero hosting cost, local-only, bring-your-own keys; sandbox only, never live URLs; fixes on branches/draft PRs, never merged; deterministic detection, model only for confirm+patch; no Ruflo/agent swarms; Colima over Docker Desktop; open-source CLI under MIT; no hosted service, accounts, or dashboard server (breaks zero-cost rule).

## Do not
Paste or request keys. Run live model calls without asking (free quotas are tiny; tests use scripted models). Push, open PRs, or link real repos without approval. Claim anything in "Not verified" is proven. Make the testbed public.
