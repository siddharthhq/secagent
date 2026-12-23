# STATE.md: where the project stands

Last updated: 2026-12-23. Update this file whenever you finish or start something. Backlog is in `TODO.md`, rules in `AGENTS.md`.
Release: **0.4.0**, `master` protected against deletion and force-push, Action renamed `secagent PR scan` for the Marketplace (listing must be published by the owner), public at github.com/siddharthhq/secagent (MIT), CI green (Ubuntu, Python 3.10 and 3.12, includes Docker tests).
Tests: 212 (`.venv/bin/pytest -q`, about 22 min with Docker; non-Docker tests take seconds). Benchmark on the 0.4.0 detection code: 22/23 known vulns, 0 false positives, 0 unlisted.

## What it is
Link a repo (or just `probe` a folder/URL) -> read routes -> attack the app in a no-egress Docker sandbox -> a model writes a minimal fix ->
replay the attack to verify -> report + local fix branch or draft PR. Plus a static layer (secrets, Dockerfile rules, OSV dependencies) that needs no
sandbox or model. Local, bring-your-own-key, zero hosting cost. Detection is deterministic; the model only confirms and patches.

## Done
Feature by feature, with the reasons behind each choice: `docs/HISTORY.md`. Add finished work there, not here.

## Verified for real
- `siddharthhq/secagent-testbench` (private, owner's, deliberately vulnerable; linked in the real `~/.secagent` with `--open-prs` and PR watching), 2026-12-22, free
  Gemini models: all 5 seeded bugs (SQLi, cmdi, XSS, path traversal, open redirect) have a verified draft fix PR (#1, #2, #4, #5, #6). #3 was closed: its fix
  could be bypassed, which led to the all-variants check. Test PR #7 added a SQLi; the launchd daemon found it and opened draft PR #8 against that branch
  unaided in 54 s. Nothing merged.
- `siddharthhq/secagent-testbed` (private, owner's, deliberately vulnerable app): 7 fixes verified, 7 draft PRs (#1-#7), none merged. PR #8 is a regular PR that tried the Action (comment posted, 7 findings).
- we45/Vulnerable-Flask-App: SQLi `/search` fixed and verified; 404-handler XSS **still unfixed** (weak `gemini-lite` ran out of steps when flash quota was gone). Re-confirmed clean via the benchmark this session (2/2).
- AntonyNRM/vulnerable-flask-app @7a12a015: `/query` SQLi fixed; `/ping` blind cmdi found and "fixed", but the patch **removed the real ping call** (gate passed it, flagged low confidence now); `/login` SQLi **still missed** (answers 401 either way) — this session's new login-bypass heuristic (sibling-field injection) does not catch this app's exact shape; re-confirmed via the benchmark (2/3, same miss as before).
- OSV against real requirements files; private/public detection against real GitHub; PR watching on real GitHub.
- Benchmark re-run end-to-end this session (own-fixture, AntonyNRM, we45, express-fixture, fastapi-fixture, clean-app): 22/23, 0 false positives.

## Not verified / known weak spots
- `secagent setup` and the first-run prompt were driven in a real terminal with a fake key. OpenAI and OpenAI-compatible services are only unit-tested (no live call). Not in the 0.4.0 release.
- 0.4.0: `noauth` found 3 records without login on one real Flask app, scanned locally. The compared SSRF probe was clean on that app's 15 targets before the echo guard was restored; not re-run there since. `unescaped-html` was never confirmed in a browser. Static checks for linked repos (`static.md`, `static-pr<N>.md`) have tests but have not run on a real watched PR.
- Django route extraction, OpenAPI/Swagger import, and the 4 new static rules are fixture-tested only; none of the real third-party benchmark apps happen to use Django, a committed OpenAPI spec, or trip the new static rules, so none of this has been exercised against a real-world repo.
- The gate's new sink-deletion rejection is unit-tested (`tests/test_gate_sinks.py`) but has not been exercised through a real end-to-end model fix on a real vulnerability yet.
- `secagent usage`'s recording hook is unit-tested with a scripted provider and smoke-tested once manually; its counts up to 2026-12-22 in the real `~/.secagent` are inflated by tests that wrote there (fixed: `tests/conftest.py` now isolates every test), so ignore those days.
- JWT playbook (`secagent/playbooks/jwt.py`) is verified only against its own fixture (`tests/fixtures/jwtapp`, Docker tests) and the agent fix loop (scripted model) — not a real app: alg=none forgery is the classic attack but no real vulnerable JWT app has been tried yet.
- Secret redaction (`secagent/redact.py`) is unit-tested against the known secret shapes in `static/secrets.py`'s own rule set; it has not been tried against a real repo's worth of varied secret formats, and multi-line PEM key bodies are a known gap.
- Anthropic (default `claude-opus-5-6`, 16k output floor, scripted tests only) and OpenCode backends never run live (no Anthropic key; OpenCode free API returns 429, its free allowance is tied to the app).
- Gate cannot tell a safe fix from a disabled feature for sink families with no recognized safe-replacement pattern yet defined; humans must still review every PR.
- Flask-only auto Dockerfile; no Docker Compose; Express/Django handlers have no call graph; free tiers are tiny (OpenRouter about 50/day, Gemini flash daily cap hit).
- The launchd daemon has handled one real PR end to end (see above); it has not yet been seen handling a real merge to the default branch.
- One flake seen once in `tests/test_probe_export.py::test_probe_finds_the_planted_bugs...` (cause unknown, passed many times since): suspect Colima slowness.
- Benchmark is small and partly self-authored; the we45 list is only the two hand-verified findings.

## Environment (this Mac, 8GB Apple Silicon)
- Docker via Colima (`colima start --cpu 2 --memory 3`; does not auto-start after reboot). Python venv `~/secagent/.venv` (3.15). `docker pull` is broken (credential helper), `docker build` works.
- A long session of repeated builds accumulates Docker images fast (hit 349 images / 7.5GB once) and can make the 2-CPU/3GB Colima VM slow enough to produce a real, reproducible-looking `httpx.ReadTimeout` in Docker-backed tests that is actually just resource pressure, not a logic bug — `docker image prune -f --filter "until=1h"` and/or `colima restart` before concluding a timeout is a real bug. (That said: confirm it's actually just resource pressure, not a real bug, by reproducing after the prune/restart — one genuine bug this session looked exactly like a flake at first and wasn't.)
- Keys in `~/.secagent/keys.env` (chmod 600): OpenRouter, OpenCode, Gemini. Never print them. User said they may add an Anthropic key.
- `gh` is logged in as `siddharthhq` (user confirmed). Repo commits are authored with the GitHub noreply address (set in this repo's local git config). The private testbed repo still has commits under the user's Gmail: rewrite before ever making it public.
- Throwaway scan homes (`SECAGENT_HOME=...`) lived in the Claude scratchpad and may be gone; recreate rather than rely on them.
- Not done and needs the owner: PyPI upload (their account), closing/cleaning the 8 open PRs on the testbed.

## Decisions already made (do not re-litigate)
Zero hosting cost, local-only, bring-your-own keys; sandbox only, never live URLs; fixes on branches/draft PRs, never merged; deterministic detection, model only for confirm+patch; no Ruflo/agent swarms; Colima over Docker Desktop; open-source CLI under MIT; no hosted service, accounts, or dashboard server (breaks zero-cost rule).

## Do not
Paste or request keys. Run live model calls without asking (free quotas are tiny; tests use scripted models). Push, open PRs, or link real repos without approval. Claim anything in "Not verified" is proven. Make the testbed public.
