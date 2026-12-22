# TODO.md: backlog, in priority order

Done items live in `STATE.md`. Each item: what, why, where. Mark `[x]` and move the fact into STATE.md when finished.
Plan context: portfolio/demo + real users, local zero-cost tool (see STATE.md "Decisions").

## 1. Next up (no model quota needed)
- [ ] **Login-bypass SQLi still misses real apps.** The sibling-field-injection heuristic (`playbooks/sqli.py::_login_bypass`) catches the fixture's own comment-stripped/precedence cases but still misses `AntonyNRM/vulnerable-flask-app`'s `/login` (answers 401 either way) in the benchmark. Needs investigation against that specific app's actual form-field extraction before trying another heuristic.
- [ ] **Docker Compose repos.** Extend the no-egress network to several containers; state reset must cover the DB container. `runner/sandbox.py`, `runner/detect.py`.
- [ ] **More static rules:** missing auth on admin-looking routes, missing security headers, `eval`, SSTI patterns. (CORS-wildcard-with-credentials, debug-mode-on, weak md5/sha1 password hashing, and unsafe pickle/yaml.load are done — `secagent/static/code.py`.)
- [ ] Fix `unsafe-yaml-load`'s same-line-only `Loader=` check (`secagent/static/code.py`): a `yaml.load(...)` call wrapped across multiple lines is a false positive today.
- [ ] **Dependency-bump fix PRs** (no model): rewrite the pin in requirements.txt/package.json to a fixed version OSV reports, draft PR.
- [ ] Import-aware call graph; Express/Django handler call graph.
- [ ] Token refresh and multi-step logins (CSRF, OAuth) in `auth.py`; discover login routes without config.
- [ ] **Resource-limit the `docker build` step** (`runner/sandbox.build`): no `--memory`/`--cpus`, only the generic subprocess timeout, so a malicious Dockerfile's `RUN` step can consume host CPU/RAM/disk for up to 10 minutes (found by independent security review, 2026-12-21; not a confinement break, additive risk beyond the already-documented build-time network exposure in `SECURITY.md`). Check whether BuildKit ignores these flags before relying on them.
- [ ] Expand `gate.py`'s sink-replacement allow-list (currently `render_template_string`, shell-string-to-argv, and string-interpolated-SQL-to-parameterized) to more sink families as real fixes reveal other safe-rewrite shapes worth recognizing.

## 2. Needs model quota or a key
- [ ] Retry the we45 404-handler XSS with a strong model (read `reports/<repo>/failed-*.txt` first). Recreate config: `port: 5050`, `auth:` login admin/admin123, token header `Authorization`.
- [ ] Test the Anthropic backend live (needs `ANTHROPIC_API_KEY`) and OpenCode tool calling; measure fix rate per provider with a fixed task set. Consider `claude-sonnet-5-6` as the default Anthropic model for cost (currently `claude-opus-5-6`).
- [ ] Second-model review of low-confidence patches; allow 2-file patches; add a regression test file to the fix branch.
- [ ] Fix-rate benchmark (model-dependent, so reported separately from detection).

## 3. Operations
- [ ] Linux systemd user service next to `service.py`; validate with `systemd-analyze verify` in CI.
- [ ] Daily cost/request cap enforcement (the visibility half — `secagent usage`, a table in `store.py` — is done).
- [ ] Notification hook (Slack/webhook) on a new finding; `secagent daemon status`; log rotation for `daemon.log`.
- [ ] Auto-start Colima (the doctor hint half is done — `doctor.py` now says `colima start --cpu 2 --memory 3` specifically when that's the actual problem); per-repo scan timeout.
- [ ] Config file `~/.secagent/config.yml` for defaults (poll interval, max fixes, providers).

## 4. Distribution and polish
- [ ] **PyPI upload** (owner's account; trusted publishing via GitHub Actions on tag is the clean way). Then replace the `git+https` install line in README.
- [ ] Homebrew tap, Dockerfile for secagent itself, GitHub Marketplace listing for the Action, pre-commit hook.
- [ ] Animated demo (asciinema/GIF): link -> scan -> draft PR. README hero.
- [ ] Docs: architecture overview, "write a playbook" guide, FAQ, comparison with Semgrep/CodeQL/ZAP/Snyk.
- [ ] Inline suggested-change comments on the PR instead of only separate fix PRs; GitLab/Bitbucket support.

## 5. Quality and engineering
- [ ] Bigger benchmark: Juice Shop (Node, heavy for 8GB), WebGoat, DVWA (needs PHP support), a clean set of 10+ safe apps for a real false-positive rate. Keep commits pinned (upstream repos get rewritten: one pinned commit vanished).
- [ ] Prompt-injection test: a repo whose comments/responses try to steer the model; assert tool calls stay in bounds.
- [ ] CI: add macOS job, mypy, release automation (tag -> build -> PyPI). (ruff, dependabot, and a coverage report are done — deliberately no mypy yet on this untyped codebase, no hard coverage gate; see STATE.md.)
- [ ] De-flake `test_probe_finds_the_planted_bugs_with_no_model_and_writes_files` (seen once, still unaddressed).
- [ ] Hardening: rootless Docker or gVisor option, seccomp profile, build-time timeout; warn before building Dockerfiles with `--privileged`-style tricks.

## Useful ideas not in the plan
- `secagent fix <finding>`: apply a stored patch to the working tree; `secagent explain`: plain-English write-up of a finding for a PR description.
- Re-probe on every Action run but only comment when findings change (dedupe the PR comment).
- Suppression file (`.secagent-ignore`) with reasons and expiry, so accepted risks stop reappearing.
- Severity levels and a CVSS-ish score per finding in SARIF/HTML.
- Crawl fallback (spider the running app) when no route extractor or OpenAPI exists.
- Record/replay of "legit traffic" (HAR) to prove a fix did not change behaviour: the real answer to the feature-removal weakness.
