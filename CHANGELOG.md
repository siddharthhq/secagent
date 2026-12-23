# Changelog

## Unreleased
- `secagent setup`: asks for your own AI key with hidden input and saves it only on your computer. `link` and `scan` offer it when there is no key
  (only in a terminal, never in the background service or CI).
- OpenAI, and any service with an OpenAI-compatible API, can now write fixes (`OPENAI_API_KEY`, `OPENAI_MODEL`, optional `OPENAI_BASE_URL`).
- The Action and CI use current versions of the GitHub actions they depend on (the old ones ran on the deprecated Node 20 and CodeQL v3).

## 0.4.0
- New attack: admin data without login (`noauth`). An admin-named GET route that returns records to a request with no credentials is
  reported. Report-only: secagent does not write a fix, because who counts as an admin is the owner's decision.
- Static: human-chosen passwords (`password='...'`, `DB_PASSWORD`, `config["SECRET_KEY"]`, quoted keys) are now found; they were missed for
  being too short or regular. Short secrets show only their first character in a finding.
- Static: possible stored XSS in page scripts, when fetched fields reach `innerHTML` unescaped through a template literal.
- Linked repos now get the checks that need no sandbox too (secrets, code, Dockerfile, dependencies): once per commit on the default branch,
  and on the changed lines of a watched pull request. Results are in `reports/<repo>/static.md` and `static-pr<N>.md`; they are not auto-fixed.
- Fix: code rules no longer flag documentation files, or a `yaml.load` whose safe `Loader=` is on a later line.
- Fix: SSRF false positives on routes that only store their input. The two compared URLs had different lengths, so a 20-character column
  gave different answers; they now match in length and path, and a repeat request rules out state changes.
- Fix: the Action's pull request comment no longer says that static findings were reproduced in the sandbox.

## 0.3.1
- The GitHub Action is now named `secagent PR scan` (Marketplace naming rules; `uses: siddharthhq/secagent@...` is unchanged), and the README
  pins it to a release instead of `master`.

## 0.3.0
- New attacks: JWT auth bypass (`alg: none` forgery), stored XSS (write/read route pairing), SSRF (proof against the sandbox's own health
  endpoint), boolean-based blind SQLi on SQLite, a login-bypass SQLi heuristic (still misses some real apps, see README Limits).
- Django route extraction; OpenAPI 3.x/Swagger 2.0 spec-file import (any language, for routes already described in a spec file in the repo).
- 4 new static rules: debug-mode-on, weak password hashing (md5/sha1), unsafe deserialization (pickle/`yaml.load`), CORS wildcard+credentials.
- Secret redaction (`secagent/redact.py`): tool results are redacted before reaching a model prompt.
- `secagent usage`: per-provider per-day request counts.
- Default Claude model is now `claude-opus-5-6` (requires 30-day data retention), with more output room for its always-on thinking. A Claude reply
  cut off at the limit now counts as a provider failure, so the finding is retried instead of being recorded as `no_vuln`.
- The model is no longer asked to run the attack: secagent proves the bug itself and asks only for a patch, so models that refuse to attack can
  still fix it. A model that gives up on a proved bug is recorded as `unfixed`, not `no_vuln`. Gemini also gets more output room, and empty or
  cut-off replies go to the next provider.
- `--watch-prs` with `--open-prs`: a bug found in a pull request gets a draft fix PR against that PR's branch (forks: local report only). A PR scan
  interrupted by a model outage is resumed instead of being marked done; a failed `gh pr create` is logged with its reason.
- `verify_fix` replays every known variant of the attack, not only the one that worked first; a weak open-redirect filter had passed before.
- Security fixes: `ToolBox` no longer dereferences a symlink to a host file when copying a linked repo (could have leaked `~/.secagent/keys.env`
  or similar to an LLM provider); case-insensitive `.git` path-exclusion bypass on macOS.
- Patch gate: a patch that deletes a known dangerous sink (shell, SQL execute, `eval`/`exec`) with no recognized safe replacement is now
  rejected, not just flagged low-confidence (`render_template_string` -> `render_template` and other recognized safe rewrites still pass).
- `run_playbook` (the model's own tool) can now reach `jwt` directly; route-level context is seeded even for zero-param routes.
- CI: ruff lint job, dependabot, coverage reporting (no mypy, no hard coverage gate — see TODO.md for why).
- Fix: an SSRF probe reflecting its own input (e.g. an echo endpoint) was a false positive; a `legit` check using a real hostname could hang
  past its timeout in the no-egress sandbox (DNS has no egress to resolve through either) instead of failing fast.

## 0.2.0
- `secagent probe`: model-free scan of a folder or git URL; HTML/SARIF export; `secagent report`.
- GitHub Action (`siddharthhq/secagent@master`): PR comment, code-scanning upload, report artifact, no key needed.
- Static layer, no sandbox or model: secrets (masked), Dockerfile rules, OSV dependency advisories; `probe --static-only`.
- New attacks: path traversal, open redirect. Express and FastAPI apps are now attacked live in tests.
- Privacy guard: private GitHub repos go to Anthropic only unless `allow_providers` is set.
- Fix: shell errors are no longer mistaken for SQL errors.
- Detection benchmark with pinned apps and ground truth (`benchmarks/`).

## 0.1.0
First release. Link a repo, probe routes in a no-egress Docker sandbox (SQLi, command injection, reflected XSS, IDOR, blind SQLi and
command injection by timing), have a model write a minimal patch, replay the attack to verify, and write a report plus a local fix branch
or a draft PR. Daemon with merge polling, PR scanning, and model-free regression replay. Providers: Anthropic, Gemini, Groq, OpenRouter, OpenCode.
Flask, FastAPI and Express route extraction. `secagent doctor`.
