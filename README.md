# secagent

A background agent that attacks your app in a sandbox, proves a vulnerability, writes a fix, replays the
same attack to confirm the fix, and hands you a report plus a fix branch. It runs on your machine, so
there is no server to pay for. You bring your own model keys.

Status: alpha (0.5.0). It works end to end on the apps it has been tested on, but read **Limits** and review every patch.
Project notes: `STATE.md` (current status), `TODO.md` (backlog), `AGENTS.md` (rules for contributors and coding agents), `SECURITY.md`.

## Accuracy
**96% of known bugs found (22 of 23), with 0 false alarms**, measured on version 0.4.0 with `python benchmarks/run.py`.

| Tested on | Known bugs found | False alarms |
|---|---|---|
| Third-party vulnerable apps (2 Flask apps) | 4 of 5 | 0 |
| secagent's own vulnerable test apps (Flask, FastAPI, Express) | 18 of 18 | 0 |
| A clean app with no bugs | nothing to find | 0 |

This is a small benchmark, and most of it is secagent's own test apps, so expect a lower score on real projects. It measures finding bugs, not
fixing them. The one miss is an SQL injection in a login form. A clean scan does not prove an app is secure.
Per-app results: **Benchmark** below.

## How it works
1. **Link** a repo (a GitHub URL or a local path). It is cloned to `~/.secagent/repos/`.
2. **Full scan on first attach.** Routes and their parameters are read from source (query, form, JSON body,
   URL path), then each is probed in a locked-down container. No model is used for probing.
3. **A model is called only for confirmed candidates**, to write a minimal patch. secagent proves the exploit itself.
4. **The fix is accepted only if** the exploit and its known variants now fail, a normal request still works, the repo's own
   tests (if configured) pass, and the patch is one small file change.
5. **Output:** `~/.secagent/reports/<repo>/<id>.md` and `.patch`, plus a local branch `secagent/fix-<id>`.
   The default branch is never touched. With `--open-prs` it also opens a **draft** PR (never merges).
6. **Keeps watching** (daemon): new merges are scanned (only routes whose code changed), every past exploit
   is replayed with no model to catch regressions, and with `--watch-prs` open PRs are scanned too.

Attacks: SQL injection, command injection, reflected XSS, stored XSS, SSRF, path traversal, open redirect, JWT auth bypass (`alg: none` forgery), IDOR (needs two test accounts, see below),
admin data without login (reported, not auto-fixed).
Besides web attacks, a static layer (no sandbox, no model) flags committed secrets, fetched data put into `innerHTML` unescaped, risky Dockerfile lines and known-vulnerable dependencies (OSV; this sends package names and versions to osv.dev, nothing else). Linked repos get these checks once
per commit, and watched pull requests on the lines they change: see `reports/<repo>/static.md` in `~/.secagent`. SQL and command injection are
also found blind, by timing (`sleep 3`), when the app prints nothing back (SQLi timing needs MySQL or Postgres).

## What it looks like
On a pull request (real output from the Action, run on a deliberately vulnerable test app):
```
  FOUND SQL injection: POST /api/search (q) app.py:16
  FOUND command injection: GET /ping (host) app.py:56
  FOUND cross-site scripting (reflected): GET /greet (name) app.py:63
  FOUND insecure direct object reference (IDOR): GET /note (id) app.py:76
7 confirmed finding(s)
```
Each line was reproduced against the running app in a sandbox, not guessed from the code.

## Install
Needs Python 3.10+, git, and Docker (on macOS use [Colima](https://github.com/abiosoft/colima): `brew install colima docker && colima start --cpu 2 --memory 3`).
```
pipx install "git+https://github.com/siddharthhq/secagent"      # or: pipx install secagent   (once it is on PyPI)
pipx inject secagent anthropic                                  # only if you use an Anthropic key
secagent setup                                                  # asks for your own AI key (hidden, saved only on your computer)
secagent doctor                                                 # checks everything and says how to fix it
```
secagent ships with no keys: you use your own. `secagent setup` asks for one, and so do `link` and `scan` when there is none.
Keys are stored in `~/.secagent/keys.env` (readable only by you). You can also edit it by hand: no quotes, one per line; real environment variables override it.
You need at least one. Providers are tried in this order and it falls through on rate limits or errors:
```
ANTHROPIC_API_KEY=       # paid, best results
OPENAI_API_KEY=          # OpenAI or any OpenAI-compatible service; also needs OPENAI_MODEL= (and OPENAI_BASE_URL= if not OpenAI)
GEMINI_API_KEY=          # free key: aistudio.google.com/apikey
GROQ_API_KEY=            # free tier
OPENROUTER_API_KEY=      # free models, about 50 requests/day
OPENCODE_API_KEY=        # OpenCode Zen
```
Override a default model with `GEMINI_MODEL=`, `GROQ_MODEL=`, `OPENROUTER_MODEL=`, `ANTHROPIC_MODEL=`. Free tiers are small, so a big scan
may need several runs; it resumes where it stopped. A scan costs model requests only for findings the probes already flagged.
The default Claude model, `claude-opus-5-6`, requires 30-day data retention; under zero data retention set `ANTHROPIC_MODEL=claude-opus-5-5`.

## Use
```
secagent setup                 # add your own AI key
secagent link <github-url|path> [--open-prs] [--watch-prs]
secagent scan <name> [--max-fixes 3]   # one scan now (resumes where it stopped)
secagent status
secagent doctor                # is this machine ready?
secagent daemon run [--interval 300] [--once]
secagent daemon install       # launchd service, starts at login and restarts on crash
secagent usage [--days 30]    # requests per model provider per day, so free-tier limits are visible
secagent unlink <name>
```
`--open-prs` and `--watch-prs` use your `GITHUB_TOKEN`, or your logged-in `gh` account if there is none.
The token is never printed or stored. `--watch-prs` alone is read-only: PR findings are local
reports. With `--open-prs` too, each fix becomes a draft PR against the pull request's own branch (not for forks).

## Try it without keys: `probe`, reports, and the GitHub Action
`secagent probe <folder|git-url>` scans with no model and no linking, and prints only vulnerabilities it reproduced in the sandbox.
```
secagent probe ./my-app --html report.html --sarif results.sarif --fail-on-findings
```
Add it to a repo's CI (no API key needed; findings appear as a PR comment, a code-scanning alert, and a downloadable HTML report):
```yaml
on: [pull_request]
permissions: {contents: read, pull-requests: write, security-events: write}
jobs:
  secagent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: siddharthhq/secagent@v0.5.0        # input fail-on-findings: "true" to fail the job
```
Code-scanning upload needs code scanning enabled on the repo (free for public repos). `secagent report <name> --html out.html` exports a linked repo's fixed findings.

## Benchmark (detection, no model)
`python benchmarks/run.py` (about 30 minutes, needs Docker). Apps are pinned to commits; ground truth is in `benchmarks/apps.yml`.

| app | found / known | missed | false positives |
|---|---|---|---|
| own Flask test app | 11 / 11 | - | - |
| own Express test app | 3 / 3 | - | - |
| own FastAPI test app | 4 / 4 | - | - |
| AntonyNRM/vulnerable-flask-app | 2 / 3 | SQLi on `/login` (answers 401 either way; a login-bypass heuristic exists, see Limits, but doesn't generalize to this app's exact shape) | - |
| we45/Vulnerable-Flask-App | 2 / 2 | - | - |
| clean app (safe code on purpose) | - | - | 0 |

Total 22 of 23 known vulnerabilities, 0 false positives on the one clean app. Read it for what it is: small apps, mostly written by me alongside the tool, plus two
third-party training apps. The we45 list holds only the two findings verified by hand, so it says nothing about that app's other bugs. Two false positives were
found and fixed while building this (a shell error read as a SQL error; an SSRF probe flagging a route that merely echoes its input back) — the kind of thing a
larger clean set would find more of.

## Telling it how to run your app (`.secagent.yml` in the repo root)
```
dockerfile: Dockerfile        # default
port: 8000                    # default: the Dockerfile's EXPOSE
reset: true                   # default: restart the app before each probe that may write data
health_path: /health          # default
test_cmd: pytest -q           # run inside the image; without it, confidence is reported as "medium"
auth:                         # optional: log in so protected routes are tested (throwaway test account only!)
  register: {route: /register, body: json, fields: {username: scanner, password: pw}}   # optional
  login:    {route: /login,    body: json, fields: {username: scanner, password: pw}}
  token: "header:Authorization"   # where the token comes back: header:NAME | cookie:NAME | json:a.b
  header: "Authorization: Bearer {token}"   # how to send it (default shown)
allow_providers: [anthropic]    # optional: which model providers may see this repo's code (see Safety)
idor:                         # optional: two accounts enable the IDOR attack
  login: {route: /login, user_field: username, pass_field: password}   # POST form -> {"token": ...}
  param: id
  users:
    - {username: alice, password: pw, owns: {"/note": ["1"]}}
    - {username: bob,   password: pw, owns: {"/note": ["2"]}}
```

## Safety
- **Privacy:** a *private* GitHub repo is only sent to Anthropic by default (free tiers can log prompts). Override per repo with
  `allow_providers: [gemini, openrouter]` in `.secagent.yml`. Public and local-folder repos may use any configured provider.
  `secagent probe` and the static checks never send code anywhere.
- The target runs on an internal Docker network with no route out; only a localhost proxy reaches it.
- Memory, CPU and process limits, all capabilities dropped, no secrets mounted.
- Code, comments and HTTP responses are treated as data; the model can only call the listed tools.
- Payloads are non-destructive proofs (for example arithmetic that yields 1337), never data-destroying.
- Only attack code you own or are allowed to test.

## Limits
- Routes are read for Flask, FastAPI, Express and Django (Express and FastAPI are attacked live only on small test apps so far; Django route
  extraction is fixture-tested only, not yet attacked live on a real app). OpenAPI 3.x/Swagger 2.0 spec files already in the repo are also
  imported, for any language, but only as a static spec file — not fetched from a running app. Not supported: Docker Compose, apps needing a
  separate database container.
- The repo needs a Dockerfile, except plain Flask apps (`requirements.txt` plus an `app.py`-style entry file), which get a generated one.
- Apps that need a login need an `auth:` block (one test account); without it protected routes probe as clean.
- Stored XSS is found by pairing write routes with read routes and checking what actually comes back, a bounded heuristic search (no repo
  declares which route reads back what another route wrote); SSRF is proven only against the sandbox's own health endpoint (no real egress to
  callback against). Blind SQL injection is now also found on SQLite via a boolean-based (not just timing-based) check, and a login-bypass
  heuristic tries injecting into every sibling field of a login form — but it doesn't catch every real-world shape (a known public training app's
  `/login`, which answers 401 either way regardless of payload, is still missed; see the benchmark above).
- Not detected: anything that needs a multi-step flow.
- Patches are checked against the exploit, one normal request and your tests, not a full regression suite. A patch that deletes the
  dangerous call instead of fixing it is flagged low confidence, but a human must review every diff.
- Helper-to-route mapping is by function name, not import-aware. State reset restarts only the app container.
- Free model tiers rate-limit and sometimes return malformed tool calls (retried once, then the next provider).
- Building a repo's Dockerfile runs its build steps on your Docker host, with network access at build time. Only link code you trust enough to build.

## Tests
`pip install -e ".[dev]" && pytest -q` (Docker tests are skipped if Docker is not running; no test calls a real model).
