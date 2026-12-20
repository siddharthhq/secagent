# secagent

A background agent that attacks your app in a sandbox, proves a vulnerability, writes a fix, replays the
same attack to confirm the fix, and hands you a report plus a fix branch. It runs on your machine, so
there is no server to pay for. You bring your own model keys.

Status: alpha (0.1). It works end to end on the apps it has been tested on, but read **Limits** and review every patch.
Project notes: `STATE.md` (current status), `TODO.md` (backlog), `AGENTS.md` (rules for contributors and coding agents), `SECURITY.md`.

## How it works
1. **Link** a repo (a GitHub URL or a local path). It is cloned to `~/.secagent/repos/`.
2. **Full scan on first attach.** Routes and their parameters are read from source (query, form, JSON body,
   URL path), then each is probed in a locked-down container. No model is used for probing.
3. **A model is called only for confirmed candidates** to confirm the exploit and write a minimal patch.
4. **The fix is accepted only if** the same exploit now fails, a normal request still works, the repo's own
   tests (if configured) pass, and the patch is one small file change.
5. **Output:** `~/.secagent/reports/<repo>/<id>.md` and `.patch`, plus a local branch `secagent/fix-<id>`.
   The default branch is never touched. With `--open-prs` it also opens a **draft** PR (never merges).
6. **Keeps watching** (daemon): new merges are scanned (only routes whose code changed), every past exploit
   is replayed with no model to catch regressions, and with `--watch-prs` open PRs are scanned too.

Attacks: SQL injection, command injection, reflected XSS, IDOR (needs two test accounts, see below). SQL and command injection are
also found blind, by timing (`sleep 3`), when the app prints nothing back (SQLi timing needs MySQL or Postgres).

## Install
Needs Python 3.10+, git, and Docker (on macOS use [Colima](https://github.com/abiosoft/colima): `brew install colima docker && colima start --cpu 2 --memory 3`).
```
pipx install "git+https://github.com/siddharthhq/secagent"      # or: pipx install secagent   (once it is on PyPI)
pipx inject secagent anthropic                                  # only if you use an Anthropic key
secagent doctor                                                 # checks everything and says how to fix it
```
Keys go in `~/.secagent/keys.env` (create it with `chmod 600`; no quotes, one per line; real environment variables override it).
You need at least one. Providers are tried in this order and it falls through on rate limits or errors:
```
ANTHROPIC_API_KEY=       # paid, best results
GEMINI_API_KEY=          # free key: aistudio.google.com/apikey
GROQ_API_KEY=            # free tier
OPENROUTER_API_KEY=      # free models, about 50 requests/day
OPENCODE_API_KEY=        # OpenCode Zen
```
Override a default model with `GEMINI_MODEL=`, `GROQ_MODEL=`, `OPENROUTER_MODEL=`, `ANTHROPIC_MODEL=`. Free tiers are small, so a big scan
may need several runs; it resumes where it stopped. A scan costs model requests only for findings the probes already flagged.

## Use
```
secagent link <github-url|path> [--open-prs] [--watch-prs]
secagent scan <name> [--max-fixes 3]   # one scan now (resumes where it stopped)
secagent status
secagent doctor                # is this machine ready?
secagent daemon run [--interval 300] [--once]
secagent daemon install       # launchd service, starts at login and restarts on crash
secagent unlink <name>
```
`--open-prs` and `--watch-prs` use your `GITHUB_TOKEN`, or your logged-in `gh` account if there is none.
The token is never printed or stored. `--watch-prs` is read-only; PR findings are local reports only.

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
idor:                         # optional: two accounts enable the IDOR attack
  login: {route: /login, user_field: username, pass_field: password}   # POST form -> {"token": ...}
  param: id
  users:
    - {username: alice, password: pw, owns: {"/note": ["1"]}}
    - {username: bob,   password: pw, owns: {"/note": ["2"]}}
```

## Safety
- The target runs on an internal Docker network with no route out; only a localhost proxy reaches it.
- Memory, CPU and process limits, all capabilities dropped, no secrets mounted.
- Code, comments and HTTP responses are treated as data; the model can only call the listed tools.
- Payloads are non-destructive proofs (for example arithmetic that yields 1337), never data-destroying.
- Only attack code you own or are allowed to test.

## Limits
- Routes are read for Flask, FastAPI and Express only (Express/FastAPI are tested on sample code and by reading real repos, not yet attacked live).
  Not supported: Django, Docker Compose, apps needing a separate database container.
- The repo needs a Dockerfile, except plain Flask apps (`requirements.txt` plus an `app.py`-style entry file), which get a generated one.
- Apps that need a login need an `auth:` block (one test account); without it protected routes probe as clean.
- Not detected: blind SQL injection on SQLite or by boolean differences, login-bypass where the app answers the same either way, stored XSS,
  anything that needs a multi-step flow.
- Patches are checked against the exploit, one normal request and your tests, not a full regression suite. A patch that deletes the
  dangerous call instead of fixing it is flagged low confidence, but a human must review every diff.
- Helper-to-route mapping is by function name, not import-aware. State reset restarts only the app container.
- Free model tiers rate-limit and sometimes return malformed tool calls (retried once, then the next provider).
- Building a repo's Dockerfile runs its build steps on your Docker host, with network access at build time. Only link code you trust enough to build.

## Tests
`pip install -e ".[dev]" && pytest -q` (Docker tests are skipped if Docker is not running; no test calls a real model).
