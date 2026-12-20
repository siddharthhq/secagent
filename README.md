# secagent

A background agent that attacks your app in a sandbox, proves a vulnerability, writes a fix, replays the
same attack to confirm the fix, and hands you a report plus a fix branch. It runs on your machine, so
there is no server to pay for. You bring your own model keys.

Status: proof of concept. See **Limits** below, `TODO.md` (backlog), `STATE.md` (current status) and `AGENTS.md` (rules for any model or agent working here).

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

Attacks: SQL injection, command injection, reflected XSS, IDOR (needs two test accounts, see below).

## Setup
```
python3 -m venv .venv && .venv/bin/pip install -e .
brew install colima docker && colima start --cpu 2 --memory 3     # any working `docker` is fine
mkdir -p ~/.secagent && touch ~/.secagent/keys.env && chmod 600 ~/.secagent/keys.env
```
Put keys in `~/.secagent/keys.env` (no quotes, one per line; real environment variables override the file):
```
ANTHROPIC_API_KEY=        # optional, tried first
GEMINI_API_KEY=...                # free key from aistudio.google.com (optional)
OPENROUTER_API_KEY=       # then this
OPENCODE_API_KEY=         # then this
```
Free tiers are small (OpenRouter free is reported at about 50 requests/day), so a scan may need a few runs.

## Use
```
secagent link <github-url|path> [--open-prs] [--watch-prs]
secagent scan <name>          # one scan now (resumes where it stopped)
secagent status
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
- Routes are read for Flask, FastAPI and Express only (Express/FastAPI are unit-tested on sample code, not yet run on real apps), and the repo needs a plain Dockerfile (no Compose, no Django).
- Apps that need a login need an `auth:` block (one test account); without it protected routes probe as clean.
- Helper-to-route mapping is by function name, not import-aware, and Express handlers have none.
- State reset restarts only the app container; a database in another container is not reset.
- Patches are checked against the exploit, one normal request and your tests, not a full regression suite.
  Always review the diff.
- Free model tiers rate-limit and sometimes return malformed tool calls (retried once).
- Not yet run live under launchd, and the GitHub PR path is tested with `git`/`gh` faked.

## Tests
`.venv/bin/pytest -q` (the Docker-based tests are skipped if Docker is not running).
