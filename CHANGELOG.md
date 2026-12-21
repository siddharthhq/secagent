# Changelog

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
