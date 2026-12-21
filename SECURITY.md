# Security

## Threat model
secagent builds and runs **other people's code** and sends parts of it to a model API you choose. Treat linking a repo like running it.
- The target runs in a container on an internal Docker network (no route out), all capabilities dropped, memory/CPU/process limits, no secrets.
  Docker is a strong boundary, not a perfect one: a container escape is a residual risk. Do not link code you would not run in a container.
- Building the image executes the repo's Dockerfile `RUN` steps with network access (build-time egress cannot be blocked).
- Repo code, comments and HTTP responses are data for the model, never instructions; the model has a fixed tool list, no shell.
- Fixes go to `secagent/fix-*` branches or **draft** PRs. secagent never merges and never pushes to a default branch.
- Code sent to a model leaves your machine. Free-tier providers may log or train on prompts. A private GitHub repo is therefore restricted to
  Anthropic unless `allow_providers` in `.secagent.yml` says otherwise; a local folder is treated as yours to decide, so set `allow_providers` for private code.
- API keys live in `~/.secagent/keys.env` (chmod 600), are never logged, and `secagent doctor` prints only which providers are present.
- Only test code you own or have permission to test. Payloads are non-destructive proofs.

## Reporting a vulnerability
Open a private security advisory on the GitHub repository (Security tab, "Report a vulnerability"). Please do not file public issues for security bugs.
