# Contributing

```
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q          # about 3 minutes with Docker running (Colima on macOS); non-Docker tests take seconds
```
Read `AGENTS.md` first: layout, the playbook contract, and the rules (no real model calls in tests, no keys in the repo, shortcuts
marked `shortcut: <limit>, <when to upgrade>`). Every behaviour change needs a test. New attack types are modules in `secagent/playbooks/`
exposing `NAME, LABEL, PAYLOADS, make_exploit, probe, replay`. Keep patches small.
