import shutil
import subprocess
from pathlib import Path

import pytest

from secagent import cli, routes, scan
from secagent.agent import llm

FIXTURE = Path(__file__).parent / "fixtures" / "sqlionly"


def docker_up():
    return shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def test_route_enumeration():
    found = {r["route"]: r for r in routes.enumerate_routes(FIXTURE)}
    assert found["/user"]["params"] == ["name"] and found["/user"]["methods"] == ["GET"]
    assert found["/health"]["params"] == []


def test_route_enumeration_post_and_subscript(tmp_path):
    (tmp_path / "a.py").write_text(
        "from flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/x', methods=['POST'])\ndef x():\n    return request.form['q']\n")
    r = routes.enumerate_routes(tmp_path)
    assert len(r) == 1
    assert {k: r[0][k] for k in ("route", "methods", "params", "locations", "file")} == {
        "route": "/x", "methods": ["POST"], "params": ["q"], "locations": {"q": "form"}, "file": "a.py"}
    assert r[0]["lines"] == (4, 5)


def fix_model():
    patch = {"path": "app.py",
             "old_text": "DB.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")",
             "new_text": "DB.execute(\"SELECT id, name FROM users WHERE name = ?\", (name,))"}
    script = iter([
        [("run_playbook", {"route": "/user", "param": "name", "legit_value": "alice"})],
        [("apply_patch", patch)],
        [("verify_fix", {})],
    ])
    return lambda ms, ts: llm.Reply(
        "", [{"id": f"c{i}", "name": n, "args": a} for i, (n, a) in enumerate(next(script))], "scripted", "x")


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_scan_resumes_after_budget_runs_out(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    src = tmp_path / "sqlionly"
    shutil.copytree(FIXTURE, src, ignore=shutil.ignore_patterns("__pycache__"))
    for c in (["init", "-q"], ["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "i"]):
        subprocess.run(["git", *c], cwd=src, check=True)
    cli.main(["link", str(src), "--name", "demo"])

    # run 1: LLM budget of zero. The probe still classifies the route and leaves it waiting.
    # /health has no params (jwt only, skipped: no auth: block) and /user has one param, probed by
    # sqli/cmdi/xss/pathtrav/redirect/ssrf + jwt: 1 + 7 = 8 total, 1 candidate (sqli) waiting.
    out = scan.full_scan("demo", complete=None, max_fixes=0, log=lambda *_: None)
    assert out["waiting"] == 1 and out["done"] == 7 and out["total"] == 8 and out["fixed"] == 0

    # run 2 (a 'restart'): the probe is not repeated, the waiting candidate gets fixed.
    out = scan.full_scan("demo", complete=fix_model(), log=lambda *_: None)
    assert out["fixed"] == 1 and out["done"] == out["total"] == 8

    # run 3: nothing left, and the model is never called.
    out = scan.full_scan("demo", complete=None, log=lambda *_: None)
    assert out["fixed"] == 0 and out["waiting"] == 0
    assert len(list((tmp_path / "home" / "reports" / "demo").glob("[0-9a-f]*.md"))) == 1
