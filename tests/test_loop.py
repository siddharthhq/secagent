"""Loop test with a scripted 'model', so it is deterministic and spends no API requests."""
import shutil
import subprocess
from pathlib import Path

import pytest

from secagent.agent import gate, llm, loop

FIXTURE = Path(__file__).parent / "fixtures" / "sqlionly"


def docker_up():
    return shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def scripted(steps):
    it = iter(steps)

    def complete(messages, tools):
        calls = next(it)
        return llm.Reply("", [{"id": f"c{i}", "name": n, "args": a} for i, (n, a) in enumerate(calls)], "scripted", "x")

    return complete


def test_gate_rules():
    ok = {"exploited": False, "legit_ok": True}
    one_file = "diff --git a/a b/a\n--- a/a\n+++ b/a\n-x\n+y\n"
    assert gate.check(ok, one_file, {"status": "none"})["passed"]
    assert not gate.check({"exploited": True, "legit_ok": True}, one_file, {"status": "none"})["passed"]
    assert not gate.check({"exploited": False, "legit_ok": False}, one_file, {"status": "none"})["passed"]
    assert not gate.check(ok, one_file, {"status": "failed"})["passed"]
    assert not gate.check(ok, "", {"status": "none"})["passed"]  # no patch at all


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_full_loop_fixes_sqli():
    patch = ("apply_patch", {
        "path": "app.py",
        "old_text": "DB.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")",
        "new_text": "DB.execute(\"SELECT id, name FROM users WHERE name = ?\", (name,))"})
    steps = [
        [("run_playbook", {"route": "/user", "param": "name", "legit_value": "alice"})],
        [("read_file", {"path": "app.py"})],
        [patch],
        [("verify_fix", {})],
    ]
    r = loop.run(FIXTURE, complete=scripted(steps))
    assert r.status == "fixed", (r.status, r.gate)
    assert r.gate["passed"] and "?" in r.diff
    # original fixture is untouched
    assert "{name}" in (FIXTURE / "app.py").read_text()


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_bad_patch_is_rejected():
    bad = ("apply_patch", {"path": "app.py", "old_text": "DB.execute(f", "new_text": "DB.execute(f"})
    steps = [
        [("run_playbook", {"route": "/user", "param": "name", "legit_value": "alice"})],
        [bad],
        [("verify_fix", {})],
        [],  # model gives up
    ]
    r = loop.run(FIXTURE, complete=scripted(steps))
    assert r.status == "unfixed" and r.gate and not r.gate["passed"]


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_unavailable_model_is_not_a_crash():
    def dead(messages, tools):
        raise RuntimeError("no provider could answer: openrouter: 429")

    r = loop.run(FIXTURE, complete=dead)
    assert r.status == "llm_error"
