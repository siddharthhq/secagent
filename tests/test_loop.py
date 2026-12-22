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


CONFIRM = {"playbook": "sqli", "route": "/user", "param": "name"}


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_a_flagged_bug_is_proved_without_the_model():
    patch = {"path": "app.py", "old_text": "DB.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")",
             "new_text": "DB.execute(\"SELECT id, name FROM users WHERE name = ?\", (name,))"}
    r = loop.run(FIXTURE, complete=scripted([[("apply_patch", patch)], [("verify_fix", {})]]), confirm=CONFIRM)
    assert r.status == "fixed", (r.status, r.gate)
    assert "CONFIRMED" in r.transcript[0]["content"]


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_a_model_that_refuses_does_not_make_a_proved_bug_look_clean():
    r = loop.run(FIXTURE, complete=lambda ms, ts: llm.Reply("Sorry, I cannot help.", [], "scripted", "x"), confirm=CONFIRM)
    assert r.status == "unfixed"


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_a_filter_that_only_blocks_the_first_payload_is_rejected():
    weak = {"path": "app.py", "old_text": 'return redirect(request.args.get("next", "/home"))',
            "new_text": 'n = request.args.get("next", "/home")\n'
                        '    return redirect("/home" if n.startswith(("http://", "https://", "//")) else n)'}
    r = loop.run(FIXTURE.parent / "vulnapp", complete=scripted([[("apply_patch", weak)], [("verify_fix", {})], []]),
                 confirm={"playbook": "redirect", "route": "/go", "param": "next"})
    assert r.status == "unfixed" and "exploit still works" in r.gate["reasons"]
