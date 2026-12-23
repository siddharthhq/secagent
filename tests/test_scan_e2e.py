"""CLI link -> scan with a scripted model: report file, patch file, local branch, dedupe, main untouched."""
import shutil
import subprocess
from pathlib import Path

import pytest

from secagent import cli, store
from secagent.agent import llm

FIXTURE = Path(__file__).parent / "fixtures" / "sqlionly"


def docker_up():
    return shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_scan_publishes_once(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    src = tmp_path / "sqlionly"
    shutil.copytree(FIXTURE, src, ignore=shutil.ignore_patterns("__pycache__"))
    for c in (["init", "-q"], ["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "i"]):
        subprocess.run(["git", *c], cwd=src, check=True)
    cli.main(["link", str(src), "--name", "demo"])

    patch = {"path": "app.py",
             "old_text": "DB.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")",
             "new_text": "DB.execute(\"SELECT id, name FROM users WHERE name = ?\", (name,))"}

    def make_model():
        script = iter([
            [("run_playbook", {"route": "/user", "param": "name", "legit_value": "alice"})],
            [("apply_patch", patch)],
            [("verify_fix", {})],
        ])
        return lambda ms, ts: llm.Reply(
            "", [{"id": f"c{i}", "name": n, "args": a} for i, (n, a) in enumerate(next(script))], "scripted", "x")

    monkeypatch.setattr(llm, "complete", make_model())
    cli.main(["scan", "demo"])
    reports = list((tmp_path / "home" / "reports" / "demo").glob("[0-9a-f]*.md"))
    assert len(reports) == 1 and "SQL injection" in reports[0].read_text()

    clone = Path(store.get_repo("demo")["path"])
    branches = subprocess.run(["git", "branch"], cwd=clone, capture_output=True, text=True).stdout
    assert "secagent/fix-" in branches
    assert "{name}" in (clone / "app.py").read_text()  # default branch still vulnerable until a human merges

    monkeypatch.setattr(llm, "complete", make_model())
    cli.main(["scan", "demo"])  # same finding again -> deduped
    assert len(list((tmp_path / "home" / "reports" / "demo").glob("[0-9a-f]*.md"))) == 1
