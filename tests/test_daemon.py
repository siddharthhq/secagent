import plistlib
import shutil
import subprocess
from pathlib import Path

import pytest

from secagent import cli, daemon, github, scan, service, store
from secagent.playbooks import sqli
from tests.test_fullscan import FIXTURE, docker_up, fix_model

pytestmark = pytest.mark.skipif(not docker_up(), reason="docker not running")


def git(cwd, *a):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def linked(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    src = tmp_path / "vulnapp"
    shutil.copytree(FIXTURE, src, ignore=shutil.ignore_patterns("__pycache__"))
    git(src, "init", "-q"); git(src, "add", "-A"); git(src, "commit", "-qm", "i")
    cli.main(["link", str(src), "--name", "demo"])
    return src


def test_initial_then_idle_then_incremental(linked):
    say = lambda *_: None
    assert daemon.tick_repo("demo", fix_model(), say) == "initial"
    assert len(list((store.home() / "reports" / "demo").glob("*.md"))) == 1

    # nothing new upstream: no model call (complete=None would crash if used)
    assert daemon.tick_repo("demo", None, say) == "idle"

    # a new merge adds a clean route; only that route is scanned, the old exploit is replayed (no LLM)
    app = linked / "app.py"
    app.write_text(app.read_text().replace('@app.get("/health")', '''@app.get("/item")
def item():
    q = request.args.get("q", "")
    rows = DB.execute("SELECT id, name FROM users WHERE name = ?", (q,)).fetchall()
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.get("/health")'''))
    git(linked, "commit", "-qam", "add /item")
    assert daemon.tick_repo("demo", None, say) == "incremental"
    sha = github.head_sha(store.get_repo("demo")["path"])
    done, total = store.progress("demo", sha)
    assert (done, total) == (6, 6)  # one probe per attack type + jwt; only the new route is in scope; /user was not touched
    assert store.items_with_status("demo", sha, "clean")[0]["route"] == "/item"
    assert not store.items_with_status("demo", sha, "known")  # untouched routes are not re-tested at all
    assert daemon.tick_repo("demo", None, say) == "idle"


def test_regression_when_fix_was_merged_but_exploit_returns(linked, monkeypatch):
    say = lambda *_: None
    daemon.tick_repo("demo", fix_model(), say)
    path = store.get_repo("demo")["path"]
    (fp, exploit, branch), = store.exploits("demo")

    # fix branch merged, but pretend the exploit still works: that is a regression
    monkeypatch.setattr(github, "is_merged", lambda p, b: True)
    monkeypatch.setattr(sqli, "replay", lambda base, e, cfg=None: {"exploited": True, "legit_ok": True, "summary": ""})
    assert scan.replay_stored("demo", log=say) == [fp]
    assert list((store.home() / "reports" / "demo").glob("regression-*.md"))

    # fix NOT merged: still-open finding, not a regression
    monkeypatch.setattr(github, "is_merged", lambda p, b: False)
    assert scan.replay_stored("demo", log=say) == []


def test_plist_is_valid():
    d = plistlib.loads(plistlib.dumps(service.plist_dict()))
    assert d["KeepAlive"] and d["ProgramArguments"][-3:] == ["daemon", "run"][-3:] or "run" in d["ProgramArguments"]
