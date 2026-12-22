"""PR scanning against a local 'origin' with a real refs/pull/1/head; only the GitHub listing call is faked."""
import shutil
import subprocess

import pytest

from secagent import cli, daemon, github, store
from tests.test_fullscan import FIXTURE, docker_up
from tests.test_daemon import git

pytestmark = pytest.mark.skipif(not docker_up(), reason="docker not running")

NEW_ROUTE = '''@app.get("/lookup")
def lookup():
    q = request.args.get("q", "")
    rows = DB.execute(f"SELECT id, name FROM users WHERE name = '{q}'").fetchall()
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.get("/health")'''


def test_pr_head_is_scanned_once_and_never_touches_the_clone(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    src = tmp_path / "src"
    shutil.copytree(FIXTURE, src, ignore=shutil.ignore_patterns("__pycache__"))
    git(src, "init", "-q"); git(src, "add", "-A"); git(src, "commit", "-qm", "base")
    cli.main(["link", str(src), "--name", "demo"])
    clone = store.get_repo("demo")["path"]
    # pretend the repo came from GitHub, and that main was already fully scanned
    monkeypatch.setattr(github, "slug", lambda s: "o/r")
    store.add_scan_items("demo", github.head_sha(clone), [("/seed", "x", "sqli")])

    # a PR: a new commit on a side branch, exposed as refs/pull/1/head
    git(src, "checkout", "-q", "-b", "feature")
    app = src / "app.py"
    app.write_text(app.read_text().replace('@app.get("/health")', NEW_ROUTE))
    git(src, "commit", "-qam", "add lookup")
    pr_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=src, capture_output=True, text=True).stdout.strip()
    git(src, "update-ref", "refs/pull/1/head", pr_sha)
    git(src, "checkout", "-q", "-")

    monkeypatch.setattr(github, "list_open_prs",
                        lambda slug: [{"number": 1, "head_sha": pr_sha, "base_ref": "main"}])
    calls = []

    def model(ms, ts):
        calls.append(1)
        from secagent.agent import llm
        script = {1: ("run_playbook", {"route": "/lookup", "param": "q", "legit_value": "alice"}),
                  2: ("apply_patch", {"path": "app.py",
                                      "old_text": "DB.execute(f\"SELECT id, name FROM users WHERE name = '{q}'\")",
                                      "new_text": "DB.execute(\"SELECT id, name FROM users WHERE name = ?\", (q,))"}),
                  3: ("verify_fix", {})}
        n, a = script[len(calls)]
        return llm.Reply("", [{"id": "c", "name": n, "args": a}], "scripted", "x")

    # only /lookup changed in the PR; /user (vulnerable on base too) is not in scope for this PR
    assert daemon.scan_prs("demo", model, lambda *_: None) == 1
    reports = list((store.home() / "reports" / "demo#pr1").glob("*.md"))
    assert len(reports) == 1 and "/lookup" in reports[0].read_text()

    # same head again: not rescanned
    assert daemon.scan_prs("demo", None, lambda *_: None) == 0

    # report-only: no fix branch, clone checkout untouched, worktree cleaned up
    branches = subprocess.run(["git", "branch", "--list", "secagent/*"], cwd=clone, capture_output=True, text=True).stdout
    assert branches.strip() == ""
    assert "/lookup" not in (store.get_repo("demo") and open(f"{clone}/app.py").read())
    assert subprocess.run(["git", "worktree", "list"], cwd=clone, capture_output=True, text=True).stdout.count("\n") == 1


def test_changed_lines_maps_diff_to_new_side_ranges(tmp_path):
    git(tmp_path, "init", "-q")
    (tmp_path / "f.py").write_text("a\nb\nc\nd\ne\n")
    git(tmp_path, "add", "-A"); git(tmp_path, "commit", "-qm", "1")
    (tmp_path / "f.py").write_text("a\nB\nc\nd\ne\nf\n")
    git(tmp_path, "commit", "-qam", "2")
    assert github.changed_lines(tmp_path, "HEAD~1", "HEAD") == {"f.py": [(2, 2), (6, 6)]}


def test_touched_requires_overlap():
    from secagent import scan
    r = {"file": "a.py", "lines": (10, 20)}
    assert scan._touched(r, None) and scan._touched(r, {"a.py"})
    assert scan._touched(r, {"a.py": [(18, 25)]}) and not scan._touched(r, {"a.py": [(1, 9)]})
    assert not scan._touched(r, {"b.py": [(10, 20)]})


def test_with_open_prs_the_fix_targets_the_pull_request_branch(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    src = tmp_path / "src"
    shutil.copytree(FIXTURE, src, ignore=shutil.ignore_patterns("__pycache__"))
    git(src, "init", "-q"); git(src, "add", "-A"); git(src, "commit", "-qm", "base")
    cli.main(["link", str(src), "--name", "demo"])
    with store.connect() as db:
        db.execute("UPDATE repos SET open_prs=1")
    clone = store.get_repo("demo")["path"]
    main_sha = github.head_sha(clone)
    git(src, "checkout", "-q", "-b", "feature")
    app = src / "app.py"
    app.write_text(app.read_text().replace('@app.get("/health")', NEW_ROUTE))
    git(src, "commit", "-qam", "add lookup")
    pr_sha = github.head_sha(src)
    git(src, "update-ref", "refs/pull/1/head", pr_sha)
    prs = [{"number": 1, "head_sha": pr_sha, "head_ref": "feature", "base_ref": "main"},
           {"number": 2, "head_sha": "x", "head_ref": "secagent/fix-pr1-abc", "base_ref": "feature"}]  # our own: skipped
    opened = []
    monkeypatch.setattr(github, "slug", lambda s: "o/r")
    monkeypatch.setattr(github, "list_open_prs", lambda slug: prs)
    monkeypatch.setattr(github, "open_pr", lambda path, branch, base, *a: opened.append((branch, base)) or "url")

    def down(ms, ts):
        raise RuntimeError("no provider could answer")

    from secagent.agent import llm
    script = iter([("apply_patch", {"path": "app.py",
                                    "old_text": "DB.execute(f\"SELECT id, name FROM users WHERE name = '{q}'\")",
                                    "new_text": "DB.execute(\"SELECT id, name FROM users WHERE name = ?\", (q,))"}),
                   ("verify_fix", {})])

    def model(ms, ts):
        n, a = next(script)
        return llm.Reply("", [{"id": "c", "name": n, "args": a}], "scripted", "x")

    daemon.scan_prs("demo", down, lambda *_: None)
    assert not opened and not store.pr_seen("demo", 1, pr_sha)  # an outage does not lose the finding
    daemon.scan_prs("demo", model, lambda *_: None)
    (branch, base), = opened
    assert branch.startswith("secagent/fix-pr1-") and base == "feature"
    assert store.pr_seen("demo", 1, pr_sha) and github.head_sha(clone) == main_sha
    parent = subprocess.run(["git", "rev-parse", f"{branch}^"], cwd=clone, capture_output=True, text=True).stdout.strip()
    assert parent == pr_sha  # exactly one commit on top of the pull request
