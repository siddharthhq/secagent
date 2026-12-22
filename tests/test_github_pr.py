"""PR step with git/gh faked: nothing is pushed and no GitHub call is made."""
import subprocess
from pathlib import Path

import pytest

from secagent import github, scan


def test_slug():
    assert github.slug("https://github.com/o/r.git") == "o/r"
    assert github.slug("git@github.com:o/r") == "o/r"
    assert github.slug("/local/path") is None
    assert github.slug("https://gitlab.com/o/r") is None


@pytest.fixture
def fake(monkeypatch):
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        out = "git@github.com:o/r.git" if cmd[:3] == ["git", "remote", "get-url"] else \
              "https://github.com/o/r/pull/1" if cmd[:3] == ["gh", "pr", "create"] else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    monkeypatch.setattr(github.subprocess, "run", run)
    monkeypatch.setattr(github, "token", lambda: "fake")
    return calls


def test_open_pr_is_draft_and_scoped(fake):
    url = github.open_pr(Path("."), "secagent/fix-abc", "main", "t", "b", "o/r")
    assert url == "https://github.com/o/r/pull/1"
    assert ["git", "push", "origin", "secagent/fix-abc"] in fake
    pr = next(c for c in fake if c[:3] == ["gh", "pr", "create"])
    assert "--draft" in pr and "merge" not in " ".join(pr)


def test_refuses_foreign_branch_and_wrong_remote(fake):
    with pytest.raises(ValueError):
        github.open_pr(Path("."), "main", "main", "t", "b", "o/r")
    with pytest.raises(RuntimeError):
        github.open_pr(Path("."), "secagent/fix-abc", "main", "t", "b", "other/repo")
    assert not any(c[:2] == ["git", "push"] for c in fake)


def test_not_opted_in_means_no_pr(fake):
    assert scan._maybe_open_pr({"open_prs": 0}, "secagent/fix-abc", "main", None, Path("x"), print) is None
    assert not fake
