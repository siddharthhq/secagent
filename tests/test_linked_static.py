"""Checks without the sandbox on linked repos: once per commit, a pull request only on its own lines, never needing a runnable app."""
import pytest

from secagent import scan, store
from secagent.runner import detect


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("x = 1\napp.run(debug=True)\npickle.loads(body)\n")
    monkeypatch.setattr(store, "get_repo", lambda n: {"path": str(src), "open_prs": 0, "source": "", "branch": "master"})
    return src, tmp_path / "home" / "reports" / "r"


def test_reported_once_per_commit_even_if_the_app_cannot_run(repo):
    src, out = repo
    said = []
    for sha in ("a" * 40, "a" * 40, "b" * 40):
        with pytest.raises(detect.Unsupported):  # no Dockerfile
            scan.full_scan("r", log=said.append, sha=sha)
    assert sum("FOUND Debug mode" in s for s in said) == 1  # same commit skipped, unchanged finding not repeated
    assert "app.py:2" in (out / "static.md").read_text() and "b" * 40 in (out / "static.md").read_text()


def test_pull_request_reports_only_lines_it_changed(repo):
    src, out = repo
    scan.full_scan("r", log=lambda *a: None, sha="c" * 40, checkout=src, key="r#pr7", files={"app.py": [(3, 3)]},
                   pr={"number": 7, "head_ref": None}, enumerate_routes=False)
    text = (out / "static-pr7.md").read_text()
    assert "app.py:3" in text and "app.py:2" not in text
