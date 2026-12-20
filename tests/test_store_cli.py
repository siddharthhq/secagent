import subprocess

import pytest

from secagent import cli, github, store


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    return tmp_path


def make_repo(tmp_path):
    r = tmp_path / "src"
    r.mkdir()
    for c in (["init", "-q"], ["config", "user.email", "t@t"], ["config", "user.name", "t"]):
        subprocess.run(["git", *c], cwd=r, check=True)
    (r / "a.txt").write_text("x")
    subprocess.run(["git", "add", "."], cwd=r, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=r, check=True)
    return r


def test_link_scan_unlink(home, capsys):
    src = make_repo(home)
    cli.main(["link", str(src), "--name", "demo"])
    row = store.get_repo("demo")
    assert row["baseline_sha"] == github.head_sha(src)
    cli.main(["status"])
    assert "demo" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["link", str(src), "--name", "demo"])  # duplicate
    cli.main(["unlink", "demo"])
    assert store.get_repo("demo") is None
