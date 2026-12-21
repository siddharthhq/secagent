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


def test_record_usage_counts_per_provider_per_day(home):
    store.record_usage("gemini", True)
    store.record_usage("gemini", True)
    store.record_usage("gemini", False)
    store.record_usage("openrouter", True)
    rows = store.usage_counts(days=30)
    by_provider = {r["provider"]: (r["ok_count"], r["fail_count"]) for r in rows}
    assert by_provider["gemini"] == (2, 1)
    assert by_provider["openrouter"] == (1, 0)


def test_usage_counts_excludes_rows_older_than_the_window(home):
    import datetime
    with store.connect() as db:
        store._usage_table(db)
        old_day = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=100)).strftime("%Y-%m-%d")
        db.execute("INSERT INTO usage (provider, day, ok, ts) VALUES (?,?,?,?)", ("gemini", old_day, 1, old_day))
    store.record_usage("gemini", True)
    rows = store.usage_counts(days=30)
    assert len(rows) == 1


def test_usage_cli_command_prints_a_table(home, capsys):
    store.record_usage("gemini", True)
    store.record_usage("gemini", False)
    cli.main(["usage"])
    out = capsys.readouterr().out
    assert "PROVIDER" in out and "gemini" in out and "1" in out


def test_usage_cli_command_with_no_data(home, capsys):
    cli.main(["usage"])
    assert "no usage recorded yet" in capsys.readouterr().out
