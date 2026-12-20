import os

import pytest

from secagent import cli, doctor, store


def test_doctor_reports_a_missing_key_and_never_prints_key_values(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path))
    for k in ("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "OPENCODE_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    assert not [c for c in doctor.checks() if c[0] == "a model key"][0][1]
    (tmp_path / "keys.env").write_text("GEMINI_API_KEY=SECRET-VALUE-123\n")
    os.chmod(tmp_path / "keys.env", 0o600)
    doctor.run()
    out = capsys.readouterr().out
    assert "SECRET-VALUE-123" not in out and "gemini" in out


def test_second_scan_of_the_same_repo_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path))
    with store.repo_lock("r"):
        with pytest.raises(store.Busy):
            with store.repo_lock("r"):
                pass
        with store.repo_lock("other"):  # different repos do not block each other
            pass
    with store.repo_lock("r"):  # released afterwards
        pass


def test_version_flag(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "secagent 0.1.0" in capsys.readouterr().out
