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
    assert "secagent 0.5.0" in capsys.readouterr().out


def test_docker_hint_says_colima_start_when_colima_is_on_path_but_not_running(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(doctor, "_ok", lambda cmd, timeout=20: False)  # docker info AND colima status both fail
    hint = doctor._docker_daemon_hint(False)
    assert hint == "colima is not running: colima start --cpu 2 --memory 3"


def test_docker_hint_notices_colima_running_but_docker_info_still_broken(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(doctor, "_ok", lambda cmd, timeout=20: cmd[0] == "colima")  # colima up, docker info down
    hint = doctor._docker_daemon_hint(False)
    assert "colima start" not in hint and "docker context" in hint


def test_docker_hint_when_docker_cli_itself_is_missing(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: None)
    hint = doctor._docker_daemon_hint(False)
    assert "docker CLI is missing" in hint and "colima start" not in hint


def test_docker_hint_when_docker_present_but_no_colima(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    hint = doctor._docker_daemon_hint(False)
    assert "Docker Desktop" in hint and "colima start --cpu 2 --memory 3" in hint


def test_docker_hint_empty_when_daemon_already_ok():
    assert doctor._docker_daemon_hint(True) == ""


def test_doctor_never_runs_a_start_command(monkeypatch):
    """doctor is read-only/diagnostic: it must never try to start colima or docker itself."""
    seen = []
    monkeypatch.setattr(doctor.shutil, "which", lambda name: f"/usr/bin/{name}")

    def spying_ok(cmd, timeout=20):
        seen.append(cmd)
        return False

    monkeypatch.setattr(doctor, "_ok", spying_ok)
    doctor._docker_daemon_hint(False)
    assert all("start" not in c for cmd in seen for c in cmd)
