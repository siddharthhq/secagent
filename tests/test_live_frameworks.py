"""Boot real Express and FastAPI apps in the sandbox and attack them: the extractors and playbooks are not Flask-only."""
import shutil
import subprocess
from pathlib import Path

import pytest

from secagent import scan

FIX = Path(__file__).parent / "fixtures"
docker_up = shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0
pytestmark = pytest.mark.skipif(not docker_up, reason="docker not running")


def kinds(app, tmp_path):
    work = tmp_path / app
    shutil.copytree(FIX / app, work, ignore=shutil.ignore_patterns("__pycache__", "node_modules"))
    return {(f["playbook"], f["route"]) for f in scan.probe_path(work, log=lambda *a: None)}


def test_express_app_is_attacked_live(tmp_path):
    got = kinds("expressapp", tmp_path)
    assert {("cmdi", "/ping"), ("xss", "/greet"), ("pathtrav", "/file")} <= got
    assert not any(r == "/echo" or r == "/health" for _, r in got)  # the safe routes stay clean


def test_fastapi_app_is_attacked_live(tmp_path):
    got = kinds("fastapiapp", tmp_path)
    assert {("sqli", "/user"), ("sqli", "/search"), ("xss", "/greet"), ("cmdi", "/ping")} <= got
    assert not any(r == "/health" for _, r in got)
