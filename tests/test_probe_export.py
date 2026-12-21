import json
import shutil
import subprocess
from pathlib import Path

import pytest

from secagent import cli, export, scan

FIXTURE = Path(__file__).parent / "fixtures" / "vulnapp"
docker_up = shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0

F = {"playbook": "sqli", "label": "SQL injection", "route": "/user", "param": "name", "method": "GET", "file": "app.py",
     "line": 12, "payload": "' OR '1'='1", "proof": "signal=rows", "diff": "-a\n+b", "confidence": "high",
     "warnings": ["careful <b>"]}


def test_sarif_has_the_fields_github_code_scanning_needs():
    s = export.sarif([F])
    r = s["runs"][0]["results"][0]
    assert s["version"] == "2.1.0" and r["ruleId"] == "sqli"
    loc = r["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py" and loc["region"]["startLine"] == 12
    assert s["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "sqli"


def test_html_escapes_everything_that_came_from_the_scanned_app():
    out = export.page([F])
    assert "careful &lt;b&gt;" in out and "careful <b>" not in out and "&#x27; OR &#x27;1&#x27;=&#x27;1" in out
    assert "No confirmed vulnerabilities" in export.page([])


@pytest.mark.skipif(not docker_up, reason="docker not running")
def test_probe_finds_the_planted_bugs_with_no_model_and_writes_files(tmp_path, capsys):
    work = tmp_path / "app"
    shutil.copytree(FIXTURE, work, ignore=shutil.ignore_patterns("__pycache__"))
    found = scan.probe_path(work, log=lambda *a: None)
    kinds = {(f["playbook"], f["route"]) for f in found}
    assert {("sqli", "/user"), ("cmdi", "/ping"), ("xss", "/greet"), ("idor", "/note")} <= kinds
    assert all(f["file"] == "app.py" and f["line"] > 0 and f["proof"] for f in found)
    with pytest.raises(SystemExit) as e:
        cli.main(["probe", str(work), "--sarif", str(tmp_path / "o.sarif"), "--html", str(tmp_path / "o.html"), "--fail-on-findings"])
    assert e.value.code == 1
    assert json.loads((tmp_path / "o.sarif").read_text())["runs"][0]["results"]
    assert "<h1>" in (tmp_path / "o.html").read_text()
