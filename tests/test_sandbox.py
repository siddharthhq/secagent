import shutil
import subprocess
from pathlib import Path

import pytest

from secagent.playbooks import sqli
from secagent.runner import detect, sandbox

FIXTURE = Path(__file__).parent / "fixtures" / "sqlionly"


def docker_up():
    return shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def test_detect_reads_expose():
    assert detect.detect(FIXTURE).port == 8000


def test_detect_unsupported(tmp_path):
    with pytest.raises(detect.Unsupported):
        detect.detect(tmp_path)


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_exploit_inside_sandbox():
    spec = detect.detect(FIXTURE)
    sandbox.build(FIXTURE, spec, "secagent-fixture:test")
    with sandbox.run("secagent-fixture:test", spec) as base:
        assert base.startswith("http://127.0.0.1:")
        r = sqli.replay(base, sqli.make_exploit())
        assert r["exploited"] and r["legit_ok"]
    # container is gone after the context exits
    assert "secagent-fixture:test" not in subprocess.run(
        ["docker", "ps", "--format", "{{.Image}}"], capture_output=True, text=True
    ).stdout


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_target_has_no_egress():
    spec = detect.detect(FIXTURE)
    sandbox.build(FIXTURE, spec, "secagent-fixture:test")
    with sandbox.run("secagent-fixture:test", spec) as base:
        cid = subprocess.run(["docker", "ps", "-q", "--filter", "ancestor=secagent-fixture:test"],
                             capture_output=True, text=True).stdout.split()[0]
        out = subprocess.run(["docker", "exec", cid, "python", "-c",
                              "import urllib.request as u; u.urlopen('http://1.1.1.1', timeout=3)"],
                             capture_output=True, text=True)
        assert out.returncode != 0, "target reached the internet"
        assert sqli.replay(base, sqli.make_exploit())["exploited"]  # but inbound attacks still work


@pytest.mark.skipif(not docker_up(), reason="docker not running")
def test_reset_restores_state_written_by_an_attack():
    import httpx
    # the multi-vuln fixture keeps its rows in memory, so a restart returns it to the seed data
    src = FIXTURE.parent / "vulnapp"
    spec2 = detect.detect(src)
    sandbox.build(src, spec2, "secagent-reset2:test")
    with sandbox.run("secagent-reset2:test", spec2) as base:
        httpx.post(base + "/api/add", json={"name": "planted"})
        assert httpx.get(base + "/product/planted").json() != []
        sandbox.reset(base)
        assert httpx.get(base + "/product/planted").json() == []
        assert httpx.get(base + "/product/alice").json() != []  # seed data is back
