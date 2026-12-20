import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from secagent.playbooks import sqli

APP = Path(__file__).parent / "fixtures" / "sqlionly" / "app.py"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def app_url(tmp_path):
    port = free_port()
    src = APP.read_text().replace("port=8000", f"port={port}").replace('host="0.0.0.0"', 'host="127.0.0.1"')
    f = tmp_path / "app.py"
    f.write_text(src)
    p = subprocess.Popen([sys.executable, str(f)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            if httpx.get(url + "/health", timeout=0.5).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        p.kill()
        pytest.fail("app did not start")
    yield url
    p.kill()


def test_exploit_succeeds_and_is_repeatable(app_url):
    e = sqli.make_exploit()
    first, second = sqli.replay(app_url, e), sqli.replay(app_url, e)
    assert first["exploited"] and second["exploited"]
    assert first["legit_ok"]


def test_clean_app_not_flagged(tmp_path):
    port = free_port()
    src = APP.read_text().replace("port=8000", f"port={port}").replace('host="0.0.0.0"', 'host="127.0.0.1"')
    src = src.replace(
        "f\"SELECT id, name FROM users WHERE name = '{name}'\")",
        "\"SELECT id, name FROM users WHERE name = ?\", (name,))",
    )
    assert "name = ?" in src
    f = tmp_path / "clean.py"
    f.write_text(src)
    p = subprocess.Popen([sys.executable, str(f)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            try:
                httpx.get(url + "/health", timeout=0.5)
                break
            except httpx.HTTPError:
                time.sleep(0.1)
        r = sqli.replay(url, sqli.make_exploit())
        assert not r["exploited"] and r["legit_ok"]
    finally:
        p.kill()
