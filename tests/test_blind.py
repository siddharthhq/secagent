"""Blind probes against a tiny local Flask app (no Docker): one endpoint runs a real shell and prints nothing,
one fakes a MySQL SLEEP, one is safe."""
import subprocess
import sys
import time

import httpx
import pytest

from secagent.playbooks import cmdi, sqli

APP = '''
import subprocess, time, re
from flask import Flask, request
app = Flask(__name__)

@app.get("/blind-ping")
def ping():
    subprocess.run(f"echo {request.args.get('host', '')} > /dev/null", shell=True)
    return "done"

@app.get("/blind-sql")
def sql():
    if re.search(r"SLEEP\\((\\d)\\)", request.args.get("q", "")):
        time.sleep(3)
    return "ok"

@app.get("/safe")
def safe():
    return "ok"
'''


@pytest.fixture(scope="module")
def url(tmp_path_factory):
    d = tmp_path_factory.mktemp("blind")
    (d / "app.py").write_text(APP)
    p = subprocess.Popen([sys.executable, "-m", "flask", "--app", "app", "run", "--port", "5077"], cwd=d,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            httpx.get("http://127.0.0.1:5077/safe", timeout=1)
            break
        except httpx.HTTPError:
            time.sleep(0.2)
    yield "http://127.0.0.1:5077"
    p.terminate()


def test_blind_command_injection_is_found_and_replayable(url):
    assert cmdi.probe(url, "/blind-ping", "host") == "candidate"
    e = cmdi.make_exploit("/blind-ping", "host", "; sleep 3", "localhost")
    r = cmdi.replay(url, e)
    assert r["exploited"] and r["legit_ok"]


def test_blind_sqli_is_found_and_safe_route_is_clean(url):
    assert sqli.probe(url, "/blind-sql", "q") == "candidate"
    assert sqli.replay(url, sqli.make_exploit("/blind-sql", "q", "' AND SLEEP(3)-- ", "alice"))["exploited"]
    assert sqli.probe(url, "/safe", "q") == "clean" and cmdi.probe(url, "/safe", "host") == "clean"
