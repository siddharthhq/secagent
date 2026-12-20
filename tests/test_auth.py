import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from secagent import auth
from secagent.playbooks import REGISTRY, base
from secagent.runner import detect, sandbox

FIXTURE = Path(__file__).parent / "fixtures" / "vulnapp"
pytestmark = pytest.mark.skipif(
    not (shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0),
    reason="docker not running")


def probe_orders(repo):
    spec = detect.detect(repo)
    sandbox.build(repo, spec, "secagent-auth:test")
    with sandbox.run("secagent-auth:test", spec) as url:
        return REGISTRY["sqli"].probe(url, "/api/orders", "customer", None, {"method": "GET", "loc": "query"})


def test_login_unlocks_protected_route(tmp_path):
    assert probe_orders(FIXTURE) == "candidate"  # fixture config includes auth


def test_without_login_the_route_looks_clean(tmp_path):
    work = tmp_path / "noauth"
    shutil.copytree(FIXTURE, work, ignore=shutil.ignore_patterns("__pycache__"))
    cfg = yaml.safe_load((work / ".secagent.yml").read_text())
    cfg.pop("auth")
    (work / ".secagent.yml").write_text(yaml.safe_dump(cfg))
    assert probe_orders(work) == "clean"  # 401 for both benign and payload: nothing to see


def test_token_sources():
    import httpx
    r = httpx.Response(200, json={"a": {"t": "J"}}, headers={"Authorization": "H", "set-cookie": "sid=C; Path=/"},
                       request=httpx.Request("GET", "http://x/"))
    assert auth._token(r, "json:a.t") == "J" and auth._token(r, "header:Authorization") == "H"
    assert auth._token(r, "cookie:sid") == "C" and auth._token(r, "nope") is None


def test_bad_login_degrades_to_unauthenticated(tmp_path):
    spec = detect.detect(FIXTURE)
    spec.auth = {"login": {"route": "/login", "body": "form", "fields": {"username": "alice", "password": "WRONG"}},
                 "token": "json:token"}
    sandbox.build(FIXTURE, spec, "secagent-auth:test")
    with sandbox.run("secagent-auth:test", spec) as url:  # must not raise
        assert url not in base._AUTH
