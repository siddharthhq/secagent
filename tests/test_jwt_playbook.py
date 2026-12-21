"""JWT alg=none forgery against the dedicated fixture, inside the sandbox (sandbox.run logs in automatically
because the fixture has an `auth:` block, which is what populates the real bearer token the playbook forges)."""
import shutil
import subprocess
from pathlib import Path

import pytest

from secagent.playbooks import jwt as pb_jwt
from secagent.runner import detect, sandbox

FIXTURE = Path(__file__).parent / "fixtures" / "jwtapp"

pytestmark = pytest.mark.skipif(
    not (shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0),
    reason="docker not running")

CTX = {"method": "GET", "loc": "query", "others": {}}


def test_forged_alg_none_token_bypasses_the_protected_route():
    spec = detect.detect(FIXTURE)
    sandbox.build(FIXTURE, spec, "secagent-jwt:test")
    with sandbox.run("secagent-jwt:test", spec) as base:
        assert pb_jwt.probe(base, "/admin", "_jwt", None, CTX) == "candidate"
        e = pb_jwt.make_exploit("/admin", "_jwt", ctx=CTX)
        r = pb_jwt.replay(base, e, None)
        assert r["exploited"] and r["legit_ok"], r
        # /health needs no auth at all, so there is nothing to bypass
        assert pb_jwt.probe(base, "/health", "_jwt", None, CTX) == "clean"


def test_fixed_verifier_rejects_the_forged_token(tmp_path):
    work = tmp_path / "fixed"
    shutil.copytree(FIXTURE, work, ignore=shutil.ignore_patterns("__pycache__"))
    src = (work / "app.py").read_text()
    assert 'header.get("alg") == "none":  # VULNERABLE: an attacker-chosen alg skips the signature entirely' in src
    fixed = src.replace(
        '    if header.get("alg") == "none":  # VULNERABLE: an attacker-chosen alg skips the signature entirely\n'
        '        return json.loads(base64.urlsafe_b64decode(p_b64 + "=="))\n',
        "")
    (work / "app.py").write_text(fixed)
    spec = detect.detect(work)
    sandbox.build(work, spec, "secagent-jwt-fixed:test")
    with sandbox.run("secagent-jwt-fixed:test", spec) as base:
        assert pb_jwt.probe(base, "/admin", "_jwt", None, CTX) == "clean"
        r = pb_jwt.replay(base, pb_jwt.make_exploit("/admin", "_jwt", ctx=CTX), None)
        assert not r["exploited"] and r["legit_ok"], r


def test_no_bearer_token_to_forge_is_skipped_not_crashed():
    assert pb_jwt._forge("http://nope.invalid") is None
