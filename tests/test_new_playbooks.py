"""Stored XSS (write/read route pairing) and SSRF (the sandbox's own health endpoint as the only proof
target, see playbooks/ssrf.py) against the vulnapp fixture's /comment+/comments and /fetch routes, then the
same after each is correctly fixed. Mirrors tests/test_playbooks.py's structure; kept separate because these
two playbooks don't fit its flat (playbook, route, param, legit) TARGETS shape (stored_xss needs a second,
paired route; ssrf needs the repo's RunSpec, not just its idor config)."""
import shutil
import subprocess
from pathlib import Path

import pytest

from secagent.playbooks import REGISTRY
from secagent.runner import detect, sandbox

FIXTURE = Path(__file__).parent / "fixtures" / "vulnapp"

pytestmark = pytest.mark.skipif(
    not (shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0),
    reason="docker not running")

STORED_XSS_CTX = {"method": "POST", "loc": "form", "others": {"_reader": "/comments"}}
SSRF_CTX = {"method": "GET", "loc": "query", "others": {}}

STORED_XSS_FIX = (
    'return "<br>".join(COMMENTS)  # stored XSS: rendered back with no escaping',
    'from markupsafe import escape\n    return "<br>".join(str(escape(c)) for c in COMMENTS)',
)
SSRF_FIX = (
    '''    url = request.args.get("url", "")
    try:
        r = requests.get(url, timeout=3)
        return Response(r.text, mimetype="text/plain")
    except requests.RequestException:  # SSRF: fetches any server-side URL the caller supplies
        return Response("fetch failed", status=400)''',
    '''    import ipaddress
    from urllib.parse import urlparse
    url = request.args.get("url", "")
    host = urlparse(url).hostname or ""
    try:
        if ipaddress.ip_address(host).is_private:
            return Response("blocked", status=403)
    except ValueError:
        pass  # shortcut: literal private/loopback IPs only, DNS-rebinding to one is not caught
    try:
        r = requests.get(url, timeout=3)
        return Response(r.text, mimetype="text/plain")
    except requests.RequestException:
        return Response("fetch failed", status=400)''',
)


def _exercise(repo, tag):
    spec = detect.detect(repo)
    sandbox.build(repo, spec, tag)
    xss, ssrf = REGISTRY["stored_xss"], REGISTRY["ssrf"]
    with sandbox.run(tag, spec) as base:
        xss_probe = xss.probe(base, "/comment", "text", None, STORED_XSS_CTX)
        xss_exploit = xss.make_exploit("/comment", "text", xss.PAYLOADS[0], "hello", None, STORED_XSS_CTX)
        xss_replay = xss.replay(base, xss_exploit)

        ssrf_probe = ssrf.probe(base, "/fetch", "url", spec, SSRF_CTX)
        ssrf_exploit = ssrf.make_exploit("/fetch", "url", None, ssrf.LEGIT, spec, SSRF_CTX)
        ssrf_replay = ssrf.replay(base, ssrf_exploit)
    return {"stored_xss": (xss_probe, xss_replay), "ssrf": (ssrf_probe, ssrf_replay)}


def test_stored_xss_and_ssrf_prove_the_vulnerability():
    for pb, (probe, replay) in _exercise(FIXTURE, "secagent-newpb:test").items():
        assert probe == "candidate", pb
        assert replay["exploited"] and replay["legit_ok"], (pb, replay)


def test_ssrf_legit_value_is_an_ip_literal_not_a_hostname():
    """Regression: a real hostname (e.g. https://example.com) needs DNS, which has no egress to resolve
    through in the sandbox either -- it doesn't fail fast like a refused connect, it hangs past both the
    app's own request timeout and ours. This caused every SSRF test to time out rather than fail cleanly.
    No Docker needed: this only checks the default/constant values, not a live request."""
    import secagent.playbooks.ssrf as ssrf
    import ipaddress
    from urllib.parse import urlparse
    for url in (ssrf.LEGIT, ssrf._closed("http://127.0.0.1:8000/health")):
        host = urlparse(url).hostname
        ipaddress.ip_address(host)  # raises ValueError if it's a hostname needing DNS, not an IP literal


def test_ssrf_does_not_flag_a_route_that_merely_echoes_its_input():
    """/greet reflects its `name` param straight into HTML -- a pure echo, no server-side fetch. Two
    different input strings naturally produce two different (reflected) responses, which looked like a
    hit before ssrf.py's reflection guard: the real bug this caught was the Express fixture's /echo
    route (tests/test_live_frameworks.py) showing up as a false SSRF positive."""
    spec = detect.detect(FIXTURE)
    tag = "secagent-ssrf-fp:test"
    sandbox.build(FIXTURE, spec, tag)
    ssrf = REGISTRY["ssrf"]
    with sandbox.run(tag, spec) as base:
        assert ssrf.probe(base, "/greet", "name", spec, SSRF_CTX) == "clean"


def test_stored_xss_and_ssrf_fixes_close_each_hole_without_breaking_legit_use(tmp_path):
    work = tmp_path / "fixed"
    shutil.copytree(FIXTURE, work, ignore=shutil.ignore_patterns("__pycache__"))
    src = (work / "app.py").read_text()
    for old, new in (STORED_XSS_FIX, SSRF_FIX):
        assert old in src, old[:40]
        src = src.replace(old, new)
    (work / "app.py").write_text(src)
    for pb, (probe, replay) in _exercise(work, "secagent-newpb-fixed:test").items():
        assert probe == "clean", (pb, probe)
        assert not replay["exploited"] and replay["legit_ok"], (pb, replay)
