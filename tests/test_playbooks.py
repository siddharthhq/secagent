"""All four playbooks against the multi-vuln fixture inside the sandbox, then the same after correct fixes."""
import shutil
import subprocess
from pathlib import Path

import pytest

from secagent import routes
from secagent.playbooks import REGISTRY
from secagent.runner import detect, sandbox

FIXTURE = Path(__file__).parent / "fixtures" / "vulnapp"

pytestmark = pytest.mark.skipif(
    not (shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0),
    reason="docker not running")

FIXES = [  # (old, new) applied to a copy of the fixture
    ("DB.execute(f\"SELECT id, name FROM users WHERE name = '{name}'\")",
     "DB.execute(\"SELECT id, name FROM users WHERE name = ?\", (name,))"),
    ("subprocess.run(f\"echo pinging {host}\", shell=True,", "subprocess.run([\"echo\", \"pinging\", host],"),
    ("return f\"<h1>Hello {request.args.get('name', '')}</h1>\"",
     "from markupsafe import escape\n    return f\"<h1>Hello {escape(request.args.get('name', ''))}</h1>\""),
    ("    n = NOTES.get(request.args.get(\"id\", \"\"))  # IDOR: never checks that the caller owns the note\n    return jsonify(n) if n else (jsonify(error=\"not found\"), 404)",
     "    n = NOTES.get(request.args.get(\"id\", \"\"))\n    if n and n[\"owner\"] != auth[len(\"Bearer tok-\"):]:\n        return jsonify(error=\"forbidden\"), 403\n    return jsonify(n) if n else (jsonify(error=\"not found\"), 404)"),
    ("open(os.path.join(\"/app/docs\", name)).read()",
     "open(os.path.join(\"/app/docs\", os.path.basename(name))).read()"),
    ("return redirect(request.args.get(\"next\", \"/home\"))",
     "n = request.args.get(\"next\", \"/home\")\n    return redirect(n if n.startswith(\"/\") and not n.startswith((\"//\", \"/\\\\\")) else \"/home\")"),
    # the {q} query (JSON body route); the {name} fix above already covers both /user and /product/<name>
    ("DB.execute(f\"SELECT id, name FROM users WHERE name = '{q}'\")",
     "DB.execute(\"SELECT id, name FROM users WHERE name = ?\", (q,))"),
]
TARGETS = [("sqli", "/user", "name", "alice"), ("cmdi", "/ping", "host", "localhost"),
           ("xss", "/greet", "name", "hello"), ("idor", "/note", "id", ""),
           ("sqli", "/api/search", "q", "alice"), ("sqli", "/product/<name>", "name", "alice"),
           ("pathtrav", "/file", "name", "readme.txt"), ("redirect", "/go", "next", "/home")]


def ctx_for(repo, route, param):
    for x in routes.enumerate_routes(repo):
        if x["route"] == route:
            m = next(m for m in ("GET", "POST") if m in x["methods"])
            return {"method": m, "loc": x["locations"].get(param, "query"), "others": {}}


def exercise(repo):
    spec = detect.detect(repo)
    sandbox.build(repo, spec, "secagent-multi:test")
    out = {}
    with sandbox.run("secagent-multi:test", spec) as base:
        for pb, route, param, legit in TARGETS:
            mod, cfg, ctx = REGISTRY[pb], spec.idor if pb == "idor" else None, ctx_for(repo, route, param)
            probe = mod.probe(base, route, param, cfg, ctx)
            e = mod.make_exploit(route, param, mod.PAYLOADS[0], legit, cfg, ctx)
            out[f"{pb} {route}"] = (probe, mod.replay(base, e, cfg))
    return out


def test_route_enumeration_finds_all_params():
    found = {r["route"]: r for r in routes.enumerate_routes(FIXTURE)}
    assert found["/ping"]["params"] == ["host"] and found["/note"]["params"] == ["id"]
    assert found["/api/search"]["locations"] == {"q": "json"} and found["/api/search"]["methods"] == ["POST"]
    assert found["/product/<name>"]["locations"] == {"name": "path"}


def test_each_playbook_proves_its_vulnerability():
    for pb, (probe, replay) in exercise(FIXTURE).items():
        assert probe == "candidate", pb
        assert replay["exploited"] and replay["legit_ok"], (pb, replay)


def test_correct_fixes_close_each_hole_without_breaking_legit_use(tmp_path):
    work = tmp_path / "fixed"
    shutil.copytree(FIXTURE, work, ignore=shutil.ignore_patterns("__pycache__"))
    src = (work / "app.py").read_text()
    for old, new in FIXES:
        assert old in src, old[:40]
        src = src.replace(old, new)
    (work / "app.py").write_text(src)
    for pb, (probe, replay) in exercise(work).items():
        assert probe == "clean", (pb, probe)
        assert not replay["exploited"] and replay["legit_ok"], (pb, replay)
