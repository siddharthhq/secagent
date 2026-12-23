"""Admin data without login, against a small local server (no Docker needed)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secagent import scan, store
from secagent.playbooks import base as pb, noauth

PAGES = {"/admin/users": (200, [{"name": "a"}]), "/admin/wrapped": (200, {"users": [{"name": "a"}]}), "/admin/empty": (200, []),
         "/admin/denied": (401, [{"error": "login"}]), "/admin/soft": (200, {"error": "login required"}), "/admin/html": (200, None)}


@pytest.fixture
def server():
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            status, body = PAGES[self.path]
            if self.headers.get("Authorization"):  # credentials leaked into the anonymous request
                status = 500
            self.send_response(status)
            self.end_headers()
            self.wfile.write(b"<form>login</form>" if body is None else json.dumps(body).encode())

        def log_message(self, *a):
            pass

    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{s.server_port}"
    pb.set_auth(base, {"Authorization": "Bearer x"}, {})  # a configured login must not be used here
    yield base
    s.shutdown()


def test_only_records_returned_without_credentials_count(server):
    got = {p: noauth.probe(server, p, "_noauth") for p in PAGES}
    assert [p for p, v in got.items() if v == "candidate"] == ["/admin/users", "/admin/wrapped"]
    assert noauth.replay(server, noauth.make_exploit("/admin/users", "_noauth"))["exploited"]


def test_admin_get_routes_are_targeted(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM x\nEXPOSE 5000\n")
    (tmp_path / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n@app.get('/api/admin/users')\ndef a(): return []\n"
        "@app.post('/admin/slot')\ndef b(): return []\n@app.get('/administer-dose')\ndef c(): return []\n")
    assert [t[0] for t in scan._targets(tmp_path) if t[2] == "noauth"] == ["/api/admin/users"]


def test_finding_is_reported_and_never_sent_to_a_model(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    store.add_scan_items("r", "abc12345", [("/admin/users", "_noauth", "noauth", "GET", "query", "{}")])
    store.mark_item("r", "abc12345", "/admin/users", "_noauth", "noauth", "candidate")
    monkeypatch.setattr(store, "get_repo", lambda n: {"path": str(tmp_path), "open_prs": 1, "source": "", "branch": "master"})
    out = scan.full_scan("r", complete=lambda *a, **k: pytest.fail("model called"), log=lambda *a: None, enumerate_routes=False, sha="abc12345")
    assert out["fixed"] == 0 and out["waiting"] == 0
    assert any("no credentials" in f.read_text() for f in (tmp_path / "home" / "reports" / "r").glob("*.md"))
