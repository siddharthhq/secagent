"""Blind probes against a tiny local Flask app (no Docker): one endpoint runs a real shell and prints nothing,
one fakes a MySQL SLEEP, one is safe, plus boolean-blind SQLi (SQLite, no error text, no timing) and
login-bypass SQLi (a route that answers 401 for both a wrong password and a naive payload)."""
import subprocess
import sys
import time

import httpx
import pytest

from secagent.playbooks import cmdi, sqli

APP = '''
import sqlite3, subprocess, time, re
from flask import Flask, request
app = Flask(__name__)

def db():
    c = sqlite3.connect(":memory:", check_same_thread=False)
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    c.execute("INSERT INTO users (name) VALUES (?)", ("alice",))
    c.execute("CREATE TABLE creds (username TEXT, password TEXT)")
    c.execute("INSERT INTO creds (username, password) VALUES (?, ?)", ("admin", "s3cr3t"))
    return c

DB = db()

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

@app.get("/blind-bool")
def blind_bool():
    # no SQL error text (caught), no timing side channel: only a boolean-blind oracle ("found"/"not found")
    name = request.args.get("name", "")
    try:
        rows = DB.execute(f"SELECT id FROM users WHERE name = \\'{name}\\'").fetchall()
    except sqlite3.Error:
        return "error", 200
    return ("found" if rows else "not found"), 200

@app.post("/login")
def login():
    # vulnerable: string-built query, bypassable with a single comment-out payload in username alone
    u, p = request.form.get("username", ""), request.form.get("password", "")
    row = DB.execute(f"SELECT username FROM creds WHERE username = \\'{u}\\' AND password = \\'{p}\\'").fetchone()
    return ("ok", 200) if row else ("no", 401)

@app.post("/login2")
def login2():
    # vulnerable, but strips "--": a naive or single-field comment payload now fails; only injecting the
    # tautology into BOTH username and password (operator precedence) still bypasses it
    u = request.form.get("username", "").replace("--", "")
    p = request.form.get("password", "").replace("--", "")
    row = DB.execute(f"SELECT username FROM creds WHERE username = \\'{u}\\' AND password = \\'{p}\\'").fetchone()
    return ("ok", 200) if row else ("no", 401)

@app.post("/login3")
def login3():
    # safe: parameterized, must not be flagged by any of the above
    u, p = request.form.get("username", ""), request.form.get("password", "")
    row = DB.execute("SELECT username FROM creds WHERE username = ? AND password = ?", (u, p)).fetchone()
    return ("ok", 200) if row else ("no", 401)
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


def test_boolean_blind_sqli_is_found_with_no_error_text_and_no_timing(url):
    """/blind-bool leaks nothing: no SQL error text (it is caught) and no timing difference. Only the
    TRUE/FALSE divergence against the benign baseline can prove it."""
    assert sqli.probe(url, "/blind-bool", "name") == "candidate"
    r = sqli.replay(url, sqli.make_exploit("/blind-bool", "name", sqli.TRUE_PAYLOAD, "alice"))
    assert r["exploited"] and r["legit_ok"]
    assert "boolean" in r["summary"] or "status" in r["summary"]


def test_safe_route_rejects_boolean_payloads_too(url):
    assert sqli.probe(url, "/safe", "name") == "clean"


LOGIN_CTX = {"method": "POST", "loc": "form", "others": {"password": "wrong"}}


def test_login_bypass_via_single_field_comment(url):
    """/login: a wrong password gets 401, and so does the naive (uncommented) payload - only the comment-out
    payload in the username field alone flips it to 200. The existing 'status' signal catches this once the
    comment-out payload is tried."""
    assert sqli.probe(url, "/login", "username", ctx=LOGIN_CTX) == "candidate"
    r = sqli.replay(url, sqli.make_exploit("/login", "username", sqli.TRUE_PAYLOAD, "admin", ctx=LOGIN_CTX))
    assert r["exploited"] and "status" in r["summary"]


def test_login_bypass_needs_both_fields_when_comment_is_stripped(url):
    """/login2 strips "--", so the single-field comment-out payload is neutralized: username alone still needs
    the real password to match. Only injecting the (comment-free) tautology into both username and password at
    once bypasses it, via operator precedence across the two fields - the new _login_bypass check."""
    assert sqli.probe(url, "/login2", "username", ctx=LOGIN_CTX) == "candidate"
    r = sqli.replay(url, sqli.make_exploit("/login2", "username", sqli.TRUE_PAYLOAD, "admin", ctx=LOGIN_CTX))
    assert r["exploited"] and "login-bypass" in r["summary"]


def test_parameterized_login_is_not_flagged(url):
    """/login3 is the same shape (wrong password -> 401, naive payload -> 401) but uses a parameterized query:
    none of the boolean, status or login-bypass checks may fire."""
    assert sqli.probe(url, "/login3", "username", ctx=LOGIN_CTX) == "clean"
