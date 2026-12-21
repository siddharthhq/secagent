"""Test fixture ONLY: deliberately vulnerable (SQLi, command injection, reflected/stored XSS, IDOR, SSRF). Never deploy."""
import sqlite3
import subprocess

import os

import requests
from flask import Flask, Response, jsonify, redirect, request

app = Flask(__name__)
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
DB.executemany("INSERT INTO users (name) VALUES (?)", [("alice",), ("bob",)])
PASSWORDS = {"alice": "alicepw", "bob": "bobpw"}
NOTES = {"1": {"owner": "alice", "text": "alice private note"}, "2": {"owner": "bob", "text": "bob private note"}}
COMMENTS = []


@app.post("/api/search")
def api_search():
    q = (request.get_json(silent=True) or {}).get("q", "")
    rows = DB.execute(f"SELECT id, name FROM users WHERE name = '{q}'").fetchall()  # SQLi in a JSON body
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.get("/product/<name>")
def product(name):
    rows = DB.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()  # SQLi in the URL path
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.get("/api/orders")
def orders():
    if not request.headers.get("Authorization", "").startswith("Bearer tok-"):
        return jsonify(error="login required"), 401
    cust = request.args.get("customer", "")
    rows = DB.execute(f"SELECT id, name FROM users WHERE name = '{cust}'").fetchall()  # SQLi, only reachable logged in
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.post("/api/add")
def add_user():
    DB.execute("INSERT INTO users (name) VALUES (?)", ((request.get_json(silent=True) or {}).get("name", "x"),))
    return jsonify(ok=True)


@app.get("/file")
def read_file():
    name = request.args.get("name", "")
    try:
        return Response(open(os.path.join("/app/docs", name)).read(), mimetype="text/plain")  # path traversal
    except OSError:
        return Response("not found", status=404)


@app.get("/go")
def go():
    return redirect(request.args.get("next", "/home"))  # open redirect


@app.get("/home")
def home():
    return "home"


@app.get("/health")
def health():
    return "ok"


@app.get("/user")
def user():
    name = request.args.get("name", "")
    rows = DB.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()  # SQLi
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.get("/ping")
def ping():
    host = request.args.get("host", "")
    out = subprocess.run(f"echo pinging {host}", shell=True, capture_output=True, text=True).stdout  # cmd injection
    return Response(out, mimetype="text/plain")


@app.get("/greet")
def greet():
    return f"<h1>Hello {request.args.get('name', '')}</h1>"  # reflected XSS


@app.post("/login")
def login():
    u, p = request.form.get("username"), request.form.get("password")
    if PASSWORDS.get(u) != p:
        return jsonify(error="bad credentials"), 401
    return jsonify(token=f"tok-{u}")


@app.get("/note")
def note():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer tok-"):
        return jsonify(error="login required"), 401
    n = NOTES.get(request.args.get("id", ""))  # IDOR: never checks that the caller owns the note
    return jsonify(n) if n else (jsonify(error="not found"), 404)


@app.post("/comment")
def post_comment():
    COMMENTS.append(request.form.get("text", ""))
    return jsonify(ok=True)


@app.get("/comments")
def list_comments():
    return "<br>".join(COMMENTS)  # stored XSS: rendered back with no escaping


@app.get("/fetch")
def fetch():
    url = request.args.get("url", "")
    try:
        r = requests.get(url, timeout=3)
        return Response(r.text, mimetype="text/plain")
    except requests.RequestException:  # SSRF: fetches any server-side URL the caller supplies
        return Response("fetch failed", status=400)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
