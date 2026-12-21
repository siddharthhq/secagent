"""A small app written safely on purpose: parameterized SQL, escaped output, no shell. secagent must report nothing here."""
import sqlite3

from flask import Flask, jsonify, request
from markupsafe import escape

app = Flask(__name__)
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
DB.execute("INSERT INTO users (name) VALUES ('alice'), ('bob')")


@app.get("/user")
def user():
    rows = DB.execute("SELECT id, name FROM users WHERE name = ?", (request.args.get("name", ""),)).fetchall()
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


@app.get("/greet")
def greet():
    return f"<h1>Hello {escape(request.args.get('name', ''))}</h1>"


@app.post("/echo")
def echo():
    return jsonify(message=str((request.get_json(silent=True) or {}).get("text", ""))[:100])


@app.get("/health")
def health():
    return "ok"
