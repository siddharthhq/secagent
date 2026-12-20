"""Test fixture ONLY: a deliberately vulnerable app (SQL injection in /user). Never deploy."""
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def db():
    c = sqlite3.connect(":memory:", check_same_thread=False)
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, secret TEXT)")
    c.executemany(
        "INSERT INTO users (name, secret) VALUES (?, ?)",
        [("alice", "alice-secret"), ("bob", "bob-secret")],
    )
    return c


DB = db()


@app.get("/health")
def health():
    return "ok"


@app.get("/user")
def user():
    name = request.args.get("name", "")
    # VULNERABLE: string-built query
    rows = DB.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()
    return jsonify([{"id": r[0], "name": r[1]} for r in rows])


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
