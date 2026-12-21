"""Deliberately vulnerable. Test fixture for secagent only."""
import os
import sqlite3
import subprocess

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

app = FastAPI()
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
DB.execute("INSERT INTO users (name) VALUES ('alice'), ('bob')")


class Search(BaseModel):
    q: str = ""


@app.get("/user")
def user(name: str = ""):
    rows = DB.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()  # SQL injection
    return [{"id": r[0], "name": r[1]} for r in rows]


@app.post("/search")
def search(body: Search):
    rows = DB.execute(f"SELECT id, name FROM users WHERE name = '{body.q}'").fetchall()  # SQL injection via JSON body
    return [{"id": r[0], "name": r[1]} for r in rows]


@app.get("/greet", response_class=HTMLResponse)
def greet(name: str = ""):
    return f"<h1>Hello {name}</h1>"  # reflected XSS


@app.get("/ping", response_class=PlainTextResponse)
def ping(host: str = ""):
    return subprocess.run(f"echo pinging {host}", shell=True, capture_output=True, text=True).stdout  # command injection


@app.get("/health")
def health():
    return "ok"
