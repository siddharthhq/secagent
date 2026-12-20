import httpx
import pytest

from secagent import routes, scan
from secagent.playbooks import base

EXPRESS = """const express = require('express');
const app = express();
const router = express.Router();
app.get('/search', (req, res) => {
  const q = req.query.q;
  db.query(`SELECT * FROM t WHERE n='${q}'`);
});
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  res.json({ ok: true });
});
router.get('/users/:id', (req, res) => { res.send(req.params.id + req.query['fmt']); });
axios.get('/not-a-route');
"""

FASTAPI = """from fastapi import FastAPI, Depends
from pydantic import BaseModel
app = FastAPI()

class Item(BaseModel):
    name: str
    price: float

@app.get("/items/{item_id}")
def read(item_id: int, q: str = None, db=Depends(get_db)):
    return {}

@app.post("/items")
def create(item: Item):
    return item
"""

HELPERS = """from flask import Flask, request
app = Flask(__name__)

def build_query(name):
    return "SELECT * FROM t WHERE n = '" + name + "'"

def wrapper(name):
    return build_query(name)

@app.get("/find")
def find():
    return wrapper(request.args.get("name", ""))

@app.get("/other")
def other():
    return request.args.get("x", "")
"""


def by_route(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return {r["route"]: r for r in routes.enumerate_routes(tmp_path)}


def test_fastapi_annotated_depends_and_models_from_other_files(tmp_path):
    (tmp_path / "models.py").write_text("from sqlmodel import SQLModel\nclass Base(SQLModel):\n    title: str\nclass ItemCreate(Base):\n    pass\n")
    r = by_route(tmp_path, "main.py", "from fastapi import FastAPI, Depends\nfrom typing import Annotated\napp = FastAPI()\n"
        "@app.post('/items')\ndef c(item_in: ItemCreate, form: Annotated[Form, Depends()], q: Annotated[str, 1] = None):\n    pass\n")
    assert r["/items"]["locations"] == {"title": "json", "q": "query"}


def test_express(tmp_path):
    r = by_route(tmp_path, "server.js", EXPRESS)
    assert set(r) == {"/search", "/login", "/users/:id"}  # axios.get is not a route
    assert r["/search"]["locations"] == {"q": "query"} and r["/search"]["methods"] == ["GET"]
    assert r["/login"]["locations"] == {"username": "json", "password": "json"} and r["/login"]["methods"] == ["POST"]
    assert r["/users/:id"]["locations"] == {"id": "path", "fmt": "query"}
    assert r["/search"]["lines"][0] == 4


def test_fastapi(tmp_path):
    r = by_route(tmp_path, "main.py", FASTAPI)
    assert r["/items/{item_id}"]["locations"] == {"item_id": "path", "q": "query"}  # Depends(...) is not input
    assert r["/items"]["locations"] == {"name": "json", "price": "json"} and r["/items"]["methods"] == ["POST"]


def test_helper_edit_maps_to_the_routes_that_use_it(tmp_path):
    r = by_route(tmp_path, "app.py", HELPERS)
    assert {d[1] for d in r["/find"]["deps"]} >= {4, 7}  # build_query and wrapper, transitively
    assert r["/other"]["deps"] == []
    changed = {"app.py": [(5, 5)]}  # a line inside build_query
    assert scan._touched(r["/find"], changed) and not scan._touched(r["/other"], changed)
    assert not scan._touched(r["/find"], {"app.py": [(14, 14)]})  # inside /other only


@pytest.mark.parametrize("route", ["/users/:id", "/items/{item_id}", "/get/<cust_id>", "/get/<int:cust_id>"])
def test_every_placeholder_style_is_filled(monkeypatch, route):
    seen = []
    monkeypatch.setattr(base.httpx, "request", lambda m, url, **kw: seen.append(url) or httpx.Response(200))
    name = routes.path_names(route)[0]
    base.send("http://t", route, name, "A B", loc="path")
    assert seen == ["http://t" + route.replace(route[route.index(next(c for c in "<{:" if c in route)):], "") + "A%20B"]


def test_relogin_once_on_401_and_never_for_explicit_users(monkeypatch):
    b = "http://relogin-test"
    calls = []

    def fake(method, url, **kw):
        calls.append(kw["headers"].get("X"))
        return httpx.Response(401 if kw["headers"].get("X") != "fresh" else 200)

    monkeypatch.setattr(base.httpx, "request", fake)
    base.set_auth(b, {"X": "stale"}, {})
    base._RELOGIN_COUNT.pop(b, None)
    base._RELOGIN[b] = lambda: base.set_auth(b, {"X": "fresh"}, {}) or True
    assert base.send(b, "/r", "p", "v").status_code == 200 and calls == ["stale", "fresh"]

    calls.clear()  # acting as a specific user (IDOR): a 401 is the answer, not a reason to swap identities
    assert base.send(b, "/r", "p", "v", headers={"X": "someone-else"}).status_code == 401 and calls == ["someone-else"]

    base._RELOGIN_COUNT[b] = base.RELOGIN_MAX  # bounded
    base.set_auth(b, {"X": "stale"}, {})
    calls.clear()
    assert base.send(b, "/r", "p", "v").status_code == 401 and calls == ["stale"]


def test_routes_that_could_redirect_requests_off_the_sandbox_are_dropped(tmp_path):
    (tmp_path / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n"
        "@app.get('@evil.com/x')\ndef a(): pass\n@app.get('//evil.com')\ndef b(): pass\n@app.get('/ok')\ndef c(): pass\n")
    assert [r["route"] for r in routes.enumerate_routes(tmp_path)] == ["/ok"]
