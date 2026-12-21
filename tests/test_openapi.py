"""OpenAPI 3.x / Swagger 2.0 spec-file route import. No Docker, no model: pure static extraction."""
from pathlib import Path

from secagent import routes

FIXTURE = Path(__file__).parent / "fixtures" / "openapiapp"


def by_route(tmp_path, files: dict):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return {(r["route"], r["methods"][0]): r for r in routes.enumerate_routes(tmp_path)}


def test_fixture_has_both_formats_from_two_files():
    r = {(x["route"], x["methods"][0]): x for x in routes.enumerate_routes(FIXTURE)}
    assert r[("/users/{user_id}", "GET")]["locations"] == {"user_id": "path", "verbose": "query"}
    assert r[("/users", "POST")]["locations"] == {"name": "json", "email": "json"}  # $ref to components/schemas
    assert r[("/users", "POST")]["file"] == "openapi.yaml"
    assert r[("/items/{item_id}", "GET")]["locations"] == {"item_id": "path", "q": "query"}
    assert r[("/items", "POST")]["locations"] == {"title": "json", "price": "json"}  # $ref to definitions
    assert r[("/upload", "POST")]["locations"] == {"file_name": "form"}
    assert r[("/items", "POST")]["file"] == "docs/swagger.json"


def test_openapi3_path_param_in_route_line_number(tmp_path):
    r = by_route(tmp_path, {"openapi.yaml": (
        "openapi: '3.0.0'\n"
        "info:\n  title: t\n  version: '1'\n"
        "paths:\n"
        "  /ping:\n"
        "    get:\n"
        "      responses:\n        '200': {}\n"
    )})
    assert r[("/ping", "GET")]["lines"] == (6, 6)
    assert r[("/ping", "GET")]["deps"] == []


def test_swagger2_quoted_json_path_line_number(tmp_path):
    r = by_route(tmp_path, {"swagger.json": (
        '{"swagger": "2.0", "info": {"title": "t", "version": "1"}, "paths": {\n'
        '  "/a": {"get": {}},\n'
        '  "/ping": {"get": {"parameters": [{"name": "x", "in": "query", "type": "string"}]}}\n'
        "}}\n"
    )})
    assert r[("/ping", "GET")]["lines"] == (3, 3)
    assert r[("/ping", "GET")]["locations"] == {"x": "query"}


def test_source_route_wins_over_spec_when_both_describe_it(tmp_path):
    r = by_route(tmp_path, {
        "app.py": "from flask import Flask, request\napp = Flask(__name__)\n"
                  "@app.get('/users')\ndef list_users():\n    return request.args.get('page', '')\n",
        "openapi.yaml": (
            "openapi: '3.0.0'\n"
            "info:\n  title: t\n  version: '1'\n"
            "paths:\n"
            "  /users:\n"
            "    get:\n"
            "      parameters:\n"
            "        - name: nope\n          in: query\n          schema: {type: string}\n"
            "    post: {}\n"
        ),
    })
    assert r[("/users", "GET")]["file"] == "app.py" and r[("/users", "GET")]["locations"] == {"page": "query"}
    assert r[("/users", "POST")]["file"] == "openapi.yaml"  # not claimed by source, spec route kept


def test_malformed_spec_file_is_skipped_not_fatal(tmp_path):
    r = by_route(tmp_path, {"openapi.yaml": "openapi: '3.0.0'\n  not: [valid: yaml\n"})
    assert r == {}


def test_non_spec_yaml_with_openapi_in_name_but_no_paths_key_is_ignored(tmp_path):
    r = by_route(tmp_path, {"openapi-notes.yaml": "title: just some notes\nversion: 1\n"})
    assert r == {}
