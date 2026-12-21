"""Enumerate HTTP routes and their input parameters from source, deterministically (no LLM).

Each route: {"route", "methods", "params": [names], "locations": {name: query|form|json|path}, "file",
"lines": (first, last) of the handler, "deps": [(file, first, last)] helper functions the handler calls}.

Frameworks: Flask and FastAPI (Python, via ast), Express (JS/TS, via regex), plus OpenAPI 3.x / Swagger 2.0
spec files already checked into the repo (any language; no running app needed). Django is not read yet.
shortcut: Express is read with regexes, not a parser, so unusual styles (routes built in loops, router
objects mounted under a prefix) are missed or reported without the prefix.
"""
import ast
import json
import re
from pathlib import Path

import yaml

VERBS = {"get", "post", "put", "delete", "patch"}
SKIP = {".git", ".venv", "venv", "node_modules", "tests", "test", "__pycache__", "dist", "build"}
# <name> / <int:name> (Flask), {name} (FastAPI), :name (Express)
PATH_PARAM = re.compile(r"<(?:[^:<>]+:)?([^<>]+)>|\{([^{}:]+)(?::[^{}]*)?\}|(?<=/):([A-Za-z_]\w*)")
SOURCES = {"args": "query", "values": "query", "form": "form"}
SCALARS = {"str", "int", "float", "bool", "None"}
SKIP_ARGS = {"self", "cls", "request", "response", "db", "session", "background_tasks"}


def path_names(path: str) -> list[str]:
    return [next(g for g in m.groups() if g) for m in PATH_PARAM.finditer(path)]


def _const_str(n):
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


def _is_json_source(n) -> bool:
    """request.json  or  request.get_json(...)"""
    return (isinstance(n, ast.Attribute) and n.attr == "json" and isinstance(n.value, ast.Name)) or \
           (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("get_json",))


def _locations(fn) -> dict:
    found: dict = {}
    json_vars = set()
    for n in ast.walk(fn):  # variables holding the parsed JSON body:  data = request.get_json()
        if isinstance(n, ast.Assign) and (_is_json_source(n.value) or (
                isinstance(n.value, ast.BoolOp) and any(_is_json_source(v) for v in n.value.values))):
            json_vars |= {t.id for t in n.targets if isinstance(t, ast.Name)}

    def is_json(base):
        if isinstance(base, ast.BoolOp):  # (request.get_json() or {}).get("q")
            return any(is_json(v) for v in base.values)
        return _is_json_source(base) or (isinstance(base, ast.Name) and base.id in json_vars)

    for n in ast.walk(fn):
        key = loc = None
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args:
            key, base = _const_str(n.args[0]), n.func.value
        elif isinstance(n, ast.Subscript):
            key, base = _const_str(n.slice), n.value
        else:
            continue
        if not key:
            continue
        if isinstance(base, ast.Attribute) and base.attr in SOURCES:
            loc = SOURCES[base.attr]
        elif is_json(base):
            loc = "json"
        if loc:
            found.setdefault(key, loc)
    return found


def _fastapi_params(fn, models: dict, taken: set) -> dict:
    """FastAPI declares inputs in the signature: scalars are query params, pydantic models are the JSON body."""
    found = {}
    args = fn.args.args + fn.args.kwonlyargs
    defaults = [None] * (len(fn.args.args) - len(fn.args.defaults)) + list(fn.args.defaults) + list(fn.args.kw_defaults)
    for a, d in zip(args, defaults):
        if a.arg in taken or a.arg in SKIP_ARGS:
            continue
        if isinstance(d, ast.Call) and getattr(d.func, "id", getattr(d.func, "attr", "")) == "Depends":
            continue
        ann = a.annotation
        if isinstance(ann, ast.Subscript) and getattr(ann.value, "id", "") == "Annotated" and isinstance(ann.slice, ast.Tuple):
            if any(isinstance(m, ast.Call) and getattr(m.func, "id", getattr(m.func, "attr", "")) == "Depends"
                   for m in ann.slice.elts[1:]):
                continue  # dependency, not user input
            ann = ann.slice.elts[0]
        name = ann.id if isinstance(ann, ast.Name) else None
        if name in models:
            found.update({f: "json" for f in models[name]})
        elif name is None or name in SCALARS or isinstance(ann, (ast.Subscript, ast.BinOp, ast.Constant)):
            found[a.arg] = "query"
    return found


def _route_info(dec):
    if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.args):
        return None
    path = _const_str(dec.args[0])
    if path is None:
        return None
    attr = dec.func.attr
    if attr in VERBS:
        return path, [attr.upper()]
    if attr == "route":
        methods = ["GET"]
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                methods = [_const_str(e).upper() for e in kw.value.elts if _const_str(e)]
        return path, methods
    return None


def _calls(fn) -> set[str]:
    out = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            f = n.func
            out.add(f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else "")
    return out - {""}


def _deps(fn, index: dict, depth: int = 3, cap: int = 40) -> list[tuple]:
    """Repo functions the handler calls, transitively (by name). A change inside one of them affects this route.

    shortcut: matched by function name, not resolved through imports, so two functions with the same name in
    different files are both counted (a few extra re-tests, never a missed one).
    """
    seen, frontier, out = {fn.name}, _calls(fn), []
    for _ in range(depth):
        nxt = set()
        for name in sorted(frontier - seen):
            seen.add(name)
            for file, start, end, calls in index.get(name, []):
                out.append((file, start, end))
                nxt |= calls
            if len(out) >= cap:
                return out
        frontier = nxt
    return out


def _python_routes(files: list[tuple[str, ast.AST, str]]) -> list[dict]:
    index: dict[str, list] = {}
    for rel, tree, _ in files:
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                index.setdefault(fn.name, []).append((rel, fn.lineno, fn.end_lineno, _calls(fn)))
    out = []
    classes = {c.name: c for _, tree, _ in files for c in ast.walk(tree) if isinstance(c, ast.ClassDef)}

    def fields(c, seen=()):
        """Annotated fields of a model class plus its parents' ; None if it is not a pydantic/SQLModel model."""
        out, model = [], False
        for b in c.bases:
            n = getattr(b, "id", getattr(b, "attr", ""))
            if n in ("BaseModel", "SQLModel"):
                model = True
            elif n in classes and n not in seen:
                f = fields(classes[n], seen + (c.name,))
                if f is not None:
                    model, out = True, out + f
        own = [s.target.id for s in c.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
        return out + own if model else None

    models = {n: f for n, c in classes.items() if (f := fields(c)) is not None}
    for rel, tree, src in files:
        fastapi = "fastapi" in src
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in fn.decorator_list:
                info = _route_info(dec)
                if not info:
                    continue
                locs = {p: "path" for p in path_names(info[0])}
                locs.update({k: v for k, v in _locations(fn).items() if k not in locs})
                if fastapi:
                    locs.update({k: v for k, v in _fastapi_params(fn, models, set(locs)).items() if k not in locs})
                deps = [d for d in _deps(fn, index) if not (d[0] == rel and d[1] == fn.lineno)]
                out.append({"route": info[0], "methods": info[1], "params": sorted(locs), "locations": locs,
                            "file": rel, "lines": (fn.lineno, fn.end_lineno), "deps": deps})
    return out


# ---------- Express ----------
EXPRESS_ROUTE = re.compile(
    r"""\b(?:app|router|api|server|\w*Router|\w*App)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*(['"`])(/[^'"`]*)\2""")
EXPRESS_INPUT = re.compile(r"\breq\.(query|body|params)(?:\.(\w+)|\[\s*['\"](\w+)['\"]\s*\])")
EXPRESS_DESTRUCT = re.compile(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*req\.(query|body|params)\b")
EXPRESS_LOC = {"query": "query", "body": "json", "params": "path"}


def _express_routes(rel: str, text: str) -> list[dict]:
    matches = list(EXPRESS_ROUTE.finditer(text))
    out = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else min(len(text), m.start() + 6000)
        body = text[m.start():end]
        locs = {p: "path" for p in path_names(m.group(3))}
        for kind, a, b in EXPRESS_INPUT.findall(body):
            if (a or b):
                locs.setdefault(a or b, EXPRESS_LOC[kind])
        for names, kind in EXPRESS_DESTRUCT.findall(body):
            for n in names.split(","):
                n = n.split(":")[0].split("=")[0].strip()
                if n.isidentifier():
                    locs.setdefault(n, EXPRESS_LOC[kind])
        first = text.count("\n", 0, m.start()) + 1
        out.append({"route": m.group(3), "methods": [m.group(1).upper()], "params": sorted(locs), "locations": locs,
                    "file": rel, "lines": (first, first + body.count("\n")), "deps": []})
    return out


# ---------- OpenAPI 3.x / Swagger 2.0 ----------
SPEC_NAME = re.compile(r"openapi|swagger", re.I)


def _spec_line(text: str, path: str) -> int:
    """Line number of a path's key in the raw spec text (quoted or not); 1 if not found.
    shortcut: a plain text match, not YAML/JSON source positions, so a path string that recurs
    elsewhere (e.g. in a description) could match the wrong line. (1, 1) would also be acceptable."""
    pat = re.compile(r"""^\s*(['"]?)""" + re.escape(path) + r"""\1\s*:""")
    for i, line in enumerate(text.splitlines(), 1):
        if pat.match(line):
            return i
    return 1


def _resolve_ref(ref, doc: dict):
    """$ref within the SAME document only: '#/components/schemas/X' or '#/definitions/X' etc.
    shortcut: one level; a $ref found inside the resolved node is returned as-is, not followed again."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node = doc
    for part in ref[2:].split("/"):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _resolve_param(p, doc: dict) -> dict:
    if isinstance(p, dict) and "$ref" in p:
        return _resolve_ref(p["$ref"], doc) or {}
    return p if isinstance(p, dict) else {}


def _schema_fields(schema, doc: dict) -> list[str]:
    if not isinstance(schema, dict):
        return []
    if "$ref" in schema:
        schema = _resolve_ref(schema["$ref"], doc) or {}
    return list(schema.get("properties", {})) if isinstance(schema, dict) else []


def _op_params(item: dict, op: dict, doc: dict) -> list[dict]:
    shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
    own = op.get("parameters") if isinstance(op.get("parameters"), list) else []
    return [_resolve_param(p, doc) for p in shared + own]


def _openapi3_routes(doc: dict, rel: str, text: str) -> list[dict]:
    out = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        line = _spec_line(text, path)
        for method in VERBS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            locs = {p: "path" for p in path_names(path)}
            for p in _op_params(item, op, doc):
                name, where = p.get("name"), p.get("in")
                if name and where in ("query", "path"):
                    locs.setdefault(name, where)
            content = ((op.get("requestBody") or {}).get("content") or {})
            for f in _schema_fields((content.get("application/json") or {}).get("schema"), doc):
                locs.setdefault(f, "json")
            for f in _schema_fields((content.get("application/x-www-form-urlencoded") or {}).get("schema"), doc):
                locs.setdefault(f, "form")
            out.append({"route": path, "methods": [method.upper()], "params": sorted(locs), "locations": locs,
                        "file": rel, "lines": (line, line), "deps": []})
    return out


def _swagger2_routes(doc: dict, rel: str, text: str) -> list[dict]:
    out = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        line = _spec_line(text, path)
        for method in VERBS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            locs = {p: "path" for p in path_names(path)}
            for p in _op_params(item, op, doc):
                name, where = p.get("name"), p.get("in")
                if name and where in ("query", "path"):
                    locs.setdefault(name, where)
                elif name and where == "formData":
                    locs.setdefault(name, "form")
                elif where == "body":
                    for f in _schema_fields(p.get("schema"), doc):
                        locs.setdefault(f, "json")
            out.append({"route": path, "methods": [method.upper()], "params": sorted(locs), "locations": locs,
                        "file": rel, "lines": (line, line), "deps": []})
    return out


def _parse_spec(f: Path):
    try:
        text = f.read_text()
        doc = json.loads(text) if f.suffix == ".json" else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError, UnicodeDecodeError, ValueError):
        return None, None
    return (doc, text) if isinstance(doc, dict) and isinstance(doc.get("paths"), dict) else (None, None)


def _openapi_routes(repo: Path) -> list[dict]:
    out = []
    for f in sorted(repo.rglob("*")):
        rel_parts = f.relative_to(repo).parts
        if not f.is_file() or SKIP & set(rel_parts) or f.suffix not in (".yaml", ".yml", ".json") \
                or not SPEC_NAME.search(f.name):
            continue
        doc, text = _parse_spec(f)
        if doc is None:
            continue
        rel = str(f.relative_to(repo))
        version = doc.get("openapi")
        if isinstance(version, str) and version.startswith("3"):
            out += _openapi3_routes(doc, rel, text)
        elif str(doc.get("swagger")) == "2.0":
            out += _swagger2_routes(doc, rel, text)
    return out


def enumerate_routes(repo: Path) -> list[dict]:
    repo, py, out = Path(repo), [], []
    for f in sorted(repo.rglob("*")):
        rel_parts = f.relative_to(repo).parts
        if not f.is_file() or SKIP & set(rel_parts):
            continue
        rel = str(f.relative_to(repo))
        try:
            if f.suffix == ".py":
                text = f.read_text()
                py.append((rel, ast.parse(text), text))
            elif f.suffix in (".js", ".mjs", ".cjs", ".ts") and not f.name.endswith(".d.ts"):
                out += _express_routes(rel, f.read_text())
        except (SyntaxError, UnicodeDecodeError, ValueError):
            continue
    source = _python_routes(py) + out
    # a spec file can describe routes already found in source; source wins there (it is more precise)
    claimed = {(r["route"], m) for r in source for m in r["methods"]}
    spec = [r for r in _openapi_routes(repo) if not any((r["route"], m) in claimed for m in r["methods"])]
    # a route not starting with "/" could turn base+route into a request to another host ("@evil.com/x")
    return [r for r in source + spec if r["route"].startswith("/") and not r["route"].startswith("//")]
