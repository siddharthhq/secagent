"""Enumerate HTTP routes and their input parameters from source, deterministically (no LLM).

Each route: {"route", "methods", "params": [names], "locations": {name: query|form|json|path}, "file",
"lines": (first, last) of the handler, "deps": [(file, first, last)] helper functions the handler calls}.

Frameworks: Flask, FastAPI and Django (Python, via ast), Express (JS/TS, via regex), plus OpenAPI 3.x /
Swagger 2.0 spec files already checked into the repo (any language; no running app needed).
shortcut: Express is read with regexes, not a parser, so unusual styles (routes built in loops, router
objects mounted under a prefix) are missed or reported without the prefix.
shortcut: Django view and include() resolution is name/dotted-path based, not a real Python import
resolver (see `_resolve_include`, `_django_view_routes`); see their docstrings for the exact limits.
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
SOURCES = {"args": "query", "values": "query", "form": "form", "GET": "query", "POST": "form"}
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
    out += _django_routes(files)
    return out


# ---------- Django ----------
DJANGO_PATH_FUNCS = {"path", "re_path", "url"}
DJANGO_NAMED_GROUP = re.compile(r"\(\?P<([A-Za-z_]\w*)>[^)]*\)")


def _django_path_to_route(pattern: str) -> str:
    """re_path()/url() regex -> a URL path secagent can send as a real request: named groups
    (?P<name>...) become <name> (the same placeholder syntax path() and Flask already use); a leading
    ^ and trailing $ are stripped.
    shortcut: regex syntax outside a named group (e.g. a bare \\d+ with no (?P<name>...) around it) is
    passed through unchanged and would not form a sendable URL; real Django URLconfs put the matching
    part of the path inside a named group, so this covers the common case."""
    pattern = DJANGO_NAMED_GROUP.sub(lambda m: f"<{m.group(1)}>", pattern)
    if pattern.startswith("^"):
        pattern = pattern[1:]
    if pattern.endswith("$"):
        pattern = pattern[:-1]
    return pattern


def _django_join(prefix: str, seg: str) -> str:
    prefix, seg = prefix.rstrip("/"), seg.lstrip("/")
    joined = f"{prefix}/{seg}" if seg else (prefix or "/")
    return joined if joined.startswith("/") else "/" + joined


def _flatten_list(node) -> list:
    """urlpatterns = [...] or urlpatterns = [...] + other.urlpatterns; only literal list concatenation."""
    if isinstance(node, ast.List):
        return node.elts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_list(node.left) + _flatten_list(node.right)
    return []


def _urlpatterns(tree) -> list | None:
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in n.targets):
            return _flatten_list(n.value)
    return None


def _module_funcs(files) -> dict:
    out: dict[str, list] = {}
    for rel, tree, _ in files:
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.setdefault(node.name, []).append((rel, node))
    return out


def _as_include_dotted(el) -> str | None:
    if not (isinstance(el, ast.Call) and len(el.args) >= 2):
        return None
    view = el.args[1]
    if not (isinstance(view, ast.Call) and view.args and
            getattr(view.func, "id", getattr(view.func, "attr", "")) == "include"):
        return None
    a0 = view.args[0]
    if isinstance(a0, ast.Tuple) and a0.elts:
        a0 = a0.elts[0]
    return _const_str(a0)


def _resolve_include(dotted: str, trees: dict) -> str | None:
    """include("app.urls") -> file, best-effort.
    shortcut: not a real Python import resolver (no sys.path, no namespace/re-exported packages). Tries
    the dotted path turned into a file path relative to the repo root first (app.urls -> app/urls.py);
    if that is not among the parsed files, falls back to any urls.py inside a directory named after the
    dotted path's app segment. An unusual project layout can resolve to the wrong file or to none."""
    candidate = dotted.replace(".", "/") + ".py"
    if candidate in trees:
        return candidate
    parts = dotted.split(".")
    app = parts[-2] if len(parts) >= 2 and parts[-1] == "urls" else parts[-1]
    matches = [r for r in trees if r == f"{app}/urls.py" or r.endswith(f"/{app}/urls.py")]
    return matches[0] if matches else None


def _django_fbv_methods(fn) -> list[str]:
    """Function-based views answer any method unless narrowed by @require_GET / @require_POST /
    @require_http_methods([...]); default GET, same default Flask's bare @app.route uses."""
    for dec in fn.decorator_list:
        call = dec if isinstance(dec, ast.Call) else None
        target = call.func if call else dec
        name = getattr(target, "id", None) or getattr(target, "attr", None)
        if name == "require_GET":
            return ["GET"]
        if name == "require_POST":
            return ["POST"]
        if name == "require_http_methods" and call and call.args and isinstance(call.args[0], (ast.List, ast.Tuple)):
            methods = [v.upper() for e in call.args[0].elts if (v := _const_str(e))]
            if methods:
                return methods
    return ["GET"]


def _django_view_routes(view, full: str, funcs: dict, classes: dict) -> list[dict]:
    if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr == "as_view":
        base = view.func.value  # bare ClassName.as_view() or module-qualified views.ClassName.as_view()
        cname = base.id if isinstance(base, ast.Name) else base.attr if isinstance(base, ast.Attribute) else None
        entry = classes.get(cname) if cname else None
        if not entry:
            return []
        cfile, cls = entry
        out = []
        for m in cls.body:
            if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name in VERBS:
                locs = {p: "path" for p in path_names(full)}
                locs.update({k: v for k, v in _locations(m).items() if k not in locs})
                out.append({"route": full, "methods": [m.name.upper()], "params": sorted(locs),
                            "locations": locs, "file": cfile, "lines": (m.lineno, m.end_lineno), "deps": []})
        return out
    name = view.attr if isinstance(view, ast.Attribute) else view.id if isinstance(view, ast.Name) else None
    if not name or name not in funcs:
        return []
    out = []
    for vfile, fn in funcs[name]:
        locs = {p: "path" for p in path_names(full)}
        locs.update({k: v for k, v in _locations(fn).items() if k not in locs})
        out.append({"route": full, "methods": _django_fbv_methods(fn), "params": sorted(locs),
                    "locations": locs, "file": vfile, "lines": (fn.lineno, fn.end_lineno), "deps": []})
    return out


def _walk_urlpatterns(rel, elts, prefix, trees, url_lists, funcs, classes, visiting: set) -> list[dict]:
    out = []
    for el in elts:
        if not (isinstance(el, ast.Call) and len(el.args) >= 2):
            continue
        fname = getattr(el.func, "id", getattr(el.func, "attr", ""))
        if fname not in DJANGO_PATH_FUNCS:
            continue
        pattern = _const_str(el.args[0])
        if pattern is None:
            continue
        if fname in ("re_path", "url"):
            pattern = _django_path_to_route(pattern)
        full = _django_join(prefix, pattern)
        dotted = _as_include_dotted(el)
        if dotted:
            target = _resolve_include(dotted, trees)
            if target and target in url_lists and target not in visiting:
                out += _walk_urlpatterns(target, url_lists[target], full, trees, url_lists, funcs, classes,
                                          visiting | {target})
            continue
        out += _django_view_routes(el.args[1], full, funcs, classes)
    return out


def _django_routes(files: list[tuple[str, ast.AST, str]]) -> list[dict]:
    """Django urls.py -> views.py, across files: resolves include() chains to build full paths, then
    function-based and class-based views for their params. Not run through a Django settings module, so
    this is pure ast parsing like the rest of this file -- no DB, no app import."""
    trees = {rel: tree for rel, tree, _ in files}
    url_lists = {rel: elts for rel, tree in trees.items() if (elts := _urlpatterns(tree)) is not None}
    if not url_lists:
        return []
    funcs = _module_funcs(files)
    classes = {c.name: (rel, c) for rel, tree, _ in files for c in ast.walk(tree) if isinstance(c, ast.ClassDef)}
    included = set()
    for elts in url_lists.values():
        for el in elts:
            dotted = _as_include_dotted(el)
            target = _resolve_include(dotted, trees) if dotted else None
            if target:
                included.add(target)
    roots = [r for r in url_lists if r not in included] or list(url_lists)
    out = []
    for root in roots:
        out += _walk_urlpatterns(root, url_lists[root], "", trees, url_lists, funcs, classes, {root})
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
