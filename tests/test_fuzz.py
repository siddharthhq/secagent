"""Property/fuzz tests for routes.py extractors and agent/tools.replace_once. Stdlib `random` only
(fixed seed -> reproducible), no new dependency, no Docker, no network. Each loop is a handful of
hundred iterations so the whole file runs in well under a second.
"""
import random
import string

import pytest

from secagent.agent.tools import replace_once
from secagent.routes import PATH_PARAM, enumerate_routes, path_names

SEED = 20261222
VALID_LOCATIONS = {"query", "form", "json", "path"}


def _check_route_invariants(r):
    assert r["route"].startswith("/") and not r["route"].startswith("//")
    assert r["params"] == sorted(set(r["params"]))  # sorted, no duplicates
    assert set(r["locations"].values()) <= VALID_LOCATIONS
    first, last = r["lines"]
    assert isinstance(first, int) and isinstance(last, int) and first <= last


# ---------- enumerate_routes: Flask-shaped random source ----------
WORDS = ["foo", "bar", "baz", "qux", "user", "item", "id", "name", "a1", "under_score", "CamelCase"]
METHOD_CHOICES = ["GET", "POST", "PUT", "DELETE", "PATCH"]


def _rand_ident(rng):
    first = rng.choice(string.ascii_letters + "_")
    rest = "".join(rng.choice(string.ascii_letters + string.digits + "_") for _ in range(rng.randint(0, 8)))
    return first + rest


def _rand_flask_segment(rng):
    kind = rng.choice(["literal", "param", "typed_param", "brace_param"])
    if kind == "literal":
        return rng.choice(WORDS), None
    name = _rand_ident(rng) or "p"
    if kind == "param":
        return f"<{name}>", name
    if kind == "typed_param":
        return f"<{rng.choice(['int', 'string', 'path', 'float'])}:{name}>", name
    return "{" + name + "}", name


def _rand_flask_src(rng):
    nsegs = rng.randint(1, 4)
    segs, path_params = [], []
    for _ in range(nsegs):
        seg, p = _rand_flask_segment(rng)
        segs.append(seg)
        if p:
            path_params.append(p)
    path = "/" + "/".join(segs)
    methods = rng.sample(METHOD_CHOICES, rng.randint(1, 3))
    ws = rng.choice(["", "  ", "\t"])
    fname = "h_" + (_rand_ident(rng) or "x")
    qparam = _rand_ident(rng) or "q"
    src = (
        f"from flask import Flask, request\n"
        f"app = Flask(__name__)\n\n"
        f"@app.route({ws}\"{path}\"{ws}, methods={methods!r})\n"
        f"def {fname}():\n"
        f"    val = request.args.get(\"{qparam}\")\n"
        f"    return str(val)\n"
    )
    return src, path, path_params


def test_enumerate_routes_flask_random_properties(tmp_path):
    rng = random.Random(SEED)
    f = tmp_path / "app.py"
    for _ in range(200):
        src, path, path_params = _rand_flask_src(rng)
        f.write_text(src)
        out = enumerate_routes(tmp_path)
        assert len(out) == 1
        r = out[0]
        _check_route_invariants(r)
        assert r["route"] == path
        for p in path_params:
            assert r["locations"][p] == "path"


# ---------- enumerate_routes: Express-shaped random source ----------
def _rand_express_src(rng):
    nsegs = rng.randint(1, 3)
    segs, path_params = [], []
    for _ in range(nsegs):
        if rng.random() < 0.4:
            name = _rand_ident(rng) or "p"
            segs.append(":" + name)
            path_params.append(name)
        else:
            segs.append(rng.choice(WORDS))
    path = "/" + "/".join(segs)
    method = rng.choice(["get", "post", "put", "patch", "delete"])
    obj = rng.choice(["app", "router", "api"])
    qparam = _rand_ident(rng) or "q"
    ws = rng.choice(["", " ", "  "])
    src = (
        f"const express = require('express');\n"
        f"const {obj} = express();\n"
        f"{obj}.{method}({ws}'{path}'{ws}, (req, res) => {{\n"
        f"  const v = req.query.{qparam};\n"
        f"  res.send(v);\n"
        f"}});\n"
    )
    return src, path, method.upper(), path_params, qparam


def test_enumerate_routes_express_random_properties(tmp_path):
    rng = random.Random(SEED + 1)
    f = tmp_path / "app.js"
    for _ in range(200):
        src, path, method, path_params, qparam = _rand_express_src(rng)
        f.write_text(src)
        out = enumerate_routes(tmp_path)
        assert len(out) == 1
        r = out[0]
        _check_route_invariants(r)
        assert r["route"] == path
        assert r["methods"] == [method]
        assert r["locations"][qparam] == "query"
        for p in path_params:
            assert r["locations"][p] == "path"


# ---------- enumerate_routes: must never raise on malformed/random-garbage Python ----------
GARBAGE_CHARS = list("()[]{}:,.\"'#@=<>+-*/\\\n\t ") + list(string.ascii_letters) + list(string.digits)


def _rand_garbage(rng, n):
    return "".join(rng.choice(GARBAGE_CHARS) for _ in range(n))


def test_enumerate_routes_never_raises_on_garbage_python_source(tmp_path):
    rng = random.Random(SEED + 2)
    f = tmp_path / "bad.py"
    for _ in range(150):
        f.write_text(_rand_garbage(rng, rng.randint(0, 200)))
        out = enumerate_routes(tmp_path)  # must not raise SyntaxError/other; just returns a (possibly empty) list
        assert isinstance(out, list)
        for r in out:
            _check_route_invariants(r)
    # a few specifically nasty, almost-valid snippets
    for snippet in [
        "@app.route(\n",
        "def f(:\n    pass",
        "@app.route('/x', methods=[\n def g():\n",
        "class C(\n",
        "\x00\x01\x02@app.route('/x')",
        "'''unterminated",
    ]:
        f.write_text(snippet)
        out = enumerate_routes(tmp_path)
        assert isinstance(out, list)


# ---------- enumerate_routes: the "//" / no-leading-slash SSRF-via-@host guard ----------
EVIL_PREFIXES = ["", "/", "//", "///", "@evil.com", "/@evil.com", "//evil.com", "evil.com", "\\\\evil.com"]


def test_enumerate_routes_filters_routes_that_could_escape_the_host(tmp_path):
    rng = random.Random(SEED + 3)
    f = tmp_path / "app.py"
    for _ in range(100):
        prefix = rng.choice(EVIL_PREFIXES)
        suffix = "/".join(rng.choice(WORDS) for _ in range(rng.randint(0, 3)))
        path = prefix + suffix
        # a bare '' path isn't a legal single-quoted route string boundary case; keep it non-empty
        if not path:
            path = "x"
        src = (
            f"from flask import Flask\n"
            f"app = Flask(__name__)\n\n"
            f"@app.route({path!r})\n"
            f"def h():\n"
            f"    return 'ok'\n"
        )
        f.write_text(src)
        out = enumerate_routes(tmp_path)
        found_paths = [r["route"] for r in out]
        should_be_visible = path.startswith("/") and not path.startswith("//")
        if should_be_visible:
            assert path in found_paths, f"expected safe route {path!r} to be enumerated"
        else:
            assert path not in found_paths, f"host-escaping route {path!r} leaked through the guard"
        for r in out:
            _check_route_invariants(r)  # re-assert the boundary generically too


# ---------- PATH_PARAM / path_names: random bracket/brace/colon soup ----------
SOUP_CHARS = list("<>{}[]():/_") + list(string.ascii_letters[:6]) + list(string.digits[:4])


def test_path_names_never_raises_and_yields_usable_names(tmp_path):
    rng = random.Random(SEED + 4)
    for _ in range(300):
        s = "".join(rng.choice(SOUP_CHARS) for _ in range(rng.randint(0, 40)))
        names = path_names(s)  # must not raise (StopIteration, IndexError, ...)
        assert isinstance(names, list)
        for n in names:
            assert isinstance(n, str) and n != ""
        # must be usable the same way enumerate_routes uses it, without raising
        locs = {n: "path" for n in names}
        assert sorted(locs) == sorted(set(names))
    # PATH_PARAM itself: finditer must terminate and never raise on adversarial soup
    for _ in range(100):
        s = "".join(rng.choice(SOUP_CHARS) for _ in range(rng.randint(0, 80)))
        matches = list(PATH_PARAM.finditer(s))
        for m in matches:
            assert any(g for g in m.groups())  # at least one usable (non-empty) captured group


# ==================== replace_once ====================
LINE_ALPHABET = string.ascii_letters + string.digits + " .,:;!@#$%^&*()[]{}|\\\"'`~-_=+/<>?"


def _rand_line(rng, maxlen=8):
    return "".join(rng.choice(LINE_ALPHABET) for _ in range(rng.randint(0, maxlen)))


def _expected(src, old, new):
    """Reimplements replace_once's own documented algorithm independently, so the test's ground truth
    isn't just "whatever replace_once computed": normalize src/old/new to \\n, match/count in that
    space, and the caller re-expands to \\r\\n over the final result if src was CRLF."""
    crlf = "\r\n" in src
    return src.replace("\r\n", "\n"), old.replace("\r\n", "\n"), new.replace("\r\n", "\n"), crlf


def _gen_replace_case(rng):
    nl = rng.choice(["\n", "\r\n", ""])
    nlines = rng.randint(0, 4)
    src = (nl if nl else "\n").join(_rand_line(rng) for _ in range(nlines)) if nlines else ""
    mode = rng.random()
    if mode < 0.15:
        old = ""
    elif mode < 0.3 and src:
        old = src
    elif mode < 0.55 and src:
        # slice boundaries must not split a "\r\n" pair in half (that's its own, separately
        # documented quirk below, not what this general property is testing).
        safe = [k for k in range(len(src) + 1) if not (0 < k < len(src) and src[k - 1:k + 1] == "\r\n")]
        i, j = sorted(rng.sample(safe, 2)) if len(safe) >= 2 else (0, len(src))
        old = src[i:j] or _rand_line(rng)
    else:
        old = _rand_line(rng)
    new = _rand_line(rng)
    if nl and rng.random() < 0.3:  # exercise the \n -> file-style normalization in the DOCUMENTED direction
        new = new.replace(" ", "\n") or "\n"
    return src, old, new


def test_replace_once_matches_independently_computed_occurrence_count_and_text(tmp_path):
    rng = random.Random(SEED + 5)
    for _ in range(300):
        src, old, new = _gen_replace_case(rng)
        src_n, old_n, new_n, crlf = _expected(src, old, new)
        expected_count = src_n.count(old_n)
        result = replace_once(src, old, new)
        if expected_count != 1:
            assert isinstance(result, int)
            assert result == expected_count
        else:
            assert isinstance(result, str)
            out_n = src_n.replace(old_n, new_n)
            assert result == (out_n.replace("\n", "\r\n") if crlf else out_n)
            if crlf:  # the whole result keeps CRLF style; no stray lone "\n" anywhere
                assert "\n" not in result.replace("\r\n", "")
            elif "\n" in src:  # the whole result keeps LF style; no CRLF introduced
                assert "\r\n" not in result


@pytest.mark.parametrize("src,old,new", [
    ("", "", "X"),                      # empty src, empty old -> count==1, result == new
    ("", "abc", "X"),                   # empty src, nonempty old -> 0 occurrences
    ("abcabc", "abcabc", "X"),          # old == whole src -> exactly 1 occurrence
    ("a.b*c[d]e", "a.b*c[d]e", "Y"),    # old == whole src, full of regex metacharacters
    (".*+?^$()[]{}|\\", ".*", "Z"),     # old is pure regex metacharacters, not a regex
    ("aaaa", "aa", "Z"),                # overlapping-looking repeats: non-overlapping count semantics
    ("line1\r\nline2\r\nline1\r\n", "line1", "X"),   # 2 occurrences, CRLF file
    ("abc\ndef\n", "xyz", "q"),         # 0 occurrences, LF file
])
def test_replace_once_explicit_edge_cases(src, old, new):
    src_n, old_n, new_n, crlf = _expected(src, old, new)
    expected_count = src_n.count(old_n)
    result = replace_once(src, old, new)
    if expected_count != 1:
        assert result == expected_count
    else:
        out_n = src_n.replace(old_n, new_n)
        assert result == (out_n.replace("\n", "\r\n") if crlf else out_n)


def test_replace_once_old_equal_to_whole_nonempty_src_returns_new_as_replacement():
    rng = random.Random(SEED + 6)
    for _ in range(100):
        src = _rand_line(rng, maxlen=12) or "x"
        new = _rand_line(rng, maxlen=12)
        assert src.count(src) == 1  # sanity: a nonempty string always occurs exactly once in itself
        result = replace_once(src, src, new)
        assert result == new


# Both fixed: replace_once now normalizes src itself (not just old/new) to \n before matching, and only
# re-expands to \r\n over the whole result at the end (see its docstring). No longer xfail.
def test_replace_once_does_not_introduce_crlf_into_an_lf_only_file():
    src = "abc\ndef\n"
    result = replace_once(src, "abc", "x\r\ny")
    assert "\r\n" not in result


def test_replace_once_reports_no_match_rather_than_stranding_a_newline():
    # `old` ends right before the "\n" paired with its "\r": once src is \n-normalized for matching,
    # this old (which still has a bare trailing "\r") correctly matches nothing, rather than performing
    # a partial replace that would strand the paired "\n" and mix line endings in a uniformly-CRLF file.
    src = "AB\r\nCD\r\n"
    old = "AB\r"
    result = replace_once(src, old, "XY")
    assert result == 0
