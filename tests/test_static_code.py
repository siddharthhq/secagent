from secagent.static import code


def test_debug_mode_flagged_but_env_guarded_debug_is_not(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\napp.run(host='0.0.0.0', debug=True)\n")
    (tmp_path / "settings.py").write_text(
        'import os\nDEBUG = os.environ.get("DEBUG", "False") == "True"\n')
    got = code.scan(tmp_path)
    rules = {(f["file"], f["playbook"]) for f in got}
    assert ("app.py", "debug-mode-on") in rules
    assert not any(f["file"] == "settings.py" for f in got)  # env-guarded, not a literal True


def test_weak_password_hash_needs_password_context_nearby(tmp_path):
    (tmp_path / "auth.py").write_text(
        "def check(password):\n    hashed = hashlib.sha1(password.encode()).hexdigest()\n    return hashed\n")
    (tmp_path / "cache.py").write_text(
        "def cache_key(value):\n    return hashlib.md5(value.encode()).hexdigest()\n")
    got = code.scan(tmp_path)
    rules = {(f["file"], f["playbook"]) for f in got}
    assert ("auth.py", "weak-password-hash") in rules
    assert not any(f["file"] == "cache.py" for f in got)  # md5 for a cache key, no password context


def test_unsafe_deserialization_flags_variables_not_literals(tmp_path):
    (tmp_path / "loader.py").write_text(
        "import pickle, yaml\n"
        "obj = pickle.loads(request.data)\n"
        "trusted = pickle.loads(b'\\x80\\x04.')\n"
        "cfg = yaml.load(f)\n"
        "safe = yaml.load(f, Loader=yaml.SafeLoader)\n"
        "also_safe = yaml.safe_load(f)\n")
    got = code.scan(tmp_path)
    by_line = {f["line"]: f["playbook"] for f in got}
    assert by_line[2] == "unsafe-pickle-load"
    assert 3 not in by_line  # literal bytes baked into the source, not attacker-controlled
    assert by_line[4] == "unsafe-yaml-load"
    assert 5 not in by_line  # explicit SafeLoader
    assert 6 not in by_line  # yaml.safe_load is always fine


def test_cors_wildcard_only_flagged_with_credentials(tmp_path):
    (tmp_path / "cors_bad.py").write_text(
        "CORS(app, origins='*', supports_credentials=True)\n")
    (tmp_path / "cors_ok.py").write_text(
        "CORS(app, origins='*')\n")
    got = code.scan(tmp_path)
    rules = {(f["file"], f["playbook"]) for f in got}
    assert ("cors_bad.py", "cors-wildcard-with-credentials") in rules
    assert not any(f["file"] == "cors_ok.py" for f in got)  # wildcard alone, no credentials signal


def test_unescaped_html_flags_fetched_fields_only(tmp_path):
    head = "fetch('/api/users').then(r => r.json()).then(us => {\n"
    (tmp_path / "bad.js").write_text(
        head + "let html = `<table>`;\nus.forEach(u => { html += `<td>${u.user_id}</td><td>${u.email || '-'}</td>`; });\nbox.innerHTML = html;\n"
        "card.innerHTML = `<b>${u.name}</b>`;\n})")
    (tmp_path / "ok.js").write_text(
        head + "let html = `<td>${escapeHtml(u.name)}</td><td>${u.id}</td>`;\nbox.innerHTML = html;\nbox.innerHTML = '';\n"
        "box.textContent = `${u.name}`;\n})")
    (tmp_path / "local.js").write_text("box.innerHTML = `<b>${theme.title}</b>`;\n")  # nothing fetched
    got = [f for f in code.scan(tmp_path) if f["playbook"] == "unescaped-html"]
    assert [(f["file"], f["line"]) for f in got] == [("bad.js", 4), ("bad.js", 5)]
    assert "email" in got[0]["proof"] and "user_id" not in got[0]["proof"]


def test_yaml_loader_on_a_later_line_is_seen_and_docs_are_not_code(tmp_path):
    (tmp_path / "a.py").write_text(
        "cfg = yaml.load(\n    open(path()),\n    Loader=yaml.SafeLoader,\n)\n"
        "bad = yaml.load(\n    f,\n)\nother = yaml.load(g, Loader=SafeLoader)\n")
    (tmp_path / "README.md").write_text("Never call pickle.loads(data) or app.run(debug=True).\n")
    assert [(f["file"], f["line"]) for f in code.scan(tmp_path)] == [("a.py", 5)]
