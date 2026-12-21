from pathlib import Path

from secagent.agent.tools import SPECS, ToolBox

FIXTURE = Path(__file__).parent / "fixtures" / "vulnapp"
JWT_FIXTURE = Path(__file__).parent / "fixtures" / "jwtapp"


def box():
    return ToolBox(FIXTURE, spec=None, base_url="http://unused")


def test_run_playbook_schema_lists_jwt():
    spec = next(s for s in SPECS if s["name"] == "run_playbook")
    assert "jwt" in spec["parameters"]["properties"]["playbook"]["enum"]


def test_jwt_ctx_seeded_even_for_routes_with_no_params():
    # /admin and /health have no params, so only the jwt route-level seeding reaches them.
    b = ToolBox(JWT_FIXTURE, spec=None, base_url="http://unused")
    try:
        assert b.ctx[("/admin", "_jwt")] == {"method": "GET", "loc": "query", "others": {}}
        assert b.ctx[("/health", "_jwt")] == {"method": "GET", "loc": "query", "others": {}}
    finally:
        b.cleanup()


def test_read_file_pages_and_numbers():
    b = box()
    try:
        first = b.dispatch("read_file", {"path": "app.py", "limit": 5})
        assert first.startswith("1: ") and "[lines 1-5 of" in first
        later = b.dispatch("read_file", {"path": "app.py", "offset": 40, "limit": 3})
        assert later.startswith("40: ")
    finally:
        b.cleanup()


def test_search_code_finds_sinks_and_is_confined():
    b = box()
    try:
        out = b.dispatch("search_code", {"pattern": r"shell=True"})
        assert out.startswith("app.py:") and "shell=True" in out
        assert b.dispatch("search_code", {"pattern": "zzz-nothing-zzz"}) == "no matches"
        assert b.dispatch("read_file", {"path": "../../etc/passwd"}).startswith("error")
    finally:
        b.cleanup()


def test_http_request_tool_refuses_paths_that_change_the_host(tmp_path):
    from secagent.agent.tools import ToolBox
    box = ToolBox.__new__(ToolBox)
    box.base = "http://127.0.0.1:1"
    assert box.t_http_request("@evil.com/x").startswith("error")
    assert box.t_http_request("//evil.com/x").startswith("error")


def test_toolbox_refuses_to_leak_a_symlinked_host_file(tmp_path):
    """A repo can ship a symlink to a real file outside it (e.g. pointing at ~/.secagent/keys.env). The
    copy into the work tree must preserve it as a symlink, not dereference it, so the existing path
    containment check (and the search_code walk) actually sees and rejects the escape."""
    secret = tmp_path / "host-secret.txt"
    secret.write_text("TOPSECRET-VALUE")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n")
    (repo / "leak.txt").symlink_to(secret)
    b = ToolBox(repo, spec=None, base_url="http://unused")
    try:
        assert b.dispatch("read_file", {"path": "leak.txt"}).startswith("error")
        assert b.dispatch("search_code", {"pattern": "TOPSECRET"}) == "no matches"
    finally:
        b.cleanup()


def test_safe_blocks_a_different_case_git_path():
    # macOS's default filesystem is case-insensitive; a lexical ".git" check must still catch ".GIT".
    b = box()
    try:
        assert b.dispatch("read_file", {"path": ".GIT/config"}).startswith("error")
    finally:
        b.cleanup()
