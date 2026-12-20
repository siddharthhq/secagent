from pathlib import Path

from secagent.agent.tools import ToolBox

FIXTURE = Path(__file__).parent / "fixtures" / "vulnapp"


def box():
    return ToolBox(FIXTURE, spec=None, base_url="http://unused")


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
