"""SSRF comparison logic against small in-process apps (no Docker needed)."""
import httpx
import pytest

from secagent.playbooks import ssrf
from secagent.runner.detect import RunSpec


def _probe(monkeypatch, app, port=5000):
    monkeypatch.setattr(ssrf, "send", lambda base, route, param, value, **c: httpx.Response(200, text=app(value)))
    return ssrf.probe("http://x", "/r", "p", RunSpec(port=port, health_path="/"))


@pytest.mark.parametrize("limit", range(15, 30))
def test_a_column_length_limit_is_not_a_fetch(monkeypatch, limit):  # 20 was the real false positive
    assert _probe(monkeypatch, lambda v: "saved" if len(v) <= limit else "Data too long") == "clean"


def test_duplicate_row_errors_and_echoes_are_not_a_fetch(monkeypatch):
    seen = []
    assert _probe(monkeypatch, lambda v: "saved" if not seen and not seen.append(v) else "Duplicate entry") == "clean"
    assert _probe(monkeypatch, lambda v: f"hello {v}") == "clean"


def test_looking_up_rows_saved_by_earlier_probes_is_not_a_fetch(monkeypatch):
    rows = ["http://127.0.0.1:5001/", "http://127.0.0.1:5000/", "http://127.0.0.1:5001/"]  # the closed port is asked twice
    assert _probe(monkeypatch, lambda v: str([r for r in rows if r == v])) == "clean"


@pytest.mark.parametrize("port", [80, 5000, 9999])
def test_a_real_fetch_is_still_found(monkeypatch, port):
    fetch = lambda v: "ok" if v == f"http://127.0.0.1:{port}/" else f"<Conn at 0x{id(object()):x}> {v} refused"  # noqa: E731
    assert _probe(monkeypatch, fetch, port) == "candidate"
    assert len(ssrf._closed(f"http://127.0.0.1:{port}/health")) == len(f"http://127.0.0.1:{port}/health")
