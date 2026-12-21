"""Pure logic, no Docker/model: the write/read pairing heuristic and its bound in scan._stored_xss_targets."""
from secagent import scan


def _route(route, methods, params=(), locations=None):
    return {"route": route, "methods": methods, "params": list(params), "locations": locations or {},
            "file": "app.py", "lines": (1, 1)}


def test_pairs_every_writer_param_with_every_get_reader_except_itself():
    routes = [
        _route("/comment", ["POST"], ["text"], {"text": "form"}),
        _route("/comments", ["GET"]),
        _route("/health", ["GET"]),
    ]
    items = scan._stored_xss_targets(routes, None)
    assert [(i[0], i[1], i[2]) for i in items] == [("/comment", "text", "stored_xss")] * 2
    import json
    readers = {json.loads(i[5])["_reader"] for i in items}
    assert readers == {"/comments", "/health"}


def test_a_writer_is_never_paired_with_itself_even_if_it_also_answers_get():
    routes = [_route("/item", ["GET", "POST"], ["name"], {"name": "form"})]
    assert scan._stored_xss_targets(routes, None) == []


def test_only_touched_pairs_are_tried_on_an_incremental_scan():
    routes = [
        _route("/comment", ["POST"], ["text"], {"text": "form"}),
        _route("/comments", ["GET"]),
        _route("/other", ["GET"]),
    ]
    changed = {"app.py": [(1, 1)]}  # only lines 1-1 touched: every route here matches, since all are (1, 1)
    assert len(scan._stored_xss_targets(routes, changed)) == 2
    untouched = {"other.py": [(1, 1)]}  # nothing in app.py touched: no pair qualifies
    assert scan._stored_xss_targets(routes, untouched) == []


def test_pairing_search_is_bounded():
    writer = _route("/w", ["POST"], ["a", "b"])
    readers = [_route(f"/r{i}", ["GET"]) for i in range(100)]
    items = scan._stored_xss_targets([writer] + readers, None)
    assert len(items) == scan.STORED_XSS_MAX_PAIRS


def test_a_later_writer_is_not_starved_by_earlier_writers_exhausting_the_cap(monkeypatch):
    """Regression for a real bug (found via tests/fixtures/vulnapp): with a per-writer depth-first search
    order, several uninteresting writers ahead of the real one in file order could burn the whole cap
    before the real pairing was ever tried (/comment was the 4th writer; /login's 2 params alone exceeded
    the old cap of 30 first). Round-robin across writers fixes this."""
    monkeypatch.setattr(scan, "STORED_XSS_MAX_PAIRS", 6)
    routes = [
        _route("/boring1", ["POST"], ["a", "b", "c"]),  # 3 params x many readers: alone exhausts a small cap
        _route("/boring2", ["POST"], ["d", "e", "f"]),
        _route("/comment", ["POST"], ["text"], {"text": "form"}),  # the real writer, 3rd in file order
        *[_route(f"/r{i}", ["GET"]) for i in range(10)],
        _route("/comments", ["GET"]),
    ]
    items = scan._stored_xss_targets(routes, None)
    assert any(i[0] == "/comment" for i in items), "the later writer's pairing must still get tried"
