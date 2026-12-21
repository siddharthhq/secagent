import httpx

from secagent.playbooks import sqli


def resp(j):
    return httpx.Response(200, json=j, request=httpx.Request("GET", "http://x"))


def test_rows_counts_lists_wrapped_in_objects():
    assert sqli._rows(resp([1, 2])) == 2
    assert sqli._rows(resp({"result": []})) == 0
    assert sqli._rows(resp({"result": [["admin"]]})) == 1
    assert sqli._rows(resp({"data": {"items": [1, 2, 3]}})) == 3
    assert sqli._rows(resp({"message": "hi"})) is None
    assert sqli._signal(resp({"result": []}), resp({"result": [["admin"], ["u"]]})) == "rows"


def test_shell_and_parser_errors_are_not_sql_errors():
    ok = httpx.Response(200, text="fine", request=httpx.Request("GET", "http://x"))
    for body in ("/bin/sh: 1: Syntax error: Unterminated quoted string", "JSON parse error: unterminated string", "internal server error"):
        assert sqli._signal(ok, httpx.Response(500, text=body, request=httpx.Request("GET", "http://x"))) is None, body
    for body in ("sqlite3.OperationalError: unrecognized token: \"'\"", "You have an error in your SQL syntax near ''", "psycopg2.errors.SyntaxError"):
        assert sqli._signal(ok, httpx.Response(500, text=body, request=httpx.Request("GET", "http://x"))) == "error", body
