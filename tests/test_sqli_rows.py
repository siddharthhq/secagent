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
