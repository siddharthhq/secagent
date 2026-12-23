"""Admin data served with no login: request an admin-named GET route with no credentials and see if records come back.
Report-only (scan.py never sends it to a model): the fix is deciding who counts as an admin, which is the owner's call.
shortcut: needs a JSON response holding at least one record, so an empty table or an HTML admin page is missed;
extend when a real app needs it (an HTML page may just be a login form).
"""
import re

import httpx

from . import base as pb
from ..routes import PATH_PARAM as PLACEHOLDER

NAME, LABEL = "noauth", "admin data without login"
PAYLOADS = [None]  # no payload: the attack is simply not logging in
ADMIN_ROUTE = re.compile(r"(?i)(^|/)admin(istrator)?s?(/|$)")


def _records(r: httpx.Response) -> int:
    """How many records (JSON objects in a list, top level or one level down) an anonymous caller received."""
    if r.status_code != 200:
        return 0
    try:
        data = r.json()
    except ValueError:
        return 0
    lists = [data, *data.values()] if isinstance(data, dict) else [data]
    return max((sum(isinstance(x, dict) for x in v) for v in lists if isinstance(v, list)), default=0)


def _get(base, route) -> httpx.Response:
    return httpx.get(base + PLACEHOLDER.sub("1", route), timeout=5)  # deliberately not pb.send: that logs in


def make_exploit(route, param, payload=None, legit=None, cfg=None, ctx=None):
    return pb.with_ctx({"playbook": NAME, "route": route, "param": param, "payload": None, "legit": None}, ctx)


def probe(base, route, param, cfg=None, ctx=None) -> str:
    try:
        return "candidate" if _records(_get(base, route)) else "clean"
    except httpx.HTTPError:
        return "skipped"


def replay(base, exploit, cfg=None) -> dict:
    r = _get(base, exploit["route"])
    n = _records(r)
    return {"exploited": n > 0, "legit_ok": r.status_code < 500, "summary": f"no credentials sent: HTTP {r.status_code}, {n} record(s) returned"}
