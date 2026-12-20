import time
from urllib.parse import quote

import httpx

from ..routes import PATH_PARAM as PLACEHOLDER  # <name>, <int:name>, {name}, :name


def _name(m):
    return next(g for g in m.groups() if g)
SEND_METHODS = ("GET", "POST", "PUT", "PATCH")  # DELETE is never sent, even in a sandbox


_AUTH: dict = {}  # base url -> {"headers": {...}, "cookies": {...}}, set once per sandbox by secagent.auth


_RELOGIN: dict = {}  # base url -> callable that logs in again; RELOGIN_MAX bounds it per sandbox
_RELOGIN_COUNT: dict = {}
RELOGIN_MAX = 3


def _relogin(base: str) -> bool:
    fn = _RELOGIN.get(base)
    if not fn or _RELOGIN_COUNT.get(base, 0) >= RELOGIN_MAX:
        return False
    _RELOGIN_COUNT[base] = _RELOGIN_COUNT.get(base, 0) + 1
    return bool(fn())


def set_auth(base: str, headers: dict, cookies: dict) -> None:
    _AUTH[base] = {"headers": headers, "cookies": cookies}


def slower(base: str, route: str, param: str, benign: str, payload: str, c: dict, gap: float = 2.5) -> bool:
    """Blind proof: the payload makes the app take `gap` seconds longer than a benign value, twice in a row.
    Payloads ask for a 3s sleep and nothing else, so this is non-destructive."""
    def took(v):
        t = time.monotonic()
        send(base, route, param, v, **c)
        return time.monotonic() - t
    return all(took(payload) - took(benign) >= gap for _ in range(2))


def ctx_of(exploit: dict) -> dict:
    """How to deliver the payload: older stored exploits have none, meaning GET + query string."""
    return {"method": exploit.get("method", "GET"), "loc": exploit.get("loc", "query"),
            "others": exploit.get("others") or {}}


def with_ctx(exploit: dict, ctx) -> dict:
    exploit.update(ctx_of(ctx or {}))
    return exploit


def send(base, route, param, value, method="GET", loc="query", others=None, headers=None):
    """One request with `value` in `param`. loc: query | form | json | path. Other known params get a benign
    filler so routes that need several fields still work."""
    others = dict(others or {})
    others.pop(param, None)
    path = route
    if loc == "path":
        path = PLACEHOLDER.sub(lambda m: quote(str(value), safe="") if _name(m) == param else m.group(0), path)
        fields = {}
    else:
        fields = {**others, param: value}
    path = PLACEHOLDER.sub(lambda m: quote(str(others.get(_name(m), "1")), safe=""), path)  # other path params
    def build():
        auth = _AUTH.get(base, {})
        # explicit headers (the IDOR playbook acts as specific users) win over the logged-in session
        return {"headers": {**auth.get("headers", {}), **(headers or {})}, "cookies": auth.get("cookies") or None,
                "timeout": 5}
    kw = build()
    if loc == "json":
        kw["json"] = fields
    elif loc == "form":
        kw["data"] = fields
    else:
        kw["params"] = fields if loc == "query" else {}
    r = httpx.request(method, base + path, **kw)
    # session expired mid-scan: log in again and retry once (never for requests that act as a chosen user)
    if r.status_code == 401 and not headers and _relogin(base):
        extra = {k: kw[k] for k in ("json", "data", "params") if k in kw}
        r = httpx.request(method, base + path, **build(), **extra)
    return r


def get(base, route, param, value, headers=None):  # kept for older callers
    return send(base, route, param, value, headers=headers)
