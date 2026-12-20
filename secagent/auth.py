"""Log in to the sandboxed app so protected routes can be tested. Configured in `.secagent.yml`:

auth:
  register:                                   # optional; errors ignored (the user may already exist)
    route: /register/user
    body: json                                # json | form
    fields: {username: scanner, password: pw}
  login:
    route: /login
    body: json
    fields: {username: scanner, password: pw}   # method defaults to POST
  token: "header:Authorization"               # where the token comes back: header:NAME | cookie:NAME | json:a.b
  header: "Authorization: Bearer {token}"     # how to send it (default shown); omit token to rely on cookies only

Never point this at real credentials: the sandbox is a throwaway copy with its own data.
"""
import logging

import httpx

from .playbooks import base as pb

log = logging.getLogger("secagent")


def _call(client: httpx.Client, step: dict) -> httpx.Response:
    fields = step.get("fields", {})
    kw = {"json": fields} if step.get("body", "json") == "json" else {"data": fields}
    return client.request(step.get("method", "POST"), step["route"], timeout=10, **kw)


def _token(resp: httpx.Response, where: str) -> str | None:
    kind, _, name = where.partition(":")
    if kind == "header":
        return resp.headers.get(name)
    if kind == "cookie":
        return resp.cookies.get(name)
    if kind == "json":
        data = resp.json()
        for part in name.split("."):
            data = data[part]
        return str(data)
    return None


def login(base: str, cfg: dict, _first: bool = True) -> bool:
    """Returns True if a session was established. Failure is logged, not raised: unauthenticated scanning
    still works, it just sees less."""
    try:
        with httpx.Client(base_url=base) as c:
            if cfg.get("register") and _first:
                _call(c, cfg["register"])
            r = _call(c, cfg["login"])
            if r.status_code >= 400:
                log.warning("auth: login returned %s; scanning unauthenticated", r.status_code)
                return False
            headers = {}
            if cfg.get("token"):
                tok = _token(r, cfg["token"])
                if not tok:
                    log.warning("auth: no token found at %s; scanning unauthenticated", cfg["token"])
                    return False
                name, _, tmpl = cfg.get("header", "Authorization: Bearer {token}").partition(":")
                headers[name.strip()] = tmpl.strip().replace("{token}", tok)
            pb.set_auth(base, headers, dict(c.cookies))
            pb._RELOGIN[base] = lambda: login(base, cfg, _first=False)
            return True
    except (httpx.HTTPError, KeyError, ValueError) as e:
        log.warning("auth: login failed (%s); scanning unauthenticated", type(e).__name__)
        return False
