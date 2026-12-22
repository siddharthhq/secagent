"""Open redirect. The app answers with a 3xx whose Location points at an attacker-chosen host. secagent never follows it, so
nothing is requested from that host."""
from urllib.parse import urlparse

import httpx

from .base import ctx_of, send, with_ctx

NAME, LABEL = "redirect", "open redirect"
EVIL = "evil.example"
PAYLOADS = [f"https://{EVIL}/x", f"//{EVIL}/x", f"/\\{EVIL}/x", f"HTTPS://{EVIL}/x"]
BENIGN = "/home"


def make_exploit(route, param, payload=PAYLOADS[0], legit="/home", cfg=None, ctx=None):
    return with_ctx({"playbook": NAME, "route": route, "param": param, "payload": payload, "legit": legit}, ctx)


def _goes_to_evil(r) -> bool:
    loc = r.headers.get("location", "")
    return 300 <= r.status_code < 400 and urlparse(loc.replace("\\", "/")).hostname == EVIL


def _hit(base, route, param, payload, c):
    return _goes_to_evil(send(base, route, param, payload, **c)) and not _goes_to_evil(send(base, route, param, BENIGN, **c))


def probe(base, route, param, cfg=None, ctx=None) -> str:
    try:
        return "candidate" if any(_hit(base, route, param, p, ctx or {}) for p in PAYLOADS) else "clean"
    except httpx.HTTPError:
        return "skipped"


def replay(base, exploit, cfg=None) -> dict:
    c = ctx_of(exploit)
    hit = _hit(base, exploit["route"], exploit["param"], exploit["payload"], c)
    legit = send(base, exploit["route"], exploit["param"], exploit["legit"], **c)
    return {"exploited": hit, "legit_ok": legit.status_code < 500,
            "summary": f"redirects to attacker host={hit}, legit status={legit.status_code}"}
