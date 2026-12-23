"""SSRF (server-side request forgery). The sandbox network has no egress (see runner/sandbox.py: the target
container sits on a Docker `--internal` network), so there is no real external host to prove a callback
against. The only approved proof target, per AGENTS.md, is the sandbox's own health endpoint: point the
candidate param at `http://127.0.0.1:<port><health_path>`. That address is the target container's own
loopback, always reachable from inside it regardless of the network's egress restriction, and distinct from
the sandbox's externally-mapped base URL (`base`), which is a different, host-side port.

Proof: the app's response to that URL differs from its response to the same URL on a closed port, asked both before
and after. The two URLs have the same length and path, so a column limit or validation treats them alike, and the
two closed-port answers must agree, so a change of state (say, a duplicate-row error) is not taken for a fetch.

shortcut: cfg must be the repo's RunSpec (for .port/.health_path); plumbed in like idor's cfg, see scan.py.
"""
import re

import httpx

from .base import ctx_of, send, with_ctx

NAME, LABEL = "ssrf", "server-side request forgery (SSRF)"
PAYLOADS = [None]  # the payload URL is built from cfg (the sandbox's own port/health path), not a fixed string
# A real hostname (e.g. https://example.com) needs a DNS lookup first, and DNS has no egress to resolve
# through here either -- it doesn't fail fast like a refused TCP connect does, it hangs until the
# resolver's own (much longer) timeout, past the app's and our own request timeouts. An IP literal to
# another closed local port skips DNS entirely and fails fast, which is all a
# "legit" check here needs: proof the route doesn't 5xx/hang on an ordinary input.
LEGIT = "http://127.0.0.1:2/"


def _target_url(cfg) -> str:
    port = getattr(cfg, "port", 8000)
    health = getattr(cfg, "health_path", "/health")
    return f"http://127.0.0.1:{port}{health}"


def make_exploit(route, param, payload=None, legit=LEGIT, cfg=None, ctx=None):
    return with_ctx({"playbook": NAME, "route": route, "param": param, "payload": _target_url(cfg), "legit": legit}, ctx)


def _closed(url: str) -> str:
    """The same URL on the neighbouring port, where nothing listens. Flipping the last bit keeps the digit count."""
    u = httpx.URL(url)
    return str(u.copy_with(port=(u.port or 80) ^ 1))


def _shape(r: httpx.Response) -> tuple:
    # numbers and object addresses differ between any two requests (ports, row ids, times); they prove nothing
    return r.status_code, re.sub(r"0x[0-9a-f]+|\d+", "#", r.text)


def _hit(url, before, real, after) -> bool:
    if url in real.text and _closed(url) in after.text:
        return False  # each answer hands back the string we sent (an echo, or rows saved by an earlier probe), not a fetched page
    return real.status_code < 400 and _shape(before) == _shape(after) != _shape(real)


def _ask(base, route, param, url, c) -> list:
    return [send(base, route, param, u, **c) for u in (_closed(url), url, _closed(url))]


def probe(base, route, param, cfg=None, ctx=None) -> str:
    if cfg is None:
        return "skipped"
    c = ctx_of(ctx or {})
    try:
        url = _target_url(cfg)
        return "candidate" if _hit(url, *_ask(base, route, param, url, c)) else "clean"
    except httpx.HTTPError:
        return "skipped"


def replay(base, exploit, cfg=None) -> dict:
    c = ctx_of(exploit)
    before, real, after = _ask(base, exploit["route"], exploit["param"], exploit["payload"], c)
    legit = send(base, exploit["route"], exploit["param"], exploit["legit"], **c)
    exploited = _hit(exploit["payload"], before, real, after)
    return {"exploited": exploited, "legit_ok": legit.status_code < 500,
            "summary": f"fetch of sandbox health endpoint={real.status_code}, fetch of a closed port={after.status_code}, "
                       f"legit={legit.status_code}"}
