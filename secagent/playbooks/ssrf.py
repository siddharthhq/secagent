"""SSRF (server-side request forgery). The sandbox network has no egress (see runner/sandbox.py: the target
container sits on a Docker `--internal` network), so there is no real external host to prove a callback
against. The only approved proof target, per AGENTS.md, is the sandbox's own health endpoint: point the
candidate param at `http://127.0.0.1:<port><health_path>`. That address is the target container's own
loopback, always reachable from inside it regardless of the network's egress restriction, and distinct from
the sandbox's externally-mapped base URL (`base`), which is a different, host-side port.

Proof: the app's response to that URL differs from its response to a value that cannot be fetched (a closed
local port) -- same comparison shape as every other playbook's hit/no-hit check.

shortcut: cfg must be the repo's RunSpec (for .port/.health_path); plumbed in like idor's cfg, see scan.py.
"""
import httpx

from .base import ctx_of, send, with_ctx

NAME, LABEL = "ssrf", "server-side request forgery (SSRF)"
PAYLOADS = [None]  # the payload URL is built from cfg (the sandbox's own port/health path), not a fixed string
UNREACHABLE = "http://127.0.0.1:1/"  # a closed local port: any fetch of this must fail
# A real hostname (e.g. https://example.com) needs a DNS lookup first, and DNS has no egress to resolve
# through here either -- it doesn't fail fast like a refused TCP connect does, it hangs until the
# resolver's own (much longer) timeout, past the app's and our own request timeouts. An IP literal to
# another closed local port skips DNS entirely and fails just as fast as UNREACHABLE, which is all a
# "legit" check here needs: proof the route doesn't 5xx/hang on an ordinary input.
LEGIT = "http://127.0.0.1:2/"


def _target_url(cfg) -> str:
    port = getattr(cfg, "port", 8000)
    health = getattr(cfg, "health_path", "/health")
    return f"http://127.0.0.1:{port}{health}"


def make_exploit(route, param, payload=None, legit=LEGIT, cfg=None, ctx=None):
    return with_ctx({"playbook": NAME, "route": route, "param": param, "payload": _target_url(cfg), "legit": legit}, ctx)


def _hit(payload_url, real, fake) -> bool:
    # Reflection guard: a route that just echoes its input back (e.g. a /echo endpoint) will also show
    # a real/fake difference, since the two inputs are different strings -- but that's proof of nothing.
    # If each response contains the literal URL we SENT for that case, the app never fetched anything,
    # it just handed our own string back to us.
    if payload_url in real.text and UNREACHABLE in fake.text:
        return False
    return real.status_code < 400 and (real.status_code != fake.status_code or real.text != fake.text)


def probe(base, route, param, cfg=None, ctx=None) -> str:
    if cfg is None:
        return "skipped"
    c = ctx_of(ctx or {})
    try:
        url = _target_url(cfg)
        real = send(base, route, param, url, **c)
        fake = send(base, route, param, UNREACHABLE, **c)
        return "candidate" if _hit(url, real, fake) else "clean"
    except httpx.HTTPError:
        return "skipped"


def replay(base, exploit, cfg=None) -> dict:
    c = ctx_of(exploit)
    real = send(base, exploit["route"], exploit["param"], exploit["payload"], **c)
    fake = send(base, exploit["route"], exploit["param"], UNREACHABLE, **c)
    legit = send(base, exploit["route"], exploit["param"], exploit["legit"], **c)
    exploited = _hit(exploit["payload"], real, fake)
    return {"exploited": exploited, "legit_ok": legit.status_code < 500,
            "summary": f"fetch of sandbox health endpoint={real.status_code}, fetch of a closed port={fake.status_code}, "
                       f"legit={legit.status_code}"}
