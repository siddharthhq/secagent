"""IDOR / broken object-level authorization. Needs two real accounts, declared in .secagent.yml:

idor:
  login: {route: /login, user_field: username, pass_field: password}   # POST form -> JSON {"token": ...}
  param: id                                                           # query param holding the object id
  users:
    - {username: alice, password: pw, owns: {"/note": ["1"]}}
    - {username: bob,   password: pw, owns: {"/note": ["2"]}}

Proof: bob can fetch alice's object and gets exactly what alice gets.
shortcut: bearer-token login only; cookie/session login comes when a real repo needs it.
"""
import httpx

from .base import ctx_of, send, with_ctx

NAME, LABEL = "idor", "insecure direct object reference (IDOR)"
PAYLOADS = [None]  # no payload: the attack is using another user's valid id


def _token(base, cfg, user):
    lg = cfg["login"]
    r = httpx.post(base + lg["route"], data={lg.get("user_field", "username"): user["username"],
                                              lg.get("pass_field", "password"): user["password"]}, timeout=5)
    r.raise_for_status()
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _pair(cfg, route):
    owners = [u for u in cfg["users"] if route in u.get("owns", {})]
    if len(owners) < 2:
        return None
    return owners[0], owners[1]  # victim, attacker


def make_exploit(route, param, payload=None, legit=None, cfg=None, ctx=None):
    victim, attacker = _pair(cfg, route)
    return with_ctx({"playbook": NAME, "route": route, "param": param, "payload": None, "legit": None,
                     "victim": victim["username"], "attacker": attacker["username"],
                     "object_id": victim["owns"][route][0]}, ctx)


def replay(base, exploit, cfg=None) -> dict:
    users = {u["username"]: u for u in cfg["users"]}
    v_h, a_h = _token(base, cfg, users[exploit["victim"]]), _token(base, cfg, users[exploit["attacker"]])
    c = ctx_of(exploit)
    own = send(base, exploit["route"], exploit["param"], exploit["object_id"], headers=v_h, **c)
    stolen = send(base, exploit["route"], exploit["param"], exploit["object_id"], headers=a_h, **c)
    exploited = stolen.status_code == 200 and own.status_code == 200 and stolen.text == own.text
    return {"exploited": exploited, "legit_ok": own.status_code == 200,
            "summary": f"owner fetch={own.status_code}, other user fetch={stolen.status_code}, same body={stolen.text == own.text}"}


def probe(base, route, param, cfg=None, ctx=None) -> str:
    if not cfg or not _pair(cfg, route):
        return "skipped"
    try:
        return "candidate" if replay(base, make_exploit(route, param, cfg=cfg, ctx=ctx), cfg)["exploited"] else "clean"
    except (httpx.HTTPError, KeyError, ValueError):
        return "skipped"
