from . import cmdi, idor, jwt, noauth, pathtrav, redirect, sqli, ssrf, stored_xss, xss

REGISTRY = {m.NAME: m for m in (sqli, cmdi, xss, idor, pathtrav, redirect, jwt, stored_xss, ssrf, noauth)}
