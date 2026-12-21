from . import cmdi, idor, jwt, pathtrav, redirect, sqli, xss

REGISTRY = {m.NAME: m for m in (sqli, cmdi, xss, idor, pathtrav, redirect, jwt)}
