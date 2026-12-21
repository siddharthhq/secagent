from . import cmdi, idor, pathtrav, redirect, sqli, xss

REGISTRY = {m.NAME: m for m in (sqli, cmdi, xss, idor, pathtrav, redirect)}
