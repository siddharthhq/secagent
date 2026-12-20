from . import cmdi, idor, sqli, xss

REGISTRY = {m.NAME: m for m in (sqli, cmdi, xss, idor)}
