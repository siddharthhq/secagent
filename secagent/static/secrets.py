"""Hard-coded secrets. Values are never printed in full: only a short prefix is kept in the finding."""
import math
import re
from pathlib import Path

from . import finding

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
MAX_BYTES = 500_000
KNOWN = [
    ("aws-access-key", "AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private-key", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]
GENERIC = re.compile(r"""(?i)\b(?:secret|passwd|password|api[_-]?key|token|auth)\w*\s*[:=]\s*["']([^"'\s]{10,})["']""")
PLACEHOLDER = re.compile(r"(?i)example|changeme|change_me|your[_-]|xxxx|placeholder|dummy|sample|<|\$\{|\{\{|test|secret|password")


def _entropy(s: str) -> float:
    return -sum(c / len(s) * math.log2(c / len(s)) for c in (s.count(x) for x in set(s)))


def _mask(v: str) -> str:
    return v[:4] + "…" + f"({len(v)} chars)"


def scan(path) -> list[dict]:
    out = []
    for f in sorted(Path(path).rglob("*")):
        if not f.is_file() or SKIP_DIRS & set(f.relative_to(path).parts) or f.stat().st_size > MAX_BYTES:
            continue
        try:
            text = f.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        rel = str(f.relative_to(path))
        for n, line in enumerate(text.splitlines(), 1):
            for rule, label, rx in KNOWN:
                m = rx.search(line)
                if m:
                    out.append(finding(rule, label, rel, n, f"{label} committed to the repo ({_mask(m.group(0))}). Rotate it and remove it from history."))
            g = GENERIC.search(line)
            if g and not PLACEHOLDER.search(g.group(1)) and _entropy(g.group(1)) >= 3.5:
                out.append(finding("hardcoded-secret", "Hard-coded credential", rel, n,
                                   f"A secret-looking value is assigned in code ({_mask(g.group(1))}). Move it to an environment variable."))
    return out
