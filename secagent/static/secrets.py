"""Hard-coded secrets. Values are never printed in full: only a short prefix is kept in the finding."""
import math
import re
from pathlib import Path

from . import finding

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
MAX_BYTES = 500_000
# shortcut: a PEM private-key body (the base64 lines after the BEGIN marker) is not matched or
# redacted here, only the BEGIN marker itself; a multi-line key scanner would need to track state
# across lines, which neither the file scanner nor the line-at-a-time redactor in redact.py does.
KNOWN = [
    ("aws-access-key", "AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private-key", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("connection-string", "Database connection string password",
     re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/\s@]+:([^@\s]+)@")),
]
GENERIC = re.compile(r"""(?i)\b(?:secret|passwd|password|api[_-]?key|token|auth)\w*\s*[:=]\s*["']([^"'\s]{10,})["']""")
# People pick passwords that are too short or regular for GENERIC's entropy bar, so a password-named key only needs a
# letter+digit value of 8 or more. The name may have a prefix (DB_PASSWORD) or be a quoted key (config["SECRET_KEY"]).
PASSWORD = re.compile(r"""(?i)(?:password|passwd|pwd|secret_key)["']?\]?\s*[:=]\s*["'](?!/|https?:)(?=[^"']*[a-z])(?=[^"']*\d)([^"'\s]{8,})["']""")
PLACEHOLDER = re.compile(r"(?i)example|changeme|change_me|your[_-]|xxxx|placeholder|dummy|sample|<|\$\{|\{\{|test|secret|password")


def _entropy(s: str) -> float:
    return -sum(c / len(s) * math.log2(c / len(s)) for c in (s.count(x) for x in set(s)))


def _mask(v: str) -> str:
    return v[:4 if len(v) >= 20 else 1] + "…" + f"({len(v)} chars)"


def find_in_line(line: str):
    """Yield (rule, label, start, end) for each secret VALUE in `line`. start/end span only the
    value worth hiding: the whole match for token-shaped KNOWN rules, or just the captured group
    for rules that embed a secret inside other syntax (connection-string password, GENERIC
    key=value). Shared by scan() (file:line findings) and redact.py (in-place substitution) so
    there is one set of patterns instead of two."""
    for rule, label, rx in KNOWN:
        m = rx.search(line)
        if m:
            start, end = m.span(1) if rx.groups else m.span(0)
            yield rule, label, start, end
    g = GENERIC.search(line)
    if not g or _entropy(g.group(1)) < 3.5:
        g = PASSWORD.search(line)
    if g and not PLACEHOLDER.search(g.group(1)):
        yield "hardcoded-secret", "Hard-coded credential", g.start(1), g.end(1)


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
            for rule, label, start, end in find_in_line(line):
                value = line[start:end]
                if rule == "hardcoded-secret":
                    out.append(finding(rule, label, rel, n,
                                       f"A secret-looking value is assigned in code ({_mask(value)}). Move it to an environment variable."))
                else:
                    out.append(finding(rule, label, rel, n, f"{label} committed to the repo ({_mask(value)}). Rotate it and remove it from history."))
    return out
