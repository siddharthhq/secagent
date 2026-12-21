"""Strip secret VALUES out of repository text before it reaches a model prompt. Shares secret
patterns with secagent.static.secrets (one set of regexes for file:line findings and for this
in-place substitution) instead of duplicating them. Never logs or returns the original value."""
from .static import secrets


def redact(text: str) -> str:
    """Replace each secret value found in `text` with a `[REDACTED:<rule>]` marker, leaving the
    surrounding code (and line count) unchanged. Works line-by-line so matches never span lines
    (see the shortcut note in static/secrets.py about multi-line PEM bodies)."""
    return "\n".join(_redact_line(line) for line in text.split("\n"))


def _redact_line(line: str) -> str:
    matches = list(secrets.find_in_line(line))
    for rule, _label, start, end in sorted(matches, key=lambda m: m[2], reverse=True):
        line = line[:start] + f"[REDACTED:{rule}]" + line[end:]
    return line
