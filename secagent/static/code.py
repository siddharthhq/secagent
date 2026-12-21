"""Source-code patterns with a cheap, well-scoped false-positive guard: debug mode left on,
password hashes using a broken algorithm, unsafe deserialization, and CORS wildcard + credentials."""
import re
from pathlib import Path

from . import finding

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
MAX_BYTES = 500_000

# Matches `app.run(..., debug=True, ...)`, `app.debug = True`, Flask's `app.config["DEBUG"] = True`,
# and a bare module-level `DEBUG = True` (Django settings.py, or Flask config read at import time).
# All three require the literal `True` right of `=`; a guard like `DEBUG = os.environ.get("DEBUG")`
# or `DEBUG = os.environ.get("DEBUG", "True") == "True"` has something other than `True` there, so it
# never matches and is not flagged.
DEBUG_RES = [
    re.compile(r"(?i)app\.run\([^)]*\bdebug\s*=\s*True"),
    re.compile(r"(?i)app\.debug\s*=\s*True\b"),
    re.compile(r"(?i)app\.config\s*\[\s*['\"]DEBUG['\"]\s*\]\s*=\s*True\b"),
    re.compile(r"(?i)^\s*DEBUG\s*=\s*True\s*$"),
]

# md5/sha1 are fine for non-security uses (cache keys, ETags); only flag them when a
# password-shaped word appears on the same line or just above, so unrelated hashing is left alone.
WEAK_HASH_RE = re.compile(r"\bhashlib\.(md5|sha1)\s*\(")
PASSWORD_CONTEXT_RE = re.compile(r"(?i)\b(password|passwd|pwd)\b")
CONTEXT_WINDOW = 3  # lines of lookback, including the hash call's own line

# pickle.load(s) of anything that is not a literal baked into the source is a code-execution risk;
# a literal argument (string/bytes constant) is data the author wrote, not something an attacker
# can control, so it is the one case excluded.
PICKLE_RE = re.compile(r"\bpickle\.(loads|load)\s*\(\s*(.*)")
LITERAL_ARG_RE = re.compile(r"""^[rb]{0,2}['"]""")

# yaml.load() without an explicit safe Loader uses PyYAML's unsafe full loader by default, which can
# instantiate arbitrary Python objects. yaml.safe_load(...) is a different call name and is never
# matched here, so it is never flagged.
YAML_LOAD_RE = re.compile(r"\byaml\.load\s*\(")
SAFE_LOADER_RE = re.compile(r"(?i)Loader\s*=\s*yaml\.C?SafeLoader\b")

# Wildcard CORS is only a problem when credentialed requests are also allowed; a wildcard origin
# alone (the common, safe case) is not flagged, only the combination within the same file.
CORS_WILDCARD_RE = re.compile(r"""(?i)Access-Control-Allow-Origin["']?\s*[:=]\s*["']?\*|["']?origins["']?\s*[:=]\s*["']\*["']""")
CORS_CREDENTIALS_RE = re.compile(r"""(?i)Access-Control-Allow-Credentials["']?\s*[:=]\s*["']?true\b|supports_credentials\s*=\s*True\b""")


def _debug_mode(rel, lines) -> list[dict]:
    out = []
    for n, line in enumerate(lines, 1):
        if any(rx.search(line) for rx in DEBUG_RES):
            out.append(finding("debug-mode-on", "Debug mode enabled", rel, n,
                               "Debug mode exposes a stack-trace/code interpreter to anyone who can trigger an error; "
                               "turn it off in anything that isn't a short-lived local run."))
    return out


def _weak_password_hash(rel, lines) -> list[dict]:
    out = []
    for n, line in enumerate(lines, 1):
        m = WEAK_HASH_RE.search(line)
        if not m:
            continue
        window = lines[max(0, n - CONTEXT_WINDOW):n]
        if PASSWORD_CONTEXT_RE.search("\n".join(window)):
            algo = m.group(1).upper()
            out.append(finding("weak-password-hash", f"Password hashed with {algo}", rel, n,
                               f"{algo} is fast and unsalted by design; it is crackable at billions of guesses per "
                               "second on commodity hardware. Use a password-hashing function (bcrypt/scrypt/argon2)."))
    return out


def _unsafe_deserialization(rel, lines) -> list[dict]:
    out = []
    for n, line in enumerate(lines, 1):
        m = PICKLE_RE.search(line)
        if m and not LITERAL_ARG_RE.match(m.group(2).strip()):
            out.append(finding("unsafe-pickle-load", "Unsafe deserialization with pickle", rel, n,
                               "pickle.load/loads executes arbitrary code embedded in the data; never unpickle "
                               "anything that did not come from a source you fully trust."))
        if YAML_LOAD_RE.search(line) and not SAFE_LOADER_RE.search(line):
            out.append(finding("unsafe-yaml-load", "yaml.load without a safe Loader", rel, n,
                               "PyYAML's default loader can construct arbitrary Python objects from the document; "
                               "pass Loader=yaml.SafeLoader or use yaml.safe_load instead."))
    return out


def _cors_wildcard_with_credentials(rel, lines) -> list[dict]:
    wildcard_line = next((n for n, line in enumerate(lines, 1) if CORS_WILDCARD_RE.search(line)), None)
    if wildcard_line is None or not any(CORS_CREDENTIALS_RE.search(line) for line in lines):
        return []
    return [finding("cors-wildcard-with-credentials", "CORS wildcard origin with credentials allowed", rel, wildcard_line,
                     "Allow-Origin: * combined with Allow-Credentials: true lets any site read credentialed "
                     "responses (browsers are supposed to reject this pairing, but misconfigured proxies/servers "
                     "still send both). Echo a specific allow-listed origin instead of *.")]


def scan(path) -> list[dict]:
    out = []
    for f in sorted(Path(path).rglob("*")):
        if not f.is_file() or SKIP_DIRS & set(f.relative_to(path).parts) or f.stat().st_size > MAX_BYTES:
            continue
        try:
            text = f.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        rel, lines = str(f.relative_to(path)), text.splitlines()
        out += _debug_mode(rel, lines)
        out += _weak_password_hash(rel, lines)
        out += _unsafe_deserialization(rel, lines)
        out += _cors_wildcard_with_credentials(rel, lines)
    return out
