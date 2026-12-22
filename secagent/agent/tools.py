"""Tools the model may call. Everything is confined to a temp working copy and the sandbox URL."""
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

import httpx

from .. import redact, routes
from ..playbooks import REGISTRY
from ..playbooks.base import SEND_METHODS
from ..runner import sandbox
from . import gate

SPECS = [
    {"name": "read_file",
     "description": "Read a file from the repository (relative path), 200 lines at a time. Lines are shown as "
                    "'N: text'; the 'N: ' prefix is NOT part of the file, never include it in apply_patch. "
                    "Use offset (first line number) to page through long files.",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "offset": {"type": "integer"},
                                                     "limit": {"type": "integer"}}, "required": ["path"]}},
    {"name": "search_code",
     "description": "Regex search across repository files. Returns path:line: text for up to 30 matches. "
                    "Use it to find where output is produced (e.g. 'errorhandler', 'render_template_string').",
     "parameters": {"type": "object", "properties": {"pattern": {"type": "string"}}, "required": ["pattern"]}},
    {"name": "http_request", "description": "GET a path on the running sandboxed app. Returns status and a short body preview.",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"},
                                                     "params": {"type": "object"}}, "required": ["path"]}},
    {"name": "run_playbook",
     "description": "Run an attack playbook (sqli, cmdi, xss, idor, pathtrav, redirect, jwt, stored_xss or ssrf) against "
                    "one route/param to prove the vulnerability. legit_value must be a normal value the route accepts. "
                    "Omit payload to try the built-in payloads. jwt is route-level, not per-param: it forges an "
                    "alg:none version of the real bearer token from the configured auth: block and tries it on the "
                    "route; pass param=\"_jwt\". stored_xss needs the route where the payload is read back "
                    "unescaped (the hint names it): pass it as reader=<that route>. ssrf always targets the "
                    "sandbox's own health endpoint (the only approved proof target with no egress); payload is "
                    "ignored, legit_value is still a normal (non-SSRF) URL the route should keep accepting.",
     "parameters": {"type": "object", "properties": {
         "playbook": {"type": "string", "enum": ["sqli", "cmdi", "xss", "idor", "pathtrav", "redirect", "jwt",
                                                 "stored_xss", "ssrf"]},
         "route": {"type": "string"}, "param": {"type": "string"}, "reader": {"type": "string"},
         "payload": {"type": "string"}, "legit_value": {"type": "string"}},
         "required": ["route", "param"]}},
    {"name": "apply_patch",
     "description": "Fix the vulnerability: replace old_text (must occur exactly once) with new_text in a file.",
     "parameters": {"type": "object", "properties": {"path": {"type": "string"}, "old_text": {"type": "string"},
                                                     "new_text": {"type": "string"}},
                    "required": ["path", "old_text", "new_text"]}},
    {"name": "verify_fix",
     "description": "Rebuild the patched app, replay the exploit and its known variants, run repo tests, and report the acceptance gate.",
     "parameters": {"type": "object", "properties": {}}},
]


def _sh(*args, cwd=None, timeout=120):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def replace_once(src: str, old: str, new: str):
    """Replace the single occurrence of `old`, matching the file's line endings. Returns the new text, or the
    occurrence count (int) when it is not exactly 1.

    Works entirely in \\n-normalized space (both src and old/new get \\r\\n collapsed first) and only
    re-expands to \\r\\n at the very end, over the whole result, if src was CRLF. Doing the match/replace
    on a half-normalized src (only old/new converted, src left as-is) had two fuzz-found bugs: a literal
    \\r\\n already inside old/new leaked through unconverted when src had none, and an `old` that ended
    mid-CRLF-pair (a bare trailing \\r with its \\n left out) stranded that \\n in the result. Normalizing
    src too, uniformly, avoids both: such an `old` simply cannot match a \\n-normalized src, so it is
    correctly reported as 0 occurrences instead of producing a line-ending-corrupted file."""
    crlf = "\r\n" in src
    src_n, old_n, new_n = (s.replace("\r\n", "\n") for s in (src, old, new))
    n = src_n.count(old_n)
    if n != 1:
        return n
    out = src_n.replace(old_n, new_n)
    return out.replace("\n", "\r\n") if crlf else out


class ToolBox:
    def __init__(self, repo: Path, spec, base_url: str):
        self.spec, self.base = spec, base_url
        self.work = Path(tempfile.mkdtemp(prefix="secagent-work-"))
        # symlinks=True: a malicious repo can ship a symlink to a host file (e.g. ~/.secagent/keys.env);
        # with the default (dereference) that file's real content gets copied in as a plain file and
        # _safe()'s containment check never sees it. Preserved as a symlink, _safe()'s resolve() follows
        # it to the real target path, which is outside self.work, so it is correctly rejected.
        shutil.copytree(repo, self.work, dirs_exist_ok=True, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        if not (self.work / ".git").exists():
            _sh("git", "init", "-q", cwd=self.work)
            _sh("git", "add", "-A", cwd=self.work)
            _sh("git", "-c", "user.email=a@a", "-c", "user.name=a", "commit", "-qm", "baseline", cwd=self.work)
        self.ctx = {}  # (route, param) -> how to deliver the payload (method, location, other fields)
        for x in routes.enumerate_routes(self.work):
            method = next((m for m in SEND_METHODS if m in x["methods"]), "GET")
            # jwt is route-level (no param of its own), so it needs an entry even on zero-param routes
            # (an admin-style route protected only by auth is exactly the case this attack targets).
            self.ctx.setdefault((x["route"], "_jwt"), {"method": method, "loc": "query", "others": {}})
            for p in x["params"]:
                self.ctx.setdefault((x["route"], p), {
                    "method": method, "loc": x["locations"].get(p, "query"),
                    "others": {q: "secagent" for q in x["params"] if q != p}})
        self.exploit = None      # stored once a playbook succeeds
        self.proved = False      # the attack worked at least once, even if no usable legit_value was found yet
        self.gate_result = None  # last gate outcome

    def cleanup(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def _safe(self, rel: str) -> Path:
        p = (self.work / rel).resolve()
        # case-insensitive .git check: macOS's default filesystem (APFS) is case-insensitive, so
        # ".GIT/config" resolves to the real .git directory while a case-sensitive "in" check misses it.
        if not p.is_relative_to(self.work.resolve()) or any(part.lower() == ".git" for part in p.parts):
            raise ValueError("path outside repository")
        return p

    def diff(self) -> str:
        return _sh("git", "diff", cwd=self.work).stdout

    def dispatch(self, name: str, args: dict) -> str:
        try:
            return getattr(self, f"t_{name}")(**args)
        except Exception as e:  # tool errors go back to the model, not up the stack
            return f"error: {type(e).__name__}: {str(e)[:300]}"

    # --- tools ---
    def t_read_file(self, path, offset=1, limit=200):
        lines = self._safe(path).read_text(errors="replace").splitlines()
        start, n = max(int(offset), 1), min(int(limit), 400)
        chunk = [f"{i}: {redact.redact(l)}" for i, l in enumerate(lines[start - 1:start - 1 + n], start)]
        end = start + len(chunk) - 1
        return ("\n".join(chunk))[:9000] + f"\n[lines {start}-{end} of {len(lines)}]"

    def t_search_code(self, pattern):
        rx, hits = re.compile(pattern), []
        for f in sorted(self.work.rglob("*")):
            # is_symlink(): a preserved symlink (see __init__) could still point outside self.work;
            # is_file() alone follows it and would read the real target's content.
            if not f.is_file() or f.is_symlink() or any(p.lower() == ".git" for p in f.parts) or f.stat().st_size > 500_000:
                continue
            try:
                for i, line in enumerate(f.read_text().splitlines(), 1):
                    if rx.search(line):
                        hits.append(f"{f.relative_to(self.work)}:{i}: {redact.redact(line.strip()[:160])}")
            except (UnicodeDecodeError, OSError):
                continue
        return "\n".join(hits[:30]) or "no matches"

    def t_http_request(self, path, params=None):
        if not path.startswith("/") or path.startswith("//"):  # "@host/x" would turn base+path into another host
            return "error: path must start with a single /"
        r = httpx.get(self.base + path, params=params or {}, timeout=5)
        return f"status={r.status_code} body={r.text[:300]!r}"

    def t_run_playbook(self, route, param, playbook="sqli", legit_value="", payload=None, reader=None):
        mod = REGISTRY[playbook]
        cfg = self.spec.idor if playbook == "idor" else self.spec if playbook == "ssrf" else None
        ctx = self.ctx.get((route, param))
        if playbook == "stored_xss" and reader:
            ctx = {**(ctx or {}), "others": {**(ctx or {}).get("others", {}), "_reader": reader}}
        r = None
        legit = {"legit": legit_value} if legit_value else {}  # otherwise the playbook's own default
        for p in ([payload] if payload else mod.PAYLOADS):
            e = mod.make_exploit(route, param, p, cfg=cfg, ctx=ctx, **legit)
            r = mod.replay(self.base, e, cfg)
            if r["exploited"]:
                self.proved = True
                if r["legit_ok"]:  # a legit value that already fails here could never pass the gate after a fix
                    self.exploit = e
                break
        if r["exploited"] and not r["legit_ok"]:
            return (f"exploited=True but legit_value {e['legit']!r} gets no normal response from the unpatched app "
                    f"({r['summary']}). Not recorded. Retry with a legit_value that really works (e.g. an existing "
                    "record name seen in the code or the app's seed data).")
        msg = f"exploited={r['exploited']} legit_ok={r['legit_ok']} ({r['summary']})"
        if r["exploited"]:
            msg += (" | CONFIRMED. Do not run it again. Find the code that produces this output (search_code, "
                    "read_file with offset), then apply_patch, then verify_fix.")
        return msg

    def t_apply_patch(self, path, old_text, new_text):
        p = self._safe(path)
        with open(p, newline="") as f:  # keep the file's own line endings so the diff stays one small hunk
            src = f.read()
        out = replace_once(src, old_text, new_text)
        if isinstance(out, int):
            return f"error: old_text occurs {out} times (need exactly 1)"
        with open(p, "w", newline="") as f:
            f.write(out)
        return "patched. call verify_fix next."

    def t_verify_fix(self):
        if not self.exploit:
            return "error: no successful exploit recorded; run run_playbook first"
        tag = f"secagent-patched:{uuid.uuid4().hex[:8]}"
        try:
            sandbox.build(self.work, self.spec, tag)
            with sandbox.run(tag, self.spec) as base:
                mod = REGISTRY[self.exploit["playbook"]]
                cfg = self.spec.idor if self.exploit["playbook"] == "idor" else None
                # every known variant, not only the payload that worked first: a filter can block one and miss the rest
                first = self.exploit["payload"]
                for p in [first] + [p for p in mod.PAYLOADS if p and p != first]:
                    replay = mod.replay(base, {**self.exploit, "payload": p}, cfg)
                    if replay["exploited"] or not replay["legit_ok"]:
                        replay["summary"] += f", payload tried={p!r}"
                        break
            tests = self._tests(tag)
        finally:
            subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)
        self.gate_result = gate.check(replay, self.diff(), tests)
        return f"replay: {replay['summary']}; tests={tests['status']}; gate={self.gate_result}"

    def _tests(self, tag):
        if not self.spec.test_cmd:
            return {"status": "none"}
        r = subprocess.run(["docker", "run", "--rm", tag, "sh", "-c", self.spec.test_cmd],
                           capture_output=True, text=True, timeout=180)
        return {"status": "passed" if r.returncode == 0 else "failed"}
