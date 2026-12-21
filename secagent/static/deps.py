"""Known-vulnerable dependencies, from the free OSV database (https://osv.dev). Needs network; if it is unreachable the check is skipped."""
import json
import re
from pathlib import Path

import httpx

from . import finding

API = "https://api.osv.dev/v1"
MAX_DETAILS = 40  # one request per distinct advisory; keep it bounded


def parse(path) -> list[tuple[str, str, str, str, int]]:
    """(ecosystem, name, version, file, line) for pinned requirements.txt entries and package-lock.json packages."""
    out = []
    for f in sorted(Path(path).rglob("requirements*.txt")):
        if "node_modules" in f.parts or ".venv" in f.parts:
            continue
        for n, line in enumerate(f.read_text(errors="ignore").splitlines(), 1):
            m = re.match(r"\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.+!-]+)", line)
            if m:
                out.append(("PyPI", m.group(1).lower(), m.group(2), str(f.relative_to(path)), n))
    for f in sorted(Path(path).rglob("package-lock.json")):
        if "node_modules" in f.parts:
            continue
        try:
            pkgs = json.loads(f.read_text()).get("packages", {})
        except ValueError:
            continue
        for key, meta in pkgs.items():
            name = key.split("node_modules/")[-1]
            if name and meta.get("version"):
                out.append(("npm", name, meta["version"], str(f.relative_to(path)), 1))
    return out


def _http(method, url, body=None):
    r = httpx.request(method, url, json=body, timeout=20)
    r.raise_for_status()
    return r.json()


def scan(path, fetch=None) -> list[dict]:
    fetch = fetch or _http
    pkgs = parse(path)
    if not pkgs:
        return []
    try:
        res = fetch("POST", f"{API}/querybatch", {"queries": [
            {"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v, _, _ in pkgs]})["results"]
        hits = [(p, [v["id"] for v in (r.get("vulns") or [])]) for p, r in zip(pkgs, res)]
        ids = list(dict.fromkeys(i for _, vs in hits for i in vs))[:MAX_DETAILS]
        info = {i: fetch("GET", f"{API}/vulns/{i}") for i in ids}
    except (httpx.HTTPError, ValueError, KeyError):
        return []  # offline or API change: skip rather than fail the whole scan
    out = []
    for (eco, name, ver, file, line), vs in hits:
        if not vs:
            continue
        # OSV lists one flaw under several ids (GHSA, CVE, PYSEC); one finding per package keeps it readable
        shown = [i for i in vs if i in info][:3] or vs[:3]
        fixed = sorted({e["fixed"] for i in vs for a in info.get(i, {}).get("affected", []) for r in a.get("ranges", [])
                        for e in r.get("events", []) if "fixed" in e})
        summary = info.get(shown[0], {}).get("summary", "known vulnerability")
        out.append(finding(f"dep-{name}", f"Vulnerable dependency {name} {ver}", file, line,
                           f"{len(vs)} known advisories ({', '.join(shown)}{', ...' if len(vs) > 3 else ''}), e.g. {summary}. "
                           + (f"Fixed versions seen: {', '.join(fixed[:6])}." if fixed else "")))
    return out
