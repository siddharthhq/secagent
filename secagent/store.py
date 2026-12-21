import contextlib
"""SQLite state: linked repos and SHA cursors. Findings tables arrive with the scan pipeline."""
import os
import sqlite3
from pathlib import Path


def home() -> Path:
    p = Path(os.environ.get("SECAGENT_HOME", Path.home() / ".secagent"))
    p.mkdir(parents=True, exist_ok=True)
    return p


class Busy(Exception):
    """Another secagent process is already working on this repo."""


@contextlib.contextmanager
def repo_lock(name: str):
    """One scan per repo at a time (daemon + manual scan would otherwise race on the same clone and checklist)."""
    import fcntl
    f = open(home() / f"lock-{name.replace('/', '_')}", "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        raise Busy(name)
    try:
        yield
    finally:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()


def connect() -> sqlite3.Connection:
    db = sqlite3.connect(home() / "secagent.db")
    db.row_factory = sqlite3.Row
    db.execute(
        """CREATE TABLE IF NOT EXISTS repos (
            name TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            path TEXT NOT NULL,
            branch TEXT NOT NULL,
            baseline_sha TEXT,
            last_sha TEXT
        )"""
    )
    for col in ("open_prs INTEGER DEFAULT 0", "watch_prs INTEGER DEFAULT 0"):
        try:
            db.execute(f"ALTER TABLE repos ADD COLUMN {col}")
        except sqlite3.OperationalError:
            pass  # column already there
    db.execute("CREATE TABLE IF NOT EXISTS pr_scans (repo TEXT, number INTEGER, sha TEXT, PRIMARY KEY (repo, number, sha))")
    return db


def _items_table(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS scan_items (
            repo TEXT, sha TEXT, route TEXT, param TEXT, playbook TEXT,
            status TEXT DEFAULT 'pending', note TEXT DEFAULT '',
            method TEXT DEFAULT 'GET', loc TEXT DEFAULT 'query', others TEXT DEFAULT '{}',
            PRIMARY KEY (repo, sha, route, param, playbook)
        )"""
    )
    for col in ("method TEXT DEFAULT 'GET'", "loc TEXT DEFAULT 'query'", "others TEXT DEFAULT '{}'"):
        try:
            db.execute(f"ALTER TABLE scan_items ADD COLUMN {col}")  # databases from before POST support
        except sqlite3.OperationalError:
            pass


def add_scan_items(repo, sha, items):
    """items: (route, param, playbook[, method, loc, others_json]). Existing rows (a resumed scan) are kept."""
    rows = [(repo, sha, *(tuple(i) + ("GET", "query", "{}")[len(i) - 3:])) for i in items]
    with connect() as db:
        _items_table(db)
        db.executemany(
            "INSERT OR IGNORE INTO scan_items (repo, sha, route, param, playbook, method, loc, others) "
            "VALUES (?,?,?,?,?,?,?,?)", rows)


def items_with_status(repo, sha, status):
    with connect() as db:
        _items_table(db)
        return db.execute(
            "SELECT * FROM scan_items WHERE repo=? AND sha=? AND status=? ORDER BY route, param",
            (repo, sha, status),
        ).fetchall()


def mark_item(repo, sha, route, param, playbook, status, note=""):
    with connect() as db:
        db.execute(
            "UPDATE scan_items SET status=?, note=? WHERE repo=? AND sha=? AND route=? AND param=? AND playbook=?",
            (status, note, repo, sha, route, param, playbook),
        )


def progress(repo, sha):
    """(finished, total): everything except pending/candidate counts as finished."""
    with connect() as db:
        _items_table(db)
        total = db.execute("SELECT COUNT(*) FROM scan_items WHERE repo=? AND sha=?", (repo, sha)).fetchone()[0]
        todo = db.execute(
            "SELECT COUNT(*) FROM scan_items WHERE repo=? AND sha=? AND status IN ('pending','candidate')",
            (repo, sha),
        ).fetchone()[0]
        return total - todo, total


def _exploits_table(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS exploits (
            repo TEXT, fingerprint TEXT, exploit TEXT, branch TEXT,
            PRIMARY KEY (repo, fingerprint)
        )"""
    )


def save_exploit(repo, fingerprint, exploit, branch):
    import json
    with connect() as db:
        _exploits_table(db)
        db.execute("INSERT OR REPLACE INTO exploits VALUES (?,?,?,?)",
                   (repo, fingerprint, json.dumps(exploit), branch))


def exploits(repo):
    import json
    with connect() as db:
        _exploits_table(db)
        return [(r["fingerprint"], json.loads(r["exploit"]), r["branch"]) for r in
                db.execute("SELECT * FROM exploits WHERE repo=?", (repo,))]


def findings(repo: str) -> list[dict]:
    """Fixed findings for the report/export commands: stored exploits plus the patch and confidence from reports/."""
    import json as _json
    from .playbooks import REGISTRY
    out = []
    for fp, exploit, branch in exploits(repo):
        e = _json.loads(exploit) if isinstance(exploit, str) else exploit
        base = home() / "reports" / repo
        patch = (base / f"{fp}.patch")
        md = (base / f"{fp}.md").read_text() if (base / f"{fp}.md").exists() else ""
        conf = next((l.split("**Confidence:**")[1].strip() for l in md.splitlines() if "**Confidence:**" in l), "")
        out.append({"playbook": e["playbook"], "label": REGISTRY[e["playbook"]].LABEL, "route": e["route"], "param": e["param"],
                    "method": e.get("method", "GET"), "file": "", "line": 1, "payload": e["payload"], "proof": f"fixed on {branch}",
                    "diff": patch.read_text() if patch.exists() else "", "confidence": conf.split("\n")[0],
                    "warnings": [l[len("> WARNING: "):] for l in md.splitlines() if l.startswith("> WARNING: ")]})
    return out


def has_scanned(repo):
    with connect() as db:
        _items_table(db)
        return db.execute("SELECT 1 FROM scan_items WHERE repo=? LIMIT 1", (repo,)).fetchone() is not None


def pr_seen(repo, number, sha):
    with connect() as db:
        return db.execute("SELECT 1 FROM pr_scans WHERE repo=? AND number=? AND sha=?", (repo, number, sha)).fetchone() is not None


def mark_pr(repo, number, sha):
    with connect() as db:
        db.execute("INSERT OR IGNORE INTO pr_scans VALUES (?,?,?)", (repo, number, sha))


def add_repo(name, source, path, branch, sha, open_prs=False, watch_prs=False):
    with connect() as db:
        db.execute(
            "INSERT INTO repos (name, source, path, branch, baseline_sha, last_sha, open_prs, watch_prs) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (name, source, str(path), branch, sha, sha, int(open_prs), int(watch_prs)),
        )


def get_repo(name):
    with connect() as db:
        return db.execute("SELECT * FROM repos WHERE name=?", (name,)).fetchone()


def list_repos():
    with connect() as db:
        return db.execute("SELECT * FROM repos ORDER BY name").fetchall()


def remove_repo(name):
    with connect() as db:
        db.execute("DELETE FROM repos WHERE name=?", (name,))


def set_last_sha(name, sha):
    with connect() as db:
        db.execute("UPDATE repos SET last_sha=? WHERE name=?", (sha, name))


def _usage_table(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS usage (
            provider TEXT, day TEXT, ok INTEGER, ts TEXT
        )"""
    )


def record_usage(provider: str, ok: bool):
    """One row per LLM provider request, for visibility into free-tier usage (secagent usage); no cap enforcement."""
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    with connect() as db:
        _usage_table(db)
        db.execute("INSERT INTO usage (provider, day, ok, ts) VALUES (?,?,?,?)",
                   (provider, now.strftime("%Y-%m-%d"), int(ok), now.isoformat()))


def usage_counts(days: int = 30):
    """[(provider, day, ok_count, fail_count)] for the last `days` days, most recent day first."""
    import datetime
    cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    with connect() as db:
        _usage_table(db)
        return db.execute(
            "SELECT provider, day, "
            "SUM(CASE WHEN ok=1 THEN 1 ELSE 0 END) AS ok_count, "
            "SUM(CASE WHEN ok=0 THEN 1 ELSE 0 END) AS fail_count "
            "FROM usage WHERE day >= ? GROUP BY provider, day ORDER BY day DESC, provider",
            (cutoff,),
        ).fetchall()
