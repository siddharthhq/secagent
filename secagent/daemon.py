"""Background loop. Per linked repo each tick: first attach -> full scan; later -> follow new merges on the
default branch (SHA cursor, so a sleeping machine catches up) -> replay stored exploits -> scan changed routes.

shortcut: merges only. Open-PR scanning needs GITHUB_TOKEN and the GitHub API; add it when a token exists.
"""
import logging
import sys
import time

from . import github, scan, store
from .agent import llm
from .runner import detect

log = logging.getLogger("secagent")


def scan_prs(name: str, complete=llm.complete, say=log.info) -> int:
    """Scan each open PR head once per SHA. With --open-prs a fix is offered as a draft PR against the PR's own branch;
    otherwise, and for forks, findings are local reports only."""
    r = store.get_repo(name)
    slug = github.slug(r["source"])
    scanned = 0
    for pr in github.list_open_prs(slug):
        if (pr.get("head_ref") or "").startswith("secagent/") or store.pr_seen(name, pr["number"], pr["head_sha"]):
            continue
        head = github.fetch_pr(r["path"], pr["number"])
        changed = github.changed_lines(r["path"], github.merge_base(r["path"], f"origin/{r['branch']}", head), head)
        say(f"{name}: PR #{pr['number']} @ {head[:8]} ({len(changed)} files changed)")
        with github.worktree(r["path"], head) as wt:
            out = scan.full_scan(name, complete=complete, log=say, files=changed, checkout=wt, sha=head,
                                 key=f"{name}#pr{pr['number']}", pr=pr)
        if not out["waiting"]:  # otherwise the model was unavailable or over budget: resume on the next tick
            store.mark_pr(name, pr["number"], pr["head_sha"])
        scanned += 1
    return scanned


def tick_repo(name: str, complete=llm.complete, say=log.info) -> str:
    r = store.get_repo(name)
    path, branch = r["path"], r["branch"]

    if not store.has_scanned(name):
        say(f"{name}: first attach, full scan")
        scan.full_scan(name, complete=complete, log=say)
        return "initial"

    github.fetch(path)
    if r["watch_prs"]:
        scan_prs(name, complete, say)
    new, old = github.remote_sha(path, branch), github.head_sha(path)
    if new == old:
        # nothing new upstream: just finish leftover candidates the LLM budget deferred earlier
        scan.full_scan(name, complete=complete, log=say, enumerate_routes=False)
        return "idle"

    say(f"{name}: new commits {old[:8]}..{new[:8]}")
    changed = github.changed_lines(path, old, new)
    github.fast_forward(path, branch)
    scan.replay_stored(name, log=say)
    scan.full_scan(name, complete=complete, log=say, files=changed)
    store.set_last_sha(name, new)
    return "incremental"


def tick(complete=llm.complete, say=log.info) -> dict:
    results = {}
    for r in store.list_repos():
        try:
            with store.repo_lock(r["name"]):
                results[r["name"]] = tick_repo(r["name"], complete, say)
        except store.Busy:
            results[r["name"]] = "busy"
            say(f"{r['name']}: another scan is running, skipping this round")
        except detect.Unsupported as e:
            results[r["name"]] = f"cannot run: {e}"
            say(f"{r['name']}: cannot run: {e}")
        except Exception as e:  # one broken repo must not stop the daemon
            results[r["name"]] = f"error: {type(e).__name__}: {e}"
            say(f"{r['name']}: error {type(e).__name__}: {e}")
    return results


def run(interval: int = 300, once: bool = False):
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # else every probe request lands in daemon.log
    while True:
        tick()
        if once:
            return
        time.sleep(interval)
