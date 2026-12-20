import argparse
import shutil
import sys

from . import github, store


def cmd_link(a):
    name = a.name or github.repo_name(a.source)
    if store.get_repo(name):
        sys.exit(f"already linked: {name}")
    dest = store.home() / "repos" / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    github.clone(a.source, dest)
    sha = github.head_sha(dest)
    if (a.open_prs or a.watch_prs) and not github.slug(a.source):
        shutil.rmtree(dest, ignore_errors=True)
        sys.exit("--open-prs / --watch-prs need a github.com source")
    store.add_repo(name, a.source, dest, github.default_branch(dest), sha, a.open_prs, a.watch_prs)
    print(f"linked {name} @ {sha[:8]}")


def cmd_unlink(a):
    r = store.get_repo(a.name)
    if not r:
        sys.exit(f"not linked: {a.name}")
    shutil.rmtree(r["path"], ignore_errors=True)
    store.remove_repo(a.name)
    print(f"unlinked {a.name}")


def cmd_scan(a):
    r = store.get_repo(a.name)
    if not r:
        sys.exit(f"not linked: {a.name}")
    from . import scan
    from .agent import llm
    from .runner import detect, sandbox

    try:
        out = scan.full_scan(a.name, complete=llm.complete)
    except (detect.Unsupported, sandbox.SandboxError) as e:
        sys.exit(f"{a.name}: cannot run: {e}")
    store.set_last_sha(a.name, out["sha"])


def cmd_daemon(a):
    from . import daemon, service
    if a.action == "run":
        daemon.run(interval=a.interval, once=a.once)
    elif a.action == "install":
        print(service.install())
    elif a.action == "uninstall":
        print(service.uninstall())


def cmd_status(a):
    rows = store.list_repos()
    if not rows:
        print("no linked repos")
    for r in rows:
        done, total = store.progress(r["name"], github.head_sha(r["path"]))
        print(f"{r['name']}\t{r['branch']}\tbaseline {str(r['baseline_sha'])[:8]}\t"
              f"last {str(r['last_sha'])[:8]}\tscanned {done}/{total}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="secagent")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("link"); s.add_argument("source"); s.add_argument("--name")
    s.add_argument("--open-prs", action="store_true", help="push fixes and open DRAFT PRs on GitHub")
    s.add_argument("--watch-prs", action="store_true", help="also scan open pull requests (read-only on GitHub)")
    s.set_defaults(fn=cmd_link)
    s = sub.add_parser("unlink"); s.add_argument("name"); s.set_defaults(fn=cmd_unlink)
    s = sub.add_parser("scan"); s.add_argument("name"); s.add_argument("--commit"); s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("status"); s.set_defaults(fn=cmd_status)
    s = sub.add_parser("daemon"); s.add_argument("action", choices=["run", "install", "uninstall"])
    s.add_argument("--interval", type=int, default=300); s.add_argument("--once", action="store_true")
    s.set_defaults(fn=cmd_daemon)
    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
