import argparse
import json
import re
import shutil
import sys
from pathlib import Path

from . import __version__, github, store


NAME_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def cmd_setup(a):
    """Ask for the user's own model key and save it. The key is typed hidden and never printed."""
    import getpass
    import importlib.util
    from .agent import llm

    if not sys.stdin.isatty():
        sys.exit("secagent setup needs a terminal")
    print("secagent uses your own AI key to write fixes. It is saved only on this computer. Which service is it for?")
    for i, (label, _) in enumerate(llm.SETUP, 1):
        print(f"  {i}. {label}")
    pick = input(f"Number (1-{len(llm.SETUP)}, Enter to skip): ").strip()
    if not pick:
        print("skipped; add a key any time with: secagent setup")
        return
    if pick not in [str(i) for i in range(1, len(llm.SETUP) + 1)]:
        sys.exit("not one of the numbers above; nothing saved")
    name, new = llm.SETUP[int(pick) - 1][1], {}
    if name == "OPENAI_API_KEY":
        new["OPENAI_BASE_URL"] = input("API address (Enter for https://api.openai.com/v1): ").strip() or "https://api.openai.com/v1"
        if not re.match(r"https://|http://(localhost|127\.0\.0\.1)[:/]", new["OPENAI_BASE_URL"]):  # a key must not travel unencrypted
            sys.exit("the address must start with https://; nothing saved")
        new["OPENAI_MODEL"] = input("Model name: ").strip()
    new[name] = getpass.getpass("Paste your key (it stays hidden): ").strip()
    if not all(re.fullmatch(r"[!-~]+", v) for v in new.values()):
        sys.exit("empty, or contains spaces; nothing saved")
    llm.save_keys(new)
    print(f"saved to {store.home() / 'keys.env'}")
    if name == "ANTHROPIC_API_KEY" and not importlib.util.find_spec("anthropic"):
        print("one more step for Claude: pipx inject secagent anthropic")


def _ask_for_key():
    """First use in a terminal without any key: offer setup. Never blocks the service, CI or a pipe."""
    from .agent import llm
    if sys.stdin.isatty() and not llm.providers(llm.load_keys()):
        cmd_setup(None)


def cmd_link(a):
    name = a.name or github.repo_name(a.source)
    if not NAME_OK.fullmatch(name) or ".." in name:  # the name becomes a folder that link may delete and recreate
        sys.exit(f"invalid repo name {name!r}: use letters, digits, dot, dash, underscore (pass --name)")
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
    _ask_for_key()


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
    _ask_for_key()
    from . import scan
    from .agent import llm
    from .runner import detect, sandbox

    try:
        with store.repo_lock(a.name):
            out = scan.full_scan(a.name, complete=llm.complete, max_fixes=a.max_fixes)
    except store.Busy:
        sys.exit(f"{a.name}: another scan is already running")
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


def cmd_probe(a):
    """Model-free, stateless scan of a folder or git URL; prints findings, optionally writes SARIF/HTML."""
    import tempfile
    from . import export, scan, static
    from .runner import detect, sandbox

    src, tmp = a.source, None
    if not Path(src).is_dir():  # a git URL: clone it into a throwaway folder
        tmp = tempfile.mkdtemp(prefix="secagent-probe-")
        github.clone(src, Path(tmp) / "repo")
        src = str(Path(tmp) / "repo")
    found = static.scan(src)  # no sandbox needed: secrets, Dockerfile rules, vulnerable dependencies
    try:
        if not a.static_only:
            found += scan.probe_path(src)
    except (detect.Unsupported, sandbox.SandboxError) as e:
        print(f"dynamic checks skipped: {e}")  # static results are still worth reporting
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    for f in found:
        if f.get("kind") == "static":
            print(f"  FOUND {f['label']}: {f['file']}:{f['line']}")
    export.write(found, a.sarif, a.html)
    print(f"{len(found)} confirmed finding(s)")
    if a.json:
        Path(a.json).write_text(json.dumps(found, indent=2))
    sys.exit(1 if (found and a.fail_on_findings) else 0)


def cmd_report(a):
    from . import export
    findings = store.findings(a.name)
    export.write(findings, a.sarif, a.html)
    print(f"{len(findings)} fixed finding(s) written")


def cmd_doctor(a):
    from . import doctor
    sys.exit(0 if doctor.run() else 1)


def cmd_usage(a):
    """Requests per provider per day, for free-tier visibility (no cap enforcement yet)."""
    rows = store.usage_counts(a.days)
    if not rows:
        print("no usage recorded yet")
        return
    print(f"{'PROVIDER':<15}{'DAY':<12}{'OK':>5}{'FAIL':>6}")
    for r in rows:
        print(f"{r['provider']:<15}{r['day']:<12}{r['ok_count']:>5}{r['fail_count']:>6}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="secagent")
    p.add_argument("--version", action="version", version=f"secagent {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup", help="add your own AI key (hidden input, saved only on this computer)"); s.set_defaults(fn=cmd_setup)
    s = sub.add_parser("link"); s.add_argument("source"); s.add_argument("--name")
    s.add_argument("--open-prs", action="store_true", help="push fixes and open DRAFT PRs on GitHub")
    s.add_argument("--watch-prs", action="store_true", help="also scan open pull requests (with --open-prs, fixes are offered as draft PRs against the PR branch)")
    s.set_defaults(fn=cmd_link)
    s = sub.add_parser("unlink"); s.add_argument("name"); s.set_defaults(fn=cmd_unlink)
    s = sub.add_parser("scan"); s.add_argument("name"); s.add_argument("--commit")
    s.add_argument("--max-fixes", type=int, default=3, help="stop after this many verified fixes (each costs model requests)")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("status"); s.set_defaults(fn=cmd_status)
    s = sub.add_parser("probe", help="scan a folder or git URL with no model and no linking; prints confirmed findings")
    s.add_argument("source"); s.add_argument("--sarif"); s.add_argument("--html"); s.add_argument("--json", metavar="FILE", help="write findings as JSON")
    s.add_argument("--static-only", action="store_true", help="skip the sandbox; secrets, Dockerfile and dependency checks only")
    s.add_argument("--fail-on-findings", action="store_true", help="exit 1 if anything is confirmed (for CI)")
    s.set_defaults(fn=cmd_probe)
    s = sub.add_parser("report", help="export a linked repo's fixed findings as HTML or SARIF")
    s.add_argument("name"); s.add_argument("--sarif"); s.add_argument("--html"); s.set_defaults(fn=cmd_report)
    s = sub.add_parser("doctor", help="check that everything secagent needs is in place"); s.set_defaults(fn=cmd_doctor)
    s = sub.add_parser("usage", help="requests per provider per day (free-tier visibility; no cap enforcement)")
    s.add_argument("--days", type=int, default=30); s.set_defaults(fn=cmd_usage)
    s = sub.add_parser("daemon"); s.add_argument("action", choices=["run", "install", "uninstall"])
    s.add_argument("--interval", type=int, default=300); s.add_argument("--once", action="store_true")
    s.set_defaults(fn=cmd_daemon)
    a = p.parse_args(argv)
    try:
        a.fn(a)
    except RuntimeError as e:  # git/gh/docker failures: say what happened, not a traceback
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
