"""Full-repo scan: enumerate routes -> checklist -> cheap deterministic probe -> LLM only to fix confirmed hits.

Resumable: every item's status lives in SQLite, so a crash or a spent LLM budget picks up where it stopped.
"""
import functools
import re
import json
import subprocess
import uuid
from pathlib import Path

from . import github, routes, static, store
from .agent import llm, loop, report
from .playbooks import REGISTRY, noauth
from .playbooks.base import SEND_METHODS
from .runner import detect, sandbox

MAX_FIXES_PER_RUN = 3  # keeps free-tier LLM use bounded; leftover candidates resume on the next run
STORED_XSS_MAX_PAIRS = 100  # shortcut: bounds write x read x param combinations tried on a repo with many
# routes (each is one write-then-read sandbox round trip per probe); raise it if a real repo needs more.


def full_scan(name: str, complete=llm.complete, max_fixes: int = MAX_FIXES_PER_RUN, log=print,
              files: set | None = None, enumerate_routes: bool = True,
              checkout=None, sha: str | None = None, key: str | None = None, pr: dict | None = None) -> dict:
    """files=None scans every route (initial attach); a set limits it to routes in those files, and a
    {file: line ranges} dict (from github.changed_lines) to routes whose handler the diff actually touches.
    enumerate_routes=False only resumes leftover work for this commit.

    A change maps to a route if it falls inside the handler or inside a repo function the handler calls
    (name-based call graph, see routes._deps).
    """
    r = store.get_repo(name)
    is_pr = checkout is not None  # a PR checkout: no regression state, and a fix may only target the PR's own branch
    pr_ref = (pr or {}).get("head_ref") if r["open_prs"] else None  # None: report only (not opted in, or a fork)
    path = str(checkout) if is_pr else r["path"]
    sha = sha or github.head_sha(path)
    name_main, name = name, (key or name)
    _static_checks(name_main, path, sha, files if is_pr else None, pr, log)  # first: works even if the app cannot run

    if enumerate_routes:
        items = [t[:6] for t in _targets(path, files)]
        store.add_scan_items(name, sha, items)
    done, total = store.progress(name, sha)
    log(f"{name} @ {sha[:8]}: {total} route/param targets, {done} already done")

    pending = store.items_with_status(name, sha, "pending")
    if pending:
        spec = detect.detect(path)  # raises Unsupported with a reason
        tag = f"secagent-probe:{uuid.uuid4().hex[:8]}"
        sandbox.build(path, spec, tag)
        try:
            with sandbox.run(tag, spec) as base:
                for it in pending:
                    if spec.reset and it["method"] != "GET":
                        sandbox.reset(base)  # an earlier POST payload may have written data
                    mod = REGISTRY[it["playbook"]]
                    cfg = spec.idor if it["playbook"] == "idor" else spec if it["playbook"] == "ssrf" else None
                    store.mark_item(name, sha, it["route"], it["param"], it["playbook"],
                                    mod.probe(base, it["route"], it["param"], cfg, _ctx(it)))
        finally:
            subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)

    fixed = 0
    known = {fp: branch for fp, _, branch in store.exploits(name_main)}
    todo = []
    for it in store.items_with_status(name, sha, "candidate"):
        fp = report.fingerprint({"playbook": it["playbook"], "route": it["route"], "param": it["param"]})
        if it["playbook"] == "noauth":
            _report_only(name, sha, it, log)
        elif fp in known:  # already reported; do not spend the model on it again every commit
            store.mark_item(name, sha, it["route"], it["param"], it["playbook"], "known", known[fp])
        else:
            todo.append(it)
    allowed = allowed_providers(r["source"], detect.detect(path)) if todo and complete is llm.complete else None
    if allowed is not None:
        log(f"  privacy: this repo's code may only go to: {', '.join(allowed) or 'no model'}")
    use = functools.partial(llm.complete, allowed=allowed) if allowed is not None else complete
    for it in todo[:max_fixes]:
        label = REGISTRY[it["playbook"]].LABEL
        confirm = {"playbook": it["playbook"], "route": it["route"], "param": it["param"]}
        extra = ""
        if it["playbook"] == "stored_xss":
            confirm["reader"] = json.loads(it["others"] or "{}").get("_reader")
            extra = f" The value written here is read back unescaped at `{confirm['reader']}`."
        hint = (f"Please fix this bug: {label} in `{it['route']}` ({it['method']}, `{it['param']}` in the {it['loc']}).{extra}\n"
                f"run_playbook arguments for it: {json.dumps(confirm)}")
        res = loop.run(path, complete=use, hint=hint, confirm=confirm)
        why = "; ".join((res.gate or {}).get("reasons", []))[:300] if res.status != "fixed" else ""
        if res.status == "fixed":
            fp = report.fingerprint(res.exploit)
            branch = f"secagent/fix-{fp}" if not is_pr else f"secagent/fix-pr{pr['number']}-{fp}" if pr_ref else None
            out = report.publish(name, path, sha, res, branch)
            if not is_pr:
                store.save_exploit(name, fp, res.exploit, branch)
            url = _maybe_open_pr(r, branch, pr_ref if is_pr else r["branch"], res, out, log) if branch else None
            store.mark_item(name, sha, it["route"], it["param"], it["playbook"], "fixed", url or str(out or "duplicate"))
            fixed += 1
        elif res.status == "llm_error":
            log("  model unavailable; will retry on the next run")  # item stays a candidate
        else:
            store.mark_item(name, sha, it["route"], it["param"], it["playbook"], res.status, why)
            _save_transcript(name, it, res)
        log(f"  {it['route']}?{it['param']}: {res.status}" + (f" ({why})" if why else ""))

    done, total = store.progress(name, sha)
    left = len(store.items_with_status(name, sha, "candidate"))
    log(f"progress {done}/{total}; {fixed} fixed this run; {left} candidates waiting for next run")
    return {"sha": sha, "done": done, "total": total, "fixed": fixed, "waiting": left}



def _targets(path, files=None) -> list[tuple]:
    """Every (route, param, playbook, method, loc, others, file, line) worth probing in a repo checkout."""
    idor_cfg = detect.detect(path).idor
    all_routes = list(routes.enumerate_routes(path))
    items = []
    for x in all_routes:
        method = next((m for m in SEND_METHODS if m in x["methods"]), None)  # never DELETE
        if method is None or not _touched(x, files):
            continue
        items.append((x["route"], "_jwt", "jwt", method, "query", "{}", x["file"], x["lines"][0]))
        if "GET" in x["methods"] and noauth.ADMIN_ROUTE.search(x["route"]):
            items.append((x["route"], "_noauth", "noauth", "GET", "query", "{}", x["file"], x["lines"][0]))
        for p in x["params"]:
            loc = x["locations"].get(p, "query")
            others = json.dumps({q: "secagent" for q in x["params"] if q != p})
            ctx = (method, loc, others, x["file"], x["lines"][0])
            items += [(x["route"], p, pb, *ctx) for pb in ("sqli", "cmdi", "xss", "pathtrav", "redirect", "ssrf")]
            if idor_cfg and p == idor_cfg.get("param", "id") and \
                    sum(x["route"] in u.get("owns", {}) for u in idor_cfg["users"]) >= 2:
                items.append((x["route"], p, "idor", *ctx))
    items += _stored_xss_targets(all_routes, files)
    return items


def _stored_xss_targets(all_routes, files) -> list[tuple]:
    """Pair every POST/PUT/PATCH route (candidate writer) with every GET route in the same app (candidate
    reader): try writing the payload through the writer, then check whether it comes back unescaped in the
    reader's HTML. This is a heuristic (nothing in the repo declares which route reads back what another
    route wrote), so false positives are bounded the same way as every other playbook: only a pairing where
    the payload is actually seen reflected, unescaped, in a real response is ever reported.

    Only pairs where the writer or the reader is in scope (per `_touched`) are tried, matching how the rest of
    `_targets` only re-tests what a diff could plausibly affect; a change to only the reader OR only the
    writer side of a pair is still caught, but a pairing where neither side changed is skipped.

    Tried round-robin across writers, not one writer fully exhausted before the next starts: with a
    per-writer depth-first order, a repo with several uninteresting writers ahead of the real one in file
    order could burn the whole cap before ever trying the one pairing that matters (found on this
    project's own fixture: /comment was the 4th writer, and /login's 2 params alone exceeded the old cap
    of 30 before /comment was ever reached). Within one writer, same-file readers are tried first, since a
    write/read pair is most often declared close together.
    """
    writers = [x for x in all_routes if any(m in x["methods"] for m in ("POST", "PUT", "PATCH")) and x["params"]]
    readers = [x for x in all_routes if "GET" in x["methods"]]

    def pairs_for(w):
        wmethod = next(m for m in ("POST", "PUT", "PATCH") if m in w["methods"])
        ordered_readers = sorted(readers, key=lambda r: r["file"] != w["file"])
        for p in w["params"]:
            wloc = w["locations"].get(p, "query")
            wothers = {q: "secagent" for q in w["params"] if q != p}
            for r in ordered_readers:
                if r["route"] == w["route"] or not (_touched(w, files) or _touched(r, files)):
                    continue
                others = json.dumps({**wothers, "_reader": r["route"]})
                yield (w["route"], p, "stored_xss", wmethod, wloc, others, w["file"], w["lines"][0])

    pending = [pairs_for(w) for w in writers]
    items = []
    while pending and len(items) < STORED_XSS_MAX_PAIRS:
        for it in list(pending):
            item = next(it, None)
            if item is None:
                pending.remove(it)
                continue
            items.append(item)
            if len(items) >= STORED_XSS_MAX_PAIRS:
                break
    return items


def allowed_providers(source: str, spec, is_private=github.is_private) -> list | None:
    """Which model providers may see this repo's code. An explicit `allow_providers` in .secagent.yml wins; otherwise a private
    GitHub repo may only go to Anthropic (free tiers can log prompts); public or local repos may use any configured provider."""
    if spec.allow_providers is not None:
        return list(spec.allow_providers)
    slug = github.slug(source or "")
    if slug and is_private(slug):
        return ["anthropic"]
    return None


def probe_path(path, log=print) -> list[dict]:
    """Stateless, model-free scan of a checkout: returns one finding per confirmed vulnerable route/param,
    each with the payload that proved it. Nothing is written to ~/.secagent."""
    path = str(path)
    targets = _targets(path)
    spec = detect.detect(path)
    tag = f"secagent-probe:{uuid.uuid4().hex[:8]}"
    sandbox.build(path, spec, tag)
    found = []
    try:
        with sandbox.run(tag, spec) as base:
            for route, param, pb, method, loc, others, file, line in targets:
                if spec.reset and method != "GET":
                    sandbox.reset(base)
                mod = REGISTRY[pb]
                cfg = spec.idor if pb == "idor" else spec if pb == "ssrf" else None
                ctx = {"method": method, "loc": loc, "others": json.loads(others)}
                if mod.probe(base, route, param, cfg, ctx) != "candidate":
                    continue
                for pay in mod.PAYLOADS:
                    exploit = mod.make_exploit(route, param, pay, "", cfg, ctx)
                    r = mod.replay(base, exploit, cfg)
                    if r["exploited"]:
                        found.append({"playbook": pb, "label": mod.LABEL, "route": route, "param": param, "method": method,
                                      "file": file, "line": line, "payload": str(exploit["payload"] or "(none)") if pb != "idor" else "(another user's object id)",
                                      "proof": r["summary"]})
                        log(f"  FOUND {mod.LABEL}: {method} {route} ({param}) {file}:{line}")
                        break
    finally:
        subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)
    return found


def _touched(route: dict, changed) -> bool:
    """changed: None (everything), a set of file names, or {file: [(first, last)]} line ranges from a diff."""
    if changed is None:
        return True
    if isinstance(changed, dict):
        spans = [(route["file"], *route["lines"]), *route.get("deps", [])]
        return any(a <= hi and b >= lo for f, lo, hi in spans for a, b in changed.get(f, []))
    return route["file"] in changed


def _ctx(it) -> dict:
    return {"method": it["method"], "loc": it["loc"], "others": json.loads(it["others"] or "{}")}


def _maybe_open_pr(r, branch, base, res, report_path, log):
    """Only for repos linked with --open-prs, and only the first time (a report path means it is new)."""
    if not (r["open_prs"] and report_path):
        return None
    try:
        url = github.open_pr(Path(r["path"]), branch, base,
                             f"secagent: fix {REGISTRY[res.exploit['playbook']].LABEL} in {res.exploit['route']}",
                             Path(report_path).read_text(), github.slug(r["source"]))
    except Exception as e:  # a failed push must not lose the local report or stop the scan
        log(f"  could not open PR: {type(e).__name__}: {str(e)[:200]}")
        return None
    log(f"  draft PR: {url}")
    return url


def replay_stored(name: str, log=print) -> list[str]:
    """No-LLM regression check: replay every past exploit against the current checkout.

    Exploitable AND its fix branch is merged -> regression (reported). Exploitable and fix not merged -> still
    open, expected. Not exploitable -> fixed or gone.
    """
    stored = store.exploits(name)
    if not stored:
        return []
    r = store.get_repo(name)
    path, sha = r["path"], github.head_sha(r["path"])
    spec = detect.detect(path)
    tag = f"secagent-replay:{uuid.uuid4().hex[:8]}"
    sandbox.build(path, spec, tag)
    regressions = []
    try:
        with sandbox.run(tag, spec) as base:
            for fp, exploit, branch in stored:
                exploited = REGISTRY[exploit["playbook"]].replay(
                    base, exploit, spec.idor if exploit["playbook"] == "idor" else None)["exploited"]
                if exploited and github.is_merged(path, branch):
                    regressions.append(fp)
                    out = store.home() / "reports" / name
                    out.mkdir(parents=True, exist_ok=True)
                    (out / f"regression-{fp}-{sha[:8]}.md").write_text(
                        f"# REGRESSION: {exploit['route']} is exploitable again at {sha[:8]}\n\n"
                        f"The fix `{branch}` was merged, but the stored exploit works again "
                        f"(payload `{exploit['payload']}`, param `{exploit['param']}`).\n")
                    log(f"  REGRESSION {exploit['route']} ({fp}) at {sha[:8]}")
                else:
                    log(f"  replay {exploit['route']} ({fp}): {'open, fix not merged' if exploited else 'not exploitable'}")
    finally:
        subprocess.run(["docker", "rmi", "-f", tag], capture_output=True)
    return regressions


def _static_checks(name, path, sha, changed, pr, log):
    """Secrets, code, Dockerfile and dependency checks, once per commit, into reports/<name>/static[-pr<N>].md. The default
    branch is checked whole; a pull request only on the lines it changes."""
    f = store.home() / "reports" / name / (f"static-pr{pr['number']}.md" if pr else "static.md")
    old = f.read_text() if f.exists() else ""
    if sha in old:
        return
    found = [x for x in static.scan(path)
             if not isinstance(changed, dict) or any(a <= x["line"] <= b for a, b in changed.get(x["file"], []))]
    lines = [f"- **{x['label']}** `{x['file']}:{x['line']}`: {x['proof']}" for x in found]
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(f"# Checks without the sandbox: {name} @ {sha}\n\nNot auto-fixed; review each one.\n\n" + ("\n".join(lines) or "Nothing found.") + "\n")
    for x, line in zip(found, lines):
        if line not in old:
            log(f"  FOUND {x['label']}: {x['file']}:{x['line']}")
    if found:
        log(f"  {len(found)} finding(s) for your review: {f}")


def _report_only(name, sha, it, log):
    """A proved bug whose fix is the owner's decision: write it down, never spend the model on it."""
    d = store.home() / "reports" / name
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"{report.fingerprint(it)}.md"
    f.write_text(f"# Security finding: {REGISTRY[it['playbook']].LABEL} in `{it['route']}` ({name} @ {sha[:8]})\n\n"
                 "**Status:** proved, not fixed. The sandboxed app returned records to a request with no credentials.\n\n"
                 "secagent does not patch this: you decide who may see it. Check the login on the server, not only in the page.\n")
    store.mark_item(name, sha, it["route"], it["param"], it["playbook"], "needs_review", str(f))
    log(f"  {it['route']}: {REGISTRY[it['playbook']].LABEL}, needs your review: {f}")


def _save_transcript(name, it, res):
    """Keep the model's conversation for items that did not end fixed, so the failure can be read later."""
    d = store.home() / "reports" / name
    d.mkdir(parents=True, exist_ok=True)
    f = d / f"failed-{it['playbook']}-{re.sub(r'[^A-Za-z0-9]+', '_', it['route'])}-{it['param']}.txt"
    f.write_text(f"status={res.status} provider={res.provider}\n\n" + "\n\n".join(
        f"[{m.get('role')}] {str(m.get('content') or m.get('tool_calls') or '')[:1500]}" for m in res.transcript))
