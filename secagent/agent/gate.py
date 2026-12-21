"""Patch acceptance. A patch is accepted only if every check passes."""
import re

MAX_CHANGED_LINES = 30


def diff_stats(diff: str) -> tuple[int, int]:
    files = len(re.findall(r"^diff --git ", diff, re.M))
    changed = sum(1 for l in diff.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---")))
    return files, changed


# calls that are the usual sink of an injection bug; deleting one with no stand-in usually disables the feature
SINKS = ("os.system", "os.popen", "subprocess", "execute(", "executemany(", "eval(", "exec(", "render_template_string")

# sinks with (essentially) no legitimate replacement for user-controlled input: a model that deletes
# these outright is usually doing the right thing (there is no safe way to eval/exec untrusted data),
# so their removal with nothing in its place is always a warning, never a hard failure.
NO_SAFE_REPLACEMENT_NEEDED = ("eval(", "exec(")

# per-sink regex that, if it matches one of the patch's *added* lines, counts as "the sink was swapped
# for its safe equivalent" rather than "deleted with the feature now gone". Chosen to match the actual
# fix shapes this codebase's own playbooks/tests produce (tests/test_playbooks.py FIXES):
#   - render_template_string(...)  ->  render_template(...)               (SSTI: static vs. dynamic template)
#   - os.system/os.popen/subprocess(shell string) -> subprocess.x([...])  (cmdi: argv list, not a shell string)
#   - execute(/executemany(f"...")  ->  execute("...", (param,))          (SQLi: placeholder + bound params)
# execute(/executemany( rarely show up in `removed_sinks` at all for a parameterized fix, because the
# literal substring "execute(" is still present in the new line -- this regex only matters when the old
# call used a *different* sink spelling that still counts as removed (e.g. the family check below), or
# when checking a sibling sink name.
_SHELL_LIST_ARGS = re.compile(r"subprocess\.\w+\(\s*\[")
_SQL_PARAMETERIZED = re.compile(r"execute(?:many)?\([^)]*,\s*[\(\[]")
SAFE_REPLACEMENT = {
    "render_template_string": re.compile(r"render_template\("),
    "os.system": _SHELL_LIST_ARGS,
    "os.popen": _SHELL_LIST_ARGS,
    "subprocess": _SHELL_LIST_ARGS,
    "execute(": _SQL_PARAMETERIZED,
    "executemany(": _SQL_PARAMETERIZED,
}


def removed_sinks(diff: str) -> list[str]:
    """Sink calls the patch deletes without adding any call to the same sink."""
    old = [l[1:] for l in diff.splitlines() if l.startswith("-") and not l.startswith("---")]
    new = [l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++")]
    return [s for s in SINKS if any(s in l for l in old) and not any(s in l for l in new)]


def _new_lines(diff: str) -> list[str]:
    return [l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++")]


def _replaced_safely(sink: str, new_lines: list[str]) -> bool:
    pattern = SAFE_REPLACEMENT.get(sink)
    if pattern is None:
        return False
    if pattern is _SHELL_LIST_ARGS:
        # a list-args call still wired to shell=True is not the safe fix; the real fix drops shell=True
        return any(pattern.search(l) and "shell=True" not in l for l in new_lines)
    return any(pattern.search(l) for l in new_lines)


def check(replay: dict, diff: str, tests: dict) -> dict:
    files, changed = diff_stats(diff)
    reasons = []
    if replay["exploited"]:
        reasons.append("exploit still works")
    if not replay["legit_ok"]:
        reasons.append("legitimate request broke")
    if tests["status"] == "failed":
        reasons.append("repo tests failed")
    if files != 1:
        reasons.append(f"patch touches {files} files (must be 1)")
    if changed > MAX_CHANGED_LINES:
        reasons.append(f"patch too large ({changed} changed lines, max {MAX_CHANGED_LINES})")

    removed = removed_sinks(diff)
    new_lines = _new_lines(diff)
    # Deleting a sink is fine when a recognized safe equivalent takes its place (SAFE_REPLACEMENT) or
    # when the sink has no legitimate replacement to begin with (NO_SAFE_REPLACEMENT_NEEDED, i.e.
    # eval/exec -- removing the call is itself the normal fix). Otherwise the patch likely just deleted
    # the vulnerable route/feature instead of fixing it, which the exploit-fails/legit-ok/tests-passed
    # checks above can't catch on their own (there's nothing left to exploit). We can't reliably tell
    # from a unified diff alone whether the surrounding handler still exists to make use of a "fix" that
    # isn't in SAFE_REPLACEMENT, so we take the conservative reading and hard-fail rather than warn:
    # shortcut: this will also hard-fail a legitimate fix pattern we haven't allow-listed yet; a human
    # reviews every patch anyway (AGENTS.md), so a false rejection here just means writing another fix,
    # not shipping a broken one.
    no_replacement_needed = [s for s in removed if s in NO_SAFE_REPLACEMENT_NEEDED]
    unsafely_removed = [s for s in removed if s not in NO_SAFE_REPLACEMENT_NEEDED and not _replaced_safely(s, new_lines)]
    for s in unsafely_removed:
        reasons.append(f"patch deletes `{s}` with no recognized safe replacement (the feature is likely disabled, not fixed)")
    warnings = [f"patch deletes `{s}` without replacing it: the feature may be disabled, check it works" for s in no_replacement_needed]
    # no tests means the fix is only proven against the exploit and one legit request
    confidence = "high" if tests["status"] == "passed" else "medium (no repo tests ran)"
    if warnings:
        confidence = "low (patch removes the vulnerable call, review that the feature still works)"
    return {"passed": not reasons, "reasons": reasons, "warnings": warnings, "confidence": confidence}
