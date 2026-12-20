"""Patch acceptance. A patch is accepted only if every check passes."""
import re

MAX_CHANGED_LINES = 30


def diff_stats(diff: str) -> tuple[int, int]:
    files = len(re.findall(r"^diff --git ", diff, re.M))
    changed = sum(1 for l in diff.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---")))
    return files, changed


# calls that are the usual sink of an injection bug; deleting one with no stand-in usually disables the feature
SINKS = ("os.system", "os.popen", "subprocess", "execute(", "executemany(", "eval(", "exec(", "render_template_string")


def removed_sinks(diff: str) -> list[str]:
    """Sink calls the patch deletes without adding any call to the same sink."""
    old = [l[1:] for l in diff.splitlines() if l.startswith("-") and not l.startswith("---")]
    new = [l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++")]
    return [s for s in SINKS if any(s in l for l in old) and not any(s in l for l in new)]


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
    warnings = [f"patch deletes `{s}` without replacing it: the feature may be disabled, check it works" for s in removed]
    # no tests means the fix is only proven against the exploit and one legit request
    confidence = "high" if tests["status"] == "passed" else "medium (no repo tests ran)"
    if warnings:
        confidence = "low (patch removes the vulnerable call, review that the feature still works)"
    return {"passed": not reasons, "reasons": reasons, "warnings": warnings, "confidence": confidence}
