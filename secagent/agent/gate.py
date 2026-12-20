"""Patch acceptance. A patch is accepted only if every check passes."""
import re

MAX_CHANGED_LINES = 30


def diff_stats(diff: str) -> tuple[int, int]:
    files = len(re.findall(r"^diff --git ", diff, re.M))
    changed = sum(1 for l in diff.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---")))
    return files, changed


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
    return {
        "passed": not reasons,
        "reasons": reasons,
        # no tests means the fix is only proven against the exploit and one legit request
        "confidence": "high" if tests["status"] == "passed" else "medium (no repo tests ran)",
    }
