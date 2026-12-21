"""Detection benchmark: probe each app with no model and compare against the ground truth in apps.yml.

    python benchmarks/run.py [--only NAME] [--json out.json]

Costs no model requests. Fix rates are not measured here because they depend on the model; see the README for observed runs.
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from secagent import scan  # noqa: E402


def prepare(app: dict, tmp: Path) -> Path:
    dest = tmp / app["name"].replace("/", "_")
    if "git" in app:
        subprocess.run(["git", "clone", "-q", app["git"], str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", app["commit"]], check=True)
    else:
        shutil.copytree(ROOT / app["path"], dest, ignore=shutil.ignore_patterns("__pycache__"))
    if app.get("config"):
        (dest / ".secagent.yml").write_text(yaml.safe_dump(app["config"]))
    return dest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--json")
    a = ap.parse_args()
    results = []
    with tempfile.TemporaryDirectory(prefix="secagent-bench-") as t:
        for app in yaml.safe_load((ROOT / "benchmarks" / "apps.yml").read_text()):
            if a.only and a.only != app["name"]:
                continue
            start = time.time()
            try:
                found = scan.probe_path(prepare(app, Path(t)), log=lambda *x: None)
                err = None
            except Exception as e:  # an app that cannot run is a result, not a crash
                found, err = [], f"{type(e).__name__}: {e}"[:200]
            got = {(f["playbook"], f["route"]) for f in found}
            want = {tuple(x) for x in app["expected"]}
            results.append({"app": app["name"], "expected": len(want), "found": len(want & got), "missed": sorted(want - got),
                            "unlisted": sorted(got - want), "clean": bool(app.get("clean")), "error": err,
                            "seconds": round(time.time() - start)})
            print(results[-1], flush=True)
    exp = sum(r["expected"] for r in results)
    hit = sum(r["found"] for r in results)
    fp = sum(len(r["unlisted"]) for r in results if r["clean"])
    print(f"\n| app | found / known | missed | unlisted findings | seconds |\n|---|---|---|---|---|")
    for r in results:
        note = r["error"] or ""
        print(f"| {r['app']} | {r['found']} / {r['expected']} | {', '.join(f'{p} {x}' for p, x in r['missed']) or '-'} | "
              f"{len(r['unlisted'])}{' (false positives)' if r['clean'] else ''} | {r['seconds']} {note} |")
    print(f"\nrecall on listed vulnerabilities: {hit}/{exp}; false positives on clean apps: {fp}")
    if a.json:
        Path(a.json).write_text(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
