"""`secagent doctor`: check the machine is ready, and say how to fix what is not. Never prints key values."""
import platform
import shutil
import subprocess
import sys

from . import store
from .agent import llm


def _ok(cmd, timeout=20) -> bool:
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _docker_daemon_hint(daemon_ok: bool) -> str:
    """Say precisely what is missing/broken: docker CLI, colima not running, or some other docker context issue."""
    if daemon_ok:
        return ""
    if not shutil.which("docker"):
        return "docker CLI is missing: brew install colima docker (macOS) or install Docker Engine (Linux)"
    if shutil.which("colima"):
        colima_up = _ok(["colima", "status"])
        if not colima_up:
            return "colima is not running: colima start --cpu 2 --memory 3"
        return "colima is running but `docker info` still fails: check `docker context ls`, or try colima restart"
    return ("docker daemon is not reachable: start Docker Desktop (macOS/Windows) or the docker service (Linux); "
            "or install colima (brew install colima) and run colima start --cpu 2 --memory 3")


def checks() -> list[tuple[str, bool, str, bool]]:
    """(name, ok, how to fix, required)"""
    keys = llm.load_keys()
    providers = [n for n, _ in llm.providers(keys)]
    kf = store.home() / "keys.env"
    daemon_ok = bool(shutil.which("docker")) and _ok(["docker", "info"])
    return [
        ("python >= 3.10", sys.version_info >= (3, 10), "install Python 3.10 or newer", True),
        ("git", bool(shutil.which("git")), "install git", True),
        ("docker CLI", bool(shutil.which("docker")), "brew install colima docker (macOS) or install Docker Engine", True),
        ("docker daemon running", daemon_ok, _docker_daemon_hint(daemon_ok), True),
        ("a model key", bool(providers),
         f"add a free key to {kf}, e.g. GEMINI_API_KEY=... (aistudio.google.com/apikey); no quotes", True),
        ("keys.env is private (chmod 600)", not kf.exists() or (kf.stat().st_mode & 0o077) == 0, f"chmod 600 {kf}", False),
        ("gh CLI logged in (only for --open-prs / --watch-prs)", bool(shutil.which("gh")) and _ok(["gh", "auth", "status"]),
         "brew install gh && gh auth login", False),
        ("background service installed (optional)", platform.system() != "Darwin" or _ok(["launchctl", "list", "com.secagent.daemon"]),
         "secagent daemon install", False),
    ]


def run() -> bool:
    ready = True
    for name, ok, fix, required in checks():
        mark = "ok  " if ok else ("FAIL" if required else "warn")
        print(f"[{mark}] {name}" + ("" if ok else f"\n        -> {fix}"))
        ready &= ok or not required
    providers = [n for n, _ in llm.providers(llm.load_keys())]
    print("model chain:", " -> ".join(providers) or "none")
    print("ready" if ready else "not ready: fix the FAIL items above")
    return ready
