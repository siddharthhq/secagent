"""launchd (macOS) install. Writing the plist is harmless; loading it starts a 24/7 process, so `install` is
only ever run by the user."""
import plistlib
import subprocess
import sys
from pathlib import Path

LABEL = "com.secagent.daemon"
PLIST = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def plist_dict() -> dict:
    from . import store
    log = store.home() / "daemon.log"
    return {
        "Label": LABEL,
        "ProgramArguments": [sys.executable, "-m", "secagent.cli", "daemon", "run"],
        "RunAtLoad": True,
        "KeepAlive": True,  # restart after a crash
        "StandardOutPath": str(log),
        "StandardErrorPath": str(log),
        # launchd has a minimal PATH; the sandbox needs git and docker
        "EnvironmentVariables": {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"},
    }


def install() -> str:
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    PLIST.write_bytes(plistlib.dumps(plist_dict()))
    subprocess.run(["launchctl", "unload", str(PLIST)], capture_output=True)
    r = subprocess.run(["launchctl", "load", str(PLIST)], capture_output=True, text=True)
    return f"installed {PLIST}" if r.returncode == 0 else f"wrote {PLIST}, launchctl load failed: {r.stderr.strip()}"


def uninstall() -> str:
    subprocess.run(["launchctl", "unload", str(PLIST)], capture_output=True)
    PLIST.unlink(missing_ok=True)
    return "uninstalled"
