"""Build and run a repo in a locked-down container, bound to 127.0.0.1 on a random host port."""
import subprocess
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import httpx

from .detect import RunSpec


PROXY_IMAGE = "secagent-proxy:1"
# Built locally (not pulled) so it works even where `docker pull` needs credential helpers that are not installed.
PROXY_DOCKERFILE = "FROM alpine:3.20\nRUN apk add --no-cache socat\nENTRYPOINT [\"socat\"]\n"


class SandboxError(Exception):
    pass


_ACTIVE: dict = {}  # base url -> (target container id, spec)


def reset(base: str, health_timeout: int = 40) -> None:
    """Restart the target so state written by an earlier attack (rows, sessions) is gone, then log in again.

    shortcut: this only resets state the app keeps in memory or inside its own container. A database in a
    separate container or a mounted volume is not reset (compose support would be needed).
    """
    target, spec = _ACTIVE[base]
    _docker("restart", "-t", "1", target)
    _wait_healthy(base, spec, target, health_timeout)
    if spec.auth:
        from .. import auth
        auth.login(base, spec.auth, _first=False)


def _docker(*args, check=True, timeout=600):
    r = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SandboxError(f"docker {args[0]} failed: {r.stderr.strip()[-500:]}")
    return r.stdout.strip()


def ensure_proxy_image() -> None:
    if subprocess.run(["docker", "image", "inspect", PROXY_IMAGE], capture_output=True).returncode == 0:
        return
    r = subprocess.run(["docker", "build", "-q", "-t", PROXY_IMAGE, "-"], input=PROXY_DOCKERFILE,
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise SandboxError(f"proxy image build failed: {r.stderr.strip()[-300:]}")


def build(repo: Path, spec: RunSpec, tag: str) -> None:
    ctx = Path(repo) / spec.context
    _docker("build", "-q", "-t", tag, "-f", str(ctx / spec.dockerfile), str(ctx))


def _wait_healthy(base, spec, cid, health_timeout):
    deadline = time.time() + health_timeout
    while time.time() < deadline:
        try:
            if httpx.get(base + spec.health_path, timeout=1).status_code < 500:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.5)
    logs = _docker("logs", "--tail", "20", cid, check=False)
    raise SandboxError(f"health check failed at {spec.health_path}; logs: {logs[-300:]}")


@contextmanager
def run(tag: str, spec: RunSpec, health_timeout: int = 40):
    """Yield the base URL of a healthy container; always remove everything afterwards.

    The target sits on an --internal network, so it has NO route to the internet or the host. A tiny socat
    proxy joined to both that network and the default bridge forwards our requests in, and is the only thing
    published (to 127.0.0.1 on a random port).
    """
    net = f"secagent-net-{uuid.uuid4().hex[:8]}"
    env_flags = [x for k, v in spec.env.items() for x in ("-e", f"{k}={v}")]
    ensure_proxy_image()
    _docker("network", "create", "--internal", net)
    target = proxy = None
    try:
        target = _docker(
            "run", "-d", "--rm", "--network", net, "--network-alias", "target",
            "--memory", "512m", "--cpus", "1", "--pids-limit", "256",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", *env_flags, tag)
        proxy = _docker(
            "run", "-d", "--rm", "-p", f"127.0.0.1::{spec.port}", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", PROXY_IMAGE,
            f"tcp-listen:{spec.port},fork,reuseaddr", f"tcp:target:{spec.port}")
        _docker("network", "connect", net, proxy)
        mapped = _docker("port", proxy, str(spec.port)).splitlines()[0]  # e.g. 127.0.0.1:49153
        base = f"http://{mapped}"
        _wait_healthy(base, spec, target, health_timeout)
        _ACTIVE[base] = (target, spec)
        if spec.auth:  # every consumer of the sandbox (probes, agent, replays) then acts as a logged-in user
            from .. import auth
            auth.login(base, spec.auth)
        yield base
    finally:
        _ACTIVE.pop(base, None) if "base" in locals() else None
        for c in (proxy, target):
            if c:
                _docker("rm", "-f", c, check=False)
        _docker("network", "rm", net, check=False)
