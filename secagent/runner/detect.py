"""Decide how to run a repo. Order: .secagent.yml override, then Dockerfile. Anything else is reported as unsupported."""
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class RunSpec:
    dockerfile: str = "Dockerfile"
    context: str = "."
    port: int = 8000
    health_path: str = "/health"
    test_cmd: str | None = None
    env: dict = field(default_factory=dict)
    reset: bool = True  # restart the app before each probe that may write data (POST/PUT/PATCH)
    auth: dict | None = None  # login flow so protected routes can be tested, see secagent/auth.py
    allow_providers: list | None = None  # model providers that may see this repo's code; default depends on privacy
    idor: dict | None = None  # accounts for the IDOR playbook, see playbooks/idor.py


class Unsupported(Exception):
    """Raised with a human-readable reason; surfaced in `secagent status`."""


def detect(repo: Path) -> RunSpec:
    repo = Path(repo)
    cfg = {}
    f = repo / ".secagent.yml"
    if f.exists():
        cfg = yaml.safe_load(f.read_text()) or {}
    spec = RunSpec(**{k: v for k, v in cfg.items() if k in RunSpec.__dataclass_fields__})

    dockerfile = repo / spec.context / spec.dockerfile
    if not dockerfile.exists():
        module = _flask_module(repo / spec.context)
        if not module:
            # shortcut: no compose; only plain Flask apps get a generated Dockerfile, add more when a real repo needs them
            raise Unsupported("no Dockerfile, and not a plain Flask app with a requirements.txt (add a Dockerfile or .secagent.yml)")
        spec.port = cfg.get("port", 5000)
        spec.dockerfile = _write_dockerfile(module, spec.port)
        return spec
    if "port" not in cfg:
        m = re.search(r"^\s*EXPOSE\s+(\d+)", dockerfile.read_text(), re.M)
        if m:
            spec.port = int(m.group(1))
    return spec


def _flask_module(ctx: Path) -> str | None:
    """Dotted module of the file that creates the Flask app, if the repo is a plain Flask app."""
    if not (ctx / "requirements.txt").exists():
        return None
    for name in ("app.py", "wsgi.py", "main.py", "server.py", "run.py", "application.py"):
        f = ctx / name
        if f.exists() and re.search(r"\bFlask\(", f.read_text(errors="ignore")):
            return f.stem
    return None


def _write_dockerfile(module: str, port: int) -> str:
    """Generated Dockerfile kept outside the repo; build() accepts an absolute dockerfile path."""
    import tempfile
    body = (f"FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\n"
            f"RUN pip install --no-cache-dir -r requirements.txt flask\n"
            f'CMD ["flask", "--app", "{module}", "run", "--host", "0.0.0.0", "--port", "{port}"]\n')
    f = tempfile.NamedTemporaryFile("w", suffix=".Dockerfile", delete=False)
    f.write(body); f.close()
    return f.name
