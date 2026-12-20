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
        # shortcut: no compose or framework heuristics yet, add when a real repo needs them
        raise Unsupported("no Dockerfile (add one or a .secagent.yml)")
    if "port" not in cfg:
        m = re.search(r"^\s*EXPOSE\s+(\d+)", dockerfile.read_text(), re.M)
        if m:
            spec.port = int(m.group(1))
    return spec
