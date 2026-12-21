"""Dockerfile misconfigurations that matter for a container that runs untrusted input."""
import re
from pathlib import Path

from . import finding

SKIP_DIRS = {".git", "node_modules", ".venv", "venv"}


def scan(path) -> list[dict]:
    out = []
    for f in sorted(Path(path).rglob("*ockerfile*")):
        if not f.is_file() or SKIP_DIRS & set(f.relative_to(path).parts) or f.suffix in (".md", ".yml", ".yaml", ".py"):
            continue
        rel, lines = str(f.relative_to(path)), f.read_text(errors="ignore").splitlines()
        user_set = False
        for n, raw in enumerate(lines, 1):
            line = raw.strip()
            if re.match(r"(?i)USER\s+(?!root\b|0\b)\S+", line):
                user_set = True
            m = re.match(r"(?i)FROM\s+(?:--platform=\S+\s+)?(\S+)", line)
            if m and m.group(1).lower() != "scratch" and " as " not in m.group(1).lower():
                img = m.group(1)
                if img.endswith(":latest") or (":" not in img and "@" not in img and not img.startswith("$")):
                    out.append(finding("docker-unpinned-image", "Unpinned base image", rel, n,
                                       f"`{img}` can change under you; pin a version tag or digest."))
            if re.search(r"(?i)(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh", line):
                out.append(finding("docker-pipe-to-shell", "Downloads and runs a script unverified", rel, n,
                                   "A remote script is piped straight into a shell during the build."))
            if re.match(r"(?i)RUN\b.*chmod\s+(-R\s+)?777", line):
                out.append(finding("docker-chmod-777", "World-writable permissions", rel, n, "chmod 777 makes files writable by any user."))
            if re.match(r"(?i)ADD\s+https?://", line):
                out.append(finding("docker-add-url", "ADD from a URL", rel, n, "Use curl/wget with a checksum instead of ADD from a URL."))
            if re.match(r"(?i)ENV\s+\w*(PASSWORD|SECRET|TOKEN|API_KEY)\w*[= ]\s*\S{6,}", line):
                out.append(finding("docker-secret-in-env", "Secret baked into the image", rel, n, "ENV values are readable by anyone with the image."))
        if not user_set and any(re.match(r"(?i)FROM\b", l.strip()) for l in lines):
            out.append(finding("docker-runs-as-root", "Container runs as root", rel, 1,
                               "No non-root USER is set; a code-execution bug in the app is root inside the container."))
    return out
