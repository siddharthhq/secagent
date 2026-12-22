"""Git operations for linked repos. Uses the system git; GITHUB_TOKEN is injected for github.com URLs only."""
import os
import re
import subprocess
from pathlib import Path


def _git(*args, cwd=None):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"git {next(a for a in args if not a.startswith('-') and '=' not in a)} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def repo_name(source: str) -> str:
    base = re.sub(r"(\.git)?/*$", "", source).rsplit("/", 1)[-1]
    return base or "repo"


def clone(source: str, dest: Path) -> None:
    if source.startswith("-"):  # would be read by git as an option (e.g. --upload-pack=...)
        raise RuntimeError(f"invalid repository source: {source!r}")
    _git("-c", "protocol.ext.allow=never", "clone", "--quiet", "--", source, str(dest))


def default_branch(path: Path) -> str:
    return _git("rev-parse", "--abbrev-ref", "HEAD", cwd=path)


def head_sha(path: Path) -> str:
    return _git("rev-parse", "HEAD", cwd=path)


def fetch(path: Path) -> None:
    _git("fetch", "--quiet", "--all", cwd=path)


def remote_sha(path: Path, branch: str) -> str:
    return _git("rev-parse", f"origin/{branch}", cwd=path)


def fast_forward(path: Path, branch: str) -> None:
    # Our fixes live on separate secagent/* branches, so the default branch is safe to move forward.
    _git("merge", "--ff-only", f"origin/{branch}", cwd=path)


def changed_files(path: Path, old: str, new: str) -> set[str]:
    return set(_git("diff", "--name-only", f"{old}..{new}", cwd=path).splitlines())


def is_merged(path: Path, branch: str) -> bool:
    r = subprocess.run(["git", "merge-base", "--is-ancestor", branch, "HEAD"], cwd=path, capture_output=True)
    return r.returncode == 0


def slug(source: str) -> str | None:
    """'owner/repo' for a GitHub https/ssh URL, else None (local paths, other hosts)."""
    m = re.search(r"github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?/?$", source)
    return f"{m.group(1)}/{m.group(2)}" if m else None


def token() -> str | None:
    """GITHUB_TOKEN (env or keys.env), else the logged-in `gh` account. Never printed or stored."""
    from .agent import llm
    t = os.environ.get("GITHUB_TOKEN") or llm.load_keys().get("GITHUB_TOKEN")
    if t:
        return t
    r = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True)
    return r.stdout.strip() or None


def open_pr(path: Path, branch: str, base: str, title: str, body: str, repo_slug: str) -> str | None:
    """Push a secagent/* branch and open a DRAFT PR. Never merges. Returns the PR URL, or None if it failed."""
    if not branch.startswith("secagent/"):
        raise ValueError("refusing to push a non-secagent branch")
    origin = _git("remote", "get-url", "origin", cwd=path)
    if slug(origin) != repo_slug:
        raise RuntimeError(f"origin {origin} is not {repo_slug}")
    _git("push", "origin", branch, cwd=path)
    env = {**os.environ, "GH_TOKEN": token() or ""}
    r = subprocess.run(["gh", "pr", "create", "--repo", repo_slug, "--head", branch, "--base", base,
                        "--title", title, "--body", body, "--draft"], capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"gh pr create failed: {r.stderr.strip()[:200]}")
    return r.stdout.strip() or None


def is_private(slug: str) -> bool | None:
    """True/False from the GitHub API, None if it cannot be told (offline, no gh, no access)."""
    try:
        out = subprocess.run(["gh", "api", f"repos/{slug}", "-q", ".private"], capture_output=True, text=True,
                             timeout=20, env={**os.environ, "GH_TOKEN": token() or ""})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return {"true": True, "false": False}.get(out.stdout.strip())


def list_open_prs(repo_slug: str) -> list[dict]:
    """Read-only. [{number, head_sha, head_ref, base_ref}] for open PRs. head_ref is None when the branch lives in a fork
    (secagent cannot target it). Needs `gh` or GITHUB_TOKEN."""
    import json
    env = {**os.environ, "GH_TOKEN": token() or ""}
    r = subprocess.run(["gh", "api", f"repos/{repo_slug}/pulls?state=open&per_page=30"],
                       capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"gh api failed: {r.stderr.strip()[:200]}")
    return [{"number": p["number"], "head_sha": p["head"]["sha"], "base_ref": p["base"]["ref"],
             "head_ref": p["head"]["ref"] if (p["head"]["repo"] or {}).get("id") == p["base"]["repo"]["id"] else None}
            for p in json.loads(r.stdout)]


def fetch_pr(path: Path, number: int) -> str:
    """Fetch refs/pull/N/head (works for fork PRs too) into a private ref and return its SHA."""
    _git("fetch", "--quiet", "origin", f"+pull/{number}/head:refs/secagent/pr/{number}", cwd=path)
    return _git("rev-parse", f"refs/secagent/pr/{number}", cwd=path)


def merge_base(path: Path, a: str, b: str) -> str:
    return _git("merge-base", a, b, cwd=path)


from contextlib import contextmanager  # noqa: E402
import tempfile  # noqa: E402


@contextmanager
def worktree(path: Path, ref: str):
    """Check `ref` out into a throwaway directory so the clone's own checkout is never touched."""
    dest = Path(tempfile.mkdtemp(prefix="secagent-pr-")) / "wt"
    _git("worktree", "add", "--detach", "--quiet", str(dest), ref, cwd=path)
    try:
        yield dest
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(dest)], cwd=path, capture_output=True)


def changed_lines(path: Path, old: str, new: str) -> dict[str, list[tuple[int, int]]]:
    """{file: [(first, last), ...]} of lines touched on the NEW side of old..new (zero-context diff)."""
    out, cur = {}, None
    for line in _git("diff", "-U0", "--no-color", f"{old}..{new}", cwd=path).splitlines():
        if line.startswith("+++ "):
            cur = line[6:] if line.startswith("+++ b/") else None  # /dev/null = deleted file
            if cur:
                out.setdefault(cur, [])
        elif line.startswith("@@") and cur:
            m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
            start, n = int(m.group(1)), int(m.group(2) or 1)
            out[cur].append((start, start + max(n, 1) - 1))  # a pure deletion still marks the spot it left
    return out
