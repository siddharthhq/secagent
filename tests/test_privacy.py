import pytest

from secagent import scan
from secagent.agent import llm
from secagent.runner.detect import RunSpec


def test_allowed_filters_providers_and_explains_when_none_is_left(monkeypatch):
    called = []

    def mk(name):
        return name, lambda ms, ts, mt: called.append(name) or llm.Reply("ok", [], name, "m")

    monkeypatch.setattr(llm, "providers", lambda keys: [mk("gemini"), mk("gemini-lite"), mk("openrouter"), mk("anthropic")])
    assert llm.complete([], allowed=["anthropic"]).provider == "anthropic" and called == ["anthropic"]
    called.clear()
    assert llm.complete([], allowed=["gemini"]).provider == "gemini"  # family match: gemini-lite counts as gemini
    with pytest.raises(RuntimeError, match="not allowed|no configured provider is allowed"):
        llm.complete([], allowed=["groq"])
    assert llm.complete([]).provider == "gemini"  # None means no restriction


def test_private_github_repos_go_to_anthropic_only_unless_the_repo_says_otherwise():
    secret = lambda slug: True
    public = lambda slug: False
    unknown = lambda slug: None
    src = "https://github.com/o/r"
    assert scan.allowed_providers(src, RunSpec(), secret) == ["anthropic"]
    assert scan.allowed_providers(src, RunSpec(), public) is None
    assert scan.allowed_providers(src, RunSpec(), unknown) is None
    assert scan.allowed_providers("/local/path", RunSpec(), secret) is None  # no github slug, nothing to ask
    assert scan.allowed_providers(src, RunSpec(allow_providers=["gemini"]), secret) == ["gemini"]
    assert scan.allowed_providers(src, RunSpec(allow_providers=[]), public) == []
