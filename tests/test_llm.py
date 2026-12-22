import sys
from types import SimpleNamespace

import pytest

from secagent import store
from secagent.agent import llm


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))


def test_keys_file_and_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path))
    for k in ("OPENROUTER_API_KEY", "OPENCODE_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    (tmp_path / "keys.env").write_text('OPENROUTER_API_KEY="abc"\n# c\nOPENCODE_API_KEY=def\nANTHROPIC_API_KEY=\n')
    keys = llm.load_keys()
    assert keys["OPENROUTER_API_KEY"] == "abc" and keys["OPENCODE_API_KEY"] == "def"
    monkeypatch.setenv("OPENROUTER_API_KEY", "override")
    assert llm.load_keys()["OPENROUTER_API_KEY"] == "override"
    # empty Anthropic key means the provider is skipped
    assert [n for n, _ in llm.providers(keys)] == ["openrouter", "opencode"]


def test_anthropic_conversion_groups_tool_results():
    msgs = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": "", "tool_calls": [
            {"id": "a", "name": "t", "args": {}}, {"id": "b", "name": "t", "args": {}}]},
        {"role": "tool", "tool_call_id": "a", "content": "1"},
        {"role": "tool", "tool_call_id": "b", "content": "2"},
    ]
    system, out = llm._to_anthropic(msgs)
    assert system == "sys" and len(out) == 3 and len(out[2]["content"]) == 2


def test_fallthrough_to_next_provider(monkeypatch):
    def bad(ms, ts, mt):
        raise llm.FallThrough("429")

    def good(ms, ts, mt):
        return llm.Reply("hi", [], "second", "m")

    monkeypatch.setattr(llm, "load_keys", lambda: {})
    monkeypatch.setattr(llm, "providers", lambda keys: [("first", bad), ("second", good)])
    assert llm.complete([{"role": "user", "content": "x"}]).provider == "second"


def test_all_fail_raises(monkeypatch):
    monkeypatch.setattr(llm, "load_keys", lambda: {})
    monkeypatch.setattr(llm, "providers", lambda keys: [])
    with pytest.raises(RuntimeError):
        llm.complete([])


def test_malformed_tool_call_is_retried_once(monkeypatch):
    n = {"calls": 0}

    def flaky(ms, ts, mt):
        n["calls"] += 1
        if n["calls"] == 1:
            raise llm.FallThrough("openrouter: model produced malformed tool arguments")
        return llm.Reply("ok", [], "openrouter", "m")

    monkeypatch.setattr(llm, "load_keys", lambda: {})
    monkeypatch.setattr(llm, "providers", lambda keys: [("openrouter", flaky)])
    assert llm.complete([{"role": "user", "content": "x"}]).text == "ok" and n["calls"] == 2


def test_rate_limit_is_not_retried(monkeypatch):
    n = {"calls": 0}

    def limited(ms, ts, mt):
        n["calls"] += 1
        raise llm.FallThrough("opencode: HTTP 429")

    monkeypatch.setattr(llm, "load_keys", lambda: {})
    monkeypatch.setattr(llm, "providers", lambda keys: [("opencode", limited)])
    with pytest.raises(RuntimeError):
        llm.complete([{"role": "user", "content": "x"}])
    assert n["calls"] == 1


def test_gemini_and_groq_come_before_openrouter():
    keys = {"GEMINI_API_KEY": "x", "GROQ_API_KEY": "y", "OPENROUTER_API_KEY": "z", "ANTHROPIC_API_KEY": "a"}
    assert [n for n, _ in llm.providers(keys)] == ["anthropic", "gemini", "gemini-lite", "groq", "openrouter"]


def test_extra_content_is_echoed_back_to_openai_compatible_providers():
    call = {"id": "1", "name": "f", "args": {}, "extra": {"google": {"thought_signature": "sig"}}}
    out = llm._to_openai([{"role": "assistant", "content": "", "tool_calls": [call]}])
    assert out[0]["tool_calls"][0]["extra_content"] == {"google": {"thought_signature": "sig"}}


def test_a_successful_completion_is_recorded_as_usage(home, monkeypatch):
    def good(ms, ts, mt):
        return llm.Reply("hi", [], "second", "m")

    monkeypatch.setattr(llm, "load_keys", lambda: {})
    monkeypatch.setattr(llm, "providers", lambda keys: [("second", good)])
    llm.complete([{"role": "user", "content": "x"}])
    rows = store.usage_counts(days=30)
    assert [(r["provider"], r["ok_count"], r["fail_count"]) for r in rows] == [("second", 1, 0)]


def test_exhausting_every_provider_is_recorded_as_a_failure(home, monkeypatch):
    def bad(ms, ts, mt):
        raise llm.FallThrough("429")

    monkeypatch.setattr(llm, "load_keys", lambda: {})
    monkeypatch.setattr(llm, "providers", lambda keys: [("openrouter", bad)])
    with pytest.raises(RuntimeError):
        llm.complete([{"role": "user", "content": "x"}])
    rows = store.usage_counts(days=30)
    assert [(r["provider"], r["ok_count"], r["fail_count"]) for r in rows] == [("openrouter", 0, 1)]


def _fake_anthropic(monkeypatch, stop_reason, sent):
    def create(**kw):
        sent.update(kw)
        return SimpleNamespace(stop_reason=stop_reason, content=[SimpleNamespace(type="text", text="hi")])

    err = type("Err", (Exception,), {})
    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(
        Anthropic=lambda api_key: SimpleNamespace(messages=SimpleNamespace(create=create)),
        RateLimitError=err, APIConnectionError=err, AuthenticationError=err, APIStatusError=err))
    monkeypatch.setattr(llm, "load_keys", lambda: {"ANTHROPIC_API_KEY": "k"})


def test_claude_call_uses_the_default_model_with_room_for_thinking(home, monkeypatch):
    sent = {}
    _fake_anthropic(monkeypatch, "end_turn", sent)
    assert llm.complete([{"role": "user", "content": "x"}]).text == "hi"
    assert sent["model"] == "claude-opus-5-6" and sent["max_tokens"] >= 16000


def test_a_cut_off_claude_reply_is_a_provider_failure_not_an_answer(home, monkeypatch):
    _fake_anthropic(monkeypatch, "max_tokens", {})
    with pytest.raises(RuntimeError, match="cut off"):
        llm.complete([{"role": "user", "content": "x"}])


@pytest.mark.parametrize("choice,why", [
    ({"finish_reason": "stop", "message": {"content": None}}, "empty reply"),
    ({"finish_reason": "length", "message": {"content": "half an ans"}}, "cut off")])
def test_an_empty_or_cut_off_reply_goes_to_the_next_provider(monkeypatch, choice, why):
    sent = {}

    def post(url, json, **kw):
        sent.update(json)
        return SimpleNamespace(status_code=200, raise_for_status=lambda: None, json=lambda: {"choices": [choice]})

    monkeypatch.setattr(llm.httpx, "post", post)
    call = dict(llm.providers({"GEMINI_API_KEY": "k"}))["gemini"]
    with pytest.raises(llm.FallThrough, match=why):
        call([{"role": "user", "content": "x"}], [], 2048)
    assert sent["max_tokens"] == llm.THINKING_ROOM
