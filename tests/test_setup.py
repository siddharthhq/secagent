import getpass

import pytest

from secagent import cli
from secagent.agent import llm


@pytest.fixture
def term(tmp_path, monkeypatch):
    """A terminal with scripted answers and no key anywhere."""
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path))
    for k in [name for _, name in llm.SETUP] + ["OPENAI_MODEL", "OPENAI_BASE_URL"]:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)

    def answers(*typed, key="MY-KEY-123"):
        it = iter(typed)
        monkeypatch.setattr("builtins.input", lambda *_: next(it))
        monkeypatch.setattr(getpass, "getpass", lambda *_: key)
        return tmp_path / "keys.env"
    return answers


def test_every_offered_service_becomes_usable(term):
    for i, (_, name) in enumerate(llm.SETUP, 1):
        f = term(str(i), "", "some-model")
        cli.main(["setup"])
        assert name.split("_")[0].lower() in [n for n, _ in llm.providers(llm.load_keys())]
        f.unlink()


def test_the_file_is_private_the_key_is_not_printed_and_other_lines_stay(term, capsys):
    f = term("2")
    f.write_text("# mine\nGROQ_API_KEY=old-groq\nGEMINI_API_KEY=old-gemini\n")
    f.chmod(0o644)
    cli.main(["setup"])
    assert f.read_text() == "# mine\nGROQ_API_KEY=old-groq\nGEMINI_API_KEY=MY-KEY-123\n"
    assert f.stat().st_mode & 0o777 == 0o600
    assert "MY-KEY-123" not in capsys.readouterr().out


@pytest.mark.parametrize("typed,key", [(["9"], "k"), (["2"], ""), (["2"], "a b"), (["6", "http://evil.example/v1", "m"], "k"), (["6", "", ""], "k")])
def test_bad_answers_save_nothing(term, typed, key):
    f = term(*typed, key=key)
    with pytest.raises(SystemExit):
        cli.main(["setup"])
    assert not f.exists()


def test_asks_only_without_a_key_and_only_in_a_terminal(term, monkeypatch):
    asked = []
    monkeypatch.setattr(cli, "cmd_setup", lambda a: asked.append(1))
    f = term()
    cli._ask_for_key()
    assert asked == [1]
    f.write_text("GEMINI_API_KEY=k\n")
    cli._ask_for_key()
    f.unlink()
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)  # launchd, CI, a pipe
    cli._ask_for_key()
    assert asked == [1]


def test_openai_key_alone_is_not_used_and_the_token_limit_name_fits(monkeypatch):
    assert not llm.providers({"OPENAI_API_KEY": "k"})
    sent = []

    def post(url, json, **kw):
        sent.append((url, json))
        raise llm.httpx.ConnectError("offline")
    monkeypatch.setattr(llm.httpx, "post", post)
    for extra in ({}, {"OPENAI_BASE_URL": "https://ai.example/v1/"}):
        with pytest.raises(llm.FallThrough):
            llm.providers({"OPENAI_API_KEY": "k", "OPENAI_MODEL": "m", **extra})[0][1]([], [], 10)
    assert sent[0][0] == "https://api.openai.com/v1/chat/completions" and "max_completion_tokens" in sent[0][1]
    assert sent[1][0] == "https://ai.example/v1/chat/completions" and "max_tokens" in sent[1][1]
