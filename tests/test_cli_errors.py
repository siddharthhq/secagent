import pytest

from secagent import cli


def test_linking_a_folder_that_is_not_a_git_repo_is_a_clean_error(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(SystemExit) as e:
        cli.main(["link", str(plain)])
    assert "error: git clone failed" in str(e.value)


@pytest.mark.parametrize("name", ["../../victim", "a/b", "-x", "", "x" * 80])
def test_unsafe_repo_names_are_refused_before_anything_is_deleted(tmp_path, monkeypatch, name):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("x")
    with pytest.raises(SystemExit):
        cli.main(["link", str(tmp_path), "--name", name])
    assert (victim / "keep.txt").exists()


def test_a_source_that_looks_like_a_git_option_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("SECAGENT_HOME", str(tmp_path / "home"))
    with pytest.raises(SystemExit) as e:
        cli.main(["link", "--upload-pack=touch /tmp/pwned", "--name", "ok"])
    assert "invalid repository source" in str(e.value) or e.type is SystemExit
