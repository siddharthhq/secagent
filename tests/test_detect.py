from secagent.runner import detect


def test_plain_flask_app_without_dockerfile_gets_a_generated_one(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask\n")
    (tmp_path / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n")
    spec = detect.detect(tmp_path)
    body = open(spec.dockerfile).read()
    assert spec.port == 5000 and "--app\", \"app\"" in body and not (tmp_path / "Dockerfile").exists()


def test_other_repos_without_dockerfile_are_unsupported(tmp_path):
    (tmp_path / "main.js").write_text("console.log(1)")
    try:
        detect.detect(tmp_path)
        assert False
    except detect.Unsupported as e:
        assert "Dockerfile" in str(e)
