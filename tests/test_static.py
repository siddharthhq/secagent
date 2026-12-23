import json

from secagent import export, static
from secagent.static import deps, iac, secrets

AWS = "AKIA" + "ABCDEFGHIJKLMNOP"  # built in pieces so this file never trips a secret scanner itself


def test_secrets_found_masked_and_placeholders_ignored(tmp_path):
    (tmp_path / "config.py").write_text(
        f'AWS = "{AWS}"\nAPI_KEY = "q8Zr3vT1xLp0Wm9Kd2Hs"\nPASSWORD = "changeme"\nTOKEN = "your-token-here"\nname = "alice"\n')
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(f'k = "{AWS}"')
    got = secrets.scan(tmp_path)
    assert {f["playbook"] for f in got} == {"aws-access-key", "hardcoded-secret"}
    assert all(f["file"] == "config.py" for f in got)
    blob = json.dumps(got)
    assert AWS not in blob and "q8Zr3vT1xLp0Wm9Kd2Hs" not in blob  # never printed in full


def test_dockerfile_rules(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nRUN curl -s http://x.sh | sh\nRUN chmod 777 /app\nENV DB_PASSWORD=hunter2hunter2\n")
    rules = {f["playbook"] for f in iac.scan(tmp_path)}
    assert rules == {"docker-unpinned-image", "docker-pipe-to-shell", "docker-chmod-777", "docker-secret-in-env", "docker-runs-as-root"}
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\nUSER app\n")
    assert iac.scan(tmp_path) == []


def test_dependency_vulnerabilities_via_osv_without_network(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12\nrequests>=2.0\n# comment\nPyYAML[extra]==5.1\n")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"": {}, "node_modules/lodash": {"version": "4.17.4"}}}))
    asked = []

    def fake(method, url, body=None):
        if url.endswith("/querybatch"):
            asked.extend((q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in body["queries"])
            return {"results": [{"vulns": [{"id": "GHSA-1"}]} if q["package"]["name"] == "flask" else {} for q in body["queries"]]}
        return {"summary": "DoS in Flask", "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.12.3"}]}]}]}

    got = deps.scan(tmp_path, fake)
    assert ("PyPI", "flask", "0.12") in asked and ("PyPI", "pyyaml", "5.1") in asked and ("npm", "lodash", "4.17.4") in asked
    assert len(asked) == 3  # unpinned `requests>=2.0` is not queried
    assert len(got) == 1 and got[0]["file"] == "requirements.txt" and got[0]["line"] == 1 and "0.12.3" in got[0]["proof"] and "1 known advisories" in got[0]["proof"]


def test_offline_osv_is_skipped_not_fatal(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12\n")
    import httpx

    def boom(*a, **k):
        raise httpx.ConnectError("offline")
    assert deps.scan(tmp_path, boom) == []


def test_static_findings_export_cleanly(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM ubuntu\n")
    found = static.scan(tmp_path, osv_fetch=lambda *a, **k: {})
    s = export.sarif(found)["runs"][0]["results"]
    assert s and "confirmed in a sandbox" not in s[0]["message"]["text"]
    assert "Unpinned base image" in export.page(found)


def test_human_chosen_passwords_are_found_without_flagging_lookalikes(tmp_path):
    pw = "Rosebud" + "@1941"
    (tmp_path / "app.py").write_text(
        f"connect(password='{pw}')\nDB_PASSWORD = \"{pw}\"\napp.config['SECRET_KEY'] = '{pw}'\ncfg = {{\"password\": \"{pw}\"}}\n"
        "reset_password = '/api/v1/reset'\npassword = 'Required'\npassword = os.environ['DB_PASS_1']\nPASSWORD = 'changeme1'\n")
    got = secrets.scan(tmp_path)
    assert [f["line"] for f in got] == [1, 2, 3, 4]
    assert "Rose" not in json.dumps(got)  # a short password shows only its first character
