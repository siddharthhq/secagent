from secagent import redact

AWS = "AKIA" + "ABCDEFGHIJKLMNOP"  # built in pieces so this file never trips a secret scanner itself
GH_TOKEN = "ghp_" + "a" * 36
SLACK_TOKEN = "xoxb-" + "1234567890"
GOOGLE_KEY = "AIza" + "x" * 35
GENERIC_SECRET = "q8Zr3vT1xLp0Wm9Kd2Hs"


def test_aws_key_is_redacted():
    out = redact.redact(f'AWS_KEY = "{AWS}"')
    assert AWS not in out
    assert "[REDACTED:aws-access-key]" in out
    assert out == 'AWS_KEY = "[REDACTED:aws-access-key]"'


def test_github_token_is_redacted():
    out = redact.redact(f"token = '{GH_TOKEN}'")
    assert GH_TOKEN not in out and "[REDACTED:github-token]" in out


def test_slack_token_is_redacted():
    out = redact.redact(f'SLACK = "{SLACK_TOKEN}"')
    assert SLACK_TOKEN not in out and "[REDACTED:slack-token]" in out


def test_google_api_key_is_redacted():
    out = redact.redact(f'key = "{GOOGLE_KEY}"')
    assert GOOGLE_KEY not in out and "[REDACTED:google-api-key]" in out


def test_private_key_header_is_redacted():
    out = redact.redact("-----BEGIN RSA PRIVATE KEY-----")
    assert "PRIVATE KEY" not in out and "[REDACTED:private-key]" in out


def test_postgres_connection_string_password_is_redacted_not_the_whole_line():
    line = 'DATABASE_URL = "postgres://dbuser:p4ssw0rd123@dbhost:5432/mydb"'
    out = redact.redact(line)
    assert "p4ssw0rd123" not in out
    assert "[REDACTED:connection-string]" in out
    # surrounding syntax (scheme, user, host, db, quotes) stays intact
    assert out == 'DATABASE_URL = "postgres://dbuser:[REDACTED:connection-string]@dbhost:5432/mydb"'


def test_mongodb_connection_string_password_is_redacted():
    out = redact.redact('uri = "mongodb+srv://admin:s3cretPass@cluster0.example.net/db"')
    assert "s3cretPass" not in out and "[REDACTED:connection-string]" in out


def test_generic_key_value_secret_is_redacted():
    out = redact.redact(f'API_KEY = "{GENERIC_SECRET}"')
    assert GENERIC_SECRET not in out and "[REDACTED:hardcoded-secret]" in out
    assert out == f'API_KEY = "[REDACTED:hardcoded-secret]"'


def test_placeholder_values_are_not_redacted():
    for line in ['PASSWORD = "changeme"', 'TOKEN = "your-api-key-here"', 'API_KEY = "CHANGEME_PLACEHOLDER"']:
        assert redact.redact(line) == line


def test_ordinary_code_is_byte_for_byte_unchanged():
    code = "def add(a, b):\n    return a + b  # no secrets here\n\nname = 'alice'\n"
    assert redact.redact(code) == code


def test_multiline_text_keeps_line_structure_and_count():
    text = f'x = 1\nAWS_KEY = "{AWS}"\ny = 2\n'
    out = redact.redact(text)
    assert out.count("\n") == text.count("\n")
    assert AWS not in out and "[REDACTED:aws-access-key]" in out
    assert out.splitlines()[0] == "x = 1" and out.splitlines()[2] == "y = 2"
