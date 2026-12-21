"""Test fixture ONLY: a deliberately vulnerable JWT verifier (trusts `alg: none`). Never deploy."""
import base64
import hashlib
import hmac
import json

from flask import Flask, jsonify, request

app = Flask(__name__)
SECRET = b"fixture-secret"
USERS = {"alice": "alicepw"}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign(payload: dict) -> str:
    h = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64(json.dumps(payload).encode())
    sig = _b64(hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def verify(token: str):
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
        header = json.loads(base64.urlsafe_b64decode(h_b64 + "=="))
    except (ValueError, TypeError):
        return None
    if header.get("alg") == "none":  # VULNERABLE: an attacker-chosen alg skips the signature entirely
        return json.loads(base64.urlsafe_b64decode(p_b64 + "=="))
    expected = _b64(hmac.new(SECRET, f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(expected, sig_b64):
        return None
    return json.loads(base64.urlsafe_b64decode(p_b64 + "=="))


@app.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    if USERS.get(body.get("username")) != body.get("password"):
        return jsonify(error="bad credentials"), 401
    return jsonify(token=sign({"user": body["username"]}))


@app.get("/admin")
def admin():
    scheme, _, tok = request.headers.get("Authorization", "").partition(" ")
    if scheme != "Bearer" or not tok:
        return jsonify(error="login required"), 401
    payload = verify(tok)
    if not payload:
        return jsonify(error="invalid token"), 401
    return jsonify(secret=f"admin data for {payload['user']}")


@app.get("/health")
def health():
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
