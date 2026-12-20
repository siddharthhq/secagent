"""Live tool-calling check per provider/model. Spends a few free requests; prints no secrets."""
import sys

import httpx

from secagent.agent import llm

TOOL = [{
    "name": "http_request",
    "description": "Send an HTTP GET to the sandbox target.",
    "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
}]
MSG = [{"role": "user", "content": "Use the http_request tool to GET the path /health. Do not answer in text."}]


def probe(name, fn):
    try:
        r = fn(MSG, TOOL, 300)
        ok = bool(r.tool_calls) and r.tool_calls[0]["name"] == "http_request"
        print(f"{name:10} {r.model:40} tool_call={'OK' if ok else 'NO (text only)'}")
    except llm.FallThrough as e:
        print(f"{name:10} fell through: {str(e)[:120]}")


def main():
    keys = llm.load_keys()
    for name, fn in llm.providers(keys):
        if name == "opencode":
            ids = [m["id"] for m in httpx.get(
                "https://opencode.ai/zen/v1/models",
                headers={"Authorization": f"Bearer {keys['OPENCODE_API_KEY']}"}, timeout=20).json()["data"]]
            free = [i for i in ids if i.endswith("-free")]
            print(f"opencode free models listed: {free}")
            for m in free[: int(sys.argv[1]) if len(sys.argv) > 1 else 3]:
                probe("opencode", lambda ms, ts, mt, m=m: llm._openai_complete(
                    "opencode", "https://opencode.ai/zen/v1", keys["OPENCODE_API_KEY"], m, ms, ts, mt))
        else:
            probe(name, fn)


main()
