"""Live run of the agent loop on a repo path (real LLM, spends free-tier requests)."""
import sys

from secagent.agent import loop

r = loop.run(sys.argv[1])
print(f"status={r.status} provider={r.provider} steps={r.steps}")
print(f"exploit={r.exploit}")
print(f"gate={r.gate}")
print(r.diff)
for m in r.transcript:
    if m["role"] == "assistant" and m.get("tool_calls"):
        print("->", [(c["name"], list(c["args"])) for c in m["tool_calls"]])
