"""One interface over several providers: complete(messages, tools) -> Reply.

Canonical formats (OpenAI-style):
  messages: {"role": "system|user|assistant|tool", "content": str, "tool_calls": [...], "tool_call_id": str}
  tools:    {"name": str, "description": str, "parameters": <JSON schema>}
Chain: Anthropic (if key) -> OpenRouter -> OpenCode Zen. A provider failure that another provider could fix
(429, 5xx, bad tool support, refusal, missing key) falls through; anything else surfaces.
"""
import json
import os
from dataclasses import dataclass, field

import httpx

from .. import store


THINKING_ROOM = 16000  # Claude and Gemini think before answering, and that counts toward max_tokens


class FallThrough(Exception):
    """This provider cannot serve the request; try the next one."""


@dataclass
class Reply:
    text: str
    tool_calls: list = field(default_factory=list)  # [{"id", "name", "args": dict}]
    provider: str = ""
    model: str = ""


def load_keys() -> dict:
    """keys.env first, real env vars override. Values are never logged."""
    keys = {}
    f = store.home() / "keys.env"
    if f.exists():
        for line in f.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                keys[k.strip()] = v.strip().strip("\"'")
    for k in ("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "OPENCODE_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY",
              "ANTHROPIC_MODEL", "OPENROUTER_MODEL", "OPENCODE_MODEL", "GEMINI_MODEL", "GROQ_MODEL"):
        if os.environ.get(k):
            keys[k] = os.environ[k]
    return keys


# ---------- OpenAI-compatible (OpenRouter, OpenCode Zen) ----------

def _to_openai(messages):
    out = []
    for m in messages:
        if m["role"] == "assistant" and m.get("tool_calls"):
            out.append({"role": "assistant", "content": m.get("content") or None, "tool_calls": [
                {"id": c["id"], "type": "function",
                 "function": {"name": c["name"], "arguments": json.dumps(c["args"])},
                 **({"extra_content": c["extra"]} if c.get("extra") else {})}  # Gemini 3 thought_signature
                for c in m["tool_calls"]]})
        else:
            out.append(m)
    return out


def _openai_complete(name, base, key, model, messages, tools, max_tokens):
    body = {"model": model, "messages": _to_openai(messages), "max_tokens": max_tokens}
    if tools:
        body["tools"] = [{"type": "function", "function": t} for t in tools]
    try:
        r = httpx.post(f"{base}/chat/completions", json=body, timeout=90,
                       headers={"Authorization": f"Bearer {key}"})
    except httpx.HTTPError as e:
        raise FallThrough(f"{name}: network error {type(e).__name__}")
    if r.status_code in (400, 404, 422) or r.status_code == 429 or r.status_code >= 500:
        raise FallThrough(f"{name}: HTTP {r.status_code} {r.text[:150]}")
    if r.status_code in (401, 403):
        raise FallThrough(f"{name}: auth rejected (HTTP {r.status_code})")
    r.raise_for_status()
    choice = r.json()["choices"][0]
    if choice.get("finish_reason") == "length":
        raise FallThrough(f"{name}: reply cut off at max_tokens")
    msg = choice["message"]
    calls = []
    for c in msg.get("tool_calls") or []:
        try:
            args = json.loads(c["function"]["arguments"] or "{}")
        except json.JSONDecodeError:
            raise FallThrough(f"{name}: model produced malformed tool arguments")
        calls.append({"id": c["id"], "name": c["function"]["name"], "args": args,
                      **({"extra": c["extra_content"]} if c.get("extra_content") else {})})
    if not calls and not msg.get("content"):
        raise FallThrough(f"{name}: empty reply")
    return Reply(msg.get("content") or "", calls, name, model)


def _opencode_model(keys):
    if keys.get("OPENCODE_MODEL"):
        return keys["OPENCODE_MODEL"]
    r = httpx.get("https://opencode.ai/zen/v1/models", timeout=20,
                  headers={"Authorization": f"Bearer {keys['OPENCODE_API_KEY']}"})
    ids = [m["id"] for m in r.json().get("data", [])]
    free = [i for i in ids if i.endswith("-free")]
    if not free:
        raise FallThrough("opencode: no -free models listed")
    return free[0]


# ---------- Anthropic ----------

def _to_anthropic(messages):
    system, out = "", []
    for m in messages:
        if m["role"] == "system":
            system += m["content"] + "\n"
        elif m["role"] == "assistant":
            blocks = [{"type": "text", "text": m["content"]}] if m.get("content") else []
            for c in m.get("tool_calls") or []:
                blocks.append({"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["args"]})
            out.append({"role": "assistant", "content": blocks})
        elif m["role"] == "tool":
            block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
            if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                out[-1]["content"].append(block)  # tool results share one user message
            else:
                out.append({"role": "user", "content": [block]})
        else:
            out.append({"role": "user", "content": m["content"]})
    return system.strip(), out


def _anthropic_complete(key, model, messages, tools, max_tokens):
    import anthropic  # lazy: only needed when a key exists

    system, msgs = _to_anthropic(messages)
    kw = {"system": system} if system else {}
    if tools:
        kw["tools"] = [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
                       for t in tools]
    try:
        resp = anthropic.Anthropic(api_key=key).messages.create(
            model=model, max_tokens=max_tokens, messages=msgs, **kw)
    except (anthropic.RateLimitError, anthropic.APIConnectionError, anthropic.AuthenticationError) as e:
        raise FallThrough(f"anthropic: {type(e).__name__}")
    except anthropic.APIStatusError as e:
        if e.status_code >= 500:
            raise FallThrough(f"anthropic: HTTP {e.status_code}")
        raise
    if resp.stop_reason == "refusal":  # safety classifier declined; let another provider try
        raise FallThrough("anthropic: refusal")
    if resp.stop_reason == "max_tokens":  # cut off, maybe mid tool call: must not read as "the model found nothing"
        raise FallThrough("anthropic: reply cut off at max_tokens")
    text = "".join(b.text for b in resp.content if b.type == "text")
    calls = [{"id": b.id, "name": b.name, "args": b.input} for b in resp.content if b.type == "tool_use"]
    return Reply(text, calls, "anthropic", model)


# ---------- chain ----------

def providers(keys):
    """Ordered (name, callable(messages, tools, max_tokens)) for providers that have keys."""
    out = []
    if keys.get("ANTHROPIC_API_KEY"):
        m = keys.get("ANTHROPIC_MODEL", "claude-opus-5-6")
        out.append(("anthropic", lambda ms, ts, mt: _anthropic_complete(keys["ANTHROPIC_API_KEY"], m, ms, ts, max(mt, THINKING_ROOM))))
    # shortcut: default model names are from memory, not verified; override with GEMINI_MODEL / GROQ_MODEL in keys.env
    for name, env, base, default in (("gemini", "GEMINI_API_KEY", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-flash-latest"),
                                     ("gemini-lite", "GEMINI_API_KEY", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-flash-lite-latest"),
                                     ("groq", "GROQ_API_KEY", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile")):
        if keys.get(env):
            out.append((name, lambda ms, ts, mt, n=name, e=env, b=base, d=default: _openai_complete(
                n, b, keys[e], keys.get(n.upper().replace("-", "_") + "_MODEL", d), ms, ts,
                max(mt, THINKING_ROOM) if n.startswith("gemini") else mt)))
    if keys.get("OPENROUTER_API_KEY"):
        m = keys.get("OPENROUTER_MODEL", "openrouter/free")
        out.append(("openrouter", lambda ms, ts, mt: _openai_complete(
            "openrouter", "https://openrouter.ai/api/v1", keys["OPENROUTER_API_KEY"], m, ms, ts, mt)))
    if keys.get("OPENCODE_API_KEY"):
        out.append(("opencode", lambda ms, ts, mt: _openai_complete(
            "opencode", "https://opencode.ai/zen/v1", keys["OPENCODE_API_KEY"], _opencode_model(keys), ms, ts, mt)))
    return out


def complete(messages, tools=None, max_tokens=2048, only=None, allowed=None) -> Reply:
    """allowed: provider families this call may use (privacy policy); None means any provider with a key."""
    keys = load_keys()
    errors = []
    last = None
    for name, fn in providers(keys):
        if only and name != only:
            continue
        if allowed is not None and name.split("-")[0] not in allowed:
            continue
        last = name
        for attempt in range(2):
            try:
                reply = fn(messages, tools or [], max_tokens)
                store.record_usage(name, True)
                return reply
            except FallThrough as e:
                errors.append(str(e))
                if "malformed" not in str(e):  # only a garbled tool call is worth one retry on the same model
                    break
    store.record_usage(last or "none", False)
    raise RuntimeError("no provider could answer: " + "; ".join(errors) if errors else
                       "no provider keys configured" if allowed is None else f"no configured provider is allowed here (allowed: {', '.join(allowed) or 'none'})")
