"""OpenAI-compatible transport helpers for the Basalt heavy GPU inference lane.

Kept separate from llm_router.py so AST nesting stays flat while Ollama lanes on
the smaller GPU keep native /api/ps, /api/tags, and /api/chat NDJSON intact.
"""
from __future__ import annotations

import json
import os
import re

import httpx


def lane_host(url: str) -> str:
    """Extract the service/host token from an endpoint URL."""
    return str(url or "").split("//")[-1].split(":")[0].split(".")[0]


def is_basalt_url(url: str, backend: str, heavy_host: str = "ollama-heavy") -> bool:
    """Return True when `url` targets the heavy lane configured for Basalt."""
    return (
        str(backend or "").strip().lower() == "basalt"
        and lane_host(url) == str(heavy_host or "ollama-heavy").strip()
    )


def effective_model(
    url: str,
    model: str,
    backend: str,
    heavy_model: str,
    heavy_host: str = "ollama-heavy",
) -> str:
    """Resolve the model name sent to `url`, applying the heavy-lane override when active."""
    if heavy_model and is_basalt_url(url, backend, heavy_host):
        return heavy_model
    return model


def _entry_names(m: dict) -> set[str]:
    """The names a `/v1/models` entry answers to: its `id`, its `alias`, and the pack file name
    (`id` may be the configured path `/models/<name>.basalt`) with or without `.basalt`."""
    mid = str(m.get("id") or "")
    pack = mid.rsplit("/", 1)[-1]
    return {n for n in (mid, str(m.get("alias") or ""), pack, pack.removesuffix(".basalt")) if n}


def _pick_model_entry(items: list, want: str) -> dict | None:
    """The entry whose name is exactly `want`. No fallback to a server's only model: a server that
    serves a different model is a server without the wanted one, whatever else it serves."""
    for m in items:
        if isinstance(m, dict) and want in _entry_names(m):
            return m
    return None


_SHA256_RE = re.compile(r"(?:sha256:)?([0-9a-f]{64})")


def _model_sha256(entry: dict) -> str:
    """A content hash for the served pack: the entry's `digest` only if it has the shape of a
    SHA-256 (the field is not in the engine's documentation), else the lane's pinned value
    HEAVY_LANE_MODEL_SHA256, else UNKNOWN. Never a model name."""
    for raw in (entry.get("digest"), os.getenv("HEAVY_LANE_MODEL_SHA256")):
        m = _SHA256_RE.fullmatch(str(raw or "").strip().lower())
        if m:
            return m.group(1)
    return "UNKNOWN"


def preflight_basalt(url: str, want_model: str, timeout) -> tuple[bool, str, list[dict]]:
    """Query Basalt `/v1/models` and classify readiness + model digest metadata.

    `status` is not a documented field of the entry; the engine serves it as an object,
    `{"value": "loaded"}`, beside `asleep`, and a bare string is read the same way. Only `loaded`
    and awake reads as `warm`; any other value, or none, is `cold_ok` with the status named, which
    only grants the router's cold-start allowance."""
    r = httpx.get(f"{url.rstrip('/')}/v1/models", timeout=timeout)
    r.raise_for_status()
    data = r.json() or {}
    items = (data.get("data") or data.get("models") or []) if isinstance(data, dict) else []
    entry = _pick_model_entry(items, want_model)
    if entry is None:
        return False, f"model_absent:{want_model}", []
    raw_status = entry.get("status")
    if isinstance(raw_status, dict):
        raw_status = raw_status.get("value")
    status = str(raw_status or "").strip().lower()
    if status == "failed":
        return False, f"basalt_model_failed:{want_model}", []
    digests = [{"name": want_model, "digest": _model_sha256(entry)}]
    asleep = entry.get("asleep") is True
    if status == "loaded" and not asleep:
        return True, "warm", digests
    named = (status or "UNKNOWN") + (",asleep" if asleep else "")
    return True, f"cold_ok status={named}", digests


THINK_EFFORT = "high"
THINK_BUDGET_TOKENS = int(os.getenv("ROUTER_THINK_BUDGET_TOKENS", "8192"))


def count_tokens(url: str, text: str, timeout) -> int | None:
    """What `text` costs in the model's own tokens, asked of the engine (`/tokenize`); None when it did not say."""
    try:
        r = httpx.post(f"{url.rstrip('/')}/tokenize", json={"content": text, "parse_special": False}, timeout=timeout)
        r.raise_for_status()
        tokens = r.json().get("tokens")
    except (httpx.HTTPError, ValueError, AttributeError):
        return None
    return len(tokens) if isinstance(tokens, list) else None


def build_chat_payload(
    model: str,
    system: str,
    user: str,
    temperature: float,
    think: bool | None,
    want_json: bool,
    profile: dict,
) -> dict:
    """Build an OpenAI `/v1/chat/completions` streaming request payload for Basalt."""
    use_think = profile.get("think", True) if think is None else bool(think)
    effort = str(profile.get("effort") or THINK_EFFORT)
    payload: dict = {
        "model": model,
        "stream": True,
        "stream_options": {"include_usage": True},
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "enable_thinking": bool(use_think),
        "reasoning_effort": effort if use_think else "none",
    }
    if use_think:
        payload["reasoning_budget_tokens"] = int(profile.get("think_budget") or THINK_BUDGET_TOKENS)
    else:
        payload["reasoning_budget"] = 0
    if want_json:
        payload["response_format"] = {"type": "json_object"}
    return payload


def parse_sse_line(line: str) -> tuple[str, int, tuple[int, int] | None, bool]:
    """Parse one SSE line from `/v1/chat/completions` -> (content, think_len, usage_pair, done)."""
    s = line.strip()
    if not s or not s.startswith("data:"):
        return "", 0, None, False
    raw = s[5:].strip()
    if raw == "[DONE]":
        return "", 0, None, True
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return "", 0, None, False
    if not isinstance(obj, dict):
        return "", 0, None, False
    usage = obj.get("usage")
    tok_pair = None
    if isinstance(usage, dict):
        tok_pair = (int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0))
    choices = obj.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        return "", 0, tok_pair, False
    delta = choices[0].get("delta") or choices[0].get("message") or {}
    if not isinstance(delta, dict):
        return "", 0, tok_pair, False
    content = str(delta.get("content") or "")
    thought = str(delta.get("reasoning_content") or delta.get("reasoning") or delta.get("thinking") or "")
    return content, len(thought), tok_pair, False
