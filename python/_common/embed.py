"""The one embedding call, for every component that needs a vector.

There were two: `agents/tora_agent._embed` and `feedback_collector/qdrant_writer._embed`. Both posted
to the same endpoint with the same model, and both had the same omission — no `keep_alive`, so the
model was evicted between uses — which is what a second copy of one behaviour is for.

THE COLD LOAD IS NOT AN INFERENCE, and timing them with one clock is the defect this exists to fix.
Measured from the server's own config: `OLLAMA_LOAD_TIMEOUT:5m0s` against a client that gave up at
30 s, with `OLLAMA_KEEP_ALIVE:5m0s` guaranteeing the model is gone after any quiet spell. So every
embed after a gap was a cold load the caller refused to wait for — reported as
`EMBED failed (bge-m3, 30s) ReadTimeout`, with the model present, the GPU idle and nothing in the
server's log to say a request had even been abandoned.

The retry is not a hopeful second attempt: when the client disconnects, Ollama KEEPS LOADING on its
own 5-minute budget, so the second call finds the model resident and returns in milliseconds. One
retry, with the longer clock, and the elapsed time in the failure so the next reader is not left
guessing which of the two operations ran out.

A NaN ANSWER IS THE SERVER'S ARITHMETIC, NOT THIS CALL. bge-m3's tokenizer is not one the Ollama
engine implements, so the server runs it on the llama.cpp runner with flash attention on `auto`,
which resolves to enabled on the GPU. With no KV cache, K and V are F32 and are cast to F16 for the
flash-attention kernel; some token sequences overflow F16, the pooled vector comes out NaN, and the
runner cannot serialise it — `failed to encode response: json: unsupported value: NaN`. The same
text fails every time: no retry changes it, and neither does the endpoint (`/api/embed` makes the
same runner call and truncates only on a 400). The lever is the server's `OLLAMA_FLASH_ATTENTION`;
this client names the failure so it cannot read as load or length.
"""
from __future__ import annotations

import logging
import os
import re
import time

import httpx

log = logging.getLogger("aletheia.embed")

URL = os.getenv("EMBED_URL", os.getenv("LOCAL_OLLAMA_URL",
                "http://ollama-heavy.aletheia.svc.cluster.local:11434"))
MODEL = os.getenv("EMBED_MODEL", "bge-m3")
TIMEOUT_S = int(os.getenv("EMBED_TIMEOUT_S", "30"))
LOAD_TIMEOUT_S = int(os.getenv("EMBED_LOAD_TIMEOUT_S", "180"))
KEEP_ALIVE = os.getenv("EMBED_KEEP_ALIVE", os.getenv("ROUTER_KEEP_ALIVE", "30m"))
MAX_CHARS = int(os.getenv("EMBED_MAX_CHARS", "6000"))


class EmbedFailed(RuntimeError):
    """Carries what the caller needs to act: the server's answer, or which clock ran out and when."""


class Vector(list):
    """An embedding, and `declared`: the model, its input limit, and the characters of the text it
    read and left out. A stored point carries `declared`, so a vector computed from the head of a
    text says so beside the whole text in its payload."""

    def __init__(self, values, declared: dict):
        super().__init__(values)
        self.declared = declared


def embed_input(text) -> tuple:
    """`(sent, declared)`: what the model is given for `text` — at most `MAX_CHARS`, ending at a word
    boundary when one exists — and the declaration a point stores beside it."""
    text = str(text or "")
    sent = text
    if len(text) > MAX_CHARS:
        cut = text.rfind(" ", 0, MAX_CHARS + 1)
        sent = text[:cut if cut > 0 else MAX_CHARS]
    return sent, {"embed_model": MODEL, "embed_input_limit": MAX_CHARS,
                  "embed_input_chars": len(sent), "embed_input_omitted": len(text) - len(sent)}


_NON_FINITE = re.compile(r"unsupported value: (NaN|[+-]Inf)")


def _vector(r: httpx.Response, chars: int) -> list:
    vec = (r.json() or {}).get("embedding") if r.status_code < 400 else None
    if not vec:
        why = ""
        if _NON_FINITE.search(r.text):
            why = (f" — the model computed a non-finite vector for this {chars}-char text: an F16 "
                   f"overflow inside the server's flash attention, the same on every retry (not load, "
                   f"not length); the lever is OLLAMA_FLASH_ATTENTION on {URL}")
        raise EmbedFailed(f"{MODEL} answered {r.status_code} with no embedding: {r.text}{why}")
    return vec


def embed(text: str) -> Vector:
    """A non-empty embedding of `embed_input(text)`, carrying its declaration, or `EmbedFailed`
    naming the server's answer or the expired clock."""
    sent, declared = embed_input(text)
    body = {"model": MODEL, "prompt": sent, "keep_alive": KEEP_ALIVE}
    chars = len(sent)
    t0 = time.monotonic()
    try:
        return Vector(_vector(httpx.post(f"{URL}/api/embeddings", json=body, timeout=TIMEOUT_S), chars),
                      declared)
    except httpx.TimeoutException:
        pass
    first = time.monotonic() - t0
    log.info("[embed] %s did not answer in %ds — the model was not resident. Waiting out the load "
             "(the server keeps loading after a client disconnect).", MODEL, TIMEOUT_S)
    try:
        vec = _vector(httpx.post(f"{URL}/api/embeddings", json=body, timeout=LOAD_TIMEOUT_S), chars)
    except httpx.TimeoutException as e:
        raise EmbedFailed(
            f"{MODEL} timed out twice: {first:.0f}s on the inference clock and "
            f"{time.monotonic() - t0 - first:.0f}s on the load clock ({LOAD_TIMEOUT_S}s). The model "
            f"is not loading at all — check it is in the store the pod mounts.") from e
    log.info("[embed] %s answered on the retry after %.0fs total — cold load, now resident for %s.",
             MODEL, time.monotonic() - t0, KEEP_ALIVE)
    return Vector(vec, declared)
