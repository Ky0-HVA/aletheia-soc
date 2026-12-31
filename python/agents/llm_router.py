"""Hybrid LLM router — dual local GPU + an operator-declared backup lane.

Per-agent topology (set via env, one router per pod):
  • TORA  local=ollama-local(qwen2.5:7b)   fallback=ollama-heavy(qwen3:14b)
  • VERA  local=ollama-local               fallback=ollama-heavy heavy reasoning
  • Kira  local=ollama-heavy(qwen3:14b)     fallback=llm-backup(k8s/00-base/site.env, Qwen4)

Routing decision tree per call:
  1. CIRCUIT BREAKERS — each endpoint has its own; consulted before any I/O.
  2. ESTIMATE prompt tokens; > FORCE_FALLBACK_ON_TOKENS → prefer fallback.
  3. PRE-FLIGHT local /api/ps (warm? VRAM ok?) else skip to fallback.
  4. RUN inference; on OOM / context-exceeded / httpx error → fall back.
  5. caller can force the heavy path with force_heavy=True; ROUTER_HEAVY_PREFERS picks
     which heavy lane that path tries first.

Hang-resistant: per-phase httpx timeouts (connect fails fast; read = time budget
covering time-to-first-token), asymmetric breakers, model whitelist (fail-closed),
and a wall-clock cap threaded from route_chat_capped so no attempt outlives it.
"""
from __future__ import annotations

import collections
import contextvars
import functools
import hashlib
import json
import logging
import os
import re
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Literal
from urllib.parse import urlsplit

import httpx

log = logging.getLogger("aletheia.llm_router")

from _common.metrics import counter as _counter, gauge as _gauge, histogram as _histogram
from _common.run_marker import ADDED_TEXT
from agents import basalt_transport as _basalt
from agents import guardrails as _guardrails
from _common.whole import Prompt, fit, omitted_count

_M_CALLS = _counter("aletheia_llm_call_total",
                    "LLM calls by endpoint and outcome",
                    labelnames=["endpoint", "outcome"])
_M_LAT   = _histogram("aletheia_llm_latency_seconds",
                      "End-to-end LLM call latency",
                      labelnames=["endpoint", "model"],
                      buckets=(0.1, 0.5, 1, 2, 5, 10, 20, 30, 60, 90))
_M_BREAKER = _gauge("aletheia_llm_breaker_state",
                    "Circuit breaker state: 0=closed 1=half_open 2=open",
                    labelnames=["endpoint"])

Endpoint = Literal["local", "fallback"]


class OllamaOOMError(RuntimeError):
    pass


class ContextWindowExceeded(RuntimeError):
    pass


class RouterUnavailable(RuntimeError):
    """Both endpoints' breakers open. Surface as a transient 503; don't tight-retry."""


class ModelNotListed(RouterUnavailable):
    """A model name the allowlist does not hold. The request is wrong, the lane is not."""


class NoAnswer(RuntimeError):
    """The model reasoned and wrote no answer: this prompt failed, the lane did not."""


class BreakerState(Enum):
    CLOSED    = "closed"
    OPEN      = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreaker:
    name: str
    fail_threshold: int = 5
    window_s: float     = 60.0
    open_s: float       = 120.0
    _state: BreakerState = BreakerState.CLOSED
    _failures: deque     = field(default_factory=deque)
    _opened_at: float    = 0.0
    _consecutive: int    = 0
    last_error: str      = ""
    absent: bool         = False
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def allow(self) -> bool:
        with self._lock:
            now = time.monotonic()
            if self._state is BreakerState.OPEN:
                if now - self._opened_at >= self.open_s:
                    self._state = BreakerState.HALF_OPEN
                    log.info("[breaker:%s] OPEN → HALF_OPEN (probe)", self.name)
                    return True
                return False
            return True

    def on_success(self) -> None:
        with self._lock:
            if self._state is not BreakerState.CLOSED:
                log.info("[breaker:%s] %s → CLOSED", self.name, self._state.value)
            self._state = BreakerState.CLOSED
            self._failures.clear()
            self._consecutive = 0
            self.last_error = ""
            self.absent = False

    def on_failure(self, reason: str = "", *, trip: bool = True, absent: bool = False) -> None:
        with self._lock:
            now = time.monotonic()
            self.absent = absent
            if reason:
                self.last_error = reason
            if not trip:
                return
            self._failures.append(now)
            self._consecutive += 1
            while self._failures and now - self._failures[0] > self.window_s:
                self._failures.popleft()
            if self._state is BreakerState.HALF_OPEN \
                    or self._consecutive >= self.fail_threshold \
                    or len(self._failures) >= self.fail_threshold:
                self._state = BreakerState.OPEN
                self._opened_at = now
                self._failures.clear()
                log.warning("[breaker:%s] OPEN for %.0fs (threshold=%d — %d consecutive, "
                            "%d in %.0fs)", self.name, self.open_s, self.fail_threshold,
                            self._consecutive, len(self._failures), self.window_s)
                self._consecutive = 0

    @property
    def state(self) -> str:
        return self._state.value


@dataclass
class RouterConfig:
    local_url:    str = os.getenv("LOCAL_OLLAMA_URL",    "http://ollama-local:11434")
    fallback_url: str = os.getenv("FALLBACK_OLLAMA_URL", "http://llm-backup:11434")
    primary_model:  str = os.getenv("PRIMARY_MODEL",  "qwen2.5:7b-instruct-q4_K_M")
    fallback_model: str = os.getenv("FALLBACK_MODEL", "qwen3:30b-a3b")
    vram_budget_mb:    int = int(os.getenv("LOCAL_VRAM_BUDGET_MB",     "7000"))
    vram_model_cost_mb: int = int(os.getenv("LOCAL_MODEL_VRAM_COST_MB","4700"))
    force_fallback_tokens: int = int(os.getenv("FORCE_FALLBACK_ON_TOKENS","4000"))
    preflight_timeout_s: float = float(os.getenv("ROUTER_PREFLIGHT_TIMEOUT_S","1.5"))
    primary_timeout_s:   float = float(os.getenv("ROUTER_PRIMARY_TIMEOUT_S","45"))
    fallback_timeout_s:  float = float(os.getenv("ROUTER_FALLBACK_TIMEOUT_S","90"))
    keep_alive:          str   = os.getenv("ROUTER_KEEP_ALIVE", "30m")
    backup_keep_alive:   str   = os.getenv("ROUTER_BACKUP_KEEP_ALIVE", "1m")
    heavy_prefers_local: bool = os.getenv("ROUTER_HEAVY_PREFERS", "fallback").lower() == "local"
    lane_slots: int = int(os.getenv("ROUTER_LANE_SLOTS", "2"))

    connect_timeout_s:    float = float(os.getenv("ROUTER_CONNECT_TIMEOUT_S",   "2.0"))
    chunk_idle_timeout_s: float = float(os.getenv("ROUTER_CHUNK_IDLE_TIMEOUT_S","5.0"))
    write_timeout_s:      float = float(os.getenv("ROUTER_WRITE_TIMEOUT_S",     "5.0"))
    pool_timeout_s:       float = float(os.getenv("ROUTER_POOL_TIMEOUT_S",      "2.0"))

    local_breaker_fail_threshold:    int = int(os.getenv("ROUTER_LOCAL_BREAKER_THRESHOLD","5"))
    local_breaker_window_s:          float = float(os.getenv("ROUTER_LOCAL_BREAKER_WINDOW_S","60"))
    local_breaker_open_s:            float = float(os.getenv("ROUTER_LOCAL_BREAKER_OPEN_S","120"))
    fallback_breaker_fail_threshold: int = int(os.getenv("ROUTER_FALLBACK_BREAKER_THRESHOLD","2"))
    fallback_breaker_window_s:       float = float(os.getenv("ROUTER_FALLBACK_BREAKER_WINDOW_S","60"))
    fallback_breaker_open_s:         float = float(os.getenv("ROUTER_FALLBACK_BREAKER_OPEN_S","60"))
    heavy_lane_backend:              str = os.getenv("HEAVY_LANE_BACKEND", "ollama").strip().lower()
    heavy_lane_model:                str = os.getenv("HEAVY_LANE_MODEL", "").strip()
    heavy_lane_host:                 str = os.getenv("HEAVY_LANE_HOST", "ollama-heavy").strip()


def _is_basalt(url: str) -> bool:
    return _basalt.is_basalt_url(
        url,
        getattr(CFG, "heavy_lane_backend", "ollama"),
        getattr(CFG, "heavy_lane_host", "ollama-heavy"),
    )


def _resolve_model(url: str, model: str) -> str:
    return _basalt.effective_model(
        url,
        model,
        getattr(CFG, "heavy_lane_backend", "ollama"),
        getattr(CFG, "heavy_lane_model", ""),
        getattr(CFG, "heavy_lane_host", "ollama-heavy"),
    )


CFG = RouterConfig()

_WHITELIST_PATH = os.getenv("LLM_MODEL_WHITELIST", "/etc/aletheia/llm-models.txt")


def _load_whitelist() -> set[str]:
    try:
        with open(_WHITELIST_PATH) as fh:
            entries = {line.strip() for line in fh
                       if line.strip() and not line.startswith("#")}
    except FileNotFoundError:
        if os.getenv("LLM_WHITELIST_FAIL_CLOSED", "1") == "0":
            log.warning("[router] whitelist %s missing — fail-closed disabled (TEST)", _WHITELIST_PATH)
            return set()
        log.error("[router] whitelist %s missing — refusing to start.", _WHITELIST_PATH)
        raise RouterUnavailable(f"model_whitelist_missing:{_WHITELIST_PATH}")
    if not entries:
        if os.getenv("LLM_WHITELIST_FAIL_CLOSED", "1") == "0":
            return set()
        raise RouterUnavailable(f"model_whitelist_empty:{_WHITELIST_PATH}")
    return entries


_MODEL_WHITELIST = _load_whitelist()


def _assert_whitelist(model: str) -> None:
    if not _MODEL_WHITELIST:
        return
    if model not in _MODEL_WHITELIST:
        raise ModelNotListed(f"model {model!r} not in whitelist {_WHITELIST_PATH}")


def _audit(record: dict) -> None:
    try:
        from agents import ledger
        ledger.step("llm_call", **record)
        return
    except Exception:                                            # noqa: BLE001
        pass
    import json
    rec = {"kind": "llm_call", **{k: v for k, v in record.items() if k != "response_summary"}}
    try:
        print("ALETHEIA_LEDGER " + json.dumps(rec, default=str), flush=True)
    except (TypeError, ValueError) as e:
        log.debug("[audit] emit failed: %r", e)


def _cooldown(configured: float, lane_timeout_s: float) -> float:
    """A cooldown shorter than one failed attempt does not block anything.

    With the fallback lane at a 240s read timeout and a 60s cooldown, the OPEN state always expired
    while the next call was still being made, so every call became the half-open PROBE and paid the
    full 240s — the breaker looked engaged and changed nothing. The cooldown therefore has a floor of
    two failed attempts; an env value is honoured only when it is larger."""
    return max(configured, 2.0 * lane_timeout_s)


_LOCAL_BREAKER = CircuitBreaker(name="local",
    fail_threshold=CFG.local_breaker_fail_threshold,
    window_s=CFG.local_breaker_window_s,
    open_s=_cooldown(CFG.local_breaker_open_s, CFG.primary_timeout_s))
_FALLBACK_BREAKER = CircuitBreaker(name="fallback",
    fail_threshold=CFG.fallback_breaker_fail_threshold,
    window_s=CFG.fallback_breaker_window_s,
    open_s=_cooldown(CFG.fallback_breaker_open_s, CFG.fallback_timeout_s))

_BREAKER_STATE_VAL = {"closed": 0, "half_open": 1, "open": 2}


def lane_banner(agent: str, marker: str = "", **extra) -> str:
    """One line stating which lanes this build will use and the caps it runs under.

    An agent that logs nothing at startup makes every ABSENCE in its log uninterpretable. "grep
    KIRA_STALL is empty" had three readings — no stall happened · the image predates the marker · the
    marker is broken — and the log could not distinguish them. Naming the marker in the banner collapses
    that: grep it and you learn whether this build can emit it at all.

    The four numbers are the ones that decide whether a stall happens: which heavy lane is tried first
    (`ROUTER_HEAVY_PREFERS` silently defaults to "fallback", which is how VERA once sent every deep dive
    to the remote backup lane), where the lanes point, and the caps the call runs under.
    """
    bits = [f"[{agent}] ready"]
    if marker:
        bits.append(f"stall marker={marker}")
    bits += [
        f"heavy_prefers={'local' if CFG.heavy_prefers_local else 'fallback'}",
        f"local={CFG.local_url}",
        f"fallback={CFG.fallback_url}",
        f"primary={CFG.primary_timeout_s:.0f}s fallback={CFG.fallback_timeout_s:.0f}s",
        f"lane_slots={CFG.lane_slots or 'off'}",
    ]
    if getattr(CFG, "heavy_lane_backend", "ollama") == "basalt":
        bits.append(f"heavy_backend=basalt({getattr(CFG, 'heavy_lane_model', '') or 'default'})")
    bits += [f"{k}={v}" for k, v in extra.items()]
    return " · ".join(bits)


def breaker_reasons() -> dict[str, str]:
    """The last failure behind each breaker, "" when it has none."""
    return {"local": _LOCAL_BREAKER.last_error, "fallback": _FALLBACK_BREAKER.last_error}


def lanes_reopen_in() -> float:
    """Seconds before any lane can take a call: 0 while a breaker lets one through — closed, half-open, or open past
    its cooldown, where the next call is the probe. An `absent` lane is left out: its breaker stays closed on purpose,
    so counting it would hide an outage of the one lane the site has."""
    now = time.monotonic()
    waits = []
    for b in (_LOCAL_BREAKER, _FALLBACK_BREAKER):
        with b._lock:
            if b.absent:
                continue
            if b._state is not BreakerState.OPEN:
                return 0.0
            waits.append(max(0.0, b.open_s - (now - b._opened_at)))
    return min(waits, default=0.0)


def breaker_status() -> dict[str, str]:
    _M_BREAKER.labels(endpoint="local").set(_BREAKER_STATE_VAL[_LOCAL_BREAKER.state])
    _M_BREAKER.labels(endpoint="fallback").set(_BREAKER_STATE_VAL[_FALLBACK_BREAKER.state])
    return {"local": _LOCAL_BREAKER.state, "fallback": _FALLBACK_BREAKER.state}


CHARS_PER_TOKEN = float(os.getenv("ROUTER_CHARS_PER_TOKEN", "2.5"))


def _est_tokens(text: str) -> int:
    return max(1, int(len(text) / CHARS_PER_TOKEN))


def _system_tokens(system: str, model: str) -> int:
    """What `system` costs `model`. It is our own prose, which takes fewer tokens a character than log rows do: a model
    whose profile holds the measured rate is charged by it, any other as for evidence."""
    return int(len(system) / _MODEL_PROFILES.get(model, {}).get("system_chars_per_token", CHARS_PER_TOKEN))


def _preflight_local_basalt(model: str) -> tuple[bool, str]:
    try:
        ok, why, digests = _basalt.preflight_basalt(
            CFG.local_url, model, timeout=CFG.preflight_timeout_s)
    except (httpx.HTTPError, ValueError) as e:
        _LOCAL_BREAKER.on_failure(f"unreachable:{e!r}")
        return False, f"unreachable:{e!r}"
    _cache_digests(CFG.local_url, digests)
    if not ok:
        _LOCAL_BREAKER.on_failure(why)
    return ok, why


def _preflight_local(model: str) -> tuple[bool, str]:
    if not _LOCAL_BREAKER.allow():
        return False, f"breaker_open (last failure: {_LOCAL_BREAKER.last_error or 'not recorded'})"
    if getattr(CFG, "heavy_lane_backend", "ollama") == "basalt" and _is_basalt(CFG.local_url):
        return _preflight_local_basalt(_resolve_model(CFG.local_url, model))
    try:
        r = httpx.get(f"{CFG.local_url}/api/ps", timeout=CFG.preflight_timeout_s)
        r.raise_for_status()
        data = r.json() or {}
    except (httpx.HTTPError, ValueError) as e:
        _LOCAL_BREAKER.on_failure(f"unreachable:{e!r}")
        return False, f"unreachable:{e!r}"
    loaded = data.get("models") or []
    _cache_digests(CFG.local_url, loaded)
    mine = [m for m in loaded if m.get("name") == model or m.get("model") == model]
    if mine:
        size, vram = int(mine[0].get("size") or 0), int(mine[0].get("size_vram") or 0)
        if size and not vram:
            why = (f"cpu_only: {model} is loaded with 0 of {size // 2**20} MB in VRAM — the lane's GPU is "
                   f"not serving it")
            _LOCAL_BREAKER.on_failure(why)
            return False, why
        return True, "warm"
    used_mb = sum(int(m.get("size_vram", m.get("size", 0)) or 0) for m in loaded) // (1024*1024)
    free_mb = max(0, CFG.vram_budget_mb - used_mb)
    if free_mb < CFG.vram_model_cost_mb:
        return False, f"oom_risk used={used_mb}MB free={free_mb}MB needs={CFG.vram_model_cost_mb}MB"
    return True, f"cold_ok used={used_mb}MB free={free_mb}MB"


_NO_SUCH_HOST = ("Name or service not known", "Temporary failure in name resolution",
                 "nodename nor servname provided", "No address associated with hostname",
                 "[Errno -2]", "[Errno -3]", "[Errno -5]")


def _fallback_unreachable(reason: str) -> None:
    """Where a site declares no backup lane (`LLM_BACKUP_URL` unset), `llm-backup` never resolves in DNS: keep the
    reason for diagnostics and skip the lane without opening the breaker on a repeating 510s cooldown alarm."""
    missing = any(tok in reason for tok in _NO_SUCH_HOST)
    _FALLBACK_BREAKER.on_failure(reason, trip=not missing, absent=missing)


def _preflight_fallback_basalt() -> tuple[bool, str]:
    fb_model = _resolve_model(CFG.fallback_url, CFG.fallback_model)
    timeout = httpx.Timeout(connect=CFG.connect_timeout_s, read=1.5,
                            write=CFG.write_timeout_s, pool=CFG.pool_timeout_s)
    try:
        ok, why, digests = _basalt.preflight_basalt(CFG.fallback_url, fb_model, timeout=timeout)
    except (httpx.HTTPError, ValueError) as e:
        reason = f"unreachable:{e!r}"
        _fallback_unreachable(reason)
        return False, reason
    _cache_digests(CFG.fallback_url, digests)
    if not ok:
        _FALLBACK_BREAKER.on_failure(why)
        return False, why
    _FALLBACK_BREAKER.absent = False
    return True, "reachable"


def _preflight_fallback() -> tuple[bool, str]:
    if not str(getattr(CFG, "fallback_url", "") or "").strip():
        _FALLBACK_BREAKER.absent = True
        return False, "not_configured"
    if not _FALLBACK_BREAKER.allow():
        return False, f"breaker_open (last failure: {_FALLBACK_BREAKER.last_error or 'not recorded'})"
    if getattr(CFG, "heavy_lane_backend", "ollama") == "basalt" and _is_basalt(CFG.fallback_url):
        return _preflight_fallback_basalt()
    try:
        r = httpx.get(f"{CFG.fallback_url}/api/tags",
                      timeout=httpx.Timeout(connect=CFG.connect_timeout_s, read=1.0,
                                            write=CFG.write_timeout_s, pool=CFG.pool_timeout_s))
        r.raise_for_status()
        _cache_digests_from_response(CFG.fallback_url, r)
        _FALLBACK_BREAKER.absent = False
        return True, "reachable"
    except httpx.HTTPError as e:
        reason = f"unreachable:{e!r}"
        _fallback_unreachable(reason)
        return False, reason


def _build_timeout(read_s: float | None = None) -> httpx.Timeout:
    return httpx.Timeout(
        connect=CFG.connect_timeout_s,
        read=read_s if read_s is not None else CFG.chunk_idle_timeout_s,
        write=CFG.write_timeout_s, pool=CFG.pool_timeout_s)


_QWEN4_ANSWERS = {"kira/plan": 7168, "kira/hypotheses": 4608, "vera/think": 5120, "kira/synth": 1536}

_MODEL_PROFILES = {
    "Qwen4:latest":                       {"think": True,  "num_ctx": 32768, "system_chars_per_token": 3.8,
                                           "think_budget": _basalt.THINK_BUDGET_TOKENS, "answer_tokens": 6144,
                                           "answers": _QWEN4_ANSWERS, "tokenizer": "qwen4"},
    "qwen3:30b-a3b":                      {"think": False, "num_ctx": 16384},
    "qwen3-coder:30b":                    {"think": False, "num_ctx": 16384},
    "qwen3:14b":                          {"think": True,  "num_ctx": 16384, "think_budget": 2336, "answer_tokens": 2048},
    "Qwen4-35B-A3B-NVFP4":                {"think": True,  "num_ctx": 32768, "system_chars_per_token": 3.8,
                                           "think_budget": _basalt.THINK_BUDGET_TOKENS, "answer_tokens": 6144,
                                           "answers": _QWEN4_ANSWERS, "tokenizer": "qwen4"},
    "qwen2.5:7b-instruct-q4_K_M":         {"num_ctx": 8192},
}
_NUM_CTX_OVERRIDE = int(os.getenv("ROUTER_NUM_CTX", "0"))

RESERVE_OUTPUT_TOKENS = int(os.getenv("ROUTER_RESERVE_OUTPUT_TOKENS", "2048"))
_UNPROFILED_NUM_CTX = 8192
_MIN_PROMPT_TOKENS = 512


def model_num_ctx(model: str) -> int:
    """The window this process asks Ollama for. ROUTER_NUM_CTX overrides every model."""
    return _NUM_CTX_OVERRIDE or _MODEL_PROFILES.get(model, {}).get("num_ctx", _UNPROFILED_NUM_CTX)


def _reply_reserve(model: str, think: bool | None = None, label: str = "") -> int:
    """Tokens a call to `model` keeps for what it writes: where its profile caps thinking, the answer (the step's own
    where the profile holds one for `label`) and, on a call that thinks (`think`, or None for the model's default),
    that cap beside it, since both come out of the same window; else RESERVE_OUTPUT_TOKENS."""
    prof = _MODEL_PROFILES.get(model, {})
    if not prof.get("think_budget"):
        return RESERVE_OUTPUT_TOKENS
    thinks = prof.get("think", True) if think is None else think
    answer = (prof.get("answers") or {}).get(label) or prof.get("answer_tokens") or RESERVE_OUTPUT_TOKENS
    return int(prof["think_budget"]) * bool(thinks) + int(answer)


@functools.lru_cache(maxsize=4)
def _lane_host_resolves(url: str) -> bool:
    """Whether a lane's host is in DNS. `make llm-backup` deletes Service llm-backup where the site declares no
    LLM_BACKUP_URL, so a name that does not resolve is a lane no call of this process can reach. Asked once per
    process: the Service changes only when the AI tier is deployed."""
    host = urlsplit(url).hostname
    if not host:
        return False
    try:
        socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return False
    return True


def _backup_lane_can_serve() -> bool:
    """The backup lane bounds a prompt only where a call could be sent to it."""
    url = str(getattr(CFG, "fallback_url", "") or "").strip()
    return bool(url) and not _FALLBACK_BREAKER.absent and _lane_host_resolves(url)


def _serving_models(model_local: str | None, model_fallback: str | None) -> list[str]:
    """The models that could serve this call: the local lane's, and the backup lane's where a call could be sent to it."""
    use_basalt = getattr(CFG, "heavy_lane_backend", "ollama") == "basalt"
    raw_local = model_local or CFG.primary_model
    raw_fallback = model_fallback or CFG.fallback_model
    local_m = _resolve_model(getattr(CFG, "local_url", ""), raw_local) if use_basalt else raw_local
    fallback_m = _resolve_model(getattr(CFG, "fallback_url", ""), raw_fallback) if use_basalt else raw_fallback
    return [local_m, fallback_m] if _backup_lane_can_serve() else [local_m]


def prompt_budget_chars(*, system: str = "", force_heavy: bool = False,
                        model_local: str | None = None,
                        model_fallback: str | None = None, think: bool | None = None, label: str = "") -> int:
    models = _serving_models(model_local, model_fallback)
    cap = float("inf") if force_heavy else CFG.force_fallback_tokens
    tokens = min(min(model_num_ctx(m) - _reply_reserve(m, think, label), cap) - _system_tokens(system, m)
                 for m in models)
    return int(max(tokens, _MIN_PROMPT_TOKENS) * CHARS_PER_TOKEN)


_FORMAT_TOKENS = 256
_COUNT_TIMEOUT_S = 5.0


@functools.lru_cache(maxsize=16)
def _counted_system(url: str, system: str) -> int:
    n = _basalt.count_tokens(url, system, _COUNT_TIMEOUT_S)
    if n is None:
        raise LookupError("not counted")
    return n


def _fit_to_count(prompt: Prompt, text: str, budget: int, system: str, models: list, think: bool | None) -> tuple:
    """`(text, budget)`: `text` fitted again by the tokens it really costs, where the lane can count them. A character
    count is wrong both ways: on the lab a plan read 2,742 tokens over its estimate, and eight of 179 replies were cut
    by the window, while a synthesis left 4,366 unused. It grows at most once, then only shrinks until it holds; a
    count that fails after one that held goes back to it. With no count, or a lane of another tokenizer in line for the
    call, the estimate stands."""
    url = getattr(CFG, "local_url", "")
    if not _is_basalt(url) or any(_MODEL_PROFILES.get(m, {}).get("tokenizer") != "qwen4" for m in models):
        return text, budget
    try:
        room = min(model_num_ctx(m) - _reply_reserve(m, think, prompt.label) for m in models) \
            - _FORMAT_TOKENS - _counted_system(url, system)
    except LookupError:
        return text, budget
    room, held = max(room, _MIN_PROMPT_TOKENS), 0
    for turn in range(4):
        n = _basalt.count_tokens(url, text, _COUNT_TIMEOUT_S)
        if n is None:
            if held:
                budget, text = held, fit(prompt, held)
            break
        log.info("[router] %s prompt counted: %d of %d tokens, %d characters", prompt.label, n, room, len(text))
        if n <= room and (turn or not prompt.not_shown or n >= 0.95 * room):
            break
        if n > room and (prompt.over or turn == 3):
            log.error("[router] %s prompt costs %d tokens and has room for %d — sent as it is", prompt.label, n, room)
            break
        held = budget if n <= room else held
        budget = int(len(text) * room / n * 0.98)
        text = fit(prompt, budget)
    return text, budget


def fit_to_budget(user, *, system: str = "", force_heavy: bool = False, model_local: str | None = None,
                  model_fallback: str | None = None, think: bool | None = None) -> str:
    """`user` (a `whole.Prompt`, a dict of parts in priority order, or a string) as the text sent,
    within this call's budget by WHOLE values and items — `whole.fit`, never a cut. Called by
    `route_chat` alone, so no caller sizes its own prompt. What was left out is declared to the
    model, recorded on the Prompt for the case note, and logged."""
    prompt = Prompt.of(user)
    budget = prompt_budget_chars(system=system, force_heavy=force_heavy, model_local=model_local,
                                 model_fallback=model_fallback, think=think, label=prompt.label)
    text = fit(prompt, budget)
    if prompt.label in _QWEN4_ANSWERS:
        text, budget = _fit_to_count(prompt, text, budget, system, _serving_models(model_local, model_fallback), think)
    if prompt.not_shown:
        log.warning("[router] %s prompt fitted: left out %s (budget %d ~ %d tokens, sent %d)",
                    prompt.label, prompt.not_shown, budget, int(budget / CHARS_PER_TOKEN), len(text))
    if prompt.over:
        log.error("[router] %s prompt is %d chars over its %d budget with nothing left to leave "
                  "out whole — sent as it is", prompt.label, prompt.over, budget)
    return text


def _apply_model_profile(payload: dict, model: str, think: bool | None = None) -> None:
    """`think` is a per-MODEL default, but whether reasoning tokens are worth their cost is a
    property of the CALL. Measured on one Kira plan: 142s wall for 2101 response chars — at any
    plausible rate on the backup lane's host that is ~85% of the time spent on `<think>` output that is then discarded.
    A step that merely rewrites already-reasoned findings into prose pays that for nothing, so the
    caller can override the model's default."""
    prof = _MODEL_PROFILES.get(model, {})
    if think is not None:
        payload["think"] = think
    elif "think" in prof:
        payload["think"] = prof["think"]
    num_ctx = _NUM_CTX_OVERRIDE or prof.get("num_ctx")
    if num_ctx:
        payload.setdefault("options", {})["num_ctx"] = num_ctx


_COST: dict = {}
_COST_LOCK = threading.Lock()
_COST_MIN_SAMPLES = int(os.getenv("ROUTER_COST_MIN_SAMPLES", "3"))
_COST_TTL_S = float(os.getenv("ROUTER_COST_TTL_S", "900"))


def _cost_class(system: str, user: str, think: bool | None, want_json: bool) -> str:
    tokens = _est_tokens(system) + _est_tokens(user)
    bucket = "small" if tokens <= 1024 else "medium" if tokens <= 4096 else "large"
    return f"{bucket}:think={think}:json={want_json}"


def _record_cost(lane: str, model: str, seconds: float, cost_class: str = "default") -> None:
    """Record successful inference cost; queue time and failures are separate metrics."""
    if seconds <= 0:
        return
    with _COST_LOCK:
        key = (lane or "unknown", model, cost_class)
        _COST.setdefault(key, collections.deque(maxlen=32)).append((time.monotonic(), seconds))


def _useful_floor(lane: str, model: str, cost_class: str = "default") -> tuple:
    """Return a workload-scoped completion estimate with its measurement provenance."""
    default = float(os.getenv("ROUTER_MIN_USEFUL_S", "20"))
    cutoff = time.monotonic() - _COST_TTL_S
    lane = lane or "unknown"
    with _COST_LOCK:
        exact = sorted(seconds for stamp, seconds in
                       _COST.get((lane, model, cost_class), ()) if stamp >= cutoff)
        coarse = () if len(exact) >= _COST_MIN_SAMPLES else sorted(
            seconds for key, samples in _COST.items() if key[0] == lane and key[1] == model
            for stamp, seconds in samples if stamp >= cutoff)
    if len(exact) >= _COST_MIN_SAMPLES:
        seen, how = exact, f"over {len(exact)} comparable completed call(s)"
    elif len(coarse) >= _COST_MIN_SAMPLES:
        seen, how = coarse, (f"over {len(coarse)} completed call(s) on this lane+model ACROSS "
                             f"workload classes — only {len(exact)} comparable, so this is an "
                             f"over-estimate by design: deferring is recoverable, a dead call is not")
    else:
        return default, f"ROUTER_MIN_USEFUL_S={default:.0f}s, unmeasured ({len(exact)} sample(s))"
    p80 = seen[min(len(seen) - 1, int(0.8 * (len(seen) - 1) + 0.999))]
    return max(default, p80), f"measured p80 {p80:.0f}s {how}"


def _without_provenance(text: str) -> str:
    return ADDED_TEXT.sub("", text or "")


_PROMPT_GUARD: contextvars.ContextVar = contextvars.ContextVar("prompt_guard", default=None)
_PROMPT_FIT: contextvars.ContextVar = contextvars.ContextVar("prompt_fit", default=None)

_DIGEST_LOCK = threading.Lock()
_MODEL_DIGESTS: dict[tuple[str, str], str] = {}


def _cache_digests(url: str, models) -> None:
    """Remember loaded/available Ollama model digests from preflight responses for `llm_call` audit stamps."""
    base = str(url or "").rstrip("/")
    if not base or not isinstance(models, list):
        return
    with _DIGEST_LOCK:
        for m in models:
            if not isinstance(m, dict):
                continue
            digest = str(m.get("digest") or "").strip()
            if not digest:
                continue
            for key in (m.get("name"), m.get("model")):
                name = str(key or "").strip()
                if name:
                    _MODEL_DIGESTS[(base, name)] = digest


def _cache_digests_from_response(url: str, resp) -> None:
    try:
        data = resp.json() or {}
    except (ValueError, TypeError, AttributeError) as e:
        log.debug("[router] digest preflight decode skipped (%s): %r", url, e)
        return
    if isinstance(data, dict):
        _cache_digests(url, data.get("models"))


def _model_digest(url: str, model: str) -> str:
    base = str(url or "").rstrip("/")
    with _DIGEST_LOCK:
        return _MODEL_DIGESTS.get((base, model), "")


def _guard_said(label: str, guarded) -> dict:
    """One call's guard outcome: its fields on the call's ledger record, its place in the agent run's
    book (`guardrails.GuardRun`, from which the "never a false positive" floor is read), and one
    `finding` step, with `injection`, when the call met a payload the alert's own fields do not hold
    or a leaf the guard could not scan."""
    red, bad = guarded.redactions, guarded.failures
    said: dict = {"guard_failed": len(bad), "guard_prompt": label}
    if red:
        said.update(guard_hits=len(guarded.payloads), guard_fields=len({r.field for r in red}),
                    guard_payloads=",".join(guarded.payloads),
                    guard_detectors=",".join(sorted({f"{r.field}:{r.detector}:{p}" for r in red for p in r.patterns})))
        log.warning("[guard] %s prompt: neutralized %d payload(s) at %s", label, len(guarded.payloads),
                    sorted({r.field for r in red}))
    if bad:
        said["guard_fail_reason"] = ",".join(sorted({f"{f.field}:{f.reason}" for f in bad}))
        log.error("[guard] %s prompt: %d leaf/leaves NOT scanned and withheld from the model: %s", label,
                  len(bad), said["guard_fail_reason"])
    run = _guardrails.current_run()
    new, failed = run.add(label, guarded) if run is not None else (guarded.payloads, len(bad))
    steps = [{"guard_hits": 1, "guard_failed": 0, "guard_payload": p} for p in new]
    steps += [{"guard_hits": 0, "guard_failed": failed, "error": True,
               "guard_fail_reason": said["guard_fail_reason"]}] if failed else []
    if steps:
        try:
            from agents import ledger
            for fields in steps:
                ledger.step("finding", (f"prompt-injection neutralized in what {label} read outside the alert's fields"
                                        if fields["guard_hits"] else
                                        f"the injection guard could not scan part of what {label} read"),
                            injection=True, guard_prompt=label, **fields)
        except Exception as e:                                    # noqa: BLE001 (the call's own record still says it)
            log.warning("[guard] the finding step was not written: %r", e)
    return said


_CUT = re.compile(r'"(?:done|finish)_reason"\s*:\s*"length"')


def _consume_stream_line(is_basalt: bool, line: str, chunks: list[str], audit: dict) -> tuple[int, bool]:
    if _CUT.search(line):
        audit["cut"] = True
    if is_basalt:
        piece, t_len, tok_pair, done = _basalt.parse_sse_line(line)
        if piece:
            chunks.append(piece)
        if tok_pair is not None:
            audit["prompt_tokens"] = tok_pair[0]
            audit["completion_tokens"] = tok_pair[1]
        return t_len, done
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return 0, False
    m = obj.get("message") or {}
    if m.get("content"):
        chunks.append(m["content"])
    t_len = len(m.get("thinking") or "")
    if obj.get("done"):
        audit["prompt_tokens"] = obj.get("prompt_eval_count") or 0
        audit["completion_tokens"] = obj.get("eval_count") or 0
        audit["prompt_eval_ms"] = int(obj.get("prompt_eval_duration") or 0) // 1_000_000
        audit["eval_ms"] = int(obj.get("eval_duration") or 0) // 1_000_000
        return t_len, True
    return t_len, False


BACKUP_LANE_HOST = "llm-backup"


def _keep_alive(url: str) -> int | str:
    """How long the server behind `url` holds the model after this call, as Ollama reads it. By host and not by leg:
    the fallback leg of TORA and VERA is a server of this platform."""
    held = CFG.backup_keep_alive if _basalt.lane_host(url) == BACKUP_LANE_HOST else CFG.keep_alive
    return int(held) if str(held).lstrip("-").isdigit() else held


def _post_chat(url: str, model: str, system: str, user: str,
               timeout_total: float, temperature: float = 0.1, lane: str = "",
               think: bool | None = None, queue_ms: int = 0, want_json: bool = False) -> str:
    is_basalt = getattr(CFG, "heavy_lane_backend", "ollama") == "basalt" and _is_basalt(url)
    model = _resolve_model(url, model) if is_basalt else model
    _assert_whitelist(model)
    system, user = _without_provenance(system), _without_provenance(user)
    chat_path = "/v1/chat/completions" if is_basalt else "/api/chat"
    if is_basalt:
        payload = _basalt.build_chat_payload(
            model, system, user, temperature, think, want_json, _MODEL_PROFILES.get(model, {}))
    else:
        payload = {
            "model": model, "stream": True,
            "options": {"temperature": temperature},
            "keep_alive": _keep_alive(url),
            "messages": [{"role": "system", "content": system},
                         {"role": "user",   "content": user}],
        }
    if not is_basalt and want_json:
        payload["format"] = "json"
    if not is_basalt:
        _apply_model_profile(payload, model, think)
    t0 = time.monotonic()
    audit = {"ts": time.time(), "model": model, "model_digest": _model_digest(url, model),
             "system_sha256": hashlib.sha256(system.encode("utf-8")).hexdigest(),
             "url": url, "lane": lane or "unknown",
             "system_chars": len(system), "user_chars": len(user),
             "queue_ms": queue_ms}
    audit.update(_PROMPT_GUARD.get() or {})
    not_shown = _PROMPT_FIT.get() or {}
    audit["prompt_omitted"] = omitted_count(not_shown)
    if not_shown:
        audit["prompt_not_shown"] = not_shown
    chunks: list[str] = []
    thinking_chars = 0
    try:
        with httpx.stream("POST", f"{url.rstrip('/')}{chat_path}",
                          json=payload, timeout=_build_timeout(read_s=timeout_total)) as r:
            audit["http_code"] = r.status_code
            if r.status_code in (500, 503):
                body = r.read().decode("utf-8", "replace")
                if "out of memory" in body.lower() or "cuda error" in body.lower():
                    audit["status"] = "oom"; _audit(audit)
                    raise OllamaOOMError(body)
                r.raise_for_status()
            if r.status_code == 400:
                body = r.read().decode("utf-8", "replace")
                if "context" in body.lower() or "maximum context length" in body.lower():
                    audit["status"] = "context_exceeded"; _audit(audit)
                    raise ContextWindowExceeded(body)
                r.raise_for_status()
            r.raise_for_status()
            for line in r.iter_lines():
                if (time.monotonic() - t0) > timeout_total:
                    detail = f"abs_timeout: {timeout_total:.0f}s elapsed"
                    audit.update({"status": "timeout", "error": True, "error_detail": detail,
                                  "latency_ms": int((time.monotonic() - t0) * 1000)})
                    _audit(audit)
                    _M_CALLS.labels(endpoint=lane or "unknown", outcome="timeout").inc()
                    raise RuntimeError(detail)
                if not line:
                    continue
                t_inc, done = _consume_stream_line(is_basalt, line, chunks, audit)
                thinking_chars += t_inc
                if done:
                    break
    except (OllamaOOMError, ContextWindowExceeded):
        raise
    except httpx.HTTPError as e:
        audit.update({"status": "error", "error": True, "error_detail": repr(e),
                      "latency_ms": int((time.monotonic() - t0) * 1000)})
        _audit(audit)
        raise RuntimeError(f"network:{e!r}") from e
    text = "".join(chunks)
    audit["response_chars"] = len(text)
    audit["thinking_chars"] = thinking_chars
    audit["latency_ms"] = int((time.monotonic() - t0) * 1000)
    if not text.strip():
        detail = f"empty_reply: HTTP {audit.get('http_code')} and no text ({thinking_chars} character(s) of reasoning)"
        audit.update({"status": "empty", "error": True, "error_detail": detail})
        _audit(audit)
        _M_CALLS.labels(endpoint=lane or "unknown", outcome="empty").inc()
        raise (NoAnswer if thinking_chars else RuntimeError)(detail)
    if audit.get("cut"):
        log.warning("[router] %s: the reply of %s was CUT at %d character(s) — its window or its limit was full, and what "
                    "it left out is unknown", lane or url, model, len(text))
    audit["status"] = "ok"
    _record_cost(lane, model, time.monotonic() - t0,
                 _cost_class(system, user, think, want_json))
    audit["response_summary"] = text
    _audit(audit)
    endpoint_label = lane or "unknown"
    _M_CALLS.labels(endpoint=endpoint_label, outcome="ok").inc()
    _M_LAT.labels(endpoint=endpoint_label, model=model).observe(time.monotonic() - t0)
    return text


_LANE_GATES: dict[str, threading.Semaphore] = {}
_LANE_GATES_LOCK = threading.Lock()


def _lane_gate(url: str) -> threading.Semaphore | None:
    """One semaphore per LANE URL, not per breaker: two agents in one process could point both lanes
    at the same server, and it is the SERVER's parallel slots that are scarce."""
    if CFG.lane_slots <= 0:
        return None
    with _LANE_GATES_LOCK:
        g = _LANE_GATES.get(url)
        if g is None:
            g = _LANE_GATES[url] = threading.Semaphore(CFG.lane_slots)
        return g


def _try_endpoint(breaker: CircuitBreaker, url: str, model: str,
                  system: str, user: str, timeout: float | None,
                  think: bool | None = None, want_json: bool = False) -> str | None:
    if timeout is None:
        log.info("[router] %s skipped — wall budget exhausted, a call could not finish", breaker.name)
        return None
    if not breaker.allow():
        log.info("[router] %s breaker OPEN — skipping", breaker.name)
        return None
    gate = _lane_gate(url)
    queue_s = 0.0
    if gate is not None:
        _tq = time.monotonic()
        _floor, _why = _useful_floor(breaker.name, model,
                                     _cost_class(system, user, think, want_json))
        wait_s = max(0.0, timeout - _floor)
        if not gate.acquire(timeout=wait_s):
            log.warning("[router] %s lane saturated — waited %.0fs for one of %d slot(s), gave up",
                        breaker.name, wait_s, CFG.lane_slots)
            return None
        queue_s = time.monotonic() - _tq
        left = timeout - queue_s
        if timeout >= _floor > left:
            gate.release()
            log.warning("[router] %s waited %.0fs for a slot — %.0fs left is under the %.0fs a call "
                        "here needs (%s), so it is NOT started: the work is deferred, not burnt",
                        breaker.name, queue_s, left, _floor, _why)
            return None
        if timeout < _floor:
            log.warning("[router] %s budget %.0fs is under the %.0fs a call here needs (%s) — "
                        "starting it anyway; this one is the caller's timeout, not the queue",
                        breaker.name, timeout, _floor, _why)
        timeout = left
        if queue_s > 1.0:
            log.info("[router] %s queued %.1fs behind %d slot(s)",
                     breaker.name, queue_s, CFG.lane_slots)
    try:
        text = _post_chat(url, model, system, user, timeout, lane=breaker.name,
                          think=think, want_json=want_json, queue_ms=int(queue_s * 1000))
        breaker.on_success()
        return text
    except (OllamaOOMError, ContextWindowExceeded, RuntimeError, httpx.HTTPError) as e:
        breaker.on_failure(repr(e), trip=not isinstance(e, (ModelNotListed, NoAnswer, ContextWindowExceeded)))
        log.warning("[router] %s call failed → %s", breaker.name, e)
        if isinstance(e, ContextWindowExceeded):
            raise
        return None
    finally:
        if gate is not None:
            gate.release()


def route_chat_capped(system: str, user, *, max_wall_s: float | None = None,
                      **kwargs) -> tuple[str, Endpoint]:
    import concurrent.futures
    import contextvars
    cap = max_wall_s if max_wall_s is not None \
        else float(os.getenv("ROUTER_NODE_TIMEOUT_S", "60"))
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="router-cap")
    kwargs.setdefault("wall_budget_s", cap)
    ctx = contextvars.copy_context()
    fut = ex.submit(ctx.run, functools.partial(route_chat, system, user, **kwargs))
    try:
        return fut.result(timeout=cap)
    except concurrent.futures.TimeoutError as e:
        log.warning("[router] node_timeout after %.1fs — graph degraded", cap)
        raise RouterUnavailable(f"node_timeout:{cap:.0f}s") from e
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def route_chat(system: str, user, *, force_heavy: bool = False,
               model_local: str | None = None, model_fallback: str | None = None,
               wall_budget_s: float | None = None,
               think: bool | None = None, want_json: bool = False) -> tuple[str, Endpoint]:
    prompt = Prompt.of(user)
    guarded = _guardrails.guard_prompt(prompt, removed=ADDED_TEXT)
    user = fit_to_budget(guarded.prompt, system=system, force_heavy=force_heavy, model_local=model_local,
                         model_fallback=model_fallback, think=think)
    if guarded.prompt is not prompt:
        prompt.not_shown, prompt.sent_chars, prompt.over = (
            guarded.prompt.not_shown, guarded.prompt.sent_chars, guarded.prompt.over)
    _PROMPT_FIT.set(prompt.not_shown)
    _PROMPT_GUARD.set(_guard_said(prompt.label, guarded))
    local_model    = model_local    or CFG.primary_model
    fallback_model = model_fallback or CFG.fallback_model
    _t0 = time.monotonic()

    not_asked: list = []

    def _cap(timeout_s: float, lane: str, model: str) -> float | None:
        if wall_budget_s is None:
            return timeout_s
        left = wall_budget_s - (time.monotonic() - _t0)
        floor, why = _useful_floor(lane, model,
                                   _cost_class(system, user, think, want_json))
        if left < floor:
            log.info("[router] %.0fs of wall budget left is under the %.0fs a %s call needs (%s) — "
                     "not attempting it", left, floor, lane, why)
            not_asked.append(f"{lane} not asked: {left:.0f}s of wall budget left, a call needs {floor:.0f}s")
            return None
        return min(timeout_s, left)

    refused: list = []

    def _ask(breaker: CircuitBreaker, url: str, model: str, timeout_s: float) -> str | None:
        """One leg. A prompt its lane refused as over the window goes to no lane whose window is not larger: that lane
        would load a model to refuse or cut the same prompt."""
        window = model_num_ctx(_resolve_model(url, model))
        if refused and window <= max(refused):
            raise RouterUnavailable(f"the prompt is over the {max(refused)}-token window it was refused by, and "
                                    f"{breaker.name} holds {window}: not sent")
        try:
            return _try_endpoint(breaker, url, model, system, user, _cap(timeout_s, breaker.name, model),
                                 think=think, want_json=want_json)
        except ContextWindowExceeded:
            refused.append(window)
            return None

    use_local, reason = _preflight_local(local_model)
    local_has_oom_signal = "oom_risk" in reason
    local_cpu_only = reason.startswith("cpu_only")
    log.info("[router] preflight use_local=%s reason=%s", use_local, reason)
    if local_has_oom_signal and CFG.fallback_url == CFG.local_url:
        raise RouterUnavailable(f"the only lane is at OOM risk ({reason}) — both legs point at "
                                f"{CFG.local_url}")

    est = _system_tokens(system, _resolve_model(CFG.local_url, local_model)) + _est_tokens(user)
    prefer_fallback = force_heavy or est > CFG.force_fallback_tokens

    if prefer_fallback:
        if CFG.heavy_prefers_local and not local_has_oom_signal and not local_cpu_only:
            log.info("[router] heavy task → local first (force=%s est=%s local=%s)",
                     force_heavy, est, reason)
            text = _ask(_LOCAL_BREAKER, CFG.local_url, local_model, CFG.primary_timeout_s + 30)
            if text is not None:
                return text, "local"
            fb_ok, fb_reason = _preflight_fallback()
            if fb_ok:
                text = _ask(_FALLBACK_BREAKER, CFG.fallback_url, fallback_model, CFG.fallback_timeout_s)
                if text is not None:
                    log.warning("[router] heavy task served by fallback (local lane failed)")
                    return text, "fallback"
            raise RouterUnavailable(
                f"both endpoints exhausted on heavy task (local first): "
                f"local={_LOCAL_BREAKER.state} fallback={_FALLBACK_BREAKER.state} "
                f"(fallback: {fb_reason if not fb_ok else _FALLBACK_BREAKER.last_error})")

        fb_ok, fb_reason = _preflight_fallback()
        log.info("[router] heavy task → fallback first (force=%s est=%s preflight=%s/%s)",
                 force_heavy, est, fb_ok, fb_reason)
        text = None
        if fb_ok:
            text = _ask(_FALLBACK_BREAKER, CFG.fallback_url, fallback_model, CFG.fallback_timeout_s)
        if text is not None:
            return text, "fallback"
        if local_has_oom_signal or local_cpu_only:
            raise RouterUnavailable(
                f"heavy task: fallback breaker exhausted and the local lane cannot serve it ({reason})")
        text = _ask(_LOCAL_BREAKER, CFG.local_url, local_model, CFG.primary_timeout_s + 30)
        if text is not None:
            log.warning("[router] heavy task served by local (fallback open, local VRAM safe)")
            return text, "local"
        raise RouterUnavailable(
            f"both endpoints exhausted on heavy task: "
            f"local={_LOCAL_BREAKER.state} fallback={_FALLBACK_BREAKER.state} "
            f"(fallback: {fb_reason if not fb_ok else _FALLBACK_BREAKER.last_error})")

    if use_local:
        timeout = CFG.primary_timeout_s + (30.0 if "cold_ok" in reason else 0.0)
        text = _ask(_LOCAL_BREAKER, CFG.local_url, local_model, timeout)
        if text is not None:
            return text, "local"

    fb_ok, fb_reason = _preflight_fallback()
    if fb_ok:
        text = _ask(_FALLBACK_BREAKER, CFG.fallback_url, fallback_model, CFG.fallback_timeout_s)
        if text is not None:
            return text, "fallback"
    else:
        log.info("[router] fallback unreachable: %s", fb_reason)

    raise RouterUnavailable(
        f"both breakers exhausted: local={_LOCAL_BREAKER.state} fallback={_FALLBACK_BREAKER.state} "
        f"(local: {_LOCAL_BREAKER.last_error if use_local else reason}; "
        f"fallback: {fb_reason if not fb_ok else _FALLBACK_BREAKER.last_error})"
        + "".join(f"; {n}" for n in not_asked))
