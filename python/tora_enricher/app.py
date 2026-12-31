"""tora_enricher main — online TI lookups → aggregated ThreatScore, Redis-cached."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import logging
import datetime as dt
import os
import time
from urllib.parse import quote, urlparse

import httpx
from fastapi import FastAPI

from _common import secret_env
from tora_enricher import offline_lists, tool_keywords

from _common import cache
from _common.metrics import counter, histogram

log = logging.getLogger("aletheia.tora_enricher")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logging.getLogger("httpx").setLevel(logging.WARNING)

def _key(env: str, provider: str) -> str:
    """The provider key, or "" — a placeholder copied from the template counts as unset. Missing is
    logged once at startup: an unset key turns every lookup into `unknown`, which reads as "nobody
    knows this indicator" rather than "nobody was asked"."""
    v = secret_env.declared(env).strip()
    if not v:
        log.warning("[ti] %s is not set — %s lookups are OFF on this pod", env, provider)
    return v


VT_KEY     = _key("VT_API_KEY", "VirusTotal")
OTX_KEY    = _key("OTX_API_KEY", "AlienVault OTX")
SHODAN_KEY = _key("SHODAN_API_KEY", "Shodan")
_PROVIDER_FP = hashlib.sha256("\0".join((VT_KEY, OTX_KEY, SHODAN_KEY)).encode()).hexdigest()[:12]
_TI_SCHEMA = 3
TI_TTL_S   = int(os.getenv("TI_CACHE_TTL_S", "21600"))
TIMEOUT    = httpx.Timeout(connect=3, read=8, write=5, pool=2)

_LOOKUPS = counter("tora_enricher_lookups_total", "TI lookups", ["provider", "result"])
_LATENCY = histogram("tora_enricher_latency_seconds", "TI lookup latency", ["provider"])


IOC_TYPES = ("ip", "hostname", "url", "hash")


def _url_host(url: str) -> str:
    """The host of a URL, or "" — a URL nobody has submitted is still worth judging by its host."""
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _address(host: str):
    """`host` as an address, or None: a URL's host that parses as one is an IP, as at the gateway."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _non_global(ioc: str, kind: str) -> str:
    """Why no internet provider can know this indicator, or "": a private, reserved or documentation
    address, or a special-use name (RFC 2606 / 6761 / 6762)."""
    host = _url_host(ioc) if kind == "url" else ioc
    if kind == "hash" or not host:
        return ""
    addr = _address(host)
    if addr is not None:
        return "" if addr.is_global else "a non-global address"
    h = "." + host.lower().rstrip(".")
    special = (".example", ".test", ".invalid", ".localhost", ".local", ".internal", ".home.arpa",
               ".example.com", ".example.net", ".example.org")
    return "a special-use name" if h.endswith(special) else ""


def _vt_url_id(url: str) -> str:
    """VT v3 addresses a URL by unpadded base64url of the URL itself."""
    return base64.urlsafe_b64encode(url.encode("utf-8", "ignore")).decode().rstrip("=")


def _vt(ioc: str, kind: str) -> dict:
    if not VT_KEY:
        return {}
    path = {"ip": f"ip_addresses/{ioc}", "hostname": f"domains/{ioc}",
            "hash": f"files/{ioc}", "url": f"urls/{_vt_url_id(ioc)}"}.get(kind)
    if not path:
        return {}
    if _held("vt"):
        return {"failed": _held("vt")}
    t0 = time.monotonic()
    try:
        r = httpx.get(f"https://www.virustotal.com/api/v3/{path}",
                      headers={"x-apikey": VT_KEY}, timeout=TIMEOUT)
        _LATENCY.labels("vt").observe(time.monotonic() - t0)
        if r.status_code == 404:
            _LOOKUPS.labels("vt", "miss").inc()
            return {"malicious": 0, "total": 0, "found": False}
        if r.status_code >= 400:
            _LOOKUPS.labels("vt", "error").inc()
            return {"failed": _http_error("vt", r)}
        attrs = r.json().get("data", {}).get("attributes", {}) or {}
        stats = attrs.get("last_analysis_stats", {}) or {}
        mal = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 0
        ptc = attrs.get("popular_threat_classification") or {}
        _LOOKUPS.labels("vt", "hit").inc()
        _note("vt", True)
        return {"malicious": mal, "total": total, "found": True,
                "threat_label": str(ptc.get("suggested_threat_label") or ""),
                "threat_names": [str(n["value"]) for n in ptc.get("popular_threat_name") or []
                                 if isinstance(n, dict) and n.get("value")][:5],
                "context": [str(c.get("title"))[:120] for c in attrs.get("crowdsourced_context") or []
                            if isinstance(c, dict) and c.get("title")][:3]}
    except httpx.HTTPError as e:
        log.warning("[ti] vt PROVIDER ERROR (verdict degrades to unknown): %r", e)
        _LOOKUPS.labels("vt", "error").inc()
        _note("vt", False, "http error")
        return {"failed": "transient"}


def _otx(ioc: str, kind: str) -> dict:
    if not OTX_KEY:
        return {}
    seg = {"ip": "IPv6" if ":" in ioc else "IPv4", "hostname": "domain", "hash": "file", "url": "url"}.get(kind)
    if not seg:
        return {}
    if _held("otx"):
        return {"failed": _held("otx")}
    ioc = quote(ioc, safe="") if kind == "url" else ioc
    t0 = time.monotonic()
    try:
        r = httpx.get(
            f"https://otx.alienvault.com/api/v1/indicators/{seg}/{ioc}/general",
            headers={"X-OTX-API-KEY": OTX_KEY}, timeout=TIMEOUT)
        _LATENCY.labels("otx").observe(time.monotonic() - t0)
        if r.status_code == 404:
            _LOOKUPS.labels("otx", "miss").inc()
            _note("otx", True)
            return {"pulses": 0, "found": False}
        if r.status_code >= 400:
            _LOOKUPS.labels("otx", "error").inc()
            return {"failed": _http_error("otx", r)}
        info = r.json().get("pulse_info") or {}
        rows = [p for p in info.get("pulses") or [] if isinstance(p, dict)]
        related = [side for side in (info.get("related") or {}).values() if isinstance(side, dict)]
        actors = {str(p["adversary"]).strip() for p in rows if p.get("adversary")}
        actors |= {str(a).strip() for side in related for a in side.get("adversary") or [] if a}
        malware = {str(m.get("display_name") if isinstance(m, dict) else m).strip()
                   for p in rows for m in p.get("malware_families") or [] if m}
        malware |= {str(m).strip() for side in related for m in side.get("malware_families") or [] if m}
        _LOOKUPS.labels("otx", "hit").inc()
        _note("otx", True)
        return {"pulses": int(info.get("count") or 0), "actors": sorted(actors - {""})[:10],
                "malware": sorted(malware - {"", "None"})[:10],
                "pulse_names": [str(p["name"])[:120] for p in rows[:5] if p.get("name")]}
    except httpx.HTTPError as e:
        log.warning("[ti] otx PROVIDER ERROR (verdict degrades to unknown): %r", e)
        _LOOKUPS.labels("otx", "error").inc()
        _note("otx", False, "http error")
        return {"failed": "transient"}


def _shodan(ioc: str, kind: str) -> dict:
    if not SHODAN_KEY or kind != "ip":
        return {}
    if _held("shodan"):
        return {"failed": _held("shodan")}
    t0 = time.monotonic()
    try:
        r = httpx.get(f"https://api.shodan.io/shodan/host/{ioc}",
                      params={"key": SHODAN_KEY}, timeout=TIMEOUT)
        _LATENCY.labels("shodan").observe(time.monotonic() - t0)
        if r.status_code == 404:
            _LOOKUPS.labels("shodan", "miss").inc()
            _note("shodan", True)
            return {"ports": [], "tags": [], "found": False}
        if r.status_code >= 400:
            _LOOKUPS.labels("shodan", "error").inc()
            return {"failed": _http_error("shodan", r)}
        j = r.json()
        _LOOKUPS.labels("shodan", "hit").inc()
        _note("shodan", True)
        return {"ports": j.get("ports", []), "tags": j.get("tags", [])}
    except httpx.HTTPError as e:
        log.warning("[ti] shodan PROVIDER ERROR (verdict degrades to unknown): %r", e)
        _LOOKUPS.labels("shodan", "error").inc()
        _note("shodan", False, "http error")
        return {"failed": "transient"}


def _score(vt: dict, otx: dict, shodan: dict) -> tuple[int, str]:
    """Aggregate provider signals into a 0..100 ThreatScore + a verdict."""
    score = 0.0
    if vt.get("total"):
        score = max(score, 100.0 * vt["malicious"] / vt["total"])
    if otx.get("pulses"):
        score = max(score, min(100.0, 20.0 * otx["pulses"]))
    if any(t in ("malware", "botnet", "compromised") for t in shodan.get("tags", [])):
        score = max(score, 80.0)
    s = int(round(score))
    assessed = bool(vt.get("found") or otx.get("pulses"))
    verdict = ("malicious" if s >= 70 else
               "suspicious" if s >= 30 else
               "suspicious" if (assessed and s > 0) else
               "clean" if assessed else "unknown")
    return s, verdict


def _attribution(vt: dict, otx: dict) -> dict:
    """Who a provider SAYS is behind the indicator, with the provider named. Third-party reporting —
    an OTX pulse's `adversary` is whatever its author typed — never the platform's own finding."""
    actors = list(otx.get("actors") or [])
    malware = sorted(set(otx.get("malware") or []) | set(vt.get("threat_names") or []))
    if not (actors or malware):
        return {}
    return {"actors": actors, "malware": malware,
            "said_by": {"otx_pulses": otx.get("pulse_names") or [],
                        "vt_label": vt.get("threat_label") or "", "vt_context": vt.get("context") or []}}


app = FastAPI(title="tora-enricher")



_PROVIDER_STATE: dict[str, dict] = {}


def _note(provider: str, ok: bool, detail: str = "") -> None:
    st = _PROVIDER_STATE.setdefault(provider, {"ok": 0, "errors": 0, "last_error": None,
                                               "last_error_at": None})
    if ok:
        st["ok"] += 1
    else:
        st["errors"] += 1
        st["last_error"] = str(detail)[:200]
        st["last_error_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


_HOLD_S = {"refused": TI_TTL_S, "transient": 60}


def _held(provider: str) -> str:
    """'refused' / 'transient' while an earlier refusal's marker stands, else "". Shared through Redis,
    so both TI processes spending one key see it."""
    got = cache.get_json(cache.cache_key("ti-hold", provider, _PROVIDER_FP))
    return got if isinstance(got, str) and got in _HOLD_S else ""


def _http_error(provider: str, r: httpx.Response) -> str:
    """Log the refusal with the provider's own reason and name its kind: `refused` (401/403 — this key
    will be refused again), `transient` (429 or 5xx — worth asking again later) or `invalid` (any other
    4xx, for this indicator)."""
    status = r.status_code
    kind = ("refused" if status in (401, 403) else
            "transient" if status == 429 or status >= 500 else "invalid")
    why = {"refused": "key rejected or not entitled to this endpoint",
           "transient": "free-tier quota exhausted" if status == 429 else "provider error",
           "invalid": "provider refused this indicator"}[kind]
    said = " ".join(r.text.split())
    for key in (VT_KEY, OTX_KEY, SHODAN_KEY):
        if key:
            said = said.replace(key, "<key>")
    said = said[:200]
    log.warning("[ti] %s HTTP %s — %s; the verdict degrades to unknown. It said: %s",
                provider, status, why, said or "(empty body)")
    _note(provider, False, f"HTTP {status} ({why})" + (f": {said}" if said else ""))
    if kind == "refused" or status == 429:
        cache.set_json(cache.cache_key("ti-hold", provider, _PROVIDER_FP), kind, ttl_s=_HOLD_S[kind])
    return kind


def provider_health() -> dict:
    """Per-provider state for `/health`, carrying the verdict a reader needs rather than raw counts.

    DEGRADED is the value that matters: lookups are being attempted and every one is failing, so each
    indicator this enricher touched came back `unknown` for a reason that has nothing to do with the
    indicator. `no-key` and `idle` are not failures and are named apart so neither reads as one.
    """
    out = {}
    for name, key in (("vt", VT_KEY), ("otx", OTX_KEY), ("shodan", SHODAN_KEY)):
        st = _PROVIDER_STATE.get(name) or {}
        errs, oks = st.get("errors", 0), st.get("ok", 0)
        out[name] = {"configured": bool(key),
                     "status": ("no-key" if not key else
                                "idle" if not (errs or oks) else
                                "DEGRADED" if errs and not oks else
                                "degraded-partial" if errs else "ok"),
                     "lookups_ok": oks, "errors": errs,
                     "last_error": st.get("last_error"),
                     "last_error_at": st.get("last_error_at")}
    return out


@app.get("/health")
def health():
    providers = provider_health()
    return {"status": "ok", "role": "tora-enricher",
            "providers": providers,
            "degraded": [n for n, v in providers.items() if v["status"] == "DEGRADED"],
            "offline": offline_lists.status(),
            "tool_keywords": tool_keywords.status()}


def enrich_ioc(ioc: str, ioc_type: str = "") -> dict:
    """Aggregated online-TI ThreatScore for one IOC (Redis-cached). Shared by the HTTP
    route and the ti-enrich-mcp tool (P3). `ioc_type` is the type of the field that held the value —
    ip, hostname, url or hash (`algo:value` accepted) — and is required."""
    ioc = str(ioc or "").strip()
    if not ioc:
        return {"error": "no ioc"}
    kind = str(ioc_type or "").strip().lower()
    if kind not in IOC_TYPES:
        return {"error": f"ioc_type {ioc_type!r} is not one of {', '.join(IOC_TYPES)}: the caller types "
                         f"an indicator by the field that held it"}
    if kind == "hash":
        ioc = ioc.rpartition(":")[2]
    ck = cache.cache_key("ti", _PROVIDER_FP, kind, ioc)
    cached = cache.get_json(ck)
    if cached and cached.get("schema") == _TI_SCHEMA:
        cached["cached"] = True
        return cached

    skipped = _non_global(ioc, kind)
    vt, otx, shodan = ({}, {}, {}) if skipped else (_vt(ioc, kind), _otx(ioc, kind), _shodan(ioc, kind))
    score, verdict = _score(vt, otx, shodan)
    host_of = ""
    if kind == "url" and not skipped and verdict in ("clean", "unknown"):
        host_of = _url_host(ioc)
        if host_of:
            h = enrich_ioc(host_of, "ip" if _address(host_of) is not None else "hostname")
            if int(h.get("score") or 0) > score:
                score, verdict = int(h["score"]), h.get("verdict") or verdict
                src = h.get("sources") or {}
                vt, otx, shodan = src.get("vt") or {}, src.get("otx") or {}, src.get("shodan") or {}
    off = offline_lists.lookup({"hostname": "domain", "url": "domain"}.get(kind, kind),
                               host_of or ioc if kind == "url" else ioc)
    if off:
        floor = 90 if "sinkhole" in off["list"] else 40
        if floor > score:
            score, verdict = floor, ("malicious" if floor >= 70 else "suspicious")
    out = {"ioc": ioc, "ioc_type": kind, "score": score, "verdict": verdict,
           "sources": {"vt": vt, "otx": otx, "shodan": shodan, "offline": off or {}},
           "attribution": _attribution(vt, otx), "cached": False, "schema": _TI_SCHEMA,
           "not_asked": [] if skipped else [
               n for n, k, got in [("vt", VT_KEY, vt), ("otx", OTX_KEY, otx)]
               + ([("shodan", SHODAN_KEY, shodan)] if kind == "ip" else [])
               if not k or not got or got.get("failed")]}
    if skipped:
        out["skipped"] = f"{skipped} — no internet provider can know it; offline lists only"
    if host_of:
        out["judged_by_host"] = host_of
    if not any(g.get("failed") == "transient" for g in (vt, otx, shodan)):
        cache.set_json(ck, out, ttl_s=TI_TTL_S)
    log.info("[ti] %s (%s) → score=%d verdict=%s", ioc, kind, score, verdict)
    return out


@app.post("/enrich")
def enrich(payload: dict):
    return enrich_ioc(str(payload.get("ioc", "")), payload.get("ioc_type") or "")


@app.post("/enrich_alert")
def enrich_alert(payload: dict):
    """Offline hits for every entity on an alert, in one call — the alert path does not have
    one IOC, it has a src_ip AND a hostname AND a process."""
    alert = payload.get("alert") or payload
    return {"hits": offline_lists.enrich_alert(alert),
            "tools": tool_keywords.enrich_alert(alert)}


@app.post("/identify_tool")
def identify_tool(payload: dict):
    """Name the tool behind a command line, with its ATT&CK mapping — what TORA and VERA
    would otherwise spend an LLM call guessing at."""
    hits = tool_keywords.lookup_text(payload.get("text") or payload.get("cmd_line") or "",
                                     limit=int(payload.get("limit") or 0))
    return {"hits": hits, "markdown": tool_keywords.summary_md(hits)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
