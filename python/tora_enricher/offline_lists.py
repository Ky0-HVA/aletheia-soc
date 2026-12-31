"""Offline threat-list enrichment — the first enrichment that works air-gapped.

TORA's existing providers (VirusTotal, OTX, Shodan) are online APIs. In the air-gapped
deployment this platform is built for they return nothing, so enrichment is effectively
dead there. These lists are flat files: they answer from a ConfigMap, with no egress.

Curated from https://github.com/mthcht/awesome-lists (MIT, © 2024 @mthcht thunting.io —
the licence notice ships in the ConfigMap alongside the data).

WHAT IS LOADED, AND WHY ONLY THIS MUCH. A list whose field the platform does not carry
is a lookup that can never match, which reads exactly like a clean environment. Each
list below was checked against the live mapping before being included:

    ip        VPN / PROXY exit nodes      → src_ip, dst_ip          (present)
    process   RMM tools                   → process_name, cmd_line  (present)
    hostname  suspicious hostnames        → hostname                (present)
    domain    sinkholed + dynamic DNS     → query                   (present, DNS events)

Deliberately NOT loaded until the pipeline carries the field: named pipes, Windows
services, scheduled tasks, mutexes, USB ids, MAC addresses, user agents, ports, browser
extensions, TLS/JA3 certificate lists (no ja3/sni/fingerprint field exists at all), and
driver hashes (recoverable only by regex from `raw`, which is too weak to score on).

Refresh is the same manual, monthly path as `offline-ioc-list` — an air-gapped platform
does not grow a cron job that reaches GitHub:

    kubectl -n aletheia create cm aletheia-threat-lists \\
      --from-file=vpn_proxy_ips.txt --from-file=rmm_processes.txt \\
      --from-file=suspicious_hostnames.txt --from-file=sinkholed_domains.txt \\
      --from-file=dyndns_domains.txt --dry-run=client -o yaml | kubectl apply -f -
"""
from __future__ import annotations

import logging
import gzip
import json
import os
import re
import threading
import time
from pathlib import Path

log = logging.getLogger("aletheia.ti.offline")

LISTS_DIR = os.getenv("THREAT_LISTS_DIR", "/etc/aletheia/threat-lists")
RELOAD_S = int(os.getenv("THREAT_LISTS_RELOAD_S", "600"))
BUNDLED_DIR = str(Path(__file__).parent / "data" / "lists")

_SPEC = {
    "vpn_proxy_ips.txt": ("ip",
                          "commercial VPN / open-proxy exit node — the source is anonymised, "
                          "so geo and ASN reasoning about this address is unreliable"),
    "rmm_processes.txt": ("process",
                          "remote monitoring & management tool — legitimate software, and a "
                          "primary initial-access and persistence vector when unexpected on a host"),
    "suspicious_hostnames.txt": ("hostname",
                                 "hostname matches a pattern seen in tooling defaults / known "
                                 "intrusion sets"),
    "sinkholed_domains.txt": ("domain",
                              "SINKHOLED malware domain — a lookup means this host tried to reach "
                              "infrastructure that has been seized; near-zero false positive"),
    "suspicious_tlds.txt": ("tld",
                           "top-level domain disproportionately abused for phishing/malware — "
                           "context only: legitimate traffic reaches these TLDs too, so this is "
                           "worth something only next to another signal"),
    "lolc2_domains.txt": ("domain",
                          "legitimate service abused as a C2 channel (lolc2) — a bare hit is "
                          "ordinary cloud traffic; it matters only alongside beaconing, an "
                          "unexpected process, or an off-hours pattern. NEVER a verdict alone"),
    "dyndns_domains.txt": ("domain",
                           "dynamic-DNS provider domain — common C2 channel; benign uses exist, "
                           "so treat as context, not a verdict"),
}

_LOCK = threading.Lock()
_DATA: dict[str, dict[str, str]] = {}
_LOADED_AT = 0.0


def _norm(kind: str, v: str) -> str:
    v = v.strip().lower()
    if kind == "process":
        v = v.replace("\\", "/").rsplit("/", 1)[-1]
    elif kind in ("domain", "tld"):
        v = v.rstrip(".").lstrip("*.")
    return v


def _resolve(fname: str) -> str | None:
    """ConfigMap copy first, then the image bundle (plain or .gz). A ConfigMap key that exists but
    holds only comments counts as ABSENT — the deploy shipped an empty list for months and the
    enricher reported a clean answer for a check it never ran."""
    cm = os.path.join(LISTS_DIR, fname)
    try:
        if os.path.isfile(cm):
            with open(cm, encoding="utf-8", errors="replace") as fh:
                if any(l.strip() and not l.startswith("#") for l in fh):
                    return cm
    except OSError:
        pass
    for cand in (os.path.join(BUNDLED_DIR, fname), os.path.join(BUNDLED_DIR, fname + ".gz")):
        if os.path.isfile(cand):
            return cand
    return None


def _load() -> None:
    global _DATA, _LOADED_AT
    data: dict[str, dict[str, str]] = {}
    total = 0
    for fname, (kind, _why) in _SPEC.items():
        path = _resolve(fname)
        if not path:
            continue
        try:
            opener = (lambda p: gzip.open(p, "rt", encoding="utf-8", errors="replace")) \
                if path.endswith(".gz") else \
                (lambda p: open(p, encoding="utf-8", errors="replace"))
            with opener(path) as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    val = _norm(kind, line.split(",", 1)[0])
                    if val:
                        data.setdefault(kind, {})[val] = fname
                        total += 1
        except OSError as e:
            log.info("[ti-offline] %s unreadable (%r) — skipped", fname, e)
    with _LOCK:
        _DATA = data
        _LOADED_AT = time.monotonic()
    log.info("[ti-offline] loaded %d indicator(s) across %d kind(s) from %s",
             total, len(data), LISTS_DIR)


def _fresh() -> dict[str, dict[str, str]]:
    if not _DATA or (time.monotonic() - _LOADED_AT) > RELOAD_S:
        _load()
    return _DATA


def lookup(kind: str, value) -> dict | None:
    """A hit, with the reason it is a hit — or None. Never raises: enrichment that can
    throw would take the whole triage call with it."""
    try:
        if not value:
            return None
        k = str(kind).strip().lower()
        v = _norm(k, str(value))
        if not v:
            return None
        table = _fresh().get(k, {})
        src = table.get(v)
        matched = v
        if not src and k == "domain":
            labels = v.split(".")
            for i in range(1, len(labels) - 1):
                parent = ".".join(labels[i:])
                if parent in table:
                    src, matched = table[parent], parent
                    break
        if not src:
            return None
        return {"list": src, "kind": k, "value": v, "matched": matched,
                "reason": _SPEC[src][1], "source": "offline"}
    except Exception as e:                    # noqa: BLE001
        log.info("[ti-offline] lookup failed (%r)", e)
        return None


def enrich_alert(alert: dict) -> list[dict]:
    """Every offline hit for the entities this alert actually carries.

    Checks only fields the gateway emits — a lookup against a field the platform does not
    populate returns nothing forever and looks identical to a clean result.
    """
    hits: list[dict] = []
    if not isinstance(alert, dict):
        return hits
    for field, kind in (("src_ip", "ip"), ("dst_ip", "ip"),
                        ("hostname", "hostname"), ("process_name", "process")):
        h = lookup(kind, alert.get(field))
        if h:
            hits.append({**h, "field": field})
    for dom in _domains_in(alert)[:_MAX_DOMAINS]:
        for kind in ("domain", "tld"):
            h = lookup(kind, _tld(dom) if kind == "tld" else dom)
            if h:
                hits.append({**h, "field": "domain", "observed": dom})
    cmd = str(alert.get("cmd_line") or "")
    if cmd:
        for tok in cmd.replace('"', " ").split():
            h = lookup("process", tok)
            if h:
                hits.append({**h, "field": "cmd_line"})
                break
    return hits


_MAX_DOMAINS = 12
_DOMAIN_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)
_URL_HOST_RE = re.compile(r"^[a-z][a-z0-9+.-]*://([^/?#\s:]+)", re.I)


def _tld(domain: str) -> str:
    return domain.rsplit(".", 1)[-1] if "." in domain else ""


def _domains_in(alert: dict) -> list[str]:
    out: list[str] = []

    def add(v) -> None:
        if isinstance(v, str) and v and len(out) < _MAX_DOMAINS * 4:
            out.append(v.strip().lower().rstrip("."))

    for f in ("url", "uri", "request_url", "referrer", "dns_query", "query_name"):
        v = alert.get(f)
        if isinstance(v, str):
            m = _URL_HOST_RE.match(v.strip())
            add(m.group(1) if m else v)
    raw = alert.get("raw")
    if isinstance(raw, str) and raw:
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            pass
    if isinstance(raw, dict):
        for path in (("dns", "rrname"), ("dns", "query", "rrname"), ("http", "hostname")):
            cur = raw
            for k in path:
                cur = cur.get(k) if isinstance(cur, dict) else None
            add(cur)
    for f in ("rule_description", "cmd_line"):
        v = alert.get(f)
        if isinstance(v, str) and v:
            out.extend(m.group(1).lower() for m in _DOMAIN_RE.finditer(v[:2000]))
    seen: set[str] = set()
    return [d for d in out if d and not (d in seen or seen.add(d))]


def status() -> dict:
    d = _fresh()
    return {"dir": LISTS_DIR, "kinds": {k: len(v) for k, v in d.items()},
            "total": sum(len(v) for v in d.values())}
