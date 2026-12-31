"""Offensive / greyware tool identification from free text, with no egress.

Answers one question TORA and VERA ask on nearly every case: *what tool is this command
line running?* — and answers it with the tool name, its ATT&CK techniques and tactics, a
severity and a reference link, instead of spending an LLM call on a guess.

The corpus is vendored into the image by `scripts/vendor-tool-keywords.py`, merged from two
independently maintained lists; without it every lookup answers no match. `source` travels with
every hit:

    mit+thk   both lists carry this keyword — corroborated, the strongest signal here
    thk       the threat-hunting keyword list only
    mit       awesome-lists RMM detection patterns only

THIS IS TOOL-NAME MATCHING, NOT BEHAVIOUR. Measured against the corpus: an obfuscated
`powershell -nop -w hidden -c "IEX(New-Object Net.WebClient)..."` scores zero hits, and so
does `/tmp/.x/anydesk --start-service` (which `offline_lists.rmm_processes` does catch, by
basename). It layers under CEP/Sigma/UEBA and replaces none of them; a miss here says
nothing about the event.

MATCHING COST. The corpus is ~60k patterns and running every one costs ~450 ms, which is
why this is a per-case agent lookup and not a pipeline enricher. 92% of the patterns are
plain `*literal*` globs and match by substring; the remaining multi-wildcard globs each get
a literal fragment as a necessary-condition gate, so their regex only runs when that
fragment is present. Measured end to end: ~2 ms per lookup.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import re
import threading

log = logging.getLogger("aletheia.ti.toolkw")

ARTIFACT = os.getenv("TOOL_KEYWORDS_PATH",
                     os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "data", "tool_keywords.jsonl.gz"))
MAX_HITS = int(os.getenv("TOOL_KEYWORDS_MAX_HITS", "8"))
_MIN_GATE = 4

_LOCK = threading.Lock()
_LITERAL: dict[str, list[dict]] = {}
_RESIDUAL: list[tuple] = []
_LOADED = False
_STATS: dict = {}


def _is_literal_glob(kw: str) -> bool:
    """In glob syntax only `*` and `?` are metacharacters — `\\`, `.`, `[` are literal, and
    treating them as regex metacharacters misclassifies most of the corpus."""
    return (kw.startswith("*") and kw.endswith("*")
            and "*" not in kw[1:-1] and "?" not in kw[1:-1])


def _load() -> None:
    global _LOADED, _STATS, _LITERAL, _RESIDUAL
    literal: dict[str, list[dict]] = {}
    residual: list[tuple] = []
    pool: dict[tuple, dict] = {}
    n = bad = 0

    def _meta(r: dict) -> dict:
        key = (r.get("src"), r.get("type"), r.get("tool"), r.get("tech"),
               r.get("tact"), r.get("cat"), r.get("sev"), r.get("link"), r.get("desc"))
        m = pool.get(key)
        if m is None:
            m = pool[key] = {"src": key[0], "type": key[1], "tool": key[2], "tech": key[3],
                             "tact": key[4], "cat": key[5], "sev": key[6], "link": key[7],
                             "desc": key[8]}
        return m

    try:
        with gzip.open(ARTIFACT, "rt", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    bad += 1
                    continue
                kw = (r.get("k") or "").strip()
                core = kw.strip("*")
                if not core:
                    bad += 1
                    continue
                n += 1
                if _is_literal_glob(kw):
                    literal.setdefault(core.lower(), []).append(_meta(r))
                    continue
                try:
                    rx = re.compile(r.get("x") or "", re.I)
                except re.error:
                    bad += 1
                    continue
                frags = [f for f in re.split(r"[*?]", core) if len(f) >= _MIN_GATE]
                gate = max(frags, key=len).lower() if frags else None
                residual.append((rx, gate, kw, _meta(r)))
    except FileNotFoundError:
        log.info("[tool-kw] %s absent — tool identification disabled", ARTIFACT)
    except OSError as e:                                          # noqa: BLE001
        log.info("[tool-kw] %s unreadable (%r) — tool identification disabled", ARTIFACT, e)

    with _LOCK:
        _LITERAL = literal
        _RESIDUAL = residual
        _LOADED = True
        _STATS = {"patterns": n, "literal": len(literal), "residual": len(residual),
                  "unusable": bad, "artifact": ARTIFACT}
    if n:
        log.info("[tool-kw] loaded %d pattern(s) — %d literal, %d gated regex (%d unusable)",
                 n, len(literal), len(residual), bad)


def _ready() -> None:
    if not _LOADED:
        _load()


def _rank(h: dict) -> tuple:
    try:
        sev = int(h.get("sev") or 0)
    except (TypeError, ValueError):
        sev = 0
    return (0 if "+" in (h.get("source") or "") else 1, -sev, -len(h.get("keyword") or ""))


def lookup_text(text, limit: int = 0) -> list[dict]:
    """Every tool whose keyword appears in `text`, best first. Never raises — an enrichment
    that can throw takes the triage call down with it."""
    try:
        _ready()
        s = str(text or "")
        if not s:
            return []
        low = s.lower()
        seen: set[str] = set()
        hits: list[dict] = []

        def _add(meta: dict, keyword: str, matched: str) -> None:
            tool = meta.get("tool") or "?"
            key = f"{tool}\x00{matched}"
            if key in seen:
                return
            seen.add(key)
            hits.append({"tool": tool, "matched": matched, "keyword": keyword,
                         "source": meta.get("src"), "type": meta.get("type"),
                         "techniques": meta.get("tech"), "tactics": meta.get("tact"),
                         "category": meta.get("cat"), "severity": meta.get("sev"),
                         "link": meta.get("link"), "description": meta.get("desc")})

        for lit, metas in _LITERAL.items():
            if lit in low:
                for meta in metas:
                    _add(meta, f"*{lit}*", lit)
        for rx, gate, kw, meta in _RESIDUAL:
            if gate and gate not in low:
                continue
            m = rx.search(s)
            if m:
                _add(meta, kw, (m.group(0) or "")[:120])

        hits.sort(key=_rank)
        return hits[:(limit or MAX_HITS)]
    except Exception as e:                                        # noqa: BLE001
        log.info("[tool-kw] lookup failed (%r)", e)
        return []


def enrich_alert(alert: dict) -> list[dict]:
    """Tool hits for the free-text fields an alert actually carries."""
    if not isinstance(alert, dict):
        return []
    parts = [str(alert.get(f) or "") for f in
             ("cmd_line", "process_name", "process_path", "file_path", "query", "url", "message")]
    joined = "\n".join(p for p in parts if p)
    return lookup_text(joined)


def summary_md(hits: list[dict]) -> str:
    """Markdown for the IRIS note — the agents write findings there, not into logs."""
    if not hits:
        return ""
    out = ["| tool | ATT&CK | sev | source | matched |", "|---|---|---|---|---|"]
    for h in hits:
        tech = (h.get("techniques") or "").replace("|", "/")[:60] or "—"
        out.append(f"| {h.get('tool')} | {tech} | {h.get('severity') or '—'} "
                   f"| {h.get('source')} | `{(h.get('matched') or '')[:48]}` |")
    return "\n".join(out)


def status() -> dict:
    _ready()
    return dict(_STATS) or {"patterns": 0, "artifact": ARTIFACT}
