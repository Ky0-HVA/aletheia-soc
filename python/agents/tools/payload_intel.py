"""What an obfuscated command actually did, as one call: decode → judge its indicators → find it
elsewhere on the estate.

The three questions an analyst asks about an encoded payload, in order:

  1. what does it run?            → `deobfuscate` (deterministic, no LLM — see that module)
  2. is anything in it known-bad? → the TI carve-out (ti-enrich-mcp `enrich_ioc`: VT + OTX +
                                    Shodan + offline lists). There is no file to submit — a log
                                    line is all this platform ever gets — so the hash and the URL
                                    *inside the command* are the sample.
  3. is it only here?             → the lake. One host running a loader is an incident; the same URL
                                    on forty hosts is a campaign, and that difference decides the
                                    severity long before anyone reads the payload.

Answering (2) and (3) separately in an agent's reasoning loop costs an LLM round-trip per indicator
and gets skipped under iteration pressure — the live run showed VERA spending its one query grepping
the base64 blob itself. So the three are one tool, bounded and non-raising: a slow VT lookup or a
missing MCP server degrades the answer, it never fails the investigation.
"""
from __future__ import annotations

import logging
import os

from _common.whole import capped
from agents.tools.deobfuscate import deobfuscate, spread_sql

log = logging.getLogger("aletheia.payload_intel")

MAX_TI      = int(os.getenv("PAYLOAD_MAX_TI_LOOKUPS", "6"))
MAX_SPREAD  = int(os.getenv("PAYLOAD_MAX_SPREAD_QUERIES", "3"))
SPREAD_ROWS = int(os.getenv("PAYLOAD_SPREAD_ROWS", "20"))


def _ti(ioc: str, kind: str) -> dict:
    """One indicator through ti-enrich-mcp, the TI carve-out, typed by the column the decode put it in.
    `{}` on any failure — offline is the normal case. The client never raises: a failure arrives as
    its `{"error": …}` answer."""
    from agents import mcp_client
    v = mcp_client.call("ti-enrich", "enrich_ioc", {"ioc": ioc, "ioc_type": kind})
    if not isinstance(v, dict) or v.get("error"):
        log.info("[payload] ti lookup failed for %s (non-fatal): %s", ioc, v)
        return {}
    return v


_TI_ORDER = (("obs_hash", "hash"), ("obs_url", "url"), ("obs_hostname", "hostname"), ("obs_ip", "ip"))


def _ordered_iocs(iocs: dict) -> list[tuple[str, str]]:
    """`[(kind, value)]` worth an egress call; a hash goes as its digest, `md5:` and the like off."""
    return [(kind, str(v).rpartition(":")[2] if kind == "hash" else str(v))
            for col, kind in _TI_ORDER for v in iocs.get(col) or []]


def analyse_command(cmd_line: str, tenant_id: str = "", *, spread: bool = True) -> dict:
    """Decode a command, judge what it references, and locate it across the estate.

    Returns a structure plus a `markdown` block ready to be a case note. `undecodable` is passed
    through from the decoder untouched: a caller must never be able to mistake "could not decode"
    for "decoded to nothing suspicious".
    """
    d = deobfuscate(cmd_line)
    iocs = d.get("iocs") or {}
    ti: list[dict] = []
    for kind, val in _ordered_iocs(iocs)[:MAX_TI]:
        v = _ti(val, kind)
        if v.get("verdict"):
            ti.append({"ioc": val, "kind": kind, "verdict": v.get("verdict"),
                       "score": v.get("score"), "sources": v.get("sources") or {},
                       "judged_by_host": v.get("judged_by_host") or ""})
    hits: list[dict] = []
    unlooked: list[dict] = []
    if spread:
        for kind, val in _ordered_iocs(iocs)[:MAX_SPREAD]:
            rows, err = _spread(val, kind, tenant_id)
            if err:
                unlooked.append({"ioc": val, "kind": kind, "error": err})
            elif rows:
                kept, more = capped(rows, SPREAD_ROWS)
                hits.append({"ioc": val, "kind": kind, "rows": kept, "rows_not_kept": more})
    out = {
        "plaintext": d.get("plaintext", ""),
        "layers": d.get("layers", []),
        "undecodable": bool(d.get("undecodable")),
        "reason": d.get("reason", ""),
        "iocs": iocs,
        "ti": ti,
        "spread": hits,
        "spread_unavailable": unlooked,
        "verdict_hint": _hint(d, ti, hits, unlooked),
    }
    out["markdown"] = to_markdown(out)
    return out


def _spread(ioc: str, kind: str, tenant_id: str) -> tuple[list[dict], str]:
    """`(rows, error)`, each row a dict keyed by the lake's column names.

    C58: this returned a bare `[]` on any failure, and its caller keeps only rows-bearing results —
    so a lake that was DOWN and an indicator that genuinely appears on no other host produced the
    identical `spread: []`, which `_hint` and the analyst-facing markdown both read as "this payload
    has not spread". The error has to travel with the rows.

    Note the contrast with `_ti` above, which returns `{}` on the same shape and is CORRECT to:
    threat-intel enrichment is deployed as optional, so its absence implies nothing. An empty
    `spread` implies a negative FINDING. Identical code, opposite consequence."""
    try:
        from agents.tools.query_clickhouse import query_clickhouse
        res = query_clickhouse.invoke({"sql": spread_sql(ioc, kind), "tenant_id": tenant_id})
    except Exception as e:                                   # noqa: BLE001 — the lake may be down
        log.warning("[payload] spread query FAILED for %s — 'no spread' is NOT the answer: %r", ioc, e)
        return [], repr(e)
    if isinstance(res, dict) and res.get("error"):
        log.warning("[payload] spread query refused for %s: %s", ioc, res["error"])
        return [], str(res["error"])
    if not isinstance(res, dict):
        return [], f"the lake answered with a {type(res).__name__}, not a result"
    rows, cols = res.get("rows") or [], [str(c) for c in res.get("columns") or []]
    if any(not isinstance(r, (list, tuple)) or len(r) != len(cols) for r in rows):
        return [], f"the lake's rows do not line up with its {len(cols)} column name(s)"
    return [{c: (v if isinstance(v, (int, float, type(None))) else str(v)) for c, v in zip(cols, r)}
            for r in rows], ""


def _hint(d: dict, ti: list[dict], hits: list[dict], unlooked: list[dict] | None = None) -> str:
    """A one-line reading of the three answers — never a verdict, which stays the analyst's.

    Deliberately conservative in one direction: an undecodable blob is called out as unanalysed
    rather than left to read as quiet, because that is the case a rushed reviewer closes."""
    if d.get("undecodable"):
        return "encoded payload could NOT be decoded — treat as unanalysed, not benign"
    worst = max((t.get("score") or 0 for t in ti), default=0)
    spread_hosts = len({r.get("hostname") for h in hits for r in h["rows"] if r.get("hostname")})
    bits = []
    if d.get("layers"):
        bits.append(f"decoded through {len(d['layers'])} layer(s): {', '.join(d['layers'])}")
    if worst >= 70:
        bits.append("references a KNOWN-MALICIOUS indicator")
    elif worst >= 30:
        bits.append("references a suspicious indicator")
    elif ti:
        bits.append("indicators carry no reputation (unknown ≠ clean)")
    if spread_hosts > 1:
        bits.append(f"the same indicator appears on {spread_hosts} hosts — treat as campaign scope")
    if unlooked:
        bits.append(f"spread across the estate is UNKNOWN for {len(unlooked)} indicator(s) — the "
                    f"lake could not be queried, which is not the same as no spread")
    return "; ".join(bits) or "plaintext command, no external indicator"


def to_markdown(a: dict) -> str:
    """The case note. An analyst opening the case should see the real command without decoding
    anything by hand, and should be told plainly when there is no real command to show."""
    L = ["## Decoded command", ""]
    if a.get("undecodable"):
        L += [f"⚠️ **Undecodable** — {a.get('reason') or 'no layer applied'}.", "",
              "The blob is carried verbatim below; nothing here is a decoded plaintext.", ""]
    elif a.get("layers"):
        L.append(f"Peeled **{len(a['layers'])}** layer(s): `{' → '.join(a['layers'])}`")
        L.append("")
    L += ["```", a.get("plaintext") or "", "```", ""]
    iocs = a.get("iocs") or {}
    named = [(k, v) for k, v in iocs.items() if v]
    if named:
        L.append("### Indicators extracted from the plaintext")
        for k, vals in named:
            L.append(f"- **{k}**: " + ", ".join(f"`{v}`" for v in vals[:10])
                     + (f" and {len(vals) - 10} more" if len(vals) > 10 else ""))
        L.append("")
    if a.get("ti"):
        L += ["### Threat-intel verdicts", "",
              "| indicator | kind | verdict | score | note |", "|---|---|---|---|---|"]
        for t in a["ti"]:
            note = (f"judged by host `{t['judged_by_host']}`" if t.get("judged_by_host")
                    else "unknown ≠ clean" if t.get("verdict") == "unknown" else "")
            L.append(f"| `{t['ioc']}` | {t['kind']} | **{t['verdict']}** | {t.get('score')} | {note} |")
        L.append("")
    if a.get("spread"):
        L += ["### Same indicator elsewhere on the estate", ""]
        for h in a["spread"]:
            L.append(f"- `{h['ioc']}` ({h['kind']}):")
            for r in h["rows"][:10]:
                L.append(f"    - `{r.get('hostname', '?')}` / `{r.get('user_name', '?')}` — "
                         f"{r.get('hits', '?')} event(s), {r.get('first_seen', '?')} → "
                         f"{r.get('last_seen', '?')}")
            more = len(h["rows"]) - 10 + int(h.get("rows_not_kept") or 0)
            if more > 0:
                L.append(f"    - …{more} more host/account pair(s) in the lake, not listed here")
        L.append("")
    if a.get("verdict_hint"):
        L.append(f"_{a['verdict_hint']}_")
    return "\n".join(L)
