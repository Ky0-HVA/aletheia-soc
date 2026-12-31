"""Clearing a log is an anomaly unless the machine said its log's disk was full: two checks' rows, read together.

`endpoint.defence_evasion` counts a cleared log among the acts no ordinary job does. When `endpoint.storage_failures` holds a
line of the same host that says the disk its logs are on, or the log itself, was full, reported in the EARLIER before the
clear, the clear is one an administrator makes too: it moves to the plain ways, the weakest of the three. It lowers a weight
and refutes nothing, since an intruder can fill a disk. A full disk explains no other act, so a command line is lowered only
when clearing logs is all it does. A host that reported no such disk, whose report names another volume or none, or whose
reports were not read, leaves the clear as it was. No query is added here."""
import datetime as dt
import re

from agents import entity_scope, evidence_matrix

TAMPER_CHECK, STORAGE_CHECK = "endpoint.defence_evasion", "endpoint.storage_failures"
EARLIER = dt.timedelta(hours=24)
_CLEAR = re.compile(r"""(?:["\s]*(?:[^\s<>$()]*\\)?(?:cmd|powershell|pwsh)(?:\.exe)?"?(?:\s+[-/]\w+)+)?["\s]*
    (?:(?:[^\s<>$()]*\\)?wevtutil(?:\.exe)?"?\s+(?:cl|clear-log)|clear-eventlog(?:\s+-logname)?)\s+
    (?:"[\w ./-]+"|'[\w ./-]+'|[\w./,-]+)["'\s]*""", re.I | re.X)
_CLEARED = ("win_eid_1102", "win_eid_104")


def _yes(v) -> bool:
    return str(v).lower() in ("1", "true")


def _only_clears(row: dict) -> bool:
    parts = [p for p in re.split(r"[&|;]+", str(row.get("cmd_line") or "")) if p.strip()]
    return str(row.get("rule_id")) in _CLEARED or bool(parts) and all(_CLEAR.fullmatch(p) for p in parts)


def _full_spans(results: list) -> dict:
    """{host, as the case names it: [(first, last) time its log's disk was reported full, one pair a row]}."""
    out: dict = {}
    for r in results:
        if r.get("check") != STORAGE_CHECK or r.get("status") != "answered":
            continue
        for x in evidence_matrix._rows(r)[1]:
            first, last = (entity_scope.parse_ts(x.get(k)) for k in ("first_seen", "last_seen"))
            if _yes(x.get("log_disk_full")) and first and last:
                out.setdefault(r.get("entity"), []).append((first, last))
    return out


def _explained(row: dict, spans: list) -> bool:
    at = entity_scope.parse_ts(row.get("first_seen"))
    return bool(at) and _only_clears(row) and any(first <= at and last >= at - EARLIER for first, last in spans)


def _read(r: dict, spans: dict) -> dict:
    rows = evidence_matrix._rows(r)[1]
    moved = [x for x in rows if _yes(x.get("attack_only")) and _explained(x, spans.get(r.get("entity")) or [])]
    if not moved:
        return r
    ways = {"attack_ways": [x for x in rows if _yes(x.get("attack_only")) and x not in moved],
            "plain_ways": [x for x in rows if x in moved or not (_yes(x.get("attack_only")) or _yes(x.get("both_sides")))]}
    named = {f"{TAMPER_CHECK}.{k}": v for k, v in ways.items()}
    return dict(r, facts={**(r.get("facts") or {}), **{k: len(v) for k, v in named.items()},
                          f"{TAMPER_CHECK}.cleared_on_a_full_disk": len(moved)},
                bearing_rows={**(r.get("bearing_rows") or {}), **{k: v for k, v in named.items() if v}})


def joined(results: list) -> list:
    """`results` with each log cleared on a full disk among the plain ways of the unit that found it."""
    spans = _full_spans([r for r in results if isinstance(r, dict)])
    return [_read(r, spans) if spans and isinstance(r, dict) and r.get("check") == TAMPER_CHECK
            and r.get("status") == "answered" else r for r in results]
