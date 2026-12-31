#!/usr/bin/env python3
"""Detection-as-code linter + MITRE coverage matrix.

Validates detections/registry.yaml (the code-defined CEP/UEBA/ThreatScore
detections) and cross-checks that every row's `source` file exists and each
CEP/UEBA/ThreatScore id actually appears in it — catching drift where a detection
is renamed or deleted in code but not in the registry (the "silent rule" failure
mode). Also folds in the self-describing
hunts/*.yaml so `--list` prints a combined tactic → detections matrix.

Usage:
    check-detection-metadata.py            # validate; exit 1 on any error
    check-detection-metadata.py --list     # print the MITRE coverage matrix

Zero third-party deps beyond PyYAML. Run from anywhere (paths resolve off the
repo root). Wired into `make check-detections` and `make gates`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
REGISTRY = REPO / "detections" / "registry.yaml"
HUNTS_DIR = REPO / "hunts"

RE_TACTIC = re.compile(r"^TA\d{4}$")
RE_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
VALID_ENGINES = {"cep", "ueba", "threat_score", "anomaly", "threat_intel", "sigma", "sigma_realtime", "hunt"}
VALID_STATUS = {"stable", "experimental", "test", "shadow", "deprecated"}
VALID_MATCH_FIELD = {"alert_type", "rule_id"}
CODE_ENGINES = {"cep", "ueba", "threat_score"}
REQUIRED = ("id", "engine", "match_field", "title", "severity", "status",
            "source", "mitre_tactics")


def _err(errors: list, det_id: str, msg: str) -> None:
    errors.append(f"[{det_id}] {msg}")


def _validate_mitre(det_id: str, tactics, techniques, errors: list) -> None:
    if not isinstance(tactics, list) or not tactics:
        _err(errors, det_id, "mitre_tactics must be a non-empty list")
    else:
        for t in tactics:
            if not RE_TACTIC.match(str(t)):
                _err(errors, det_id, f"bad tactic id {t!r} (want TAxxxx)")
    for t in (techniques or []):
        if not RE_TECHNIQUE.match(str(t)):
            _err(errors, det_id, f"bad technique id {t!r} (want Txxxx[.yyy])")


def load_registry() -> list[dict]:
    if not REGISTRY.exists():
        print(f"ERROR: {REGISTRY} not found", file=sys.stderr)
        sys.exit(2)
    doc = yaml.safe_load(REGISTRY.read_text()) or {}
    return doc.get("detections", []) or []


def validate_registry(dets: list[dict]) -> list[str]:
    errors: list[str] = []
    seen = set()
    for d in dets:
        did = d.get("id", "<no-id>")
        if did in seen:
            _err(errors, did, "duplicate id")
        seen.add(did)
        for k in REQUIRED:
            if k not in d:
                _err(errors, did, f"missing required field `{k}`")
        if d.get("engine") not in VALID_ENGINES:
            _err(errors, did, f"invalid engine {d.get('engine')!r}")
        if d.get("match_field") not in VALID_MATCH_FIELD:
            _err(errors, did, f"invalid match_field {d.get('match_field')!r}")
        if d.get("status") not in VALID_STATUS:
            _err(errors, did, f"invalid status {d.get('status')!r}")
        sev = d.get("severity")
        if not isinstance(sev, int) or not (1 <= sev <= 6):
            _err(errors, did, f"severity must be int 1..6, got {sev!r}")
        _validate_mitre(did, d.get("mitre_tactics"), d.get("mitre_techniques"), errors)
        src = REPO / str(d.get("source", ""))
        if not src.is_file():
            _err(errors, did, f"source not found: {d.get('source')}")
        elif d.get("engine") in CODE_ENGINES and did not in src.read_text():
            _err(errors, did, f"id not found in source {d.get('source')} (drift?)")
        elif d.get("engine") == "sigma_realtime" and str(d.get("sigma_rule") or "") not in src.read_text():
            _err(errors, did, f"sigma_rule {d.get('sigma_rule')!r} is not the id of {d.get('source')}")

    cep_src = REPO / "flink-jobs/src/main/resources/cep-rules.yaml"
    if cep_src.exists():
        try:
            doc = yaml.safe_load(cep_src.read_text()) or {}
            rules = doc.get("rules") if isinstance(doc, dict) else doc
            declared = {d.get("id") for d in dets if d.get("engine") == "cep"}
            for r in rules or []:
                rid = r.get("name")
                if rid and rid not in declared:
                    _err(errors, rid, f"CEP rule is in {cep_src.relative_to(REPO)} but has NO "
                                      "detections/registry.yaml entry — it would fire unlisted")
        except Exception as e:
            _err(errors, "cep-rules.yaml", f"could not be parsed: {e}")
    return errors


NO_DEDUP_TS: set[str] = set()
DEDUP_TS_ALIASES = ("last_seen", "first_seen", "promoted_at", "created_at",
                    "occurred_at", "event_time", "seen_at")


def validate_dedup_ts(hunts: list[dict]) -> list[str]:
    errors: list[str] = []
    for y in hunts:
        name, sql = y.get("id") or "?", y.get("sql") or ""
        if not sql:
            continue
        has = any(re.search(rf"\bAS\s+{a}\b", sql, re.I) for a in DEDUP_TS_ALIASES)
        if has and name in NO_DEDUP_TS:
            _err(errors, name, "now exposes an event-time column — remove it from NO_DEDUP_TS in "
                               "check-detection-metadata.py so the debt list stays honest")
        elif not has and name not in NO_DEDUP_TS:
            _err(errors, name, "exposes no event-time column (%s) — iris_writer._dedup_ts returns "
                               "\"\" and the hunt is NEVER deduped, so every cron run opens a new "
                               "case on unchanged data" % "/".join(DEDUP_TS_ALIASES[:3]))
    return errors


def load_hunts() -> list[dict]:
    out = []
    if not HUNTS_DIR.is_dir():
        return out
    for p in sorted(HUNTS_DIR.glob("*.yaml")):
        if p.name.startswith("_"):
            continue
        try:
            doc = yaml.safe_load(p.read_text()) or {}
        except Exception:
            continue
        out.append({"id": doc.get("name", p.stem), "engine": "hunt",
                    "title": doc.get("title", ""),
                    "mitre_tactics": doc.get("mitre_tactics", []),
                    "mitre_techniques": doc.get("mitre_techniques", []),
                    "sql": doc.get("sql", "")})
    return out


_UNION_FRAGILE_COLS = ("class_uid", "category_uid", "activity_id", "severity_id")


def _validate_alias_shadow(hid: str, sql: str, errors: list[str]) -> None:
    """An aggregate alias must not repeat the column it aggregates.

    `any(wmi_target) AS wmi_target` reads naturally and is fatal: ClickHouse resolves the name in the
    WHERE clause to the SELECT ALIAS, so the filter becomes an aggregate and the query dies with code
    184 ILLEGAL_AGGREGATION on every run. A hunt that errors reports 0 findings, which is
    indistinguishable from a clean estate — the same reason `check-hunt-sql` exists, except that gate
    needs a live ClickHouse, so this defect survived from the hunt being written until a lab rebuild
    finally ran it.

    Flagged only when the name is ALSO used in the WHERE: an alias shadowing a column it never
    re-reads is legal, and several hunts rely on exactly that."""
    code = "\n".join(ln for ln in sql.splitlines() if not ln.strip().startswith("--"))
    wm = re.search(r"\bWHERE\b", code, re.I)
    if not wm:
        return
    tail = re.search(r"\b(GROUP\s+BY|HAVING|ORDER\s+BY|LIMIT)\b", code[wm.start():], re.I)
    where = code[wm.start(): wm.start() + (tail.start() if tail else len(code))]
    for m in re.finditer(r"\b(any|min|max|count|sum|avg|argMin|argMax|groupUniqArray|uniq)\s*\(\s*"
                         r"([a-z_][a-z0-9_]*)\s*\)\s+AS\s+([a-z_][a-z0-9_]*)", code, re.I):
        col, alias = m.group(2), m.group(3)
        if col.lower() == alias.lower() and re.search(rf"\b{re.escape(col)}\b", where):
            _err(errors, hid,
                 f"`{m.group(1)}({col}) AS {alias}` shadows the column it aggregates, and `{col}` is "
                 f"also used in the WHERE — ClickHouse resolves it to the alias there and the query "
                 f"fails with code 184 ILLEGAL_AGGREGATION. Rename the alias.")


def _validate_union_projection(hid: str, sql: str, errors: list[str]) -> None:
    """Fail a hunt that compares a union-fragile numeric column inside its subquery's SELECT list."""
    if not sql or "FROM (" not in sql.replace("FROM(", "FROM ("):
        return
    body = sql[sql.index("FROM ("):]
    inner = body[: body.rfind(")")] if ")" in body else body
    head = inner.split("FROM soc.")[0]
    for col in _UNION_FRAGILE_COLS:
        if f"{col} =" in head or f"{col} IN" in head:
            errors.append(
                f"{hid}: the subquery derives a projected expression from `{col}`, a union-fragile "
                f"lake column. Over `soc.events_all` this fails at EXECUTION with ClickHouse code 10 "
                f"(\"Not found column materialize({col}) in block\"), silently as findings=0 and "
                f"unseen by hunt-sql-check's EXPLAIN. Move `{col}` into the WHERE and build the flag "
                f"from raw/rule_id fields; projecting `{col}` as well does NOT prevent it.")


def validate_hunts(hunts: list[dict]) -> list[str]:
    errors: list[str] = []
    for h in hunts:
        _validate_mitre(h["id"], h.get("mitre_tactics"), h.get("mitre_techniques"), errors)
        _validate_union_projection(h["id"], h.get("sql") or "", errors)
        _validate_alias_shadow(h["id"], h.get("sql") or "", errors)
    return errors


TACTIC_NAMES = {
    "TA0001": "Initial Access", "TA0002": "Execution", "TA0003": "Persistence",
    "TA0004": "Privilege Escalation", "TA0005": "Defense Evasion",
    "TA0006": "Credential Access", "TA0007": "Discovery", "TA0008": "Lateral Movement",
    "TA0009": "Collection", "TA0010": "Exfiltration", "TA0011": "Command and Control",
    "TA0040": "Impact",
}


def print_matrix(dets: list[dict], hunts: list[dict]) -> None:
    matrix: dict[str, list[str]] = {}
    for d in dets + hunts:
        for t in (d.get("mitre_tactics") or []):
            matrix.setdefault(str(t), []).append(f"{d['id']}({d['engine']})")
    print("\nMITRE ATT&CK coverage matrix")
    print("=" * 60)
    for tac in sorted(matrix):
        name = TACTIC_NAMES.get(tac, "?")
        print(f"\n{tac} — {name}  ({len(matrix[tac])})")
        for det in sorted(matrix[tac]):
            print(f"    • {det}")
    by_engine: dict[str, int] = {}
    for d in dets + hunts:
        by_engine[d["engine"]] = by_engine.get(d["engine"], 0) + 1
    print("\n" + "=" * 60)
    print("by engine:", ", ".join(f"{k}={v}" for k, v in sorted(by_engine.items())))
    print(f"total detections: {len(dets) + len(hunts)}  |  tactics covered: {len(matrix)}/12")


def main() -> int:
    ap = argparse.ArgumentParser(description="Detection-as-code linter + MITRE matrix")
    ap.add_argument("--list", action="store_true", help="print the coverage matrix")
    args = ap.parse_args()

    dets = load_registry()
    hunts = load_hunts()
    errors = validate_registry(dets) + validate_hunts(hunts) + validate_dedup_ts(hunts)

    if args.list:
        print_matrix(dets, hunts)

    if errors:
        print(f"\n✗ {len(errors)} detection-metadata error(s):", file=sys.stderr)
        for e in errors:
            print(f"    {e}", file=sys.stderr)
        return 1
    print(f"\n✓ detection metadata OK — {len(dets)} code detections + {len(hunts)} hunts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
