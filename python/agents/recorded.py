"""What a SOURCE recorded, as distinct from what an agent asked or a model said.

The one reading of a retrieval's values for every agent that grounds a claim on them: VERA grounds its
IOCs, its prose and its ATT&CK on it, TORA measures the rows it retrieved by it before they stay behind on
the case, and Kira's last gate reads the alert by it. Two readings would disagree on the one question that
matters — whether a value was recorded or only searched for — so a query that looked for `comsvcs
minidump` would show T1003.001 to one agent and not the other. Standard library only: an agent imports it
without importing another agent's service.
"""
from __future__ import annotations

NOT_OBSERVED = {"query", "sql", "prompt", "answer", "summary", "rationale", "meaning", "note",
                "hint", "error", "error_kind", "error_detail", "notice", "detail", "reason",
                "expect", "q", "uncorroborated_iocs", "narrative", "verdict_hint",
                "degraded", "unknown_fields",
                "opened_on"}


def observed_fields(obj, field: str = "", _depth: int = 0, columns=None) -> list:
    """`(field, value)` for each leaf string a SOURCE recorded, with the control fields dropped; the
    field is the nearest key above the leaf. The lake returns its rows as tuples beside `columns`,
    so a cell takes its column's name — the only place a lake row says which field it is — or, from
    `columns` (`lake_columns.lake_columns`), the entity field that column's expression reads; a cell
    of a column that reads no column is the statement's own constant, which no store recorded, and
    is dropped, as is a lake row that does not pair with the answer's columns: no cell of it says
    which it is. A baseline graph's id takes the field its `*_type` names, so a host or account the
    graph shows is held in its other spellings like a row's."""
    if _depth > 12:
        return []
    out: list = []
    if isinstance(obj, dict):
        cols = obj.get("columns")
        for k, v in obj.items():
            key = str(k).lower()
            if key in NOT_OBSERVED or key.endswith("_error") or key.startswith("ai_"):
                continue
            if key == "columns" and columns is not None:
                continue
            paired = isinstance(cols, (list, tuple))
            if key == "rows" and isinstance(v, list) and (paired or columns is not None):
                for row in v:
                    if paired and isinstance(row, (list, tuple)) and len(row) == len(cols):
                        for col, cell in zip(cols, row):
                            name = (columns or {}).get(str(col).lower(), str(col).lower())
                            if name is not None and not str(name).startswith("ai_"):
                                out += observed_fields(cell, name, _depth + 2, columns)
                    elif columns is None:
                        out += observed_fields(row, key, _depth + 1, columns)
                continue
            typed = {"entity_id": "entity_type", "src_id": "src_type", "dst_id": "dst_type"}.get(key)
            if typed:
                key = {"host": "hostname", "user": "user_name"}.get(str(obj.get(typed) or "").lower(),
                                                                    key)
            out += observed_fields(v, key, _depth + 1, columns)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out += observed_fields(v, field, _depth + 1, columns)
    elif obj is not None and not isinstance(obj, bool):
        out.append((field, str(obj)))
    return out


def observed_values(obj, _depth: int = 0) -> list:
    """Leaf strings a SOURCE recorded, with the control fields dropped."""
    return [v for _f, v in observed_fields(obj, "", _depth)]
