"""Structured query intent compilation (Pydantic -> ClickHouse SQL).

A typed question an agent writes instead of a statement: validated against `_common.lake_schema`,
scoped to the case's entities by `agents.entity_table` / `agents.entity_scope`, and written out as
one lake statement. What it cannot ask it refuses, saying what to write.
"""
from __future__ import annotations

import difflib
import ipaddress
import json
import ntpath
import re
from typing import Any, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from _common import lake_schema, utc
from agents import case_literals, entity_scope, entity_table, hypotheses

CODE = "code"
MODEL = "model"
REFUSED = "refused"

SERVICE_PORTS: dict[str, int] = {
    "rdp": 3389,
    "ssh": 22,
    "smb": 445,
    "http": 80,
    "https": 443,
    "dns": 53,
    "ldap": 389,
    "ldaps": 636,
    "kerberos": 88,
    "winrm": 5985,
}
SEVERITY_IDS: dict[str, int] = {
    "info": 1,
    "informational": 1,
    "low": 2,
    "medium": 3,
    "med": 3,
    "high": 4,
    "critical": 5,
    "crit": 5,
    "fatal": 6,
}

ALLOWED_AGGS: dict[str, str] = {
    "count": "count",
    "uniq": "uniq",
    "min": "min",
    "max": "max",
    "any": "any",
    "grouparray": "groupArray",
}

_TABLES: frozenset[str] = frozenset({"events", "processes", "identities", "assets", "sightings", "coverage"})

_TABLE_COLS: dict[str, frozenset[str]] = {
    "events": frozenset(c for c in lake_schema.EVENT_COLUMNS if c not in lake_schema.NEVER_WRITTEN),
    "processes": frozenset(lake_schema.PROCESS_COLUMNS),
    "identities": frozenset(lake_schema.IDENTITY_COLUMNS),
    "assets": frozenset(lake_schema.ASSET_COLUMNS),
    "sightings": frozenset(lake_schema.SIGHTING_COLUMNS),
    "coverage": frozenset(lake_schema.COVERAGE_COLUMNS),
}

_WINDOW_COL_BY_TABLE: dict[str, str] = {
    "events": "time",
    "processes": "first_seen",
}

_PROC_ALIASES: dict[str, str] = dict(lake_schema.PROCESS_ALIASES)
_GATEWAY_FIELDS: dict[str, str] = dict(lake_schema.GATEWAY_FIELDS)
_ARRAY_COLS: frozenset[str] = frozenset(lake_schema.VIEW_ARRAY_COLUMNS)
_ENTITY_COLS: frozenset[str] = frozenset(entity_table.COLUMNS)

_STRING_ID_COLS: frozenset[str] = frozenset({"process_pid", "parent_pid", "pid", "ppid", "session_id"})
_PORT_COLS: frozenset[str] = frozenset({"src_port", "dst_port"})
_SEV_COLS: frozenset[str] = frozenset({"severity_id", "max_severity"})
_INT_COLS: frozenset[str] = (
    frozenset(c for c, k in lake_schema.COLUMN_KINDS.items() if k == "long")
    | {"max_severity", "event_count", "hits"}
)
_FLOAT_COLS: frozenset[str] = frozenset({"ai_confidence"})
_DATE_COLS: frozenset[str] = (
    frozenset(c for c, k in lake_schema.COLUMN_KINDS.items() if k == "timestamp")
    | {"first_seen", "last_seen", "day", "ts", "analyst_closed_at"}
)
_DAY_COLS: frozenset[str] = frozenset({"day"})
SPACE_JOINED: frozenset[str] = frozenset(entity_table._JOINED) | {"obs_url", "obs_email"}
LOWERED: frozenset[str] = SPACE_JOINED - {"obs_url"}
_IP_COLS: frozenset[str] = frozenset({"device_ip", "dst_ip", "src_ip"})
_BASENAME_COLS: frozenset[str] = frozenset({"process_name", "parent_process_name"})
_TEXT_UNORDERED_OPS: frozenset[str] = frozenset({"gt", "gte", "lt", "lte"})
_WHOLE_VALUE_OPS: frozenset[str] = frozenset({"eq", "neq", "in", "not_in"})
_SUBJECT_OPS: frozenset[str] = frozenset({"eq", "in", "contains", "cidr", "has"})
_TABLE_PREFIX_RE = re.compile(
    r"^\{?(events|processes|identities|assets|sightings|coverage)\}?\.", re.I
)
_AGG_EXPR_RE = re.compile(
    r"^(count|uniq|min|max|any|groupArray)\(\s*([A-Za-z_]\w*|\*)?\s*\)"
    r"(?:\s+AS\s+([A-Za-z_]\w*))?$",
    re.I,
)
_COL_EXPR_RE = re.compile(r"^([A-Za-z_][\w.]*)(?:\s+AS\s+([A-Za-z_]\w*))?$", re.I)
_ORDER_RE = re.compile(r"^([A-Za-z_]\w*)(?:\s+(ASC|DESC))?$", re.I)
_BARE_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_GROUP_COUNT = "events"
_NUMBER_RE = re.compile(r"\d+(?:\.\d+)?")
_NO_INTENT = (
    "action `query_intent` runs only its `intent` object, and this step carries none: put table, "
    "entity, filters and group_by inside `intent`. A `sql`, a `query` or fields beside `action` are "
    "not run under it — for your own statement use `ch_sql`"
)
_CH_OP_MAP: dict[str, str] = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
_SQL_RESERVED: frozenset[str] = frozenset(
    {"select", "from", "where", "group", "order", "limit", "having", "as", "and", "or", "not"}
)

FilterOp = Literal[
    "eq",
    "neq",
    "contains",
    "in",
    "not_in",
    "gte",
    "lte",
    "gt",
    "lt",
    "is_null",
    "not_null",
    "cidr",
    "has",
]


class IntentRefusalError(ValueError):
    """Structured refusal carrying invented values and refusal codes for caller accounting."""

    def __init__(self, message: str, invented: list[str] | None = None, kinds: list[str] | None = None):
        super().__init__(message)
        self.invented: list[str] = list(invented or [])
        self.kinds: list[str] = list(kinds or [])


class FilterClause(BaseModel):
    """A single validated predicate clause inside a `QueryIntent`."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(..., min_length=1)
    op: FilterOp
    value: Optional[Union[str, int, float, List[Union[str, int, float]]]] = None


class QueryIntent(BaseModel):
    """Typed investigative query intent compiled deterministically to lake SQL."""

    model_config = ConfigDict(extra="forbid")

    store: Literal["lake"] = "lake"
    table: str = "events"
    entity: Optional[str] = None
    filters: List[FilterClause] = Field(default_factory=list)
    select: List[str] = Field(default_factory=list)
    group_by: List[str] = Field(default_factory=list)
    order_by: Optional[str] = None
    include_parent_process: bool = False
    limit: int = Field(default=50, ge=1, le=200)
    when: Literal["before", "incident"] = "incident"

    @field_validator("store", mode="before")
    @classmethod
    def _one_store(cls, value: Any) -> Any:
        """The lake is the one store an intent compiles to; `hot` named the removed search index."""
        if str(value).strip().lower() == "hot":
            raise ValueError("store `hot` is gone; drop the store field")
        return value

    @model_validator(mode="after")
    def _validate_and_normalize(self) -> "QueryIntent":
        self.table = self.table.strip().strip("{}").lower()
        if self.table not in _TABLES:
            raise ValueError(f"An intent only asks tables {sorted(_TABLES)}, got {self.table!r}")
        if self.include_parent_process and self.table != "events":
            raise ValueError("`include_parent_process` requires table='events'")
        if isinstance(self.entity, str):
            ent = self.entity.strip()
            self.entity = None if (not ent or hypotheses.names_nothing(ent)) else ent
        self.filters = [_normalize_filter(f, self.table) for f in self.filters]
        self.group_by = list(dict.fromkeys(canonical_field(c, self.table) for c in self.group_by))
        normalized_select = [_normalize_select_item(item, self.table) for item in self.select]
        self.select = [expr for expr, _alias in normalized_select]
        aliases = {alias for _expr, alias in normalized_select if alias}
        if self.group_by and not self.select:
            aliases.add(_GROUP_COUNT)
        if self.order_by is not None:
            self.order_by = _normalize_order_by(self.order_by, self.table, aliases)
        if self.include_parent_process and (self.group_by or any(_AGG_EXPR_RE.fullmatch(x) for x in self.select)):
            raise ValueError(
                "`include_parent_process` adds the parent's columns to each event row, so it is not "
                "asked with `group_by` or an aggregate in `select`: ask the rows, or group without it"
            )
        if not (self.entity or self.group_by or any(names_subject(f) for f in self.filters)):
            raise ValueError(
                "name what the intent asks about: an `entity`, a `group_by`, or a "
                "filter that names a value (`eq`, `in`, `contains`, `cidr` or `has` on a column that is "
                "not a time) — with none of them it would return the first rows of the whole window"
            )
        return self


def names_subject(f: FilterClause) -> bool:
    """A `cidr` of prefix 0 holds every address, so it names nothing."""
    if f.op == "cidr" and str(f.value).strip().endswith("/0"):
        return False
    return f.op in _SUBJECT_OPS and f.field not in _DATE_COLS


def _closest_hint(name: str, valid: frozenset[str]) -> str:
    near = difflib.get_close_matches(name, sorted(valid), n=3, cutoff=0.55)
    return f" Closest: {', '.join(near)}." if near else ""


def canonical_field(raw_field: str, table: str) -> str:
    col = _TABLE_PREFIX_RE.sub("", str(raw_field or "").strip().strip("`"))
    low = col.lower()
    if low in lake_schema.NEVER_WRITTEN:
        raise ValueError(f"Column {col!r} is never written by the pipeline; query `raw` instead.")
    if low in _GATEWAY_FIELDS:
        col = _GATEWAY_FIELDS[low]
    if table == "processes" and col in _PROC_ALIASES:
        col = _PROC_ALIASES[col]
    valid = _TABLE_COLS[table]
    if col not in valid:
        raise ValueError(f"Unknown field {col!r} for {table}.{_closest_hint(col, valid)}")
    return col


def _coerce_port(val: str | int | float) -> int:
    if isinstance(val, bool):
        raise ValueError("Port cannot be boolean")
    if isinstance(val, (int, float)):
        num = int(val)
    else:
        s = str(val).strip().lower()
        num = SERVICE_PORTS[s] if s in SERVICE_PORTS else _parse_int(s, "port")
    if not 0 <= num <= 65535:
        raise ValueError(f"Port {num} out of range 0..65535")
    return num


def _coerce_severity(val: str | int | float) -> int:
    if isinstance(val, bool):
        raise ValueError("Severity cannot be boolean")
    if isinstance(val, (int, float)):
        return int(val)
    s = str(val).strip().lower()
    return SEVERITY_IDS[s] if s in SEVERITY_IDS else _parse_int(s, "severity_id")


def _parse_int(text: str, label: str) -> int:
    try:
        return int(str(text).strip())
    except ValueError as exc:
        raise ValueError(f"Expected integer for {label}, got {text!r}") from exc


def _date_literal(field: str, val: str | int | float, table: str) -> str:
    text = str(val).strip()
    when = None if _NUMBER_RE.fullmatch(text) else utc.parse(text)
    if when is None:
        raise ValueError(
            f"{field!r} takes a date or a timestamp (`2026-11-20`, `2026-11-20 08:23:48`, ISO 8601 "
            f"with `Z` or an offset), got {val!r}"
        )
    if field in _DAY_COLS:
        if not _BARE_DATE_RE.fullmatch(text):
            raise ValueError(
                f"{field!r} holds a date with no time of day: write it as `{when:%Y-%m-%d}`, got {val!r}"
            )
        return text
    if when.microsecond and table != "events":
        raise ValueError(
            f"{field!r} is bounded to the whole second in `{table}`: write the bound without its fraction "
            f"(`{when:%Y-%m-%d %H:%M:%S}`); got {val!r}"
        )
    return when.strftime("%Y-%m-%d %H:%M:%S") + (f".{when.microsecond:06d}" if when.microsecond else "")


def _coerce_scalar(field: str, op: str, val: str | int | float, table: str) -> str | int | float:
    if isinstance(val, bool):
        raise ValueError(f"Boolean value is not supported for {field}")
    if field in _DATE_COLS:
        return _date_literal(field, val, table)
    if field in _PORT_COLS:
        return _coerce_port(val)
    if field in _SEV_COLS:
        return _coerce_severity(val)
    if field in _INT_COLS:
        return int(val) if isinstance(val, (int, float)) else _parse_int(str(val), field)
    if field in _FLOAT_COLS:
        return float(val)
    if field in _STRING_ID_COLS:
        return str(int(val)) if isinstance(val, (int, float)) else str(val).strip()
    text = str(val)
    if field in LOWERED:
        text = text.strip().lower()
    if op == "contains":
        return text
    if field in SPACE_JOINED:
        if not text.strip() or any(ch.isspace() for ch in text.strip()):
            raise ValueError(f"{field!r} is asked for one whole value, which holds no space: got {val!r}")
        return text.strip()
    if field == "protocol":
        return text.strip().lower()
    if field in _BASENAME_COLS and ("\\" in text or "/" in text):
        return ntpath.basename(text.strip()).lower()
    if field in _IP_COLS:
        addr = case_literals.canonical_address(text)
        if not addr:
            raise ValueError(f"Field {field!r} requires a valid IP address, got {text!r}")
        return addr
    return text


def _normalize_list_value(field: str, op: str, val: Any, table: str) -> list[str | int | float]:
    if not isinstance(val, list) or not val:
        raise ValueError(f"Operator {op!r} on {field!r} requires a non-empty list value")
    return [_coerce_scalar(field, op, item, table) for item in val]


def _normalize_filter(clause: FilterClause, table: str) -> FilterClause:
    col = canonical_field(clause.field, table)
    op, val = clause.op, clause.value
    if op in ("is_null", "not_null"):
        return FilterClause(field=col, op=op, value=None)
    if val is None or isinstance(val, bool):
        raise ValueError(f"Operator {op!r} on {col!r} requires a non-null value")
    if col in _DATE_COLS and col not in _DAY_COLS and op in _WHOLE_VALUE_OPS:
        raise ValueError(
            f"{col!r} takes `gte`, `gt`, `lte` or `lt`, not {op!r}: bound the instant or the day with "
            f"`gte` and `lt` — for 2026-11-20, `gte` `2026-11-20 00:00:00` and `lt` `2026-11-21 00:00:00`"
        )
    if op == "cidr":
        if col not in _IP_COLS:
            raise ValueError(f"Operator 'cidr' requires an IP column ({sorted(_IP_COLS)}), got {col!r}")
        net = ipaddress.ip_network(str(val).strip(), strict=False)
        return FilterClause(field=col, op=op, value=str(net))
    if op == "has":
        if col not in _ARRAY_COLS:
            raise ValueError(f"Operator 'has' requires an array column ({sorted(_ARRAY_COLS)}), got {col!r}")
        return FilterClause(field=col, op=op, value=str(val))
    if op in ("in", "not_in"):
        return FilterClause(field=col, op=op, value=_normalize_list_value(col, op, val, table))
    if isinstance(val, list):
        raise ValueError(f"Scalar operator {op!r} on {col!r} does not accept a list")
    _check_scalar_op_compat(col, op)
    if op == "contains" and not str(val).strip():
        raise ValueError(f"`contains` on {col!r} requires a non-empty value: an empty one matches every row")
    return FilterClause(field=col, op=op, value=_coerce_scalar(col, op, val, table))


def _check_scalar_op_compat(col: str, op: str) -> None:
    is_ordered = col in _INT_COLS or col in _FLOAT_COLS or col in _DATE_COLS
    if op in _TEXT_UNORDERED_OPS and not is_ordered:
        raise ValueError(f"Range operator {op!r} is only valid on numeric or timestamp columns, got {col!r}")
    if op == "contains" and col in _ENTITY_COLS:
        raise ValueError(
            f"`contains` is not asked of {col!r}, a column that names an entity: put the host, address, "
            f"account, domain or hash in `entity`, ask {col!r} `eq` its whole value, or search the "
            f"text with `raw` `contains`"
        )
    if op == "contains" and (col in _INT_COLS or col in _FLOAT_COLS or col in _DATE_COLS or col in _IP_COLS):
        raise ValueError(f"Substring operator 'contains' is not valid on typed column {col!r}")
    if op == "contains" and col in _ARRAY_COLS:
        raise ValueError(f"`contains` is not asked of {col!r}, an array column: ask it `has` one whole value")


def _normalize_select_item(raw: str, table: str) -> tuple[str, str]:
    s = str(raw or "").strip()
    m_agg = _AGG_EXPR_RE.fullmatch(s)
    if m_agg:
        fn_key, arg, alias = m_agg.groups()
        fn = ALLOWED_AGGS[fn_key.lower()]
        norm_arg = _canonical_agg_arg(fn, arg, table)
        alias_s = _validate_alias(alias)
        expr = f"{fn}({norm_arg})"
        return (f"{expr} AS {alias_s}" if alias_s else expr), alias_s
    m_col = _COL_EXPR_RE.fullmatch(s)
    if not m_col:
        raise ValueError(f"Invalid select expression {raw!r}; only column names or {sorted(ALLOWED_AGGS.values())} allowed")
    col = canonical_field(m_col.group(1), table)
    alias_s = _validate_alias(m_col.group(2))
    return (f"{col} AS {alias_s}" if alias_s else col), alias_s


def _canonical_agg_arg(fn: str, arg: str | None, table: str) -> str:
    clean = (arg or "").strip()
    if fn == "count" and clean in ("", "*"):
        return ""
    if not clean or clean == "*":
        raise ValueError(f"Aggregate `{fn}(...)` requires a column name")
    return canonical_field(clean, table)


def _validate_alias(alias: str | None) -> str:
    if not alias:
        return ""
    if alias.lower() in _SQL_RESERVED:
        raise ValueError(f"Alias {alias!r} is a reserved SQL keyword")
    return alias


def _normalize_order_by(raw: str, table: str, aliases: set[str]) -> str:
    m = _ORDER_RE.fullmatch(str(raw or "").strip())
    if not m:
        raise ValueError(f"Invalid order_by {raw!r}; expected `<column|alias> [ASC|DESC]`")
    target, direction = m.group(1), (m.group(2) or "DESC").upper()
    if target not in aliases:
        target = canonical_field(target, table)
    return f"{target} {direction}"


def _resolve_entity_entry(token: str, table: list, extra_held=None) -> dict:
    clean = re.sub(r"^\{\s*|\s*\}$", "", str(token or "").strip())
    entries = entity_table._Entries(table)
    ent = entries.by_id.get(clean.upper()) or entries.entry(clean, ("host", "user"))
    if ent is not None:
        if ent.get("role") in entity_table.NOT_A_TARGET:
            raise IntentRefusalError(
                f"`entity` {ent.get('id')} ({ent.get('role')}) is a sensor/infrastructure entry and cannot be queried",
                kinds=["ch.not-a-target"],
            )
        return ent
    if _value_is_held(clean, extra_held):
        return _synthetic_entry(clean)
    is_placeholder = re.fullmatch(r"E\d+", clean, re.I) is not None
    code = "unknown-placeholder" if is_placeholder else "invented"
    raise IntentRefusalError(
        f"`entity` {token!r} is not in the case entity table",
        invented=[] if is_placeholder else [clean],
        kinds=[f"ch.{code}"],
    )


def _synthetic_entry(value: str) -> dict:
    addr = case_literals.canonical_address(value)
    kind = "ip" if addr else ("user" if ("\\" in value or "@" in value) else "host")
    return {"kind": kind, "value": addr or value}


def _value_is_held(value: str, extra_held) -> bool:
    if not extra_held or not value:
        return False
    low = value.strip().lower()
    addr = case_literals.canonical_address(value)
    for item in extra_held:
        if isinstance(item, dict):
            if _value_is_held(value, item.values()):
                return True
        elif isinstance(item, (list, tuple, set)):
            if _value_is_held(value, item):
                return True
        elif item is not None:
            s = str(item).strip().lower()
            if s == low or (addr and case_literals.canonical_address(s) == addr):
                return True
    return False


def _validate_filter_entities(filters: list[FilterClause], table: list | None, extra_held: Any) -> None:
    """A whole value asked for (`eq`, `in`) on a column that names an entity, held to
    `entity_table.judge`'s rule: it is an entry's value exactly as the table holds it — or, for VERA,
    a value its own records hold as written (`extra_held`). Another spelling of an entry (its account
    without the domain, its FQDN, another letter case) is refused naming the entry, since the lake
    holds one spelling and the other is a zero about the case's own entity; a value nothing holds is
    invented. An exclusion claims nothing and is not read."""
    if table is None:
        return
    entries = entity_table._Entries(table)
    invented: list[str] = []
    for f in filters:
        if f.op not in ("eq", "in") or f.field not in _ENTITY_COLS:
            continue
        values = f.value if isinstance(f.value, list) else [f.value]
        invented += [str(v) for v in values if _unheld_value(f.field, str(v), entries, extra_held)]
    if invented:
        raise IntentRefusalError(
            f"Filter names off-case entity value(s): {', '.join(dict.fromkeys(invented))}",
            invented=list(dict.fromkeys(invented)),
            kinds=["ch.invented"],
        )


def _unheld_value(field: str, s: str, entries, extra_held: Any) -> bool:
    """True when nothing holds `s` on `field` (an invented value); raises for a sensor/infrastructure
    entry and for another spelling of a held entry."""
    ent, exact = entries.find(s, [field], entity_table.COLUMNS[field])
    exact = exact or (ent is not None and field in LOWERED and s == str(ent["value"]).strip().lower())
    respelled = ent is not None and entity_table._key(s) == entity_table._key(str(ent["value"]))
    if not exact and not respelled and _value_is_held(s, extra_held):
        return False
    if ent is None:
        _refuse_id_as_value(field, s, entries)
        return True
    if ent.get("role") in entity_table.NOT_A_TARGET:
        raise IntentRefusalError(
            f"Filter on {field!r} pins {ent.get('id')} ({ent.get('role')}), a sensor/infrastructure entry",
            kinds=["ch.not-a-target"],
        )
    if not exact:
        raise IntentRefusalError(
            f"`{field}` {s!r} is {ent.get('id')} ({ent.get('value')}) written another way — put "
            f"{ent.get('id')} in `entity`, or write the value exactly as the entity table holds it",
            kinds=["ch.other-spelling"],
        )
    return False


def _refuse_id_as_value(field: str, value: str, entries) -> None:
    """An entity id written where a value belongs is the entry it lists, never an invented value: a
    refusal that named `E3` invented would have every later task holding `{E3}` refused with it."""
    m = case_literals.PLACEHOLDER_ID.fullmatch(value.strip()) or re.fullmatch(r"[Ee](\d+)", value.strip())
    ent = entries.by_id.get(f"E{int(m.group(1))}") if m else None
    if ent is not None:
        raise IntentRefusalError(
            f"`{field}` is given the id {ent['id']} as its value — put {ent['id']} in `entity`, or write "
            f"its value exactly as the entity table holds it ({ent['value']})",
            kinds=["ch.bare-id"],
        )
    if m:
        raise IntentRefusalError(
            f"`{field}` is given {value}, which is not an id the entity table lists",
            kinds=["ch.unknown-placeholder"],
        )


def _ch_scalar(val: str | int | float) -> str:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return str(val)
    return entity_table.sql_literal(str(val))


def _ch_col(col: str, joined: bool) -> str:
    return f"e.{col}" if joined else col


def _ch_contains(value: str | int | float | list | None) -> str:
    """`value` as an ILIKE operand that finds it anywhere. In a LIKE pattern `%` and `_` are wildcards
    and a backslash escapes the character after it, so each of the three is written escaped: a value
    ending in a backslash would otherwise turn the closing `%` into a literal percent sign."""
    return entity_table.sql_literal("%" + re.sub(r"([\\%_])", r"\\\1", str(value)) + "%")


def _ch_contains_filter(f: FilterClause, col: str) -> str:
    """`contains`. `raw` holds the event as the gateway's `encode_json(.)`, where a backslash is stored as
    `\\\\` and a double quote as `\\"`, so a value carrying either (`CORP\\alice`, a Windows path, a quoted
    command line) is also asked in that encoded form; asked only as typed, it could never match there."""
    match = f"{col} ILIKE {_ch_contains(f.value)}"
    encoded = json.dumps(str(f.value), ensure_ascii=False)[1:-1]
    if f.field != "raw" or encoded == str(f.value):
        return match
    return f"({match} OR {col} ILIKE {_ch_contains(encoded)})"


def _ch_member_filter(f: FilterClause, joined: bool) -> str:
    """A whole value asked of a column the lake joins with spaces (`SPACE_JOINED`): one of its
    tokens, the form `entity_scope.predicate` writes an entity's clause there in — equality matches
    only an event that carries nothing else, and inequality every event that carries a second value.
    Negated, it reads "no token equals", true of a NULL column too."""
    tokens = f"splitByChar(' ', ifNull({_ch_col(f.field, joined)}, ''))"
    tests = [f"has({tokens}, {entity_table.sql_literal(v)})" for v in (f.value if isinstance(f.value, list) else [f.value])]
    expr = tests[0] if len(tests) == 1 else "(" + " OR ".join(tests) + ")"
    return f"NOT {expr}" if f.op in ("neq", "not_in") else expr


def _compile_ch_filter(f: FilterClause, joined: bool) -> str:
    col = _ch_col(f.field, joined)
    if f.field in SPACE_JOINED and f.op in _WHOLE_VALUE_OPS:
        return _ch_member_filter(f, joined)
    if f.op == "is_null":
        return f"{col} IS NULL"
    if f.op == "not_null":
        return f"{col} IS NOT NULL"
    if f.op == "eq":
        return f"{col} = {_ch_scalar(f.value)}"
    if f.op == "neq":
        return f"{col} != {_ch_scalar(f.value)}"
    if f.op == "contains":
        return _ch_contains_filter(f, col)
    if f.op in ("in", "not_in"):
        items = ", ".join(_ch_scalar(v) for v in (f.value or []))
        kw = "IN" if f.op == "in" else "NOT IN"
        return f"{col} {kw} ({items})"
    if f.op in _CH_OP_MAP:
        return f"{col} {_CH_OP_MAP[f.op]} {_ch_scalar(f.value)}"
    if f.op == "cidr":
        net = ipaddress.ip_network(str(f.value), strict=False)
        fn = "isIPv6String" if net.version == 6 else "isIPv4String"
        return f"({fn}({col}) AND isIPAddressInRange({col}, {entity_table.sql_literal(str(net))}))"
    if f.op == "has":
        return f"has({col}, {entity_table.sql_literal(str(f.value))})"
    raise ValueError(f"Unsupported ClickHouse operator {f.op!r}")


def _qualify_where_expr(expr: str, prefix: str, cols: frozenset[str]) -> str:
    parts = re.split(r"('(?:[^'\\]|\\.|'')*')", expr)
    pattern = re.compile(r"\b(" + "|".join(re.escape(c) for c in sorted(cols, key=len, reverse=True)) + r")\b")
    for idx in range(0, len(parts), 2):
        parts[idx] = pattern.sub(rf"{prefix}.\1", parts[idx])
    return "".join(parts)


def _ch_select_sql(intent: QueryIntent) -> str:
    joined = intent.include_parent_process
    if intent.select:
        items = [_qualify_select(expr, "e", _TABLE_COLS[intent.table]) if joined else expr for expr in intent.select]
    elif intent.group_by:
        items = [_ch_col(c, joined) for c in intent.group_by] + [f"count() AS {_GROUP_COUNT}"]
    else:
        items = ["e.*"] if joined else ["*"]
    if joined and not any("parent_proc_name" in x for x in items):
        items.extend([
            "p.process_name AS parent_proc_name",
            "p.cmd_line AS parent_proc_cmd",
            "p.user_name AS parent_proc_user",
            "p.pid AS parent_proc_pid",
        ])
    return ", ".join(items)


def _qualify_select(expr: str, prefix: str, cols: frozenset[str]) -> str:
    m = _AGG_EXPR_RE.fullmatch(expr)
    if m:
        fn_key, arg, alias = m.groups()
        arg_sql = f"{prefix}.{arg}" if arg and arg != "*" else (arg or "")
        core = f"{ALLOWED_AGGS[fn_key.lower()]}({arg_sql})"
        return f"{core} AS {alias}" if alias else core
    if " AS " in expr:
        col, alias = expr.split(" AS ", 1)
        return f"{prefix}.{col.strip()} AS {alias.strip()}"
    return f"{prefix}.{expr}" if expr in cols else expr


def _ch_entity_where(ent: dict, table_name: str, joined: bool) -> str:
    if ent.get("id"):
        cond = entity_table.condition(ent, f"SELECT 1 FROM {{{table_name}}}", "ch")
    else:
        cols = [c for c in entity_table.asked_on(ent["kind"], ent["value"]) if c in _TABLE_COLS[table_name]]
        cond = entity_scope.predicate(cols, ent["value"])
    return _qualify_where_expr(cond, "e", _TABLE_COLS[table_name]) if (joined and cond) else cond


def _unscoped_entity(ent: dict, table_name: str) -> ValueError:
    """The refusal of an `entity` no column of `table_name` holds, naming the kinds of entity the
    table is asked by: its columns (`case_literals.LAKE_COLUMNS`) that `entity_table.COLUMNS` lists,
    the two maps `entity_table.condition` writes an entity's clause from. One machine's account the case names no
    machine for is refused in `entity_table.machine_fault`'s words: no table is asked about it."""
    unknown = entity_table.machine_fault(ent, ent.get("value"), True)
    if unknown:
        return ValueError(f"`entity` {ent.get('id') or ent.get('value')} {unknown}")
    own = [c for c in case_literals.LAKE_COLUMNS["{" + table_name + "}"] if c in _TABLE_COLS[table_name]]
    kinds = sorted({k for c in own for k in entity_table.COLUMNS.get(c, ())})
    asked_by = f"is asked about a {' or a '.join(kinds)} only" if kinds else "has no column that names an entity"
    return ValueError(
        f"`{table_name}` {asked_by}: no column of it holds `entity` {ent.get('id') or ent.get('value')} "
        f"({ent.get('kind')}). Ask `events` about it, or drop `entity` and filter `{table_name}` by its "
        f"own columns ({', '.join(c for c in own if c not in lake_schema.PROCESS_BOOKKEEPING)})"
    )


def _parent_join(bounded: bool) -> str:
    bound = f" WHERE first_seen <= {case_literals.WINDOW_END}" if bounded else ""
    return (
        " AS e ASOF LEFT JOIN (SELECT hostname, session_id, pid, ppid, process_name, cmd_line, user_name,"
        f" CAST(first_seen, 'DateTime64(6)') AS started FROM {{processes}}{bound}"
        " ORDER BY updated_at DESC LIMIT 1 BY hostname, session_id, pid, ppid, process_name) AS p"
        " ON e.hostname = p.hostname AND e.parent_pid = p.pid AND e.time >= p.started"
    )


def compile_clickhouse(
    intent: QueryIntent,
    table: list | None = None,
    *,
    extra_held: Any = None,
    include_window: bool = True,
) -> str:
    """Compile a validated `QueryIntent` into ClickHouse SQL. With `include_parent_process` each
    event row carries the process that started last at or before it under the event's parent pid on
    its host (`_parent_join`), as far back as the process roll-up reaches."""
    _validate_filter_entities(intent.filters, table, extra_held)
    ent = None
    if intent.entity:
        if table is not None:
            ent = _resolve_entity_entry(intent.entity, table, extra_held)
        else:
            ent = _synthetic_entry(intent.entity)
    joined = intent.include_parent_process
    select_sql = _ch_select_sql(intent)
    from_sql = f"{{{intent.table}}}" + (_parent_join(include_window) if joined else "")
    where_parts: list[str] = []
    win_col = _WINDOW_COL_BY_TABLE.get(intent.table)
    if include_window and win_col:
        where_parts.append(f"{_ch_col(win_col, joined)} BETWEEN {case_literals.WINDOW_START} AND {case_literals.WINDOW_END}")
    if ent:
        ent_sql = _ch_entity_where(ent, intent.table, joined)
        if not ent_sql:
            raise _unscoped_entity(ent, intent.table)
        where_parts.append(f"({ent_sql})" if " OR " in ent_sql and not ent_sql.startswith("(") else ent_sql)
    for f in intent.filters:
        where_parts.append(_compile_ch_filter(f, joined))
    parts = [f"SELECT {select_sql}", f"FROM {from_sql}"]
    if where_parts:
        parts.append("WHERE " + " AND ".join(where_parts))
    if intent.group_by:
        parts.append("GROUP BY " + ", ".join(_ch_col(c, joined) for c in intent.group_by))
    if intent.order_by:
        ob_col, ob_dir = intent.order_by.split(" ", 1)
        ob_ref = f"e.{ob_col}" if joined and ob_col in _TABLE_COLS[intent.table] else ob_col
        parts.append(f"ORDER BY {ob_ref} {ob_dir}")
    parts.append(f"LIMIT {intent.limit}")
    return " ".join(parts)


def _why(exc: Exception) -> str:
    """A refusal's reason as the model reads it: each validation message with the field it is about,
    without the validator's own framing."""
    if not isinstance(exc, ValidationError):
        return str(exc)
    return "; ".join(
        ".".join(str(x) for x in e["loc"]) + (": " if e["loc"] else "") + str(e["msg"]).removeprefix("Value error, ")
        for e in exc.errors()
    )


def _own_statement(intent: QueryIntent) -> str:
    """What `intent` compiles to without its `entity`: the model's own clauses. The entity's clause
    is written by code from the table (`entity_table.condition` — an account's other names within
    their dates too), so no reader has anything to judge in it."""
    return compile_clickhouse(intent.model_copy(update={"entity": None}))


def _as_intent(fault: dict, entries) -> str:
    """One of `entity_table.judge`'s faults as the typed channel says it: the entry goes in `entity`,
    where a statement writes `{E#}` alone."""
    ent = entries.by_id.get(str(fault.get("id") or "").upper())
    if ent is not None and fault["code"] == "other-spelling":
        return (f"`{fault['column']}` {fault['written']!r} is {ent['id']} ({ent['value']}) written "
                f"another way — put {ent['id']} in `entity`")
    if ent is not None and fault["code"] == "wrong-column":
        return (f"`{fault['column']}` never holds {ent['id']}, a {ent.get('kind')} — put {ent['id']} in "
                f"`entity`: code asks every column that holds it")
    return f"the intent {fault['why']}"


def _refuse_unheld(intent: QueryIntent, table: list | None, named: Any) -> None:
    """Refuse a planned task by the reader Kira's own statements are held to at plan time
    (`entity_table.judge`), read off what the intent's clauses compile to: a value no entry holds —
    an address or a URL's host inside free text too — another spelling of an entry, an entry asked
    where no column holds it, a sensor. One fault is not carried over: `judge` calls a network block
    a pattern that selects, and `cidr` is an op this channel offers; a block of one address still
    names that address. A task still asking for a value an earlier refusal named (`named`) is
    refused as well; setting one aside is not asking for it."""
    if table is None or not intent.filters:
        return
    entries = entity_table._Entries(table)
    blocks = {(f.field, str(f.value)) for f in intent.filters if f.op == "cidr"}
    stmt = _own_statement(intent)
    got = entity_table.judge(stmt, table, "ch")
    faults = [f for f in got["faults"]
              if f["code"] != "invented" and not (f["code"] == "pattern" and (f["column"], f["written"]) in blocks)]
    why = [_as_intent(f, entries) for f in faults]
    kinds = [f"ch.{f['code']}" for f in faults] + ["ch.invented"] * bool(got["invented"])
    asked = [c.value.lower() for c in case_literals.constraints(stmt, "ch") if c.polarity == case_literals.SELECT]
    again = [str(x) for x in named or () if any(case_literals._token_in(str(x), v) for v in asked)]
    invented = list(dict.fromkeys(got["invented"] + again))
    if invented:
        why.append(f"the intent names {', '.join(invented)}, which the entity table does not hold — ask "
                   f"about an entity it lists, by its id")
        kinds += ["ch.invented"] * bool(again)
    if why:
        raise IntentRefusalError("; ".join(dict.fromkeys(why)), invented=invented, kinds=list(dict.fromkeys(kinds)))


def compile_task_intent(task: dict, table: list | None = None, named: Any = ()) -> tuple[dict, list[str], list[str], list[str]]:
    """Validate and compile a Kira `tora_task` carrying `intent` into its bound `sql`. `named` are
    values an earlier refusal named: a task still naming one is refused."""
    t = dict(task)
    raw_intent = t.get("intent")
    try:
        if not isinstance(raw_intent, dict):
            raise ValueError("it is not an object")
        data = dict(raw_intent)
        if hypotheses.names_nothing(data.get("entity")) and not hypotheses.names_nothing(t.get("entity")):
            data["entity"] = t["entity"]
        intent = QueryIntent.model_validate(data)
        t["sql"] = compile_clickhouse(intent, table)
        _refuse_unheld(intent, table, named)
        if intent.when == "before" and not t.get("when"):
            t["when"] = "before"
        return t, [], [], []
    except IntentRefusalError as exc:
        return t, [str(exc)], exc.invented, exc.kinds
    except Exception as exc:  # noqa: BLE001 — invalid schema returns structured task refusal
        return t, [f"`intent` is invalid: {_why(exc)}"], [], ["task.invalid-intent"]


def dispatchable(revised: dict, why_not: str) -> tuple[dict, str]:
    """`(revised, why_not)` as Kira's one revision may be dispatched: a revision whose `sql` is
    empty is no revision, and the reason says so by name."""
    if revised and not str(revised.get("sql") or "").strip():
        return {}, "the revision compiled to no SQL statement, so nothing was dispatched"
    return revised, why_not


def compile_vera_step(step: dict, table: list | None, case_refs: Any = None) -> tuple[dict, str, dict | None]:
    """Compile a VERA `query_intent` step into `ch_sql` + compiled payload.

    Returns `(compiled_step, canonical_action, refusal_info_or_None)`.
    """
    raw_intent = step.get("intent")
    if not isinstance(raw_intent, dict):
        return step, "ch_sql", {"action": "ch_sql", "subject": "intent", "code": "invalid_intent", "why": _NO_INTENT}
    try:
        intent = QueryIntent.model_validate(raw_intent)
    except Exception as exc:  # noqa: BLE001 — structured validation refusal
        return step, "ch_sql", {
            "action": "ch_sql",
            "subject": str(raw_intent.get("table") or "events"),
            "code": "invalid_intent",
            "why": _why(exc),
        }
    try:
        sql = compile_clickhouse(intent, table, extra_held=case_refs)
        return dict(step, action="ch_sql", sql=sql), "ch_sql", None
    except IntentRefusalError as exc:
        code, why = "off_case_or_sensor", str(exc)
    except Exception as exc:  # noqa: BLE001 — compile refusal
        code, why = "invalid_intent", str(exc)
    return step, "ch_sql", {"action": "ch_sql", "subject": intent.entity or intent.table, "code": code, "why": why}
