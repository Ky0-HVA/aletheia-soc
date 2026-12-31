#!/usr/bin/env python3
"""Generate `python/_common/lake_schema.py` from the ONE place each schema is declared.

The agent image's build context is `python/`, so nothing at runtime can read `k8s/`. Every
component that needed the schema therefore re-declared it by hand, and the repair habit was to add
a gate per copy — which keeps each copy TRUTHFUL and leaves them MANY. Measured: the lake's 39
columns were spelled out again in `query_clickhouse.EVENT_COLUMNS` and again in Kira's prompt.

Generated, not hand-written, so there is one source and the copies cannot drift. Run by
`make build-agents` before the image is built, and the repository's lake-schema gate fails if the checked-in
file is stale. The process table (`{processes}`) is carried the same way: its columns were typed
into Kira's prompt and into `query_clickhouse` by hand.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ICEBERG = REPO / "k8s/01-storage/iceberg-init-job.yaml"
CLICKHOUSE = REPO / "k8s/04b-clickhouse/clickhouse-deployment.yaml"
OUT = REPO / "python/_common/lake_schema.py"
SINK = REPO / "k8s/03-pipeline/vector-sink-configmap.yaml"


def lake_columns() -> list[str]:
    """Every column of `soc.events`, in declaration order — `soc.agent_events_all` is `SELECT *`."""
    return re.findall(r'NestedField\(\s*\d+\s*,\s*"([a-z_][a-z0-9_]*)"',
                      ICEBERG.read_text(encoding="utf-8"))


def lake_kinds() -> dict:
    """Each lake column's type, as the DDL declares it: `string`, `long`, `timestamp` or `map`.

    A query built from a column NAME alone treats every column as a string, so a port compared as
    `dst_port = '443'` and a free-text column compared by equality both come out wrong. The type is
    in the same declaration as the name; carrying one without the other is how the lake fallback
    ended up keeping seven hand-written names out of thirty-nine."""
    return {name: kind.lower() for name, kind in re.findall(
        r'NestedField\(\s*\d+\s*,\s*"([a-z_][a-z0-9_]*)"\s*,\s*(\w+?)Type\(',
        ICEBERG.read_text(encoding="utf-8"))}


def process_columns() -> list[str]:
    """Every column of `soc.process_events`, in declaration order — `soc.agent_process_events`, the
    table an agent's `{processes}` reads, is `SELECT *` over it."""
    m = re.search(r"CREATE TABLE IF NOT EXISTS soc\.process_events\s*\((.*?)\)\s*ENGINE",
                  CLICKHOUSE.read_text(encoding="utf-8"), re.S)
    return re.findall(r"^\s*([a-z_][a-z0-9_]*)\s+[A-Za-z]", m.group(1), re.M) if m else []


def store_columns(table: str) -> list[str]:
    """Every column of a link store table (`soc.<table>`), in declaration order: its agent view is `SELECT *` over it."""
    m = re.search(rf"CREATE TABLE IF NOT EXISTS soc\.{table}\s*\((.*?)\)\s*ENGINE",
                  CLICKHOUSE.read_text(encoding="utf-8"), re.S)
    return re.findall(r"^\s*([a-z_][a-z0-9_]*)\s+[A-Za-z]", m.group(1), re.M) if m else []


def _mv_body(name: str) -> str:
    """The text of `soc.<name>`'s refreshable view, from its CREATE up to the next statement's end."""
    m = re.search(rf"CREATE MATERIALIZED VIEW soc\.{name}\b(.*?);\s*$",
                  CLICKHOUSE.read_text(encoding="utf-8"), re.S | re.M)
    return m.group(1) if m else ""


def _scan(text: str, start: int):
    """`(index, char, depth)` of `text` from `start`, outside single-quoted literals; `depth` counts the
    parentheses open before the character."""
    depth, quoted, i = 0, False, start
    while i < len(text):
        c = text[i]
        if quoted:
            if c == "\\":
                i += 1
            elif c == "'":
                quoted = False
        elif c == "'":
            quoted = True
        else:
            if c == ")":
                depth -= 1
            yield i, c, depth
            if c == "(":
                depth += 1
        i += 1


def view_columns(name: str) -> list[str]:
    """Every column of `soc.<name>` in select-list order — `soc.agent_<name>`, the table an agent's
    `{<name>}` reads, is `SELECT *` over it: each item's `AS` alias, or the bare column it names."""
    body = _mv_body(name)
    m = re.search(r"\bAS\s+SELECT\b", body, re.I)
    if not m:
        return []
    items, at = [], m.end()
    for i, c, depth in _scan(body, m.end()):
        if depth == 0 and (c == "," or re.match(r"\s+FROM\b", body[i:], re.I)):
            items.append(" ".join(body[at:i].split()))
            at = i + 1
            if c != ",":
                break
    out = []
    for it in items:
        a = re.search(r"\bAS\s+([a-z_][a-z0-9_]*)$", it, re.I)
        col = a.group(1) if a else it
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", col):
            raise SystemExit(f"gen-lake-schema: soc.{name} selects `{it}` with no column name — the view moved")
        out.append(col)
    return out


def view_produced_by(name: str, fn: str) -> list[str]:
    """The aliases in `soc.<name>`'s definition whose expression is a call of a function matching `fn`:
    an array from `groupUniqArray…`, a DateTime from `toDateTime`."""
    body, out = _mv_body(name), []
    for m in re.finditer(rf"\b(?:{fn})\s*\(", body):
        end = next((i + 1 for i, c, depth in _scan(body, m.end() - 1) if c == ")" and depth == 0), None)
        a = re.match(r"\s+AS\s+([a-z_][a-z0-9_]*)", body[end:], re.I) if end else None
        if a:
            out.append(a.group(1))
    return out


NEVER_WRITTEN = ("metadata",)
PROCESS_BOOKKEEPING = ("tenant_id", "updated_at")
PROCESS_ALIASES = {"parent_pid": "ppid", "time": "first_seen", "ts": "first_seen",
                   "severity_id": "max_severity"}
GATEWAY = REPO / "k8s/03-pipeline/vector-gateway-configmap.yaml"
_GATEWAY_TARGETS = ("src_ip", "dst_ip", "hostname", "user_name", "cmd_line", "process_name",
                    "parent_process_name", "process_path", "parent_cmd_line", "file_path", "file_hash",
                    "process_hash", "reg_key", "reg_value", "dns_query", "url_path", "url_query",
                    "http_method", "http_status", "http_user_agent", "http_referer", "src_port", "dst_port",
                    "process_pid", "parent_pid", "wmi_target", "dst_hostname", "src_hostname", "bytes_in",
                    "bytes_out", "actor_user", "target_user", "logon_type")
_GATEWAY_SET = re.compile(r'^\s*\.([a-z_][a-z0-9_]*)\s*=\s*(.+?)\s*$')
_GATEWAY_LOCAL = re.compile(r'^\s*([a-z_][a-z0-9_]*)\s*=\s*(.+?)\s*$')
_GATEWAY_GUARD = re.compile(r'^if\s+(.+?)\s*!=\s*null\s*\{.*\}\s*else\s*\{\s*null\s*\}$')
_GATEWAY_FROM = re.compile(r'^(?:(?:to_)?string!?\(\s*)?\.([A-Za-z][\w.]*)\s*\)?$')


def _vendor_word(word: str) -> bool:
    """A field name only a vendor spells — `SourceIp`, `client_ip`, `host.name` — never a plain word
    (`agent`, `device`, `Computer`) a statement may write for something else."""
    return any(c.isupper() for c in word[1:]) or any(c in "_.0123456789" for c in word)


def gateway_fields(names) -> dict:
    """{vendor field, lower case: column} — each field a gateway mapper copies whole into one of
    `_GATEWAY_TARGETS` (`.src_ip = string(.SourceIp) ?? null`, each field of a `??` chain), by its path
    and by its last segment, each only when a vendor spells it (`_vendor_word`). A word that reaches two
    columns, or that is itself a column (`names`), is left out."""
    import yaml
    doc = yaml.safe_load(GATEWAY.read_text(encoding="utf-8"))
    seen: dict = {}
    for t in (yaml.safe_load(doc["data"]["vector.yaml"]).get("transforms") or {}).values():
        local: dict = {}
        for line in str((t or {}).get("source") or "").splitlines() if isinstance(t, dict) else ():
            lm = _GATEWAY_LOCAL.match(line)
            if lm:
                local[lm.group(1)] = lm.group(2)
            m = _GATEWAY_SET.match(line)
            if not m or m.group(1) not in _GATEWAY_TARGETS:
                continue
            g = _GATEWAY_GUARD.match(m.group(2))
            expr = local.get(g.group(1).strip(), g.group(1)) if g else m.group(2)
            for alt in re.split(r"\?\?|\|\|", expr):
                src = _GATEWAY_FROM.match(alt.strip())
                for word in {src.group(1), src.group(1).rsplit(".", 1)[-1]} if src else ():
                    if _vendor_word(word):
                        seen.setdefault(word.lower(), set()).add(m.group(1))
    taken = {str(n).lower() for n in names}
    return {w: next(iter(cols)) for w, cols in sorted(seen.items()) if len(cols) == 1 and w not in taken}


RECENT_KEY = ("tenant_id", "event_id", "time", "ingest_ts")
RECENT_TYPES = {"string": "Nullable(String)", "long": "Nullable(Int64)", "timestamp": "DateTime64(6, 'UTC')",
                "map": "Map(String, String)"}
RECENT_OWN = (("sink_id", "String"),)
_BLOCK = r"(?m)^(?P<pad>[ \t]*)(?P<mark>(?:--|#) GENERATED {name}: begin[^\n]*)\n.*?^[ \t]*(?:--|#) GENERATED {name}: end"


def recent_types() -> dict:
    """Each `soc.events_recent` column's ClickHouse type, in the lake's order, then the table's own columns."""
    kinds, out = lake_kinds(), {}
    for col in lake_columns():
        kind = RECENT_TYPES[kinds[col]]
        if col in RECENT_KEY and kind.startswith("Nullable("):
            kind = kind[len("Nullable("):-1]
        out[col] = kind + (" CODEC(ZSTD(3))" if col == "raw" else "")
    return {**out, **dict(RECENT_OWN)}


def recent_blocks() -> dict:
    """The generated text of each marked block, by block name."""
    types, kinds = recent_types(), lake_kinds()
    own = {c for c, _t in RECENT_OWN}
    later = [c for c in types if c not in RECENT_KEY and c not in own]
    written = [c for c in lake_columns() if c not in NEVER_WRITTEN]
    return {
        "events_recent columns": [f"{c} {t}," for c, t in types.items()],
        "events_recent added columns": [f"ALTER TABLE soc.events_recent ADD COLUMN IF NOT EXISTS {c} {types[c]};"
                                        for c in later],
        "events_recent kinds": ["kinds = {"] + [f'  "{c}": "{kinds[c]}",' for c in written] + ["}"],
    }


def _fill(text: str, name: str, lines: list, where: str) -> str:
    """`text` with the block `name` holding `lines`, at the indentation of its begin marker."""
    pattern = re.compile(_BLOCK.format(name=re.escape(name)), re.S)
    if len(pattern.findall(text)) != 1:
        raise SystemExit(f"gen-lake-schema: {where} does not hold one `GENERATED {name}: begin … end` block")

    def put(m):
        pad, lead = m.group("pad"), m.group("mark").split(" GENERATED ")[0]
        return "\n".join([pad + m.group("mark"), *(pad + ln for ln in lines), f"{pad}{lead} GENERATED {name}: end"])
    return pattern.sub(put, text, count=1)


def render_recent() -> dict:
    """{manifest: its text with the generated blocks current}."""
    blocks = recent_blocks()
    ddl, sink = CLICKHOUSE.read_text(encoding="utf-8"), SINK.read_text(encoding="utf-8")
    for name in ("events_recent columns", "events_recent added columns"):
        ddl = _fill(ddl, name, blocks[name], CLICKHOUSE.name)
    return {CLICKHOUSE: ddl, SINK: _fill(sink, "events_recent kinds", blocks["events_recent kinds"], SINK.name)}


def render() -> str:
    lake = lake_columns()
    kinds = lake_kinds()
    procs = process_columns()
    idents, assets = view_columns("identities"), view_columns("assets")
    sightings, coverage = store_columns("value_sightings"), store_columns("source_coverage")
    if "value" not in sightings or "kind" not in coverage:
        raise SystemExit("gen-lake-schema: read no columns of soc.value_sightings / soc.source_coverage — the DDL moved")
    views = idents + assets
    arrays = [c for c in dict.fromkeys(views) if c in
              set(view_produced_by("identities", r"groupUniqArray\w*|tupleElement")
                  + view_produced_by("assets", r"groupUniqArray\w*|tupleElement"))]
    stamps = [c for c in dict.fromkeys(views) if c in
              set(view_produced_by("identities", "toDateTime") + view_produced_by("assets", "toDateTime"))]
    if len(idents) < 4 or len(assets) < 4 or "user_key" not in idents or "device_key" not in assets:
        raise SystemExit("gen-lake-schema: read no columns of soc.identities / soc.assets — the views moved")
    if not {"ips", "ip_first_seen", "ip_last_seen"} <= set(assets) or "ips" not in arrays:
        raise SystemExit("gen-lake-schema: soc.assets has no `ips` array with its `ip_first_seen`/`ip_last_seen` "
                         "— the view moved, and IDENTITY_ASSET_DOC would name columns it lacks")
    if set(kinds) != set(lake):
        raise SystemExit("gen-lake-schema: a lake column has no readable type — the DDL moved")
    if not lake or len(procs) < 5:
        raise SystemExit("gen-lake-schema: read no columns — the declarations moved, refusing to "
                         "write a file that would be confidently empty")
    if not set(PROCESS_ALIASES.values()) <= set(procs) or set(PROCESS_ALIASES) & set(procs):
        raise SystemExit("gen-lake-schema: PROCESS_ALIASES must map names soc.process_events lacks onto "
                         "columns it has — the declaration is stale")
    if not set(PROCESS_BOOKKEEPING) <= set(procs):
        raise SystemExit("gen-lake-schema: PROCESS_BOOKKEEPING names a column soc.process_events no "
                         "longer has — the declaration is stale")
    gateway = gateway_fields(set(lake) | set(procs))
    if not set(_GATEWAY_TARGETS) <= set(lake) or len(gateway) < 20:
        raise SystemExit("gen-lake-schema: the gateway's field names were not read — the mappers moved, or "
                         "_GATEWAY_TARGETS names a column the lake lacks")

    def block(names: list[str], per: int = 5) -> str:
        rows = [", ".join(f'"{n}"' for n in names[i:i + per]) for i in range(0, len(names), per)]
        return "\n".join("    " + r + "," for r in rows)

    def mapping(d: dict, per: int = 4) -> str:
        items = [f'"{k}": "{d[k]}"' for k in sorted(d)]
        rows = [", ".join(items[i:i + per]) for i in range(0, len(items), per)]
        return "\n".join("    " + r + "," for r in rows)

    return f'''"""GENERATED by `scripts/gen-lake-schema.py` — do not hand-edit.

The schema lives in `k8s/01-storage/iceberg-init-job.yaml` (the lake) and
`k8s/04b-clickhouse/clickhouse-deployment.yaml` (the process table, the identities and the assets). None is in the agent image's
build context, so this module carries them in. The repository's lake-schema gate fails when it is stale.
"""

# `soc.events` — every column, in declaration order. `soc.agent_events_all` is `SELECT *`.
EVENT_COLUMNS = (
{block(lake)}
)

# `soc.process_events` — every column, in declaration order. `{{processes}}` reads
# `soc.agent_process_events`, which is `SELECT *`.
PROCESS_COLUMNS = (
{block(procs)}
)
# Process-table columns no question names: the view scopes the tenant, and `updated_at` is the
# ReplacingMergeTree version, not an observation.
PROCESS_BOOKKEEPING = {tuple(PROCESS_BOOKKEEPING)!r}
# Names a `{{processes}}` statement may write that the lake tool rewrites onto these columns.
PROCESS_ALIASES = {{{mapping(PROCESS_ALIASES).strip()}}}
PROCESS_COLUMNS_DOC = ", ".join(c for c in PROCESS_COLUMNS if c not in PROCESS_BOOKKEEPING)

# `soc.identities` (each tenant's persons) and `soc.assets` (its machines by short
# hostname, item 11), each in select-list order. `{{identities}}` and `{{assets}}` read
# `soc.agent_identities` / `soc.agent_assets`, which are `SELECT *`.
IDENTITY_COLUMNS = (
{block(idents)}
)
ASSET_COLUMNS = (
{block(assets)}
)
# `soc.value_sightings` and `soc.source_coverage`, in declaration order: `{{sightings}}` and
# `{{coverage}}` read `soc.agent_value_sightings` / `soc.agent_source_coverage`, which are `SELECT *`.
SIGHTING_COLUMNS = (
{block(sightings)}
)
COVERAGE_COLUMNS = (
{block(coverage)}
)
# Their array columns (asked with `has(col, 'value')`) and their DateTime ones.
VIEW_ARRAY_COLUMNS = {tuple(arrays)!r}
VIEW_DATETIME_COLUMNS = {tuple(stamps)!r}
IDENTITY_COLUMNS_DOC = ", ".join(c for c in IDENTITY_COLUMNS if c != "tenant_id")
ASSET_COLUMNS_DOC = ", ".join(c for c in ASSET_COLUMNS if c != "tenant_id")
IDENTITY_ASSET_DOC = (
    "{{identities}} — one row per person of this tenant over the last 14 days: " + IDENTITY_COLUMNS_DOC
    + ". {{assets}} — one row per machine, `device_key` its short hostname: " + ASSET_COLUMNS_DOC + ". "
    + ", ".join(VIEW_ARRAY_COLUMNS) + " are arrays — ask has(col, 'value'); "
    + ", ".join(VIEW_DATETIME_COLUMNS) + " are DateTime. `user_key` is the person behind every spelling "
    "of an account (`CORP\\\\x`, `x@corp.example`, `x`), the same value as the `user_key` column of {{events}}. "
    "`user_key_basis` is how sure that link is: `uid` (an SID or IdP id), `upn`, `netbios` are observed; "
    "`name` is INFERRED — a bare name given the tenant's domain, which may join two people — and must be "
    "said so wherever it carries a conclusion; `local` is one machine's own account. `ips` are the addresses a "
    "machine reported as its OWN (the `device_ip` column of {{events}}); `ip_first_seen` and `ip_last_seen` run "
    "parallel to `ips` — the n-th is when the n-th address was first and last reported — and an address can "
    "move between machines over time (DHCP).")

# Each lake column's DDL type: string, long, timestamp or map.
COLUMN_KINDS = {{
{mapping(kinds)}
}}

# A vendor's own field name, lower case, and the column the gateway's mappers copy it into
# (`k8s/03-pipeline/vector-gateway-configmap.yaml`): what a statement naming `SourceIp` meant.
GATEWAY_FIELDS = {{
{mapping(gateway)}
}}

# Lake columns no writer fills — the sink leaves them NULL; check-lake-schema proves it against the sink.
NEVER_WRITTEN = {tuple(NEVER_WRITTEN)!r}

EVENT_COLUMNS_DOC = ", ".join(c for c in EVENT_COLUMNS if c not in NEVER_WRITTEN)
# ClickHouse reads each key argument as one name, dots and all: a dotted path in one argument asks a
# key nobody wrote, and the filter reads '' on every row (case #224, lab 10-23).
RAW_KEYS_DOC = ("A key nested in `raw` takes one argument per level: JSONExtractString(raw, 'annotations', "
                "'authorization.k8s.io/decision'). One argument holding dots names one key spelled with "
                "those dots, and reads '' on every row.")
# What an agent needs to write a query that type-checks, derived from the DDL types above.
COLUMN_TYPES_DOC = (
    ", ".join(f"`{{c}}`" for c, k in COLUMN_KINDS.items() if k == "timestamp") + " are DateTime; "
    + ", ".join(c for c, k in COLUMN_KINDS.items() if k == "long") + " are integers; every other "
    "column is a string that may be NULL — wrap it in ifNull(col, '') before splitByChar, arrays or "
    "has(). Never written, always empty (search `raw` instead): " + ", ".join(NEVER_WRITTEN) + ". "
    "`protocol` is the TRANSPORT in lowercase (`tcp`, `udp`, `icmp`), never the application: a DNS "
    "question reads `dns_query` or `dst_port = 53`, never `protocol = 'DNS'`. " + RAW_KEYS_DOC)
'''


def main() -> int:
    body, recent = render(), render_recent()
    stale = [p for p, text in recent.items() if p.read_text(encoding="utf-8") != text]
    if "--check" in sys.argv:
        have = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        for p in ([OUT] if have != body else []) + stale:
            print(f"  ❌ {p.relative_to(REPO)} is STALE — the schema moved and "
                  + ("the image would carry the old one." if p == OUT else "soc.events_recent or its writer would "
                     "keep the old columns.") + "\n     Regenerate: python3 scripts/gen-lake-schema.py")
        if have != body or stale:
            return 1
        print(f"  ✓ {OUT.relative_to(REPO)} matches the declarations it is generated from, and so do "
              f"soc.events_recent and its writer")
        return 0
    OUT.write_text(body, encoding="utf-8")
    print(f"  wrote {OUT.relative_to(REPO)}")
    for p in stale:
        p.write_text(recent[p], encoding="utf-8")
        print(f"  wrote the generated blocks of {p.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
