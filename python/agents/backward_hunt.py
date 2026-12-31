"""The backward hunt: the way in, when it is older than every statement the playbook checks read.

Every check is bound by the 72 h look-back (`entity_scope.WINDOW_BEFORE_H`), so a webshell planted five months before
the first alert is outside each one, and the report names that alert as the entry. When the chain's first stage shows
nothing, code takes the strong values the case already holds (a file's hash, its path and writing process, the URI of a
shell, an account the attacker created, the address of its channel) and asks the lake for each, across the whole
retention: hot and the WORM archive through the agents' views, never the recent-events table's few days.

  * A statement is exact-value and bounded: `{value}` is equality or membership, `{span}` the time before the first
    alert, narrowed to the days `soc.value_sightings` names where it holds the value; every unit costs one of the case's
    check tasks (`dispatch`). Code writes each one; no model does.
  * A MATCH is decided here (`judge`), never by a model: the same hash, the same path and writing process on one
    machine, or the same request pattern, with one log line on each side. An older line that fails it (the same name,
    another writer) is a sighting, which bears on the other reading of the pair; one that does not say enough to tell
    is `undecided`.
  * A source not collected at that time is BLIND (`soc.source_coverage`): nothing says the value was not there.
  * On a match, or a line left undecided, the matrix opens the pair `earlier way in through X` and `old legitimate or
    unrelated`; on sightings alone, only the second (`matrix_part`). Neither competes for the verdict, and the report
    states the dwell time and the detection gap (`incident_report`).

Nothing here touches a case's membership: an incident's container is chosen by when it opened, whatever older evidence
turns up. Pure but for what `run` asks; every value it writes into a statement is a literal.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import timedelta

from agents import (attack_chains, case_literals, checks, entity_scope, entity_table, host_key, incident_report,
                    infrastructure)

DOMAIN = "backward_hunt"
KIND = "value"
ROLLUP, COVERAGE = f"{DOMAIN}.seen_values", f"{DOMAIN}.coverage"
HASH, PATH, URI, ACCOUNT, ADDRESS = "hash", "path", "uri", "account", "address"
ORDER = (HASH, PATH, URI, ACCOUNT, ADDRESS)
CHECK_OF = {HASH: f"{DOMAIN}.file_hash", PATH: f"{DOMAIN}.file_path", URI: f"{DOMAIN}.request",
            ACCOUNT: f"{DOMAIN}.account", ADDRESS: f"{DOMAIN}.address"}
ROLLUP_TYPES = {HASH: ("hash",), ADDRESS: ("ip_external", "domain")}
KINDS = {HASH: ("1001", "1007", "2004"), PATH: ("1001", "2004"), URI: ("4002",), ACCOUNT: ("3001", "3002", "3005", "2004"),
         ADDRESS: ("4001", "4003")}
SAME_HASH, SAME_PATH_WRITER, SAME_REQUEST, SAME_CONNECTION, ACCOUNT_CREATED = (
    "same_hash", "same_path_writer", "same_request", "same_connection", "account_created")
VECTOR_OF = {SAME_REQUEST: "web", SAME_PATH_WRITER: "web", ACCOUNT_CREATED: "account"}
GAP_READERS = {HASH: ("first_seen_binary_on_host",), PATH: ("webshell_or_startup_file_write", "webserver_exploited_to_shell"),
               URI: (), ACCOUNT: ("fail_then_create_user", "ad_new_account_to_priv_group"),
               ADDRESS: ("c2_beacon_periodic", "tunnel_tool_use")}
BACKFILL_AFTER = timedelta(hours=24)
EARLIER, UNRELATED = "K6-A", "K6-B"
READY, NOT_NEEDED, NOT_FIRST, NO_VALUE, NO_TIME, RAN = "ready", "not needed", "not the first", "no value", "no time", "ran"
FOUND, NONE_SEEN, BLIND, PARTIAL, UNREAD = "found", "not seen", "BLIND", "partly BLIND", "not read"
_EMPTY_FILE = ("md5:d41d8cd98f00b204e9800998ecf8427e", "sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709",
               "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
_SYSTEM = re.compile(r"^(?:[a-z]:\\windows\\(?:system32|syswow64|winsxs|servicing)\\|[a-z]:\\program files( \(x86\))?\\windows"
                     r"|/(?:usr/)?(?:s?bin|lib(?:64)?)/)", re.I)
_TEMP = re.compile(r"(?:\\windows\\temp\\|\\appdata\\|\\users\\public\\|^/tmp/|^/var/tmp/|^/dev/shm/)", re.I)
_OK_STATUS = re.compile(r"^2\d\d$")
_WRITE_RULES = re.compile(r"^(?:win_eid_11|win_eid_15|fim-)", re.I)
_LIMIT = re.compile(r"\bLIMIT\s+(\d+)\s*$", re.I)
PATTERN_WORDS = re.compile(r"\b(?:i?like|match|position\w*|multisearch\w*|startswith|endswith|extract\w*|replace\w*)\b", re.I)


def _dom() -> dict:
    return checks.backward_domain(DOMAIN)


def _fmt(t) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S")


def _ts(value):
    return entity_scope.parse_ts(value) if value not in (None, "") else None


def _lookback() -> timedelta:
    return timedelta(days=int(_dom().get("lookback_days") or 365))


def _real(v) -> str:
    s = "" if v is None or isinstance(v, (bool, dict, list)) else str(v).strip()
    return "" if s.lower() in case_literals.NOT_A_VALUE else s



def _records(alert: dict) -> list:
    a = alert if isinstance(alert, dict) else {}
    return [a] + [m for m in a.get("campaign_member_alerts") or [] if isinstance(m, dict)]


def first_stage(alert: dict, results) -> str:
    """"" when the chain's first stage has no evidence of a way in, else what shows one: an entry check that answered
    with what shows it worked (`incident_report.ENTRY_CHECKS`), or a record of a detection that reads the way in itself.
    A shell under a web worker declares the stage and shows what it led to (`incident_report.EFFECT_DETECTIONS`): the
    request or the file that made it possible is what is missing."""
    for r in results or []:
        spec = incident_report.ENTRY_CHECKS.get(r.get("check")) if isinstance(r, dict) else None
        if spec and r.get("status") == "answered":
            got = (r.get("facts") or {}).get(f"{r['check']}.{spec['fact']}")
            if got and (not isinstance(got, (int, float)) or got > 0):
                return f"`{r['check']}` answered {got!r} on {r.get('entity')}"
    for rec in _records(alert):
        codes = set(attack_chains.tactics_of(rec))
        det = attack_chains._detection(rec)
        if incident_report.ENTRY in codes and det not in incident_report.EFFECT_DETECTIONS:
            return f"`{det}` reads the way in itself"
    return ""


def _view_first(view) -> tuple:
    """(the earliest event time of the host view's rows, their case), (None, None) for none."""
    best, cid = None, None
    for r in (view or {}).get("rows") or [] if isinstance(view, dict) else []:
        t = _ts(r.get("event_first")) or _ts(r.get("time"))
        if t is not None and (best is None or t < best):
            best, cid = t, r.get("case_id") or r.get("incident_case_id")
    return best, cid



def _strong_path(path: str) -> bool:
    """A path that names what was planted: not the system's own binaries, and under a web root or a temp directory."""
    p = str(path or "").strip()
    if not p or _SYSTEM.search(p):
        return False
    low = p.lower()
    webroot = any(checks._marker_hit(m, low) for m in checks.list_values("web_paths", "marker"))
    return webroot or bool(_TEMP.search(p))


def _script(path: str) -> bool:
    low = str(path or "").lower().split("?", 1)[0]
    return any(low.endswith(str(m).lower()) for m in checks.list_values("web_scripts", "marker"))


def _public(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_global
    except ValueError:
        return False


def _line_of(row: dict, source: str, task=None) -> dict:
    """One collected line, as the report cites it: when, which event, which machine, which rule, and the row whole."""
    keep = {k: v for k, v in row.items() if k != "raw" and isinstance(v, (str, int, float)) and not isinstance(v, bool)
            and str(v).strip()}
    t = row.get("time") or row.get("event_time") or row.get("first_seen")
    return {"time": str(t) if t not in (None, "") else "", "event_id": str(row.get("event_id") or ""),
            "host": str(row.get("hostname") or ""), "rule_id": str(row.get("rule_id") or ""), "row": keep,
            "source": source, **({"task_id": task} if task else {})}


def _add(found: dict, kind: str, value: str, line: dict, host: str = "", **more) -> None:
    v = str(value).strip()
    key = (kind, v.lower(), host_key.key_of(host) if kind != HASH else "")
    t = _ts(line.get("time"))
    if t is None:
        return
    was = found.get(key)
    if was is None or t < _ts(was["later"]["time"]):
        hosts = (was or {}).get("hosts") or []
        found[key] = {"kind": kind, "value": v, "host": host, "later": line, "hosts": hosts, **more}
    if host and host not in found[key]["hosts"]:
        found[key]["hosts"].append(host)


def _from_event(found: dict, e: dict, source: str, c2: bool) -> None:
    own = _real(e.get("device_ip"))
    host = _real(e.get("hostname")) or own
    line = _line_of(e, source)
    fh, ph, path = _real(e.get("file_hash")).lower(), _real(e.get("process_hash")).lower(), _real(e.get("file_path"))
    writer = _real(e.get("process_name")) or _real(e.get("written_by"))
    wrote = (bool(_WRITE_RULES.match(str(e.get("rule_id") or ""))) or str(e.get("class_uid") or "") == "1001"
             or bool(_real(e.get("written_by"))))
    if fh and fh not in _EMPTY_FILE and wrote:
        _add(found, HASH, fh, line, host)
    if ph and ph not in _EMPTY_FILE and _strong_path(_real(e.get("process_path"))):
        _add(found, HASH, ph, line, host)
    if path and writer and wrote and host and _strong_path(path):
        _add(found, PATH, path.lower(), line, host, writer=writer.lower(), address=own)
    url, method = _real(e.get("url_path")), _real(e.get("http_method")).lower()
    if url and method and host and _script(url) and _OK_STATUS.match(str(e.get("http_status") or "")):
        _add(found, URI, url, line, host, method=method, src_ip=_real(e.get("src_ip")), agent=_real(e.get("http_user_agent")),
             address=own)
    target = _real(e.get("target_user"))
    if target and str(e.get("rule_id") or "") in _created_rules() and not target.endswith("$"):
        _add(found, ACCOUNT, target.lower(), line, host, uid=_real(e.get("target_uid")))
    dst, query = _real(e.get("dst_ip")), _real(e.get("dns_query")).lower()
    if c2 and dst and host and _public(dst):
        _add(found, ADDRESS, dst, line, host, port=_real(e.get("dst_port")))
    common = [str(d).lower() for d in checks.list_values("common_destinations", "domain")]
    if c2 and query and host and not any(query == d or query.endswith("." + d) for d in common):
        _add(found, ADDRESS, query, line, host, port="")


def _created_rules() -> tuple:
    return tuple(str(x) for x in _dom().get("created_rules") or ())


def _rows_of(result: dict) -> list:
    got = (result.get("out") or {}).get("check_rows") if isinstance(result.get("out"), dict) else None
    cols = [str(c) for c in (got or {}).get("columns") or []]
    return [x if isinstance(x, dict) else dict(zip(cols, x)) for x in (got or {}).get("rows") or []]


def _from_results(found: dict, results) -> None:
    for r in results or []:
        if not isinstance(r, dict) or r.get("status") != "answered":
            continue
        cid, entity = str(r.get("check") or ""), str(r.get("entity") or "")
        for row in _rows_of(r):
            line = _line_of(dict(row, hostname=row.get("hostname") or entity), f"`{cid}`", r.get("task_id"))
            if cid in ("web_attack.webroot_writes", "tool.downloads"):
                path, writer, fh = _real(row.get("file_path")), _real(row.get("process_name")), _real(row.get("file_hash")).lower()
                if path and writer and entity and _strong_path(path):
                    _add(found, PATH, path.lower(), line, entity, writer=writer.lower())
                if fh and fh not in _EMPTY_FILE:
                    _add(found, HASH, fh, line, entity)
            elif cid == "tool.binaries":
                ph = _real(row.get("process_hash")).lower()
                if ph and ph not in _EMPTY_FILE and _strong_path(_real(row.get("process_path"))):
                    _add(found, HASH, ph, line, entity)
            elif cid == "persistence.local_accounts":
                target = _real(row.get("target_user"))
                if target and str(row.get("rule_id") or "") in _created_rules() and not target.endswith("$"):
                    _add(found, ACCOUNT, target.lower(), line, entity, uid="")
            elif cid == "network.steady_destinations":
                dst = _real(row.get("dst_ip"))
                if dst and _public(dst) and entity:
                    _add(found, ADDRESS, dst, line, entity, port=_real(row.get("dst_port")))


def values(alert: dict, results=None, tenant: str = "") -> list:
    """The strong values the case's own records and its answered checks hold, one per value (and machine, for all but a
    hash, which is the file's wherever it is), the kinds in `ORDER`, each with the earliest line that holds it. Never a
    placeholder, the system's own binaries, an empty file's hash, or the estate's infrastructure."""
    found: dict = {}
    for rec in _records(alert):
        c2 = "TA0011" in attack_chains.tactics_of(rec)
        evs = [e for e in entity_scope.triggering_events(rec) if isinstance(e, dict) and e is not rec]
        evs += [e for e in rec.get("contributing_events") or [] if isinstance(e, dict)]
        for e in [rec] + evs:
            _from_event(found, e, "the case's own event", c2)
    _from_results(found, results)
    written = {_base_name(v["value"]) for v in found.values() if v["kind"] == PATH}
    out = [v for v in found.values() if not (v["kind"] == ADDRESS and infrastructure.role_of(v["value"], tenant))
           and not (v["kind"] == URI and v.get("method") != "post" and _base_name(v["value"]) not in written)]
    return sorted(out, key=lambda v: (ORDER.index(v["kind"]), v["later"]["time"]))



def _on_machine(names, addresses) -> str:
    """A machine by every name its lines were seen under, and by its own address: exact values
    (`entity_scope.on_machine`, the clause one machine's account is asked with too)."""
    return entity_scope.on_machine(names, addresses)


def value_condition(v: dict) -> str:
    """The exact condition of one value: equality or membership on the columns that hold it, on its machine where the
    same text on another machine is another thing. "" when it cannot be asked."""
    lit = entity_table.sql_literal(v["value"])
    kind = v["kind"]
    machine = _on_machine(v.get("hosts") or [v.get("host")], [v.get("address")]) if kind != HASH else ""
    if kind == HASH:
        return (f"(lower(file_hash) = {lit} OR lower(process_hash) = {lit} "
                f"OR has(splitByChar(' ', ifNull(obs_hash, '')), {lit}))")
    if not machine:
        return ""
    if kind == PATH:
        return f"lower(file_path) = {lit} AND {machine}"
    if kind == URI:
        return f"url_path = {lit} AND {machine}"
    if kind == ACCOUNT:
        uid = f" OR target_uid = {entity_table.sql_literal(v['uid'])}" if v.get("uid") else ""
        return f"(lower(target_user) = {lit}{uid}) AND {machine}"
    return f"(dst_ip = {lit} OR lower(dns_query) = {lit}) AND {machine}" if kind == ADDRESS else ""


def _span_sql(lo, hi) -> str:
    return f"time >= '{_fmt(lo)}' AND time < '{_fmt(hi)}'"


def _days_sql(lo, hi) -> str:
    """The daily rollups' days from `lo`'s through `hi`'s: a rollup that has not reached the first alert's own day says
    nothing of the days before it."""
    return f"day >= '{lo.date()}' AND day < '{hi.date() + timedelta(days=1)}'"


def render(check_id: str, value_sql: str, span_sql: str) -> dict:
    """{"ch": statement} or {"why": reason}: the check's statement with its value and span, held to the lake channel's
    standard phraseology as every statement code writes is."""
    c = checks.check_named(check_id)
    stmt = str(c.get("sql") or "").strip()
    if not stmt or not value_sql or not span_sql:
        return {"why": "nothing to ask it by"}
    stmt = stmt.replace("{value}", value_sql).replace("{span}", span_sql)
    say = case_literals.phraseology(stmt, checks.LAKE_COLUMNS)
    return {"why": f"outside the lake's standard phraseology — {say}"} if say else {"ch": stmt}


def problems_of_statement(statement: str) -> list:
    """Why a K6 statement is not exact-value and bounded, [] when it is: no pattern anywhere, a time bound, one of the
    agents' tables, a LIMIT."""
    bad = []
    bare = re.sub(r"'(?:[^'\\]|\\.|'')*'", "''", str(statement or ""))
    if PATTERN_WORDS.search(bare):
        bad.append(f"a pattern in `{PATTERN_WORDS.search(bare).group()}`: every value is asked exactly")
    if "%" in bare or re.search(r"\braw\b", bare):
        bad.append("reads `raw` or a wildcard: every value is asked of the column that holds it")
    if not re.search(r"\b(?:time|first_seen|day)\s*>=\s*''", bare) or not re.search(r"\b(?:time|first_seen|day)\s*<\s*''", bare):
        bad.append("no time bound on both sides")
    if not re.search(r"\bFROM\s+\{(?:events|sightings|coverage)\}", bare):
        bad.append("reads none of {events}, {sightings} or {coverage}")
    m = _LIMIT.search(bare.strip())
    if not m or int(m.group(1)) > 200:
        bad.append("no LIMIT of at most 200")
    return bad



def _base_name(v) -> str:
    return re.split(r"[\\/]", str(v or "").strip().lower())[-1]


def _both_lines(later: dict, older: dict) -> str:
    """"" when each side is a collected line of its own and the older comes first, else why not."""
    for name, ln in (("the case's side", later), ("the older side", older)):
        if not isinstance(ln, dict) or _ts(ln.get("time")) is None or not (ln.get("event_id") or ln.get("rule_id") or ln.get("row")):
            return f"{name} cites no log line"
    if _ts(older["time"]) >= _ts(later["time"]):
        return "the older line is not before the case's"
    if older.get("event_id") and older.get("event_id") == later.get("event_id"):
        return "both sides cite one event"
    return ""


def judge(v: dict, older: dict, spread: int = 0, clients: int = 0) -> dict:
    """One older line of a value as code reads it: `{"match", "rule", "why", "value", "kind", "later", "older"}`.
    `match` only for the same hash, the same path and writing process on one machine, the same request pattern, the
    same channel from one machine, or the account's own creation, with one line on each side. `spread`: how many
    machines hold a hash; `clients`: how many clients asked the path. A line that fails says why: it is a sighting, and
    `undecided` when the line lacks what the comparison reads, so nothing says it is harmless."""
    later = v.get("later") or {}
    out = {"match": False, "rule": "", "why": "", "value": v.get("value"), "kind": v.get("kind"), "later": later,
           "older": older}
    why = _both_lines(later, older)
    if why:
        return dict(out, why=why, undecided=why.endswith("cites no log line"))
    row = older.get("seen") or {}
    same_machine = host_key.key_of(older.get("host")) in {host_key.key_of(h) for h in v.get("hosts") or [v.get("host")]}
    kind = v.get("kind")
    if kind == HASH:
        want = str(v["value"]).lower()
        held = {str(row.get(k) or "").lower() for k in ("written_hash", "ran_hash")}
        if want not in held:
            return dict(out, undecided=True, why="the line holds the hash under another algorithm or column than the two compared")
        rare = int(_dom().get("rare_hosts") or 3)
        if spread > rare:
            return dict(out, why=f"the hash is on {spread} machines, more than {rare}: software the estate runs, not "
                                 f"this intrusion's file")
        return dict(out, match=True, rule=SAME_HASH)
    if not same_machine:
        return dict(out, why=f"another machine, `{older.get('host') or '—'}`")
    if kind == PATH:
        if str(row.get("path") or "").lower() != str(v["value"]).lower():
            return dict(out, why="another path")
        writer, was = _base_name(row.get("writer")), _base_name(v.get("writer"))
        if not writer or not was:
            return dict(out, undecided=True, why="a side does not say which process wrote it")
        if writer != was:
            return dict(out, why=f"another writer: `{writer}`, not `{was}`, so another file of that name")
        return dict(out, match=True, rule=SAME_PATH_WRITER)
    if kind == URI:
        if str(row.get("url_path") or "") != str(v["value"]) or str(row.get("method") or "").lower() != str(v.get("method") or "").lower():
            return dict(out, why="another path or method")
        src, agent = str(row.get("src_ip") or ""), str(row.get("http_user_agent") or "")
        if src and src == v.get("src_ip"):
            return dict(out, match=True, rule=SAME_REQUEST)
        if agent and agent == v.get("agent") and clients <= int(_dom().get("rare_hosts") or 3):
            return dict(out, match=True, rule=SAME_REQUEST)
        if not (src and v.get("src_ip") and agent and v.get("agent")):
            return dict(out, undecided=True, why="the client or its agent is not on both sides to compare")
        return dict(out, why="another client, and no agent only a few clients share: the page's ordinary use")
    if kind == ACCOUNT:
        if str(row.get("rule_id") or older.get("rule_id") or "") not in _created_rules():
            return dict(out, why="the account's activity, not its creation")
        return dict(out, match=True, rule=ACCOUNT_CREATED)
    if kind == ADDRESS:
        same = str(row.get("dst_ip") or "") == str(v["value"]) or str(row.get("query") or "") == str(v["value"]).lower()
        port = str(row.get("dst_port") or "")
        if not same:
            return dict(out, why="another address or name")
        if v.get("port") and port and port != str(v["port"]):
            return dict(out, undecided=True, why=f"the same address on port {port}, not {v['port']}: another use of it, or another channel")
        return dict(out, match=True, rule=SAME_CONNECTION)
    return dict(out, why=f"no rule for a value of kind {kind!r}")



def plan(alert: dict, results, view=None, tenant: str = "") -> dict:
    """Whether the hunt runs on this case, and on what: `{state, why, first, lo, hi, values, left_out}`. It runs when
    the chain's first stage has no evidence, from the case that holds the chain's earliest event (a later case's would
    ask the same of the same days), on the values the case holds, at most what the domain's `max_units` leaves."""
    first = entity_scope.first_event(alert)
    if first is None:
        return {"state": NO_TIME, "why": "the case carries no event time, so nothing is before it", "values": []}
    shown = first_stage(alert, results)
    if shown:
        return {"state": NOT_NEEDED, "why": f"the chain's first stage has evidence: {shown}", "values": [],
                "first": first}
    earlier, cid = _view_first(view)
    if earlier is not None and earlier < first:
        return {"state": NOT_FIRST, "why": f"case #{cid} on this host is earlier, and the hunt runs from it", "values": [],
                "first": first}
    vals = values(alert, results, tenant)
    if not vals:
        return {"state": NO_VALUE, "why": "the case holds no hash, written path, shell URI, created account or channel "
                                          "address to search by, so the way in was not looked for further back",
                "values": [], "first": first}
    cap = max(0, int(_dom().get("max_units") or 0) - 2)
    return {"state": READY, "why": "the chain's first stage has no evidence", "first": first, "lo": first - _lookback(),
            "hi": first, "values": vals[:cap], "left_out": vals[cap:]}


def _unit(check_id: str, stmt: str, entity: str, lo, hi, pins=()) -> dict:
    c = checks.check_named(check_id)
    return {"check": check_id, "id": entity, "kind": KIND, "entity": entity, "pos": 0, "round": "backward",
            "playbook": DOMAIN, "named": True, "statement": stmt, "window_start": _fmt(lo),
            "window": f"{_fmt(lo)}{checks.WINDOW_SEP}{_fmt(hi)}", "question": str(c.get("question") or ""),
            "identity": checks.identity(check_id, KIND, entity), "pins": [p for p in pins if p]}


def _pins(v: dict) -> list:
    """The values a statement names that the case's alert may not: TORA's zero about one is read as the case's own."""
    return [*(v.get("hosts") or []), v.get("value") if v["kind"] in (ACCOUNT, ADDRESS) else ""]


def _rollup_unit(vals: list, lo, hi) -> dict | None:
    typed = [(t, v["value"]) for v in vals for t in ROLLUP_TYPES.get(v["kind"], ())]
    if not typed:
        return None
    types = sorted({t for t, _x in typed})
    held = sorted({x for _t, x in typed})
    cond = (f"value_type IN ({', '.join(entity_table.sql_literal(t) for t in types)}) "
            f"AND value IN ({', '.join(entity_table.sql_literal(x) for x in held)})")
    got = render(ROLLUP, cond, _days_sql(lo, hi))
    return _unit(ROLLUP, got["ch"], f"rollup:{','.join(held)}", lo, hi) if "ch" in got else None


def _coverage_unit(vals: list, lo, hi) -> dict | None:
    names = sorted({str(h) for v in vals for h in v.get("hosts") or [] if h})
    if not names:
        return None
    cond = f"entity_type = 'host' AND entity_id IN ({', '.join(entity_table.sql_literal(n) for n in names)})"
    got = render(COVERAGE, cond, _days_sql(lo, hi))
    return _unit(COVERAGE, got["ch"], f"coverage:{','.join(names)}", lo, hi) if "ch" in got else None


def _fact(result: dict, name: str) -> list:
    got = (result.get("facts") or {}).get(f"{result.get('check')}.{name}")
    return got if isinstance(got, list) else []


def _seen_span(v: dict, seen: list, lo, hi) -> tuple:
    """(the span to read `v` in, how many machines the rollup names) when the rollup holds it before the first alert;
    (None, 0) when not. The case's own sighting is on its first day, so that alone asks the lake nothing."""
    mine = [x for x in seen if isinstance(x, dict) and str((x.get("value") or [None, None])[1]) == str(v["value"])]
    if not mine:
        return None, 0
    t0 = min((t for t in (_ts(x.get("time")) for x in mine) if t is not None), default=lo)
    if t0 >= hi:
        return None, 0
    t1 = max((t for t in (_ts((x.get("last") or {}).get("time") or x.get("time")) for x in mine) if t is not None), default=hi)
    machines = {host_key.key_of(x.get("host")) for x in mine}
    return (max(lo, t0 - timedelta(days=1)), min(hi, t1 + timedelta(days=1))), len(machines)


def _coverage_of(rows: list) -> dict:
    """{(machine key, kind): (first day, last day)} from the coverage unit's lines."""
    out: dict = {}
    for x in rows:
        if isinstance(x, dict) and x.get("value"):
            out[(host_key.key_of(x.get("host")), str(x["value"][0]))] = (
                str(x.get("time") or ""), str((x.get("last") or {}).get("time") or x.get("time") or ""))
    return out


def _blind_state(v: dict, coverage: dict | None, lo, hi) -> dict:
    """What the sources let a zero say of `v`: `{state, from, why}`. BLIND when no record of its kinds is on its machine
    in the span; partly BLIND when they begin after its start; "" when they cover it. Unread when the rollup was not
    answered, or has not reached the case's own day: that is not a source missing."""
    if coverage is None:
        return {"state": UNREAD, "why": "the coverage rollup could not be read, so a zero here is not shown to be one a "
                                        "source stands behind"}
    hosts = {host_key.key_of(h) for h in v.get("hosts") or [v.get("host")] if h}
    if not hosts:
        return {"state": "", "why": ""}
    if not any(h in hosts for h, _k in coverage) and (v.get("kind") != HASH or not coverage):
        return {"state": UNREAD, "why": f"the rollup holds no day for {', '.join(sorted(hosts))}, the case's own "
                                        f"included: it has not reached this machine"}
    days = [d for (h, k), d in coverage.items() if k in KINDS.get(v["kind"], ()) and (v["kind"] == HASH or h in hosts)]
    need = "/".join(KINDS.get(v["kind"], ()))
    if not days:
        return {"state": BLIND, "why": f"no record of class {need} on {', '.join(sorted(hosts)) or 'any machine'} from "
                                       f"{_fmt(lo)[:10]} to {_fmt(hi)[:10]}: the source was not collected, which is not "
                                       f"\"not there\""}
    begins = min(d[0] for d in days)
    if begins and _ts(begins) is not None and _ts(begins) > lo + timedelta(days=1):
        return {"state": PARTIAL, "from": begins[:10],
                "why": f"records of class {need} begin on {begins[:10]}: before it nothing could show the value"}
    return {"state": "", "why": ""}


def _older_lines(result: dict) -> list:
    """The unit's lines, each with what its row held by column name."""
    check = checks.check_named(result.get("check"))
    names = next((rd.get("column") for rd in check.get("reads") or [] if rd.get("fact") == "lines"), []) or []
    out = []
    for x in _fact(result, "lines"):
        seen = dict(zip(names, x.get("value") or []))
        out.append({"time": x.get("time"), "event_id": x.get("event_id"), "host": x.get("host"),
                    "rule_id": x.get("rule_id"), "events": x.get("events"), "seen": seen,
                    "row": {"hostname": x.get("host"), "time": x.get("time"), "event_id": x.get("event_id"),
                            "rule_id": x.get("rule_id"), **{k: y for k, y in seen.items() if y not in (None, "")}}})
    return out


def _gap(v: dict, older: dict, coverage: dict | None) -> list:
    """Why no alert fired on an older line, as code reads it: each `{reason, why}`, at least one. `blind`: what would
    have shown the way in was not collected on the machine then. `backfill`: the line reached the lake long after it
    happened, past every rolling hunt. `no-rule`: no detection reads this. `threshold`: a detection reads this kind of
    record, and this line stayed under its conditions."""
    out = []
    at = _ts(older.get("time"))
    host = host_key.key_of(older.get("host"))
    if coverage is not None and at is not None:
        for kind in (PATH, URI):
            days = [d for (h, k), d in coverage.items() if k in KINDS[kind] and h == host]
            if not any(_ts(d[0]) is not None and _ts(d[0]) <= at + timedelta(days=1) for d in days):
                word = {PATH: "file events", URI: "web requests"}[kind]
                out.append({"reason": "blind", "why": f"{word} were not collected on `{older.get('host')}` at that time"})
    ing = _ts((older.get("seen") or {}).get("ingested"))
    if at is not None and ing is not None and ing - at > BACKFILL_AFTER:
        out.append({"reason": "backfill", "why": f"this line reached the lake {(ing - at).days} day(s) after it happened, "
                                                 f"past the window the rolling hunts read"})
    readers = [d for d in GAP_READERS.get(v.get("kind"), ()) if d in attack_chains.DETECTION_TACTICS]
    if not readers:
        out.append({"reason": "no-rule", "why": f"no detection reads a {v.get('kind')} value like this one: a plain request "
                                                f"to a page matches no rule"})
    else:
        out.append({"reason": "threshold", "why": "`" + "`, `".join(readers) + "` read(s) this kind of record, and it raised "
                                                  "no case on this line: it stayed under the rule's conditions"})
    return out


def dispatch(alert: dict, results, run, left: int, reuse=None, view=None, tenant: str = "", spent=None) -> dict:
    """The round, on what the case's budget has `left` (and the domain's `max_units`): the coverage and the rollup first,
    then each value on the days the rollup names, or the whole retention where it cannot say; a value the rollup answers
    no for is not asked of the lake. Every unit past the budget or the wall is recorded not run, with why. Then `judge` on
    each older line. `{state, why, values, matches, sightings, blind, not_read, results, dispatched, ...}`."""
    p = plan(alert, results, view, tenant)
    rec: dict = {"state": p["state"], "why": p["why"], "results": [], "dispatched": 0, "values": [], "matches": [],
                 "sightings": [], "first_alert": _fmt(p["first"]) if p.get("first") is not None else ""}
    if p["state"] != READY:
        return rec
    lo, hi, vals = p["lo"], p["hi"], p["values"]
    cap = min(max(0, int(left)), int(_dom().get("max_units") or 0))
    known = checks.backward_catalogue()
    over = f"the case's check budget was spent before it (at most {cap} of this round's units)"
    walled = "the check run's wall clock was spent before it"
    rec.update(window=f"{_fmt(lo)}{checks.WINDOW_SEP}{_fmt(hi)}", lookback_days=_lookback().days,
               left_out=[{k: v[k] for k in ("kind", "value")} for v in p["left_out"]])

    def ask(units: list) -> list:
        nonlocal cap
        if spent and spent():
            return [dict(u, status="not-run", facts={}, hits=None, why=walled) for u in units]
        got, ran = checks._run_units(units, cap, run, known, _fmt(lo), over, reuse)
        cap -= ran
        rec["dispatched"] += ran
        return got

    first_round = [u for u in (_coverage_unit(vals, lo, hi), _rollup_unit(vals, lo, hi)) if u]
    got = ask(first_round)
    rec["results"] += got
    cov_r = next((r for r in got if r["check"] == COVERAGE), None)
    roll_r = next((r for r in got if r["check"] == ROLLUP), None)
    coverage = _coverage_of(_fact(cov_r, "kinds")) if cov_r and cov_r.get("status") in checks._ANSWERED else None
    rolled = bool(roll_r and roll_r.get("status") in checks._ANSWERED and coverage)
    seen = _fact(roll_r, "seen") if rolled else []
    units, by_unit, states = [], {}, []
    for i, v in enumerate(vals):
        st: dict = {"kind": v["kind"], "value": v["value"], "hosts": v.get("hosts") or [], "later": v["later"],
                    "lines": 0, "status": "", "why": ""}
        if v["kind"] == ADDRESS and not _public(v["value"]) and "." not in v["value"]:
            st.update(status=UNREAD, why="not an address or a name")
            states.append(st)
            continue
        span, spread = (None, 0)
        if v["kind"] in ROLLUP_TYPES and rolled:
            span, spread = _seen_span(v, seen, lo, hi)
            if span is None:
                st.update(status=NONE_SEEN, read="the daily rollup, no lake statement")
                st.update(_outcome_blind(v, coverage, lo, hi))
                states.append(st)
                continue
        st["spread"] = spread
        v_lo, v_hi = span or (lo, hi)
        cond = value_condition(v)
        written = render(CHECK_OF[v["kind"]], cond, _span_sql(v_lo, v_hi))
        if "ch" not in written:
            st.update(status=UNREAD, why=written.get("why") or "no statement")
            states.append(st)
            continue
        st["read"] = "the lake, on the days the rollup names" if span else "the lake, whole retention"
        u = _unit(CHECK_OF[v["kind"]], written["ch"], f"{v['kind']}:{v['value']}", v_lo, v_hi, _pins(v))
        by_unit[u["identity"]] = (v, st)
        units.append(u)
        states.append(st)
    got = ask(units)
    rec["results"] += got
    for r in got:
        v, st = by_unit[r["identity"]]
        if r.get("status") not in checks._ANSWERED:
            st.update(status=UNREAD, why=f"{r.get('status')}: {r.get('why') or 'no reason given'}")
            continue
        lines = _older_lines(r)
        st["lines"] = len(lines)
        machines = {host_key.key_of(x.get("host")) for x in lines}
        clients = {str((x.get("seen") or {}).get("src_ip")) for x in lines if (x.get("seen") or {}).get("src_ip")}
        reads = [judge(v, x, max(st.get("spread") or 0, len(machines)), len(clients)) for x in lines]
        hits = [dict(m, check=r["check"], task_id=r.get("task_id")) for m in reads if m["match"]]
        rest = [dict(m, check=r["check"], task_id=r.get("task_id")) for m in reads if not m["match"]]
        rec["matches"] += hits
        rec["sightings"] += rest
        if lines:
            st.update(status=FOUND)
        else:
            st.update(status=NONE_SEEN)
            st.update(_outcome_blind(v, coverage, _read_from(r, lo), hi))
    rec["values"] = states
    rec["coverage"] = "read" if coverage is not None else "not read"
    rec["blind"] = [{k: s.get(k) for k in ("kind", "value", "status", "why", "from")} for s in states
                    if s.get("status") in (BLIND, PARTIAL)]
    rec["not_read"] = [{k: s.get(k) for k in ("kind", "value", "why")} for s in states if s.get("status") == UNREAD]
    rec["matches"].sort(key=lambda m: _ts(m["older"]["time"]))
    rec["sightings"].sort(key=lambda m: _ts(m["older"]["time"]) or lo)
    first = p["first"]
    if rec["matches"]:
        m = rec["matches"][0]
        rec["earliest"] = m["older"]
        rec["dwell_days"] = max(0, (first - _ts(m["older"]["time"])).days)
        rec["dwell_from"], rec["dwell_to"] = str(m["older"]["time"]), _fmt(first)
        said = {}
        for x in rec["matches"]:
            for g in _gap({"kind": x["kind"]}, x["older"], coverage):
                said.setdefault((g["reason"], g["why"]), g)
        rec["gap"] = list(said.values())
    rec["state"] = RAN
    return rec


def _outcome_blind(v: dict, coverage, lo, hi) -> dict:
    """A zero read against what was collected: BLIND, partly BLIND or not read overrides `not seen`, with why."""
    b = _blind_state(v, coverage, lo, hi)
    return {"status": b["state"], "why": b["why"], **({"from": b["from"]} if b.get("from") else {})} if b["state"] else {}


def _read_from(result: dict, lo):
    span = checks._span(result.get("window"))
    return span[0] if span else lo



def census(rec: dict | None) -> dict:
    """The round as the verdict row keeps it, every value whole: what the report and the matrix read."""
    r = rec if isinstance(rec, dict) else {}
    out = {k: r[k] for k in ("state", "why", "first_alert", "window", "lookback_days", "values", "left_out", "matches",
                             "sightings", "blind", "not_read", "coverage", "earliest", "dwell_days", "dwell_from",
                             "dwell_to", "gap", "dispatched", "error") if k in r}
    out["units"] = [{"check": x.get("check"), "entity": x.get("entity"), "status": x.get("status"), "hits": x.get("hits"),
                     "why": x.get("why") or "", "task_id": x.get("task_id"), "statement": x.get("statement")}
                    for x in r.get("results") or [] if isinstance(x, dict)]
    return out


def counts(rec: dict | None) -> dict:
    r = rec if isinstance(rec, dict) else {}
    vals = r.get("values") or []
    return {"units": int(r.get("dispatched") or 0), "values": len(vals), "matches": len(r.get("matches") or []),
            "sightings": len(r.get("sightings") or []), "blind": len(r.get("blind") or []),
            "not_read": len(r.get("not_read") or []), "dwell_days": int(r.get("dwell_days") or 0)}


def shown(rec: dict | None) -> bool:
    return isinstance(rec, dict) and (bool(rec.get("error")) or rec.get("state") not in (None, NOT_NEEDED, NOT_FIRST))


def summary(rec: dict | None) -> str:
    r = rec if isinstance(rec, dict) else {}
    if r.get("error"):
        return f"backward hunt: NOT RUN — {r['error']}"
    if r.get("state") != RAN:
        return f"backward hunt: {r.get('state') or 'no record'} — {r.get('why') or ''}"
    c = counts(r)
    return (f"backward hunt: {c['units']} check task(s) over {r.get('lookback_days')} days on {c['values']} value(s) · "
            f"{c['matches']} match(es), {c['sightings']} sighting(s) that do not match, {c['blind']} BLIND, "
            f"{c['not_read']} not read" + (f" · dwell {c['dwell_days']} day(s)" if c["matches"] else ""))


def _said_line(ln: dict) -> str:
    return (f"`{ln.get('event_id') or 'no event id'}` {ln.get('time') or '—'} on `{ln.get('host') or '—'}` "
            f"({ln.get('rule_id') or 'no rule'})")


def lines(rec: dict | None) -> list:
    """The round as Markdown lines: each value and what became of it, each match with both lines, each sighting and why it
    does not match, and what stays BLIND."""
    r = rec if isinstance(rec, dict) else {}
    if not shown(r):
        return []
    out = [f"- {summary(r)}"]
    if r.get("state") != RAN:
        return out
    if r.get("window"):
        out.append(f"- Read the lake (hot and the WORM archive) over {r['window']}")
    for v in r.get("values") or []:
        out.append(f"- {v.get('kind')} `{v.get('value')}`: **{v.get('status') or 'not asked'}**"
                   + (f" — {v['why']}" if v.get("why") else "")
                   + (f" ({v['read']})" if v.get("read") else ""))
    for m in r.get("matches") or []:
        out += [f"- **MATCH** `{m.get('rule')}` on `{m.get('value')}`: older line {_said_line(m['older'])}, the case's line "
                f"{_said_line(m['later'])}"]
    for m in r.get("sightings") or []:
        out += [f"- Sighting, no match, on `{m.get('value')}`: {_said_line(m['older'])} — {m.get('why')}"]
    for v in r.get("left_out") or []:
        out.append(f"- Not asked, past the round's units: {v.get('kind')} `{v.get('value')}`")
    return out


def brief_lines(rec: dict | None) -> list:
    """The round as the synthesis and VERA read it; [] when it had nothing to say."""
    r = rec if isinstance(rec, dict) else {}
    if not shown(r):
        return []
    return ["", "**BACKWARD HUNT — run by code.** The chain's first stage showed nothing, so code asked the "
                "lake for the strong values this case holds across the whole retention, by exact value. A match is code's, "
                "with one log line on each side. BLIND is not absent.", ""] + lines(r)



def _text_line(ln: dict) -> str:
    from agents import evidence_matrix
    return evidence_matrix._line(ln.get("row") or {k: ln.get(k) for k in ("time", "event_id", "host", "rule_id")})


def matrix_part(c: dict | None) -> dict:
    """What the round adds to the hypothesis matrix: `{"readings", "cells"}`. An older line that matches opens the pair:
    the way in is earlier through its value (malicious), or the value is old and legitimate or unrelated (benign). So does
    one left `undecided`, with no cell: it is not shown harmless. Older lines that only fail the match support the benign
    reading and open no attack, for nothing they show is one; a zero opens nothing. Neither reading competes for the
    verdict (`entry`), but the malicious one, left standing, keeps a dismissal from standing over it."""
    from agents import hypotheses
    got = c if isinstance(c, dict) else {}
    matches, seen = got.get("matches") or [], got.get("sightings") or []
    if not matches and not seen:
        return {"readings": [], "cells": []}
    opens = matches or [m for m in seen if m.get("undecided")]
    head = (opens or seen)[0]
    x = f"`{head.get('value')}`"
    at = str(head["older"].get("time") or "")
    opener = f"{_said_line(head['older'])}: an older line of {x}"
    readings = [{"id": EARLIER, "benign": False, "entry": True, "claim": f"the way in is earlier than the first alert: through {x}, by {at}",
                 "opened_by": opener, "predicts": "a line older than the first alert holds the same value, by code's match",
                 "refuted_if": "every older line of the value is another file or another client's ordinary use"}] if opens else []
    readings += [{"id": UNRELATED, "benign": True, "entry": True, "claim": f"{x} is an old legitimate file or unrelated to this attack",
                  "opened_by": opener, "predicts": "the older lines show another writer or another client",
                  "refuted_if": "the same writer or the same client, on the same machine"}]

    def cell(m: dict, hyp: str, tests: str) -> dict:
        col = hypotheses.column(f"backward hunt `{m.get('rule') or 'sighting'}` on `{m.get('value')}`"
                                + (f": {m['why']}" if m.get("why") else ""), hyp, tests, hypotheses.ANSWERED, 2, 1,
                                history=True)
        return dict(col, by="code", stage=incident_report.ENTRY, check=m.get("check"), entity=str(m.get("value")),
                    cites={"task_id": m.get("task_id"), "lines": [_text_line(m["older"]), _text_line(m["later"])], "more": 0})
    cells = [cell(m, EARLIER, "support") for m in matches]
    cells += [cell(m, UNRELATED, "support") for m in seen if not m.get("undecided")]
    return {"readings": readings, "cells": cells}



def entry_lines(c: dict | None) -> list:
    """The first stage's lines a match adds, as `incident_report.kill_chain` holds lines: the older side of each."""
    from agents import evidence_matrix
    out, cited = [], set()
    for m in (c or {}).get("matches") or [] if isinstance(c, dict) else []:
        row = m["older"].get("row") or {}
        if m["older"].get("event_id") in cited:
            continue
        cited.add(m["older"].get("event_id"))
        out.append({"at": _ts(m["older"].get("time")), "text": evidence_matrix._line(row), "row": row, "check": m.get("check"),
                    "entity": str(m.get("value")), "vector": VECTOR_OF.get(m.get("rule")) or "",
                    "means": f"the backward hunt's `{m.get('rule')}` on `{m.get('value')}`: the same value, by code's match, "
                             f"earlier than the first alert", "more": 0})
    return out


def dwell_md(c: dict | None, refs=None) -> list:
    """What the root-cause section states of the round: what moved the entry, the dwell time and the detection gap, what
    did not match, and what stayed BLIND. [] when it did not run. Lines only code wrote; each match cites both sides."""
    got = c if isinstance(c, dict) else {}
    if got.get("error"):
        return [f"**Backward hunt:** NOT RUN — {got['error']}. The way in may be older than the first alert; nothing here says."]
    state = got.get("state")
    if state in (None, NOT_NEEDED, NOT_FIRST):
        return []
    if state != RAN:
        return [f"**Backward hunt:** did not run: {got.get('why')}."]
    say = (refs.line if refs else (lambda t: t))
    out = [f"**Backward hunt** (the first stage showed nothing, so code asked the lake over {got.get('window')}, hot and the WORM "
           f"archive, by exact value):"]
    for m in got.get("matches") or []:
        out.append(f"- **Match `{m.get('rule')}`** on {_quoted(m.get('value'))}: older line {say(_text_line(m['older']))} · the "
                   f"case's line {say(_text_line(m['later']))}")
    if got.get("matches"):
        out.append(f"- **Dwell time:** {got.get('dwell_days')} day(s), from `{got.get('dwell_from')}` to the first alert at "
                   f"`{got.get('dwell_to')}`.")
        for g in got.get("gap") or []:
            out.append(f"- **Detection gap ({g.get('reason')}):** {g.get('why')}.")
        out.append("- The incident's container does not change: it is chosen by when a case opened, so this moves the "
                   "chain's timeline, not its container.")
    for m in got.get("sightings") or []:
        out.append(f"- Older line, **no match**, on {_quoted(m.get('value'))}: {say(_text_line(m['older']))} — {m.get('why')}.")
    for b in got.get("blind") or []:
        out.append(f"- **{b.get('status')}** for {b.get('kind')} {_quoted(b.get('value'))}: {b.get('why')}.")
    for b in got.get("not_read") or []:
        out.append(f"- Not read: {b.get('kind')} {_quoted(b.get('value'))}: {b.get('why')}.")
    none = [v for v in got.get("values") or [] if v.get("status") == NONE_SEEN]
    if none:
        out.append("- Not seen before the first alert, where its source was collected: "
                   + ", ".join(f"{v.get('kind')} {_quoted(v.get('value'))}" for v in none) + ".")
    if got.get("left_out"):
        out.append("- Not asked, past the round's units: " + ", ".join(f"{v.get('kind')} {_quoted(v.get('value'))}"
                                                                       for v in got["left_out"]) + ".")
    return out


def _quoted(v) -> str:
    return "`" + " ".join(str(v).split()).replace("`", "'") + "`"



def problems() -> list:
    """Everything wrong with the catalogue: its keys, each statement written on a probe value through the phraseology and
    the reader TORA judges it by, exact-value and bounded (`problems_of_statement`), and the readers a gap names."""
    dom, known = _dom(), checks.backward_catalogue()
    if not dom or not known:
        return [f"no `{DOMAIN}` checks loaded — agents/playbooks/checks/{DOMAIN}.yaml is missing or empty"]
    bad = [f"the `{DOMAIN}` file's `{k}` is not a whole number above 0" for k in ("lookback_days", "max_units", "rare_hosts")
           if not isinstance(dom.get(k), int) or isinstance(dom.get(k), bool) or dom[k] <= 0]
    for cid in (ROLLUP, COVERAGE, *CHECK_OF.values()):
        if cid not in known:
            bad.append(f"check `{cid}` is not in the catalogue")
    if bad:
        return bad
    t = entity_scope.parse_ts("2026-10-01 12:00:00")
    probe = {"kind": PATH, "value": "c:\\inetpub\\wwwroot\\probe.aspx", "hosts": ["probe-host-01"], "host": "probe-host-01"}
    probes = {CHECK_OF[HASH]: dict(probe, kind=HASH, value="sha256:abc"), CHECK_OF[PATH]: probe,
              CHECK_OF[URI]: dict(probe, kind=URI, value="/probe.aspx"), CHECK_OF[ACCOUNT]: dict(probe, kind=ACCOUNT, value="probe_user"),
              CHECK_OF[ADDRESS]: dict(probe, kind=ADDRESS, value="93.184.216.34")}
    written = []
    for cid, v in probes.items():
        written.append((cid, render(cid, value_condition(v), _span_sql(t - _lookback(), t))))
    written.append((ROLLUP, render(ROLLUP, "value_type IN ('hash') AND value IN ('sha256:abc')", _days_sql(t - _lookback(), t))))
    written.append((COVERAGE, render(COVERAGE, "entity_type = 'host' AND entity_id IN ('probe-host-01')",
                                     _days_sql(t - _lookback(), t))))
    for cid, got in written:
        if "ch" not in got:
            bad.append(f"check `{cid}` does not render: {got.get('why')}")
            continue
        bad += [f"check `{cid}`: {p}" for p in problems_of_statement(got["ch"])]
        try:
            case_literals.constraints(got["ch"])
        except Exception as e:                                    # noqa: BLE001 — TORA would hand it back
            bad.append(f"check `{cid}`: the reader TORA judges a statement by cannot read it ({e})")
    for kind, names in GAP_READERS.items():
        bad += [f"a gap on a {kind} value names `{d}`, which no detection is" for d in names
                if d not in attack_chains.DETECTION_TACTICS]
    for det in incident_report.EFFECT_DETECTIONS:
        if det not in attack_chains.DETECTION_TACTICS:
            bad.append(f"`{det}` is no detection")
    return bad
