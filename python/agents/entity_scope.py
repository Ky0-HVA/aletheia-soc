"""WHAT AN INVESTIGATION IS SCOPED TO — which entity, and which window.

Both halves were written more than once. The entity's neighbourhood is here because every agent asks
it of the lake, and five builders had each written their own; the incident window is here because
THREE agents computed it independently and had already diverged.

TORA dispatches breadth tasks, VERA reasons in a loop and Kira asks about a campaign member's
entities; each needs "everything that touched this entity in this window", and none can get it from
the query it was given — a task queries what the playbook told it to look for, so its answer can only
confirm or fail to confirm THAT hypothesis.

Infrastructure is excluded, and that matters more here than in a narrow query: an unfiltered
`dst_ip = '8.8.8.8'` neighbourhood is every host in the estate.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import os
import re

from _common import event_outcome
from agents import account_scope
from agents import case_literals
from agents import entity_table
from agents import fired_on
from agents import infrastructure
from agents import playbooks
from agents import source_systems

_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_ADDRESS_FIELDS = ("src_ip", "dst_ip")
_ASKED_ON = {"src_ip": _ADDRESS_FIELDS, "dst_ip": _ADDRESS_FIELDS, "dns_query": ("raw",)}
_PIVOT_KIND = {"hostname": "host", "user_name": "user", "user_key": "user"}
_DNS_NAME = re.compile(r"[A-Za-z0-9._-]{1,253}")

LINK_FIELDS = (("src_ip", "source IP"), ("dst_ip", "destination IP"), ("hostname", "host"),
               ("user_name", "user"), ("process_name", "process"), ("entity_value", "entity"))


def member_label(m: dict | None, shared: str = "") -> str:
    """How a member detection is NAMED on the campaign's own surfaces: the entity it happened to,
    falling back to the rule that fired. Never the case id.

    A folded case is closed and its work has moved onto the campaign, so a `#141` in a report row is
    the one thing the reader cannot act on — a pointer at a closed case, offered in place of content
    that is already in front of them. The reference runs the other way: the folded case carries a
    note naming the campaign, which is what makes ITS closure legible.

    `shared` is the value the campaign correlated on, and it is skipped first: on a same-value
    campaign every member carries it, so labelling by it prints one identical string down the whole
    column — empty of information in exactly the case it is most needed. Preferring a field that
    DIFFERS names what each member added (the account, the second host, the process), which is what
    tells the reader the campaign moved.
    """
    m = m if isinstance(m, dict) else {}
    sv = str(shared or "").strip()
    for skip_shared in (True, False):
        for f, _lbl in LINK_FIELDS:
            v = m.get(f)
            if v in (None, "", "—") or (skip_shared and sv and str(v) == sv):
                continue
            return str(v)
    return str(m.get("rule_id") or m.get("alert_type") or "unnamed detection")


def _pivots(entities: dict | None) -> list:
    """`[(field, value)]` a neighbourhood asks about, by ONE rule for every agent: an
    address on either end of a connection, when the address parser accepts it; the host the record
    is ABOUT (`source_systems.affected_asset`, so the sensor that watched is never one); the account;
    and the queried name. Never a mapper's placeholder (`case_literals.NOT_A_VALUE`) and never
    infrastructure (`infrastructure.role_of`, for the record's `tenant_id`). A whole alert and the
    flat entities Kira hands TORA are read alike.

    Five builders asked this before, each by its own rule: one pivoted on a sensor's hostname, one
    on the source address alone with no infrastructure check, one asked the index a lake-only field,
    and the lake's dropped `CORP\\alice` while the index's kept it — so two agents' neighbourhoods of
    one case named different entities."""
    e = entities if isinstance(entities, dict) else {}
    tenant = str(e.get("tenant_id") or "")
    out: list = []
    for f, v in (*((f, e.get(f)) for f in _ADDRESS_FIELDS),
                 ("hostname", source_systems.affected_asset(e).get("host")),
                 ("user_name", e.get("user_name")), ("user_key", e.get("user_key")),
                 ("dns_query", e.get("dns_query"))):
        v = "" if v is None or isinstance(v, (bool, dict, list)) else str(v).strip()
        if not v or v.lower() in case_literals.NOT_A_VALUE or infrastructure.role_of(v, tenant):
            continue
        if f in _ADDRESS_FIELDS:
            try:
                ipaddress.ip_address(v)
            except ValueError:
                continue
        elif f == "dns_query" and not _DNS_NAME.fullmatch(v):
            continue
        if f == "user_key" and v.lower() == str(e.get("user_name") or "").strip().lower():
            continue
        out.append((f, v))
    return out


def predicate(columns, value) -> str:
    """`value` asked of each of `columns` in the lake's SQL, OR-ed, and bracketed when there are
    several; "" when none can be asked. The one writer of an entity's clause: a neighbourhood's pivots
    and a plan's bare `{E#}` (`entity_table.condition`) each choose their columns, and a value is
    asked of a column one way.

    The value is written as a literal (`entity_table.sql_literal`); `raw` is asked for a DNS-shaped
    name only (`_DNS_NAME`: no escaping keeps `%` or a backslash a character inside a pattern), and a
    column it joins (`entity_table._JOINED`) by membership in its space split — equality there
    matches only an event carrying nothing else, and `hasToken` refuses a value holding a separator
    (code 36), which is every address, domain and `algo:value` hash. The gateway writes those typed
    observables lower-cased, so they are asked in lower case."""
    v = str(value if value is not None else "").strip()
    if not v:
        return ""
    clauses = []
    for col in dict.fromkeys(columns or ()):
        joined = col in entity_table._JOINED
        x = v.lower() if joined else v
        if col == "raw":
            if _DNS_NAME.fullmatch(x):
                clauses.append(f"raw ILIKE '%{x}%'")
        elif joined:
            clauses.append(f"has(splitByChar(' ', ifNull({col}, '')), {entity_table.sql_literal(x)})")
        else:
            clauses.append(f"{col} = {entity_table.sql_literal(x)}")
    clauses = list(dict.fromkeys(clauses))
    if len(clauses) > 1:
        return "(" + " OR ".join(clauses) + ")"
    return clauses[0] if clauses else ""


def on_machine(names, addresses=(), columns=None) -> str:
    """The rows one machine wrote: by every name its lines were seen under (`hostname`) and by its own address
    (`device_ip`, OCSF device.ip), exact values — of the `columns` a table has, every one when None. "" when it
    names neither, or the table has neither column."""
    asked = (("hostname", sorted({str(n).strip() for n in names or () if str(n or "").strip()})),
             ("device_ip", sorted({str(a).strip() for a in addresses or () if str(a or "").strip()})))
    cond = [f"{col} IN ({', '.join(entity_table.sql_literal(v) for v in values)})"
            for col, values in asked if values and (columns is None or col in columns)]
    return "(" + " OR ".join(cond) + ")" if cond else ""


def bound_to(scope: dict, columns=None) -> str:
    """The rows of the account `scope` describes (`account_scope.machine`): those its machine wrote
    (`on_machine`), and, for an account of a source that names no machine, those the id that source gives it
    acted in (`actor_uid`) — of the `columns` a table has, every one when None. "" when the table has none.

    Such a source's account with no id is asked of the rows that name no machine: its own source writes none, so
    no machine's account of the same name is among them — another such source's account of that name can be,
    which is what unbound means (`account_scope.unbound`)."""
    uids = sorted({str(u).strip() for u in scope.get("uids") or () if str(u or "").strip()})
    by_id = (f"actor_uid IN ({', '.join(entity_table.sql_literal(u) for u in uids)})"
             if uids and (columns is None or "actor_uid" in columns) else "")
    no_machine = ("ifNull(hostname, '') = ''" if scope.get("hostless") and not uids
                  and (columns is None or "hostname" in columns) else "")
    both = [w for w in (on_machine(scope.get("names"), scope.get("addresses"), columns), by_id, no_machine) if w]
    return "(" + " OR ".join(both) + ")" if len(both) > 1 else (both[0] if both else "")


def account_predicate(columns, value, machine=None, table_columns=None) -> str:
    """One spelling of an account asked of `columns` — the one place that decides whether it is asked across the
    tenant or of one machine's rows, for the entity table's `{E#}`, the neighbourhoods, the bridge's lookback and
    VERA's templates.

    `machine` is `account_scope.machine`'s answer for the spelling. None: a person's — a domain, UPN or
    Kubernetes identity — asked as `predicate` asks any value. Else it is one machine's account (the gateway's
    `user_key_basis` `local`), and its name is asked only of the rows it is bound to (`bound_to`, over
    `table_columns`): `root` on another server is another account, and its rows are neither this case's evidence
    nor a reason to look at that server. A spelling written with that machine (the gateway's key,
    `<host>\\<name>`) says whose it is and is asked as written.

    With nothing to bind it to: an account of a source that names no machine (`account_scope.unbound`) is still
    asked, of the rows that name no machine — the listing says its answer is not bound to one account. Any other
    is "": its machine was not passed on, asked by the name alone it would read every machine's account of that
    name, so it is not asked at all. Its scope is UNKNOWN, which no caller may read as an answer. "" too when the
    table has no column that names what it is bound to."""
    asked = predicate(columns, value)
    if machine is None or not asked or account_scope.names_machine(value, machine):
        return asked
    where = bound_to(machine, table_columns)
    return f"({asked} AND {where})" if where else ""


def _asked(field: str, value) -> list:
    """The columns pivot `field`'s value is asked on: a host or an account where
    `entity_table.asked_on` finds it (the gateway's `src_hostname`/`target_user`… too), anything
    else by `_ASKED_ON`."""
    kind = _PIVOT_KIND.get(field)
    return (entity_table.asked_on(kind, value, field) if kind
            else list(_ASKED_ON.get(field, (field,))))


def _pivot_clause(record: dict, field: str, value) -> str:
    """One pivot's clause: `predicate` on the columns it is asked on, an account's by `account_predicate` with the
    machine the record gives it — its key's, else the host the record is about."""
    if _PIVOT_KIND.get(field) != "user":
        return predicate(_asked(field, value), value)
    scope = account_scope.of_record(record, field, value, source_systems.affected_asset(record).get("host"))
    return account_predicate(_asked(field, value), value, scope)


def sql_predicate(entities: dict | None, w0: str = "", w1: str = "") -> str:
    """The entity's neighbourhood as a ClickHouse predicate over the window, built by CODE — "" when
    nothing pivots. An address is asked on either end of a connection, a host or an account on every
    column that holds one (`_asked`), and a queried name in an ILIKE pattern on `raw`. Each clause is
    written by `predicate`, as a plan's bare `{E#}` is; one machine's account only on that machine's
    rows, and not at all when the record names no machine for it (`account_predicate`).

    A task answered without it had the row profile and no coverage at all — so an answer read as the
    whole picture in exactly the cases where the window is widest.
    """
    record = entities if isinstance(entities, dict) else {}
    ors = [c for c in (_pivot_clause(record, f, v) for f, v in _pivots(record)) if c]
    if not ors:
        return ""
    pred = "(" + " OR ".join(dict.fromkeys(ors)) + ")"
    if w0 and w1:
        pred += f" AND time BETWEEN '{w0}' AND '{w1}'"
    return pred


def direction_pivot(alert: dict | None, tenant: str = "") -> str:
    """The entity a question about DIRECTION revolves around — one derivation, for every agent.

    Who X reached and who reached X are opposite findings — fan-out from a foothold against whoever
    controls it. Kira derives the pivot once and hands it to VERA (`scope_pivot`), which reads it as the
    entity a test was keyed on.

    THERE WERE TWO DERIVATIONS AND BOTH WERE WRONG IN DIFFERENT WAYS. TORA read the playbook's
    declared pivot FIELD and then blanked the value unless it was IPv4 — but the `or` chain had
    already stopped at the playbook's answer, so the `src_ip` fallback was unreachable: on the
    `endpoint` playbook (pivot `hostname`) and the `email` playbook (pivot `user_name`) TORA ended up
    with NO pivot, and the split never ran on either category. VERA had no pivot at all until it grew
    a second, IP-only selector that ignored the playbook and was the only one excluding
    infrastructure. Two constructions of one identity, disagreeing in both directions.

    So, in order:
      1. the playbook's declared pivot field, when its value is usable;
      2. `src_ip`, then `dst_ip`, as the fallback the old chain could never reach.

    Usable means an address — direction is read off `src_ip`/`dst_ip`, so a hostname or an account
    cannot drive it — and NOT infrastructure: splitting traffic by direction around the
    resolver every host in the estate talks to describes the estate, not the incident.
    """
    import ipaddress
    a = alert or {}
    t = str(tenant or a.get("tenant_id") or "")
    field = ""
    try:
        field = str((playbooks.scope_for(a) or {}).get("pivot") or "")
    except Exception:                                             # noqa: BLE001 — a missing playbook
        field = ""
    for cand in ([field] if field else []) + ["src_ip", "dst_ip"]:
        v = str(a.get(cand) or "").strip()
        if not (v and _IPV4.fullmatch(v)):
            continue
        try:
            ipaddress.ip_address(v)
        except ValueError:
            continue
        if infrastructure.role_of(v, t):
            continue
        return v
    return ""


WINDOW_BEFORE_H = int(os.getenv("TORA_WINDOW_BEFORE_H", "72"))
WINDOW_AFTER_H = int(os.getenv("TORA_WINDOW_AFTER_H", "6"))
_TIME_FIELDS = ("first_seen", "alert_time", "time", "event_time", "ts", "timestamp")


def parse_ts(value):
    """ONE timestamp value → a naive UTC datetime, or None. The one owner of that question.

    Every shape a producer actually emits: epoch seconds, epoch milliseconds (as a number or as a
    string of digits), ISO with or without an offset, nanoseconds, and the space-separated forms. The
    bridge's own parser already accepted epoch numbers while this one took strings only, so an alert
    timed in epoch could be deduped and ordered and still get no search window. The parsing is
    `_common.utc.parse`, which the host tools share: when `fromisoformat` refused a string, the
    fallback that stood here dropped its offset (`+07:00`) and read the clock time as UTC. Naive,
    because every caller compares it with naive UTC.
    """
    from _common import utc
    t = utc.parse(value)
    return t.replace(tzinfo=None) if t else None


def _datable(src: dict | None) -> list:
    """Every timestamp this alert can be dated by, parsed. The alert's own fields plus its campaign
    members' — an umbrella carries no clock of its own, only the detections it folded.

    Members are read through the SAME field union as the alert. Half a union is a union that is right about one producer."""
    opened, members = _records(src)
    return _dated(opened[:1] + members)


def _dated(records: list) -> list:
    """Every timestamp these records' own fields date them by (`_TIME_FIELDS`), parsed."""
    values = [r[k] for r in records for k in _TIME_FIELDS if r.get(k)]
    return [d for d in (parse_ts(v) for v in values) if d is not None]


def _records(src: dict | None) -> tuple:
    """A case's records, apart: the alert it was opened on (the record itself, and the case's record under a
    dispatch payload's `alert`) and the member detections folded into it (`campaign_member_alerts`)."""
    a = src or {}
    return ([a] + ([a["alert"]] if isinstance(a.get("alert"), dict) else []),
            [m for m in (a.get("campaign_member_alerts") or []) if isinstance(m, dict)])


def alert_anchor(src: dict | None) -> str:
    """The alert's own time — its EARLIEST datable evidence — or "" when it has none.

    The same union `incident_window` bounds on, so a caller that needs the single anchor rather than
    the pair cannot disagree with the window that gets searched. Picking a field list locally is how
    they diverge: an umbrella alert carries `campaign_member_alerts` and no clock of its own, so a
    three-field lookup on the umbrella returned nothing and every campaign task went out with no
    anchor — and then with no window, because the anchor is what travels on the wire."""
    parsed = _datable(src)
    return min(parsed).strftime("%Y-%m-%d %H:%M:%S") if parsed else ""


def evidence_span(src: dict | None) -> tuple:
    """(earliest, latest) datable evidence as naive UTC datetimes — `(None, None)` when undatable.

    The pair EVERY search window is derived from, in one place, because the derivations had already
    diverged three ways. `incident_window` below formats it for ClickHouse; the bridge's evidence
    lookback applies its own margin. That lookback used to name its
    own four fields, accept only strings, and never look at `campaign_member_alerts` — so a campaign
    umbrella, which carries no clock of its own, fell through to the wall clock and searched a window
    the incident was thirty hours outside of, then reported the empty result as `none-found`.
    """
    import datetime as _dt
    a = src or {}
    parsed = _datable(a)
    if not parsed:
        return None, None
    lo, hi = min(parsed), max(parsed)
    if a.get("time_is_discovery"):
        lo -= _dt.timedelta(days=int(a.get("hunt_lookback_days") or 7))
    return lo, hi


_EVENT_TIME_FIELDS = ("time", "event_time", "ts", "@timestamp")
_EVENT_FIRST_FIELDS = _EVENT_TIME_FIELDS + ("first_seen", "last_seen")
_EVENT_LAST_FIELDS = _EVENT_TIME_FIELDS + ("last_seen", "first_seen")
_EPOCH = datetime.datetime(1970, 1, 1)

pillar, triggering_events = event_outcome.pillar, event_outcome.triggering_events


HUNT_EVENT_IDS = 100
EVENT_IDS_SQL = (f"arrayFilter(x -> x != '', groupUniqArray({HUNT_EVENT_IDS + 2})(coalesce(event_id, ''))) "
                 f"AS event_ids")


HOST_ROW_CODE_ONLY = ("event_ids", "event_first", "event_last")


def host_view_for_model(view):
    """The host view as Kira's plan reads it: every row, without the event ids only code reads them by."""
    if not isinstance(view, dict) or not isinstance(view.get("rows"), list):
        return view
    return dict(view, rows=[{k: v for k, v in r.items() if k not in HOST_ROW_CODE_ONLY} if isinstance(r, dict) else r
                            for r in view["rows"]])


def event_time(e: dict, fields: tuple[str, ...] = _EVENT_FIRST_FIELDS):
    """When one event or alert happened: the first of `fields` that parses, naive UTC, or None. Event
    timestamps (`time`, `event_time`, `ts`, `@timestamp`) win over summary spans (`first_seen`, `last_seen`)."""
    if not isinstance(e, dict):
        return None
    return next((t for t in (parse_ts(e.get(k)) for k in fields if e.get(k)) if t is not None), None)


def seen_at(e: dict) -> str:
    """`event_time` as a report prints it: "—" when the record does not say, never the moment of writing."""
    t = event_time(e)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f") if t else "—"


def event_seconds(alert: dict):
    """`event_time` in epoch seconds; None when it has none or only a hunt's discovery time (`time_is_discovery`):
    when a hunt ran is not when the activity happened."""
    if not isinstance(alert, dict) or alert.get("time_is_discovery") is True:
        return None
    t = event_time(alert)
    return None if t is None else (t - _EPOCH).total_seconds()


def _event_rule(e: dict, steps: dict) -> str:
    """The rule one event carries — its own, its CEP step's, or the one in the record a Flink ref holds as text."""
    got = e.get("rule_id") or (steps.get(e.get("step")) or {}).get("rule_id")
    if not got and isinstance(e.get("raw"), str):
        try:
            got = (json.loads(e["raw"]) or {}).get("rule_id")
        except (ValueError, AttributeError):
            got = None
    return str(got or "").strip()


def _step_spans(steps: dict) -> list:
    """`(first, last, rule)` of each CEP step that matched more than one event and says when: the time its unnamed
    events lie in."""
    out = []
    for s in steps.values():
        if not isinstance(s, dict) or int(s.get("count") or 0) <= 1:
            continue
        lo, hi = parse_ts(s.get("first_time")), parse_ts(s.get("last_time"))
        if lo is not None and hi is not None:
            out.append((lo, hi, str(s.get("rule_id") or "").strip()))
    return out


def own_events(src: dict | None) -> dict:
    """The events the case's detections fired on, the alert's and every campaign member's together:
    `{"events", "named", "spans", "rules", "whole", "hunt_ids", "processes"}` (`_events_of`). What a
    reader shows as what fired, what a citation may rest on, and where the case's history ends. It is NOT what a row
    is told from to count as evidence past the alert: that is the alert the case was opened on alone
    (`alert_events`), or a campaign's later detections could never bear on the case that holds them."""
    opened, members = _records(src)
    return _events_of(opened + members)


def _events_of(records: list) -> dict:
    """The events these detection records fired on: `{"events", "named", "spans", "rules", "whole", "ends"}`.

    Each record — an alert, the case's record under a dispatch payload's `alert`, a campaign member — gives
    the events its detection names (`triggering_events`). A CEP step that matched more than one event names only
    its first and last, so its time between them is a span (naive UTC datetimes) whose events are the alert's
    own too, unnamed. A record whose tier names none (anomaly, ueba) gives its evidence lookback in their
    place — wider than its own events, so a row is told from them less often, never more — and `whole` is
    then False: an event after the latest of them may still be one of its own, up to the time the record is dated
    at. `ends` holds that time of each such record, None when it has none (`_closed`). `named`: the events the
    detections named, without that stand-in — what a reader shows as what fired. `rules`: the rule each event
    and each spanned step carries, "" for one that carries none.
    `processes`: the process each event names (`host`, `cmd`, the second it happened `at`), when the alert names
    every one of its events and each is one process with its command line; [] otherwise (a hunt's matched
    row aggregates many, a CEP span hides some)."""
    out: dict = {"events": [], "named": [], "spans": [], "rules": [], "whole": bool(records), "ends": []}
    procs, every = [], True
    out["hunt_ids"] = [str(i) for x in records if isinstance(x.get("hunt_match"), dict)
                       and isinstance(x["hunt_match"].get("event_ids"), list)
                       for i in x["hunt_match"]["event_ids"] if i]
    for x in records:
        steps = x.get("steps") if isinstance(x.get("steps"), dict) else {}
        named = triggering_events(x)
        out["named"] += named
        if not named:
            named = [e for e in (x.get("contributing_events") or []) if isinstance(e, dict)]
            out["whole"] = False
            out["ends"].append(_closed(x))
        for e in named:
            cmd, at = str(e.get("cmd_line") or "").strip(), event_time(e)
            if cmd and at is not None and e is not x.get("hunt_match"):
                procs.append({"host": str(e.get("hostname") or "").strip().lower(), "cmd": cmd,
                              "at": at.replace(microsecond=0)})
            else:
                every = False
        out["events"] += named
        out["rules"] += [_event_rule(e, steps) for e in named]
        for lo, hi, rule in _step_spans(steps):
            out["spans"].append((lo, hi))
            out["rules"].append(rule)
    out["ran"], out["processes"] = procs, procs if every and out["whole"] and not out["spans"] else []
    return out


def _closed(record: dict):
    """The latest time a detection that names none of its events gives for itself, or None. A producer dates its alert by
    the last event it fired on (UEBA: the event that crossed) or by when it was found, so none of its events is later.
    `first_seen` alone says only when they began."""
    return max((t for t in (parse_ts(record.get(k)) for k in (*_TIME_FIELDS, "last_seen")
                            if k != "first_seen" and record.get(k)) if t is not None), default=None)


def _rule(r: dict) -> str:
    return str(r.get("rule_id") or r.get("alert_type") or "").strip()


def _is_umbrella(opened: list, own: dict) -> bool:
    """Whether the record a case was opened on is a campaign umbrella's synthetic alert and no detection: it says
    so (`alert_type`), or it declares no detection at all (no rule, no type, no pillar) and names no event it fired
    on and no time of its own. An ordinary alert that names nothing is a detection still (`_UNDATABLE`)."""
    return (any(str(r.get("alert_type") or "").upper() == "CAMPAIGN" for r in opened)
            or not (own["named"] or own["spans"] or _dated(opened) or any(_rule(r) or pillar(r) for r in opened)))


def _opening(members: list) -> int:
    """Which member an umbrella with no detection of its own was opened on: the one whose events began first, the
    first listed when none is dated."""
    began = [_began(_events_of([m]), _dated([m])) for m in members]
    dated = [i for i, t in enumerate(began) if t is not None]
    return min(dated, key=lambda i: began[i]) if dated else 0


_UNDATABLE = "the alert names no event and no time of its own, so no event can be told from it"


def _joined(r: dict, tenant) -> dict:
    """The values the grouping joins a detection on (`incident_keys.entities`), lower-cased, by kind. A written
    account name (`user_name`) is read without `DOMAIN\\` or `@domain` (`case_literals.keyed_form`): on a record
    the gateway gave no `user_key`, one person spelled two ways is not two entities. A `user_key` is kept whole,
    its domain is what tells two people of one name apart."""
    from agents import incident_keys
    out: dict = {}
    for kind, value in incident_keys.entities(dict(r, tenant_id=tenant)):
        low = str(value).lower()
        keyed = case_literals.keyed_form(low, "account") if kind == "user_name" else ""
        out.setdefault(kind, set()).add(keyed or low)
    return out


def _lead(record: dict) -> dict:
    """The alert a case was opened on, as its members are told from it (`_read_with`): the record without the
    detections folded beside it (the grouping read it alone when it joined them), the stages it declares, and
    the values it is joined on, read once when a member first needs them."""
    from agents import attack_chains
    alone = {k: v for k, v in record.items() if k != "campaign_member_alerts"}
    return {"record": alone, "stages": attack_chains.stages_of(alone), "joined": None}


def _read_with(lead: dict, m: dict) -> str:
    """Why a member detection's events are read WITH the alert's own, or "" when they are evidence past it. The same rule, or the same stage, on the same entity is the
    alert firing again: more of it is no evidence for it, whatever event each firing names.

    Another stage: an ATT&CK tactic the member's detection declares (`attack_chains.stages_of`) that the alert's
    does not, or that an alert declaring none (a vendor verdict, a score, an IOC match) says nothing of. Another
    entity: a value the grouping joins cases on (`incident_keys.entities`) that the alert does not carry, of a kind
    the alert names too — a kind only one of them names tells nothing either way. Another command: asked of a vendor
    verdict alone, whose rule id names the vendor and no rule (`fired_on.other_command`). A member that declares no
    stage, and an entity that cannot be read on either record, are UNKNOWN, which is never "another"; the reason says
    so, and never calls it the same."""
    from agents import attack_chains
    mine, theirs = lead["stages"], attack_chains.stages_of(m)
    if set(theirs) - set(mine):
        return ""
    tenant = lead["record"].get("tenant_id") or m.get("tenant_id")
    if lead["joined"] is None:
        lead["joined"] = _joined(lead["record"], tenant)
    here, there = lead["joined"], _joined(m, tenant)
    kinds = [k for k in there if k in here]
    if any(there[k] - here[k] for k in kinds):
        return ""
    where = ("on the same entity as the alert" if kinds else "entity UNKNOWN (the alert and this detection name no "
             "value of one kind that cases are joined on)")
    again = bool(m.get("rule_id")) and m.get("rule_id") == lead["record"].get("rule_id")
    verdict = again and pillar(m) == "vendor_verdict"
    if verdict and fired_on.other_command(m, lead["record"]):
        return ""
    stage = ("the same vendor's verdict as the alert, on no command that can be told from the alert's" if verdict else
             "the same rule as the alert" if again else
             f"at no stage the alert is not at ({', '.join(theirs)})" if theirs else
             "stage UNKNOWN (this detection declares no ATT&CK tactic)")
    return f"{stage}, {where}"


def _member(m: dict, shared: str) -> dict:
    """How one member detection is named: `member` as the campaign names it (`member_label`), `rule` the rule that
    fired, and `named` the two as one reader's phrase, the words every surface shows a member's event under."""
    label, rule = member_label(m, shared), _rule(m)
    return {"member": label, "rule": rule, "cid": m.get("cid"),
            "named": f"`{rule}` on {label}" if rule and label != rule else f"`{label}`"}


def _member_events(m: dict, shared: str, ctx: dict) -> dict:
    """One member detection whose events are evidence past the alert, told apart: `_member` with `events` and
    `hunt_ids`. The events are the ones it NAMES (its lookback is what else its entities did, not what it fired on)
    that the alert's own do not hold: each is asked of `row_beyond` against `ctx`, the same test and the same events
    a check's row is asked of (`hypotheses.place_rows`), so an event inside the alert's CEP span, in its hunt's list
    or in its own second stays the alert's own here exactly when a row of it would. `hunt_ids`: the events its hunt
    lists that the alert's own do not."""
    part = _events_of([m])
    return dict(_member(m, shared), events=[e for e in part["named"] if row_beyond(e, ctx)[1]],
                hunt_ids=[i for i in part["hunt_ids"] if i not in ctx["ids"] and i not in ctx["hunt_ids"]])


def _own_launch(m: dict, ctx: dict) -> list:
    """The event a member hunt lists when it is the process the alert fired on, under its launch record's id: one event, of
    that command line in the second it ran. A check that reads the launch back may give no command to tell it by."""
    match = m["hunt_match"] if isinstance(m.get("hunt_match"), dict) else {}
    ids = _events_of([m])["hunt_ids"]
    return ids if len(ids) == 1 and _seconds(match) and _ran(match, ctx).issuperset(_seconds(match)) else []


def alert_events(src: dict | None) -> dict:
    """`_events_of`'s reading of the alert the case was opened on — the record itself, and the case's record under a
    dispatch payload's `alert` — together with the members that are that alert firing again (`_read_with`), with
    `first` and `last`, when those events began and ended (`last` None when they are not all named).
    `members`: the member detections whose events count past the alert, with those events (`_member_events`).
    `read_with`: the members read with the alert, each `_member` with `why` and the `events` it named.
    `every`: all the case's detections' events with their first and last (`own_events`, `first_event`,
    `last_event`), None for a case with no member — what the benign side is told from (`hypotheses.place_rows`).

    An umbrella's synthetic alert is no detection (`_is_umbrella`), so the member whose events began first is what
    such a case was opened on (`_opening`). An ordinary alert that names no event and no time gives nothing to tell
    a row from: every member is then read with it, as the case's detections were before members counted at all.

    This is the one place that says which events cannot prove themselves: a row is another event than the alert's
    only against these (`hypotheses.place_rows`), and a link of a chain is the alert's own only when it is one of
    them (`chain_score`). `own_events` is every detection's events together, for showing what fired."""
    opened, members = _records(src)
    own = _events_of(opened)
    clock, lead, every = opened[:1], opened[-1], None
    if members:
        union = _events_of(opened + members)
        every = dict(union, first=_began(union, _datable(src)), last=_ended(union))
    undatable = not (own["named"] or own["spans"] or _dated(opened))
    if members and _is_umbrella(opened, own):
        lead = members.pop(_opening(members))
        opened, clock, undatable = opened + [lead], clock + [lead], False
        own = _events_of(opened)
    told = _lead(lead) if members else {}
    said = [(m, _UNDATABLE if undatable else _read_with(told, m)) for m in members]
    if any(why for _m, why in said):
        own = _events_of(opened + [m for m, why in said if why])
    first, last = _began(own, _dated(clock)), _ended(own)
    ctx, past = told_from(own, first, last), [m for m, why in said if not why]
    own["hunt_ids"] += [i for m in past for i in _own_launch(m, ctx)]
    ctx["hunt_ids"].update(own["hunt_ids"])
    shared = next((str(r["entity_value"]) for r in opened if r.get("entity_value")), "")
    return dict(own, first=first, last=last, every=every,
                members=[_member_events(m, shared, ctx) for m in past],
                read_with=[dict(_member(m, shared), why=why, events=_events_of([m])["named"])
                           for m, why in said if why])


ROW_TIMES = ("time", "event_time", "ts", "@timestamp", "first_seen", "last_seen", "first_time", "last_time")


def _gaps(own: dict, spans: list) -> list:
    """The times between these events, `(end of one, start of the next)` to the second: what happened there is another
    event. [] when the alert does not name them all with their times: one it leaves out may be there."""
    when = [(event_time(e, _EVENT_FIRST_FIELDS), event_time(e, _EVENT_LAST_FIELDS)) for e in own["events"]]
    if not own["whole"] or any(lo is None for lo, _hi in when):
        return []
    when = sorted([(lo.replace(microsecond=0), hi.replace(microsecond=0)) for lo, hi in when] + spans)
    out, end = [], None
    for lo, hi in when:
        if end is not None and lo > end:
            out.append((end, lo))
        end = hi if end is None else max(end, hi)
    return out


def told_from(own: dict, first, last) -> dict:
    """What `row_beyond` tells a row from: the ids, spans and processes of these events (`alert_events`, or its
    `every`), the seconds they began and ended in, and the gaps between them.

    Never the name of an event's type. Falcon calls every launch `ProcessRollup2`, Sysmon and Windows number a kind of
    event, a Kubernetes audit row is its verb: a row of the alert's own type is often another event, and a second
    sensor's record of the alert's own event carries another type."""
    first, last = (t.replace(microsecond=0) if t is not None else None for t in (first, last))
    spans = [(lo.replace(microsecond=0), hi.replace(microsecond=0)) for lo, hi in own["spans"]]
    return {"hunt_ids": set(own["hunt_ids"]), "ids": {str(e.get("event_id")) for e in own["events"] if e.get("event_id")},
            "first": first, "last": last, "spans": spans, "gaps": _gaps(own, spans), "procs": own["processes"],
            "ran": own["ran"]}


def _seconds(r: dict) -> list:
    return sorted(t.replace(microsecond=0) for t in (parse_ts(r.get(k)) for k in ROW_TIMES if r.get(k)) if t)


def _command(r: dict) -> str:
    return str(r.get("cmd_line") or r.get("command") or "").strip()


def _ran(r: dict, ctx: dict) -> set:
    """The seconds one of these events' processes ran the row's command line on its host; empty when it gives none."""
    cmd, host = _command(r), str(r.get("hostname") or "").strip().lower()
    return {p["at"] for p in ctx["ran"] if p["cmd"] == cmd and (not host or not p["host"] or p["host"] == host)}


def row_beyond(r: dict, ctx: dict) -> tuple:
    """(whether the row is told, whether it is another event than the alert's own, its times to the second). A row of the
    command line one of these events' processes ran, in the second it ran, is that event by another record of it, whatever
    id it carries. A row that gives none is told by its id and its time: what a process wrote in that second is another
    event."""
    eid, seen = str(r.get("event_id") or ""), _seconds(r)
    ids, spans, first, last = ctx["ids"], ctx["spans"], ctx["first"], ctx["last"]
    if eid and (eid in ids or eid in ctx["hunt_ids"]):
        return True, False, seen
    ran = _ran(r, ctx)
    if seen and ran.issuperset(seen):
        return True, False, seen
    if ctx["procs"] and _command(r):
        return bool(not ran or seen), bool(not ran or seen), seen
    if eid and ids and (not spans
                        or (seen and not any(lo <= t <= hi for t in seen for lo, hi in spans))):
        return True, eid not in ids, seen
    if seen and first is not None:
        return True, bool(seen[0] < first or (last is not None and seen[-1] > last)
                          or any(lo < t < hi for t in seen for lo, hi in ctx["gaps"])), seen
    return False, False, seen


def _began(part: dict, dated: list):
    times = ([t for t in (event_time(e, _EVENT_FIRST_FIELDS) for e in part["events"]) if t is not None]
             + [lo for lo, _ in part["spans"]] + dated)
    return min(times) if times else None


def _ended(part: dict):
    if None in part["ends"]:
        return None
    times = ([t for t in (event_time(e, _EVENT_LAST_FIELDS) for e in part["events"]) if t is not None]
             + [hi for _, hi in part["spans"]] + part["ends"])
    return max(times) if times else None


def first_event(src: dict | None):
    """When the events the case's detections fired on began — the earliest of them (`own_events`), of
    their spans and of the alert's and its members' own datable fields — as a naive UTC datetime, or None. The
    alert's fields alone are not it: an impossible-travel alert is timed at its SECOND login (lab #124: `time`
    16:08, the first login 14:08), so a bound taken from them lets the first of the events that raised it
    through. A dispatch payload carries the case's record under `alert` and its anchor and members beside
    it; both are read. Where the case's history ends (`incident_span`'s `BEFORE`): a member's events are
    the incident's, never its history. When the ALERT's own events began is `alert_events`' `first`."""
    return _began(own_events(src), _datable(src))


def last_event(src: dict | None):
    """When the events the case's detections fired on ended — the latest of them and their spans — or
    None when one of them does not name every one of its events (`own_events`'s `whole`): an event after the
    latest named may then be one of its own. The alert's datable fields are not read: a Sigma finding is
    timed when it was found and a hunt when it ran, both after the event."""
    return _ended(own_events(src))


BEFORE = "before"


def incident_span(src: dict | None, when: str = "") -> tuple:
    """`evidence_span` widened by the investigation margins — datetimes, or `(None, None)`.

    The pair BEFORE its spelling: `incident_window` renders it for ClickHouse. `when` = `BEFORE`: the
    margin before the first event that raised the alert, up to that event (`first_event`), which the
    lake's `before` leaves out.
    """
    import datetime as _dt
    lo, hi = evidence_span(src)
    if lo is None:
        return None, None
    lo = lo - _dt.timedelta(hours=WINDOW_BEFORE_H)
    if when == BEFORE:
        first = first_event(src)
        return min(lo, first - _dt.timedelta(hours=WINDOW_BEFORE_H)), first
    return lo, hi + _dt.timedelta(hours=WINDOW_AFTER_H)


def incident_window(src: dict | None, when: str = "") -> tuple:
    """(start, end) as ClickHouse datetime literals, anchored on the case's EARLIEST evidence.

    Never on the clock: a case can be worked days after the activity, and during an onboarding
    backfill the alert's own timestamps are months behind the wall clock, so a now()-relative window
    searches a period the attack is not in and returns a confident zero.

    `("", "")` when nothing datable is present — the callers treat that as "do not bound", which is
    why the field list has to be the union. A missing bound is not a wider search; it is a search of
    the wrong period that cannot say so.
    """
    lo, hi = incident_span(src, when)
    if lo is None:
        return "", ""
    return lo.strftime("%Y-%m-%d %H:%M:%S"), hi.strftime("%Y-%m-%d %H:%M:%S")

