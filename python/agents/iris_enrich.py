"""DFIR-IRIS case population — shared by TORA / VERA / Kira / the bridge.

Thin, defensive client over the DFIR-IRIS v2.4.x REST API. Every write LOGS the
exact reject + SKIPS that artifact (instrument-then-fix, best-effort, never
blocks the investigation path). FK integers (ioc_type_id, asset_type_id,
event_category_id) are resolved at RUNTIME from the live instance + cached —
NOT hard-coded, since they're DB-row ints that vary per instance. Verify
against your IRIS version's /manage/*/list on first run.
"""
from __future__ import annotations

import contextlib
import contextvars
import json
import re
from pathlib import Path
import hashlib
import hmac
import inspect
import logging
import os
import threading
import time
from functools import lru_cache, wraps
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from urllib.parse import quote

import httpx

from _common import (attack_tactics, case_state as _case_state, decision_stamp, grouping_policy, knowledge, run_marker,
                     secret_env, tenants, utc as _utc)
from _common.whole import NOT_SHOWN, OMITTED_RE, capped, markdown_parts, omitted, pack, whole_or_omit
from agents.tools import row_profile
from agents import guardrails
from agents.guardrails import mark_injection
from agents.tools.deobfuscate import (decode_from_alert, deobfuscate as _deobfuscate, is_public_address,
                                      observables as _observables)
from agents import (alert_repeat, attack_chains, case_commands, case_origin, case_path, case_literals, case_progress, conclusion_request, crown_jewels, entity_scope, entity_table, fired_on, host_key,
                    hypotheses, incident_keys, infrastructure, ioc_grounding, known_env, network_zones, pivot_queries, playbook_guide,
                    playbooks, response_actions, source_systems, stopped_run, summary_sections, task_kind)

log = logging.getLogger("aletheia.iris_enrich")

IRIS_URL = os.getenv("IRIS_URL", "http://dfir-iris.aletheia.svc.cluster.local:8000")
_TIMEOUT = float(os.getenv("IRIS_TIMEOUT_S", "15"))

ROLES = ("platform", "kira", "tora", "vera")
AGENT_ROLES = ("kira", "tora", "vera")
ADMIN = "admin"
_ROLE: contextvars.ContextVar = contextvars.ContextVar("iris_role", default=None)
PLATFORM_ROUTES = ("/manage/",)


@contextlib.contextmanager
def acting_as(role: str):
    """Run the calls inside as `role`'s IRIS account. A ContextVar: a thread started inside does not inherit
    it unless it runs in `contextvars.copy_context()`."""
    if role not in ROLES and role != ADMIN:
        raise ValueError(f"acting_as: {role!r} is not an IRIS role")
    token = _ROLE.set(role)
    try:
        yield role
    finally:
        _ROLE.reset(token)


def acting_role() -> str | None:
    """The role this call acts as, or None outside a listener."""
    return _ROLE.get()


def _acting(path: str = "") -> str | None:
    who = _ROLE.get()
    return "platform" if who in AGENT_ROLES and str(path).startswith(PLATFORM_ROUTES) else who


def _keyring():
    """`iris_mcp.identity`, which holds the keys in iris-mcp's memory; None where the package is absent."""
    try:
        from iris_mcp import identity
    except ImportError:
        return None
    return identity


def _headers(path: str = "", content_json: bool = True) -> dict | None:
    """The one place an IRIS bearer is built: the key of the account this call acts as on `path`.
    None — and `IRIS_IDENTITY role=… state=unavailable` in the log, once per reason — when no role was set
    or the role holds no ready key; nothing is then sent, and nothing raises."""
    who = _acting(path)
    keys = _keyring()
    key = keys.key(who) if keys is not None and who else None
    if not key:
        if keys is not None:
            keys.unavailable(who)
        else:
            log.warning("IRIS_IDENTITY role=%s state=unavailable reason=no identity module here", who)
        return None
    out = {"Authorization": f"Bearer {key}"}
    if content_json:
        out["Content-Type"] = "application/json"
    return out


def _request(method: str, path: str, *, body=None, files=None, data=None, timeout: float | None = None):
    """One IRIS request as the account this call acts as, with the bearer `_headers` builds — the one sender
    every IRIS read and write goes through. None when no key was held (nothing sent). A 401 asks
    `iris_mcp.identity` for a new key, once per key generation, and the request goes once more with it.
    A transport failure raises `httpx.HTTPError`, as httpx does."""
    who, keys = _acting(path), _keyring()
    r = None
    for attempt in (1, 2):
        gen = keys.generation(who) if keys is not None and who else 0
        hdr = _headers(path, content_json=files is None)
        if hdr is None:
            return None
        if method == "GET":
            r = httpx.get(f"{IRIS_URL}{path}", headers=hdr, timeout=timeout or _TIMEOUT, verify=False)
        elif files is not None:
            r = httpx.post(f"{IRIS_URL}{path}", headers=hdr, files=files, data=data,
                           timeout=timeout or _TIMEOUT, verify=False)
        else:
            r = httpx.post(f"{IRIS_URL}{path}", json=body, headers=hdr, timeout=timeout or _TIMEOUT, verify=False)
        if r.status_code != 401 or attempt == 2 or keys is None or not keys.unauthorized(who, gen):
            break
    if r.status_code in (401, 403):
        log.warning("[iris] IRIS_DENIED role=%s %s %s → %d", who, method, path.split("?")[0], r.status_code)
    return r


def _post(path: str, body: dict) -> dict | None:
    try:
        r = _request("POST", path, body=body)
        if r is None:
            return None
        if r.status_code >= 400:
            log.warning("[iris] POST %s → %s %s", path, r.status_code, r.text)
            return None
        body = r.json()
        if isinstance(body, dict) and str(body.get("status", "success")).lower() not in ("success", ""):
            log.warning("[iris] POST %s → 200 but status=%s: %s", path, body.get("status"),
                        body.get("message"))
            return None
        return body
    except httpx.HTTPError as e:
        log.warning("[iris] POST %s failed: %r", path, e)
        return None


def _get(path: str) -> dict | list | None:
    try:
        r = _request("GET", path)
        if r is None or r.status_code >= 400:
            return None
        return r.json()
    except httpx.HTTPError as e:
        log.debug("[iris] GET %s failed: %r", path, e)
        return None


def get_asset(case_id: int, asset_id: int) -> dict:
    """One asset by PK — the probe that tells a LIST which does not return a write apart from a write
    that never persisted.

    Deliberately NOT built on `_get`, which folds a 404, a 500 and a transport failure into one `None`.
    Those are three different answers here and the whole value of the probe is which one it is, so the
    status code is carried out rather than collapsed.
    """
    try:
        r = _request("GET", f"/case/assets/{int(asset_id)}?cid={int(case_id)}")
    except httpx.HTTPError as e:
        return {"error": repr(e)}
    if r is None:
        return {"error": "not sent: this call's role holds no IRIS key"}
    if r.status_code >= 400:
        return {"status_code": r.status_code, "found": False}
    try:
        body = r.json()
    except ValueError:
        return {"status_code": r.status_code, "error": "response is not JSON"}
    data = body.get("data") if isinstance(body, dict) else body
    out = {"status_code": r.status_code, "found": bool(data)}
    if isinstance(data, dict):
        for k in ("case_id", "cid", "asset_case_id"):
            if data.get(k) not in (None, ""):
                out["on_case"] = data[k]
                break
    return out


def _post_id(resp: dict | None, *keys: str) -> int | None:
    """The created row's PK from an IRIS add-response `data` — `<obj>_id` first,
    then the generic `id` (IRIS add endpoints vary). None if absent."""
    data = (resp or {}).get("data") or {}
    if not isinstance(data, dict):
        return None
    for k in keys:
        if data.get(k):
            return data[k]
    return data.get("id")


TIMELINE_CONTENT_MAX = int(os.getenv("IRIS_TIMELINE_CONTENT_MAX", "8000"))
IOC_VALUE_MAX = int(os.getenv("IRIS_IOC_VALUE_MAX", "512"))
DESC_MAX = int(os.getenv("IRIS_DESC_MAX", "2000"))
CELL_MAX = int(os.getenv("IRIS_CELL_MAX", "1000"))
CELL_WHERE = "the raw log of this row"
CASE_RECORDS = "this case's evidence files and evidence notes"


def inline(v, room=None, where: str = CASE_RECORDS) -> str:
    """`v` on one line — newlines folded to spaces — whole, or past `room` left out whole."""
    t = "" if v in (None, "") else str(v).replace("\r", " ").replace("\n", " ").strip()
    return whole_or_omit(t, room, where)


def cell(v, room=CELL_MAX, where: str = CELL_WHERE) -> str:
    """A Markdown TABLE cell. A newline ends the row early and a `|` opens a new column, so both are
    neutralised; the value is whole, or past `room` left out with a pointer to its full copy. An empty value
    says so, `None`, never a blank or a dash a reader could take for a value."""
    if v in (None, ""):
        return "None"
    return inline(v, room, where).replace("|", "\\|")


def _json_block(v, limit: int, where: str = CASE_RECORDS) -> str:
    """A ```json fence whose contents PARSE, or a declared reduction — never a sliced dump.

    A slice of JSON inside a ```json fence is not JSON: the reader copies it out and it will not
    parse. Whole top-level entries are kept until the budget is spent, and the rest are named with
    a count and where the full value is."""
    try:
        full = json.dumps(v, indent=2, default=str)
    except Exception:                                             # noqa: BLE001
        return f"```\n{whole_or_omit(v, limit, where)}\n```"
    if len(full) <= limit:
        return f"```json\n{full}\n```"
    if isinstance(v, dict):
        kept: dict = {}
        for k in list(v.keys()):
            trial = dict(kept, **{k: v[k]})
            if len(json.dumps(trial, indent=2, default=str)) > limit - 160:
                break
            kept = trial
        left = [str(k) for k in v if k not in kept]
        if left:
            kept["_omitted_keys"] = (f"{len(left)} key(s) omitted to fit {limit} chars, full copy: "
                                     f"{where}: " + ", ".join(left))
        return f"```json\n{json.dumps(kept, indent=2, default=str)}\n```"
    return f"```json\n{json.dumps({'_omitted': omitted(len(full), where)}, indent=2)}\n```"


_VALUE_IPV4 = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2})\b)?")
_VALUE_HASH = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
UNVERIFIED_VALUE_MARK = "[unverified: in no retrieved row and not in the alert]"


def _address(text: str):
    """`text` as an IPv4 address a host can hold, or None. An octet past 255 is no address, and a
    leading 0 is "this network", which no event has as a source or destination — where a dotted
    version string (`0.55.0.1`) lands."""
    import ipaddress
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    return None if text.startswith("0.") else addr


def _network(text: str):
    """`text` as an IPv4 network (`10.0.0.0/8`), or None when the prefix length is no prefix length."""
    import ipaddress
    try:
        return ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        return None


def _scope_range(net) -> bool:
    """A non-global block of /16 or wider (`10.0.0.0/8`, `172.16.0.0/12`, `100.64.0.0/10`) is a scope a report
    states — "traffic to internal ranges" — not a value it observed: naming it asserts nothing about the case.
    A narrower one (`10.42.3.0/24`) is a claim, and is checked."""
    return net is not None and net.prefixlen <= 16 and not net.is_global


def _value_spans(text: str) -> list:
    """`(start, end, kind, value)` for each address (`ip`), network (`cidr`) and hash `text` names."""
    out = []
    for m in _VALUE_IPV4.finditer(text):
        if _address(m.group(1)) is None:
            continue
        cidr = m.group(2) is not None and _network(m.group(0)) is not None
        if cidr and _scope_range(_network(m.group(0))):
            continue
        kind, value = ("cidr", m.group(0)) if cidr else ("ip", m.group(1))
        out.append((m.start(), m.start() + len(value), kind, value))
    out += [(m.start(), m.end(), "hash", m.group(0)) for m in _VALUE_HASH.finditer(text)]
    return ioc_grounding.merge_spans(out, ioc_grounding.extra_value_spans(text), ioc_grounding.name_spans(text))


def _holds(corpus: str, value: str) -> bool:
    """`value` in `corpus` AS A VALUE: `10.0.0.1` is not held by `10.0.0.10`."""
    v = value.strip().lower()
    return bool(v) and re.search(r"(?<![\w.\-:])" + re.escape(v) + r"(?![\w.\-])", corpus) is not None


def unheld_values(text, corpus) -> list:
    """`[(kind, value)]`, once each in order: every address, network and hash `text` names that
    `corpus` — the values a source recorded — does not hold. A network is held when an address the
    corpus holds lies inside it: `10.0.0.0/8` names a range, and its first address is in no row."""
    corpus = str(corpus or "").lower()
    addrs, out = None, []
    for _s, _e, kind, value in _value_spans(str(text or "")):
        if (kind, value) in out or _holds(corpus, value) or kind in ioc_grounding.NAMES and ioc_grounding.holds_name(corpus, value):
            continue
        if kind == "cidr":
            if addrs is None:
                addrs = [a for a in (_address(m.group(1)) for m in _VALUE_IPV4.finditer(corpus)) if a]
            if any(a in _network(value) for a in addrs):
                continue
        out.append((kind, value))
    return out


def _defanged(kind: str, value: str) -> str:
    """How a report writes an indicator nobody may act on: readable whole, never a live indicator."""
    return ioc_grounding.defang_indicator(kind, value)


def withhold_unheld(text, corpus) -> tuple:
    """`(text, [(kind, value)])`: each value `unheld_values` finds, defanged where it stands with
    `UNVERIFIED_VALUE_MARK` beside it. Not deleted — a suppressed claim is one nobody can review — and
    not left live, where it reads as a row's."""
    text = str(text or "")
    bad = unheld_values(text, corpus)
    if not bad:
        return text, []
    out, at = [], 0
    for start, end, kind, value in _value_spans(text):
        if (kind, value) in bad and start >= at:
            out += [text[at:start], f"{_defanged(kind, value)} {UNVERIFIED_VALUE_MARK}"]
            at = end
    return "".join(out) + text[at:], bad


_IRIS_TS = "%Y-%m-%dT%H:%M:%S.%f"


def _iso_time(v) -> str:
    """IRIS `event_date` as `YYYY-MM-DDTHH:MM:SS.ffffff` (UTC naive), never passing raw
    sub-microsecond/offset strings through untouched. Unparseable non-empty inputs fall back to now."""
    if v in (None, ""):
        return _utc.now().strftime(_IRIS_TS)
    parsed = _utc.parse(v)
    if parsed is None:
        log.info("[iris] event_date %.40r is neither epoch nor ISO — using now(); the event is kept "
                 "with an approximate time rather than refused by IRIS", str(v))
        return _utc.now().strftime(_IRIS_TS)
    return parsed.strftime(_IRIS_TS)


_VOCABS: dict = {}
_VOCAB_NAME_KEYS = ("asset_name", "type_name", "name", "category_name", "severity_name")
_VOCAB_ID_KEYS   = ("asset_id", "type_id", "id", "category_id", "severity_id")


def _vocab(slot: str, paths: tuple, label: str) -> dict:
    """`{name.lower(): id}` for one IRIS vocabulary, cached ONLY once non-empty.

    An `@lru_cache` here caches a FAILURE as readily as a result: one empty read while IRIS is still
    starting froze `{}` for the life of the process, and the callers that fail closed then skipped
    every artifact afterwards, silently. Cache the success, retry the emptiness.

    `paths` is tried in order because the routes are not named consistently (`ioc-types` plural,
    `asset-type` singular), and an empty read logs the envelope so the next run names the shape
    rather than starting a bisect."""
    if _VOCABS.get(slot):
        return _VOCABS[slot]
    tried = []
    for path in paths:
        rows = _iris_rows(_get(path)) or []
        got = {}
        for r in rows:
            name = next((r[k] for k in _VOCAB_NAME_KEYS if r.get(k)), None)
            rid = next((r[k] for k in _VOCAB_ID_KEYS if r.get(k) is not None), None)
            if name and rid is not None:
                got[str(name).lower()] = rid
        if got:
            _VOCABS[slot] = got
            if path != paths[0]:
                log.info("[iris] %s vocabulary resolved from %s (not %s)", label, path, paths[0])
            return got
        tried.append(f"{path}: {len(rows)} row(s), keys="
                     f"{sorted(rows[0]) if rows and isinstance(rows[0], dict) else 'n/a'}")
    log.warning("[iris] %s vocabulary is EMPTY — %s. Every artifact needing it is skipped, and a "
                "skipped artifact looks exactly like a case that had none.", label, " · ".join(tried))
    return {}


def _ioc_types() -> dict:
    return _vocab("ioc", ("/manage/ioc-types/list",), "IOC type")


def _asset_types() -> dict:
    return _vocab("asset", ("/manage/asset-type/list", "/manage/asset-types/list"), "asset type")


def _event_categories() -> dict:
    return _vocab("event_cat", ("/manage/event-categories/list",), "event category")


def _severities() -> dict:
    return _vocab("severity", ("/manage/severities/list",), "case severity")


def _classifications() -> dict:
    return _vocab("classification", ("/manage/case-classifications/list",), "case classification")


def _analysis_statuses() -> dict:
    return _vocab("analysis_status", ("/manage/analysis-status/list",), "analysis status")


def _ioc_type_id(kind: str, default_name: str = "other") -> int | None:
    t = _ioc_types()
    return t.get(kind.lower()) or t.get(default_name)


IOC_FIELD_TYPES = {"src_ip": "ip-src", "dst_ip": "ip-dst", "hostname": "hostname", "user_key": "account",
                   "user_name": "account", "dns_query": "domain",
                   "obs_ip": "ip-dst", "obs_hostname": "domain", "obs_url": "url", "obs_email": "email"}
IOC_HASH_FIELDS = ("obs_hash", "file_hash", "process_hash")


def _typed(field: str, value) -> tuple:
    """`(value, IRIS type)` for `value` as field `field` holds it; `("", "")` when that field types nothing."""
    v = str(value or "").strip()
    if field in IOC_HASH_FIELDS:
        algo, _, digest = v.lower().partition(":")
        return (digest, algo) if digest else ("", "")
    return (v, IOC_FIELD_TYPES[field]) if v and field in IOC_FIELD_TYPES else ("", "")


def ioc_type_of(value, alert: dict | None) -> str:
    """The IRIS type of `value` by the field of the case's own data holding it — a role field or an
    observable column of the alert, a campaign member, a hunt finding or a contributing event, or the
    observables of one's command line — else by `deobfuscate.observables` of the value itself, when one
    of them is the whole value. "other" when nothing types it: a claimed type is not a type."""
    v = str(value or "").strip().lower()
    alert = alert if isinstance(alert, dict) else {}
    rows = [r for r, _w in _detection_records(alert)] + [
        e for e in (alert.get("contributing_events") or [])[:40] if isinstance(e, dict)]
    sources = [src for row in rows for src in
               [row] + ([_deobfuscate(str(row["cmd_line"]))["iocs"]] if row.get("cmd_line") else [])]
    for src in sources + [_observables(v)]:
        for f in (*IOC_FIELD_TYPES, *IOC_HASH_FIELDS):
            held = src.get(f)
            for x in (held if isinstance(held, (list, tuple)) else [held]):
                got, kind = _typed(f, x)
                if kind and v in (got.lower(), str(x).strip().lower()):
                    return kind
    return "other"


_ASSET_TYPE = {"host": "windows - computer", "windows": "windows - computer",
               "linux": "linux - computer", "mac": "mac - computer", "account": "account"}


def _asset_type_id(kind: str) -> int | None:
    name = _ASSET_TYPE.get(kind.lower(), kind.lower())
    tid = _asset_types().get(name)
    if tid is None:
        log.warning("[iris] asset type %r (kind %r) is not in the IRIS vocabulary", name, kind)
    return tid


def _host_kind(row: dict) -> tuple[str, str]:
    """(kind, basis) for a host from the row's own process evidence; the telemetry carries no OS field."""
    hay = " ".join(str(row.get(k) or "") for k in
                   ("process_name", "parent_process_name", "cmd_line", "file_path")).lower()
    if ".exe" in hay or "\\" in hay or "powershell" in hay:
        return "windows", "OS inferred from Windows process evidence"
    if any(n in hay for n in ("/bin/", "/usr/", "/etc/", "/tmp/", "bash", "sh -c")):
        return "linux", "OS inferred from Unix process evidence"
    return "host", "OS not in the telemetry — type is the default"


_IRIS_SEVERITY = {0: "unspecified", 1: "informational", 2: "low", 3: "medium", 4: "high",
                  5: "critical", 6: "critical"}

_CLASSIFICATION_BY_TECHNIQUE = (
    ("fraud:phishing", ("T1566",)),
    ("intrusion-attempts:exploit-known-vuln", ("T1190", "T1133", "T1210")),
    ("intrusion-attempts:login-attempts", ("T1110",)),
    ("malicious-code:ransomware", ("T1486", "T1490")),
    ("availability:dos", ("T1498", "T1499")),
    ("intrusion:domain-compromise", ("T1003.006", "T1207", "T1484")),
    ("intrusion:privileged-account-compromise", ("T1068", "T1548", "T1134", "T1003", "T1558")),
    ("information-content-security:unauthorised-information-access",
     ("T1048", "T1041", "T1567", "T1020", "T1114", "T1530")),
    ("intrusion:botnet-member", ("T1071", "T1090", "T1572", "T1573", "T1095", "T1568")),
    ("intrusion:unprivileged-account-compromise", ("T1078", "T1098", "T1136", "T1556")),
    ("intrusion:application-compromise", ("T1505",)),
    ("information-gathering:scanner", ("T1046", "T1595", "T1018", "T1087", "T1069", "T1082")),
    ("malicious-code:trojan-malware", ("T1059", "T1053", "T1543", "T1547", "T1546", "T1055",
                                       "T1027", "T1105", "T1204")),
)


_CLASSIFICATION_BY_CONTRIBUTOR = {
    "auth_fail": "intrusion-attempts:login-attempts", "auth_chain_60s": "intrusion-attempts:login-attempts",
    "cloudtrail_root": "intrusion:privileged-account-compromise",
    "k8s_privesc": "intrusion:privileged-account-compromise",
    "ioc_match": "intrusion:botnet-member", "process_event": "malicious-code:trojan-malware",
}


def case_signature(alert: dict | None) -> dict:
    """What a case's fields and artifacts derive from: the worst OCSF severity, the ATT&CK techniques
    and the hosts/accounts across the alert and its campaign members. Pure — safe on a key-less caller."""
    alert = alert if isinstance(alert, dict) else {}
    alerts = [alert] + [m for m in (alert.get("campaign_member_alerts") or []) if isinstance(m, dict)]
    sev, tech, contrib = 0, set(), {}
    for a in alerts:
        level = str(a.get("severity_id") or "0").strip()
        sev = max(sev, min(6, int(level))) if level.isdigit() else sev
        t = a.get("mitre_techniques") or []
        tech.update(str(x).upper() for x in ([t] if isinstance(t, str) else t) if x)
        for k, w in (a.get("contributors") or {}).items() if isinstance(a.get("contributors"), dict) else ():
            name = str(k).split(":", 1)[0]
            contrib[name] = max(contrib.get(name, 0), w if isinstance(w, (int, float)) else 0)
    return {"severity": sev, "techniques": tech, "contributors": contrib,
            "entities": {str(a[f]).lower() for a in alerts
                         for f in ("hostname", "user_key" if a.get("user_key") else "user_name") if a.get(f)}}


def case_fields(alert: dict | None) -> dict:
    """`severity_id` + `classification_id` for a case record, resolved by NAME against IRIS."""
    sig = case_signature(alert)
    out = {}
    sev = _severities().get(_IRIS_SEVERITY[sig["severity"]])
    if sev is not None:
        out["severity_id"] = sev
    name = next((n for n, prefixes in _CLASSIFICATION_BY_TECHNIQUE
                 if any(t.startswith(p) for t in sig["techniques"] for p in prefixes)), None)
    if name is None:
        name = next((_CLASSIFICATION_BY_CONTRIBUTOR[c] for c, _w in sorted(
            sig["contributors"].items(), key=lambda kv: -kv[1]) if c in _CLASSIFICATION_BY_CONTRIBUTOR), None)
    cls = _classifications().get(name) if name else None
    if cls is not None:
        out["classification_id"] = cls
    return out


def _iris_rows(data, *inner: str):
    """The row list inside an IRIS list response — or **None** when the payload is not one.

    IRIS 2.4.27 returns list endpoints in three shapes: a bare list, `{"data": [...]}`, and the
    DataTables `{"data": {"<key>": [...], "state": {...}}}`. This unwrapping was written seven times
    and four of those seven ended in `else: rows = []` while three ended in `or []` — which guards
    EMPTINESS, not type. `{"data": 12}` therefore left `rows = 12`, and `for r in rows` raised
    `TypeError: 'int' object is not iterable` from inside a best-effort resolver that documents
    itself as returning None when IRIS cannot be read. In the bridge that exception surfaced one
    layer up as "campaign task seeding failed", so a single unexpected payload shape left a campaign
    umbrella with no investigation board at all.

    Returns only the dict rows: a wrapper dict iterated as a list yields its string KEYS, and every
    caller then does `r.get(...)` on a `str`.

    None means "not a list response" and is deliberately distinct from `[]` — a caller deciding
    whether a case may still absorb a recurrence has to tell "nothing is closed" from "I don't
    know", because the two demand opposite failure directions.
    """
    if data is None:
        return None
    payload = data.get("data") if isinstance(data, dict) else data
    if payload is None and isinstance(data, dict):
        payload = data
    if isinstance(payload, dict):
        for k in (inner or ("data", "cases", "tasks", "rows")):
            if isinstance(payload.get(k), list):
                payload = payload[k]
                break
        else:
            return None
    if not isinstance(payload, list):
        return None
    return [r for r in payload if isinstance(r, dict)]


TENANT_CUSTOMER_DIR = os.getenv("TENANT_CUSTOMERS_DIR", "/etc/aletheia-tenant-customers")
UNMAPPED = "unmapped"


class UnmappedTenant(Exception):
    """A tenant with no IRIS customer of its own: nothing of it is created in IRIS (A6-07)."""


class CustomersUnread(Exception):
    """The IRIS customer list could not be read: a transient failure, never `unmapped` — a held alert is not
    re-driven, so an outage read as a missing customer would strand it."""


CUSTOMER_LIST_TTL_S = 60.0
_CUSTOMERS: dict = {"at": 0.0, "ids": {}}


def _tenant_customers() -> dict:
    """`aletheia-tenant-iris-customers` as `{tenant: IRIS customer name}`: one key per tenant (its grammar) holding
    the customer's name, the ConfigMap the tenant registry renders (`make tenant-projections`), read on every call.
    Any other key (`registry.digest`), or an empty value, declares nothing."""
    out = {}
    try:
        for p in Path(TENANT_CUSTOMER_DIR).iterdir():
            name = p.read_text(encoding="utf-8").strip() if tenants.valid(p.name) and p.is_file() else ""
            if name:
                out[p.name] = name
    except OSError:
        pass
    return out


def customer_ids(fresh: bool = False) -> dict:
    """`{customer name: id}` from `/manage/customers/list` (the platform's `customers_read`), cached
    `CUSTOMER_LIST_TTL_S`. `CustomersUnread` when IRIS gives no list."""
    now = time.monotonic()
    if not fresh and _CUSTOMERS["ids"] and now - _CUSTOMERS["at"] < CUSTOMER_LIST_TTL_S:
        return _CUSTOMERS["ids"]
    rows = _iris_rows(_get("/manage/customers/list"), "data")
    if rows is None:
        raise CustomersUnread("IRIS /manage/customers/list gave no list")
    ids = {str(r["customer_name"]): int(r["customer_id"]) for r in rows
           if r.get("customer_name") and str(r.get("customer_id", "")).isdigit()}
    _CUSTOMERS.update(at=now, ids=ids)
    return ids


def customer_for_tenant(tenant: str) -> int:
    """The IRIS customer this tenant's cases and IRIS Alerts belong to: the ONE owner of the mapping, which
    `tenant_for_customer` reads the other way. The tenant names its customer in `aletheia-tenant-iris-customers`;
    iris-mcp creates a declared customer IRIS lacks (`iris_mcp.identity`). IRIS separates work by customer;
    `case_tags` gates nothing.

    `UnmappedTenant` for a tenant with no entry, one whose customer another tenant also names, or a customer
    IRIS does not hold; `CustomersUnread` when the list cannot be read, or the map declares no tenant at all (a
    render always holds `sys`: an empty map is one this pod has not read yet). It used to fall back to the default
    customer, so every unmapped tenant's cases sat in one customer, open to any analyst granted it."""
    t = str(tenant or "").strip()
    held = _tenant_customers()
    if not held:
        raise CustomersUnread(f"{TENANT_CUSTOMER_DIR} declares no tenant on this pod: the tenant map is not read yet")
    name = held.get(t, "")
    shared = sorted(o for o, n in held.items() if n == name and o != t)
    if name and not shared:
        cid = customer_ids().get(name) or customer_ids(fresh=True).get(name)
        if cid:
            return cid
    raise UnmappedTenant(
        (f"tenant {tenant!r}: its IRIS customer {name!r} is also declared for {', '.join(shared)}" if shared else
         f"tenant {tenant!r}: IRIS holds no customer named {name!r} (iris-mcp creates it when the map names it)"
         if name else
         f"tenant {tenant!r} has no IRIS customer") + f" in {TENANT_CUSTOMER_DIR} — nothing of it is created "
        "in IRIS until it has one of its own")


def case_body(name: str, tenant: str, alert: dict | None = None, verdict: dict | None = None,
              tags: str = "", custom_attributes: dict | None = None) -> dict:
    """The `/manage/cases/add` body. Its `case_description` is the whole Summary, rendered here from the
    alert and TORA's triage (`creation_summary`): no caller hands in text.

    v2.4.27: `case_soc_id` must be present and `case_customer` is a live FK; omitting either 400s
    with no field named. Keys the schema does not know are dropped SILENTLY. `case_tags` is sent here
    but the add never saves it — `check_stored` writes it with a follow-up update.

    `case_soc_id` carries the alert's id with the same precedence as TORA's verdict record
    (`tora_agent._write_verdict`, `case_sweep.build_payload`), so a case can be found by the alert
    that opened it (`/manage/cases/filter?case_soc_id=`) rather than only through Redis or prose.
    The column is `String(256)`: a longer id is sent as "" — a cut id is another key and joins nothing.
    `UnmappedTenant` when the tenant has no IRIS customer of its own (`customer_for_tenant`)."""
    return _case_add(name, tenant, alert, verdict, tags, custom_attributes)[0]


def _case_add(name: str, tenant: str, alert: dict | None, verdict: dict | None, tags: str = "",
              custom_attributes: dict | None = None, kind: str = "detection") -> tuple:
    """`(body, rest)`: the add body, and the part of the opening past `SUMMARY_MAX` (None when it fits)."""
    a = alert if isinstance(alert, dict) else {}
    soc_id = str(a.get("event_id") or a.get("alert_id") or a.get("finding_id") or "")
    if len(soc_id) > 256:
        log.warning("[iris] alert id is %d chars, over case_soc_id's 256 — case %r is opened without "
                    "its join key", len(soc_id), name)
        soc_id = ""
    summary, rest = creation_summary(a, verdict, kind)
    return ({"case_name": name, "case_description": summary, "case_soc_id": soc_id,
             "case_customer": customer_for_tenant(tenant),
             "custom_attributes": custom_attributes or {},
             "case_tags": ",".join(t for t in ("aletheia", tenant, "AI_PROPOSED", tags) if t),
             **case_fields(alert)}, rest)


def create_case(name: str, tenant: str, alert: dict | None = None,
                verdict: dict | None = None, kind: str = "detection") -> int | None:
    """Open a case: ONE write, the add, carrying its whole Summary (design G2). `verdict` is TORA's
    triage as `_tora_triage` returns it — `triage` "ok" or "failed" — or None when nothing triaged it.
    `UnmappedTenant`, before any IRIS call, when the tenant has no IRIS customer of its own."""
    body, rest = _case_add(name, tenant, alert, verdict, kind=kind)
    data = ((_post("/manage/cases/add", body) or {}).get("data")) or {}
    cid = data.get("case_id")
    if cid:
        sent, stored = body["case_description"], data.get("case_description")
        key = secret_env.declared(SUMMARY_KEY_ENV)
        log.info("[iris] case %s created: %s", cid, name)
        log.info("[iris] SUMMARY_AT_OPEN case=%s sections=%d chars=%d continued=%d stored_as_sent=%s",
                 cid, sum(1 for a in summary_sections.ACTORS if key and summary_sections.span(sent, a, key)),
                 len(sent), int(rest is not None), "-" if not isinstance(stored, str) else int(stored == sent))
        if rest is not None and not add_note(cid, SUMMARY_CONTINUED_NOTE, rest):
            log.warning("[iris] case %s: the opening's continuation note %r could not be written — its "
                        "Summary points at a note that is not there", cid, SUMMARY_CONTINUED_NOTE)
        check_stored(cid, body, data)
    return cid


def check_stored(case_id: int, sent: dict, stored: dict) -> bool:
    """Did IRIS store the case fields it was sent? Its add/update answer is the stored record for the
    scalar fields. It is not for `case_tags`: v2.4.27's add never saves them (only update calls
    `save_case_tags`) and its answer never echoes them, so they are read back from the case detail and
    written by an update when absent.

    Best-effort: logs and returns False, never raises. `create_case` calls it after IRIS holds the case,
    so a raise would lose that case's id and everything its caller sets up on it."""
    try:
        stored = stored if isinstance(stored, dict) else {}
        ok = True
        drift = {k: (sent[k], stored.get(k))
                 for k in ("severity_id", "classification_id", "case_customer", "case_soc_id")
                 if k in sent and k in stored and str(stored.get(k)) != str(sent[k])}
        missing = [k for k in ("severity_id", "classification_id") if k in sent and k not in stored]
        if drift or missing:
            log.warning("[iris] case %s: IRIS did not store what was sent — %s%s", case_id,
                        ", ".join(f"{k} sent {a!r} stored {b!r}" for k, (a, b) in drift.items()),
                        f" · absent from the response: {missing}" if missing else "")
            ok = False
        if "case_name" in sent and "severity_id" not in sent:
            log.warning("[iris] case %s: created with no severity_id, so IRIS set it to Medium "
                        "whatever the alert said — the severity vocabulary did not resolve it", case_id)
        if "case_tags" in sent:
            ok = _persist_case_tags(case_id, sent["case_tags"]) and ok
        return ok
    except Exception as e:                                       # noqa: BLE001 — best-effort check
        log.warning("[iris] case %s: stored-field check failed (%r)", case_id, e)
        return False


def _tag_list(raw) -> list:
    """IRIS tag string → ordered, de-duplicated names. `save_case_tags` attaches one row per name it is
    given, so a repeated name (a tenant called `aletheia`) would be attached twice."""
    parts = raw if isinstance(raw, list) else str(raw or "").split(",")
    return list(dict.fromkeys(str(t).strip() for t in parts if str(t).strip()))


def _persist_case_tags(case_id: int, sent_tags) -> bool:
    want = _tag_list(sent_tags)
    if not want:
        return True
    detail = get_case(case_id)
    detail = detail if isinstance(detail, dict) else {}
    if "case_tags" not in detail:
        log.warning("[iris] case %s: its tags could not be read back (GET /manage/cases/%s), so %s "
                    "were not verified or written", case_id, case_id, want)
        return False
    have = _tag_list(detail.get("case_tags"))
    absent = [t for t in want if t not in have]
    if not absent:
        return True
    body = {"case_tags": ",".join(have + absent)}
    if detail.get("reviewer_id"):
        body["reviewer_id"] = detail["reviewer_id"]
    _post(f"/manage/cases/update/{case_id}", body)
    after = get_case(case_id)
    after = after if isinstance(after, dict) else {}
    if "case_tags" not in after:
        log.warning("[iris] case %s: the update that should write tags %s was sent, but the case "
                    "could not be read back (GET /manage/cases/%s), so whether they landed is "
                    "unverified", case_id, absent, case_id)
        return False
    still = [t for t in absent if t not in _tag_list(after.get("case_tags"))]
    if still:
        log.warning("[iris] case %s: tags %s are not on the case after the update that should have "
                    "written them", case_id, still)
        return False
    return True


_DIR_CACHE: dict[int, int] = {}
_NOTE_ID_CACHE: dict[tuple[int, str], int] = {}


class IrisUnreadable(RuntimeError):
    """A LOOKUP that could not be answered. Raised, never returned: the answer a lookup gives for an
    absence (`None`, "") is the one thing its failure must not look like, because every caller acts
    on the absence — a note not found re-runs a finished case, a verdict note not found lets a lower
    channel's verdict win."""


def _note_directory(case_id: int) -> int | None:
    """The case's "Aletheia AI" note directory (v2.4.27 notes require a non-null
    directory_id). Created once per case per process + cached — it was created on EVERY
    add_note, so a single run left 3+ duplicate directories in the tree. Best-effort."""
    if case_id in _DIR_CACHE:
        return _DIR_CACHE[case_id]
    did = _post_id(_post(f"/case/notes/directories/add?cid={case_id}",
                         {"name": "Aletheia AI", "cid": case_id}), "directory_id")
    if did:
        _DIR_CACHE[case_id] = did
    return did


def note_body_or_error(case_id: int, title: str) -> dict:
    """`{"body": str}` · `{"absent": True}` · `{"error": ...}` — the three states a note read has.

    A caller that APPENDS to a note must have this. Given "" for both a missing note and an
    unreadable one, the campaign roster appender would take its no-prior-note branch on a failed GET,
    rebuild the note as a header plus ONE row, and `add_note` would upsert it wholesale — erasing every
    member recorded before it.

    A note written in parts (`add_note`) is read back whole: each part names the next.

    Same shape and the same reason as `case_tasks_or_error`: a bare `None` does not survive the MCP
    hop, so the distinction rides in the payload."""
    out, k = [], 0
    while title:
        k += 1
        try:
            nid = _find_note_id(case_id, title)
        except IrisUnreadable as e:
            return {"error": f"the note search failed ({e}), so whether {title!r} exists is unknown"}
        if not nid:
            if k == 1:
                return {"absent": True}
            out.append(f"_Part {k} of this note, **{title}**, is not on the case._")
            break
        data = _get(f"/case/notes/{nid}?cid={case_id}")
        if data is None:
            return {"error": f"GET /case/notes/{nid} returned nothing (auth or transport)"}
        payload = data.get("data") if isinstance(data, dict) else data
        if not isinstance(payload, dict):
            return {"error": f"note {nid} came back as {type(payload).__name__}, not a note object"}
        body = str(payload.get("note_content") or "")
        nxt = _PART_NEXT_RE.search(body)
        out.append(body[:nxt.start()] if nxt else body)
        title = nxt.group(1) if nxt and k < 1000 else ""
    return {"body": "\n".join(out)}


def get_note_body(case_id: int, title: str) -> str:
    """The BODY of a note found by title, "" when the case has no such note, and `IrisUnreadable`
    when that cannot be told — so a caller can read what an agent recorded rather than telling a
    human to open the case. `agent-status` uses it to turn 27 identical "error note recorded - open
    the case for the reason" lines into the stage that actually failed.

    A failed read RAISES: the HITL sweep reads this note to decide which channel's verdict wins, and
    an unreadable `Analyst Verdict` note read as absent would hand the case to its Outcome for one
    sweep and back to the note on the next. Must be in `_IRIS_TOOLS` — an unrouted client
    call returns None forever under IRIS_TRANSPORT=mcp."""
    got = note_body_or_error(case_id, title)
    if got.get("error"):
        raise IrisUnreadable(got["error"])
    return str(got.get("body") or "")


CLOSE_SUPERSEDED = _case_state.SUPERSEDED
CLOSE_ANALYST = _case_state.ANALYST
PLATFORM_CLOSE_NOTE = "Case Closed — by the platform, no verdict reached"
FEEDBACK_APPLIED_NOTE = "HITL — feedback applied"


SUMMARY_CONTINUED_NOTE = "Summary — continued"
INTERIM_NOTE = "Kira — Interim Analysis"
CARRIED_NOTE = "Carried work"
SPLIT_RETURNED_NOTE = "Split — returned"
SPLIT_RETURNED_FROM_NOTE = "Split — returned from"
SPLIT_MOVED_NOTE = "Split — moved"
TAG_NOTE = "Platform — Analyst tag commands"
LINK_GROUP_NOTE = "Kira — Investigated with its link group"
AGENT_NOTE_TITLES = (
    CARRIED_NOTE, SPLIT_RETURNED_NOTE, SPLIT_RETURNED_FROM_NOTE, SPLIT_MOVED_NOTE, TAG_NOTE, LINK_GROUP_NOTE,
    SUMMARY_CONTINUED_NOTE, INTERIM_NOTE, "Kira — automatic re-drive EXHAUSTED", FEEDBACK_APPLIED_NOTE,
    "Kira — Triage Analysis", "Kira — Findings & Synthesis", "Kira — Orchestration Error",
    "Kira — Dispatch Error", "Investigation Scope — breadth triage",
    "Investigation Scope — one deep dive",
    "Investigation Scope — NO conclusion reached",
    "Investigation Scope — phases absorbed after the deep dive",
    "Investigation Scope — closed to free the queue",
    "VERA Investigation", "VERA — Evidence & Tool Results", "VERA-Hunt enrichment",
    "Decoded command",
    "Final Incident Report", "Attack Campaign Report", "Evidence Appendix — triggering event",
    "Related Cases (graph)", "Agent Task Errors", "Network Topology",
    "Enrichment gap — assets", "Enrichment — assets created",
    "Folded Duplicate Detections", "Campaign — members",
    PLATFORM_CLOSE_NOTE, "Seen before — prior handling",
    "Recurrence after closure", "Hunt Finding", "AD Anomaly Signal", "Kira — Analyst requests", "Kira — Tasks that spent their attempts",
    "Prompt-injection guard: what was neutralised",
)
AGENT_NOTE_PREFIXES = ("TORA — ", "Containment decision — ", "Playbook Guide — ")


def agent_wrote(title: str) -> bool:
    """True when this note came from the platform rather than from a human. The sweep uses the
    complement — a note the agents did NOT write is the analyst's own reasoning, which is the one
    thing worth carrying into the agents' memory."""
    t = re.sub(r"(?: \(\d+/\d+\))?(?: — superseded)?$", "", (title or "").strip())
    if (t in AGENT_NOTE_TITLES or any(t.startswith(p) for p in AGENT_NOTE_PREFIXES)
            or t.startswith("⟨")):
        return True
    return any(t.startswith(x + _GROUP_SEP) for x in AGENT_NOTE_TITLES)


def _note_rows(payload) -> list:
    """Every note row inside a notes response, whatever wrapper it arrived in — IRIS returns a
    bare list, a `{notes: []}` object, or a DIRECTORY TREE whose notes hang off each node. Walks
    the structure and keeps dicts carrying both an id and a `note_title`; a directory node has a
    `name`, not a `note_title`, so it is skipped rather than reported as a note."""
    out, seen, stack = [], set(), [payload]
    while stack:
        cur = stack.pop()
        if isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            nid, title = cur.get("note_id") or cur.get("id"), cur.get("note_title")
            if nid and title and nid not in seen:
                seen.add(nid)
                out.append({"id": nid, "title": str(title)})
            stack.extend(v for v in cur.values() if isinstance(v, (list, dict)))
    return out


def list_case_notes(case_id: int) -> dict:
    """EVERY note on the case as `{"notes": [{"id","title"}], "via": …}`, or `{"error": …}` when
    the listing could not be read at all.

    A reader that walks a fixed list of titles can only ever find the titles someone remembered to
    put in it, and is silent about the rest — which is exactly how TORA's per-question evidence
    became invisible to the two tools built to review it. Enumerating is the fix: whatever the
    agents wrote is what the analyst gets shown.

    The error branch is not decoration. `{"notes": []}` and an unreadable listing grade to opposite
    conclusions — "the agents wrote nothing" versus "I could not look" — and a bare `[]` cannot
    carry that difference across the MCP hop.
    """
    tried = []
    for via, path in (("directories", f"/case/notes/directories/filter?cid={case_id}"),
                      ("search",      f"/case/notes/search?cid={case_id}&search_input=")):
        try:
            got = _get(path)
        except Exception as e:                          # noqa: BLE001 — a read failure is not an empty case
            tried.append(f"{via}: {e!r}")
            continue
        if got is None:
            tried.append(f"{via}: returned nothing (auth or transport)")
            continue
        rows = _note_rows(got.get("data") if isinstance(got, dict) else got)
        if rows:
            return {"notes": rows, "via": via}
        tried.append(f"{via}: parsed, no note rows")
    if all("parsed" in t for t in tried):
        return {"notes": [], "via": "none", "tried": tried}
    return {"error": "; ".join(tried)}


def _get_or_error(path: str) -> dict:
    """`_get` with the status kept: `{"payload"}` or `{"error"}`.

    `_get` returns None for a 404, a 500, a transport failure and a body that will not parse. For
    a caller that DECIDES on the result those are not the same answer as an empty one, and
    `get_asset` below already carries a status out for exactly that reason.
    """
    try:
        r = _request("GET", path)
    except httpx.HTTPError as e:
        return {"error": f"GET {path.split('?')[0]} failed: {e!r}"}
    if r is None:
        return {"error": f"GET {path.split('?')[0]} not sent: this call's role holds no IRIS key"}
    if r.status_code >= 400:
        return {"error": f"GET {path.split('?')[0]} returned HTTP {r.status_code}"}
    try:
        return {"payload": r.json()}
    except ValueError as e:
        return {"error": f"GET {path.split('?')[0]} body is not JSON: {e!r}"}


def _find_note_id_or_error(case_id: int, title: str) -> dict:
    """The note with this exact title: `{"id"}` · `{"absent"}` · `{"error"}`.

    `_get` folds a 404, a 500 and a transport failure into the same `None` that also means "no
    note with this title". For `add_note` that is right — it creates instead of upserting, which
    is never worse than the old create-only path. For a caller whose DECISION rests on the
    absence it is the swallowed-failure shape: the absorbed-phase scope note here returned silently
    on an unreadable notes tab, leaving open investigation phases on a board with nothing recording
    that they arrived uninvestigated. So the status is carried out, the way `get_asset` above already does.
    """
    title = note_title(title)
    hit = _NOTE_ID_CACHE.get((case_id, title))
    if hit:
        return {"id": hit}
    path = f"/case/notes/search?cid={case_id}&search_input={quote(title)}"
    payload = _get(path)
    if payload is None:
        probe = _get_or_error(path)
        if probe.get("error"):
            return {"error": probe["error"]}
        payload = probe["payload"]
    key = title.strip().lower()
    for row in _note_rows(payload):
        if str(row.get("title", "")).strip().lower() == key:
            nid = row.get("id")
            if nid:
                _NOTE_ID_CACHE[(case_id, title)] = nid
                return {"id": nid}
    return {"absent": True}


def _find_note_id(case_id: int, title: str) -> int | None:
    """The id of the note with this exact title, None when the case has none, and `IrisUnreadable`
    when the search failed.

    A search that failed is not a note that is absent. The bridge decides a case is FINISHED on this
    answer; read as None, a failed search would re-run Kira on a case that has already concluded. A
    writer that would rather create than fail (`add_note`) catches the raise.
    """
    got = _find_note_id_or_error(case_id, title)
    if got.get("error"):
        raise IrisUnreadable(got["error"])
    return got.get("id")


_PART_NEXT = "\n\n_— continued in the note **{title}** (part {k} of {n})._"
_PART_NEXT_RE = re.compile(r"\n\n_— continued in the note \*\*(.+)\*\* \(part (\d+) of (\d+)\)\._\s*$")
_PART_TITLE_RE = r" \((\d+)/(\d+)\)$"


def fit_title(head: str, value, tail: str = "", limit: int | None = None,
              where: str = "the body") -> str:
    """`head + value + tail` within IRIS's title limit. The value is whole, or — when it does not
    fit — left out whole with its length and a short digest, so two long values keep two titles.
    The caller keeps the value in the body."""
    limit = NOTE_TITLE_MAX if limit is None else limit
    v = inline(value)
    if len(head) + len(v) + len(tail) <= limit:
        return f"{head}{v}{tail}"
    digest = hashlib.sha1(v.encode("utf-8", "replace")).hexdigest()[:6]
    for stand_in in (f"{omitted(len(v), where)} #{digest}", f"⟨{len(v):,} chars #{digest}⟩"):
        if len(head) + len(stand_in) + len(tail) <= limit:
            return f"{head}{stand_in}{tail}"
    return fit_title("", f"{head}{v}", tail, limit, where) if head else f"⟨#{digest}⟩{tail}"


def note_title(title: str) -> str:
    """The title a note is stored under: `title` when it fits, else `fit_title`'s stand-in. One owner
    for the writer and the lookup, so a long title still upserts and is still found."""
    title = str(title or "")
    return title if len(title) <= NOTE_TITLE_MAX else fit_title("", title, where="the first line")


def _part_title(title: str, k: int, n: int) -> str:
    return title if k == 1 else (f"{title} ({k}/{n})" if len(title) + 8 <= NOTE_TITLE_MAX
                                 else fit_title("", title, f" ({k}/{n})", where="part 1"))


CONTAINMENT_NOTE_PREFIX = "Containment decision — "
OBJECT_COUNTS = {"refused": 0}
CASE_SCOPE_S = float(os.getenv("IRIS_CASE_SCOPE_S", "60"))
_CASE_SCOPE: dict = {}


def _agent_acting() -> str | None:
    """The agent role this call acts as, None for the platform and for a call no listener set."""
    who = _ROLE.get()
    return who if who in AGENT_ROLES else None


def _refused(role: str, case_id, what: str, why: str) -> bool:
    OBJECT_COUNTS["refused"] += 1
    log.warning("[iris] object_refused role=%s case=%s %s why=%s", role, case_id, what, why)
    return False


def _uid_of(role: str):
    keys = _keyring()
    return keys.uid_of(role) if keys is not None else None


def _opener(case_id: int, row: dict):
    """The uid that opened a task: the board row's when it carries one, else the task's own record (U8)."""
    if isinstance(row.get("task_userid_open"), int):
        return row["task_userid_open"]
    got = _get(f"/case/tasks/{int(row.get('id') or row.get('task_id') or 0)}?cid={int(case_id)}")
    data = (got or {}).get("data") if isinstance(got, dict) else None
    data = data if isinstance(data, dict) else (got if isinstance(got, dict) else {})
    v = data.get("task_userid_open")
    return v if isinstance(v, int) else None


def _task_now(case_id: int, task_id) -> dict | None:
    """The task's row as the board shows it now, or None when the board cannot be read or lacks it."""
    board = case_tasks_or_error(case_id)
    if board.get("error"):
        log.warning("[iris] case %s task %s: the board could not be read just before the write (%s) — not "
                    "written", case_id, task_id, board["error"])
        return None
    return next((t for t in board.get("rows") or [] if isinstance(t, dict) and t.get("id") == task_id), None)


def _task_refusal(case_id: int, row: dict, role: str) -> str:
    """Why `role` may not write this task row, "" when it may."""
    uid = _uid_of(role)
    if not uid:
        return "the role's account is not ready"
    if uid in task_kind.assignee_ids(row):
        return ""
    if role == "kira" and _opener(case_id, row) == uid:
        return ""
    return "not-its-task"


def _dispatched_to_kira(case_id: int) -> bool | None:
    try:
        tenant, epoch = _ident(case_id)
        return any(r.get("state") == "dispatched" for r in _case_state.transitions(tenant, int(case_id), epoch))
    except _NoRecord:
        return False
    except (_case_state.StateUnavailable, ValueError) as e:
        log.warning("[state] DISPATCHED_UNREAD case=%s: %s", case_id, e)
        return None


def _case_refusal(case_id: int, role: str) -> str:
    """Why `role` may not write on this case, "" when it may: it holds a task there that is its own (Kira: or
    the platform dispatched it to the case). A case found in scope stays so for CASE_SCOPE_S."""
    key = (role, int(case_id))
    if _CASE_SCOPE.get(key, 0.0) > time.monotonic():
        return ""
    uid = _uid_of(role)
    if not uid:
        return "the role's account is not ready"
    board = case_tasks_or_error(case_id)
    if board.get("error"):
        return "the board could not be read"
    held = any(isinstance(t, dict) and uid in task_kind.assignee_ids(t) for t in board.get("rows") or [])
    if not held and role == "kira":
        held = _dispatched_to_kira(case_id)
        if held is None:
            return "the case state store could not be read"
    if not held:
        return "no task of this role on the case"
    _CASE_SCOPE[key] = time.monotonic() + CASE_SCOPE_S
    return ""


def _note_author(case_id: int, note_id: int):
    """The uid that wrote a note (`note_user`, U7), None when its record does not say."""
    got = _get(f"/case/notes/{int(note_id)}?cid={int(case_id)}")
    data = (got or {}).get("data") if isinstance(got, dict) else None
    data = data if isinstance(data, dict) else (got if isinstance(got, dict) else {})
    who = data.get("note_user") if "note_user" in data else data.get("note_user_id")
    if isinstance(who, dict):
        who = who.get("id") or who.get("user_id")
    return who if isinstance(who, int) else None


def _note_refusal(case_id: int, note_id: int, role: str) -> str:
    uid = _uid_of(role)
    author = _note_author(case_id, note_id)
    if author is None:
        return "its author could not be read"
    return "" if author == uid else "written by another account"


def add_note(case_id: int, title: str, content: str, max_chars: int | None = None) -> bool:
    """UPSERT a note by title — refresh a same-title note in place rather than stacking
    duplicates when the reconcile/orchestrate path re-runs. Falls back to create.

    A body over `max_chars` (default `NOTE_MAX`) is written in parts (see `_PART_NEXT`): one request
    per part, so an oversized document is neither cut nor posted as one request that fails whole."""
    full, title = str(title or ""), note_title(title)
    who = _agent_acting()
    if who and full.startswith(CONTAINMENT_NOTE_PREFIX):
        return _refused(who, case_id, f"note {full!r}", "a containment decision is the platform's")
    if who:
        why = _case_refusal(case_id, who)
        if why:
            return _refused(who, case_id, f"note {full!r}", why)
    content = _ensure_table_spacing(content or "")
    if title != full:
        content = f"**Title:** {full}\n\n{content}"
    cap = max_chars or NOTE_MAX
    parts = markdown_parts(content, max(1, cap - len(_PART_NEXT) - NOTE_TITLE_MAX - 20))
    n, ok, rewrote = len(parts), True, False
    if n > 1:
        log.info("[iris] note %r is %d chars, over the %d-char cap — written in %d parts",
                 title, len(content), cap, n)
    for k, body in enumerate(parts, 1):
        if k < n:
            body += _PART_NEXT.format(title=_part_title(title, k + 1, n), k=k + 1, n=n)
        wrote, existed = _upsert_note(case_id, _part_title(title, k, n), body)
        ok, rewrote = ok and wrote, rewrote or (k == 1 and existed)
    if rewrote:
        _supersede_stale_parts(case_id, title, n)
    return ok


def _upsert_note(case_id: int, title: str, content: str) -> tuple:
    """`(written, existed)` for one note, by exact title."""
    try:
        existing = _find_note_id(case_id, title)
    except IrisUnreadable:
        existing = None
    if existing:
        who = _agent_acting()
        why = _note_refusal(case_id, existing, who) if who else ""
        if why:
            return _refused(who, case_id, f"note {title!r} (#{existing})", why), True
        ok = _post(f"/case/notes/update/{existing}?cid={case_id}",
                   {"note_title": title, "note_content": content, "cid": case_id,
                    "custom_attributes": {}}) is not None
        if not ok:
            log.warning("[iris] note %r update REJECTED (%d chars); kept existing note %s",
                        title, len(content), existing)
        return ok, True
    dir_id = _note_directory(case_id)
    body = {"note_title": title, "note_content": content, "cid": case_id,
            "custom_attributes": {}}
    if dir_id:
        body["directory_id"] = dir_id
    resp = _post(f"/case/notes/add?cid={case_id}", body)
    nid = _post_id(resp, "note_id")
    if nid:
        _NOTE_ID_CACHE[(case_id, title)] = nid
    return resp is not None, False


def _supersede_stale_parts(case_id: int, title: str, n: int) -> int:
    """Retitle and blank the parts of an EARLIER write of this note that this write did not replace —
    `title (k/m)` with `m != n`. A part left behind reads to every prefix reader as current.
    Superseded, not deleted, as `_supersede_stale_groups` does for log groups."""
    rows = _note_rows(_get(f"/case/notes/search?cid={case_id}&search_input={quote(title)}") or {})
    pat = re.compile(re.escape(title) + _PART_TITLE_RE)
    done = 0
    for row in rows:
        m = pat.match(str(row.get("title") or ""))
        if not m or int(m.group(2)) == n:
            continue
        new = note_title(f"{m.group(0)} — superseded")
        who = _agent_acting()
        why = _note_refusal(case_id, row["id"], who) if who else ""
        if why:
            _refused(who, case_id, f"note {m.group(0)!r} (#{row['id']})", why)
            continue
        if _post(f"/case/notes/update/{row['id']}?cid={case_id}",
                 {"note_title": new, "cid": case_id, "custom_attributes": {},
                  "note_content": f"_**Superseded.** An earlier write of **{title}** had "
                                  f"{m.group(2)} parts; the current one has {n}._"}) is not None:
            _NOTE_ID_CACHE.pop((case_id, m.group(0)), None)
            done += 1
    return done


def read_note(case_id: int, note_id: int) -> str:
    """One note's body by id — the companion to `list_case_notes`, so enumerating a case costs one
    read per note instead of a title search plus a read. "" for a note that could not be read too: a caller
    that rewrites a note reads `_note_by_id`, which tells the two apart."""
    return str(_note_by_id(case_id, note_id).get("body") or "")


def _note_by_id(case_id: int, note_id: int) -> dict:
    """`{"body"}` or `{"error"}`: one note by id. Read as "" on a failed GET, a note being marked returned was
    rewritten as the banner alone and a split copied nothing, so the agent's output was lost."""
    if not note_id:
        return {"body": ""}
    got = _get_or_error(f"/case/notes/{note_id}?cid={case_id}")
    if got.get("error"):
        return got
    data = got.get("payload")
    payload = (data or {}).get("data") if isinstance(data, dict) else data
    if not isinstance(payload, dict):
        return {"error": f"note {note_id} of case #{case_id}: IRIS answered no note"}
    return {"body": str(payload.get("note_content") or "")}


phase_title = task_kind.phase_title
_task_title = task_kind.unnumbered


def _find_task(case_id: int, title: str) -> dict | None:
    """The existing task ROW that IS this task on the case (not just its id), so a caller can read its
    current state — create_task uses it to repair a missing assignee on re-seed. Same title, case and
    spacing aside; a phase is the same task under its old number (`_task_title`). Only a task this platform
    made: an analyst's task of the same title is theirs, and the platform never writes into it (design G9).
    Best-effort; None on any miss."""
    title = _task_title(title)
    keys = {title.strip().lower(), note_title(title).strip().lower(), title[:NOTE_TITLE_MAX].strip().lower()}
    for t in list_case_tasks(case_id):
        if task_kind.is_platform(t) and _task_title(t.get("task_title", "")).strip().lower() in keys:
            return t
    return None


def _task_assignee_ids(task: dict) -> list:
    """Assignee user-ids on a /case/tasks/list row, across the shapes IRIS 2.4.x returns:
    `task_assignees` (a list of {id|user_id,…}) or a flat `task_assignees_id` list. [] when the
    task has no owner — the signal create_task uses to know an owner is safe to fill in."""
    a = task.get("task_assignees")
    if isinstance(a, list) and a:
        ids = [x.get("id") or x.get("user_id") for x in a
               if isinstance(x, dict) and (x.get("id") or x.get("user_id"))]
        return ids or [x for x in a if isinstance(x, int)]
    aid = task.get("task_assignees_id")
    return [x for x in aid if x] if isinstance(aid, list) else []


def _update_task(case_id: int, task, description=None, status_id=None, assignees: list | None = None,
                 fresh: bool = False, title: str | None = None, tags: str | None = None) -> bool:
    """Rewrite a task's description, status, owner and/or title in place — the one task writer (design G8).

    `/case/tasks/update` is not a partial: it needs the whole task, and what is not re-sent is lost. So the row
    is read again just before the write — unless the caller hands one it has just read (`fresh`) — and every
    field not being changed goes back as the board shows it NOW: an analyst who reassigned or reopened the task
    a moment ago keeps that. An agent role writes only its own task (`_task_refusal`)."""
    tid = (task.get("id") or task.get("task_id")) if isinstance(task, dict) else task
    if not tid:
        return False
    row = task if fresh and isinstance(task, dict) else _task_now(case_id, tid)
    if row is None:
        return False
    who = _agent_acting()
    why = _task_refusal(case_id, row, who) if who else ""
    if why:
        return _refused(who, case_id, f"task {tid}", why)
    body = {"task_title": title if title is not None else str(row.get("task_title", "")),
            "task_status_id": status_id if status_id is not None else (row.get("task_status_id") or TASK_TODO),
            "task_tags": tags if tags is not None else (row.get("task_tags") or "aletheia"),
            "task_description": (description if description is not None
                                 else str(row.get("task_description") or "")),
            "task_assignees_id": list(assignees) if assignees is not None else _task_assignee_ids(row),
            "cid": case_id}
    return _post(f"/case/tasks/update/{tid}?cid={case_id}", body) is not None


CAMPAIGN_MEMBERS_NOTE = "Campaign — members"
DUPLICATES_NOTE = "Folded Duplicate Detections"


def absorb_case_tasks(child_cid: int, camp_cid: int, label: str = "", restore: int = 0) -> dict:
    """MOVE a folded case's tasks — and the results already recorded on them — onto the campaign, one task
    per piece of work.

    A folded case is closed because the incident is investigated once, in the umbrella. But a campaign
    forms from cases that already EXIST: the earlier members went down the full path — playbook tasks
    seeded, Kira dispatched, often finished — and folding then closed them. Their work stayed on a
    closed case, and the umbrella's Final Incident Report is built from the umbrella's own board
    (`list_case_tasks(case_id)`), so §6 Incident Response Progress and §14.1 Actions taken were
    complete only for whatever the umbrella itself ran. The rest existed and was invisible. Then:

      * no such task: the child's is CREATED on the umbrella with its description and its status, so
        finished work arrives finished, and a footer naming the member it came from (A2-13);
      * one without a result, the child's carrying one: the umbrella's brief GAINS the child's answer, with
        that footer;
      * one already answered, the child's answered too: the umbrella keeps its answer and names the member
        whose answer it did not take — counted `dropped`, for the fold ledger. Two answers to one question
        on one task is not one piece of work; the member's notes and evidence files carry its answer onto
        this case under the same name.

    `label` names the member DETECTION (`fold_label`); `_fold_name` makes it unique to the member. Never the
    case id: the task is on the campaign now and the case it came from is closed. Returns counts, for the
    member row that records the fold, and `items`, one per task — its id, title, status before the fold, what
    became of it and the umbrella's task it landed on — the manifest a split returns from (`record_carried`).
    `restore`: the container an
    earlier fold carried this case to, when a split moves the case on — each task then goes with the status that
    fold recorded, before it retired the case's board, and an open agent task moves, since no run holds it.
    Best-effort per task: this runs inside the merge, and a task that will not copy must not stop the fold.
    """
    out = {"moved": 0, "merged": 0, "already": 0, "dropped": 0, "failed": 0, "unreadable": False, "items": []}
    before = _status_before(child_cid, restore) if restore else {}
    name = _fold_name(label, child_cid)
    arrived_open: list = []
    carried: list = []
    try:
        board = case_tasks_or_error(child_cid)
        rows = None if board.get("error") else board.get("rows")
    except Exception as e:                                        # noqa: BLE001
        log.info("[iris] could not list tasks to absorb from case %s (%r)", child_cid, e)
        out["unreadable"] = True
        return out
    if rows is None:
        log.warning("[iris] tasks on case %s came back in an unrecognised shape — NOTHING moved to "
                    "campaign %s; recorded as unreadable, not as an empty board", child_cid, camp_cid)
        out["unreadable"] = True
        return out
    asked, held = _census_identities(child_cid), _census_identities(camp_cid)
    on_umbrella = {ident: tid for tid, ident in held.items()}
    for t in rows:
        if not isinstance(t, dict):
            continue
        title = str(t.get("task_title") or "").strip()
        if not title or task_kind.returned(t):
            continue
        desc = str(t.get("task_description") or "")
        tid = int(t.get("id") or 0)
        status = before.get(tid) or t.get("task_status_id") or TASK_TODO
        if restore and status == TASK_IN_PROGRESS and tid in before:
            status = TASK_TODO
        item = {"task_id": tid, "title": title, "status": status, "outcome": "", "to": 0}
        out["items"].append(item)
        if (task_kind.is_tora(title) or task_kind.is_vera(title)) and status in (TASK_TODO, TASK_IN_PROGRESS) \
                and not restore:
            out["in_flight"] = out.get("in_flight", 0) + 1
            item["outcome"] = "in_flight"
            continue
        if task_kind.request(t, _agent_uids_here()):
            out["requests_left"] = out.get("requests_left", 0) + 1
            item["outcome"] = "request"
            continue
        try:
            phase = task_kind.is_phase(title)
            response = task_kind.is_response(title)
            want = (task_kind.umbrella_phase(title) if phase
                    else task_kind.umbrella_response(title) if response else title)
            ident = asked.get(int(t.get("id") or 0), "")
            same = on_umbrella.get(ident) if ident else None
            own = (_task_now(camp_cid, same) if same else None) or _find_task(camp_cid, want)
            if own is None:
                owner = (_task_assignee_ids(t) or [None])[0]
                brief = (f"{_PICERL_TODO.get(task_kind.after_prefix(want), '')}\n\n"
                         f"**{task_kind.after_prefix(task_kind.unnumbered(title))}** — " if phase
                         else f"**{task_kind.after_prefix(title)}** — " if want != title else "")
                new_id = _create_task(camp_cid, want, status_id=status, owner_uid=owner,
                                      description=brief + desc + _moved_footer(name),
                                      tags=task_kind.carried_tags(t.get("task_tags")))
                if new_id:
                    out["moved"] += 1
                    item.update(outcome="moved", to=int(new_id))
                    carried.append((t.get("id"), new_id))
                    if ident:
                        on_umbrella.setdefault(ident, new_id)
                    if phase and status != TASK_DONE:
                        arrived_open.append((new_id, want))
                else:
                    out["failed"] += 1
                    item["outcome"] = "failed"
                continue
            if ident:
                on_umbrella.setdefault(ident, own.get("id"))
            own_desc = str(own.get("task_description") or "")
            item["to"] = int(own.get("id") or 0)
            if response:
                if f"**{name}**" in own_desc:
                    out["already"] += 1
                    item["outcome"] = "already"
                elif _update_task(camp_cid, own, description=own_desc.rstrip() + _member_response(name, title, desc,
                                                                                                    status)):
                    out["merged"] += 1
                    item["outcome"] = "merged"
                else:
                    out["failed"] += 1
                    item["outcome"] = "failed"
                continue
            if phase and status != TASK_DONE and own.get("task_status_id") == TASK_DONE:
                arrived_open.append((own.get("id"), title))
            answer = desc.split(_RESULT_MARK, 1)[1].strip() if _RESULT_MARK in desc else ""
            if not answer or answer in own_desc:
                out["already"] += 1
                item["outcome"] = "already"
            elif _RESULT_MARK not in own_desc:
                merged_desc = own_desc.split(_RESULT_MARK)[0].rstrip() + _RESULT_MARK + answer + _moved_footer(name)
                if _update_task(camp_cid, own, description=merged_desc):
                    out["merged"] += 1
                    item["outcome"] = "merged"
                    carried.append((t.get("id"), own.get("id")))
                else:
                    out["failed"] += 1
                    item["outcome"] = "failed"
            else:
                out["dropped"] += 1
                item["outcome"] = "dropped"
                if f"**{name}**" not in own_desc:
                    _update_task(camp_cid, own, description=own_desc.rstrip() + _dropped_footer(name))
        except Exception as e:                                    # noqa: BLE001
            out["failed"] += 1
            item["outcome"] = "failed"
            log.info("[iris] could not absorb task %r from case %s (%r)", title, child_cid, e)
    if arrived_open:
        out["open_phases_retained"] = len(arrived_open)
        _note_absorbed_open_phases(camp_cid, arrived_open, name)
    if carried:
        out["census_carried"] = _carry_census(child_cid, camp_cid, carried)
    units = _carry_units(child_cid, camp_cid)
    if units:
        out["units"] = units
    if any(out.get(k) for k in ("moved", "merged", "dropped", "failed", "in_flight", "units")):
        log.info("[iris] absorbed tasks from case %s into campaign %s: %s", child_cid, camp_cid, out)
    return out


def _fold_name(label: str, child_cid: int) -> str:
    """How a folded member is named on its umbrella — its notes' titles, the footer of the work it brought, its
    evidence files' description: the caller's label (`fold_label`) and a tag of its case, so two members on one
    host never share a note title (A2-03, PATTERN-008). A digest, not the case number: that case is closed and
    its work is here."""
    tag = "m" + hashlib.sha1(f"case:{int(child_cid)}".encode("utf-8")).hexdigest()[:6]
    lbl = " ".join(str(label or "").split())
    return lbl if lbl.endswith(tag) else (f"{lbl}{_GROUP_SEP}{tag}" if lbl else tag)


def fold_label(member: dict | None, shared: str = "") -> str:
    """A folded member's readable name: what it fired on (`member_label`, the shared value skipped), its rule
    and its event time."""
    m = member if isinstance(member, dict) else {}
    who = member_label(m, shared)
    rule = str(m.get("rule_id") or m.get("alert_type") or "")
    when = entity_scope.parse_ts(m.get("time") or m.get("event_time") or m.get("ts"))
    return _GROUP_SEP.join([who] + ([rule] if rule and rule != who else [])
                           + ([when.strftime("%Y-%m-%d %H:%M:%SZ")] if when else []))


def _moved_footer(name: str) -> str:
    return (f"\n\n_Moved here from member detection **{name}** when it was folded into this campaign; its "
            f"notes and evidence files were carried onto this case under that name._")


def _member_response(name: str, title: str, desc: str, status) -> str:
    done = " (done on the member)" if status == TASK_DONE else ""
    return (f"\n\n---\n\n**{task_kind.after_prefix(title)}**{done} — from member detection **{name}**, for its "
            f"entities:\n\n{desc.strip()}")


def _dropped_footer(name: str, note: str = "Carried work") -> str:
    return (f"\n\n_Member detection **{name}** answered this too before it was folded into this campaign; "
            f"its answer is not merged here — the note **{note}{_GROUP_SEP}{name}** carries it whole, with its "
            f"status, and its notes and evidence files carry it under that name._")


def _census_identities(case_id: int) -> dict:
    """Task id → the identity the store recorded with its answer; {} when the store cannot say, and the fold
    then matches by title alone."""
    try:
        tenant, epoch = _ident(case_id)
        return {int(r.get("task_id") or 0): str(r["task_identity"])
                for r in _case_state.task_results(tenant, case_id, epoch) if r.get("task_identity")}
    except Exception as e:                                        # noqa: BLE001
        log.warning("[iris] case %s: the store did not say which question each task answered (%r) — the "
                    "fold matches its tasks by title", case_id, e)
        return {}


def _note_absorbed_open_phases(camp_cid: int, arrived: list, label: str) -> None:
    """Document work added to a campaign without changing any task status."""
    got = _find_note_id_or_error(camp_cid, "Final Incident Report")
    if got.get("error"):
        log.warning("[iris] campaign %s: %d absorbed phase(s) left open and UNRECORDED — whether "
                    "this campaign has concluded could not be read (%s), and an unreadable notes "
                    "tab is not the same answer as 'no Final Incident Report'. The phases are on "
                    "the board with nothing saying they arrived uninvestigated.",
                    camp_cid, len(arrived), got["error"])
        return
    if not got.get("id"):
        return
    if not add_note(
            camp_cid, f"Investigation Scope — phases absorbed after the deep dive{_GROUP_SEP}{label}",
            f"{len(arrived)} open investigation phase(s) were absorbed from member {label}. "
            "They remain OPEN and are NOT covered merely because an earlier Final Incident "
            "Report exists. The current task board records work still requiring investigation. "
            "The bridge re-queues the campaign and the next Kira run sends VERA for them; after "
            "its automatic attempts it is handed to an analyst."):
        log.warning("[iris] campaign %s: absorbed-phase scope note NOT saved; tasks left open",
                    camp_cid)


def absorb_case_notes(child_cid: int, camp_cid: int, label: str = "") -> dict:
    """Copy a folded case's AGENT notes onto the campaign, so the umbrella's record is complete.

    The tasks come across with `absorb_case_tasks`; the notes are the other half — the evidence, the
    findings, the synthesis a member's own investigation produced before it was folded. Left behind,
    the umbrella's Summary and Final Incident Report describe an incident whose earlier half is
    readable only by opening a closed case, which is a cross-reference and not a synthesis.

    Titled `<original> · <label>`, where the label names the member DETECTION the note came from —
    its entity, or its rule — and not the case it came from. A title reading `from case #N` tells the
    reader to go and open a closed case, which is the cross-reference this absorption exists to
    remove; naming the detection tells them which part of THIS incident they are reading. The
    separator is the one `agent_wrote` recognises, so the feedback sweep does not read a copied agent
    note back as an analyst's own reasoning, and the prefix keeps the exact-title readers working on
    the umbrella's own notes. The suffix is `_fold_name`, unique to the member: two members on one host
    share a label, and `add_note` upserts by title — the second member's notes replaced the first's
    (A2-03, PATTERN-008).

    Only the agents' notes. An analyst's own note on a member case is theirs, and copying it would put
    words in their mouth on a case they did not write on. Nor the member's `Network Topology`: it
    maps the one detection that member opened on, and the umbrella draws its own map over every
    member, so a copy is a second, narrower map beside it.
    """
    out = {"copied": 0, "skipped": 0, "failed": 0, "unreadable": False, "items": []}
    name = _fold_name(label, child_cid)
    try:
        got = list_case_notes(child_cid)
    except Exception as e:                                        # noqa: BLE001
        log.info("[iris] could not list notes to absorb from case %s (%r)", child_cid, e)
        out["unreadable"] = True
        return out
    if isinstance(got, dict) and got.get("error"):
        log.info("[iris] notes on case %s unreadable (%s) — nothing absorbed", child_cid, got["error"])
        out["unreadable"] = True
        return out
    rows = _iris_rows(got, "notes")
    if rows is None:
        log.warning("[iris] notes on case %s came back in an unrecognised shape (%s) — NOTHING "
                    "absorbed onto campaign %s; the fold records this, it is not zero notes",
                    child_cid, type(got).__name__, camp_cid)
        out["unreadable"] = True
        return out
    for row in rows:
        title = str(row.get("title") or "").strip()
        base = title.split(_GROUP_SEP, 1)[0]
        item = {"title": title, "to": f"{title}{_GROUP_SEP}{name}", "outcome": ""}
        out["items"].append(item)
        if not title or not agent_wrote(title) or base in ("Network Topology", PLATFORM_CLOSE_NOTE, SPLIT_MOVED_NOTE):
            out["skipped"] += 1
            item.update(to="", outcome="empty" if not title else "analyst" if not agent_wrote(title)
                        else "map" if base == "Network Topology" else "close")
            continue
        try:
            body = read_note(child_cid, row.get("id")) or ""
        except Exception:                                         # noqa: BLE001
            out["failed"] += 1
            item["outcome"] = "failed"
            continue
        if not body.strip():
            out["skipped"] += 1
            item.update(to="", outcome="empty")
            continue
        header = (f"_Member detection **{name}**, part of this campaign. The agent output below was "
                  f"produced for that detection and is carried here in full: this case's record is "
                  f"the whole incident, not a pointer to another case._\n\n")
        if add_note(camp_cid, f"{title}{_GROUP_SEP}{name}", header + body):
            out["copied"] += 1
            item["outcome"] = "copied"
        else:
            out["failed"] += 1
            item["outcome"] = "failed"
    if out["copied"] or out["failed"]:
        log.info("[iris] absorbed notes from case %s into campaign %s: %s", child_cid, camp_cid, out)
    return out


def absorb_case_evidence(child_cid: int, camp_cid: int, label: str = "") -> dict:
    """COPY a folded case's evidence files onto the campaign (A2-13): each under the SAME name, so every task
    and note the fold carried across — "Evidence file `<name>` … on the **Evidences** tab" — finds its file on
    the umbrella, not on a case closed as superseded. Whole: the bytes are read and written as they are.

    `{"copied", "already", "failed", "left", "unreadable"}`. A name the umbrella already holds is `already`. A
    file not reached within `EVIDENCE_COPY_WALL_S` — the bounded clock of this one call — is `left`, and the
    caller calls again: each call copies what the last did not."""
    out = {"copied": 0, "already": 0, "failed": 0, "left": 0, "unreadable": False, "items": []}
    name = _fold_name(label, child_cid)
    _, files, problem = _evidence_dir(child_cid)
    if problem:
        log.warning("[iris] the evidence files of case %s could not all be listed (%s) — what was listed is "
                    "copied onto campaign %s, the rest is recorded unreadable", child_cid, problem, camp_cid)
        out["unreadable"] = True
    if not files:
        return out
    parent, held, there = _evidence_dir(camp_cid)
    if parent is None:
        log.warning("[iris] campaign %s has no Evidences folder (%s) — the %d evidence file(s) of case %s are "
                    "NOT copied", camp_cid, there or "none in its datastore tree", len(files), child_cid)
        out["failed"] = len(files)
        out["items"] = [{"name": f, "outcome": "failed"} for f in sorted(files)]
        return out
    started = time.monotonic()
    for fname, fid in sorted(files.items()):
        if fname in held:
            out["already"] += 1
            out["items"].append({"name": fname, "outcome": "already"})
            continue
        if fid is None:
            out["failed"] += 1
            out["items"].append({"name": fname, "outcome": "failed"})
            continue
        if time.monotonic() - started > EVIDENCE_COPY_WALL_S:
            out["left"] += 1
            out["items"].append({"name": fname, "outcome": "left"})
            continue
        try:
            r = _request("GET", f"/datastore/file/view/{int(fid)}?cid={int(child_cid)}", timeout=_TIMEOUT * 2)
        except httpx.HTTPError as e:
            r = None
            log.warning("[iris] evidence file %s of case %s could not be read (%r)", fname, child_cid, e)
        if r is None or r.status_code >= 400:
            out["failed"] += 1
            out["items"].append({"name": fname, "outcome": "failed"})
            continue
        got = _post_evidence_file(camp_cid, parent, fname, r.content,
                                  f"Evidence of member detection {name}, copied when it was folded into this "
                                  f"campaign; the same file the work it brought names.", "aletheia")
        if got is None:
            out["failed"] += 1
            out["items"].append({"name": fname, "outcome": "failed"})
        else:
            out["copied"] += 1
            out["items"].append({"name": fname, "outcome": "copied"})
            held[fname] = got.get("id")
    if any(out.get(k) for k in ("copied", "failed", "left")):
        log.info("[iris] evidence of case %s copied onto campaign %s: %s", child_cid, camp_cid, out)
    return out


CARRIED, RETURNED = "carried", "returned"
_UNMOVED = ("dropped", "failed", "in_flight", "request")
_OPEN_OUTCOMES = ("", None, "in_flight", "failed")
_OUTCOME_WORDS = {
    "moved": "moved, with its status and result",
    "merged": "its answer merged into the container's task of the same question (its status is in this table)",
    "already": "the container's task of the same question already held this answer",
    "dropped": "the container had answered the same question: this answer, its assessment and status are carried "
               "whole in {note}",
    "failed": "the copy failed: its result, assessment and status are carried whole in {note}",
    "in_flight": "a run still held it: its status is carried in {note}, its result when the run ends",
    "request": "an analyst's request: the bridge records it on the container, with this case as its provenance",
    "copied": "copied whole", "analyst": "an analyst's note: theirs, not copied",
    "map": "not copied: the container draws one map over every member", "empty": "empty, nothing to copy",
    "close": "this case's own close reason, not carried",
    "left": "not reached in this call: the next one copies it",
}
_MEMBER_FOOTERS = ("_Moved here from member detection **", "— from member detection **",
                   "_Member detection **")
_EVIDENCE_FILE_RE = re.compile(r"Evidence file\s*\|?\s*`([^`]+)`")


def _stamp() -> str:
    """A transition id's own part for a record written more than once: two in one millisecond stay two."""
    return f"{int(time.time() * 1000)}:{os.urandom(3).hex()}"


def _answer_of(desc: str) -> str:
    """The result section an agent recorded on a task, "" for none."""
    d = str(desc or "")
    return d.split(_RESULT_MARK, 1)[1].strip() if _RESULT_MARK in d else ""


def _status_name(s) -> str:
    return _TASK_STATUS_NAMES.get(s, str(s or "None"))


def _carried(tenant: str, case_id: int, epoch: str, container: int) -> dict | None:
    """What the folds of #case_id into #container carried, from its `carried` transitions, oldest first: each task by
    its id with its status before the first fold and its latest outcome, the notes and files, the label. None for a
    case with no such record."""
    rows = [r for r in _case_state.transitions(tenant, int(case_id), epoch)
            if r.get("state") == CARRIED and int(_json_of(r.get("snapshot_json")).get("container") or 0) == int(container)]
    if not rows:
        return None
    out: dict = {"tasks": {}, "notes": {}, "files": {}, "units": {}, "label": "", "note": "", "census": 0,
                 "triage": False, "verdict": False}
    for r in rows:
        m = _json_of(r.get("snapshot_json"))
        out["label"] = out["label"] or str(m.get("label") or "")
        out["note"] = str(m.get("note") or out["note"])
        out["census"] += int(m.get("census") or 0)
        out["triage"], out["verdict"] = out["triage"] or bool(m.get("triage")), out["verdict"] or bool(m.get("verdict"))
        for it in m.get("tasks") or []:
            if not isinstance(it, dict) or not int(it.get("task_id") or 0):
                continue
            held = out["tasks"].setdefault(int(it["task_id"]), dict(it))
            if held.get("outcome") in _OPEN_OUTCOMES and it.get("outcome"):
                held.update(outcome=it.get("outcome"), to=int(it.get("to") or 0) or int(held.get("to") or 0))
        for it in m.get("notes") or []:
            if isinstance(it, dict) and it.get("title"):
                out["notes"][str(it["title"])] = it
        for it in m.get("files") or []:
            if isinstance(it, dict) and it.get("name"):
                out["files"][str(it["name"])] = it
        for it in m.get("units") or []:
            if isinstance(it, dict) and task_kind.is_unit_key(it.get("key")):
                out["units"][int(it["key"])] = it
    return out


def _status_before(case_id: int, container: int) -> dict:
    """`{task id: status}` the folds of #case_id into #container recorded before they retired its board; {} when
    the store holds none, said in the log."""
    try:
        tenant, epoch = _ident(int(case_id))
        got = _carried(tenant, int(case_id), epoch, int(container))
    except Exception as e:                                        # noqa: BLE001 — the board's own statuses stand
        log.warning("[state] case %s: what its fold into #%s carried could not be read (%r) — its tasks move with the "
                    "statuses its board shows", case_id, container, e)
        return {}
    return {tid: it.get("status") for tid, it in (got or {}).get("tasks", {}).items() if it.get("status")}


def _unmoved_md(name: str, items: list, board: dict, triage: dict, verdict: dict) -> str:
    """The note body for what a fold could not move: each such task's title, status and result section whole; the
    case's triage and Kira's conclusion on it."""
    parts = [f"_Member detection **{name}**, part of this incident. What of its work could not move onto this case's "
             f"own tasks is carried here whole — each task's result, its assessment and its status — so this case's "
             f"record holds it._"]
    for it in items:
        row = board.get(int(it.get("task_id") or 0)) or {}
        why = _OUTCOME_WORDS.get(it.get("outcome"), str(it.get("outcome") or "")).format(note="this note")
        ans = _answer_of(row.get("task_description"))
        parts.append(f"### {it.get('title') or row.get('task_title') or 'a task'}\n\n"
                     f"**Status on the member:** {_status_name(row.get('task_status_id') or it.get('status'))} · "
                     f"**Why it is here:** {why}\n\n"
                     + (ans if ans else "_No result was recorded on it when it was carried._"))
    if triage:
        parts.append("### Triage of this detection\n\n| Field | Value |\n|---|---|\n" + "\n".join(
            f"| {k} | {cell(triage.get(k), None)} |" for k in ("state", "verdict", "confidence", "insufficient"))
            + "\n\n**Rationale:**\n\n" + (str(triage.get("rationale") or "") or "None"))
    if verdict:
        parts.append("### Kira's conclusion on this detection\n\n| Field | Value |\n|---|---|\n" + "\n".join(
            f"| {label} | {cell(verdict.get(k), None)} |" for k, label in (
                ("ai_final_verdict", "Verdict"), ("ai_final_by", "By"), ("ai_proposed_verdict", "VERA proposed"),
                ("run_id", "Run")))
            + "\n\n**Conclusion:**\n\n" + (str(verdict.get("ai_final_conclusion") or "") or "None"))
    return "\n\n".join(parts)


def record_carried(child_cid: int, camp_cid: int, label: str = "", manifest: dict | None = None) -> dict:
    """A fold's record of what it carried from #child to #camp (`_merge_into_campaign`, the bridge's late carry and a
    split's move): the work that could not move copied whole onto #camp in one note (`CARRIED_NOTE · <member>`) with
    #child's triage and Kira's conclusion on it, then the manifest — `manifest` as the absorbers answered it, each
    task's status before the fold — as one `carried` transition on #child. `{"recorded", "note", "unmoved"}` or
    `{"error"}`; a note that could not be written is said, and the manifest is still recorded."""
    child, camp = int(child_cid), int(camp_cid)
    m = manifest if isinstance(manifest, dict) else {}
    name = _fold_name(label, child)
    try:
        tenant, epoch = _ident(child)
        rec = _case_state.alert(tenant, child, epoch) or {}
        triage = {k[len("triage_"):]: rec.get(k) for k in ("triage_state", "triage_verdict", "triage_confidence",
                                                            "triage_rationale", "triage_insufficient")
                  if rec.get(k) not in (None, "")}
        v = _case_state.verdict(tenant, child, epoch)
        verdict = {k: v.get(k) for k in ("run_id", "ai_proposed_verdict", "ai_final_verdict", "ai_final_by",
                                         "ai_final_conclusion")} if v and not stopped_run.cause(v) else {}
        now = dict((_carried(tenant, child, epoch, camp) or {}).get("tasks") or {})
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(child, e, "record_carried")
    try:
        kid_floor = _floor_stored(_case_state.transitions(tenant, child, epoch))
        if kid_floor:
            camp_tenant, camp_epoch = _ident(camp)
            if any(c not in _floor_stored(_case_state.transitions(camp_tenant, camp, camp_epoch)) for c in kid_floor):
                _floor_put(camp_tenant, camp, camp_epoch, f"case-{child}", {"reasons": kid_floor})
    except Exception as e:                                        # noqa: BLE001
        _not_written(camp, e, f"record_carried (the injection guard's floor of case #{child})")
    for it in m.get("tasks") or []:
        if isinstance(it, dict) and int(it.get("task_id") or 0):
            held = now.setdefault(int(it["task_id"]), dict(it))
            if held.get("outcome") in _OPEN_OUTCOMES and it.get("outcome"):
                held.update(outcome=it.get("outcome"), to=int(it.get("to") or 0) or int(held.get("to") or 0))
    unmoved = [it for _tid, it in sorted(now.items()) if it.get("outcome") in _UNMOVED]
    title, wrote = "", None
    if unmoved or triage or verdict:
        board = case_tasks_or_error(child)
        rows = {int(t.get("id") or 0): t for t in board.get("rows") or []} if not board.get("error") else {}
        title = f"{CARRIED_NOTE}{_GROUP_SEP}{name}"
        wrote = add_note(camp, title, _unmoved_md(name, unmoved, rows, triage, verdict))
        if not wrote:
            log.error("[iris] case %s: the note %r carrying %d unmoved task(s) and its triage was NOT written on #%s",
                      child, title, len(unmoved), camp)
    snap = {"container": camp, "label": str(label or ""), "note": title if wrote else "",
            "tasks": [{k: it.get(k) for k in ("task_id", "title", "status", "outcome", "to")}
                      for it in m.get("tasks") or [] if isinstance(it, dict)],
            "notes": [{k: it.get(k) for k in ("title", "to", "outcome")} for it in m.get("notes") or []
                      if isinstance(it, dict)],
            "files": [{k: it.get(k) for k in ("name", "outcome")} for it in m.get("files") or [] if isinstance(it, dict)],
            "units": [{k: it.get(k) for k in ("identity", "key", "run_id")} for it in m.get("units") or []
                      if isinstance(it, dict)],
            "census": int(m.get("census") or 0), "triage": bool(triage), "verdict": bool(verdict)}
    got = record_transition(child, CARRIED, f"{camp}:{_stamp()}",
                            json.dumps(snap, ensure_ascii=False, sort_keys=True, default=str))
    if not (isinstance(got, dict) and got.get("recorded")):
        return dict(got if isinstance(got, dict) else {"error": repr(got)}, note=snap["note"], unmoved=len(unmoved))
    return {"recorded": True, "note": snap["note"], "unmoved": len(unmoved), "triage": bool(triage),
            "verdict": bool(verdict)}


def transfer_table(manifest: dict | None, camp_cid: int, note: str = "") -> str:
    """The table a folded case's close note carries: each item of its work and what became of it on #camp — the
    one direction a reference runs (child → container). Pure; every value whole or left out with a pointer."""
    m = manifest if isinstance(manifest, dict) else {}
    where = f"the note **{note}** on case #{int(camp_cid)}" if note else f"case #{int(camp_cid)}"
    rows = []
    for it in m.get("tasks") or []:
        to = int(it.get("to") or 0)
        rows.append(("Task", f"{cell(it.get('title'))} · {_status_name(it.get('status'))}",
                     (f"task #{to} — " if to else "") + _OUTCOME_WORDS.get(it.get("outcome"), "not recorded")
                     .format(note=where)))
    for it in m.get("notes") or []:
        if it.get("outcome") in ("copied", "failed", "left"):
            rows.append(("Note", cell(it.get("title")), (f"{cell(it.get('to'))} — " if it.get("to") else "")
                         + _OUTCOME_WORDS.get(it.get("outcome"), "")))
        elif it.get("title"):
            rows.append(("Note", cell(it.get("title")), _OUTCOME_WORDS.get(it.get("outcome"), "not copied")))
    for it in m.get("files") or []:
        rows.append(("Evidence file", f"`{cell(it.get('name'))}`", _OUTCOME_WORDS.get(it.get("outcome"), "")))
    if m.get("census"):
        rows.append(("Store", f"{m['census']} recorded answer(s) of its tasks", "carried to the tasks they landed "
                                                                              "on, so the re-checks read them there"))
    if m.get("units"):
        rows.append(("Store", f"{len(m['units'])} answer(s) of its playbook check units",
                     "carried by their check and entry, so the re-checks and the next run cite them there"))
    if m.get("triage") or m.get("verdict"):
        rows.append(("Store", "its triage" + (" and Kira's conclusion on it" if m.get("verdict") else ""),
                     f"carried whole in {where}"))
    if not rows:
        return f"_Nothing of this case's work was on its board to move to case #{int(camp_cid)}._\n"
    return (f"### What moved to case #{int(camp_cid)}\n\n| Item | On this case | On case #{int(camp_cid)} |\n"
            f"|---|---|---|\n" + "\n".join(f"| {a} | {b} | {c} |" for a, b, c in rows) + "\n")


def _returned_banner(to_cid: int) -> str:
    return (f"> **Returned to #{int(to_cid)}** when this incident was split: this work belongs to "
            f"incident #{int(to_cid)}, which holds it now. It stays here as history, out of this incident's progress "
            f"and its Final Report.\n\n")


def _returned_footer(from_cid: int) -> str:
    return (f"\n\n_Returned from incident #{int(from_cid)} when it was split: the result above was recorded there "
            f"for the work this case now holds._")


def _names_any(text: str, values) -> bool:
    """Whether `text` names one of `values` (`field=value` or bare) as a whole value, case folded."""
    low = str(text or "").lower()
    for v in values or ():
        v = str(v).split("=", 1)[-1].strip().lower()
        if v and re.search(r"(?<![\w.@-])" + re.escape(v) + r"(?![\w.@-])", low):
            return True
    return False


def _mark_returned(case_id: int, row: dict, to_cid: int) -> bool:
    """A task of #case_id returned to #to_cid: tagged `returned`, its brief says so, an open one Canceled."""
    if task_kind.returned(row):
        return True
    tags = ",".join(x for x in (str(row.get("task_tags") or task_kind.PLATFORM_TAG), task_kind.RETURNED_TAG) if x)
    status = TASK_CANCELED if row.get("task_status_id") in (TASK_TODO, TASK_IN_PROGRESS, TASK_ON_HOLD) else None
    return _update_task(case_id, row, description=_returned_banner(to_cid) + str(row.get("task_description") or ""),
                        status_id=status, tags=tags, fresh=True)


def _mark_note_returned(case_id: int, row: dict, to_cid: int) -> bool:
    got = _note_by_id(case_id, row.get("id"))
    if "error" in got:
        log.warning("[iris] note %s of case #%s not marked returned: %s", row.get("id"), case_id, got["error"])
        return False
    body = got["body"]
    banner = _returned_banner(to_cid)
    if body.startswith(banner):
        return True
    return _post(f"/case/notes/update/{row['id']}?cid={case_id}",
                 {"note_title": str(row.get("title") or ""), "note_content": banner + body, "cid": case_id,
                  "custom_attributes": {}}) is not None


def _copy_named_files(src: int, dst: int, names: list, description: str) -> dict:
    """The evidence files `names` of #src copied whole onto #dst under the same names: `{"copied", "already",
    "failed"}`."""
    out = {"copied": 0, "already": 0, "failed": 0}
    if not names:
        return out
    _, files, _problem = _evidence_dir(src)
    parent, held, _there = _evidence_dir(dst)
    for fname in names:
        if fname in held:
            out["already"] += 1
            continue
        fid = files.get(fname)
        r = None
        if fid is not None and parent is not None:
            try:
                r = _request("GET", f"/datastore/file/view/{int(fid)}?cid={int(src)}", timeout=_TIMEOUT * 2)
            except httpx.HTTPError as e:
                log.warning("[iris] evidence file %s of case %s could not be read (%r)", fname, src, e)
        got = _post_evidence_file(dst, parent, fname, r.content, description, "aletheia") \
            if r is not None and r.status_code < 400 else None
        if got is None:
            out["failed"] += 1
        else:
            out["copied"] += 1
            held[fname] = got.get("id")
    return out


def _tombstone_census(tenant: str, case_id: int, epoch: str, task_ids: set, to_cid: int) -> int:
    """The latest census row of each returned task of #case_id rewritten with no answer, so no later run of the case
    reuses an answer that went back to #to_cid (`_answers_of`)."""
    rows = [dict({k: r.get(k) for k in ("agent", "task_identity", "check_window") if r.get(k) is not None},
                 tenant_id=tenant, case_id=int(case_id), iris_epoch=epoch, task_id=int(r["task_id"]),
                 run_id=f"split:{int(to_cid)}", rows=0, rows_platform=0, failed=0, handed_back=0,
                 handed_back_why=RETURNED, tested_negative=0, facts_json="")
            for r in _case_state.task_results(tenant, case_id, epoch) if int(r.get("task_id") or 0) in task_ids]
    n = 0
    for agent in ("tora", "vera"):
        mine = [r for r in rows if r.get("agent") == agent]
        if mine:
            n += _case_state.put("task_results", mine, role=agent)
    return n


def _return_units(tenant: str, A: int, epoch: str, B: int, epoch_b: str, carried: dict, actors, rest_actors) -> dict:
    """K4's return of the check units' answers. On #A, each answer a group case's fold carried
    there (`carried`, by key) that is still the latest under its key is rewritten with no answer: the group case it
    came from still holds its own. Each of #A's own answers whose entry names one of the group's actors and none of
    the rest's goes to #B under its key, where #B holds no answer of its own, and leaves #A the same way.
    `{"table": [return table rows], "returned", "withdrawn"}`."""
    mine = {int(r.get("task_id") or 0): r for r in _case_state.task_results(tenant, A, epoch)
            if task_kind.is_unit_key(r.get("task_id"))}
    withdrawn = {k for k, u in carried.items() if k in mine and mine[k].get("handed_back_why") != RETURNED
                 and str(mine[k].get("run_id") or "") == str(u.get("run_id") or "")}
    held_b = {int(r.get("task_id") or 0): r for r in _case_state.task_results(tenant, B, epoch_b)}
    own, back = set(), []
    for key, r in mine.items():
        value = str(r.get("task_identity") or "").split(" @ ", 1)[-1].split(":", 1)[-1]
        if key in carried or not _answered_row(r) or not _names_any(value, actors) or _names_any(value, rest_actors):
            continue
        own.add(key)
        if not _answered_row(held_b.get(key) or {}):
            back.append(dict({k: r.get(k) for k in _CENSUS_KEYS if r.get(k) is not None}, tenant_id=tenant,
                             case_id=int(B), iris_epoch=epoch_b, task_id=key))
    if back:
        _case_state.put("task_results", back, role="tora")
    if withdrawn | own:
        _tombstone_census(tenant, A, epoch, withdrawn | own, B)
    table = []
    if withdrawn:
        table.append((f"#{A}", f"{len(withdrawn)} check unit answer(s) the group's folds carried here", "the store",
                      "the group's own cases", "returned — this incident no longer cites them; each case they came "
                                               "from still holds its own"))
    if own:
        table.append((f"#{A}", f"{len(own)} check unit answer(s) of its own about the group's actors alone",
                      "the store", f"{len(back)} written to #{B}'s store",
                      "returned" + (f" — #{B} answered {len(own) - len(back)} of them itself" if len(own) > len(back)
                                    else "")))
    return {"table": table, "returned": len(back), "withdrawn": len(withdrawn | own)}


def _return_table(rows: list, here: str, there: str) -> str:
    return (f"| From | Item | {here} | {there} | Outcome |\n|---|---|---|---|---|\n"
            + "\n".join(f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in rows) + "\n") if rows else \
        "_Nothing was returned._\n"


def return_split(container_cid: int, new_cid: int, cases: list, actors: list | None = None,
                 rest_actors: list | None = None) -> dict:
    """K4's return (the bridge's `_apply_split`, after `split_incident` and the other cases' move, `_absorb_back`):
    what incident #container holds of the group's work goes back to #new. From the manifests the folds kept
    (`record_carried`): each group case's tasks, with any result or status the container added since; #new's own
    tasks at the status they had before the fold retired them. Then the container's own agent tasks that name one of
    the group's actors (`actors`) and none of the rest's (`rest_actors`), copied to #new with their status, result,
    evidence notes and files. Each answer moved carries its census row to #new (`_carry_census`).

    On the container each returned task is tagged `returned`, says so first, and an open one is Canceled — out of
    its progress, its Final Report and its later runs' answers (its census rows say no answer); each note it holds of
    a group case says so first. Every item is returned or named with why not, in a table on both cases (each other
    group case's own note names where it went), and a `returned` transition on #new holds the counts. Bounded by
    RETURN_WALL_S: what is not reached is `left`, and the next call does it — each step finds its own done.
    The check units' answers go by their key (`_return_units`).
    `{"returned", "restored", "results_back", "attributed", "notes", "files", "census", "units", "units_withdrawn",
    "not_returned", "left"}` or `{"error"}`."""
    A, B = int(container_cid), int(new_cid)
    group = sorted({int(c) for c in cases or [] if str(c).isdigit()} | {B})
    started = time.monotonic()
    out = {"returned": 0, "restored": 0, "results_back": 0, "attributed": 0, "notes": 0, "files": 0, "census": 0,
           "units": 0, "units_withdrawn": 0, "not_returned": 0, "left": 0}
    try:
        tenant, epoch = _ident(A)
        epochs = {}
        for c in group:
            t, ep = _ident(c)
            if t != tenant:
                return {"error": f"return_split refused: case #{c} is {t!r}'s and #{A} {tenant!r}'s"}
            epochs[c] = ep
        man = {c: _carried(tenant, c, epochs[c], A) for c in group}
        back = {c: _carried(tenant, c, epochs[c], B) for c in group if c != B}
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(A, e, "return_split")
    board_a, board_b = case_tasks_or_error(A), case_tasks_or_error(B)
    if board_a.get("error") or board_b.get("error"):
        return {"error": f"return_split: a board could not be read ({board_a.get('error') or board_b.get('error')}) "
                         f"— nothing returned, asked again"}
    on_a = {int(t.get("id") or 0): t for t in board_a.get("rows") or []}
    on_b = {int(t.get("id") or 0): t for t in board_b.get("rows") or []}
    table, pairs, gone = [], [], set()

    def due() -> bool:
        return time.monotonic() - started > RETURN_WALL_S

    def answer(a_row, b_row, was, name) -> tuple:
        """`(written, what)` for one task on #B: #A's result where it added one, else its status before the fold."""
        a_ans = _answer_of(a_row.get("task_description")).replace(_moved_footer(name).strip(), "").strip() \
            if a_row else ""
        b_desc = str(b_row.get("task_description") or "")
        desc = status = None
        if a_ans and a_ans not in b_desc:
            desc = b_desc.split(_RESULT_MARK)[0].rstrip() + _RESULT_MARK + a_ans + _returned_footer(A)
            status = TASK_DONE if a_row.get("task_status_id") == TASK_DONE else None
        elif b_row.get("task_status_id") == TASK_DONE and was not in (None, TASK_DONE) and not _answer_of(b_desc):
            status = TASK_TODO if was == TASK_IN_PROGRESS else was
        if desc is None and status is None:
            return True, "kept as it was"
        if not _update_task(B, b_row, description=desc, status_id=status, fresh=True):
            return False, "IRIS did not take the write"
        if desc is not None:
            out["results_back"] += 1
            return True, "the container's result and status came back"
        out["restored"] += 1
        return True, f"its status before the fold came back: {_status_name(status)}"

    def unmerge(a_row, name) -> str:
        """#A's own task given back the answer a group case's merge put in it: open again, "" when #A has its own."""
        desc = str(a_row.get("task_description") or "")
        said = f"went back to incident #{B} when this incident was split"
        if said in desc:
            return "the container's task gave that answer back"
        if _moved_footer(name) not in desc:
            return ""
        ok = _update_task(A, a_row, fresh=True, status_id=TASK_TODO if a_row.get("task_status_id") == TASK_DONE else None,
                          description=desc.split(_RESULT_MARK)[0].rstrip() + f"\n\n_The answer member detection "
                          f"**{name}** gave this task {said}; the question is open again here._")
        return "the container's task gave that answer back and is open again" if ok else ""

    for c in group:
        m = man[c]
        src = f"#{c}"
        if m is None:
            table.append((src, "its fold record", "—", "—", "not returned: the store holds no record of what its fold "
                          "moved (folded before the record was kept) — its own board still holds its work"))
            out["not_returned"] += 1
            continue
        name = _fold_name(m.get("label") or "", c)
        moved_on = (back.get(c) or {"tasks": {}})["tasks"]
        for tid, it in m["tasks"].items():
            title = cell(it.get("title"))
            if due():
                out["left"] += 1
                continue
            outcome = it.get("outcome")
            a_tid = int(it.get("to") or 0)
            a_row = on_a.get(a_tid) if a_tid else None
            b_tid = tid if c == B else int((moved_on.get(tid) or {}).get("to") or 0)
            b_row = on_b.get(b_tid) if b_tid else None
            if b_row is None:
                why = ("it is no longer on its board" if c == B else "its move to this case did not land it here: "
                       + _OUTCOME_WORDS.get((moved_on.get(tid) or {}).get("outcome"), "no record of the move"))
                table.append((src, f"task {title}", f"task #{a_tid}" if a_tid else "—", "—", f"not returned: {why}"))
                out["not_returned"] += 1
                continue
            ok, what = answer(a_row if outcome == "moved" else None, b_row, it.get("status") if c == B else None, name)
            if outcome == "moved" and a_row is not None:
                if ok and not _mark_returned(A, a_row, B):
                    ok, what = False, what + "; the container's copy could not be marked returned"
                gone.add(a_tid)
            elif outcome == "merged" and a_row is not None and not task_kind.is_response(it.get("title")):
                said = unmerge(a_row, name)
                what += "; " + (said or "the container's task holds an answer of its own now, kept")
                if said:
                    gone.add(a_tid)
            elif outcome in _OUTCOME_WORDS and outcome != "moved":
                what += " (" + ("its response joined the container's task for the same stage, kept there as the "
                                "incident's history" if task_kind.is_response(it.get("title"))
                                else _OUTCOME_WORDS[outcome].format(note="the container's carried-work note")) + ")"
            table.append((src, f"task {title}", f"task #{a_tid}" if a_tid else "—", f"task #{b_tid}",
                          ("returned — " if ok else "not returned — ") + what))
            out["returned" if ok else "not_returned"] += 1
    for tid, t in sorted(on_a.items()):
        title = str(t.get("task_title") or "")
        desc = str(t.get("task_description") or "")
        if tid not in gone and task_kind.returned(t) and desc.startswith(_returned_banner(B)):
            table.append((f"#{A}", f"task {cell(title)}", f"task #{tid}", "—", "returned by an earlier call"))
            continue
        if tid in gone or not task_kind.is_platform(t) or not (task_kind.is_tora(title) or task_kind.is_vera(title)) \
                or any(f in desc for f in _MEMBER_FOOTERS):
            continue
        text = title + "\n" + desc.split(_RESULT_MARK)[0]
        if not _names_any(text, actors) or _names_any(text, rest_actors):
            continue
        if due():
            out["left"] += 1
            continue
        nid = _create_task(B, title, status_id=t.get("task_status_id") or TASK_TODO,
                           description=desc + _returned_footer(A),
                           tags=task_kind.carried_tags(t.get("task_tags")))
        if not nid:
            table.append((f"#{A}", f"task {cell(title)}", f"task #{tid}", "—", "not returned: the copy failed"))
            out["not_returned"] += 1
            continue
        held = on_b.get(int(nid))
        if held is not None and _answer_of(desc) and _answer_of(desc) not in str(held.get("task_description") or ""):
            _update_task(B, held, fresh=True, description=str(held.get("task_description") or "").split(_RESULT_MARK)[0]
                         .rstrip() + _RESULT_MARK + _answer_of(desc) + _returned_footer(A),
                         status_id=TASK_DONE if t.get("task_status_id") == TASK_DONE else None)
        pairs.append((tid, nid))
        out["attributed"] += 1
        files = sorted(set(_EVIDENCE_FILE_RE.findall(desc)))
        f = _copy_named_files(A, B, files, f"Evidence returned from incident #{A} when it was split, with the task "
                                           f"that names it.")
        out["files"] += f["copied"]
        ok = _mark_returned(A, t, B)
        gone.add(tid)
        table.append((f"#{A}", f"task {cell(title)}", f"task #{tid}", f"task #{nid}",
                       "returned — it asks only about the split group's actors"
                       + (f"; {f['copied']} of its {len(files)} evidence file(s) copied" if files else "")
                       + ("" if f["failed"] == 0 else f", {f['failed']} not") + ("" if ok else
                                                                                  "; not marked on the container")))
        out["returned"] += 1
    names = {_fold_name("", c) for c in group}
    try:
        listing = list_case_notes(A)
        nrows = _iris_rows(listing, "notes") if not (isinstance(listing, dict) and listing.get("error")) else None
    except Exception as e:                                        # noqa: BLE001
        nrows = None
        log.warning("[iris] split of #%s: its notes could not be listed (%r) — none marked returned", A, e)
    if nrows is None:
        table.append((f"#{A}", "its notes", "—", "—", "not returned: the container's notes could not be read — asked "
                                                       "again on the next call"))
        out["not_returned"] += 1
    for row in nrows or []:
        title = str(row.get("title") or "")
        base = re.sub(r" \(\d+/\d+\)$", "", title)
        member = next((n for n in names if base.endswith(_GROUP_SEP + n)), "")
        task = next((x for x in gone if f"[task {x}]" in base), 0)
        if not (member or task) or not agent_wrote(title):
            continue
        if due():
            out["left"] += 1
            continue
        copied = ""
        if task and not member:
            got = _note_by_id(A, row.get("id"))
            if "error" in got:
                out["left"] += 1
                continue
            body = got["body"]
            if body and add_note(B, base, f"_Returned from incident #{A} when it was split: the agent output below "
                                          f"was produced there for the task this case now holds._\n\n" + body):
                copied = f"copied to this case as **{cell(base)}**"
        ok = _mark_note_returned(A, row, B)
        out["notes"] += int(ok)
        own = base.split(_GROUP_SEP, 1)[0] == CARRIED_NOTE
        table.append((f"#{A}", f"note {cell(title)}", "marked returned" if ok else "not marked",
                      copied or ("this case's own tasks hold what it carried" if own else
                                 "its original is on this case" if member else "—"),
                      "returned" if ok else "not returned: IRIS did not take the mark"))
    try:
        if pairs:
            out["census"] = _carry_census(A, B, pairs)
        if gone:
            _tombstone_census(tenant, A, epoch, gone, B)
        got = _return_units(tenant, A, epoch, B, epochs[B], {k: u for c in group for k, u in
                                                             ((man[c] or {}).get("units") or {}).items()},
                            actors, rest_actors)
        table += got["table"]
        out["units"] = got["returned"]
        out["units_withdrawn"] = got["withdrawn"]
    except (_case_state.StateUnavailable, ValueError) as e:
        table.append((f"#{A}", "the store's recorded answers", "—", "—", f"not returned: {inline(e)}"))
        out["not_returned"] += 1
    head = (f"Incident #{A} was split by evidence: the group of case(s) "
            f"{', '.join(f'#{c}' for c in group)} has no causal edge to the rest. ")
    add_note(A, f"{SPLIT_RETURNED_NOTE}{_GROUP_SEP}#{B}",
             head + f"What this case held of that group's work went back to incident #{B}; each item below is "
                    f"returned or says why not. A returned task stays here as history, tagged `returned`, out of this "
                    f"incident's progress and Final Report.\n\n"
             + _return_table(table, f"On #{A}", f"On #{B}")
             + (f"\n_{out['left']} item(s) not reached in this call: the next one returns them._\n"
                if out["left"] else ""))
    add_note(B, f"{SPLIT_RETURNED_FROM_NOTE}{_GROUP_SEP}#{A}",
             head + f"This case was reopened as that incident's container, and the work below came back to it, with "
                    f"each task's result, assessment and status; it can close on its own.\n\n"
             + _return_table(table, f"On #{A}", "On this case"))
    for c in group:
        if c != B and back.get(c) is not None:
            add_note(c, f"{SPLIT_MOVED_NOTE}{_GROUP_SEP}#{B}",
                     f"# Moved on a split\n\nIncident #{A}, which this case was merged into, was split by evidence: "
                     f"this detection is part of incident **#{B}** now, which holds its work.\n\n"
                     + transfer_table({"tasks": list(back[c]["tasks"].values()), "notes": list(back[c]["notes"].values()),
                                       "files": list(back[c]["files"].values()),
                                       "units": list(back[c]["units"].values())}, B, back[c].get("note") or ""))
    record_transition(B, RETURNED, f"{A}:{_stamp()}",
                      json.dumps(dict(out, container=A, cases=group), sort_keys=True))
    log.info("[state] SPLIT_RETURN #%s → #%s %s", A, B, out)
    return out


def _agent_uids_here() -> dict:
    """The agent accounts' uids as this iris-mcp process holds them (`iris_mcp.identity`); {} where none is
    held — a client pod, or before the accounts are ready."""
    try:
        from iris_mcp import identity
    except ImportError:
        return {}
    return identity.agent_uids()


def _assignee(case_id: int, title: str, owner_uid: int | None = None) -> int | None:
    """Who a task goes to: `owner_uid` as given — a fold copying an existing assignment — else the agent
    `task_kind.owner_role` names for the title. iris-mcp resolves the account and grants it the case first
    (`iris_mcp.identity.assignee`)."""
    role = None if owner_uid else task_kind.owner_role(title)
    if not (owner_uid or role):
        return None
    from iris_mcp import identity
    return identity.assignee(case_id, role=role, uid=owner_uid)


def create_task(case_id: int, title: str, status_id: int = 1, description: str = "") -> int | None:
    """The task's id, reusing a same-titled task on the case. It is assigned to the account its title's role
    owns (`task_kind.owner_role`), so no caller names a user. The one place a platform task is made, so the
    one place the platform is stopped from asking itself (design G9): a title that reads as a request
    (`@kira …`) is refused — None, said in the log."""
    return _create_task(case_id, title, status_id, description)


def _create_task(case_id: int, title: str, status_id: int = 1, description: str = "",
                 owner_uid: int | None = None, tags: str = task_kind.PLATFORM_TAG) -> int | None:
    """An owner that is Kira is refused: a
    task given to Kira is an analyst's request (design G9)."""
    if task_kind.is_self_request(title):
        log.error("[iris] CREATE_TASK_REFUSED case=%s: the title %r reads as an analyst's request — the "
                  "platform never asks itself", case_id, title)
        return None
    kira = _agent_uids_here().get("kira")
    if kira and owner_uid == kira:
        log.error("[iris] CREATE_TASK_REFUSED case=%s: a task assigned to Kira is an analyst's request — the "
                  "platform never asks itself", case_id)
        return None
    title = _task_title(title)
    existing = _find_task(case_id, title)
    if existing:
        tid = existing.get("id")
        if tid and not _task_assignee_ids(existing):
            owner = _assignee(case_id, title, owner_uid)
            if owner:
                kept = str(existing.get("task_description") or "")
                _update_task(case_id, existing, description=kept if _RESULT_MARK in kept else description,
                             assignees=[owner])
        return tid
    owner = _assignee(case_id, title, owner_uid)
    body = {"task_title": title, "task_status_id": status_id,
            "task_tags": tags, "task_description": description, "cid": case_id,
            "task_assignees_id": [owner] if owner else []}
    resp = _post(f"/case/tasks/add?cid={case_id}", body)
    return _post_id(resp, "task_id")


TASK_TODO, TASK_IN_PROGRESS, TASK_ON_HOLD, TASK_DONE = (task_kind.TODO, task_kind.IN_PROGRESS, task_kind.ON_HOLD,
                                                       task_kind.DONE)
TASK_CANCELED = task_kind.CANCELED
_TASK_STATUS_NAMES = {1: "To do", 2: "In progress", 3: "On hold", 4: "Done", 5: "Canceled"}


def update_task_status(case_id: int, task_id: int, status_id: int) -> bool:
    """A task's status alone (`/case/tasks/status/update` re-sends no title or description). An agent role
    sets only its own task's, read again just before (design G8)."""
    if not task_id:
        return False
    who = _agent_acting()
    if who:
        row = _task_now(case_id, task_id)
        if row is None:
            return False
        why = _task_refusal(case_id, row, who)
        if why:
            return _refused(who, case_id, f"task {task_id}", why)
    return _post(f"/case/tasks/status/update/{task_id}?cid={case_id}",
                 {"task_status_id": status_id, "cid": case_id}) is not None


def mark_task_inprogress(case_id: int, task_id: int) -> bool:
    return update_task_status(case_id, task_id, TASK_IN_PROGRESS)


def mark_task_done(case_id: int, task_id: int) -> bool:
    return update_task_status(case_id, task_id, TASK_DONE)


def mark_task_todo(case_id: int, task_id: int) -> bool:
    """Revert to To-Do — the next Kira run on the case re-runs an open [TORA]/[VERA] task by id."""
    return update_task_status(case_id, task_id, TASK_TODO)


_TASK_LINE = "**Task:** "


def restore_task_title(case_id: int, task_id: int, apply: bool = False) -> dict:
    """[ONE-OFF] A platform task stored under the note-title stand-in gets its whole title back from the
    `**Task:**` line the old writer put first in its description, and loses that line — only when that line is
    the title the stand-in was made from. `apply` False says what it would do. DELETE with
    the repair-task-titles target."""
    row = _task_now(case_id, task_id)
    if row is None:
        return {"renamed": False, "why": "the task could not be read"}
    stored = str(row.get("task_title") or "").strip()
    head, _, rest = str(row.get("task_description") or "").partition("\n\n")
    whole = head[len(_TASK_LINE):] if head.startswith(_TASK_LINE) else ""
    if not task_kind.is_platform(row) or not whole or whole == stored or note_title(whole) != stored:
        return {"renamed": False, "title": stored, "why": "no stand-in whose description holds its title"}
    if apply and not _update_task(case_id, row, description=rest, title=whole, fresh=True):
        return {"renamed": False, "title": stored, "why": "IRIS did not take the write"}
    return {"renamed": apply, "title": stored, "whole": whole}


_RESULT_MARK = "\n\n---\n\n### Result recorded by the agent\n\n"


_ROWS_RE = re.compile(r"^\s*(?:\|\s*Rows returned\s*\|\s*|-\s*Rows returned:\s*)\*\*(\d+)\*\*", re.M)
_VERA_ROWS_RE = re.compile(r"\*\*Retrieval:\*\*\s*\d+\s*quer[^·]*·\s*\*\*(\d+) returned rows\*\*")
_VERA_FLOOR_RE = re.compile(r"\*\*\d+ returned rows\*\* \((\d+) by the platform's evidence floor\)")
_FAILED_MARK = "Retrieval FAILED"
_VERA_NONE_MARK = "**Retrieval: NONE.**"

ROWS, TESTED_NEGATIVE, HANDED_BACK, FAILED, EMPTY, VOID = (
    "rows", "tested-negative", "handed-back", "failed", "empty", "void")
NO_LOGS = "no-logs"
LOGS_UNKNOWN = "logs-unknown"
HANDED_BACK_ROW = "⚠ Handed back"
TESTED_NEGATIVE_ROW = "Tested negative"
NO_LOGS_ROW = "⚠ No entity logs"
LOGS_UNKNOWN_ROW = "⚠ Entity logs not counted"
_HANDED_BACK_RE = re.compile(r"^\s*\|\s*" + re.escape(HANDED_BACK_ROW)
                             + r"\s*\|\s*handed back: `([^`]*)`", re.M)
_TESTED_NEGATIVE_RE = re.compile(r"^\s*\|\s*" + re.escape(TESTED_NEGATIVE_ROW) + r"\s*\|", re.M)
_ACTION_WORDS = {
    "rewrite": "the statement as written cannot answer, so it has to be rewritten",
    "write": "no statement came with the task, so one has to be written",
    "retry": "the store never judged the statement, so the same one may run later",
    "case": "nothing about a statement can fix this, so the task is recorded failed",
}


def _stores_asked(stores) -> list:
    return ([s for s in stores if isinstance(s, dict) and s.get("engine")]
            if isinstance(stores, list) else [])


def _void(s: dict) -> str:
    """TORA's per-leg sentence when that store ran something other than the statement, else "". An
    entry without `void` reads as run as written: a memoised result can carry none."""
    return str(s.get("void") or "").strip()


def _stores_written(stores) -> list:
    """The stores that ran the statement as written, and no others."""
    return [s for s in _stores_asked(stores) if not _void(s)]


counted_rows, window_rows, over_words = row_profile.counted_rows, row_profile.window_rows, row_profile.over_words


def _no_entity_logs(s: dict) -> bool:
    """Whether a store ran the statement as written and counted zero records of the entity."""
    return not _void(s) and counted_rows(s) == 0


def _stores_with_logs(stores) -> list:
    """The stores whose zero is a tested negative: they ran as written and counted records of the entity in the
    incident window (`window_rows`). A count over another span does not make one."""
    return [s for s in _stores_written(stores) if (window_rows(s) or 0) > 0]


def _stores_without_logs(stores) -> list:
    """The stores that ran as written over zero log records of the entity."""
    return [s for s in _stores_written(stores) if _no_entity_logs(s)]


def _stores_uncounted(stores) -> list:
    """The stores that ran as written and counted none of the entity's records in the window, and no zero either:
    no count, or a count over another span (an older record), which never shows the entity logged in the window.
    Their zero is UNKNOWN."""
    return [s for s in _stores_written(stores) if window_rows(s) is None and counted_rows(s) != 0]


def no_logs_words(stores) -> str:
    """`0 rows in <stores>` where the store holds 0 log records for the entity."""
    absent = _stores_without_logs(stores)
    return (f"0 rows in {_stores_words(absent) or 'no store named'} — "
            f"0 log records exist for this case's entities "
            + " · ".join(dict.fromkeys(over_words(s) for s in absent) or ["in the window"]))


def logs_unknown_words(stores) -> str:
    """`0 rows in <stores>` where no store counted the entity's records in the window: telemetry UNKNOWN."""
    uncounted = _stores_uncounted(stores)
    where = _stores_words(uncounted)
    return (f"0 rows in {where or 'no store named'} — "
            + (f"no count of this case's entities' log records in the window came back from {where}" if uncounted
               else "no store counted them")
            + ", so whether they logged in the window is UNKNOWN")


def no_logs_legs_words(stores) -> str:
    """One sentence per store that held 0 log records of the entity, and one per store that counted none, or ""."""
    return ("".join(f" No log records exist for this case's entities in {_store_words(s)} {over_words(s)}, so that "
                    f"zero is NOT evidence of absence." for s in _stores_without_logs(stores))
            + "".join(f" {_store_words(s)} counted none of this case's entities' log records in the window, so "
                      f"whether they logged there is UNKNOWN and that zero is NOT evidence of absence."
                      for s in _stores_uncounted(stores)))


def void_legs_words(stores, said: bool = True) -> str:
    """One sentence per store that did NOT run the statement as written — TORA's own words for the
    same legs — or "" when every store ran it as written. A store that refused ran nothing: NOT
    CHECKED, never a zero. `said` adds the store's account of what it ran instead; a one-line list
    leaves it to the task body and §11."""
    return "".join((f" NOT CHECKED on {_store_words(s)}"
                    + (f" — {inline(_void(s))}." if said else f" ({s['why_code']}).")
                    if s.get("why_code") else
                    f" Not run as written on {_store_words(s)}"
                    + (f" — {inline(_void(s))} —" if said else ",")
                    + " so that zero is NOT evidence of absence.")
                   for s in _stores_asked(stores) if _void(s))


def void_words(res) -> str:
    """Why a zero from this result says nothing about the estate — the store's own sentence — or ""
    when the query ran as written.

    `degraded` is the store's sentence and already names what it changed; `unknown_fields` is the
    machine-readable half, used only when no sentence came with it. An ill-typed clause is not read
    here: TORA hands that zero back rather than forwarding it."""
    if not isinstance(res, dict):
        return ""
    said = str(res.get("degraded") or "").strip()
    if said:
        return inline(said)
    unknown = [str(x) for x in (res.get("unknown_fields") or [])]
    return "field(s) the index does not have: " + ", ".join(unknown) if unknown else ""


def retrieval_state(res) -> str:
    """How one retrieval ended, read off the result itself: ROWS, TESTED_NEGATIVE (a store that counted the entity's
    records in the window), NO_LOGS (every store counted none), LOGS_UNKNOWN (no store counted them in the window: no
    count, or a count over another span), HANDED_BACK, FAILED, VOID — a
    zero from a query the store did not run as written — or EMPTY — a zero whose result names no store that ran it as
    written, so it cannot claim to be a tested negative."""
    if not isinstance(res, dict):
        return EMPTY
    if res.get("error"):
        return FAILED
    if isinstance(res.get("query_rejected"), dict):
        return HANDED_BACK
    if res.get("hits") or res.get("rows"):
        return ROWS
    if void_words(res):
        return VOID
    if isinstance(res.get("hits"), int) and _stores_written(res.get("stores")):
        stores = res.get("stores")
        return (TESTED_NEGATIVE if _stores_with_logs(stores) else
                LOGS_UNKNOWN if _stores_uncounted(stores) else NO_LOGS)
    return EMPTY


def _store_words(s: dict) -> str:
    return "ClickHouse" if s.get("engine") == "ch" else str(s.get("engine"))


def _stores_words(stores) -> str:
    """The stores named once each: a lake zero asked again of the recent-events table is two legs in one ClickHouse."""
    return " · ".join(dict.fromkeys(_store_words(s) for s in stores))


def tested_negative_words(stores) -> str:
    """`0 rows in <stores that ran the query as written and counted entity logs in the window>`
    (`row_profile.window_rows`)."""
    return f"0 rows in {_stores_words(_stores_with_logs(stores)) or 'no store named'}"


def handed_back_words(rej) -> str:
    """`handed back: `<why_code>` — <action>`, then what the action means."""
    rej = rej if isinstance(rej, dict) else {}
    code = str(rej.get("why_code") or "").strip() or "no code given"
    action = str(rej.get("action") or "").strip() or "no action given"
    means = _ACTION_WORDS.get(action)
    return f"handed back: `{code}` — {action}" + (f" ({means})" if means else "")


def _handed_back_md(res: dict) -> str:
    """The statement a hand-back is about, on the store it was put to, which `outcome_row` on the task body
    names too."""
    rej = res["query_rejected"]
    stmt = str(rej.get("statement") or "").strip()
    if stmt:
        where = _store_words({"engine": rej.get("engine")}) if rej.get("engine") else ""
        return f"`{inline(stmt)}`" + (f" on {where}" if where else "")
    q = str(res.get("query") or "").strip()
    return f"`{inline(q)}`" if q else "_no query came with the task_"


def outcome_row(res) -> str:
    """The task-body table row for a hand-back or a tested negative, or "" for any other result.

    Both carry `hits: 0`, so the row count alone prints them as one fact. This row says which, and
    `task_census` reads it as the agent writes it. A VOID zero gets no row: the task body's own row for it says
    the query did not mean what it said, and the census counts it `empty` — never an answer."""
    state = retrieval_state(res)
    if state == HANDED_BACK:
        rej = res["query_rejected"]
        said = str(rej.get("error") or "").strip()
        stmt = str(rej.get("statement") or "").strip()
        return (f"| {HANDED_BACK_ROW} | "
                + cell(f"{handed_back_words(rej)}. Nothing ran in its place, so this is no "
                       f"answer about the estate" + (f" — reason: {said}" if said else ""),
                       where="the task's evidence note")
                + (f" · statement: `{cell(stmt, where='the task brief above')}`" if stmt else "")
                + " |")
    if state == LOGS_UNKNOWN:
        stores = res["stores"]
        return (f"| {LOGS_UNKNOWN_ROW} | "
                + cell(f"{logs_unknown_words(stores)}: this zero is NOT a tested negative.{void_legs_words(stores)}",
                       where="the task's evidence note")
                + " |")
    if state == NO_LOGS:
        stores = res["stores"]
        return (f"| {NO_LOGS_ROW} | "
                + cell(f"{no_logs_words(stores)}. Telemetry for the entity is absent there, so this "
                       f"zero is NOT a tested negative.{void_legs_words(stores)}",
                       where="the task's evidence note")
                + " |")
    if state == TESTED_NEGATIVE:
        stores = res["stores"]
        legs = no_logs_legs_words(stores) + void_legs_words(stores)
        many = len(_stores_with_logs(stores)) > 1
        ran = ("The query ran as written, so this zero is an answer about those stores over this "
               "window" if not legs else
               f"The query ran as written only there, so this zero is an answer about "
               f"{'those stores' if many else 'that store'} over this window.{legs}")
        return (f"| {TESTED_NEGATIVE_ROW} | "
                + cell(f"{tested_negative_words(stores)}. {ran}", where="the task's evidence note")
                + " |")
    return ""


_OUTCOME_RE = re.compile(r"\[tora-outcome:([^\]]*)\]")


def _token(v, keep: str = "") -> str:
    return re.sub(rf"[^a-z0-9{keep}-]+", "-", str(v or "").strip().lower()).strip("-") or "none"


def outcome_mark(first, rewrite=None, to_vera: bool = False, rewrite_refused=()) -> str:
    """`[tora-outcome: state=<how it ended> handed-back=<why_code> engine=os|ch
    rewrite=answered|failed|none-produced rewrite-handed-back=<why_code>
    rewrite-refused=<store>.<kind>,… to-vera]`.

    `first` is TORA's result for the query the plan gave it; `rewrite` is TORA's result for Kira's one
    rewrite of that query when one ran, or — when Kira tried to rewrite it and produced nothing to
    dispatch — the reason, as a string; `rewrite_refused` the kinds Kira's own entity check refused
    that rewrite for, when it did; `to_vera` whether the question went on VERA's list of failed
    questions. Every other token is derived from TORA's own results. `engine` is the store whose
    statement was handed back.

    The hand-back code is read off `query_rejected` whatever else the result carries: a caller that
    records a `retry`/`case` hand-back as a task error sets `error` on that same result, and the code
    is still the reason the task ended."""
    last = rewrite if isinstance(rewrite, dict) else first
    parts = [f"state={retrieval_state(last)}"]
    rej = first.get("query_rejected") if isinstance(first, dict) else None
    if isinstance(rej, dict):
        parts.append(f"handed-back={_token(rej.get('why_code'))}")
        if rej.get("engine"):
            parts.append(f"engine={_token(rej.get('engine'))}")
    if isinstance(rewrite, dict):
        parts.append("rewrite=" + ("answered" if retrieval_state(rewrite) in (ROWS, TESTED_NEGATIVE)
                                   else "failed"))
        again = rewrite.get("query_rejected")
        if isinstance(again, dict):
            parts.append(f"rewrite-handed-back={_token(again.get('why_code'))}")
    elif isinstance(rewrite, str):
        parts.append("rewrite=none-produced")
        if rewrite_refused:
            parts.append("rewrite-refused=" + ",".join(
                dict.fromkeys(_token(k, ".") for k in rewrite_refused)))
    if to_vera:
        parts.append("to-vera")
    return f"[tora-outcome: {' '.join(parts)}]"


def outcome_counts(text) -> dict:
    """Every `outcome_mark` in `text`, counted. `tasks == 0` means no mark was found: a note written
    without marks is UNMEASURED, never a case with no hand-backs."""
    out = {"tasks": 0, "state": {}, "handed_back": {}, "engine": {},
           "rewrite": {"answered": 0, "failed": 0, "none-produced": 0},
           "rewrite_handed_back": {}, "rewrite_refused": {}, "to_vera": 0}
    marks = [m.group(1).split() for m in _OUTCOME_RE.finditer(str(text or ""))]
    out["tasks"] = len(marks)
    for key, _, val in (tok.partition("=") for toks in marks for tok in toks):
        if key == "to-vera":
            out["to_vera"] += 1
        elif key in ("state", "handed-back", "engine", "rewrite", "rewrite-handed-back",
                     "rewrite-refused") and val:
            bucket = out[key.replace("-", "_")]
            for v in val.split(","):
                bucket[v] = bucket.get(v, 0) + 1
    return out


_PLAN_CHECK_RE = re.compile(r"\[kira-plan-check:([^\]]*)\]")
_PLAN_CHECK_INTS = ("tasks", "refused_tasks", "recovered", "still")


def plan_check_mark(check, tenant: str = "") -> str:
    """`[kira-plan-check: tenant=<t> tasks=<n> written=os:<n>,ch:<n> refused=os:<n>,ch:<n>
    kinds=<store>.<kind>:<n>,… refused-tasks=<n> recovered=<n> still=<n>]`, from the record
    `_entity_check` leaves on the plan: the breadth tasks it judged, the statements they carried by
    the store each runs on, how many of those it refused for a fault of their own, each refusal's
    kind once per task and store (`task` for its question, expectation and entity), and what the one
    re-ask did. "" for a record that carries no census."""
    census = check.get("census") if isinstance(check, dict) else None
    if not isinstance(census, dict):
        return ""
    parts = [f"tenant={_token(tenant, '_')}", f"tasks={int(census.get('tasks') or 0)}"]
    for key in ("written", "refused", "kinds"):
        got = census.get(key) or {}
        if got:
            parts.append(f"{key}=" + ",".join(f"{_token(k, '.')}:{int(n)}"
                                              for k, n in sorted(got.items())))
    parts += [f"refused-tasks={len(check.get('refused') or [])}",
              f"recovered={int(check.get('recovered') or 0)}",
              f"still={int(census.get('still') or 0)}"]
    return f"[kira-plan-check: {' '.join(parts)}]"


def plan_check_counts(text) -> dict:
    """Every `plan_check_mark` in `text`, summed; `tenant` is the first one's. `marks == 0` means no
    mark was found: UNMEASURED, never a plan with no refusals."""
    out = {"marks": 0, "tenant": "", "tasks": 0, "written": {}, "refused": {}, "kinds": {},
           "refused_tasks": 0, "recovered": 0, "still": 0}
    marks = [m.group(1).split() for m in _PLAN_CHECK_RE.finditer(str(text or ""))]
    out["marks"] = len(marks)
    for key, _, val in (tok.partition("=") for toks in marks for tok in toks):
        name = key.replace("-", "_")
        if key == "tenant":
            out["tenant"] = out["tenant"] or val
        elif key in ("written", "refused", "kinds"):
            pairs = (item.rpartition(":") for item in val.split(","))
            for k, _, n in (p for p in pairs if p[0] and p[2].isdigit()):
                out[key][k] = out[key].get(k, 0) + int(n)
        elif name in _PLAN_CHECK_INTS and val.isdigit():
            out[name] += int(val)
    return out


def task_census(title: str, body: str) -> dict | None:
    """One agent task's census, read from the body its agent is writing (`record_task_result`) — the
    agent's own words, before IRIS holds them. None for a task that is no agent's or carries no result.

    The census lives in the store (`soc_state.task_results`) from that write on: what an analyst later
    types into a task body changes no census, no conclusion line and no FP→REVIEW gate (A4-06 D10)."""
    title, body = str(title or ""), str(body or "")
    if not (task_kind.is_tora(title) or task_kind.is_vera(title)) or _RESULT_MARK.strip() not in body:
        return None
    back = _HANDED_BACK_RE.search(body)
    return {"agent": "tora" if task_kind.is_tora(title) else "vera",
            "rows": sum(int(m) for m in _ROWS_RE.findall(body))
            + sum(int(m) for m in _VERA_ROWS_RE.findall(body)),
            "rows_platform": sum(int(m) for m in _VERA_FLOOR_RE.findall(body)),
            "failed": int(_FAILED_MARK in body or _VERA_NONE_MARK in body),
            "handed_back": int(bool(back)), "handed_back_why": back.group(1) if back else "",
            "tested_negative": int(bool(_TESTED_NEGATIVE_RE.search(body)))}


def retrieval_census(results: list) -> dict:
    """How much the agent tier actually RETRIEVED on this case: the sum of its tasks' census rows
    (`task_census`, as `case_census` reads them from the store).

    The Summary's completion banner measured the LENGTH OF A STRING — `bool(synthesis.strip())`. So
    a case where every query failed and the model wrote four hundred words over the wreckage printed
    "Automated triage & investigation complete" as the first line an analyst reads, contradicting the
    per-task blocks further down the same page. Prose is not evidence that anything was retrieved.

    `agent_tasks` is 0 when no agent task recorded a result — a case the agents never reached, or a
    census that could not be read. Neither is a retrieval failure, so the caller must treat 0 as
    UNMEASURED and fall back rather than reporting an absence it did not establish.

    A task that returned no rows is counted as what its outcome row said: `tested_negative` (an answer
    over the stores it names), `handed_back` (no answer; by code in `handed_back_why`), or `empty` —
    a zero whose body does not say which.
    """
    out = {"agent_tasks": 0, "answered": 0, "rows": 0, "rows_platform": 0, "failed": 0, "empty": 0,
           "tested_negative": 0, "handed_back": 0, "handed_back_why": {}}
    for r in results or []:
        if not isinstance(r, dict) or r.get("agent") not in ("tora", "vera"):
            continue
        out["agent_tasks"] += 1
        n = int(r.get("rows") or 0)
        out["failed"] += int(bool(r.get("failed")))
        if r.get("handed_back"):
            out["handed_back"] += 1
            why = out["handed_back_why"]
            code = str(r.get("handed_back_why") or "")
            why[code] = why.get(code, 0) + 1
        elif n > 0:
            out["answered"] += 1
            out["rows"] += n
            out["rows_platform"] += int(r.get("rows_platform") or 0)
        elif r.get("tested_negative"):
            out["tested_negative"] += 1
        else:
            out["empty"] += 1
    return out


def _zero_outcomes(cen: dict) -> str:
    """The zero-row tasks that are not a bare zero, in words — "" when there are none."""
    bits = []
    if cen.get("tested_negative"):
        bits.append(f"{cen['tested_negative']} tested negative(s) — the query ran as written and the "
                    f"stores its task names had nothing")
    if cen.get("handed_back"):
        why = ", ".join(f"`{k}` ×{v}" for k, v in sorted((cen.get("handed_back_why") or {}).items()))
        bits.append(f"{cen['handed_back']} handed back unanswered ({why}) — nothing ran in their "
                    f"place")
    return "; ".join(bits)


TASK_BODY_MAX = int(os.getenv("IRIS_TASK_BODY_MAX", "2000"))

UNVERIFIED_IOC_MARK = ("UNVERIFIED — proposed by the analysis, not present in this case's own alert "
                       "data. Confirm before acting on it.")


LEAD_MIN = int(os.getenv("IRIS_TASK_LEAD_MIN", "420"))


EVIDENCE_KEYS = ("answer", "hits", "rows", "columns", "total", "profile", "neighbourhood",
                 "degraded", "notice", "meaning", "truncated", "total_at_least")

EVIDENCE_KEYS_NOT_RENDERED = (
    "nodes", "edges", "verdict",
    "unknown_fields",
    "error", "error_kind", "hint", "neighbourhood_error",
)


def evidence_result(ctx: dict | None, **override) -> dict:
    """The renderer-facing projection of a tool result. `override` wins, for values the caller alone
    knows (the model's answer, the retrieval source).

    Callers pass the WHOLE tool output and this keeps what `_fmt_result` can render, so adding a
    block to a tool makes it appear on the case without anybody remembering to copy it across. The
    rows are the tool's own, in its own shape: an override carrying them again in another — `hits`
    beside a lake result's `rows`/`columns` — renders every row twice.
    """
    out = {k: v for k, v in (ctx or {}).items() if k in EVIDENCE_KEYS and v not in (None, "", [], {})}
    out.update({k: v for k, v in override.items() if v not in (None, "")})
    return out


def tora_evidence_title(question: str, task_id=0) -> str:
    """The title of TORA's evidence note, built in ONE place.

    Kira prints this title on the task as "where the query→result pairs are" and TORA writes the note
    under it. They built it independently, so when the writer gained a ` [task N]` suffix — added
    because two questions sharing an 80-character prefix were upserting onto one note — the printed
    title became a strict prefix of the real one and pointed at nothing. Two constructions of one
    identity is the whole bug; there is one now. A question too long for the title is left out of
    it whole (`fit_title`); the note body and the task carry it.
    """
    return fit_title("TORA — ", question, f" [task {task_id or 0}]",
                     limit=NOTE_TITLE_MAX - GROUP_LABEL_ROOM, where="the note body")


def record_task_result(case_id: int, task_id: int, answer: str, evidence: str = "",
                       met_expectation: str = "", run_id: str = "", identity: str = "",
                       facts: dict | None = None, window: str = "") -> bool:
    """Write the agent's ANSWER into the task itself, under the brief that asked for it.

    Until this existed a task carried the question, the suggested query and an `Expected output`,
    and then closed **Done** carrying none of the answer — so the Tasks tab told an analyst that
    every dispatched item had run, never what any of them found. The answer was on the case (a
    note + a Timeline event), but nothing tied it back to the work item, and the two titles were
    built differently, so the join was an analyst matching prefixes by eye.

    `evidence` names the note holding the full query→result pairs, so the row is a pointer and not
    a second copy. `met_expectation` is the agent's own read of whether it answered what the brief
    asked — an unchecked claim, and labelled as one, but it is the difference between a board that
    says "everything ran" and one an analyst can spot-check.

    Rewrites the marked section rather than appending, so a reconcile re-drive refreshes in place,
    through `_update_task`, which re-sends status, assignees and tags as the board shows them now.
    Best-effort: a reporting miss must never fail the investigation.

    The task's census (`task_census` of the body written here) goes to the store's `task_results`
    under `run_id`, the run that answered it: the census is read from there, never from the board. With it
    go the question the task asked (`identity`, `task_kind.identity`) and, for a check, the facts code read
    from its rows and the window its statement read (`window`): what a later run, the umbrella this case folds
    into, or another case on its host reads instead of asking again (`answered_work`, `checks.reusable`).
    """
    if not case_id or not task_id:
        return False
    task = _task_now(case_id, task_id)
    if not task:
        return False
    desc = str(task.get("task_description") or "")
    brief = desc.split(_RESULT_MARK)[0].rstrip()
    block = [str(answer or "_(the agent returned no answer)_")]
    if met_expectation:
        block.append(f"**Retrieval vs the brief (row count, not a verdict):** {met_expectation}")
    if evidence:
        block.append(f"**Full query → result pairs:** index note **{evidence}** — its per-detection "
                     f"group notes carry the query→result pairs · Timeline tab (query + one-line "
                     f"result per step)")
    described = brief + _RESULT_MARK + "\n\n".join(block)
    wrote = _update_task(case_id, task, description=described, fresh=True)
    if wrote:
        _record_census(case_id, task_id, str(task.get("task_title", "")), described, run_id, identity, facts,
                       window)
    return wrote


def record_checks_task(case_id: int, task_id: int, table: str) -> bool:
    """A playbook's check units on its `[TORA] [checks <playbook>]` task: the results table under the
    brief, in place of an earlier run's. It has no census of its own: each unit's answer is in the store under its own
    key (`record_unit_results`), and counting the table too would count every unit twice."""
    if not case_id or not task_id:
        return False
    task = _task_now(case_id, task_id)
    if not task:
        return False
    brief = str(task.get("task_description") or "").split(_RESULT_MARK)[0].rstrip()
    return _update_task(case_id, task, description=brief + _RESULT_MARK + str(table or ""), fresh=True)


def record_unit_results(case_id: int, rows: list) -> dict:
    """A batch of check units' answers into the store in one write, as TORA: each row
    `tora_task.unit_census` made, under its unit key. `{"stored": n}`, with the store's error when it took none."""
    rows = [r for r in rows or [] if isinstance(r, dict) and task_kind.is_unit_key(r.get("task_id"))]
    if not case_id or not rows:
        return {"stored": 0}
    try:
        tenant, epoch = _ident(case_id)
        n = _case_state.put("task_results", [dict(r, tenant_id=tenant, case_id=int(case_id), iris_epoch=epoch)
                                             for r in rows], role="tora")
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return dict(_not_written(case_id, e, f"{len(rows)} check unit answer(s)"), stored=0)
    return {"stored": n}


TASK_ATTEMPT = "task_attempt"


def record_task_attempts(case_id: int, run_id: str, rows: list) -> dict:
    """This run's failed tasks into the store in one write (`task_attempts.settle`): the key, what it is, why it failed,
    its count and whether it ended. A lost write costs the count, and the case's own attempts still bound the case."""
    rows = [r for r in rows or [] if isinstance(r, dict) and r.get("key")]
    if not case_id or not rows:
        return {"stored": 0}
    return _put_rows(case_id, TASK_ATTEMPT, run_id, f"{len(rows)} task attempt(s)", {
        hashlib.sha256(str(r["key"]).encode("utf-8")).hexdigest()[:16]:
            {k: r.get(k) for k in ("key", "title", "why", "n", "ended", "reason")} for r in rows})


def _put_rows(case_id: int, state: str, run_id: str, what: str, snaps: dict, dispatch_id: str = "") -> dict:
    """Run `run_id`'s `state` rows, one per id suffix of `snaps`, in one write: `{"stored": n}`, or the store's error."""
    try:
        tenant, epoch = _ident(case_id)
        n = _case_state.put("case_transitions", [{
            "tenant_id": tenant, "case_id": int(case_id), "iris_epoch": epoch, "state": state,
            "transition_id": f"{state}:{run_id}:{suffix}", "dispatch_id": str(dispatch_id or run_id or ""),
            "snapshot_json": json.dumps(snap, ensure_ascii=False, sort_keys=True, default=str)}
            for suffix, snap in snaps.items()], role="platform")
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return dict(_not_written(case_id, e, what), stored=0)
    return {"stored": n}


def record_run_book(case_id: int, run_id: str, part: str, book: dict) -> dict:
    """The `part` (`opening`, `closing`) of what a run tested, for the next one (`agents.run_book`): no lifecycle state."""
    return _put_rows(case_id, "run_book", run_id, f"run book ({part})", {part: book})


def record_unconcluded(case_id: int, run_id: str, dispatch_id: str, why: dict) -> dict:
    """Why a run that reached its conclusion stored none (`conclusion_request.failure`), for the bridge's re-queue row."""
    return _put_rows(case_id, _case_state.UNCONCLUDED, run_id, "why the run did not conclude", {"why": why}, dispatch_id)


def run_books(case_id: int) -> dict:
    """`{"books", "ran"}`: its runs' books, oldest first, and whether a run ended before; error answers as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        rows = _case_state.transitions(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "run_books")
    return {"books": [_json_of(r.get("snapshot_json")) for r in rows if r.get("state") == "run_book"],
            "ran": any(r.get("state") in ("concluded", "interim") for r in rows)}


def task_attempts(case_id: int) -> dict:
    """`{"attempts": {key: {"n", "title", "why", "ended", "reason"}}}`: how many runs each task failed on, on this case
    and each case folded into it, the task's work having moved with the fold; the latest try's words. The same error
    answers as `case_record`: a read that failed is never an empty one."""
    try:
        tenant, epoch = _ident(case_id)
        cases = [(int(case_id), epoch)] + [(int(m["member_case_id"]), str(m.get("member_iris_epoch") or ""))
                                           for m in _case_state.folded(tenant, case_id, epoch)
                                           if m.get("state") in ("moving", "moved") and int(m.get("member_case_id") or 0)
                                           and m.get("member_iris_epoch")]
        out: dict = {}
        for cid, ep in cases:
            for r in _case_state.transitions(tenant, cid, ep):
                said = _json_of(r.get("snapshot_json")) if r.get("state") == TASK_ATTEMPT else {}
                key = str(said.get("key") or "")
                if key:
                    out[key] = dict(said, n=int((out.get(key) or {}).get("n") or 0) + 1,
                                    ended=bool(said.get("ended") or (out.get(key) or {}).get("ended")))
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "task_attempts")
    return {"attempts": out}


def _safe_name(s: str, n: int = 60) -> str:
    """A filename fragment: lowercase, `[a-z0-9._-]` only, never empty.

    The name is built from a question or a rule id, which carry spaces, slashes and quotes. A
    filename is not a markdown cell — the failure is not a broken table, it is a path. A fragment
    over `n` is left out whole: the file description carries the question, the digest the identity."""
    out = re.sub(r"[^a-z0-9._-]+", "-", str(s or "").lower()).strip("-.")
    return out if out and len(out) <= n else "retrieval"


EVIDENCE_FILE_MAX_BYTES = int(os.getenv("IRIS_EVIDENCE_FILE_MAX_BYTES", str(2 * 1024 * 1024)))
CONTRIBUTING_EVENTS_FILE = "contributing-events"


def _node_id(key) -> int | None:
    """`f-29` → 29. The datastore tree carries the id in the KEY, never in the node."""
    try:
        return int(str(key).split("-", 1)[1])
    except (IndexError, ValueError):
        return None


def _evidence_dir(case_id: int) -> tuple:
    """`(folder_id, {name: datastore file id}, incomplete)` for the case's `Evidences` folder.

    `incomplete` is "" when the tree was read whole, and otherwise says WHICH of the ways it was
    not: the read failed, the payload is not a folder map, the folder id will not parse, or some
    file ids will not. A caller deciding whether a value exists has to tell "no files" from "could
    not look", and this is the only place that knows.

    ONE call for both facts. The tree is keyed `d-<id>` / `f-<id>` and nested; the id is in the KEY,
    not in the node. Returns `None` for the id rather than guessing a number — a wrong parent files
    evidence under another case.

    `read_ok` is the third state and it is why this returns a tuple. Dedup that cannot read what is
    already there must not look like dedup that read and found nothing: the first upload of the same
    content is correct, the second is waste, and the difference is invisible unless the read says
    whether it happened. Measured live — 26 files on the Evidences tab holding TWELVE distinct
    contents, including two with byte-identical names five seconds apart."""
    reply = _get_or_error(f"/datastore/list/tree?cid={case_id}")
    if reply.get("error"):
        return None, {}, f"the datastore tree could not be read: {reply['error']}"
    data = (reply.get("payload") or {}).get("data") if isinstance(reply.get("payload"), dict) else None
    if not isinstance(data, dict):
        return None, {}, (f"the datastore tree came back as {type(data).__name__}, not a folder "
                          f"map — this read did not fail, it returned a shape nothing can walk")
    for root in data.values():
        if not isinstance(root, dict):
            continue
        for key, node in (root.get("children") or {}).items():
            if not (isinstance(node, dict) and str(node.get("name")) == "Evidences"):
                continue
            fid = _node_id(key)
            if fid is None:
                return None, {}, f"the Evidences folder id could not be read from key {key!r}"
            names, unreadable = {}, []
            for ckey, c in (node.get("children") or {}).items():
                if isinstance(c, dict) and c.get("type") == "directory":
                    continue
                c = c if isinstance(c, dict) else {}
                cname = c.get("file_original_name") or c.get("name")
                cid = _node_id(ckey)
                if cname:
                    names[str(cname)] = cid
                if not cname or cid is None:
                    unreadable.append(str(cname or ckey))
            return fid, names, (f"{len(unreadable)} entry(ies) in the Evidences folder carry no "
                                f"readable name or no parseable id and are not addressable: "
                                f"{', '.join(sorted(unreadable))}" if unreadable else "")
    return None, {}, ""


def list_evidence_files(case_id: int) -> dict:
    """`{"files": [{"id", "name"}], "incomplete": "<why>"}` — never a bare list.

    The Evidences TAB and the DATASTORE number the same file differently: a tab row carries its own
    `id` and no `file_id` at all, and `/datastore/file/view/<that id>` answers HTTP 400. Content
    comes out of the datastore, so the id does too, and `_evidence_dir` is the one walker.

    The SECOND return is the point. The first version of this collapsed an unreadable tree into
    `[]`, which the groundedness grader reads as "listed successfully, this case has no evidence
    files" — so a refused read came back as a fabricated indicator, which is the exact inversion
    the or-error download was added to stop, reintroduced one layer up. Four outcomes are now
    distinct: a complete read with no folder, a complete read with files, a tree that could not be
    read, and a tree read whole whose file ids will not parse."""
    _, files, incomplete = _evidence_dir(case_id)
    return {"files": [{"id": fid, "name": n} for n, fid in sorted(files.items()) if fid is not None],
            "incomplete": incomplete}


def store_evidence_file(case_id: int, name: str, rows: list, description: str = "",
                        tags: str = "aletheia") -> dict | None:
    """Upload retrieved rows as NDJSON evidence. Returns `{id, name, sha256, bytes, rows}` for the
    first file, with `parts` listing every file when the rows took more than one, or None.

    Every row WHOLE, `raw` included: the vendor event is the record the conclusion is checked
    against, and a copy without it is a rendering of the evidence rather than the evidence. Past
    `EVIDENCE_FILE_MAX_BYTES` the rows go into further files, split between rows, never inside one.

    NDJSON, not JSON: one row per line means a reader can take N lines without parsing the whole
    file. Idempotent by CONTENT: the digest is in each filename, so a reconcile re-drive that
    recomputes the same rows finds the files already there and does not duplicate them."""
    rows = [r for r in (rows or []) if isinstance(r, dict)]
    if not case_id or not rows:
        return None
    lines = [json.dumps(r, default=str, ensure_ascii=False).encode("utf-8") for r in rows]
    chunks = pack(lines, EVIDENCE_FILE_MAX_BYTES, lambda ln: len(ln) + 1)
    parent, existing, _dir_problem = _evidence_dir(case_id)
    if parent is None:
        log.warning("[iris] case %s has no Evidences datastore folder — retrieval evidence NOT "
                    "stored; the rows are on the note only", case_id)
        return None
    if _dir_problem:
        log.warning("[iris] could not read the Evidences folder of case %s — uploading WITHOUT a "
                    "duplicate check", case_id)
    parts = []
    for k, chunk in enumerate(chunks, 1):
        part = (f" Part {k} of {len(chunks)}: rows split between files at "
                f"{EVIDENCE_FILE_MAX_BYTES:,} bytes, none cut." if len(chunks) > 1 else "")
        got = _upload_evidence(case_id, parent, existing, name, b"\n".join(chunk), len(chunk),
                               f"{description}{part}", tags, f"-part{k}of{len(chunks)}"
                               if len(chunks) > 1 else "")
        if got is None:
            return None
        parts.append(got)
    out = dict(parts[0])
    if len(parts) > 1:
        out.update(rows=len(rows), bytes=sum(p["bytes"] for p in parts), parts=parts)
    return out


def _upload_evidence(case_id: int, parent, existing: dict, name: str, body: bytes, nrows: int,
                     description: str, tags: str, part: str) -> dict | None:
    """One NDJSON file into the case's Evidences folder, or the file already holding this content."""
    digest = hashlib.sha256(body).hexdigest()
    fname = f"{_safe_name(name)}-{nrows}rows{part}-{digest[:12]}.ndjson"
    dup = next((n for n in existing if digest[:12] in n), "")
    if dup:
        log.info("[iris] evidence %s on case %s already holds this content — not re-uploaded",
                 dup, case_id)
        return {"name": dup, "sha256": digest, "bytes": len(body), "rows": nrows,
                "id": existing[dup], "duplicate": True}
    got = _post_evidence_file(case_id, parent, fname, body, description, tags)
    if got is None:
        return None
    log.info("[iris] evidence stored case=%s file=%s id=%s rows=%d bytes=%d",
             case_id, fname, got["id"], nrows, len(body))
    return {"id": got["id"], "name": fname, "sha256": digest, "bytes": len(body), "rows": nrows}


def _post_evidence_file(case_id: int, parent, fname: str, body: bytes, description: str, tags: str) -> dict | None:
    """One file into the case's Evidences folder under `fname`: `{"id"}`, or None — said in the log."""
    kind = "application/x-ndjson" if fname.endswith(".ndjson") else "application/octet-stream"
    try:
        r = _request("POST", f"/datastore/file/add/{parent}?cid={case_id}",
                     files={"file_content": (fname, body, kind)},
                     data={"file_original_name": fname,
                           "file_description": str(description or ""),
                           "file_is_evidence": "true", "file_is_ioc": "false",
                           "file_password": "", "file_tags": tags},
                     timeout=_TIMEOUT * 2)
    except httpx.HTTPError as e:
        log.warning("[iris] evidence upload failed for case %s (%r)", case_id, e)
        return None
    if r is None:
        return None
    if r.status_code >= 400:
        log.warning("[iris] evidence upload rejected for case %s: %s %s",
                    case_id, r.status_code, r.text)
        return None
    data = (r.json() or {}).get("data") or {}
    return {"id": data.get("file_id") or data.get("id")}


def list_case_evidence(case_id: int) -> list:
    """The case's Evidences tab, normalised to a list. `[]` when it cannot be read."""
    return _iris_rows(_get(f"/case/evidences/list?cid={case_id}"), "evidences", "data") or []


def read_evidence_rows_or_error(file_id, case_id: int, limit: int = 20,
                                contains: str = "") -> dict:
    """Rows back OUT of an evidence file — `{"rows": [...]}` or `{"error": …}`.

    SELECTED, never the whole file: a retrieval large enough to need a file is larger than any
    prompt budget, so downloading one to paste into a prompt only moves the clamp one layer out.
    At most `limit` rows, and `contains` filters to the lines mentioning an entity — *which rows
    say that*.

    The status is carried out because one caller DECIDES on it. A transport failure, a 4xx and "the
    file holds no matching row" were one empty list, and the groundedness grader reads an empty
    result as "this indicator appears nowhere in the case's evidence" — i.e. it reports a
    FABRICATION because it could not look. Those are opposite conclusions from the same return, and
    this is the read that has to tell them apart.
    """
    if not file_id:
        return {"error": "no evidence file id"}
    try:
        r = _request("GET", f"/datastore/file/view/{file_id}?cid={case_id}", timeout=_TIMEOUT * 2)
    except httpx.HTTPError as e:
        return {"error": f"evidence download failed for {file_id}: {e!r}"}
    if r is None:
        return {"error": f"evidence download of {file_id} not sent: this call's role holds no IRIS key"}
    if r.status_code >= 400:
        return {"error": f"evidence download rejected for {file_id}: HTTP {r.status_code}"}
    out, malformed, truncated = [], 0, False
    for line in r.text.split("\n"):
        line = line.strip()
        if not line or (contains and contains.lower() not in line.lower()):
            continue
        if len(out) >= limit:
            truncated = True
            break
        try:
            out.append(json.loads(line))
        except ValueError:
            malformed += 1
            continue
    gaps = ([f"{malformed} malformed NDJSON line(s)"] if malformed else [])
    if truncated:
        gaps.append(f"row limit {limit} reached with unread content")
    return {"rows": out, "incomplete": "; ".join(gaps)}


def read_evidence_rows(file_id, case_id: int, limit: int = 20, contains: str = "") -> list:
    """The lenient view of the read above: rows, or `[]` for any failure.

    For a caller that only wants to SHOW rows, a failed read and an empty file are the same
    outcome — nothing to render — and it is logged here so the failure is not silent."""
    got = read_evidence_rows_or_error(file_id, case_id, limit, contains)
    if got.get("error"):
        log.warning("[iris] %s", got["error"])
    return got.get("rows") or []


def mark_investigation_tasks_done(case_id: int, why: str = "") -> int:
    """Close this platform's open investigation phases with their evidence pointer in the same task update,
    and refuse a closure without a reason. Returns the count acknowledged by IRIS.

    Who reopened a phase is never read off its text: a phase an analyst reopens on a completed case is a
    request (design G10, `task_kind.reopened` against the store's snapshot), served by the deep dive that
    closes it here; one reopened before the case completed is worked by the next run, as any open phase.
    """
    if not why.strip():
        log.warning("[iris] case %s: investigation closure requires an evidence reason", case_id)
        return 0
    board = case_tasks_or_error(case_id)
    if board.get("error"):
        log.warning("[iris] case %s: NOT closing investigation phases — the task board could not be "
                    "read (%s). Closing on an unreadable board marks work Done that nobody saw.",
                    case_id, board["error"])
        return 0
    n = 0
    for t in board.get("rows") or []:
        if not isinstance(t, dict):
            continue
        if not (task_kind.is_platform(t) and task_kind.is_phase(t.get("task_title"))) \
                or t.get("task_status_id") == TASK_DONE:
            continue
        tid = t.get("id")
        brief = str(t.get("task_description") or "").split(_RESULT_MARK)[0].rstrip()
        description = brief + _RESULT_MARK + why
        if _update_task(case_id, t, description=description, status_id=TASK_DONE):
            n += 1
        else:
            log.warning("[iris] case %s task %s: closure update was not acknowledged; "
                        "status and reason must be read back before counting completion", case_id, tid)
    return n


def case_tasks_or_error(case_id: int) -> dict:
    """The case Tasks tab: `{"rows": [...]}` or `{"error": ...}` — the SAME shape, and the same
    owner (`_tab_rows`), as the IOC / Assets / Timeline tabs beside it.

    This exists because `list_case_tasks` below cannot express "I could not read the board", and
    three callers make opposite decisions on that question:

      * the bridge's reconcile sweep reads an unreadable board as "this case has no agent tasks"
        and RE-DISPATCHES Kira on a case that may be fully worked — burning the serial inflight
        slot, re-running a whole orchestration, and spending the case's attempts toward exhausted.
        Ten lines above it, `list_open_cases` returning a non-list is handled properly, with a
        consecutive-skip counter and a RECOVERED line. The very next read threw its unknown away.
      * Kira gates the verdict on "what the board says was retrieved" and then writes the Summary
        and the Final Report from it. IRIS keeps the Summary IN `case_description`, so a Summary
        rendered from an empty board is a DURABLE claim that no task ran.
      * `agent-status` / `agent-stats` grade a case COMPLETE / PARTIAL / NOT-STARTED from this list.

    Rows are normalised here, once, so both views agree: `id` := id|task_id, `task_status` := name
    (list rows key the id as `task_id` and carry only `task_status_id`)."""
    got = _tab_rows("/case/tasks/list", case_id, "tasks", "data")
    if got.get("error"):
        return got
    if (got.get("envelope") or {}).get("keyed") is False:
        return dict(got, error="Task board response has an unrecognised envelope; contents are unknown")
    out = []
    for r in got.get("rows") or []:
        r = dict(r)
        r["id"] = r.get("id") or r.get("task_id")
        r["task_status"] = r.get("task_status") or _TASK_STATUS_NAMES.get(r.get("task_status_id"), "")
        out.append(r)
    return dict(got, rows=out)


def list_case_tasks(case_id: int) -> list:
    """Case tasks as a bare list — the LENIENT view, for rendering and for callers that treat an
    empty board and an unreadable one the same way.

    An unreadable read comes back as `[]` here. That is deliberate and it is why the strict
    `case_tasks_or_error` exists: a caller that DECIDES anything from this list must use that one.
    A bare `None` would be the obvious alternative and it does not survive the MCP hop, which is
    the same reason `_tab_rows` carries its error in the payload.

    IRIS wraps the rows under `data.tasks` (+ a datatable `state` object), NOT as a bare list.
    Iterating the wrapper dict yielded its string keys → `dict("tasks")` → the reconcile sweep
    crashed with "dictionary update sequence element #0 has length 1"."""
    return case_tasks_or_error(case_id).get("rows") or []


def _tab_rows(path: str, case_id: int, *keys: str) -> dict:
    """One case TAB's rows as `{"rows": [...]}`, or `{"error": "..."}` when the read itself failed.

    The two must not merge: an empty IOC tab and an unreadable one grade to opposite verdicts.
    A bare `[]` cannot carry that difference, and a bare `None` does not survive the MCP hop, so the
    distinction rides in the payload.
    """
    try:
        got = _get(f"{path}?cid={case_id}")
    except Exception as e:                          # noqa: BLE001 — a read failure is not an empty tab
        return {"error": repr(e)}
    if got is None:
        return {"error": f"GET {path} returned nothing (auth or transport)"}
    if isinstance(got, dict) and str(got.get("status", "success")).lower() not in ("success", ""):
        return {"error": f"IRIS answered {path} with status={got.get('status')!r}: "
                         f"{inline(got.get('message'))}"}
    cur = got.get("data") if isinstance(got, dict) else got
    top = sorted(got) if isinstance(got, dict) else type(got).__name__
    for _ in range(3):
        if isinstance(cur, list):
            return {"rows": [r for r in cur if isinstance(r, dict)],
                    "envelope": {"top": top, "keyed": True, "tried": list(keys)}}
        if not isinstance(cur, dict):
            break
        for k in keys:
            if k in cur:
                cur = cur[k]
                break
        else:
            cur = cur.get("data")
    inner = sorted(cur) if isinstance(cur, dict) else None
    return {"rows": [], "envelope": {"top": top, "inner": inner, "keyed": False,
                                     "tried": list(keys)}}


def list_case_iocs(case_id: int) -> dict:
    """The case IOC tab: `{"rows": [...]}` or `{"error": ...}`."""
    return _tab_rows("/case/ioc/list", case_id, "ioc", "iocs")


def list_case_assets(case_id: int) -> dict:
    """The case Assets tab: `{"rows": [...]}` or `{"error": ...}`."""
    return _tab_rows("/case/assets/list", case_id, "assets", "asset")


def case_asset_rows(case_id: int) -> dict:
    """Every asset STORED on the case, listed or not: `/case/assets/filter` reads the table without the
    analysis-status join `/case/assets/list` applies — the table IRIS's own uniqueness check reads."""
    return _tab_rows("/case/assets/filter", case_id, "assets")


def list_case_timeline(case_id: int) -> dict:
    """The case Timeline tab: `{"rows": [...]}` or `{"error": ...}`."""
    return _tab_rows("/case/timeline/events/list", case_id, "timeline", "events")


def list_open_cases(slim: bool = True) -> list:
    """Open (not-closed) cases — IRIS stamps a closed case with a non-empty `case_close_date`.

    IRIS may return the rows bare, wrapped as {data:[...]}, or DataTables-wrapped
    {data:{data:[...]}} (same shape zoo as /case/tasks/list). Normalise all shapes and
    skip non-dict rows — else a wrapper dict is iterated as its string keys and
    `c.get(...)` raises "'str' object has no attribute 'get'".

    The close filter uses `case_close_date` — the actual v2.4.27 field (the old `close_date`
    never matched, so this returned CLOSED cases too → reconcile kept re-driving merged/closed
    cases and diagnostics over-counted)."""
    rows = _iris_rows(_get("/manage/cases/list"), "data", "cases") or []
    return [_slim(c, not slim) for c in rows if not c.get("case_close_date")]


def open_cases_or_error(slim: bool = True) -> dict:
    """`{"rows": [...]}` or `{"error": ...}` — what `list_open_cases` cannot say.

    That function ends `_iris_rows(...) or []`, and `_iris_rows` returns None DELIBERATELY to mean
    "not a list response" (see its docstring). The `or []` erases it, so the bridge's reconcile sweep
    receives an empty list for an unreadable corpus and orchestrates nothing — while the guard that
    counts consecutive skipped sweeps, and the log line that says "NO case orchestrated this cycle",
    can never fire because their subject can no longer arrive."""
    got = all_cases_or_error(slim)
    if got.get("error"):
        return got
    return {"rows": [c for c in got["rows"] if not c.get("case_close_date")]}


def all_cases_or_error(slim: bool = True) -> dict:
    """All case rows with read/shape failures preserved; no lossy row filtering."""
    got = _get_or_error("/manage/cases/list")
    if got.get("error"):
        return got
    payload = got.get("payload")
    for _ in range(6):
        if isinstance(payload, list):
            if any(not isinstance(row, dict) for row in payload):
                return {"error": "case list contains malformed rows; cohort is incomplete"}
            return {"rows": [_slim(row, not slim) for row in payload]}
        if not isinstance(payload, dict) or payload.get("error"):
            break
        key = next((k for k in ("data", "cases") if k in payload), None)
        if key is None:
            break
        payload = payload[key]
    return {"error": "case list has no recognizable rows envelope"}


_LIST_DROP = ("case_description", "case_summary")

_BULK_CALLS = ("list_open_cases", "open_cases_or_error", "list_all_cases", "all_cases_or_error",
               "read_evidence_rows", "read_evidence_rows_or_error", "list_case_evidence",
               "list_evidence_files",
               "record_tool_evidence", "store_evidence_file",
               "seed_playbook_tasks", "seed_response_tasks", "absorb_case_tasks", "absorb_case_evidence",
               "carry_members", "split_incident", "record_carried", "return_split",
               "conclude_case", "finish_conclusion", "write_members_note", "write_duplicates_note",
               "summary_append",
               "case_record", "case_members", "case_precedent",
               "open_case", "record_decision",
               "case_queue", "case_lifecycle",
               "file_alert",
               "alert_actions",
               "record_request", "request_state", "write_requests_note", "assigned_cases",
               "case_tag_rows", "write_tag_note",
               "chat_progress")
BULK_MAX_ROUND_TRIPS = int(os.getenv("IRIS_BULK_MAX_ROUND_TRIPS", "8"))
CORPUS_READ_TIMEOUT_S = _TIMEOUT * BULK_MAX_ROUND_TRIPS
EVIDENCE_COPY_WALL_S = max(0.0, CORPUS_READ_TIMEOUT_S - 2 * _TIMEOUT - 2 * (2 * _TIMEOUT))
RETURN_WALL_S = max(0.0, CORPUS_READ_TIMEOUT_S - 3 * _TIMEOUT)
COPY_STEP_ROUND_TRIPS = 4
CONCLUDE_COPY_WALL_S = max(0.0, CORPUS_READ_TIMEOUT_S - COPY_STEP_ROUND_TRIPS * _TIMEOUT - _case_state.PUT_MAX_S)


def _slim(row: dict, keep_all: bool = False) -> dict:
    return dict(row) if keep_all else {k: v for k, v in row.items() if k not in _LIST_DROP}


def list_all_cases(slim: bool = True) -> list:
    """ALL cases (open AND closed) — for completion/performance stats. A case that the agents
    FINISHED is usually CLOSED, so an open-only list (list_open_cases) makes finished work vanish
    and reads the done-rate as ~0 even when agents completed many cases. Same shape-zoo
    normalisation as list_open_cases. Callers tell open vs closed by `case_close_date`."""
    rows = _iris_rows(_get("/manage/cases/list"), "data", "cases") or []
    return [_slim(c, not slim) for c in rows]


def add_ioc(case_id: int, value: str, kind: str = "other", description: str = "") -> int | None:
    """Create an IOC; returns its PK (to link timeline events → graph edges) or None."""
    tid = _ioc_type_id(kind)
    if not tid:
        return None
    if _over_value_max(case_id, "IOC", value):
        return None
    return _post_id(_post(f"/case/ioc/add?cid={case_id}", {
        "ioc_value": inline(value), "ioc_type_id": tid, "ioc_tlp_id": 2,
        "ioc_description": whole_or_omit(description, DESC_MAX, CASE_RECORDS),
        "ioc_tags": "aletheia", "cid": case_id}), "ioc_id")


def _over_value_max(case_id: int, what: str, value) -> bool:
    """True, with a warning, for an indicator or asset name too long for its field: never cut."""
    n = len(inline(value))
    if n <= IOC_VALUE_MAX:
        return False
    log.warning("[iris] case %s: %s of %d chars NOT added — over IOC_VALUE_MAX=%d, and a cut value "
                "is a different value; it stays in %s", case_id, what, n, IOC_VALUE_MAX, CASE_RECORDS)
    return True


def add_asset(case_id: int, name: str, kind: str = "host",
              description: str = "", compromise_status_id: int = 0) -> int | None:
    """Create an asset; returns its PK (to link timeline events → graph edges) or None."""
    aid = _asset_type_id(kind)
    status = _analysis_statuses().get("unspecified")
    if aid is None or status is None:
        log.warning("[iris] case %s: asset %r not written — %s", case_id, name,
                    "no asset type" if aid is None else "no 'Unspecified' analysis status")
        return None
    if _over_value_max(case_id, "asset", name):
        return None
    return _post_id(_post(f"/case/assets/add?cid={case_id}", {
        "asset_name": inline(name), "asset_type_id": aid,
        "analysis_status_id": status,
        "asset_description": whole_or_omit(description, DESC_MAX, CASE_RECORDS),
        "asset_compromise_status_id": compromise_status_id, "asset_tags": "aletheia",
        "cid": case_id}), "asset_id")


IRIS_EVENT_CATEGORIES = ("Unspecified", "Legitimate", "Remediation", "Initial Access", "Execution",
                         "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
                         "Discovery", "Lateral Movement", "Collection", "Command and Control",
                         "Exfiltration", "Impact")
TIMELINE_MILESTONES = ("Initial Access", "Execution", "Lateral Movement", "Impact")


def iris_event_category(tactic) -> str:
    """IRIS's category for a tactic in any spelling the platform carries (`TA0011`,
    `command-and-control`, `Command & Control`); anything else is Unspecified."""
    canon = playbooks.alert_tactics({"mitre_tactics": [str(tactic or "").replace("&", " and ")]})
    key = " ".join((canon or [""])[0].split())
    return next((c for c in IRIS_EVENT_CATEGORIES if c.lower() == key), "Unspecified")


def incident_category(alert: dict) -> str:
    """The latest kill-chain stage the detection declares — on the alert, else in the registry."""
    tactics = playbooks.alert_tactics(alert) or attack_chains.tactics_of(alert)
    cats = [c for c in map(iris_event_category, tactics) if c != "Unspecified"]
    return max(cats, key=IRIS_EVENT_CATEGORIES.index) if cats else "Unspecified"


def add_timeline_event(case_id: int, title: str, when_iso: str, content: str = "",
                       category: str = "Unspecified", asset_ids: list | None = None,
                       ioc_ids: list | None = None, in_graph: bool | None = None,
                       in_summary: bool = False) -> bool:
    """An incident event, optionally LINKED to asset/IOC PKs so the case Graph renders the
    edge (login→host→user→IP chain). `event_assets`/`event_iocs` are REQUIRED fields in
    v2.4.27 (a missing key 400s "Missing field event_assets") → always sent, empty list when
    none; only real created ids are passed (None filtered out). It is on the Graph when it links
    an asset (an event with none draws nothing there), and `in_summary` puts it on the summary
    timeline."""
    assets = [i for i in (asset_ids or []) if i]
    cat_id = _event_categories().get(iris_event_category(category).lower()) or 1
    stored = fit_title("", title, where="the event content")
    if stored != inline(title):
        content = f"{inline(title)} — {content}"
    body = {"event_title": stored, "event_date": _iso_time(when_iso),
            "event_content": inline(content, TIMELINE_CONTENT_MAX, CASE_RECORDS),
            "event_category_id": cat_id, "event_tags": "aletheia",
            "event_tz": "+00:00", "cid": case_id,
            "event_in_graph": bool(assets) if in_graph is None else bool(in_graph),
            "event_in_summary": bool(in_summary),
            "event_assets": assets,
            "event_iocs":   [i for i in (ioc_ids or []) if i]}
    return _post(f"/case/timeline/events/add?cid={case_id}", body) is not None


def _pretty_json(v) -> str:
    """Pretty-print JSON as indented multi-line so a raw vendor log is readable, not one long
    line. A dict/list is dumped indented; a JSON STRING (the common `raw` shape) is parsed then
    re-dumped indented; a non-JSON string is returned unchanged."""
    if isinstance(v, (dict, list)):
        return json.dumps(v, indent=2, default=str, ensure_ascii=False)
    if isinstance(v, str):
        t = v.strip()
        if t[:1] in ("{", "["):
            try:
                return json.dumps(json.loads(t), indent=2, ensure_ascii=False)
            except Exception:
                return v
    return str(v)


_HIT_COLS = [("time", "time"), ("src_ip", "src_ip"), ("dst_ip", "dst_ip"),
             ("user_name", "user"), ("hostname", "host"),
             ("class_uid", "class"), ("severity_id", "sev"), ("rule_id", "rule")]


ROWS_RENDERED = int(os.getenv("IRIS_ROWS_RENDERED", "25"))


def _raw_logs(rows: list) -> str:
    """Each rendered row's `raw` vendor log, WHOLE, in a collapsible numbered as its table numbers
    the rows — the block a cell too large to show points to."""
    raws = []
    for i, h in enumerate(rows, 1):
        raw = h.get("raw") if isinstance(h, dict) else None
        if raw:
            raws.append(f"<details><summary>{_row_raw(i)}</summary>\n\n"
                        f"```json\n{_pretty_json(raw)}\n```\n</details>")
    return "\n".join(raws)


def _row_raw(i: int) -> str:
    return f"row {i} raw log"


def _row_where(i: int, row) -> str:
    """Where a cell of rendered row `i` that is too large to show is whole."""
    return (f"{_row_raw(i)} below" if isinstance(row, dict) and row.get("raw")
            else "this retrieval's evidence file")


def _hits_table(hits: list, limit: int = ROWS_RENDERED) -> str:
    """OCSF hit dicts → a compact markdown table (one row per hit) + each row's `raw` vendor
    log in a collapsible. Turns the unreadable inline-JSON dump into a scannable table."""
    rows, more = capped([h for h in hits if isinstance(h, dict)], limit)
    if not rows:
        return ""
    lines = ["| " + " | ".join(lbl for _, lbl in _HIT_COLS) + " |",
             "|" + "---|" * len(_HIT_COLS)]
    for i, h in enumerate(rows, 1):
        lines.append("| " + " | ".join(cell(h.get(key), where=_row_where(i, h))
                                       for key, _ in _HIT_COLS) + " |")
    out = "\n".join(lines)
    if more:
        out += f"\n\n_… {more} more hit(s) not rendered here — {_EVIDENCE_FILE_WORDS}._"
    raws = _raw_logs(rows)
    if raws:
        out += "\n\n" + raws
    return out


_EVIDENCE_FILE_WORDS = "every retrieved row is in this retrieval's evidence file on the Evidences tab"


def _rows_table(rows: list, columns: list, limit: int = ROWS_RENDERED) -> str:
    """A ClickHouse result — tuples plus a column list — as a table.

    `_fmt_result` rendered `hits` and nothing else, and a lake result has `rows`/`columns` and no
    `hits`. Both are lists, so the extras filter below dropped them: for EVERY ClickHouse query the
    actual retrieved rows appeared nowhere on the case, and the profile block was their only
    representation: the lake's retrieval was unreadable on the case it was retrieved for.

    The columns are the caller's own SELECT list, so they are rendered as they arrive rather than
    projected onto a fixed set: a hunt selecting `parent, child, spawns` IS the finding.
    """
    recs = row_profile.rows_as_dicts(rows, columns)
    if not recs:
        return ""
    cols, wider = capped(list(columns or recs[0].keys()), 10)
    shown, more = capped(recs, limit)
    lines = ["| " + " | ".join(str(c) for c in cols) + " |",
             "|" + "---|" * len(cols)]
    for i, r in enumerate(shown, 1):
        lines.append("| " + " | ".join(cell(r.get(c), where=_row_where(i, r)) for c in cols) + " |")
    out = "\n".join(lines)
    if wider:
        out += f"\n\n_… {wider} further column(s) not shown here — {_EVIDENCE_FILE_WORDS}._"
    if more:
        out += f"\n\n_… {more} more row(s) not rendered here — {_EVIDENCE_FILE_WORDS}._"
    raws = _raw_logs(shown)
    if raws:
        out += "\n\n" + raws
    return out


def _fmt_result(res) -> str:
    """Readable rendering of a tool result — the LLM answer, a hits TABLE, then scalar extras —
    instead of a single wall-of-JSON line. Falls back to fenced JSON for an unrecognised shape."""
    if isinstance(res, dict):
        parts = []
        if res.get("answer"):
            parts.append(str(res["answer"]))
        hits = res.get("hits")
        total = res.get("total")
        if isinstance(hits, list) and hits:
            tbl = _hits_table(hits)
            if tbl:
                shown = min(len(hits), ROWS_RENDERED)
                head = (f"**{total} row(s) matched** — {shown} shown"
                        + (f" of {len(hits)} retrieved" if len(hits) > shown else "") + ":"
                        if isinstance(total, int) and total > shown
                        else f"**{shown} row(s):**")
                parts.append(f"{head}\n\n{tbl}")
        elif isinstance(hits, list):
            parts.append("_0 rows._")
        rt = _rows_table(res.get("rows") or [], res.get("columns") or [])
        if rt:
            n = len([r for r in (res.get("rows") or [])])
            more = (f" — the query matched at least {res['total_at_least']}; the rest were not retrieved"
                    if res.get("truncated") and res.get("total_at_least") else "")
            parts.append(f"**{n} row(s) from the event lake{more}:**\n\n{rt}")
        elif isinstance(res.get("rows"), list) and not res["rows"]:
            parts.append("_0 rows from the event lake._")
        pf = row_profile.profile_md(res.get("profile") or {})
        if pf:
            parts.append(pf)
        nb = row_profile.neighbourhood_md(res.get("neighbourhood") or {})
        if nb:
            parts.append(nb)
        extras = {k: v for k, v in res.items()
                  if k not in ("answer", "hits", "profile", "neighbourhood",
                               "rows", "columns")
                  and not isinstance(v, (list, dict))}
        if extras:
            parts.append(" · ".join(f"**{k}**: `{v}`" for k, v in extras.items()))
        if parts:
            return "\n\n".join(parts)
    s = res if isinstance(res, str) else json.dumps(res, default=str, ensure_ascii=False)
    return f"```\n{s}\n```"


NOTE_MAX = int(os.getenv("IRIS_NOTE_MAX", "16000"))
REPORT_NOTE_MAX = int(os.getenv("IRIS_REPORT_NOTE_MAX", "400000"))
REPORT_ROWS_PER_FINDING = int(os.getenv("IRIS_REPORT_ROWS_PER_FINDING", "60"))
SUMMARY_MAX = int(os.getenv("IRIS_SUMMARY_MAX", "400000"))
EVIDENCE_SECTION_MAX = int(os.getenv("IRIS_REPORT_EVIDENCE_MAX", "200000"))
EVIDENCE_HEADING = "## 11. Evidence & Findings"
NOTE_MAX_GROUPS = int(os.getenv("IRIS_NOTE_MAX_GROUPS", "12"))
_GROUP_SEP = " · "
NOTE_TITLE_MAX = 150
GROUP_LABEL_ROOM = 48


def _group_title(base: str, label: str, part: int, of: int) -> str:
    """A group note's title: `base · label (part k/N)`, within `NOTE_TITLE_MAX`.

    The part marker is reserved first (two parts under one title would upsert into one note); a
    label too long for what is left is left out whole with a digest, so two long labels keep two
    titles. The full label is in the index note."""
    marker = f" (part {part}/{of})" if of > 1 else ""
    return fit_title(base + _GROUP_SEP, label, marker, where="the index note")


def _step_group(step: dict) -> str:
    """The LOG GROUP one evidence step belongs to.

    Not an arbitrary byte boundary: the rows carry their own grouping and the profile already
    computed it. A step whose rows all share one `rule_id` IS that detection's evidence; a step whose
    rows span several is mixed and says so. Falling back to the tool kind keeps a step with no
    profile — an `entity_context` or a `check_url` — in a group of its own rather than in nothing.
    """
    res = step.get("result", step.get("data"))
    prof = res.get("profile") if isinstance(res, dict) else None
    if isinstance(prof, dict):
        const = (prof.get("constant") or {}).get("rule_id")
        if const:
            return str(const)
        for v in prof.get("varying") or []:
            if v.get("field") == "rule_id":
                tops = v.get("top") or []
                if len(tops) == 1:
                    return str(tops[0].get("value"))
                if tops:
                    return f"mixed rules ({len(tops)}+)"
    return str(step.get("kind") or "tool")


GROUP_RESERVE = int(os.getenv("IRIS_GROUP_RESERVE", "700"))


_DETAILS_AT_LINE = re.compile(r"(?m)^<details\b")


def _split_block(b: str, limit: int) -> list:
    """One rendered retrieval → parts within `limit`, split ONLY between raw-log blocks.

    Returns `[b]` unchanged when there is no boundary that keeps the evidence whole — no `<details>`
    at all, or a header-plus-table that already exceeds the budget on its own. `_pack` then declares
    it oversized exactly as before. The refusal to cut mid-row is kept; what is dropped is the
    assumption that mid-row is the only place a retrieval can be divided.
    """
    if len(b) <= limit:
        return [b]
    marks = [m.start() for m in _DETAILS_AT_LINE.finditer(b)]
    if not marks or marks[0] > limit:
        return [b]
    segs = [b[:marks[0]]] + [b[s:e] for s, e in zip(marks, marks[1:] + [len(b)])]
    cont = segs[0].split("\n", 1)[0] + "\n\n_…raw logs continued from the part above._\n\n"
    parts, cur = [], segs[0]
    for seg in segs[1:]:
        if cur and len(cur) + len(seg) > limit:
            parts.append(cur)
            cur = cont
        cur += seg
    parts.append(cur)
    return parts


def _pack(blocks: list, header: str, limit: int) -> list:
    """One group's blocks → one or more note bodies, each within `limit`.

    A block is never cut: half a rendered row is not evidence of anything. A block over the budget
    is divided at its raw-log boundaries, then between its markdown blocks (`markdown_parts`); one
    that still has no boundary is kept whole and DECLARED oversized.
    """
    blocks = [part for b in blocks for part in _split_block(b, limit - len(header))]
    bodies, cur, used = [], [], len(header)
    for b in blocks:
        if cur and used + len(b) + 2 > limit:
            bodies.append(header + "\n\n".join(cur))
            cur, used = [], len(header)
        if len(b) + len(header) > limit:
            b = (f"_**Oversized group.** This single retrieval renders to {len(b):,} characters, more "
                 f"than the {limit:,}-character budget for one note, so it is split between its "
                 f"blocks into further parts, and a block larger than the budget is stored whole. "
                 f"Nothing in it is cut._\n\n" + b)
        cur.append(b)
        used += len(b) + 2
    if cur:
        bodies.append(header + "\n\n".join(cur))
    return [p for b in bodies for p in markdown_parts(b, limit)]


def add_note_groups(case_id: int, base_title: str, groups: dict, header: str,
                    index_intro: str = "") -> dict:
    """Write one bounded note per LOG GROUP, plus an index note at `base_title`.

    The index keeps the base title meaningful — an analyst who opens the note they have always opened
    finds a map rather than nothing — and it is also the only place that can state what was written,
    what was folded and what FAILED. Every group note shares the base title as a prefix, so anything
    reading these notes reads them by prefix and a new group cannot be invisible to it.

    Returns {"written": [titles], "failed": [titles], "groups": n, "chars": n, "folded": n}.
    """
    ordered = sorted(groups.items(), key=lambda kv: -sum(len(b) for b in kv[1]))
    folded: list = []
    if len(ordered) > NOTE_MAX_GROUPS:
        keep, tail = ordered[:NOTE_MAX_GROUPS - 1], ordered[NOTE_MAX_GROUPS - 1:]
        folded = [lbl for lbl, _ in tail]
        ordered = keep + [(f"{len(tail)} smaller group(s)",
                           [b for _, bs in tail for b in bs])]
    written, failed, rows, total = [], [], [], 0
    for label, blocks in ordered:
        bodies = _pack(blocks, header, NOTE_MAX - GROUP_RESERVE)
        for k, body in enumerate(bodies, 1):
            title = _group_title(base_title, label, k, len(bodies))
            body += (f"\n\n---\n\n_Log group **{label}** — one of {len(ordered)} on this case. "
                     f"The index is the note **{base_title}**._")
            total += len(body)
            if add_note(case_id, title, body):
                written.append(title)
                rows.append((label, len(blocks), len(body), title, k, len(bodies)))
            else:
                failed.append(title)
    idx = [f"# {base_title}", ""]
    if index_intro:
        idx += [index_intro, ""]
    idx += [f"The retrieved log rows are split into **{len(ordered)} group(s)** across "
            f"**{len(written)} note(s)**, each bounded at {NOTE_MAX:,} characters so it can be read, "
            f"moved and archived on its own. One note held every retrieval before this, unbounded — "
            f"measured at 90 KB on a long investigation, written as a single request whose failure "
            f"was invisible.", "",
            "| Log group | Steps | Size | Note |", "| --- | --- | --- | --- |"]
    for label, nblocks, nchars, title, k, of in rows:
        idx.append(f"| `{cell(label)}` | {nblocks} | {nchars:,} chars | {cell(title)} |")
    if folded:
        idx += ["", f"_{len(folded)} smallest group(s) were folded into one note to keep the count "
                    f"readable: " + ", ".join(f"`{inline(f)}`" for f in folded) + "._"]
    if failed:
        idx += ["", f"**⚠ {len(failed)} group note(s) FAILED to write** — the evidence in them is "
                    f"NOT on this case. Re-run is safe (notes upsert by title): "
                    + ", ".join(f"`{inline(t)}`" for t in failed) + "."]
    add_note(case_id, base_title, "\n".join(idx))
    stale = _supersede_stale_groups(case_id, base_title, set(written))
    if stale:
        log.info("[evidence] %d stale group note(s) superseded under %r", stale, base_title)
    return {"written": written, "failed": failed, "groups": len(ordered),
            "chars": total, "folded": len(folded), "stale": stale}


def _supersede_stale_groups(case_id: int, base_title: str, current: set) -> int:
    """Blank out group notes from an EARLIER run that this run did not rewrite.

    A re-driven case produces different log groups — a different query, a wider window, one fewer
    detection — and `add_note` upserts by title, so a group that no longer exists keeps its old body
    forever. That is not merely untidy: everything downstream reads these notes BY PREFIX, so the
    stale rows are concatenated into the evidence a conclusion is checked against, and a claim can
    read as grounded against rows from a run that no longer describes the case.

    Superseded, not deleted. Deleting is destructive and irreversible over an API, and an analyst who
    saw a note yesterday must be able to see what happened to it — the platform's rule everywhere
    else is that nothing vanishes silently.
    """
    try:
        got = list_case_notes(case_id) or {}
    except Exception as e:                                        # noqa: BLE001
        log.info("[evidence] stale-group sweep skipped (%r)", e)
        return 0
    if got.get("error"):
        log.info("[evidence] stale-group sweep could not list notes: %s", got["error"])
        return 0
    prefix = base_title + _GROUP_SEP
    n = 0
    for row in got.get("notes") or []:
        t = str(row.get("title") or "")
        if (not t.startswith(prefix) or t == base_title or t in current
                or re.sub(_PART_TITLE_RE, "", t) in current or t.endswith(" — superseded")):
            continue
        if add_note(case_id, t, f"_**Superseded.** This log group was written by an earlier run of "
                                f"this investigation and the current run did not produce it — a "
                                f"different query, window or detection set. Its rows are no longer "
                                f"evidence for this case. The current groups are listed in the note "
                                f"**{base_title}**._"):
            n += 1
    return n


def record_tool_evidence(case_id: int, agent: str, steps: list,
                         note_title: str | None = None, question: str = "") -> None:
    """Persist an agent's tool query→result evidence to the case so an analyst can
    CROSS-REFERENCE the AI's conclusions against the data it actually retrieved. When note_title is
    set, all steps are collected into one evidence note where each result is rendered as a readable
    table (query + hits table + per-row raw log), NOT an inline JSON dump. Not the Timeline: a query
    is the agent's activity, not the incident's. steps: [{"kind","query","result"|"data"}].
    Best-effort — a reporting miss must never fail the investigation."""
    if not case_id or not steps:
        return
    blocks: list = []
    grouped: dict = {}
    for i, s in enumerate(steps, 1):
        if not isinstance(s, dict):
            continue
        kind  = str(s.get("kind") or "tool")
        query = str(s.get("query") or "").strip()
        res   = s.get("result", s.get("data"))
        blocks.append(f"### {i}. `{kind}` — {inline(query or '(query)', 200, 'the query below')}"
                      f"\n\n{_fmt_result(res)}")
        if query and len(inline(query)) > 200:
            blocks[-1] += (f"\n\n<details><summary>the query below</summary>\n\n```\n"
                           f"{query}\n```\n</details>")
        grouped.setdefault(_step_group(s), []).append(blocks[-1])
    if note_title and blocks:
        try:
            got = add_note_groups(
                case_id, note_title, grouped,
                header=(f"# {agent} — tool evidence (for cross-reference)\n\n"
                        "_Raw query→result pairs the agent retrieved during this investigation — "
                        "compare against the findings / synthesis notes._\n\n"),
                index_intro=((f"**Question:** {question}\n\n" if question else "")
                             + f"Every query **{agent}** ran on this case and what came back, so a "
                               f"conclusion can be checked against the rows it was drawn from."))
            log.info("[evidence] case %s %s: %d group(s), %d note(s), %d char(s)%s", case_id,
                     agent, got["groups"], len(got["written"]), got["chars"],
                     f", {len(got['failed'])} FAILED" if got["failed"] else "")
        except Exception as e:
            log.warning("[evidence] case %s: %s grouped note write FAILED (%r) — the report will "
                        "cite rows that are on no surface of this case", case_id, agent, e)


def update_summary(case_id: int, markdown: str) -> bool:
    """The one POST of `case_description`. It REPLACES the whole field, so only `_summary_write` calls
    it: that is where the bytes outside the writer's own part are carried over unchanged."""
    return _post(f"/case/summary/update?cid={case_id}",
                 {"case_description": markdown, "cid": case_id}) is not None


_SEV_NAMES = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical", 6: "Fatal"}


def _sev_name(alert: dict) -> str:
    s = alert.get("severity")
    if isinstance(s, str) and s:
        return s.title()
    return _SEV_NAMES.get(alert.get("severity_id"), "—")


def _attack_md(report: dict, alert: dict | None = None) -> str:
    """ATT&CK for this case, from BOTH sources, each labelled with where it came from.

    This read only `report["mitre"]`, which only the LLM fills. The DETECTION carries its own
    mapping — a CEP rule ships `mitre_techniques`, a hunt ships the hunt file's, and the bridge
    unions a campaign's members onto the umbrella. So case #89 carried `mitre_techniques: ["T1059"]`
    on the alert and printed "_No ATT&CK mapping produced._" in both the Summary and the
    customer-facing report, while the Attack Chain table two sections above showed ticks.

    Provenance is kept rather than merged into one row: "the rule that fired is mapped to T1059" and
    "the investigation concluded T1059" are different claims, and only one of them is evidence.
    `observed_techniques` is a third, deterministic source: a fixed pattern matched the alert or a
    row VERA or TORA retrieved (`attack_chains.observed_techniques`), quoted with the text it matched."""
    m = report.get("mitre") or {}
    r_tac, r_tech = list(m.get("tactics") or []), list(m.get("techniques") or [])
    a_tac = playbooks.alert_tactics(alert) if isinstance(alert, dict) else []
    a_tech = playbooks.alert_techniques(alert) if isinstance(alert, dict) else []
    for _m in (alert.get("campaign_member_alerts") or []) if isinstance(alert, dict) else []:
        if isinstance(_m, dict):
            a_tech += [t for t in playbooks.alert_techniques(_m) if t not in a_tech]
            a_tac += [t for t in playbooks.alert_tactics(_m) if t not in a_tac]
    obs = [o for o in (report.get("observed_techniques") or []) if isinstance(o, dict)]
    if not (r_tac or r_tech or a_tac or a_tech or obs):
        return "_No ATT&CK mapping produced — neither the detection nor the investigation declared one._"
    rows = ["| Source | Tactics | Techniques |", "|---|---|---|"]
    if a_tac or a_tech:
        rows.append(f"| Detection — declared by the rule that fired "
                    f"| {', '.join(f'`{t}`' for t in a_tac) or '—'} "
                    f"| {', '.join(f'`{t}`' for t in a_tech) or '—'} |")
    if r_tac or r_tech:
        rows.append(f"| Investigation — concluded by the agents "
                    f"| {', '.join(f'`{t}`' for t in r_tac) or '—'} "
                    f"| {', '.join(f'`{t}`' for t in r_tech) or '—'} |")
    if obs:
        rows.append("| Observed — a fixed pattern matched the alert or a row an agent retrieved | — | "
                    + ", ".join(f"`{cell(o.get('technique'))}` ({cell(o.get('what'))}: "
                                f"`{cell(o.get('line'), where=_MATCHED_IN).replace('`', chr(39))}`)"
                                for o in obs)
                    + " |")
    return "\n".join(rows)


_MATCHED_IN = "the alert, or the agent evidence row the pattern matched"


def _kill_chain_md(report: dict, alert: dict | None = None, path: dict | None = None) -> str:
    """How far the attack got, and what says so.

    This drew only on `report["mitre"]["tactics"]`, which only the LLM fills, so a campaign rendered
    seven rows of `—` while the Attack Chain matrix two sections above showed ticks. A campaign is
    precisely the case with several stages to report: correlation folds N detections into one
    umbrella, each declaring its own tactic, and the umbrella declares none of them.

    Every reached phase names the detection and the case that reached it, because "Exploitation ✅"
    with nothing behind it cannot be checked or challenged. A phase left blank means NOT DETECTED,
    which is not the same as "did not happen" — said in the table rather than assumed, since the
    gap is what an analyst goes hunting for. A stage the investigation concludes is reached when a
    recorded line shows it (`attack_chains.chain_of_reason`); one it only claims is shown as claimed and
    is not counted as reached. `path` is the matrix's own reading (`case_path.read`): a step it ties to the
    case is reached too."""
    cov = attack_chains.stage_coverage(alert or {})
    chain = attack_chains.chain_of_reason(alert or {}, report)
    path, by_phase, codes = path or {}, {}, set()

    def reach(tactic, evidence: list, *, add: bool = False) -> None:
        ph, code = attack_chains.phase_of(tactic), attack_chains.tactic_code(tactic)
        if ph and (add or ph not in by_phase):
            e = by_phase.setdefault(ph, {"tactics": [], "evidence": []})
            e["tactics"].append(attack_chains.TACTIC_NAMES[code])
            e["evidence"] += [x for x in evidence if x not in e["evidence"]]
        codes.update([code] if ph else [])

    for tac, rows in cov.items():
        reach(tac, [(f"{r['label']} " if r.get("label") else "") + f"`{cell(r['detection'])}`" for r in rows], add=True)
    for t in [*(playbooks.alert_tactics(alert) if isinstance(alert, dict) else []), *path.get("own", ()), *path.get("members", ())]:
        reach(t, ["_declared by the detection_"])
    for st in path.get("seen") or []:
        if st["tie"]:
            reach(st["stage"], [f"`{cell(st['check'])}` on {st['kind']} `{cell(st['entity'])}`, after the alert"], add=True)
    for st in chain["stages"]:
        if st["observed"]:
            reach(st["tactic"], [f"a recorded line shows `{cell(o.get('technique'))}` {cell(o.get('what'))}" for o in st["observed"]])
    claimed = {}
    for c in chain["claimed"]:
        ph = attack_chains.phase_of(c["tactic"])
        if ph and ph not in by_phase:
            claimed.setdefault(ph, []).append(str(c["name"]))
    lines = ["| # | Kill-Chain Phase | Reached | ATT&CK tactic | What says so |", "|---|---|---|---|---|"]
    for i, ph in enumerate(attack_chains.KILL_CHAIN, 1):
        e = by_phase.get(ph)
        if not e and ph in claimed:
            lines.append(f"| {i} | {ph} | ⚠ claimed | {' · '.join(dict.fromkeys(claimed[ph]))} "
                         f"| _the investigation claims it; no collected line shows it — not counted_ |")
            continue
        lines.append(f"| {i} | {ph} | {'✅ yes' if e else '—'} "
                     f"| {' · '.join(dict.fromkeys(e['tactics'])) if e else ''} "
                     f"| {' · '.join(e['evidence']) if e else ''} |")
    if not by_phase:
        return ("\n".join(lines) + "\n\n_No detection on this case declares a tactic, so how far "
                "the attack got is UNESTABLISHED — not zero._")
    last = attack_tactics.furthest(codes)
    head = (f"**Reached {len(by_phase)} of {len(attack_chains.KILL_CHAIN)} phase(s)** — furthest observed: "
            f"**{attack_chains.TACTIC_NAMES[last]}** ({attack_chains.phase_of(last)}).")
    tail = ("_A blank row means NOT DETECTED, not that it did not happen: a chain cannot reach a "
            "later phase without the earlier ones, so a gap below a tick is a visibility gap and "
            "the thing to hunt for._")
    return head + "\n\n" + "\n".join(lines) + "\n\n" + tail


CHAIN_LINES_SHOWN = int(os.getenv("IRIS_CHAIN_LINES_SHOWN", "3"))


def _cited_line_md(e: dict) -> str:
    """One collected log line as the chain of reason cites it: its time, what it records and who, each
    value whole."""
    when = entity_scope.seen_at(e)
    what = [str(e[k]) for k in ("rule_id", "rule_description", "cmd_line", "url_path", "url_query",
                                "process_name", "file_path") if e.get(k) not in (None, "", [])]
    parts = ([f"`{when}`"] if when != "—" else []) + [f"`{inline(w).replace('`', chr(39))}`"
                                                          for w in dict.fromkeys(what)]
    who = _entity_evidence(e)
    if not what:
        who, parts = "—", [f"{k}=`{inline(v).replace('`', chr(39))}`" for k, v in e.items() if v not in (None, "", [], {})
                           and k not in ("raw", "event_ids", "found_at", "hunt_mode")]
    return " · ".join(parts + ([who] if who != "—" else [])) or "_a record with no field this reads_"


def chain_of_reason_md(alert: dict, report: dict, checks: dict | None = None) -> str:
    """The chain of reason the verdict rests on: per stage of the attack the case's records show, the
    collected lines that cite it and what they mean (`attack_chains.chain_of_reason`); the stages the
    report claims that no line shows; and the matched chain's stages not seen, or UNKNOWN (`case_path.unseen`)."""
    ch = attack_chains.chain_of_reason(alert or {}, report or {})
    out = []
    for i, s in enumerate(ch["stages"], 1):
        head = f"{i}. **{s['name']} ({s['tactic']})**"
        if not s["cited"]:
            out.append(f"{head} — declared by {', '.join(f'`{d}`' for d in s['detections']) or 'a detection'}; "
                       f"**no collected log line on the case cites it**, so it is asserted, not shown.")
            continue
        cites = [_cited_line_md(e) for e in s["events"][:CHAIN_LINES_SHOWN]]
        more = len(s["events"]) - len(cites)
        cites += [f"`{cell(o.get('line')).replace('`', chr(39))}`" for o in s["observed"]]
        n = len(s["events"])
        means = ([f"{', '.join(f'`{d}`' for d in s['detections'])} declare(s) this stage, cited by "
                  f"{'its event' if n == 1 else f'{n} events of its entities on the case, the one it fired on first'}"]
                 if n else [])
        means += [f"the line shows {o.get('technique')} {o.get('what')}, which serves {s['name']}"
                  for o in s["observed"]]
        out.append(f"{head} — cited by: " + "; ".join(cites)
                   + (f" (+{more} more event(s) of this stage on the case's `{CONTRIBUTING_EVENTS_FILE}-…` "
                      f"evidence files)" if more > 0 else "")
                   + " → " + "; ".join(means) + ".")
    if not out:
        out.append("_No detection on this case declares a stage and no recorded line shows a technique, so "
                   "the chain of attack is UNESTABLISHED — not empty._")
    if ch["claimed"]:
        out.append("**Claimed by the investigation, no collected line shows it — not a stage of the chain:** "
                   + ", ".join(f"{c['name']} ({c['tactic']})" for c in ch["claimed"]) + ".")
    clear, unknown = case_path.unseen(ch["not_seen"], checks)
    if clear:
        out.append(f"**Not seen** (chain _{ch['chain']}_): "
                   + "; ".join(f"{n['name']} ({n['tactic']}) — {n['when']}" for n in clear) + ".")
    if unknown:
        out.append(case_path.unknown_md(unknown, checks))
    if ch["stages"] and not ch["not_seen"]:
        out.append("No known chain matched these stages, so none names a further stage to expect.")
    return "\n".join(out)


def _verdict_section_md(alert: dict, report: dict, checks: dict | None = None) -> str:
    """The Final Report's verdict section: the verdict and what decided it, the matrix, and the chain of
    reason it rests on."""
    return ("### Verdict and chain of reason\n"
            f"**Verdict:** {hypotheses.verdict_said(report)}.\n\n"
            + hypotheses.matrix_md(report, "####")
            + "#### Chain of reason — stage → cited evidence → inference\n" + chain_of_reason_md(alert, report, checks))


def _tasks_md(tasks: list) -> str:
    if not tasks:
        return "_No tasks recorded yet._"
    order = {"done": 0, "in progress": 1, "to do": 2}
    badge = {"done": "✅ Done", "in progress": "🟡 In progress", "to do": "⬜ To do"}
    lines = ["| Task | Status |", "|---|---|"]
    for t in sorted(tasks, key=lambda x: order.get(str(x.get("task_status", "")).lower(), 3)):
        st = str(t.get("task_status") or "—")
        lines.append(f"| {cell(t.get('task_title') or 'task')} | {badge.get(st.lower(), st)} |")
    return "\n".join(lines)


def _chain_section(alert: dict, level: str = "##") -> str:
    """The attack-chain matrix — only for a campaign, which is the only case that holds more than
    one detection. Returns "" for a single-detection case rather than an empty heading.
    `level` lets a caller nest it under a parent section (the Summary files it under §2)."""
    mem = alert.get("campaign_member_alerts")
    if not isinstance(mem, list) or len(mem) < 2:
        return ""
    return (f"{level} Attack Chain\n"
            + attack_chains.matrix_md(mem, shared=str(alert.get("entity_value") or "")) + "\n\n")


_LINK_FIELDS = entity_scope.LINK_FIELDS
member_label = entity_scope.member_label


PRECEDENT_ROWS = int(os.getenv("IRIS_PRECEDENT_ROWS", "4"))
_PRECEDENT_COLUMNS = ("Matches", "Differs", "Attested by", "Source", "Stops holding", "This case still lacks")
PRECEDENT_NOT_READ = "**Not read, which is not \"nothing known\":**"


def _knowledge_same(item: dict) -> str:
    sim = item.get("similarity") or {}
    bits = [f"semantic {sim['semantic']:.2f}"] if isinstance(sim.get("semantic"), (int, float)) else []
    for s in sim.get("same") or []:
        v = s.get("value")
        bits.append(f"{s.get('field')} `{', '.join(map(str, v)) if isinstance(v, list) else v}`")
    for e in sim.get("exact") or []:
        if e.get("via") == "value_sightings":
            bits.append(f"{e.get('value_type')} `{e.get('value')}` seen on {e.get('field')} `{e.get('entity_id')}`, "
                        f"{e.get('days')} day(s), {e.get('first_seen')} → {e.get('last_seen')}")
        elif e.get("via") == "known_env":
            bits.append("declared known environment: scope and match")
    return "; ".join(bits)


def _knowledge_differs(item: dict) -> str:
    out = []
    for d in item.get("differs") or []:
        if "only_here" in d:
            out.append(f"{d.get('field')}: here only `{', '.join(d['only_here']) or '—'}`, there only "
                       f"`{', '.join(d['only_there']) or '—'}`")
        else:
            out.append(f"{d.get('field')}: here `{d.get('here')}`, there `{d.get('there')}`")
    return "; ".join(out)


def _knowledge_attested(item: dict) -> str:
    trust, content = item.get("trust") or {}, item.get("content") or {}
    who = (f"`{trust['reviewer']}`" + ("" if trust.get("reviewer_verified") else " (name not verified)")
           if trust.get("reviewer") else "no named reviewer")
    bits = [f"**{item.get('attestation')}** by {who}"]
    if content.get("analyst_verdict"):
        bits.append(f"verdict `{content['analyst_verdict']}`")
    if content.get("result"):
        bits.append(f"its checks on this case's rows: **{content['result']}**")
    if str(content.get("analyst_notes") or "").strip():
        bits.append(f"the analyst wrote: {content['analyst_notes']}")
    if isinstance(trust.get("age_days"), int):
        bits.append(f"{trust['age_days']} day(s) ago")
    return "; ".join(bits)


def _knowledge_source(item: dict) -> str:
    """Where to read it: the incident's container, never a case folded into it (the reference runs child → container)."""
    group = item.get("independence_group") or {}
    if group.get("container_case_id"):
        return f"incident #{group['container_case_id']} (`{item.get('ref')}`)"
    refs = [r for r in item.get("source") or [] if isinstance(r, dict)]
    where = "; ".join(f"{r.get('configmap')}/{r.get('key')} `{r.get('entry')}`" if r.get("type") == "file"
                      else str(r.get("type")) for r in refs)
    return f"{where} (`{item.get('ref')}`)" if where else f"`{item.get('ref')}`"


def _knowledge_stops(item: dict) -> str:
    held = item.get("holds_while") or {}
    return " · ".join(str(x) for x in (f"until {held['valid_until']}" if held.get("valid_until") else "",
                                       held.get("review_condition")) if x)


def precedent_note_md(contract: dict | None) -> str:
    """What the knowledge store holds that bears on this case, for the analyst, as a table: what matches, what differs,
    who attested it, the source, when it stops holding and what this case still lacks to test it. The same answer the
    agents read (`knowledge_block.ask`), so the note and the prompts cannot disagree.

    Knowledge is not evidence. Nothing here is a finding on this case, and a repeat is not by itself benign. Written on
    the case as a note: the Summary and the case's fields are the analyst's.

    "" when the store was asked and holds nothing, since a heading claiming memory over nothing is worse than none; a
    store that could not be asked IS said, or it would read as a case with no history."""
    c = contract if isinstance(contract, dict) else {}
    items = [i for i in c.get("items") or [] if isinstance(i, dict) and i.get("kind") != "lesson"]
    lessons = sum(1 for i in c.get("items") or [] if isinstance(i, dict) and i.get("kind") == "lesson")
    not_read = {k: s.get("why") for k, s in (c.get("sources") or {}).items()
                if isinstance(s, dict) and s.get("state") == "unavailable"}
    if not items and not not_read:
        return ""
    items.sort(key=lambda i: not (i.get("similarity") or {}).get("same_entity"))
    shown, more = capped(items, PRECEDENT_ROWS)
    lines = ["# Seen before — prior handling", "",
             f"The knowledge store holds **{len(items)}** item(s) that may bear on this case, from "
             f"**{int(c.get('independent_sources') or 0)}** independent source(s): cases folded from one incident are one "
             f"source.", ""]
    if shown:
        lines += ["| " + " | ".join(_PRECEDENT_COLUMNS) + " |", "|" + "---|" * len(_PRECEDENT_COLUMNS)]
        for i in shown:
            where = str(i.get("ref") or "the knowledge store")
            lines.append("| " + " | ".join(cell(x, where=where) for x in (
                _knowledge_same(i), _knowledge_differs(i), _knowledge_attested(i), _knowledge_source(i), _knowledge_stops(i),
                "; ".join(map(str, i.get("lacks") or [])))) + " |")
        lines.append("")
    if more:
        lines += [f"_{more} further item(s) not shown: the agents' `knowledge` ledger step of this case names them._", ""]
    if lessons:
        lines += [f"_{lessons} query lesson(s) also held: they describe the stores, not this case._", ""]
    if c.get("dropped"):
        lines += ["_Dropped, not shown: " + ", ".join(f"{k} {v}" for k, v in sorted(c["dropped"].items())) + "._", ""]
    if not_read:
        lines += [f"{PRECEDENT_NOT_READ} " + "; ".join(f"{k}: {v}" for k, v in sorted(not_read.items())), ""]
    lines += ["**How to use this.** An item says where to look, never what to conclude: it is not evidence on this case, and "
              "only this case's own log lines support or refute a reading. _Attested by_ says whether a person judged it or "
              "an agent only saw it; an observation is NOT a verdict.", "",
              "_A repeat is not by itself benign. The same exploit landing again is the normal shape of an unpatched service, "
              "and the prior case being closed is not evidence that it was fixed._"]
    return "\n".join(lines) + "\n"


def _member_raw_line(m: dict) -> str:
    """The one line of source evidence behind a member detection, for a table cell.

    Not a JSON dump. `_json_ref` returns "" on the Summary tab deliberately — DFIR-IRIS's own guidance
    is that the case description is a markdown brief and large artifacts belong in a note — and an
    inline raw-JSON block there overflows the code box horizontally and reads as a truncated log,
    which is the symptom that guidance exists to prevent. A raw LOG LINE is a line: it fits a cell,
    and it is the thing an analyst actually reads to judge whether two detections are one attacker.

    Order follows how producers carry the original event: the vendor's own message first, then the
    command line, then the rule description as the last resort."""
    raw = m.get("_raw") or m.get("raw")
    if isinstance(raw, dict):
        for k in ("message", "full_log", "msg", "raw_message", "original", "data"):
            v = raw.get(k)
            if isinstance(v, str) and v.strip():
                return v
        return json.dumps(raw, default=str, ensure_ascii=False)
    if isinstance(raw, str) and raw.strip():
        return raw
    for k in ("message", "full_log", "cmd_line", "command", "process_cmd_line", "rule_description"):
        v = m.get(k)
        if isinstance(v, str) and v.strip():
            return v
    return ""


def _fold_audit_md(alert: dict, mem: list, shared: str) -> str:
    """The line that lets a reader JUDGE the fold rather than trust it.

    A campaign is an assertion — these detections are one attacker — and the platform is wrong about
    it sometimes; the user's standing requirement is that two different attackers hitting one host at
    the same time must stay two incidents. So the audit has to expose what the correlation actually
    rested on, per member, including the member that rests on nothing.

    Three measurements, each answering a question an analyst would otherwise have to reconstruct:
    how many members carry the pivot value at all (a member that does not was pulled in through the
    entity graph, which is the weaker link); whether any member shares NO indicator with any other
    member (the fold most likely to be wrong, and invisible in a linkage table that only lists what
    IS shared); and the span, because two detections a month apart on one host are usually two
    incidents even when they share an address."""
    if not mem:
        return ""
    bits = []
    with_pivot = sum(1 for m in mem if shared and any(
        str(m.get(f)) == shared for f, _l in entity_scope.LINK_FIELDS))
    if shared:
        bits.append(f"**{with_pivot} of {len(mem)}** carry the pivot `{shared}` directly"
                    + (f"; the other {len(mem) - with_pivot} joined through the entity graph"
                       if with_pivot < len(mem) else ""))
    vals = [{str(m[f]) for f, _l in entity_scope.LINK_FIELDS if m.get(f) not in (None, "", "—")}
            for m in mem]
    lonely = [mem[i] for i, v in enumerate(vals)
              if not any(v & other for j, other in enumerate(vals) if j != i)]
    if lonely:
        named, more = capped(lonely, 4)
        bits.append("⚠ **" + ", ".join(inline(member_label(x, shared)) for x in named)
                    + (f" and {more} more" if more else "")
                    + ("** share no indicator with any other member — check these folds first"
                       if len(lonely) > 1 else
                       "** shares no indicator with any other member — check this fold first"))
    times = sorted(t for t in map(entity_scope.seen_at, mem) if t != "—")
    if len(times) >= 2:
        bits.append(f"span `{times[0]}` → `{times[-1]}`")
    actor_vals: dict = {}
    for m in mem:
        for key in incident_keys.actor_set(m):
            actor_vals.setdefault(key, set()).add(id(m))
    linking = {k: v for k, v in actor_vals.items() if len(v) >= 2}
    if linking:
        top, more = capped(sorted(linking.items(), key=lambda kv: -len(kv[1])), 2)
        bits.append("linked by ACTOR (" + ", ".join(f"`{k}` in {len(v)}" for k, v in top)
                    + (f", {more} more" if more else "") + ")")
    elif len(mem) > 1:
        bits.append("⚠ **no actor entity is shared** — these members are linked only by the route "
                    "(a host, a destination), which is also what two different intruders down one "
                    "path look like; confirm one actor before treating this as one incident")
    return ("\n_**Fold audit** — " + " · ".join(bits) + "._\n") if bits else ""


MEMBERS_FILE = "campaign-members"
_ROLE_WORDS = {"founding": "founding", "merged": "merged later", "absorbed": "absorbed",
               "unfolded": "unfolded — reopened by an analyst, no longer part of this incident",
               "split": "split out — its own incident now, linked to this one"}


def members_note_md(umbrella: dict, rows: list, room: int = NOTE_MAX, file_name: str = "") -> tuple:
    """`(note, overflow)`: the "Campaign — members" note — every detection folded into this campaign,
    from the store's member rows (`case_members`): its case, what it fired on, when, why it was folded,
    its severity and the raw log line behind it. `overflow` is the rows the note has no room for, in
    order, for the evidence file `file_name` the note points to; [] when every row fits.

    THIS is the one campaign surface that names member case numbers, and it is deliberate: an analyst
    auditing a fold has to be able to reopen the child that was folded wrongly. The Final Incident
    Report stays self-contained. Rendered whole from the store by the bridge's sweep and
    rewritten in place: nothing here is read back, so an analyst's remarks belong in a comment or a
    note of their own."""
    shared = str(umbrella.get("entity_value") or "")
    sev0 = int(umbrella.get("severity_id") or 0) if str(umbrella.get("severity_id") or "").isdigit() else 0
    mem = [r for r in rows or [] if isinstance(r, dict)]
    alerts = [r["alert"] if isinstance(r.get("alert"), dict) else {} for r in mem]
    head = (f"# {CAMPAIGN_MEMBERS_NOTE}\n\n"
            f"_Rendered by the platform from its record of this campaign, and rewritten as members join — "
            f"write a comment or a note of your own to remark on a member; text added here is not kept._"
            f"\n\n**{sum(r.get('role') not in ('unfolded', 'split') for r in mem)}** detection(s) folded in, oldest "
            f"first" + "".join(f", and {n} {w}" for w, n in (("unfolded", sum(r.get("role") == "unfolded" for r in mem)),
                                                            ("split out", sum(r.get("role") == "split" for r in mem)))
                                if n)
            + ". A case number is a case CLOSED as Merged into this one, the incident's container, its tasks and "
              "findings moved here; reopen it if the fold is wrong — it then leaves the incident.\n\n"
            "| Case | Joined as | Entity | Behaviour | When | Severity | Folded because | Raw log |\n"
            "|---|---|---|---|---|---|---|---|\n")
    audit = alert_repeat.floods(umbrella, alerts, lambda v: _code(inline(v))) + _fold_audit_md(umbrella, alerts, shared)
    lines, overflow = [], []
    used = len(head) + len(audit) + 600
    order = sorted(range(len(mem)), key=lambda i: entity_scope.seen_at(alerts[i]))
    for i in order:
        r, m = mem[i], alerts[i]
        raw = _member_raw_line(m)
        cid = r.get("member_case_id")
        sev = int(r.get("severity") or 0)
        line = "| {} | {} | {} | {} | {} | {} | {} | {} |".format(
            f"#{cid}" if cid else "_absorbed, no case_", _ROLE_WORDS.get(r.get("role"), cell(r.get("role"))),
            cell(member_label(m, shared)),
            cell(m.get("rule_description") or m.get("alert_type") or m.get("rule_id") or r.get("rule_id")),
            entity_scope.seen_at(m),
            _sev_name(m) + (" ⚠ above the campaign's severity at open" if sev > sev0 > 0 else ""),
            cell(r.get("fold_basis") or umbrella.get("campaign_reason")),
            cell(raw, where="this member's Evidence Appendix note") if raw else "_not in this record_")
        if overflow or used + len(line) + 1 > room:
            overflow.append(r)
            continue
        lines.append(line)
        used += len(line) + 1
    tail = (f"\n_The other **{len(overflow)}** member(s) did not fit this note: every member row, whole, is "
            f"in the evidence file **{file_name or MEMBERS_FILE}** on this case._\n" if overflow else
            f"\n_Every member row, whole — its alert and the events it was opened on — is in the evidence file "
            f"**{file_name}** on this case._\n" if file_name else "")
    return head + "\n".join(lines) + "\n" + audit + tail, overflow


DUPLICATES_FILE = "folded-duplicates"


SCORE_ENGINE = "threat_score"


def own_engine(alert) -> str:
    a = alert if isinstance(alert, dict) else {}
    if str(a.get("alert_type") or "").strip().upper() == "THREAT_SCORE_CROSSED":
        return SCORE_ENGINE
    return a.get("detection_engine")


def corroborating(engines) -> list:
    """The named detection engines among `engines`, when more than one: separate detection logic — a rule on
    one event, a correlation over the sequence it belongs to — concluded the same activity is hostile. An
    `unknown` engine never counts: corroboration is evidence only when both engines can be named. Nor does a
    score crossing (`SCORE_ENGINE`): its score is built from the severity of the detections on its entity, so it
    is no independent engine."""
    named = sorted({str(e) for e in engines or () if e and str(e) not in ("unknown", SCORE_ENGINE)})
    return named if len(named) > 1 else []


def duplicates_note_md(case_alert: dict, rows: list, room: int = NOTE_MAX, file_name: str = "") -> tuple:
    """`(note, overflow)`: the "Folded Duplicate Detections" note — every repeat of this case's signature,
    entity and event-time window that folded into it instead of opening a case, from the store's `duplicate`
    rows in the order they folded: the detection, its entity (with who acted under it, `involved_users`: a role's
    later sessions are on no other record of the case), the engine that raised it, when, its run marker
    and why it folded. `overflow` is the rows the note has no room for, for the evidence file `file_name` it
    points to; [] when every row fits. Rewritten as duplicates fold in; nothing reads it back."""
    case = case_alert if isinstance(case_alert, dict) else {}
    dups = [r for r in rows or [] if isinstance(r, dict)]
    alerts = [r["alert"] if isinstance(r.get("alert"), dict) else {} for r in dups]
    engines = corroborating([own_engine(case)] + [a.get("detection_engine") for a in alerts])
    by_key = [r for r in dups if not str(r.get("fold_basis") or "").startswith("D4")]
    rids = sorted({str(x) for x in [case.get("rule_id") or case.get("alert_type")] + [r.get("rule_id") for r in by_key]
                   if x})
    others = len(dups) - len(by_key)
    head = (f"# {DUPLICATES_NOTE}\n\n"
            f"_Rendered by the platform from its record of this case, and rewritten as duplicates fold in — write a "
            f"comment or a note of your own to remark on one; text added here is not kept._\n\n"
            f"**{len(dups)}** duplicate detection(s) folded into this case instead of opening new ones — "
            + ("same signature · entity · event-time window.\n\n" if not others else
               f"**{len(by_key)}** on the same signature · entity · event-time window, **{others}** for the reason "
               f"their row names (*Folded because*): another detection of an event this case already holds.\n\n"))
    if engines:
        head += (f"> ⚠️ **Corroborated by {len(engines)} independent detection engines** — "
                 f"`{'`, `'.join(engines)}`. Separate detection logic reached the same conclusion about this "
                 f"activity, which raises confidence well above any single rule firing. Weigh this UP; do not "
                 f"average it away.\n\n")
    if len(rids) > 1 and by_key:
        head += (f"> ⚠️ **{len(rids)} DIFFERENT detections were folded here** — `{'`, `'.join(rids)}`. They share "
                 f"a signature because they share a base ATT&CK technique on this entity inside one event-time "
                 f"window, not because one rule fired twice. Check they are one incident before closing this case: "
                 f"whatever closes it closes all of them, on the evidence of whichever was investigated.\n\n")
    head += alert_repeat.floods(case, alerts, lambda v: _code(inline(v)))
    head += "| # | Detection | Fired on | Entity | Engine | Event time | Events | Run marker | Folded because |\n" + "|---" * 9 + "|\n"
    lines, overflow = [], []
    used = len(head) + 600
    for i, (r, a) in enumerate(zip(dups, alerts), 1):
        line = "| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
            i, cell(r.get("rule_id") or a.get("rule_id") or a.get("alert_type")), cell(" · ".join(fired_on.actions(a).values()) or "UNKNOWN"),
            cell(" · ".join(map(str, [r.get("entity"), *(a.get("involved_users") or [])]))),
            cell(a.get("detection_engine") or "unknown"),
            cell(r.get("event_time") or a.get("time") or a.get("event_time") or a.get("ts")), cell(alert_repeat.events(a)),
            cell(r.get("provenance")), cell(r.get("fold_basis")))
        if overflow or used + len(line) + 1 > room:
            overflow.append(r)
            continue
        lines.append(line)
        used += len(line) + 1
    tail = (f"\n_The other **{len(overflow)}** duplicate(s) did not fit this note: every duplicate row, whole, is "
            f"in the evidence file **{file_name or DUPLICATES_FILE}** on this case._\n" if overflow else "")
    return head + "\n".join(lines) + "\n" + tail, overflow


def _campaign_linkage_md(alert: dict, level: str = "##") -> str:
    """For a [CAMPAIGN] case only: the evidence that these member detections are ONE incident, not a
    coincidental pile. Answers, in order: (1) what basis correlated them (same shared value vs a
    pivot through the entity graph); (2) which indicators appear in MORE THAN ONE detection — the
    concrete thread that binds them, not just 'same host'; (3) the members in time order, so the
    campaign reads as it unfolded. Returns "" for a single-detection case (no empty heading).

    Members are named by their DETECTION — entity, rule, time, source — and never by the case id they
    arrived from. This case IS the incident: its board carries the absorbed tasks, its notes carry the
    absorbed evidence, and its report is the synthesis. A `#141` in this table would be the one thing
    the reader cannot act on — a pointer at a closed case, offered in place of the content that is
    already here. The forward reference is the other direction: the folded case carries a note naming
    this campaign, which is what makes ITS closure legible."""
    if not (alert.get("campaign") or str(alert.get("alert_type")) == "CAMPAIGN"):
        return ""
    mem = [m for m in (alert.get("campaign_member_alerts") or []) if isinstance(m, dict)]
    n = len(mem) or len(alert.get("campaign_members") or []) or "several"
    kind = str(alert.get("entity_kind") or "entity")
    val = alert.get("entity_value") or "—"
    reason = str(alert.get("campaign_reason") or "").strip()
    basis = reason or f"share **{kind}** `{val}`"

    out = [f"**{n} separate detections were correlated into this one incident.**  \n"
           f"**Correlation basis:** {basis}.  \n"
           f"_Each member detection's tasks and agent findings were absorbed onto this case; the "
           f"analysis below covers all {n} of them._"]

    by_val: dict = {}
    for i, m in enumerate(mem):
        cid = m.get("cid", i)
        for f, lbl in _LINK_FIELDS:
            v = m.get(f)
            if v not in (None, "", "—"):
                slot = by_val.setdefault(str(v), {"cids": set(), "roles": set()})
                slot["cids"].add(cid)
                slot["roles"].add(lbl)
    shared = sorted(((v, d) for v, d in by_val.items() if len(d["cids"]) >= 2),
                    key=lambda x: (-len(x[1]["cids"]), x[0]))
    if shared:
        out.append("\n**Indicators shared across the member detections** — a value seen in more than "
                   "one detection is the concrete link (a host that is also another detection's "
                   "source is a pivot), not coincidence:\n")
        out.append("| Shared value | Seen as | In detections |\n|---|---|---|")
        listed, more = capped(shared, 12)
        for v, d in listed:
            out.append(f"| `{cell(v)}` | {' , '.join(sorted(d['roles']))} | {len(d['cids'])} of {n} |")
        if more:
            out.append(f"| _…{more} more shared value(s)_ |  |  |")
    elif mem:
        out.append("\n_No single indicator repeats across the detections — they were linked by a "
                   "**pivot through the entity graph** (one detection's host is the next one's "
                   "source, and so on). "
                   "That cross-asset movement is how a hands-on-keyboard intruder looks, and is exactly "
                   "the shape a same-value correlation cannot see._")

    timed = [m for m in mem if entity_scope.seen_at(m) != "—"]
    if len(timed) >= 2:
        timed.sort(key=entity_scope.seen_at)
        out.append("\n**Campaign timeline** — member detections earliest → latest:\n")
        out.append("| When | Sev | Entity | Detection | Source |\n|---|---|---|---|---|")
        listed, more = capped(timed, 20)
        for m in listed:
            src = source_systems.control_label(m)
            out.append("| {} | {} | {} | {} | {} |".format(
                entity_scope.seen_at(m),
                cell(_sev_name(m)),
                cell(member_label(m, str(val or ""))),
                cell(m.get("rule_description") or m.get("alert_type") or m.get("rule_id")),
                cell(src)))
        if more:
            out.append(f"| _…{more} later member(s), in the Merged Cases table_ |  |  |  |  |")

    return (f"{level} Campaign Linkage — Why These Detections Are One Incident\n"
            + "\n".join(out) + "\n\n")


_UEBA_REASON_LABELS = {
    "new_src_subnet": "logged in from a network this entity has never used before",
    "new_src_ip": "logged in from a source address never seen for this entity",
    "new_login_hour": "logged in at an hour this entity has never worked at before",
    "daily_rate_spike": "activity volume far above this entity's own baseline",
    "new_process_on_host": "a process this host has never run before",
    "dormant_reactivation": "reactivated after a long period of no activity",
    "session_src_change": "one logon session came from a second network — the shape of a taken-over session",
    "session_host_fanout": "one logon session reached three or more hosts — the shape of lateral movement",
    "session_new_host": "a logon session reached a host this account had never touched",
    "xsession_new_system": "the person reached a system they had never used, within one working session",
    "xsession_src_change": "the person signed in to another system from a different public network within "
                           "one working session (for example VPN from one country, mail from another)",
    "xsession_priv_after_new_src": "a privileged action came shortly after a sign-in from a new source",
}


def _ueba_context_md(alert: dict) -> str:
    """Why UEBA raised this alert's severity — the deviating behaviour, not just a number. The
    promotion path carries `reasons`; without them the case says 'promoted to High' and an analyst
    cannot see what changed."""
    promo = (alert.get("aletheia") or {}).get("ueba_promoted")
    if not isinstance(promo, dict):
        return ""
    reasons = promo.get("reasons") or []
    lines = [f"**Behavioural context (UEBA):** severity raised to High — deviation "
             f"{promo.get('deviation', '?')} on `{promo.get('entity', '?')}`."]
    if (alert.get("user_key") and str(promo.get("entity")) == str(alert["user_key"])
            and str(alert.get("user_key_basis") or "").lower() == "name"):
        lines.append(f"⚠ `{alert.get('user_name') or alert['user_key']}` is tied to the person "
                     f"`{alert['user_key']}` by INFERENCE (`user_key_basis` name: a bare name given the "
                     f"tenant's domain) — this baseline may join two people; confirm the account first.")
    if reasons:
        lines.append("What deviated from this entity's own learned baseline:")
        for r in reasons:
            key = str(r).split("=", 1)[0].strip()
            plain = _UEBA_REASON_LABELS.get(key)
            lines.append(f"- `{r}`" + (f" — {plain}" if plain else ""))
        lines.append("_UEBA compares each entity to its own history, so this is deviation from how "
                     "THIS account/host normally behaves — not a global rule. Stolen valid "
                     "credentials used unlike their owner surface here and nowhere else._")
    return "\n".join(lines) + "\n\n"


def _pivot_window(alert: dict) -> tuple:
    """The window the by-hand pivot queries are bounded to — `("", "")` when the alert is undatable.

    `entity_scope.incident_window`, the same window the agents search, so the analyst's own query and
    the automated one cannot disagree about which period the incident is in.

    This used to carry its own four-field lookup, its own epoch/ISO parser, its own hour constants
    and a `now()` fallback — the fourth copy of a derivation the platform consolidated three times.
    An umbrella keeps its times on `campaign_member_alerts` and none of the four fields, so it took
    the clock arm: measured on case #265, the queries handed to the analyst were bounded to
    `2026-09-03 13:05 → 2026-09-04 19:05`, a window opening thirty-one hours after the last event of
    the incident they were written to investigate. A bound that excludes the evidence is worse than
    no bound, because the empty result reads as a clean host."""
    return entity_scope.incident_window(alert)


def _manual_investigation_md(alert: dict) -> str:
    """Detection-derived next steps + copy-paste pivot queries — INDEPENDENT of the AI agents.

    This is the section a SOC analyst / IR uses to query the lake BY HAND when the agents failed or are still running: what the alert's category tells them to establish,
    and the exact searches to pivot on this alert's own entities and time. It is built from the
    detection alone, so it is present and correct on every case regardless of the agents."""
    tenant = str(alert.get("tenant_id") or "").strip()
    rule = alert.get("rule_id") or alert.get("alert_type") or "—"
    parts = []

    parts.extend(playbook_guide.analyst_case_guide_md(alert))

    if not tenant:
        parts.append("_Tenant: **—**. The alert names none, so no by-hand query is offered: each "
                     "one is scoped to a tenant. Find it in the raw record below before pivoting._")
        return "\n\n".join(parts)

    lo, hi = _pivot_window(alert)
    if lo and hi:
        tb = f"\n  AND time BETWEEN '{lo}' AND '{hi}'"
        tail = "ORDER BY time"
        parts.append(f"_ClickHouse queries below are bounded to the alert window "
                     f"(`{lo}` → `{hi}` UTC)._")
    else:
        tb, tail = "", "ORDER BY time DESC\nLIMIT 500"
        parts.append("_This alert carries no time any producer supplied, so the queries below are "
                     "**not bounded to the incident** — they return the most recent 500 rows for the "
                     "entity. Set a range yourself from the raw record below; an unbounded query is "
                     "not a wider search, it is a search of a period nobody chose._")

    _aa = source_systems.affected_asset(alert)
    _pivot = {"hostname": _aa.get("host") or ""}
    any_ent = False
    for f, label in (("user_name", "account"), ("hostname", "host"), ("src_ip", "source IP"),
                     ("dst_ip", "destination IP"), ("process_name", "process")):
        v = _pivot.get(f, alert.get(f)) if f in _pivot else alert.get(f)
        if not v:
            continue
        _role = infrastructure.role_of(v, tenant) if f in ("src_ip", "dst_ip") else ""
        if _role:
            parts.append(f"_`{f}` = `{v}` is not offered as a pivot: {_role}, so a query on it "
                         f"returns every host that used it. On a DNS detection the indicator is the "
                         f"queried NAME._")
            continue
        any_ent = True
        parts.append(f"**{label} `{v}` — everything it did around the alert:**\n- ClickHouse:\n```sql\n"
                     f"{pivot_queries.entity_sql(tenant, f, v, tb, tail)}\n```")

    if _aa.get("sensor"):
        any_ent = True
        parts.append(
            f"**reporting appliance `{_aa['sensor']}` — what the SENSOR saw** _(this is the control "
            f"that logged the activity, not an affected host — do not contain it):_\n"
            f"- ClickHouse:\n```sql\n{pivot_queries.entity_sql(tenant, 'hostname', _aa['sensor'], tb, tail)}\n```")

    if rule != "—":
        parts.append(pivot_queries.rule_spread_md(tenant, rule, tb))

    cmd = str(alert.get("cmd_line") or "").strip()
    if cmd:
        parts.append(f"**The command line that fired this — investigate the binary and its args:** "
                     f"`{inline(cmd)}`")

    if not any_ent and rule == "—":
        return "_This alert carries no pivotable entity — read the raw record below and pivot on any value it contains._"
    return "\n\n".join(parts)


def _slim_for_ref(obj, maxlen: int = 500, where: str = CASE_RECORDS):
    """A record small enough to inline as a JSON reference, with nothing in it cut. The `raw`/`_raw`
    field — the vendor event re-embedded as one escaped multi-thousand-char line — and any string
    longer than `maxlen` are left out WHOLE: each is replaced by the omission marker, which says how
    long it was and where the full copy is (`where`). Structure-preserving."""
    if isinstance(obj, dict):
        return {k: (omitted(len(v if isinstance(v, str) else json.dumps(v, default=str)), where)
                    if k in ("raw", "_raw") and v not in (None, "")
                    else _slim_for_ref(v, maxlen, where)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_slim_for_ref(v, maxlen, where) for v in obj]
    if isinstance(obj, str):
        return whole_or_omit(obj, maxlen, where)
    return obj


def _json_ref(label: str, body: str, collapsible: bool = True, note: str = "") -> str:
    """A raw-JSON reference. DFIR-IRIS best practice (its docs: description is a markdown brief; large
    artifacts go to the Datastore/Evidence) — an inline raw-JSON dump instead overflows the code box
    horizontally and reads as a truncated log, the reported symptom. So a NOTE (collapsible=True) keeps
    a <details>/<summary> foldout of the slimmed record, but the case DESCRIPTION (Summary tab,
    collapsible=False) gets NOTHING here: the readable table above is the brief, and `_logs_md` adds one
    pointer to the full record. `note` is an optional caption inside the foldout."""
    if not collapsible:
        return ""
    tail = f"\n{note}" if note else ""
    return f"<details><summary>{label}</summary>\n\n```json\n{body}\n```{tail}\n</details>"


EVIDENCE_EVENTS_MAX = int(os.getenv("IRIS_EVIDENCE_EVENTS_MAX", "20"))
_EVENTS_FILE = f"the case's `{CONTRIBUTING_EVENTS_FILE}-…` evidence file"
_MEMBER_RAW = "this member's Evidence Appendix note"
EVIDENCE_CELL_MAX = int(os.getenv("IRIS_EVIDENCE_CELL_MAX", "300"))


def _host_of(e: dict) -> str:
    """Where an event happened, as a compact identity line — host, account, address when present."""
    bits = [f"**{k}** `{e[k]}`" for k in ("hostname", "user_name", "src_ip", "dst_ip") if e.get(k)]
    return " · ".join(bits) or "_no entity on this event_"


def _logs_md(alert: dict, collapsible: bool = True) -> str:
    """The triggering alert as raw evidence — a human 'what fired' line + the concrete
    detection record, so an analyst sees what the alert MEANS, not just 'threat_score>=70'.
    Per pillar the 'raw log' differs: a composite THREAT_SCORE → the contributor breakdown
    (which signals drove the score); a CEP alert → the matched-step sequence; a Sigma/vendor
    alert → the raw source event (`raw`/`_raw`). Ends with the full detection payload as a raw-JSON
    reference (a <details> foldout in a note; a fenced block in the case description — see
    _json_ref), so the raw record is present but the section stays scannable."""
    parts = []
    desc = alert.get("rule_description") or alert.get("rule_name")
    atype = alert.get("alert_type")
    head = desc or atype or alert.get("rule_id") or "detection"
    line = f"**What fired:** {head}"
    if atype and str(atype) not in (str(head), ""):
        line += f"  ·  type `{atype}`"
    t = entity_scope.seen_at(alert)
    if t != "—":
        line += f"  ·  `{t}`"
    parts.append(line)

    ent = " · ".join(f"**{k}** `{alert[k]}`" for k in
                     ("entity_value", "src_ip", "dst_ip", "hostname", "user_name") if alert.get(k))
    if ent:
        parts.append(ent)

    mem = alert.get("campaign_member_alerts")
    if isinstance(mem, list) and mem:
        rows = []
        listed, more = capped([m for m in mem if isinstance(m, dict)], 20)
        for m in listed:
            e = " ".join(f"{k}=`{m[k]}`" for k in
                         ("src_ip", "hostname", "user_name", "process_name") if m.get(k)) or "—"
            rows.append("| {} | `{}` | {} | {} | {} |".format(
                cell(member_label(m, str(alert.get("entity_value") or ""))),
                m.get("rule_id") or m.get("alert_type") or "—",
                cell(m.get("rule_description") or m.get("alert_type")),
                entity_scope.seen_at(m), e))
        if more:
            rows.append(f"| _…{more} more member detection(s), in the Merged Cases table_ "
                        f"|  |  |  |  |")
        if rows:
            parts.append(
                f"**Why this case exists — the member detections** ({len(mem)} detection(s)). "
                "Each row is a detection that fired on its own before correlation folded it into "
                "this incident; all of their work is on this case:\n\n"
                "| Entity | Rule | Detection | Time | Entities |\n|---|---|---|---|---|\n"
                + "\n".join(rows))
            shown, more = capped(mem, 3)
            parts.append(_json_ref("Member detections — raw JSON (reference)",
                                   _pretty_json(_slim_for_ref(shown, None, _MEMBER_RAW)), collapsible,
                                   note=f"_{more} more member(s): the Merged Cases table._"
                                   if more else ""))
    elif alert.get("campaign"):
        parts.append("_Member detections unavailable — the campaign correlated on "
                     f"`{alert.get('entity_kind')}={alert.get('entity_value')}`, but the member "
                     "cases' alerts could not be read, so the record below is the correlation "
                     "record itself and not the activity that fired._")

    contrib = alert.get("contributors")
    if isinstance(contrib, dict) and contrib:
        ranked = sorted(contrib.items(),
                        key=lambda kv: kv[1] if isinstance(kv[1], (int, float)) else 0, reverse=True)
        score = alert.get("score")
        hdr = f"**Composite score:** {score}\n\n" if score is not None else ""
        parts.append(hdr + "| Contributing signal | Weight |\n|---|---|\n"
                     + "\n".join(f"| `{k}` | {v} |" for k, v in ranked))

    steps = alert.get("steps")
    if isinstance(steps, dict) and steps:
        srows = [f"| {name} | {i.get('count', '—')} | `{entity_scope.seen_at({'time': i.get('first_time')})}` → "
                 f"`{entity_scope.seen_at({'time': i.get('last_time')})}` |"
                 for name, i in steps.items() if isinstance(i, dict)]
        if srows:
            parts.append("Matched sequence:\n\n| Step | Count | Window |\n|---|---|---|\n" + "\n".join(srows))

    evs = alert.get("contributing_events")
    if isinstance(evs, list) and evs:
        sig = alert.get("attack_signals")
        if isinstance(sig, list) and sig:
            parts.append("**Attack signals in the contributing events:** "
                         + " · ".join(f"`{s}`" for s in sig))
        seen: dict[str, int] = {}
        for e in evs:
            if isinstance(e, dict):
                r = str(e.get("rule_id") or "").strip()
                if r:
                    seen[r] = seen.get(r, 0) + 1
        if seen:
            top, more = capped(sorted(seen.items(), key=lambda kv: kv[1], reverse=True), 8)
            parts.append("**Detections on the contributing logs:** "
                         + " · ".join(f"`{r}` ×{n}" for r, n in top)
                         + (f" · …{more} more detection(s)" if more else ""))
        rows = []
        lines = []
        for e in evs[:EVIDENCE_EVENTS_MAX]:
            if not isinstance(e, dict):
                continue
            vendor = (e.get("aletheia") or {}).get("vendor") or e.get("vendor") or "—"
            what = str(e.get("cmd_line") or e.get("command") or e.get("rule_description") or "")
            rows.append("| `{}` | {} | `{}` | {} | {} |".format(
                entity_scope.seen_at(e), vendor, e.get("rule_id") or "—",
                cell(what, EVIDENCE_CELL_MAX, "the log lines below"),
                e.get("severity_id") if e.get("severity_id") is not None else "—"))
            if what:
                lines.append(
                    f"`{entity_scope.seen_at(e)}` · `{e.get('rule_id') or '—'}` · "
                    f"{_host_of(e)}\n\n```\n{what}\n```")
        if rows:
            shown = "" if len(evs) <= EVIDENCE_EVENTS_MAX else (
                f" — the {EVIDENCE_EVENTS_MAX} most recent are shown; all of them, whole, are in the "
                f"case's `{CONTRIBUTING_EVENTS_FILE}-…` evidence file")
            parts.append(
                f"**Contributing events** ({len(evs)} in the scoring window, newest first"
                f"{shown}):\n\n"
                "| Time | Vendor | Rule | Description | Sev |\n|---|---|---|---|---|\n"
                + "\n".join(rows))
        if lines:
            parts.append("**The log lines these rest on** — the evidence this case was opened on:"
                         "\n\n" + "\n\n".join(lines))
        parts.append(_json_ref("Contributing events — raw JSON (reference)",
                               _pretty_json(_slim_for_ref(evs[:EVIDENCE_EVENTS_MAX], None,
                                                          _EVENTS_FILE)), collapsible,
                               note=f"_All {len(evs)}, whole: the case's `{CONTRIBUTING_EVENTS_FILE}-…` "
                                    f"evidence file._" if len(evs) > EVIDENCE_EVENTS_MAX else ""))

    hm = alert.get("hunt_match")
    if isinstance(hm, dict) and hm:
        what = str(hm.get("cmd_line") or hm.get("command") or hm.get("rule_description")
                   or hm.get("file_path") or hm.get("process_name") or "")
        head = f"**The row this hunt matched** — the evidence this case was opened on:\n\n{_host_of(hm)}"
        if what:
            head += f"\n\n```\n{what}\n```"
        rest = [(k, v) for k, v in hm.items()
                if k not in ("cmd_line", "command", "rule_description", "hostname", "user_name",
                             "src_ip", "dst_ip", "event_ids") and v not in (None, "", [], {})]
        if rest:
            listed, more = capped(rest, 20)
            head += ("\n\n| Column | Value |\n|---|---|\n"
                     + "\n".join(f"| `{cell(k)}` | {cell(v, where='the hunt row in the Evidence Appendix note')} |"
                                  for k, v in listed)
                     + (f"\n| _…{more} more column(s), in the Evidence Appendix note_ |  |" if more else ""))
        parts.append(head)

    raw = alert.get("raw") or alert.get("_raw")
    if raw:
        parts.append(_json_ref("Raw vendor event — JSON (reference)", _pretty_json(raw), collapsible))

    slim = {k: v for k, v in alert.items()
            if k not in ("contributing_events", "campaign_member_alerts", "raw", "_raw")}
    body = json.dumps(slim, indent=2, default=str, ensure_ascii=False)
    parts.append(_json_ref("Detection record — JSON (reference)", body, collapsible))
    if not collapsible:
        parts.append("_Full raw records are in the lake (`soc.events_all`) and in this case's agent evidence notes "
                     "(grouped by detection) — kept out of "
                     "the Summary so it stays a readable brief._")
    return "\n\n".join(p for p in parts if p)



CLOSE_TAGS = ("TP_CONFIRMED", "TP_LATER", "FP_DISMISSED", "NEEDS_HUNT", "BENIGN_ENV")


_LABEL_LINE_RE = re.compile(r"^\s*(?:#{1,6}\s*)?\*{0,2}[A-Za-z][A-Za-z &/'-]{2,60}:?\*{0,2}\s*:?\s*$")


def _narrative_md(report: dict, synthesis: str) -> str:
    """The agents' findings as prose — the one place the Summary states them.

    Kira opens its synthesis with a bare label line (`**Findings & Synthesis:**`) and the Executive
    Summary took `.split("\n")[0]` of it — so that `[0]` was the LABEL. Measured on case #89: the
    case opened with a heading and no finding under it, while the findings themselves sat a page
    below under a second heading saying the same three words, printed by `_assessment_md`.

    So: strip a leading label and keep the rest whole. A label is only stripped when something
    follows it — a summary that IS one short label line keeps it rather than rendering empty."""
    text = str(report.get("summary") or synthesis or "").strip()
    if not text:
        return ""
    lines = text.split("\n")
    while lines:
        if lines[0].strip() and not any(l.strip() for l in lines[1:]):
            break
        if lines[0].strip() and not _LABEL_LINE_RE.match(lines[0]):
            break
        lines.pop(0)
    return "\n".join(lines).strip()


def _close_contract_md() -> str:
    """How to close this case so the platform learns from it.

    Not decoration: an adjudication the sweep cannot read is worth the same as none at all, and the
    sweep's own report cannot tell those apart — it sees an untagged case either way."""
    return (
        "**Closing this case — the platform learns from your verdict. Give it as a note titled "
        "`Analyst Verdict` containing ONE of these words, as a case tag, or with the case's "
        "Outcome:**\n\n"
        "| verdict | means | Outcome that gives it | what it teaches the platform |\n"
        "|---|---|---|---|\n"
        "| `TP_CONFIRMED` | real incident, confirmed by you | True positive (with or without "
        "impact) | the rule's true-positive count +1; the threat-score signals behind it weigh more |\n"
        "| `TP_LATER` | real, but it turned out to matter later than the alert claimed | none — note "
        "or tag only | the rule's true-positive count +1; the signals behind it weigh more |\n"
        "| `FP_DISMISSED` | not an incident | False positive | the rule's false-positive count +1 — a "
        "rule with a high false-positive rate can be muted; the signals behind it weigh less |\n"
        "| `NEEDS_HUNT` | inconclusive here — worth a hunt across the estate | none — note or tag "
        "only | a retro hunt is run across the estate |\n"
        "| `BENIGN_ENV` | real activity, expected in THIS environment | Legitimate | the rule's benign "
        "count +1; the signals behind it weigh less |\n\n"
        "Every verdict is also kept as a precedent that triage recalls on similar alerts. "
        "Underscores, hyphens or spaces all read the same, and anything else you write in the note "
        "is yours — only the word is read. A case tag is read first, then the `Analyst Verdict` "
        "note, then the Outcome. The platform counts a case ONCE: change your verdict later — a "
        "tag, the note or the Outcome — and the new one REPLACES the old everywhere (the counts "
        "and the weights move, the precedent is rewritten), and the case note "
        f"`{FEEDBACK_APPLIED_NOTE}` records the change. Closing with the Outcome Unknown or Not "
        "applicable and no tag or note is fine "
        "and means \"not adjudicated\" — it is not counted against you, and it teaches the platform "
        "nothing.\n\n"
        f"**What this case leaves for later cases.** Its hypotheses, how each ended and the evidence that decided it are kept as "
        f"a draft precedent, and later cases of this shape in this tenant are offered them to test, never as evidence. Add the "
        f"case tag `{knowledge.APPROVE_TAG}` to mark that record as reviewed, or `{knowledge.REJECT_TAG}` to end it for good. With neither it "
        f"stays a draft. IRIS records no author for a tag, so the review is kept without a name.\n\n"
        f"**Asking through a tag, on an open case.** `merge:#<case>` makes this case's incident and that one's one incident, in the "
        f"earlier-opened; it overrides the guards that only link and a split that kept the two apart, and says so. `redo:<playbook>.<check>`, on "
        f"the case or on that playbook's `[TORA] [checks …]` task, runs that check again. Each is acted on once, within a sweep of the "
        f"feedback collector; **{TAG_NOTE}** answers it. To ask again, remove the tag, wait for a sweep, and add it.\n")


def _assessment_md(alert: dict) -> str:
    """What to DO about the detection, for the Summary's opening. No verdict: the opening is written
    before anyone has reached one, and Kira's conclusion is a line in its own section."""
    parts = []
    acts = response_actions.action_summary(alert)
    if acts:
        parts.append("**Recommended response** _(proposed — analyst to review & run; the platform "
                     "executes none)_:\n" + "\n".join(f"{i}. {a}" for i, a in enumerate(acts, 1))
                     + "\n\n_Ready-to-run per-vendor commands: see the \"Final Incident Report\" note §13._")
    else:
        resp = playbooks.response_tasks_for(alert)
        if resp:
            parts.append("**Recommended handling:** " + " · ".join(resp))
    return "\n\n".join(parts)


def _report_has_content(report: dict) -> bool:
    """True if the automated pipeline actually produced findings — a verdict, a narrative, a
    timeline or IOCs. An empty {} (the bridge seed, or a run where every LLM lane was down) is
    NOT content, and the Summary must say so rather than imply an investigation happened."""
    if not isinstance(report, dict):
        return False
    return bool(report.get("proposed_verdict") or report.get("verdict") or report.get("summary")
                or report.get("rationale") or report.get("timeline") or report.get("iocs"))


NOT_INVESTIGATED, NO_CONCLUSION, REPORTED = "not-investigated", "no-conclusion", "reported"
NO_CONCLUSION_MARK = "NO CONCLUSION REACHED"
UNADJUDICATED_VERDICT = "REVIEW"
ITERATION_CAP = "iteration-limit"
LANE_DEFERRED = "reasoning-lane-deferred"


def conclusion(report: dict | None, synthesis: str = "") -> dict:
    """`{"state": NOT_INVESTIGATED | NO_CONCLUSION | REPORTED, "reasons": [str, ...]}` — pure.

    `reasons` are the report's OWN account, never an explanation written here, and the STOP leads:
    the budget that ended the run — the iteration cap's own rationale, the wall clock's
    `cut_short` — then the gap the platform recorded (`evidence_gap`), else the model's rationale or
    summary, then the `no_conclusion` code exactly as the agent wrote it. A report that gives none
    of those is said to record no reason — which is the finding, not a stand-in for one.

    The stop leads because it is the cause. A capped run with a hypothesis also carries the
    refutation gate's gap ("never put at risk"), and with the gap first the cap is a code at the
    foot of the notice: the reader is told why the hypothesis stood untested, not that the run was
    stopped before it could finish — and the Executive Summary quotes only the first reason."""
    r = report if isinstance(report, dict) else {}
    code = str(r.get("no_conclusion") or "").strip()
    verdict = str(r.get("proposed_verdict") or r.get("verdict") or "").strip().upper()
    declared = (bool(code) or verdict == UNADJUDICATED_VERDICT
                or bool(r.get("cut_short") and not verdict))
    if not declared:
        ran = _report_has_content(r) or bool(str(synthesis or "").strip())
        return {"state": REPORTED if ran else NOT_INVESTIGATED, "reasons": []}
    said = next((r[k] for k in ("rationale", "summary") if str(r.get(k) or "").strip()), "")
    reasons = [inline(r[k]) for k in ("cut_short", "evidence_gap") if str(r.get(k) or "").strip()]
    if code == ITERATION_CAP and said:
        reasons.insert(0, inline(said))
    if not reasons:
        reasons = [inline(said) if said else
                   f"the report proposes `{verdict or 'no verdict'}` and records no reason"]
    if code:
        reasons.append(f"`no_conclusion: {inline(code)}`")
    return {"state": NO_CONCLUSION, "reasons": reasons}


def _agents_ran(report: dict | None, synthesis: str = "") -> bool:
    """Did the agents produce anything at all — the question five renderers each asked by hand."""
    return conclusion(report, synthesis)["state"] != NOT_INVESTIGATED


def _ensure_table_spacing(md: str) -> str:
    """Guarantee a blank line before every Markdown table. IRIS renders notes with a GFM renderer
    (marked-family): a table glued directly under a `## heading` or a text line — which our section
    assembly produces (`"## X\\n" + <table>`) — is NOT recognised and shows as raw ` | a | b | `
    pipes. Inserting the blank line makes it render as a table. Idempotent + pure; safe to wrap any
    assembled note/summary. (Tables + `<details>`/`<summary>` + fenced code DO render; mermaid does not.)"""
    lines = md.split("\n")
    out: list[str] = []
    for i, ln in enumerate(lines):
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        is_header = (ln.lstrip().startswith("|") and "|" in nxt
                     and "-" in nxt and set(nxt.strip()) <= set("|-: "))
        if (is_header and out and out[-1].strip() != ""
                and not out[-1].lstrip().startswith("|")):
            out.append("")
        out.append(ln)
    return "\n".join(out)


INSUFFICIENT_REASON_CHARS = 400
_MEMBER_ID_KEYS = ("event_id", "alert_id", "finding_id", "cid", "rule_id", "alert_type", "entity_kind", "entity_value",
                   "hostname", "user_name", "src_ip", "dst_ip", "severity_id", "time")
_DECLARATION_KEYS = playbooks._DETECTION_KEYS + ("class_uid", "vendor", "X-Aletheia-Vendor")
_DECLARATION_CHARS = 120


def _declaration(d: dict) -> dict:
    """`d`'s playbook declaration, bounded: a value past `_DECLARATION_CHARS` is left out whole."""
    out = {}
    for k in _DECLARATION_KEYS:
        v = d.get(k)
        if v not in (None, ""):
            out[k] = inline(v, _DECLARATION_CHARS) if isinstance(v, str) else v
    al = d.get("aletheia")
    named = ({k: inline(al[k], _DECLARATION_CHARS) for k in ("vendor", "product")
              if al.get(k) not in (None, "")} if isinstance(al, dict) else {})
    if named:
        out["aletheia"] = named
    return out


PROVENANCE_KEYS = run_marker.PROVENANCE_KEYS


def provenance_mark(alert: dict) -> str:
    """An alert's declared provenance as one token string — `sim_run_id=<run> sim_scenario=<a>[,<b>]`,
    the shape the dedup fold note counts by — or "" when it declares none."""
    prov = {k: alert[k] for k in PROVENANCE_KEYS if isinstance(alert, dict) and alert.get(k)}
    return " ".join(f"{k}={','.join(map(str, v)) if isinstance(v, (list, tuple)) else v}"
                    for k, v in prov.items())


def event_provenance(ev: dict) -> dict:
    """A single event's provenance, top level or inside its `raw` blob."""
    out = {k: ev[k] for k in PROVENANCE_KEYS if isinstance(ev, dict) and ev.get(k)}
    if len(out) == len(PROVENANCE_KEYS):
        return out
    blob = (ev or {}).get("raw")
    if isinstance(blob, str) and blob.strip().startswith("{"):
        try:
            inner = json.loads(blob)
        except (ValueError, TypeError):
            return out
        if isinstance(inner, dict):
            for k in PROVENANCE_KEYS:
                if k not in out and inner.get(k):
                    out[k] = inner[k]
    return out


def lift_provenance(alert: dict, events) -> None:
    """Copy the contributing events' provenance onto the alert, so the CASE carries it.

    ONE value or a declared set, never a silent pick: a case whose events come from two runs is
    itself a finding — the correlation tier joined activity across injections — and reporting one of
    the two would hide it. The alert already carries whatever the tier gave it; this only fills keys
    the alert does not have, so a producer that learns to set them directly takes precedence."""
    seen: dict = {}
    for ev in (events or []):
        for k, v in event_provenance(ev).items():
            seen.setdefault(k, set()).update(str(x) for x in (v if isinstance(v, (list, tuple)) else [v]))
    for k, vals in seen.items():
        if alert.get(k):
            continue
        alert[k] = sorted(vals)[0] if len(vals) == 1 else sorted(vals)
        if len(vals) > 1:
            log.info("[bridge] case carries %d distinct %s across its contributing events — the "
                     "correlation tier joined activity from more than one injection", len(vals), k)


def _detection_context_md(alert: dict) -> str:
    """Reporting vantage point + asset criticality + source-network baseline, in ONE foldout.

    All three are rendered verbatim in the Final Incident Report attached to the same case, and each
    is mostly fixed explanation ("what an EDR alert means here") rather than case facts — ~25 lines
    of reference sitting between the evidence and the recommendations. Folded, not dropped: the
    brief stays a brief and an analyst still has it without opening another note."""
    blocks = [("Reporting control & vantage point", source_systems.summary_md(alert)),
              ("Business criticality of the affected asset", crown_jewels.summary_md(alert)),
              ("Source network vs normal", network_zones.summary_md(alert))]
    body = "\n\n".join(f"**{t}**\n\n{b.strip()}" for t, b in blocks if str(b or "").strip())
    if not body:
        return ""
    return ("<details><summary>Detection context — vantage point, asset criticality, source "
            "network</summary>\n\n" + body + "\n\n</details>\n\n")


def render_tuning_summary(alert: dict) -> str:
    """Pure — no I/O."""
    return (
        "# Tuning proposals — for analyst review\n\n"
        f"**Client / Tenant** `{inline(alert.get('tenant_id') or '—')}` · **Proposals** "
        f"{inline(alert.get('title') or '—')}  \n"
        "_Not an incident: nothing here was detected, and no agent investigates this case. Each `[Tuning]` task is "
        "one proposal the platform drew from the FP ledger — a rule exception, a known-environment entry turned "
        "exception, or a known-environment entry drafted for the tenant — with the condition, the cases behind it "
        "and its dry run over 30 and 90 days._\n\n"
        "**Decide each task:** **Done** approves · **Canceled** rejects · **On hold** defers. The platform records "
        "the decision and changes nothing: a person commits the change, after the coverage gates the task names. "
        "Closing this case teaches no verdict; the proposals it still holds wait for next week's case.\n\n"
        f"_{inline(alert.get('message') or '')}_\n")


def render_case_summary(alert: dict) -> str:
    """The Summary's OPENING, written once when the case opens and never re-rendered (design G1).

    In IR-report order — overview, technical analysis, recommendations — from the detection alone, so
    it states nothing that changes later: no verdict, no task progress, no agent banner. What the
    platform and each agent did, and Kira's conclusion, are lines in their own sections below it
    (`summary_append`); the full report is the "Final Incident Report" note. Pure — no I/O."""
    return _ensure_table_spacing(
        "# Security Incident — Case Summary\n\n"
        f"**Client / Tenant** `{alert.get('tenant_id','—')}` · **Severity at open** **{_sev_name(alert)}** · "
        f"**Type** {_incident_type(alert, {})}  \n"
        "_Written when the case opened, from the detection, and not changed after. What the platform "
        "and each agent did — and Kira's conclusion — are lines in their own sections below; the full "
        "report is the \"Final Incident Report\" note once Kira concludes. Anything you write outside "
        "those sections is yours and no machine rewrites it — the Analyst notes at the foot are the "
        "place for it. Save often (Ctrl/Cmd-S): each line a machine adds replaces what this editor "
        "holds unsaved._\n\n"
        + "## 1. Incident Overview\n" + _detected_md(alert) + "\n\n"
        + "### Origin of the alert and the case\n" + case_origin.block(alert) + "\n\n"
        + "### Incident Classification\n" + _classification_md(alert, {}, [], opening=True) + "\n\n"
        + "## 2. Technical Analysis\n"
        + infrastructure.note_md(alert)
        + _campaign_linkage_md(alert, level="###")
        + (f"_Every detection folded into this campaign — at its formation and after — is in the "
           f"**{CAMPAIGN_MEMBERS_NOTE}** note, with its case number, why it was folded and its raw log._\n\n"
           if alert.get("campaign") or str(alert.get("alert_type")) == "CAMPAIGN" else "")
        + _chain_section(alert, level="###")
        + _ueba_context_md(alert)
        + "### Triggering Alert (Raw Log)\n" + _logs_md(alert, collapsible=False) + "\n\n"
        + "### Indicators of Compromise (IOC)\n" + _ioc_report_md(alert, {}) + "\n\n"
        + "### MITRE ATT&CK\n" + _attack_md({}, alert) + "\n\n"
        + "### How Far the Attack Got (Cyber Kill Chain)\n" + _kill_chain_md({}, alert) + "\n\n"
        + _detection_context_md(alert)
        + "## 3. Recommendations\n"
        + "### Recommended Handling\n" + _assessment_md(alert) + "\n\n"
        + "### Manual Cross-Reference (works without the AI agents)\n" + _manual_investigation_md(alert) + "\n\n"
        + "### How to Close This Case\n" + _close_contract_md() + "\n"
    )


SUMMARY_KEY_ENV = "SUMMARY_MARKER_KEY"
SUMMARY_RACE_TRIES = 3
SUMMARY_COUNTS = {"appended": 0, "outside_changed": 0, "section_recreated": 0, "race_gave_up": 0,
                  "continued": 0, "refused": 0}
_SUMMARY_LOCKS: dict = {}
_SUMMARY_LOCKS_GUARD = threading.Lock()


def _summary_count(name: str) -> int:
    SUMMARY_COUNTS[name] = SUMMARY_COUNTS.get(name, 0) + 1
    return SUMMARY_COUNTS[name]


def _summary_lock(case_id: int) -> threading.Lock:
    with _SUMMARY_LOCKS_GUARD:
        return _SUMMARY_LOCKS.setdefault(int(case_id), threading.Lock())


def _summary_read(case_id: int) -> str | None:
    """The stored Summary, or None when it cannot be read. `/case/summary/fetch` first (U21); the case
    detail carries the same column and answers when the fetch's shape is not the one expected."""
    got = _get(f"/case/summary/fetch?cid={int(case_id)}")
    data = got.get("data") if isinstance(got, dict) else None
    if isinstance(data, dict) and isinstance(data.get("case_description"), str):
        return data["case_description"]
    detail = _get(f"/manage/cases/{int(case_id)}")
    detail = detail.get("data") if isinstance(detail, dict) else None
    if isinstance(detail, dict) and isinstance(detail.get("case_description"), str):
        log.info("[iris] SUMMARY_FETCH_FALLBACK case=%s: /case/summary/fetch answered %s — read the "
                 "Summary from the case detail", case_id, sorted(data) if isinstance(data, dict)
                 else type(data).__name__)
        return detail["case_description"]
    return None


def _outside(doc: str, key: str, actor: str) -> tuple:
    """What the write of `actor` may not change: everything but its own section."""
    s = summary_sections.span(doc, actor, key)
    return (doc[:s[0]].rstrip("\n"), doc[s[1]:].lstrip("\n")) if s else (doc.rstrip("\n"), "")


def _summary_write(case_id: int, actor: str, build, lines: int) -> bool:
    """Read, change one part, re-read, write, verify — under the case's lock. `build(old, key)` returns
    `(new, info)`, or None to refuse; `info` may carry `note` (title, text) to write before the POST,
    `recreated`, `continued`. A Save by an analyst between the read and the POST is caught by the
    re-read and the write starts over, at most `SUMMARY_RACE_TRIES` times."""
    key = secret_env.declared(SUMMARY_KEY_ENV)
    if not key:
        _summary_count("refused")
        log.error("[iris] SUMMARY_APPEND_REFUSED case=%s actor=%s: %s is unset in this pod, so no "
                  "section can be found or made — nothing was written (make secrets-fill && make "
                  "secrets)", case_id, actor, SUMMARY_KEY_ENV)
        return False
    with _summary_lock(case_id):
        for tries in range(1, SUMMARY_RACE_TRIES + 1):
            old = _summary_read(case_id)
            if old is None:
                _summary_count("refused")
                log.warning("[iris] SUMMARY_APPEND_REFUSED case=%s actor=%s: the Summary could not be "
                            "read, and writing over an unread one would replace it", case_id, actor)
                return False
            built = build(old, key)
            if built is None:
                return False
            new, info = built
            if _summary_read(case_id) != old:
                continue
            note = info.get("note")
            if note and not add_note(case_id, note[0], note[1]):
                log.warning("[iris] SUMMARY_APPEND_REFUSED case=%s actor=%s: the continuation note %r "
                            "could not be written", case_id, actor, note[0])
                return False
            if not update_summary(case_id, new):
                log.warning("[iris] SUMMARY_APPEND_FAILED case=%s actor=%s: IRIS refused the write",
                            case_id, actor)
                return False
            after = _summary_read(case_id)
            changed = int(after is None or _outside(after, key, actor) != _outside(old, key, actor))
            _summary_count("appended")
            for flag, name in ((changed, "outside_changed"), (info.get("recreated"), "section_recreated"),
                               (info.get("continued"), "continued")):
                if flag:
                    _summary_count(name)
            log.info("[iris] SUMMARY_APPEND case=%s actor=%s lines=%d outside_changed=%d retries=%d "
                     "recreated=%d stored_as_sent=%d", case_id, actor, lines, changed,
                     tries - 1, int(bool(info.get("recreated"))), int(after == new))
            return True
    _summary_count("race_gave_up")
    log.warning("[iris] SUMMARY_RACE_GAVE_UP case=%s actor=%s: the Summary changed between the read and "
                "the write %d times — nothing was written", case_id, actor, SUMMARY_RACE_TRIES)
    return False


def _opening_fitted(alert: dict, room: int, kind: str = "detection") -> tuple:
    """`(opening, rest)`: the opening within `room` characters and the part past it for the note
    `SUMMARY_CONTINUED_NOTE`, None when it fits. The head is split between Markdown blocks. A `tuning` case
    opens as the review it is (`render_tuning_summary`), never as an incident."""
    opening = render_tuning_summary(alert) if kind == "tuning" else render_case_summary(alert)
    if len(opening) <= room:
        return opening, None
    pointer = f"\n\n_— continued in the note **{SUMMARY_CONTINUED_NOTE}**._\n\n"
    parts = markdown_parts(opening, max(room - len(pointer), 1))
    log.warning("[iris] a case opening is %d chars, over SUMMARY_MAX=%d — the rest is in the note %r",
                len(opening), SUMMARY_MAX, SUMMARY_CONTINUED_NOTE)
    return parts[0] + pointer, "\n".join(parts[1:])


def _sv(v) -> str:
    return summary_sections.escape(inline(v))


def _n(v) -> str:
    try:
        return str(int(v))
    except (TypeError, ValueError):
        return _sv(v) or "?"


def _note_ptr(title: str) -> str:
    return f"the **{title}** note"


def _code(v) -> str:
    """`v` whole as one inline code span, fenced longer than any backtick run inside it."""
    t = _sv(v)
    if not t:
        return ""
    fence = "`" * (max((len(r) for r in re.findall(r"`+", t)), default=0) + 1)
    pad = " " if t.startswith("`") or t.endswith("`") else ""
    return f"{fence}{pad}{t}{pad}{fence}"


def _member_said(f: dict) -> str:
    """A folded member's basis, its raw log line, and a severity above the case's own record."""
    return (_sv(f.get("basis"))
            + (f" · raw log: {_code(f.get('raw'))}" if str(f.get("raw") or "").strip() else "")
            + (f" · severity {_sv(f.get('severity'))}, the highest on this case so far — the case's "
               f"severity field is the analyst's and is not changed" if f.get("raised") else ""))


def result_key(verdict, state) -> str:
    """What makes two conclusions of one case the same result: the verdict and where the run ended.
    The synthesis is prose, different every run, so it is never part of the key."""
    return f"{str(verdict or '').strip().upper() or '—'}/{str(state or '').strip() or '—'}"


def _conclusion_line(f: dict) -> tuple:
    verdict = _sv(f.get("verdict")) or "none"
    by = _sv(f.get("by")) or "kira"
    state = _sv(f.get("state")) or "—"
    now = result_key(f.get("verdict"), f.get("state"))
    prev = f.get("previous")
    changed = ("finished by the platform from the conclusion this run stored" if f.get("finished")
               else "first conclusion on this case" if not prev
               else "result unchanged" if prev == now else f"result CHANGED from `{_sv(prev)}`")
    rows = f.get("rows")
    tasks, answered = f.get("agent_tasks"), f.get("answered")
    zeros = f" ({_sv(f.get('zeros'))})" if str(f.get("zeros") or "").strip() else ""
    got = (f" · ⚠ retrieved NOTHING across {_n(tasks)} agent task(s){zeros} — not one supporting row"
           if tasks and not rows else
           f" · {_n(rows)} row(s) across {_n(answered)} of {_n(tasks)} agent task(s){zeros}"
           if tasks else "")
    conf = f" · confidence {_sv(f.get('confidence'))}" if str(f.get("confidence") or "").strip() else ""
    reason = f" · {_sv(f.get('reason'))}" if str(f.get("reason") or "").strip() else ""
    trigger = f" ({_sv(f.get('trigger'))})" if str(f.get("trigger") or "").strip() else ""
    status = f.get("checks_status") if isinstance(f.get("checks_status"), dict) else {}
    silent = [str(x) for x in f.get("checks_silent") or []]
    checks = ((" · playbook checks " + ", ".join(f"{_sv(k)} {_n(v)}" for k, v in status.items()) if status else "")
              + (f" · ⚠ {len(silent)} check(s) SILENT ({', '.join(_sv(x) for x in silent)}) — not concluded, the next "
                 f"run asks them again" if silent else "")
              + (f" · cites {_n(f.get('cites'))} log line(s)" if "cites" in f else ""))
    return (f"conclusion, run `{_sv(f.get('run')) or '—'}`{trigger}",
            f"verdict `{verdict}` (stated by {by}) · ended `{state}`{reason}{conf} · {changed}{got}{checks}",
            _note_ptr("Final Incident Report"))


TRIAGE_FAILED = "TORA triage FAILED — escalated by default"
SUMMARY_CATALOGUE = {
    ("platform", "case_opened"): lambda f: (
        "opened the case", _sv(f.get("detection"))
        + (f" · priority band {_sv(f.get('band'))} (score {_n(f.get('score'))})" if f.get("band") else "")
        + (f" · known environment ({_sv(f.get('known_env_took') or 'recorded only')}): {_sv(f.get('known_env'))}"
           if f.get("known_env") else ""),
        ""),
    ("platform", "merged"): lambda f: (
        f"merged case #{_n(f.get('case'))}", _member_said(f), _note_ptr(CAMPAIGN_MEMBERS_NOTE)),
    ("platform", "absorbed"): lambda f: (
        f"absorbed detection {_sv(f.get('detection'))} — no case opened", _member_said(f), ""),
    ("platform", "dispatch"): lambda f: (
        f"dispatched Kira, attempt {_n(f.get('attempt'))} of {_n(f.get('of'))}", _sv(f.get("queue")), ""),
    ("platform", "requeue"): lambda f: (
        f"Kira attempt {_n(f.get('attempt'))} of {_n(f.get('of'))} did not complete the case",
        f"{_sv(f.get('what'))} — re-queued at the back of {_sv(f.get('band')) or 'its band'}",
        "the **Kira — Orchestration Error** and **Agent Task Errors** notes"),
    ("platform", "exhausted"): lambda f: (
        f"stopped re-driving after {_n(f.get('attempts'))} attempt(s)"
        + (f" — `{_sv(f.get('reason'))}`" if f.get("reason") else ""),
        "the case waits for an analyst" + (f": another run would repeat run `{_sv(f.get('repeats'))}`"
                                           if f.get("repeats") else ""),
        _sv(f.get("note")) and _note_ptr(f.get("note"))),
    ("platform", "dispatch_error"): lambda f: (
        "Kira dispatch failed", _sv(f.get("reason")), _note_ptr("Kira — Dispatch Error")),
    ("platform", "superseded"): lambda f: (
        f"closed this case — Merged into #{_n(f.get('umbrella'))}",
        "not a verdict: its work is on that case, the incident's container", _note_ptr(PLATFORM_CLOSE_NOTE)),
    ("platform", "split"): lambda f: (
        f"split case #{_n(f.get('case'))} out of this incident", _sv(f.get("why")),
        "its detections now form their own incident, linked to this one"),
    ("platform", "split_from"): lambda f: (
        f"reopened as its own incident, split out of #{_n(f.get('container'))}", _sv(f.get("why")),
        "the two stay linked; an analyst who disagrees reopens or closes either"),
    ("platform", "reopen_proposed"): lambda f: (
        f"case #{_n(f.get('case'))} is closed and on this host within the window", _sv(f.get("why")),
        "reopen it if this is the same incident: a closed case takes no fold, the analyst decides"),
    ("platform", "tag_command"): lambda f: (
        f"an analyst's tag {_code(f.get('tag'))}", _sv(f.get("outcome")), _note_ptr(TAG_NOTE)),
    ("platform", "fold_applied"): lambda f: (
        f"applied the MERGE code accepted on case #{_n(f.get('on'))}'s conclusion", _sv(f.get("outcome")), ""),
    ("platform", "linked"): lambda f: (
        f"linked to case #{_n(f.get('case'))}",
        f"same {_sv(f.get('what'))} {_code(f.get('entity'))}, {_sv(f.get('actor'))} actor — not merged: "
        + (_sv(f.get("held")) or "a merge needs a verified causal edge"), ""),
    ("platform", "fold_proposal"): lambda f: (
        f"fold proposal for {_sv(f.get('target'))}", _sv(f.get("said")),
        "a SEPARATE folds nothing; a MERGE code accepted is folded by the platform's sweep"),
    ("tora", "triage"): lambda f: (
        "triage", f"verdict `{_sv(f.get('verdict')) or 'none'}` · confidence "
                  f"{_sv(f.get('confidence')) or '—'} · the model's rationale: {_sv(f.get('rationale')) or '—'}",
        ""),
    ("tora", "triage_failed"): lambda f: (
        TRIAGE_FAILED, f"{_sv(f.get('reason')) or 'no reason was recorded'} · TORA gave no verdict on "
                       f"this case", ""),
    ("tora", "not_triaged"): lambda f: ("not triaged", _sv(f.get("reason")), ""),
    ("tora", "task"): lambda f: (
        f"task #{_n(f.get('task'))}", _sv(f.get("outcome")),
        _sv(f.get("evidence")) and _note_ptr(f.get("evidence"))),
    ("kira", "plan"): lambda f: (
        "plan", f"{_n(f.get('tasks'))} TORA task(s) · playbook {_sv(f.get('playbook')) or '—'} · "
                f"deep dive: {_sv(f.get('vera')) or '—'}", _note_ptr("Kira — Triage Analysis")),
    ("kira", "conclusion"): _conclusion_line,
    ("kira", "request"): lambda f: (
        (f"request on task #{_n(f.get('task'))}" + (f" of case #{_n(f.get('on'))}" if f.get("on") else "")
         if f.get("task") else "request on the case (owner set to an agent)"),
        f"{_sv(f.get('source'))} `{_sv(f.get('action'))}` by {_sv(f.get('by')) or 'unknown'} "
        f"({_sv(f.get('attribution')) or 'not attributed'}) · **{_sv(f.get('state'))}**"
        + (f" — {_sv(f.get('reason'))}" if str(f.get("reason") or "").strip() else ""),
        _note_ptr("Kira — Analyst requests")),
    ("kira", "task_attempts"): lambda f: (
        f"{_n(f.get('ended'))} task(s) spent their attempts",
        " · ".join(_sv(x) for x in f.get("names") or []), _note_ptr(case_progress.ATTEMPTS)),
    ("kira", "orchestration_error"): lambda f: (
        f"stopped at stage `{_sv(f.get('stage'))}`", _sv(f.get("reason")),
        _note_ptr("Kira — Orchestration Error")),
    ("vera", "deep_dive"): lambda f: (
        f"deep dive, task #{_n(f.get('task'))}",
        f"proposed `{_sv(f.get('verdict')) or 'none'}` after {_n(f.get('iterations'))} iteration(s)"
        + (f" · {_sv(f.get('refutation'))}" if str(f.get("refutation") or "").strip() else ""),
        _note_ptr("VERA Investigation")),
    ("vera", "deep_dive_stopped"): lambda f: (
        f"deep dive stopped, task #{_n(f.get('task'))}", _sv(f.get("reason")),
        _note_ptr("Agent Task Errors")),
}


def summary_line(actor: str, entry: dict, at: str = "") -> str | None:
    """One catalogue line as Markdown, or None for a kind the catalogue does not hold."""
    if not isinstance(entry, dict):
        return None
    render = SUMMARY_CATALOGUE.get((actor, str(entry.get("kind") or "")))
    if render is None:
        return None
    when = at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return "- " + " · ".join(x for x in (when, *render(entry)) if str(x or "").strip()) + "\n"


def _opened_entry(a: dict) -> dict:
    """The platform's `case_opened` line: what opened the case, its band, and a known-environment match."""
    if a.get("campaign") or str(a.get("alert_type")) == "CAMPAIGN":
        n = len(a.get("campaign_members") or []) or len(a.get("campaign_member_alerts") or [])
        what = f"campaign over {n} escalated case(s): {a.get('campaign_reason') or a.get('rule_id') or '—'}"
    else:
        what = (f"{playbooks.behavior_label(a)} — rule `{a.get('rule_id') or a.get('alert_type') or '—'}`"
                f", severity {_sev_name(a)}")
    pq = a.get("priority") if isinstance(a.get("priority"), dict) else {}
    ke = a.get("known_env") if isinstance(a.get("known_env"), dict) else {}
    hits = ", ".join(f"{m.get('id')} {m.get('result')}" for m in ke.get("matched") or []
                     if isinstance(m, dict))
    return {"kind": "case_opened", "detection": what, "band": pq.get("band"), "score": pq.get("score"),
            "known_env": hits, "known_env_took": "KE2 held this case at P3" if ke.get(known_env.TOOK) else ""}


def triage_entry(verdict) -> dict:
    """TORA's line at creation: its verdict, a triage that failed — never shown as a verdict — or none."""
    v = verdict if isinstance(verdict, dict) else {}
    if v.get("triage") == "failed":
        return {"kind": "triage_failed", "reason": v.get("reason") or "no reason was recorded"}
    if v.get("triage") == "not_triaged" or not v.get("verdict"):
        return {"kind": "not_triaged", "reason": v.get("reason") or "nothing triaged this detection"}
    return {"kind": "triage", "verdict": v.get("verdict"), "confidence": v.get("confidence"),
            "rationale": v.get("rationale")}


def creation_summary(alert: dict, verdict: dict | None = None, kind: str = "detection") -> tuple:
    """`(summary, rest)`: the whole Summary a case is made with (design G2) — the opening, then each
    actor's section under a new seal, the platform's holding `case_opened` and TORA's its triage line,
    then the analyst's heading — and the part of the opening past `SUMMARY_MAX` for the note
    `SUMMARY_CONTINUED_NOTE` (None when it fits). With no marker key the case still opens, with its
    opening alone: a Summary feature never costs a detection."""
    a = alert if isinstance(alert, dict) else {}
    key = secret_env.declared(SUMMARY_KEY_ENV)
    tail = ""
    if key:
        tail = summary_sections.sections(summary_sections.new_seal(), key, {
            "platform": summary_line("platform", _opened_entry(a)),
            "tora": summary_line("tora", triage_entry(verdict))})
    else:
        _summary_count("refused")
        log.error("[iris] SUMMARY_APPEND_REFUSED case=new actor=all: %s is unset in this pod, so the case "
                  "opens with no actor sections (make secrets-fill && make secrets)", SUMMARY_KEY_ENV)
    opening, rest = _opening_fitted({**a, case_origin.KEY: case_origin.opened_on(kind, _triage_columns(verdict))},
                                    SUMMARY_MAX - len(tail), kind)
    return opening + tail, rest


def _continued_title(actor: str) -> str:
    return f"Summary — {summary_sections.LABELS[actor]} (continued)"


def summary_append(case_id: int, lines: list) -> bool:
    """Add catalogue `lines` to the Summary section of the role this call acts as — the listener's, never a
    parameter: TORA cannot add a line to Kira's section (design G8, Q2). Served on every listener."""
    actor = _ROLE.get()
    if actor not in ROLES:
        _summary_count("refused")
        log.error("[iris] SUMMARY_APPEND_REFUSED case=%s: no listener role (%r) to write as", case_id, actor)
        return False
    return _append_summary(case_id, actor, lines)


def _append_summary(case_id: int, actor: str, lines: list) -> bool:
    """Add catalogue `lines` (`[{"kind": …, <typed fields>}]`) to `actor`'s section of the Summary —
    the one write after the case opens, made as `actor`'s account. A redo adds a line; no line is ever
    replaced, and nothing a line says is read back: the machine's record is the store's (design G5). The
    server's own writers name the actor here — a fold's line is the platform's, a finished conclusion's Kira's.

    Past `SUMMARY_MAX` the lines go to the actor's own note "Summary — <actor> (continued)" and the
    section gets one line pointing at it; nobody else's bytes ever move to a note."""
    if actor not in summary_sections.ACTORS or not isinstance(lines, list) or not lines:
        _summary_count("refused")
        log.error("[iris] SUMMARY_APPEND_REFUSED case=%s: actor %r / %d line(s) — not a catalogue write",
                  case_id, actor, len(lines) if isinstance(lines, list) else 0)
        return False
    if any((actor, str(e.get("kind") if isinstance(e, dict) else "")) not in SUMMARY_CATALOGUE
           for e in lines):
        _summary_count("refused")
        log.error("[iris] SUMMARY_APPEND_REFUSED case=%s actor=%s: kinds %s are not in the catalogue",
                  case_id, actor, [e.get("kind") if isinstance(e, dict) else e for e in lines])
        return False
    title = _continued_title(actor)

    def build(old, key):
        info = {}
        text = "".join(summary_line(actor, e) for e in lines)
        if len(old) + len(text) > SUMMARY_MAX:
            prior_note = note_body_or_error(case_id, title)
            if prior_note.get("error"):
                return None
            info["note"] = (title, (prior_note.get("body") or f"# {title}\n\n") + text)
            pointer = f"- the rest of this section is in {_note_ptr(title)}\n"
            mine = summary_sections.body(old, actor, key) or ""
            text = "" if pointer in mine else pointer
            info["continued"] = True
        new, info["recreated"] = summary_sections.insert(old, actor, key, text)
        return new, info

    with acting_as(actor):
        return _summary_write(case_id, actor, build, len(lines))


def _report_tasks(case_id: int) -> list:
    """The board for the Final Incident Report NOTE, strict-read but NOT refused on failure. The
    Final Report is a note, UPSERTed by title — it overwrites only itself, and its ABSENCE is read by
    `agent-status` as an incomplete case, so refusing would swap one false signal for another. So:
    warn, and write the report with the board it could get."""
    b = case_tasks_or_error(case_id)
    if b.get("error"):
        log.warning("[iris] case %s: the task board is UNREADABLE (%s) — the Final Incident "
                    "Report's §6/§14.1 are written WITHOUT it. The note says what ran; it cannot "
                    "say what did not.", case_id, b["error"])
        return []
    return b.get("rows") or []


def _entity_evidence(d: dict) -> str:
    """`k=value` for whatever entities an event/member carries — the 'where' of a timeline row."""
    return " ".join(f"{k}=`{d[k]}`" for k in
                    ("src_ip", "dst_ip", "hostname", "user_name", "process_name") if d.get(k)) or "—"


def _event_timeline_rows(alert: dict, report: dict) -> list:
    """The attacker's actions as (iso_ts, event, evidence) rows — DETERMINISTIC, so the timeline is
    populated from what actually happened even when VERA's LLM produced no `report.timeline`. Merges:
    the anchor alert; every campaign MEMBER detection; every CONTRIBUTING raw event (the real log
    lines); and VERA's timeline. Deduped, sorted by time (undated rows last)."""
    rows: list = []
    if not alert.get("campaign"):
        t0 = entity_scope.seen_at({"time": entity_scope.alert_anchor(alert)})
        rule = alert.get("rule_description") or alert.get("rule_id") or alert.get("alert_type") or "detection"
        rows.append((t0, f"Alert fired: {rule}", _entity_evidence(alert)))
    for m in (alert.get("campaign_member_alerts") or []):
        if isinstance(m, dict):
            title = str(m.get("rule_description") or m.get("alert_type") or m.get("rule_id") or "detection")
            rows.append((entity_scope.seen_at(m),
                         f"{title} — {member_label(m, str(alert.get('entity_value') or ''))}",
                         _entity_evidence(m)))
    evs, more = capped([e for e in (alert.get("contributing_events") or []) if isinstance(e, dict)], 60)
    for e in evs:
        title = str(e.get("rule_description") or e.get("rule_id") or e.get("alert_type") or "event")
        rows.append((entity_scope.seen_at(e), title, _entity_evidence(e)))
    if more:
        rows.append(("—", f"…{more} more contributing event(s)",
                     f"in the case's `{CONTRIBUTING_EVENTS_FILE}-…` evidence file"))
    for ev in (report.get("timeline") or []):
        if isinstance(ev, dict):
            rows.append((entity_scope.seen_at({"time": ev.get("time")}), str(ev.get("title") or ev.get("detail") or "event"),
                         str(ev.get("detail", ""))))
        elif ev:
            rows.append(("—", str(ev), ""))

    seen, uniq = set(), []
    for ts, title, ev in rows:
        key = (ts, title)
        if key not in seen:
            seen.add(key)
            uniq.append((ts, title, ev))
    uniq.sort(key=lambda r: r[0])
    return uniq


_TIMELINE_ACTIONS = int(os.getenv("IRIS_TIMELINE_ACTIONS", "30"))
_EID_VERB = {"1": "started a process", "3": "made a network connection", "7": "loaded a module",
             "8": "injected a thread", "10": "opened a process", "11": "created a file",
             "12": "changed the registry", "13": "set a registry value", "22": "resolved a domain",
             "4624": "logged on", "4625": "failed to log on", "4648": "logged on with explicit credentials",
             "4672": "was given special privileges", "4688": "started a process",
             "4698": "created a scheduled task", "4720": "created a user account",
             "4728": "added a member to a global group", "4732": "added a member to a local group",
             "4769": "requested a Kerberos service ticket", "5145": "accessed a network share",
             "7045": "installed a service"}
_EID = re.compile(r"(?:win_eid_|sysmon\s*-\s*event\s*|event\s*id\s*)(\d{1,5})\b", re.I)
_OBJECT_IN_CMD = re.compile(r"https?://[^\s'\"()]+|[A-Za-z]:\\[^\s'\"|]+|(?<=/tn )[^\s\"']+", re.I)


def _decoded_command(cmd: str) -> str:
    """The text of a PowerShell `-enc` / `-EncodedCommand` payload, "" when there is none."""
    m = re.search(r"\s-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{8,})", cmd or "", re.I)
    if not m:
        return ""
    try:
        import base64
        raw = m.group(1)
        return base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-16-le", "replace").strip()
    except Exception:                                   # noqa: BLE001 — not a payload, nothing to say
        return ""


def _five_w(e: dict, flagged_by: str = "") -> tuple:
    """(title, content) for ONE action — a raw log line or a member detection."""
    who, host = str(e.get("user_name") or ""), str(e.get("hostname") or "")
    proc, parent = str(e.get("process_name") or ""), str(e.get("parent_process_name") or "")
    where = " · ".join(x for x in (host, str(e.get("src_ip") or "")) if x)
    cmd = str(e.get("cmd_line") or "")
    rid = str(e.get("rule_id") or e.get("alert_type") or "")
    desc = str(e.get("rule_description") or "")
    m = _EID.search(f"{rid} {desc}")
    verb = _EID_VERB.get(m.group(1), "") if m else ""
    what = cmd or desc or rid or "an action the log does not name"
    which = [str(e[k]) for k in ("file_path", "url", "url_path", "dns_query", "registry_key",
                                 "service_name", "target_user_name") if e.get(k)]
    if e.get("dst_ip"):
        which.append(str(e["dst_ip"]) + (f":{e['dst_port']}" if e.get("dst_port") else ""))
    which += [x for x in _OBJECT_IN_CMD.findall(cmd) if x not in which]
    decoded = _decoded_command(cmd)
    tag = e.get("aletheia") if isinstance(e.get("aletheia"), dict) else {}
    vendor = str(e.get("vendor") or tag.get("vendor") or "")
    sev = e.get("severity") or e.get("severity_id")
    result = next((f"{k} `{e[k]}`" for k in ("outcome", "status", "result", "action", "event_outcome")
                   if e.get(k) not in (None, "")), "outcome not recorded in the log")
    title = fit_title(f"{who or 'unknown account'} on {host or where or 'unknown host'}: "
                      + (f"{verb} — " if verb else ""), what, where="the event content")
    how = [result] + ([f"logged by {vendor} as `{rid}`" if vendor else f"logged as `{rid}`"] if rid else []) \
        + ([f"severity {sev}"] if sev not in (None, "") else []) \
        + ([f"flagged by {flagged_by}"] if flagged_by else [])
    at = entity_scope.seen_at(e)
    lines = [
        "**Who:** " + (f"`{who}`" if who else "_not in the log_")
        + (f" — process `{proc}`" if proc else "") + (f", parent `{parent}`" if parent else ""),
        "**What:** " + (f"{verb}: " if verb else "") + f"`{inline(what)}`"
        + (f"  \n  decodes to: `{inline(decoded)}`" if decoded else ""),
        "**Where:** " + (f"`{where}`" if where else "_not in the log_"),
        "**When:** " + (f"`{at}`" if at != "—" else "_not in the log_"),
        "**Which object:** " + (", ".join(f"`{inline(x)}`" for x in which) or "_not in the log_"),
        "**How / result:** " + "; ".join(how)]
    return title, "  \n".join(lines)


def _action_events(alert: dict) -> list:
    """(when, title, content, names) per action the alert carries, oldest first: every raw log line
    behind it, flagged by the member detection that fired at the same moment, and each member
    detection no log line stands for. `names` are the hosts and accounts the action names."""
    members = [m for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict)]
    by_time: dict = {}
    for m in members:
        by_time.setdefault(entity_scope.seen_at(m)[:19], []).append(
            str(m.get("rule_description") or m.get("alert_type") or m.get("rule_id") or "detection"))
    events = [e for e in alert.get("contributing_events") or [] if isinstance(e, dict)]
    events += [e for m in members for e in m.get("contributing_events") or [] if isinstance(e, dict)]
    out, seen, covered = [], set(), set()
    for e in events:
        at = entity_scope.seen_at(e)[:19]
        flagged = (", ".join(dict.fromkeys(by_time.get(at, []))) if members
                   else str(alert.get("rule_description") or alert.get("rule_id") or ""))
        covered.add(at)
        title, content = _five_w(e, flagged)
        if title not in seen:
            seen.add(title)
            out.append((entity_scope.seen_at(e), title, content, (e.get("hostname"), e.get("user_name"))))
    for m in members:
        if entity_scope.seen_at(m)[:19] in covered:
            continue
        title, content = _five_w(m, str(m.get("rule_description") or m.get("alert_type") or ""))
        if title not in seen:
            seen.add(title)
            out.append((entity_scope.seen_at(m), title, content, (m.get("hostname"), m.get("user_name"))))
    out.sort(key=lambda r: r[0])
    return out


_TIMELINE_ROWS = int(os.getenv("IRIS_TIMELINE_ROWS", "80"))
_ATTACK_MAP_EDGES = int(os.getenv("IRIS_ATTACK_MAP_EDGES", "40"))
_ATTACK_MAP_ROWS = int(os.getenv("IRIS_ATTACK_MAP_ROWS", "60"))


def _timeline_activities_md(alert: dict, report: dict) -> str:
    """Timestamp | Event | Evidence — the full attacker-action timeline (deterministic: anchor +
    campaign members + contributing raw events + VERA's timeline)."""
    lines = ["| Timestamp | Event | Evidence |", "|---|---|---|"]
    _all = _event_timeline_rows(alert, report)
    rows = _all[:_TIMELINE_ROWS]
    for ts, title, ev in rows:
        lines.append(f"| {ts if ts == '—' else f'`{ts}`'} | {cell(title)} | {cell(ev, where='the Timeline tab')} |")
    if not rows:
        lines.append("| — | _no timeline events reconstructed_ | — |")
    out = "\n".join(lines)
    if len(_all) > len(rows):
        out += (f"\n\n_… {len(_all) - len(rows)} further timeline row(s) not shown here — the "
                f"complete sequence is on the Timeline tab._")
    return out


def _ioc_report_md(alert: dict, report: dict) -> str:
    """Type | Value | Context — alert entities + VERA IOCs."""
    rows = []
    for k, kind in (("src_ip", "ip-src"), ("dst_ip", "ip-dst"),
                    ("hostname", "host"), ("user_name", "account")):
        if alert.get(k):
            rows.append((kind, str(alert[k]), "alert entity"))
    for ioc in (report.get("iocs") or []):
        if isinstance(ioc, dict) and ioc.get("value"):
            rows.append((ioc_type_of(ioc["value"], alert), str(ioc["value"]), str(ioc.get("context", ""))))
        elif ioc:
            rows.append((ioc_type_of(ioc, alert), str(ioc), ""))
    if not rows:
        return "**IOCs:** None — no indicator was extracted."
    return "| Type | Value | Context |\n|---|---|---|\n" + \
        "\n".join(f"| {t} | `{v}` | {c or '—'} |" for t, v, c in rows)


def _actions_md(alert: dict, tasks: list, verdict: str = "") -> str:
    """Phase | Action | Status — case tasks classified into Investigation vs
    Response/Remediation, + the playbook's recommended response actions."""
    def _phase(title: str) -> str:
        tl = title.lower()
        if task_kind.is_response(title):
            declared = response_actions.phase_of(task_kind.after_prefix(title))
            return {"containment": "Containment", "eradication": "Eradication", "recovery": "Recovery",
                    "lessons": "Lessons Learned"}.get(declared, "Containment / Remediation")
        if any(w in tl for w in
                ("contain", "eradicat", "recover", "remediat", "lesson", "block", "isolate")):
            return "Containment / Remediation"
        return "Investigation"
    lines = ["| Phase | Action | Status |", "|---|---|---|"]
    for t in tasks or []:
        title = str(t.get("task_title", "task"))
        lines.append(f"| {_phase(title)} | {cell(title)} | {t.get('task_status') or '—'} |")
    for r in playbooks.response_tasks_for(alert):
        lines.append(f"| Remediation (recommended) | {cell(r)} | ⬜ proposed |")
    table = "\n".join(lines) if len(lines) > 2 else "_No actions recorded._"

    blocks = []
    for phase, title in (("containment", "Containment"), ("eradication", "Eradication"),
                         ("recovery", "Recovery"), ("lessons", "Lessons Learned")):
        md = response_actions.suggest_md(alert, phase, verdict)
        if md:
            blocks.append(f"#### {title}\n\n{md}")
    if not blocks:
        return table
    return (table + "\n\n### Suggested remediation — ready to run\n\n"
            + "\n\n".join(blocks))


NOT_DETERMINED_MARK = "NOT DETERMINED BY THIS INVESTIGATION"


def _attempted_md(findings: list | None) -> str:
    """What retrieval was ATTEMPTED, beneath a field the investigation could not establish.

    "Not determined" answers one question and leaves the one an analyst actually has: was this
    looked for. A case where nothing was ever queried and a case where four queries ran over a
    stated window and matched nothing are opposite situations with the same sentence above them —
    the first is a gap in the investigation, the second is a result.

    Row counts are SHOWN vs MATCHED. The evidence file holds what the query returned; the report
    and the model's prompt hold a page of it. Citing the file without that distinction invites the
    reader to treat a page as the whole result.
    """
    rows = [f for f in (findings or []) if isinstance(f, dict) and "vera_deep_dive" not in f]
    if not rows:
        return ("\n\n**No retrieval is recorded on this case.** Nothing was queried for it, so the "
                "absence above is a gap in the investigation, not a result.\n")
    state = [retrieval_state(f) for f in rows]
    errored = [f for f, s in zip(rows, state) if s == FAILED]
    back = [f for f, s in zip(rows, state) if s == HANDED_BACK]
    void = [f for f, s in zip(rows, state) if s == VOID]
    no_logs = [f for f, s in zip(rows, state) if s == NO_LOGS]
    unknown = [f for f, s in zip(rows, state) if s == LOGS_UNKNOWN]
    hit, negative, empty = (state.count(ROWS), state.count(TESTED_NEGATIVE), state.count(EMPTY))
    out = [f"\n\n**What was attempted:** {len(rows)} retrieval(s) — {hit} returned rows, "
           + (f"{negative} tested negative(s), " if negative else "")
           + (f"{len(no_logs)} with no entity logs in store, " if no_logs else "")
           + (f"{len(unknown)} whose store counted no entity logs in the window (UNKNOWN), " if unknown else "")
           + (f"{len(back)} handed back unanswered, " if back else "")
           + (f"{len(void)} not run as written, " if void else "")
           + f"{empty} matched nothing, {len(errored)} failed."]
    if errored:
        out.append(f"{len(errored)} of them FAILED, so this is not an answer about the estate: "
                   f"`{inline(errored[0].get('error'))}`")
    if back:
        out.append(f"{len(back)} came back UNANSWERED — {handed_back_words(back[0]['query_rejected'])}"
                   f" — and nothing ran in their place, so they are no answer about the estate.")
    if void:
        out.append(f"{len(void)} ran as something other than what was written — "
                   f"{void_words(void[0])} — so their zero is NOT evidence of absence.")
    if no_logs:
        out.append(f"{len(no_logs)} ran against store(s) holding 0 log records for this case's "
                   f"entities — missing telemetry, NOT evidence of absence.")
    if unknown:
        out.append(f"{len(unknown)} ran against store(s) that counted none of this case's entities' log records in "
                   f"the window, so whether they logged there is UNKNOWN — NOT evidence of absence.")
    if not (errored or back or void or no_logs or unknown or hit):
        out.append("Every query ran and matched nothing. Absence over the window queried is a "
                   "result; absence outside it is not established.")
    listed, more = capped(zip(rows, state), 3)
    for f, s in listed:
        shown = len([r for r in (f.get("rows") or []) if isinstance(r, dict)])
        total = f.get("hits")
        if s == HANDED_BACK:
            out.append(f"- {_handed_back_md(f)} — {handed_back_words(f['query_rejected'])}")
            continue
        legs = (no_logs_legs_words(f["stores"]) + void_legs_words(f["stores"], said=False)) \
            if s == TESTED_NEGATIVE else ""
        span = (f" — {tested_negative_words(f['stores'])}" + (f".{legs}" if legs else "")
                if s == TESTED_NEGATIVE else
                f" — {no_logs_words(f['stores'])}, so NOT a tested negative"
                if s == NO_LOGS else
                f" — {logs_unknown_words(f['stores'])}, so NOT a tested negative"
                if s == LOGS_UNKNOWN else
                " — 0 rows from a query that did not run as written, so not evidence of absence"
                if s == VOID else
                f" — {shown} of {total} matched row(s) shown"
                if isinstance(total, int) and total > shown else
                f" — {shown} row(s)" if shown else " — no rows")
        out.append(f"- `{inline(f.get('name') or f.get('query') or 'query')}`{span}")
    if more:
        out.append(f"- …{more} more retrieval(s), each in §11 of the Final Incident Report")
    return "\n".join(out) + "\n"


def _not_determined_md(what: str, context: list | None = None, synthesis: str = "",
                       findings: list | None = None, unconcluded: bool = False) -> str:
    """An absent field, stated as absent — never dressed as a conclusion.

    Two absences, and they used to print the same sentence. A case where the agents produced nothing
    at all, and a case where they reasoned but filled in no structured field, are different facts:
    the second one HOLDS the reasoning, and telling its reader "the automated analysis produced no
    root cause" is false about a case whose own note carries one. Measured on case #265, where VERA
    ran out of iterations without emitting a report and sections 8, 9 and 14.2 each declared nothing
    had been produced, while `Kira — Findings & Synthesis` on the same case named the obfuscated
    PowerShell, the account it ran as and the two webshell paths, cited to an evidence file.

    The marker still LEADS either way. That is the guarantee — an analyst sees the absence of an
    adjudicated field before they read anything else, and the quality grader goes on counting the
    field as unanswered, which it is. What changes is that the reasoning stops being hidden by the
    sentence describing its absence.

    `unconcluded` is the third absence: the investigation SAID it reached no conclusion (`conclusion`),
    so the field is not merely unfilled — nothing could fill it, and the notice heading the report
    says why.
    """
    if unconcluded:
        out = [f"**{NOT_DETERMINED_MARK}** — this investigation reached no conclusion (the notice at "
               f"the top of this report says why), so no {what} is established here. Nothing below "
               f"this line is a conclusion."]
    elif (synthesis or "").strip():
        out = [f"**{NOT_DETERMINED_MARK}** — no {what} was recorded as a finding, so nothing here "
               f"is an adjudicated {what}. The case does carry the agents' own synthesis, and it is "
               f"reproduced below rather than left for the reader to find."]
    else:
        out = [f"**{NOT_DETERMINED_MARK}** — the automated analysis produced no {what} for this "
               f"case. Nothing below this line is a conclusion."]
    ctx = [c for c in (context or []) if c]
    if ctx:
        out.append("_What the case does carry, as raw material for the analyst:_")
        out.extend(ctx)
    if (synthesis or "").strip():
        body = _narrative_md({}, synthesis)
        if body:
            out.append(f"_From the agents' synthesis — a narrative, not a verdict; the note "
                       f"**Kira — Findings & Synthesis** is the full text:_\n\n{body}")
    return "\n\n".join(out) + _attempted_md(findings)


_TEST_SURVIVED, _TEST_REFUTED, _TEST_NOT_RUN = hypotheses.OUTCOMES


def _quoted(text) -> str:
    """Plan text or a query as QUOTED material, never asserted: a fenced block, indented to sit inside
    a numbered step. A refutation condition names what would show a reading false, and when the
    reading survives that is exactly what no row contains — inline, the groundedness grade would read
    it as an indicator the report asserts with no evidence. `vera_agent._refutation_md` fences its
    query for the same reason. A fence inside the text is broken so it cannot close this one early."""
    body = str(text or "").replace("```", "'''")
    return "\n".join(["   ```text", *("   " + ln for ln in body.splitlines()), "   ```"])


def _competing_readings(report: dict, readings: list | None) -> list:
    """The competing readings in Kira's ranking, as `hypotheses.normalise` dicts, plus the one the deep
    dive was held to when the plan handed here does not name it — a deep dive carried from an earlier
    run keeps the hypothesis its task was opened with. That one's `benign` is None: the refutation
    block does not carry it, and a reading's side is not guessed."""
    hyps = hypotheses.normalise({"hypotheses": list(readings or [])})
    ref = report.get("refutation") if isinstance(report.get("refutation"), dict) else {}
    rid = hypotheses._text(ref.get("hypothesis"))
    if rid and hypotheses._text(ref.get("claim")) and rid not in {h["id"] for h in hyps}:
        carried = hypotheses.normalise({"hypotheses": [{"id": rid, "claim": ref.get("claim")}]})
        hyps = [dict(carried[0], benign=None)] + hyps
    return hyps


def _readings_md(report: dict, readings: list | None) -> str:
    """§8 on a case with no conclusion: the explanations the investigation weighed, none established."""
    hyps = _competing_readings(report, readings)
    if not hyps:
        return "_Kira's plan named no competing readings for this case, and none is supplied here._"
    ref = report.get("refutation") if isinstance(report.get("refutation"), dict) else {}
    rid = hypotheses._text(ref.get("hypothesis"))
    rows = ["**The competing readings this investigation weighed** — Kira's ranking, most likely "
            "first. The deep dive established none of them:", "",
            "| id | reading | benign | refutation test |", "|---|---|---|---|"]
    for h in hyps:
        side = "—" if h["benign"] is None else ("yes" if h["benign"] else "no")
        test = ("—" if h["id"] != rid else
                f"{ref.get('outcome')} — the query was refused and not run"
                if ref.get("error_kind") == _ENTITY_NOT_IN_CASE else
                f"{ref.get('outcome')} — the query failed" if _ran_error(ref) else
                f"{ref.get('outcome')} — {int(ref.get('rows') or 0)} row(s)")
        rows.append("| " + " | ".join(cell(v) for v in (h["id"], h["claim"], side, test)) + " |")
    return "\n".join(rows)


_ENTITY_NOT_IN_CASE = "entity-not-in-case"


def _ran_error(r: dict) -> str:
    """Why a query on the deep dive's `ran` list returned nothing to judge — its `error`, else its
    `error_kind` — or "" when it answered."""
    return " ".join(str(r.get("error") or r.get("error_kind") or "").split())


def ran_rows(r: dict) -> str:
    """What one query on the deep dive's `ran` list returned: its rows, or why there are none. A
    refused or failed query returned nothing, and a 0 beside it reads as a query that ran and matched
    nothing. `vera_agent._ran_rows` states the same entry on VERA's note from the same fields, and a
    test holds the two to one wording."""
    if r.get("error_kind") == _ENTITY_NOT_IN_CASE:
        return f"REFUSED, not run ({_ENTITY_NOT_IN_CASE})"
    why = _ran_error(r)
    return f"error: {inline(why)}" if why else f"{int(r.get('rows') or 0)} row(s)"


def _refutation_step(ref: dict, lead: dict) -> str:
    """The step the refutation gate left open on the leading reading, or "" when it closed it. Five
    ways to leave it open, each with its own repair: the test query failed, it ran and was never
    judged, queries ran and none was tagged as the test, every query attempted was refused or
    failed, or no query ran at all.

    A tagged test is `query` OR `kind` — the predicate `vera_agent._refutation_md` uses, since an
    `entity_context` on "" is a test with no query text. The untagged queries are quoted for the
    analyst to judge: "never ran" over queries that ran hides exactly the ones that may have been
    the test."""
    hid, outcome = lead["id"], ref.get("outcome")
    if outcome in (_TEST_SURVIVED, _TEST_REFUTED):
        return ""
    if lead.get("refuted_if"):
        cond = f"{hid} is refuted if the rows show:\n\n{_quoted(lead['refuted_if'])}"
    else:
        cond = (f"The plan states no refutation condition for {hid}, so none can be run as written — "
                f"state what would show it false first.")
    query = (f"\n\n   The query, as it ran:\n\n{_quoted(ref['query'])}"
             if ref.get("query") else "")
    claim = inline(lead.get("claim"))
    if ref.get("error"):
        return (f"**Repair and re-run the refutation query on {hid}** ({claim}) — it failed: "
                f"`{inline(ref['error'])}`. {cond}{query}")
    if ref.get("query") or ref.get("kind"):
        return (f"**Judge the refutation test the deep dive ran on {hid} and never judged** ({claim}) "
                f"— it returned {int(ref.get('rows') or 0)} row(s). {cond}{query}")
    ran = [r for r in (ref.get("ran") or []) if isinstance(r, dict)]
    if not ran:
        return (f"**Run the refutation test on {hid}, which the deep dive never ran** ({claim}). "
                f"{cond}")
    listed = "\n".join(
        f"[{r.get('kind')}{' · platform' if r.get('by') == 'platform' else ''} · {ran_rows(r)}] "
        + " ".join(str(r.get("query") or "").split())
        for r in ran)
    answered = sum(1 for r in ran if not _ran_error(r))
    failed = len(ran) - answered
    if not answered:
        return (f"**Run the refutation test on {hid}: the {len(ran)} "
                f"quer{'y' if len(ran) == 1 else 'ies'} the deep dive attempted "
                f"{'was' if len(ran) == 1 else 'were'} refused or failed, so none returned rows to "
                f"judge** ({claim}). {cond}"
                f"\n\n   The queries attempted:\n\n{_quoted(listed)}")
    return (f"**Judge the {answered} quer{'y' if answered == 1 else 'ies'} the deep dive ran on "
            f"{hid}: none was tagged as the refutation test** ({claim}). If one of them tests the "
            f"condition below, its rows settle {hid}; if none does, run that test. "
            + (f"{failed} more {'was' if failed == 1 else 'were'} refused or failed and returned "
               f"nothing to judge. " if failed else "")
            + f"{cond}\n\n   The queries "
            + ("attempted" if failed else "that ran") + f":\n\n{_quoted(listed)}")


def _next_steps(report: dict, readings: list | None) -> list:
    """What would settle a case that reached no conclusion — built only from what this run holds.

    The refutation test the deep dive was held to comes first when it was left open, then each
    competing reading that states an observable test, in Kira's ranking. A reading the refutation test
    already judged is not re-listed, and one stating neither what it predicts nor what refutes it
    offers no test and is left out rather than padded. An empty list is an honest answer: the caller
    then says nothing here is determined."""
    hyps = _competing_readings(report, readings)
    ref = report.get("refutation") if isinstance(report.get("refutation"), dict) else {}
    rid = hypotheses._text(ref.get("hypothesis"))
    steps, covered = [], set()
    lead = next((h for h in hyps if h["id"] == rid), None)
    if lead:
        covered.add(rid)
        first = _refutation_step(ref, lead)
        steps += [first] if first else []
    for h in hyps:
        if h["id"] in covered or not (h["predicts"] or h["refuted_if"]):
            continue
        side = "" if h["benign"] is None else ("benign " if h["benign"] else "malicious ")
        test = "\n".join(([f"if true, the logs show: {h['predicts']}"] if h["predicts"] else [])
                         + ([f"ruled out if: {h['refuted_if']}"] if h["refuted_if"] else []))
        steps.append(f"**Test {h['id']}**, the {side}reading ({inline(h['claim'])}):"
                     f"\n\n{_quoted(test)}")
    return steps


def _found_steps(view: dict | None) -> list:
    """What code recommends from what was found, each cited by construction: closing the established way in (`[RC]`),
    and removing the items of §14.3 (`[E…]`). [] with no reading handed in, or nothing found."""
    if not view:
        return []
    close = incident_report.closing_steps(view["root_cause"])
    found = view["items"]
    ids = ", ".join(i["id"] for i in found)
    steps = [f"- {c}" for c in close] + ([f"- Remove or rotate each item of the eradication list (§14.3) [{ids}]"]
                                         if found else [])
    return ["**From what was found:**\n" + "\n".join(steps)] if steps else []


def _unconcluded_recommendations_md(report: dict, readings: list | None, synthesis: str = "",
                                    findings: list | None = None, view: dict | None = None) -> str:
    """§14.2 on a case that reached no conclusion: the next steps, then the deep dive's own
    recommendations labelled as written without one. Nothing here is composed text standing in for
    content — with neither, the section says nothing was determined, and the grader counts it so."""
    steps = _next_steps(report, readings)
    items = report.get("recommendations") or report.get("lessons") or []
    items = [items] if isinstance(items, str) else [i for i in items if i]
    out = _found_steps(view)
    if steps:
        out.append("**Next steps — what would settle this case:**\n\n"
                   + "\n\n".join(f"{n}. {s}" for n, s in enumerate(steps, 1)))
    if items:
        out.append("**The deep dive's own recommendations** — written by a run that did not "
                   "finish, so each may assume a reading nothing above has confirmed:\n\n"
                   + "\n".join(f"- {i}" for i in items))
    if not out:
        return _not_determined_md("next step", None, synthesis, findings, unconcluded=True)
    return "\n\n".join(out)


def _no_conclusion_md(report: dict, synthesis: str = "") -> str:
    """The notice heading a report whose investigation reached no conclusion, with the reasons the
    report itself gives. `measure-agent-quality` reads `NO_CONCLUSION_MARK` here, above the first
    section, and grades such a report on its next steps alone."""
    c = conclusion(report, synthesis)
    if c["state"] != NO_CONCLUSION:
        return ""
    lines = [f"> ⚠ **{NO_CONCLUSION_MARK}** — {hypotheses.left_open(report)}", ">"]
    lines += [f"> {w}  " for w in c["reasons"]]
    lines += [">", "> §8 names the competing readings it weighed and §9 establishes no impact; "
                   "§14.2 lists what would settle it."]
    return "\n".join(lines) + "\n\n"


def _lessons_md(alert: dict, report: dict, synthesis: str = "", findings: list | None = None,
                readings: list | None = None, view: dict | None = None) -> str:
    """§14.2. `view`: what code recommends from what was found leads, and the report's recommendations arrive marked:
    each cites an item or the root cause, or says it does not (`incident_report.mark_recommendations`)."""
    if conclusion(report, synthesis)["state"] == NO_CONCLUSION:
        return _unconcluded_recommendations_md(report, readings, synthesis, findings, view)
    items = report.get("recommendations") or report.get("lessons") or []
    if isinstance(items, str):
        items = [items]
    lines = [f"- {i}" for i in items if i]
    found = _found_steps(view)
    if not lines and not found:
        return _not_determined_md("recommendations", None, synthesis, findings)
    return "\n\n".join(found + (["\n".join(lines)] if lines else []))


_BUILD_SHA_PATH = os.getenv("CODE_SHA_PATH", "/app/CODE_SHA")


@lru_cache(maxsize=1)
def build_sha() -> str:
    """The build this process is, or "" when the stamp is not readable.

    "" is a real answer and stays distinguishable from a build id: a reader must not present an
    unstamped document as one written by whatever build happens to be asking."""
    try:
        return Path(_BUILD_SHA_PATH).read_text(encoding="utf-8").strip()
    except OSError:
        return ""


BUILD_MARK = "aletheia-build"


def _build_footer_md() -> str:
    """One line, machine-readable, on every report the agents write."""
    sha = build_sha()
    return f"\n\n_`{BUILD_MARK}: {sha}` — the build that wrote this report._\n" if sha else ""


def _references_md(report: dict) -> str:
    out = [f"- {r}" for r in (report.get("references") or []) if r]
    for tech in (report.get("mitre") or {}).get("techniques") or []:
        path = str(tech).replace(".", "/")
        out.append(f"- ATT&CK `{tech}` — https://attack.mitre.org/techniques/{path}")
    return ("\n".join(out) or "_No references._") + _build_footer_md()


def _verdict_disposition(report: dict) -> tuple[str, str]:
    v = str(report.get("proposed_verdict") or report.get("verdict") or "REVIEW").upper()
    return v, {"TP": "confirmed a true-positive security incident",
               "FP": "assessed the activity as a false positive",
               "REVIEW": "flagged the activity for analyst review"}.get(v, "flagged for analyst review")


def _detected_md(alert: dict) -> str:
    """The sentence a report opens with: when, what, on which asset, for which tenant, from which
    control — the detection's facts, nothing the agents concluded."""
    at = entity_scope.seen_at(alert)
    _aa = source_systems.affected_asset(alert)
    asset = (_aa.get("host") or alert.get("entity_value") or alert.get("src_ip")
             or (f"an unidentified host behind `{_aa['sensor']}`" if _aa.get("sensor")
                 else "an in-scope asset"))
    user = f" (account `{alert['user_name']}`)" if alert.get("user_name") else ""
    try:
        _src = source_systems.for_kira(alert)
        _ctrls = _src.get("controls") or []
        if _ctrls:
            _v = (_src.get("vendors") or [None])[0]
            control = f"**{_ctrls[0]['system']}**" + (f" (`{_v}`)" if _v else "")
            if len(_ctrls) > 1:
                control += f" + {len(_ctrls) - 1} more control(s)"
        else:
            control = "an **unestablished source** (confirm from the raw log)"
    except Exception:
        control = "a security control"
    if alert.get("campaign") or str(alert.get("alert_type")) == "CAMPAIGN":
        members = alert.get("campaign_member_alerts") or []
        n = len(members) or len(alert.get("campaign_members") or []) or "several"
        reasons: list[str] = []
        for m in members if isinstance(members, list) else []:
            r = str((m.get("rule_description") or m.get("alert_type") or m.get("rule_id") or "")).strip()
            if r and r not in reasons:
                reasons.append(r)
        why = f"a **correlated attack campaign** — {n} related detections on `{asset}`"
        if reasons:
            named, more = capped(reasons, 4)
            why += (", driven by " + ", ".join(f"`{inline(r)}`" for r in named)
                    + (f" and {more} more" if more else ""))
    else:
        why = "**" + str(alert.get("rule_description") or alert.get("rule_id")
                         or alert.get("alert_type") or "a security detection") + "**"
    return (("At a time its record does not give" if at == "—" else f"On **{at}**")
            + f", the Aletheia SOC detected {why} on **`{asset}`**{user} for tenant "
            f"`{alert.get('tenant_id','—')}` (severity **{_sev_name(alert)}**), reported by "
            f"{control}.")


def _exec_summary_md(alert: dict, report: dict, synthesis: str, census: list | None = None) -> str:
    """Plain-language, stakeholder-facing paragraph — the way a big-tech IR report opens. `census` is
    the case's task census rows as the store holds them (`case_census`).

    The agent sentence is CONDITIONAL. `REVIEW` is `_verdict_disposition`'s DEFAULT for an empty
    report, so stating it unconditionally made a case whose orchestration never ran read as
    "TORA and VERA investigated and flagged this for review" — an investigation that did not happen.
    A verdict is only reported when the agents actually produced one.

    And a verdict is only stated as a DISPOSITION when the investigation reached one. REVIEW is also
    what a run that stopped short proposes, and "flagged the activity for analyst review" read that
    as a decision; `conclusion` knows it was not one and gives the reason the report records."""
    verdict, disp = _verdict_disposition(report)
    ended = conclusion(report, synthesis)
    have_agent_output = ended["state"] != NOT_INVESTIGATED
    detected = _detected_md(alert)
    if have_agent_output:
        cen = retrieval_census(census or [])
        zeros = _zero_outcomes(cen)
        naught = ("  ⚠ **On no retrieved evidence** — "
                  f"{cen['agent_tasks']} agent task(s) reported back and none returned a row"
                  + (f" ({zeros})" if zeros else "")
                  + (", so this disposition rests on the detection metadata and on the absence the "
                     "tested negative(s) establish over the stores they name — not on one "
                     "supporting row." if cen["tested_negative"] else
                     ", so this disposition rests on the detection metadata alone.")
                  if cen["agent_tasks"] and not cen["rows"] else "")
        outcome = (f"**{'did not finish' if verdict == 'TP' else 'reached no conclusion'}** (verdict `{verdict}`) — "
                   f"{inline(ended['reasons'][0])}" if ended["state"] == NO_CONCLUSION
                   else f"**{disp}** (verdict `{verdict}`).")
        parts = [detected + f" Automated triage (TORA) and deep-dive investigation (VERA), "
                            f"coordinated by Kira, {outcome}{naught}"]
    else:
        parts = [detected + " **The automated investigation has not produced a verdict for this "
                            "case.** The detection facts below come from the alert itself; "
                            "triage and the deep dive are still outstanding, so nothing here is an "
                            "agent conclusion. See the _Kira — Orchestration Error_ note and the "
                            "Timeline for the stop-point, and the Tasks tab for the IR checklist."]
    lead = _narrative_md(report, synthesis)
    if lead:
        parts.append(lead)
    recs = report.get("recommendations") or report.get("lessons") or []
    if isinstance(recs, str):
        recs = [recs]
    if recs and ended["state"] != NO_CONCLUSION:
        parts.append(f"**Immediate priority:** {inline(recs[0])}")
    return "\n\n".join(parts)


def _incident_status(tasks: list, verdict: str = "") -> str:
    """The banner an analyst reads first. It states a DISPOSITION, so it may only claim one it can
    see completed.

    This selected tasks by English substrings — `contain`, `eradicat`, `recover` — then required
    every SELECTED task to be Done. Two of the four response tasks this platform seeds,
    `[Response] Isolate host` and `[Response] Kill malicious process + remove persistence`, contain
    none of those words, so they were never selected and their state could not fail the test. A case
    whose only matching task was `[Response] Recover host`, marked Done, rendered
    "Resolved — containment/eradication/recovery complete" with the host never isolated.

    The taxonomy already exists and is the one `_case_complete` uses: response work is the
    `[Response]` prefix. Asking about the whole set cannot miss a member of it. `verdict` (`case_path.verdict_of`)
    leads: the agent task that writes this report is itself still open, and an undecided case is not a finished one.
    """
    resp, agent = [], []
    for t in tasks or []:
        title = str(t.get("task_title", ""))
        done = str(t.get("task_status", "")).lower() == "done"
        (resp if task_kind.is_response(title) else agent).append(done)
    if resp and all(resp):
        return "**Resolved** — every response task on this case is complete"
    if verdict in ("FP", "REVIEW"):
        return case_path.standing(verdict, tasks)
    if verdict or (agent and all(agent)):
        return (case_path.STANDING.get(verdict, "**Investigation complete**") + " — response actions pending"
                + (f" ({sum(1 for d in resp if not d)} of {len(resp)} outstanding)" if resp else ""))
    return "**In progress** — under active investigation"


def _incident_type(alert: dict, report: dict) -> str:
    tac = " ".join(str(t).lower() for t in (report.get("mitre") or {}).get("tactics") or [])
    for needle, label in (("exfil", "Data exfiltration"), ("ta0010", "Data exfiltration"),
                          ("impact", "Ransomware / destructive"), ("ta0040", "Ransomware / destructive"),
                          ("credential", "Credential access / theft"), ("ta0006", "Credential access / theft"),
                          ("lateral", "Lateral movement"), ("ta0008", "Lateral movement"),
                          ("privilege", "Privilege escalation"), ("ta0004", "Privilege escalation")):
        if needle in tac:
            return label
    return playbooks.behavior_label(alert)


def _asset_cell(alert: dict) -> str:
    """The affected asset for a table cell — the host the incident is ABOUT, with the reporting
    appliance named separately rather than in its place (`source_systems.affected_asset`)."""
    a = source_systems.affected_asset(alert)
    host, sensor = a.get("host"), a.get("sensor")
    if host:
        cell = f"{host}"
        if sensor:
            cell += f" _(reported by `{sensor}`, which is the sensor — not an affected host)_"
        return cell
    if sensor:
        return (f"**unidentified** — `{sensor}` is the reporting appliance only; no on-host "
                f"telemetry for this activity reached the platform")
    return str(alert.get("entity_value") or "—")


def _classification_md(alert: dict, report: dict, tasks: list, opening: bool = False) -> str:
    """`opening`: the Summary's, written once at creation — without the two rows that change later
    (the current status and the AI verdict), which it could never update."""
    verdict, _ = _verdict_disposition(report)
    at = entity_scope.seen_at(alert)
    affected = _asset_cell(alert)
    if incident_keys.accounts_md(alert):
        affected += f" · account {incident_keys.accounts_md(alert)}"
    net = f"`{alert.get('src_ip','—')}`" + (f" → `{alert['dst_ip']}`" if alert.get("dst_ip") else "")
    rows = [
        ("Client / Tenant", f"`{alert.get('tenant_id','—')}`"),
        ("Incident type", _incident_type(alert, report)),
        ("Severity", f"**{_sev_name(alert)}**"),
        ("Current status", _incident_status(tasks, case_path.verdict_of(report))),
        ("AI verdict", f"`{verdict}`"),
        ("First observed / detected", "Unknown" if at == "—" else f"`{at}`"),
        ("Detection source", case_origin.engine(alert)),
        ("Detection rule", f"`{alert.get('rule_id') or alert.get('alert_type','—')}`"),
        ("Affected asset(s)", affected),
        ("Network", net),
    ]
    if opening:
        rows = [r for r in rows if r[0] not in ("Current status", "AI verdict")]
    return "| Field | Value |\n|---|---|\n" + "\n".join(f"| {k} | {v} |" for k, v in rows)


def _checks_line(tasks: list, census: list | None) -> str:
    """What the playbook checks did on the case, as §6 says it: the check units the store answered,
    with rows and tested negative, on how many `[TORA] [checks <playbook>]` tasks; "" when the case ran none."""
    units = [r for r in census or [] if task_kind.is_unit_key(r.get("task_id"))]
    held = [t for t in tasks or [] if task_kind.checks_domain(t.get("task_title"))]
    if not units and not held:
        return ""
    rows = sum(1 for r in units if int(r.get("rows") or 0))
    neg = sum(1 for r in units if not int(r.get("rows") or 0) and r.get("tested_negative"))
    return (f" · playbook checks: {len(units)} unit(s) answered ({rows} with rows, {neg} tested negative) on "
            f"{len(held)} `{task_kind.CHECKS_HEAD}…]` task(s), one per playbook")


def _ir_progress_md(alert: dict, tasks: list, done: bool | None = None, census: list | None = None,
                    verdict: str = "") -> str:
    """The incident-handling phase board — status derived from the seeded tasks and
    the actual agent completion. `done` = the agents produced findings; when False/None, Triage is
    NOT reported complete, so the board never claims a triage that did not happen (a stalled case
    must read as stalled, not as finished). `census`: the case's census rows, which say what the playbook
    checks answered — one task per playbook holds their table, and the store each unit's answer. `verdict`: the one this
    report gives, which each phase follows (`case_path`)."""
    def _status(sel, phase="", agents=False):
        def _in(t):
            title = str(t.get("task_title", ""))
            if task_kind.is_response(title):
                return bool(phase) and response_actions.phase_of(task_kind.after_prefix(title)) == phase
            return agents if task_kind.is_agent_work(title) else any(s in title.lower() for s in sel)
        rel = [t for t in (tasks or []) if _in(t)]
        if not rel:
            return "⬜ Not started"
        st = [str(t.get("task_status", "")).lower() for t in rel]
        if all(s == "done" for s in st):
            return "✅ Complete"
        return "🟡 In progress" if any(s in ("in progress", "done") for s in st) else "⬜ Pending"
    agents_ran = bool(done) or any(str(t.get("task_status", "")).lower() == "done"
                                   and task_kind.is_agent_work(t.get("task_title"))
                                   for t in (tasks or []))
    triage = ("✅ Complete", "TORA L1 triage + Kira orchestration") if agents_ran else \
             ("🟡 Pending", "agents not yet complete — investigate manually from the Tasks tab")
    def _response(sel, phase):
        st = _status(sel, phase)
        return case_path.response_status(st, verdict, "Complete" in st or "progress" in st)
    phases = [
        ("1. Detection", "✅ Complete",
         f"`{alert.get('rule_id') or alert.get('alert_type','—')}` via {case_origin.engine(alert)}"),
        ("2. Triage", triage[0], triage[1]),
        ("3. Investigation",
         case_path.investigated(_status(("session", "login", "lateral", "entity"), agents=True), verdict,
                                sum(task_kind.is_agent_work(t.get("task_title")) and str(t.get("task_status")).lower() == "to do"
                                    for t in tasks or [])),
         "VERA deep-dive + TORA micro-analyses" + _checks_line(tasks, census)),
        ("4. Containment", _response(("contain", "isolate", "block"), "containment"),
         "Isolate host / block indicators"),
        ("5. Eradication", _response(("eradicat", "remov", "clean"), "eradication"),
         "Remove attacker artefacts & access"),
        ("6. Recovery", _response(("recover", "restore"), "recovery"), "Restore to a known-good state"),
        ("7. Lessons Learned", _status(("lesson",), "lessons"), "Post-incident review"),
    ]
    return "| Phase | Status | Notes |\n|---|---|---|\n" + \
        "\n".join(f"| {p} | {s} | {n} |" for p, s, n in phases)


def _cut_short_md(report: dict) -> str:
    """A report stopped at its budget says so, at the top, where a reader starts.

    The deep dive returns what it had established when its wall-clock budget ran out — which is the
    right answer, and far better than the empty report that used to reach this renderer and come
    back as three headings of fixed text. But a document that was cut short and does not say so is
    the same defect one layer along: the reader cannot tell an absent section from an uninvestigated
    one. The agent writes `cut_short`; this is the only place it is rendered.
    """
    why = str((report or {}).get("cut_short") or "").strip()
    if not why:
        return ""
    return (f"\n> **⚠ THIS INVESTIGATION WAS CUT SHORT.** {inline(why)}\n>\n"
            f"> Sections below report what was established before the cut. An empty section means "
            f"it was not investigated — it is not a negative finding.\n\n")


def _unconfirmed_md(report: dict, field: str) -> list:
    """The deep dive's own text for `field` on a run that reached no conclusion — kept, and labelled as
    what it is. Printed under the heading as the finding, it was the defect: the refutation gate stops
    a report that proposed a verdict, and that report still carries the model's root cause."""
    said = str(report.get(field) or "").strip()
    return [f"_The deep dive's own {field.replace('_', ' ')}, written by a run that reached no "
            f"conclusion — unconfirmed:_ {said}"] if said else []


def _root_cause_md(alert: dict, report: dict, synthesis: str, findings: list | None = None,
                   readings: list | None = None, view: dict | None = None) -> str:
    """§8. `view` (`incident_report.read`) leads it, mandatory: the root cause or what is missing, the kill chain by
    event time and the stages not seen, then what the investigation wrote, each sentence held to the stored lines."""
    rc = str(report.get("root_cause") or "").strip()
    unconcluded = conclusion(report, synthesis)["state"] == NO_CONCLUSION
    head = incident_report.root_cause_md(view) + "\n\n" if view else ""
    if rc and not unconcluded:
        return head + (incident_report.claim_md(view) if view else rc)
    if view and not unconcluded and view["root_cause"]["state"] == incident_report.ESTABLISHED:
        return head.rstrip()
    tl = report.get("timeline") or []
    first = ""
    if tl:
        e = tl[0]
        first = (e.get("title") or e.get("detail") or "") if isinstance(e, dict) else str(e)
    tactics = ", ".join(f"`{t}`" for t in (report.get("mitre") or {}).get("tactics") or []) or "—"
    ctx = []
    if first:
        ctx.append(f"**Earliest observed activity:** {inline(first)}")
    ctx.append(f"**Observed ATT&CK tactics (entry → objective):** {tactics}")
    ctx.append(f"**Triggering detection:** `{alert.get('rule_id') or alert.get('alert_type','—')}` on "
               f"`{alert.get('hostname') or alert.get('src_ip','—')}`")
    if unconcluded:
        cited = [incident_report.claim_lines_md(view)] if view else []
        ctx = [_readings_md(report, readings)] + _unconfirmed_md(report, "root_cause") + [c for c in cited if c] + ctx
    return head + _not_determined_md("root cause", ctx, synthesis, findings, unconcluded)


def _impact_md(alert: dict, report: dict, synthesis: str = "",
               findings: list | None = None) -> str:
    im = str(report.get("impact") or "").strip()
    unconcluded = conclusion(report, synthesis)["state"] == NO_CONCLUSION
    if im and not unconcluded:
        return im
    scope = ("Campaign — multiple related detections"
             if str(alert.get("rule_id") or alert.get("alert_type", "")).startswith("campaign")
             or alert.get("entity_kind") else "Single detection")
    rows = [
        ("Affected host(s)", _asset_cell(alert)),
        ("Affected account(s)", incident_keys.accounts_md(alert) or "—"),
        ("Severity", f"**{_sev_name(alert)}**"),
        ("Scope", scope),
        ("Objective at risk", "See ATT&CK tactics (e.g. exfiltration / impact) + the IOC table"),
    ]
    own = _unconfirmed_md(report, "impact") if unconcluded else []
    return _not_determined_md("impact assessment", own + [
        "| Dimension | From the alert |\n|---|---|\n"
        + "\n".join(f"| {k} | {v} |" for k, v in rows)], synthesis, findings, unconcluded)


SOURCE_WORDS = {
    "kira_ch":          "ClickHouse, using the query on this task",
    "vera_ch_sql":      "ClickHouse, by a statement VERA's deep dive wrote",
    "vera_entity_context": "the entity baseline (ClickHouse), looked up by VERA's deep dive",
    "vera_ch_sql_floor": "ClickHouse, by the platform's evidence floor on VERA's deep dive — "
                         "the alert's own entities, not a query the model wrote",
    "vera_ch_sql_platform": "ClickHouse, by the platform re-running a zero-row statement of VERA's "
                            "over the incident window — not the model's own",
}


def _evidence_md(alert: dict, report: dict, findings: list | None = None) -> str:
    """Section 11 — the evidence itself, not a note saying where it is.

    This section used to be one sentence pointing at the evidence notes and the Timeline tab. That
    made the document a reader treats as the RECORD of the incident the one document with no query
    in it, no grouping and no sample row: the reader is told the proof exists somewhere else. A
    report that cites its own sources is a different artefact from one that names a filing cabinet.

    Built from the SAME findings the synthesis was given, so the report and the tasks cannot
    disagree about what was retrieved. Pure — the findings are passed in."""
    blocks, back, void, no_logs, noted = [], [], [], [], False
    for f in (findings or []):
        if not isinstance(f, dict) or f.get("error"):
            continue
        q = str(f.get("query") or "").strip()
        state = retrieval_state(f)
        if state == HANDED_BACK:
            back.append(f"- {_handed_back_md(f)} — {handed_back_words(f['query_rejected'])}")
            continue
        if state == VOID:
            void.append(f"- `{inline(q or 'query')}` — {void_words(f)}")
            continue
        if state == NO_LOGS:
            no_logs.append(f"- `{inline(q or 'query')}` — {no_logs_words(f['stores'])}")
            continue
        if state == LOGS_UNKNOWN:
            no_logs.append(f"- `{inline(q or 'query')}` — {logs_unknown_words(f['stores'])}")
            continue
        if not q:
            continue
        legs = (no_logs_legs_words(f["stores"]) + void_legs_words(f["stores"], said=False)) \
            if state == TESTED_NEGATIVE else ""
        head = [f"**Query:** `{inline(q)}`",
                f"— **{tested_negative_words(f['stores'])}**, a tested negative"
                + (f".{legs}" if legs else "")
                if state == TESTED_NEGATIVE else
                f"— answered by {SOURCE_WORDS.get(str(f.get('qsrc') or ''), f.get('qsrc') or 'the platform')}"
                + (f", **{f['hits']}** row(s)" if isinstance(f.get("hits"), int) else "")
                + (f"; {f['context']}" if f.get("context") else "")]
        rows = [r for r in (f.get("rows") or []) if isinstance(r, dict)][:REPORT_ROWS_PER_FINDING]
        body = ""
        _ef = f.get("evidence_file") if isinstance(f.get("evidence_file"), dict) else {}
        _fname = str(_ef.get("name") or "").strip()
        _note = "" if _fname else str(f.get("evidence_note") or "").strip()
        _more = len(_ef.get("parts") or []) - 1 if isinstance(_ef.get("parts"), list) else 0
        _where = (f"the rest are in `{_fname}`"
                  + (f" and its {_more} further part(s)" if _more > 0 else "")
                  + " on the Evidences tab" if _fname
                  else f"the rows retrieved are on the **{_note}** note" if _note
                  else "the rest are on the Evidences tab")
        if rows:
            more = (f" _(the first {len(rows)} of {f['hits']}; {_where})_"
                    if isinstance(f.get("hits"), int) and f["hits"] > len(rows) else "")
            noted = noted or bool(more and _note)
            body = f"**The rows this rests on**{more}:\n\n" + _hits_table(rows, limit=len(rows))
        elif _fname:
            body = (f"The rows this rests on were not read back into this report; they are in "
                    f"`{_fname}` on the Evidences tab.")
        if not body and state == TESTED_NEGATIVE:
            body = ("\n".join(f"- {_store_words(s)}: `{inline(s.get('statement'))}` — "
                              + (f"NOT CHECKED ({s['why_code']}) — {inline(_void(s))}"
                                 if s.get("why_code") else
                                 f"{int(s.get('rows') or 0)} row(s)"
                                 + (f", NOT run as written ({inline(_void(s))}), so not "
                                    f"evidence of absence" if _void(s) else ""))
                              for s in _stores_asked(f["stores"]))
                    + ("\n\n_The query ran as written only on the store(s) in the heading and "
                       "matched nothing there: absence over those and this window, not over a store "
                       "said apart beside it (one that ran something else, or counted none of the entities' "
                       "logs in the window), and not beyond them._" if legs else
                       "\n\n_The query ran as written on every store named and matched nothing: "
                       "absence over those stores and this window, not beyond them._"))
        if not body:
            body = ("_The result fitted one page, so there is no grouping to show — the page is the "
                    "whole result, not a sample of it._")
        blocks.append(" ".join(head) + "\n\n" + body)
    kept, used, dropped = [], 0, 0
    for b in blocks:
        if used + len(b) > EVIDENCE_SECTION_MAX and kept:
            dropped += 1
            continue
        kept.append(b); used += len(b)
    blocks = kept
    if not blocks:
        lead = ("No successful retrieval carried a query on this case, so this section has no rows "
                "to show" + (" — what was asked, and why it is not evidence, follows"
                             if back or void or no_logs else "")
                + ". That is a finding about the investigation, not about the estate.\n\n")
    else:
        lead = (f"The {len(blocks)} retrieval(s) below are the evidence this report rests on: the "
                f"query as it ran, **the log rows it returned**, and how they group. Every assertion "
                f"in the sections above is checkable against these lines. The complete row set for "
                f"each is on the **Evidences** tab as an NDJSON file with a sha256"
                + ("; a retrieval with no file names the note its rows are on" if noted else "")
                + ".\n\n")
    tail = ("" if not dropped else
            f"\n\n_{dropped} further retrieval(s) are not shown here — this section is bounded at "
            f"{EVIDENCE_SECTION_MAX:,} characters so the sections after it survive. All of them are "
            f"on the evidence notes and in full on the **Evidences** tab._")
    apart = ("so none is among the retrievals below" if blocks else "so none of them is evidence")

    def _listed(items: list) -> str:
        shown, more = capped(items, 8)
        return ("\n".join(shown) + (f"\n- _… {more} more, on the task board_" if more else "")
                + "\n\n")

    handed = ("" if not back else
              f"**Handed back — not evidence.** {len(back)} quer(ies) could not answer as written "
              f"and nothing ran in their place, {apart}:\n\n" + _listed(back))
    voided = ("" if not void else
              f"**Not run as written — not evidence.** {len(void)} quer(ies) ran as something other "
              f"than what was written and matched nothing, so their zero is not evidence of "
              f"absence, {apart}:\n\n" + _listed(void))
    unlogged = ("" if not no_logs else
                f"**No entity logs in store, or none counted — not evidence.** {len(no_logs)} quer(ies) ran "
                f"as written against store(s) holding 0 log records for this case's entities, or that counted "
                f"none of them, so their zero is missing or UNKNOWN telemetry rather than absence of activity, "
                f"{apart}:\n\n" + _listed(no_logs))
    return (lead + handed + voided + unlogged + "\n\n---\n\n".join(blocks) + tail
            + ("\n\n" if blocks else "")
            + "**Triggering event (anchor):**\n" + _logs_md(alert))


_MAP_REL = (
    ("contacted (C2 / network)", ("ip-dst", "ipv4", "ipv6", "domain", "fqdn", "url", "uri",
                                  "c2", "hostname-c2", "network", "ip")),
    ("dropped / loaded",         ("sha256", "sha1", "md5", "hash", "filename", "filepath",
                                  "filehash", "file", "path", "artifact", "mutex", "regkey",
                                  "registry")),
    ("used account",             ("account", "user", "username", "email", "mailbox")),
)


def _map_rel_for(ioc_type: str) -> str:
    t = (ioc_type or "").strip().lower()
    for rel, kinds in _MAP_REL:
        if any(k in t for k in kinds):
            return rel
    return "associated with"


def _attack_map_md(alert: dict, report: dict) -> str:
    """A grounded attack map for the Final Report — the incident drawn as entities + directed
    relationships (origin → affected asset → identity → activity → C2 / artifacts), built
    deterministically from the alert entities and the report's IOCs (plus, for a campaign, each
    member's pivot onto the correlated hub). Rendered TWO ways: a Source|Relationship|Target table
    that renders everywhere (IRIS v2.4.27 notes do NOT render mermaid), and a collapsed Mermaid
    flowchart that renders on export / in a Mermaid-capable viewer. The live case **Graph** tab is
    the interactive version (enrich_case links the same nodes). Pure/testable — no I/O."""
    asset = alert.get("hostname") or alert.get("dst_ip") or alert.get("entity_value")
    src, user, proc = alert.get("src_ip"), alert.get("user_name"), alert.get("process_name")
    known = {str(x) for x in (asset, src, user) if x}

    edges: list = []
    if src and asset:
        edges.append((src, "source IP", "connected to", asset, "asset"))
    if user and asset:
        edges.append((user, "account", "authenticated on", asset, "asset"))
    if asset and proc:
        edges.append((asset, "asset", "executed", proc, "process"))
    anchor = asset or user or src or "incident"
    anchor_kind = "asset" if anchor == asset else ("account" if anchor == user else "entity")
    for ioc in (report.get("iocs") or []):
        if not isinstance(ioc, dict):
            continue
        v = str(ioc.get("value") or "").strip()
        if not v or v in known:
            continue
        t = ioc_type_of(v, alert)
        edges.append((anchor, anchor_kind, _map_rel_for(t), v, t))
    if alert.get("campaign"):
        hub = alert.get("entity_value")
        for m in (alert.get("campaign_member_alerts") or []):
            if not isinstance(m, dict):
                continue
            for f, kind in (("src_ip", "source IP"), ("hostname", "asset"), ("user_name", "account")):
                mv = m.get(f)
                if mv and hub and str(mv) != str(hub):
                    edges.append((str(mv), kind, "pivots to", str(hub), alert.get("entity_kind") or "hub"))

    seen, uniq = set(), []
    for e in edges:
        k = (str(e[0]), e[2], str(e[3]))
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    if not uniq:
        return ("_Not enough correlated entities to draw an attack map — the alert carries a single "
                "entity and no related IOCs were extracted. The case **Graph** tab fills in as the "
                "investigation adds nodes._")

    table = ("| Source | Relationship | Target |\n|---|---|---|\n"
             + "\n".join(f"| `{s}` _({sk})_ | {rel} | `{t}` _({tk})_ |"
                         for (s, sk, rel, t, tk) in uniq[:_ATTACK_MAP_ROWS]))
    if len(uniq) > _ATTACK_MAP_ROWS:
        table += (f"\n\n_… {len(uniq) - _ATTACK_MAP_ROWS} further relationship(s) not listed; the "
                  f"case **Graph** tab holds them all._")

    ids: dict = {}
    shaped: set = set()

    def _node(kind: str, label: str) -> str:
        lab = str(label).replace('"', "'").replace("\\", "/")
        i = ids.setdefault(lab, "n%d" % len(ids))
        if i in shaped:
            return i
        shaped.add(i)
        if "source" in kind:
            return f'{i}{{{{"{lab}"}}}}'
        if kind == "asset":
            return f'{i}["{lab}"]'
        return f'{i}(["{lab}"])'

    def _rel(r: str) -> str:
        return str(r).replace("|", "/").replace('"', "'").replace("(", "").replace(")", "")

    lines = ["flowchart LR"]
    for (s, sk, rel, t, tk) in uniq[:_ATTACK_MAP_EDGES]:
        lines.append(f"  {_node(sk, s)} -->|{_rel(rel)}| {_node(tk, t)}")
    mermaid = "```mermaid\n" + "\n".join(lines) + "\n```"
    if len(uniq) > _ATTACK_MAP_EDGES:
        mermaid += (f"\n\n_… {len(uniq) - _ATTACK_MAP_EDGES} further relationship(s) not drawn; the "
                    f"table above is complete._")

    return (table + "\n\n"
            + "<details><summary>Attack map (Mermaid diagram — renders on export / in a Mermaid "
              "viewer; the live case <b>Graph</b> tab is the interactive version)</summary>\n\n"
            + mermaid + "\n</details>")


def _final_report_provenance(report: dict | None, synthesis: str) -> str:
    """The one line at the top that says where this document came from.

    It used to assert "Auto-composed from the TORA/VERA findings" unconditionally. Measured on a live
    case: `VERA Investigation` held nothing but `Tactics: _none_ · Rationale: _n/a_`, no
    `VERA — Evidence & Tool Results` note existed at all, and this note was still **18 459 characters**
    of executive summary naming 15 indicators — which is exactly what the groundedness grade flags. The
    report note is the document an analyst reads as investigated conclusions, so it says so itself.
    """
    if _agents_ran(report, synthesis):
        return ("_Auto-composed from the TORA/VERA findings; analyst-reviewable. Confidential — for "
                "the named client._\n\n")
    return ("> ⚠ **NOT INVESTIGATED — the automated agents produced no findings for this case.**\n"
            "> Everything below is composed from the ALERT and from correlation metadata only: no\n"
            "> query was run, no evidence was retrieved, and any indicator named here comes from the\n"
            "> alert rather than from an investigation. Treat this as an intake brief, not a verdict,\n"
            "> and take the case over by hand.\n\n"
            "_Confidential — for the named client._\n\n")


_TABLE_WORDS = {"events": "the event lake", "processes": "the process rollup",
                "alerts": "the alert stream"}
_PROSE_FIELDS = ("summary", "rationale", "root_cause", "impact", "narrative", "conclusion")
_TABLE_TOKEN = re.compile(r"(?:\bthe\s+)?`?\{(" + "|".join(_TABLE_WORDS) + r")\}`?(?:\s+table\b)?",
                          re.I)


def _humanise(text: str) -> str:
    return _TABLE_TOKEN.sub(lambda m: _TABLE_WORDS[m.group(1).lower()], text)


def humanise_report(report: dict | None) -> dict:
    """A copy of `report` with table placeholders replaced in its PROSE fields. Pure."""
    if not isinstance(report, dict):
        return {}
    out = dict(report)
    for k in _PROSE_FIELDS:
        if isinstance(out.get(k), str) and out[k]:
            out[k] = _humanise(out[k])
    if isinstance(out.get("recommendations"), list):
        out["recommendations"] = [_humanise(r) if isinstance(r, str) else r
                                  for r in out["recommendations"]]
    return out


def render_final_report(alert: dict, report: dict | None, tasks: list, synthesis: str = "",
                        findings: list | None = None, readings: list | None = None,
                        census: list | None = None, same_host: dict | None = None,
                        checks: dict | None = None, cited: list | None = None, kept: dict | None = None) -> str:
    """Customer-facing Security Incident Report in the big-tech DFIR house style
    (Executive Summary → Classification → IR Progress → Timeline → Root Cause → Impact → IOC →
    Evidence → ATT&CK/Kill-Chain → Remediation & Recommendations → References). Pure/testable —
    no I/O; every section degrades gracefully on a thin report.

    `readings` are the competing hypotheses Kira's plan ranked (`hypotheses.discipline(...)
    ["hypotheses"]`). They are read only when `conclusion` says the investigation reached none: then
    §8 names them and §14.2 turns their tests into the next steps. `census`: the case's task census
    rows (`case_census`) — what the executive summary says was retrieved. `same_host`: the host view Kira was
    given (`host_incident`), its own section (`same_host_md`). A task a split returned to another case is not this
    incident's (`task_kind.returned`), and neither is its census row. `checks` (`checks.census`) says what each
    stage's checks answered, and `cited` holds the answers this run cited from other cases on the host: with the
    census and the findings' rows, what `incident_report.read` holds the root cause and the recommendations to.
    `kept`, a dict the caller gives, is filled with that reading, for `incident_report.provenance`."""
    report = humanise_report(report)
    gone = {int(t.get("id") or t.get("task_id") or 0) for t in tasks or [] if task_kind.returned(t)}
    tasks = [t for t in tasks or [] if not task_kind.returned(t)]
    census = [r for r in census or [] if int(r.get("task_id") or 0) not in gone
              and r.get("handed_back_why") != RETURNED] if census is not None else None
    try:
        view = incident_report.read(alert, report, [*(census or []), *(cited or [])], findings, checks, _cited_line_md,
                                    conclusion(report, synthesis)["state"] == REPORTED)
    except Exception as e:                                        # noqa: BLE001 — costs this reading, never the report
        log.error("[iris] REPORT_READING_FAILED — the Final Report says its root cause is not established: %r", e)
        view = incident_report.unread(report, inline(repr(e)))
    not_seen, unknown = case_path.unseen(view["chain"]["not_seen"], checks)
    view["chain"] = dict(view["chain"], not_seen=not_seen)
    if case_path.verdict_of(report) == "REVIEW":
        view["review_followup"] = {"summary": case_path.next_test_md(checks)}
    if kept is not None:
        kept.update(view)
    if str(report.get("root_cause") or "").strip():
        report = dict(report, root_cause=view["claim"]["marked"])
    if report.get("recommendations") or report.get("lessons"):
        report = dict(report, recommendations=view["recommendations"]["marked"])
    _scope_section = incident_report.scope_md(view)
    return _ensure_table_spacing(
        "# Security Incident Report\n\n"
        f"**Prepared by:** Aletheia SOC — automated DFIR (Kira · TORA · VERA)  \n"
        f"**Client / Tenant:** `{alert.get('tenant_id','—')}`  \n"
        + _final_report_provenance(report, synthesis)
        + _cut_short_md(report)
        + _no_conclusion_md(report, synthesis) +
        "---\n\n"
        "## Origin of the alert and the case\n" + case_origin.block(alert) + "\n\n"
        "## 1. Executive Summary\n" + _exec_summary_md(alert, report, synthesis, census) + "\n\n"
        "## 2. Alert Source & Vantage Point\n" + source_systems.summary_md(alert) + "\n\n"
        "## 3. Business Criticality of the Affected Asset\n" + crown_jewels.summary_md(alert) + "\n\n"
        "## 4. Source Network vs Normal\n" + network_zones.summary_md(alert) + "\n\n"
        + _ueba_context_md(alert)
        + _chain_section(alert)
        + _campaign_linkage_md(alert)
        + same_host_md(same_host) +
        "## 5. Incident Classification\n" + _classification_md(alert, report, tasks) + "\n\n"
        + _verdict_section_md(alert, report, checks) + "\n\n"
        "## 6. Incident Response Progress\n" + _ir_progress_md(alert, tasks, _agents_ran(report, synthesis), census,
                                                              case_path.verdict_of(report))
        + "\n\n" + case_progress.ended_md((checks or {}).get("task_attempts"), cell, "\n\n") +
        "## 7. Timeline of Activities\n" + _timeline_activities_md(alert, report) + "\n\n"
        "## 8. Root Cause Analysis\n" + _root_cause_md(alert, report, synthesis, findings, readings, view) + "\n\n"
        + case_path.unknown_md(unknown, checks) + "\n\n"
        "## 9. Impact Assessment\n" + _impact_md(alert, report, synthesis, findings)
        + ("\n\n" + _scope_section if _scope_section else "") + "\n\n"
        + linked_impact_md(same_host, synthesis, view) +
        "## 10. Indicators of Compromise (IOC)\n" + _ioc_report_md(alert, report) + "\n\n"
        + EVIDENCE_HEADING + "\n" + _evidence_md(alert, report, findings) + "\n\n"
        "## 12. MITRE ATT&CK & Cyber Kill Chain\n" + _attack_md(report, alert) + "\n\n"
        + _kill_chain_md(report, alert, (view.get("scope") or {}).get("path")) + "\n\n"
        "## 13. Attack Map\n" + _attack_map_md(alert, report) + "\n\n"
        "## 14. Remediation & Recommendations\n"
        "### 14.1 Actions taken / in progress\n" + _actions_md(alert, tasks, _verdict_disposition(report)[0]) + "\n\n"
        "### 14.2 Recommendations\n" + _lessons_md(alert, report, synthesis, findings, readings, view) + "\n\n"
        "### 14.3 Eradication list\n" + incident_report.eradication_md(view) + "\n\n"
        "## 15. References & Appendix\n" + _references_md(report) + "\n"
    )


def _containment_canon(case_id: int, action: str, decision: str, analyst: str,
                       rationale: str) -> str:
    return "\x1f".join([str(int(case_id)), str(action or ""), str(decision or ""),
                        str(analyst or ""), str(rationale or "")])


def containment_receipt(case_id: int, action: str, decision: str, analyst: str,
                        rationale: str) -> str:
    """The signature over one containment decision. ONE owner, because the side that signs and the
    side that verifies must not be able to disagree about what was signed — and they run in
    different pods.

    The secret lives in the feedback collector and in this server. No agent pod carries it, which is
    what makes the receipt mean "the collector accepted this", and is the whole reason the check
    exists: `record_decision` is a tool, and a caller that reached it over MCP could otherwise write an
    approval nobody gave. Since design G8 only the platform's listener serves it; the receipt holds anyway.
    """
    secret = secret_env.declared("IRIS_WEBHOOK_SECRET")
    if not secret:
        return ""
    canon = _containment_canon(case_id, action, decision, analyst, rationale)
    return hmac.new(secret.encode(), canon.encode(), hashlib.sha256).hexdigest()


def _decision_md(row: dict) -> str:
    """What the note and the Timeline event show of one recorded decision: its row, the same text each time."""
    return (f"**Containment decision — {row.get('decision')}**\n\n"
            f"| field | value |\n|---|---|\n"
            f"| action | {cell(row.get('action'))} |\n"
            f"| analyst | `{cell(row.get('analyst'))}` (asserted by the submitter) |\n"
            f"| decided | {cell(row.get('at'))} UTC |\n"
            f"| record | `{cell(row.get('record_id'))}` |\n\n"
            f"**Rationale:** {inline(row.get('rationale')) or '_none given_'}\n\n"
            f"_The platform executed nothing. This records the human decision, which is the part an "
            f"audit asks for._\n\n"
            f"_The receipt proves this reached the approval endpoint, which holds a secret no agent "
            f"has. It does NOT authenticate the person: `analyst` is the name the submitter gave. "
            f"Read it as an attributed decision, not a verified identity._")


def record_decision(case_id: int, action: str, decision: str, analyst: str, rationale: str = "",
                    submitter_sig: str = "") -> dict:
    """Record an analyst's containment APPROVE or REJECT on a case (design G13).

    Deliberately NOT an execution path. The platform holds no containment credential and this does
    not give it one — `response_actions.suggest_md` still renders commands for a human to run. What it
    keeps is the RECORD: who authorised an action against a customer's estate, or read a recommendation
    and refused it, and when — what a multi-tenant SOCaaS is asked to prove at audit time.

    The receipt is checked here, where the write runs: a non-empty `analyst` is self-declared, and the
    receipt proves the submitter holds the collector's secret, which no agent pod is given. The record is
    a `case_decisions` row, written as decision_writer under the tenant the store holds for the case
    (`tenant_of`). Its id comes from the case's rows in order (`case_state.decision_record`): the decision
    in force on its action submitted again is that record; any other is a new one — `<content>-<n>` when
    the same decision was made on that action before. The content digest is keyed by the receipt, so no
    text written onto a case beforehand can carry it. The note and the Timeline event only show the row,
    each rendered when the case does not carry it yet, so a resubmission completes what did not land.

    `{"record_id", "record", "in_force", "note", "timeline", "why"}`: `record` `written` or `already
    recorded`; `in_force` the decision in force on the action, read from the store; each render `written` ·
    `already recorded` · `not confirmed` (sent, and IRIS may have stored it) · `not written`. `{"refused"}`
    when nothing was written; the store's error answers (`state_unavailable`, `absent`) when it could not be.
    """
    if decision not in ("APPROVED", "REJECTED"):
        log.warning("[iris] containment decision %r refused — must be APPROVED or REJECTED", decision)
        return {"refused": "decision must be APPROVED or REJECTED"}
    if not str(analyst or "").strip():
        log.warning("[iris] containment decision on case %s has no analyst — refused", case_id)
        return {"refused": "no analyst"}
    want = containment_receipt(case_id, action, decision, analyst, rationale)
    if not want:
        log.error("[iris] containment decision on case %s refused — no IRIS_WEBHOOK_SECRET here, so "
                  "no submitter can be authenticated and an unauthenticated approval is worse than "
                  "a missing one", case_id)
        return {"refused": "iris-mcp holds no IRIS_WEBHOOK_SECRET"}
    if not hmac.compare_digest(want, str(submitter_sig or "")):
        log.warning("[iris] containment decision on case %s refused — the receipt does not verify; "
                    "this call did not come from the approval endpoint", case_id)
        return {"refused": "the receipt does not verify"}
    action, rationale = str(action or ""), str(rationale or "")
    content = hashlib.sha256(f"decision\x1f{want}".encode()).hexdigest()[:16]
    try:
        tenant, epoch = _ident(case_id)
        rows = _case_state.decisions(tenant, case_id, epoch)
        rid, row = _case_state.decision_record(rows, action, decision, analyst, rationale, content)
        written = row is None
        if written:
            _case_state.put("case_decisions", [{"tenant_id": tenant, "case_id": int(case_id), "iris_epoch": epoch,
                                                "record_id": rid, "action": action, "decision": decision,
                                                "analyst": analyst, "rationale": rationale, "receipt": want}],
                            role="platform")
            rows = _case_state.decisions(tenant, case_id, epoch)
            row = next((r for r in rows if r.get("record_id") == rid), None)
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return _not_written(case_id, e, "record_decision")
    force = _case_state.in_force(rows).get(action) or {}
    out = {"record_id": rid, "record": "written" if written else "already recorded",
           "in_force": {k: force.get(k) for k in ("record_id", "decision", "analyst", "at")},
           "note": "not written", "timeline": "not written", "why": ""}
    if row is None:
        out["why"] = "the record was written and did not read back, so it is not shown yet — resubmit to show it"
        log.warning("[state] DECISION case=%s record=%s written, not read back", case_id, rid)
        return out
    body = _decision_md(row)
    title = f"Containment decision — {decision.title()} — {rid}"
    found = _find_note_id_or_error(case_id, title)
    if found.get("error"):
        out["why"] = f"the case's notes could not be searched: {inline(found['error'])}"
    elif found.get("id"):
        out["note"] = "already recorded"
    elif add_note(case_id, title, body):
        out["note"] = "written"
    else:
        out["note"], out["why"] = "not confirmed", "IRIS did not confirm the note write"
    akey = hashlib.sha256(f"{int(case_id)}\x1f{action}".encode()).hexdigest()[:8]
    mark = f"[{akey}/{rid}]"
    listed = list_case_timeline(case_id)
    if not isinstance(listed, dict) or listed.get("error"):
        out["why"] = out["why"] or "the Timeline could not be read to tell whether the event is on it"
    elif any(mark in str(r.get("event_title") or "") for r in listed.get("rows") or [] if isinstance(r, dict)):
        out["timeline"] = "already recorded"
    elif add_timeline_event(case_id, fit_title(f"Containment {decision.lower()} by ", analyst, f" {mark}",
                                               where="the containment note"),
                            str(row.get("at") or ""), body, category="Response"):
        out["timeline"] = "written"
    else:
        out["timeline"] = "not confirmed"
        out["why"] = out["why"] or "IRIS did not confirm the Timeline event write"
    log.info("[state] DECISION case=%s tenant=%s record=%s %s in_force=%s note=%s timeline=%s", case_id, tenant,
             rid, out["record"], force.get("record_id"), out["note"], out["timeline"])
    return out


def seed_playbook_tasks(case_id: int, alert: dict) -> int:
    """Populate the case Tasks tab with the IR playbook for this alert's category
    (agents/playbooks): its investigation phases + its response tasks. `create_task` gives the
    phases to VERA and leaves the response tasks to the analyst. Best-effort; returns the count
    seeded.

    A [CAMPAIGN] umbrella is seeded with the PICERL phases and its members' angles under them
    (`seed_campaign_tasks`), whoever seeds it. Its own alert declares `generic`, so Kira's seed at
    dispatch, the one that fills the investigator in, put generic's phases beside the bridge's seed, and
    the bridge's backfill seeded an umbrella left without a board from `generic` alone.
    """
    ms = alert.get("campaign_member_alerts") if isinstance(alert, dict) else None
    members = [m for m in ms if isinstance(m, dict)] if isinstance(ms, list) else []
    if members or (isinstance(alert, dict) and alert.get("campaign") is True):
        return seed_campaign_tasks(case_id, alert, members)
    n = 0
    for ph in playbooks.phase_defs_for(alert):
        if create_task(case_id, phase_title(ph.get("name")), description=playbook_guide.phase_task_md(ph)):
            n += 1
    for spec in playbooks.response_task_specs_for(alert):
        rt = spec["title"]
        if create_task(case_id, task_kind.title(task_kind.RESPONSE, rt),
                       description="\n\n".join(x for x in (response_actions.hitl_md(spec),
                                                             response_actions.suggest_for_task(alert, rt)) if x)):
            n += 1
    log.info("[iris] seeded %d playbook tasks on case %s (%s)", n, case_id, playbooks.alert_category(alert))
    return n


def _response_row(rows: list, spec: dict) -> dict | None:
    """The board's task that IS this response action: one naming its id, a stage task a fold landed it on included,
    else one of its title."""
    aid, title = spec.get("id"), _task_title(task_kind.title(task_kind.RESPONSE, spec.get("title"))).strip().lower()
    for t in rows:
        if aid and aid in response_actions.action_ids(t.get("task_description")):
            return t
    return next((t for t in rows if _task_title(t.get("task_title", "")).strip().lower() == title), None)


def _seed_response_task(case_id: int, spec: dict, row: dict | None, incident: list, found: list, got: dict) -> None:
    """One action: its task made once, with what approving it risks, why it is on this case, what the checks found for
    it and the commands for the case's entities; or, on the task already there, the items not on it yet and what a
    second playbook asks of the same action, added below what it says. An answer or an analyst's text is never rewritten."""
    mine = incident_report.items_for(spec, found)
    if row is not None:
        had = str(row.get("task_description") or "")
        new = [i for i in mine if i["value"] not in had]
        asks = response_actions.asks_beyond(spec, had)
        if new or asks:
            with acting_as("platform"):
                ok = _update_task(case_id, row, description="\n\n".join(
                    x for x in (had, asks, incident_report.task_items_md(new)) if x))
            got["updated" if ok else "failed"] += 1
        got["held"] += 1
        return
    rt = spec["title"]
    commands = (response_actions.suggest_for_task_many(incident, rt) if len(incident) > 1
                else response_actions.suggest_for_task(incident[0], rt))
    desc = (response_actions.hitl_md(spec),
            f"**Why on this case:** `{spec.get('playbook')}` — {inline(spec['why'])}" if spec.get("why") else "",
            incident_report.task_items_md(mine), commands)
    done = create_task(case_id, task_kind.title(task_kind.RESPONSE, rt), description="\n\n".join(x for x in desc if x))
    got["seeded" if done else "failed"] += 1


def seed_response_tasks(case_id: int, alert: dict, opened: list | None = None) -> dict:
    """The `[Response]` tasks of every playbook opened on this case (`incident_report.opened`), once each by action id:
    `seed_playbook_tasks` seeds the declared base playbook's as the case opens, and an attack playbook a branch opens
    had no other way onto the board. Each eradication task lists the items its playbooks' checks found (`items_for`), so
    a run that finds more adds them. The analyst decides and runs every one; nothing here executes.
    `{"seeded", "held", "updated", "failed", "items"}`, or `{"error"}` on a board that cannot be read."""
    board = case_tasks_or_error(case_id)
    if board.get("error"):
        return {"error": f"the task board could not be read ({board['error']}): no response task seeded"}
    rows = [t for t in board.get("rows") or [] if task_kind.is_platform(t) and task_kind.is_response(t.get("task_title"))]
    found: list = []
    try:
        tenant, epoch = _ident(case_id)
        found = incident_report.items(incident_report.answers(_case_state.task_results(tenant, case_id, epoch)))
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        _not_written(case_id, e, "the eradication items on the response tasks")
    members = [m for m in (alert.get("campaign_member_alerts") or []) if isinstance(m, dict)]
    got = {"seeded": 0, "held": 0, "updated": 0, "failed": 0, "items": len(found)}
    for spec in incident_report.response_specs(opened):
        _seed_response_task(case_id, spec, _response_row(rows, spec), [alert, *members], found, got)
    playbook_guide.post_opened_guide_note(case_id, alert, opened, add_note, list_case_notes)
    log.info("[iris] RESPONSE_TASKS case=%s playbooks=%s seeded=%d held=%d updated=%d failed=%d items=%d", case_id,
             [o.get("playbook") for o in opened or [] if isinstance(o, dict)], got["seeded"], got["held"], got["updated"],
             got["failed"], got["items"])
    return got


_PICERL_TODO = {
    "Preparation": "What this incident could be seen with: for each member detection, which log sources cover its "
                   "entities in the incident window and which are blind — a blind source is NOT CHECKED, never "
                   "\"nothing happened\" — and the exposure each entry point had before the first detection",
    "Identification": "What happened, member by member, on the log lines: each detection's triggering event, the "
                      "entity graph across the members, each entity's own history, the incident's earliest "
                      "activity and the ATT&CK step each member is",
    "Containment": "The incident's reach: every host, account and address the members touched, and what each "
                   "reached after its detection — sign-ins, sessions, lateral movement, fan-out — so containment "
                   "covers all of it",
    "Eradication": "What the attacker left: persistence, payloads and tools on disk, accounts, grants and "
                   "authenticators created or changed — on every member's entities",
    "Recovery": "What changed and must be restored: the resources, policies and data the incident touched or took, "
                "and what to watch once the hosts return to service",
    "Lessons Learned": "The synthesis over the members: the verdict reasoned across them, the attack chain and the "
                       "step no rule detected, and the visibility gaps Preparation named",
}


def seed_campaign_tasks(case_id: int, camp_alert: dict, member_alerts: list) -> int:
    """Seed a [CAMPAIGN] umbrella with the standard PICERL phases, its members' investigative angles under each.

    A campaign is one incident seen from several detections, and the umbrella inherits the question each
    member was opened to answer. Its phases are not the union of the members' category phase names: that
    union reached 22 phases on one umbrella (lab 10-04), the same angles worded per category. Each category
    phase lands on the PICERL stage it serves (`task_kind.picerl_stage`) and is listed there with the member
    detections it came from, once per name: five endpoint members contribute one Process ancestry angle,
    while an endpoint and a network member contribute both. A fold lands a member's own phases on the same
    stages (`absorb_case_tasks`). The response tasks come once from the campaign itself — the incident is
    contained, eradicated and recovered as a whole.
    """
    n = 0
    angles: dict = {stage: {} for stage in task_kind.PICERL}
    shared = str(camp_alert.get("entity_value") or "")
    for a in member_alerts or []:
        if not isinstance(a, dict):
            continue
        cat = playbooks.alert_category(a)
        for ph in playbooks.phase_defs_for(a):
            name = str(ph.get("name", "phase"))
            slot = angles[task_kind.picerl_stage(name)].setdefault(name, {})
            playbook_guide.record_campaign_angle(
                slot, cat, ph, member_label(a, shared), str(a.get("rule_id") or a.get("alert_type") or "?"))
    for stage in task_kind.PICERL:
        lines = []
        for name, slot in angles[stage].items():
            named, more = capped(dict.fromkeys(slot["rules"]), 4)
            rules = ", ".join(named) + (f" and {more} more" if more else "")
            lines.append(playbook_guide.format_campaign_angle(name, slot, rules))
        desc = _PICERL_TODO[stage] + (
            "\n\n**The member detections' angles on this stage** — this task covers them all on this case:\n"
            + "\n".join(lines) if lines else "")
        if create_task(case_id, phase_title(stage), description=desc):
            n += 1

    incident = [camp_alert] + [a for a in member_alerts or [] if isinstance(a, dict)]
    for spec in playbooks.response_task_specs_for(camp_alert):
        rt = spec["title"]
        if create_task(case_id, task_kind.umbrella_response(task_kind.title(task_kind.RESPONSE, rt)),
                       description="\n\n".join(x for x in (response_actions.hitl_md(spec),
                                                             response_actions.suggest_for_task_many(incident, rt)) if x)):
            n += 1
    log.info("[iris] seeded %d campaign tasks on case %s: the %d PICERL phases over %d member(s)",
             n, case_id, len(task_kind.PICERL), len([a for a in member_alerts or [] if isinstance(a, dict)]))
    return n


def _anchor_content(alert: dict, report: dict) -> str:
    verdict = report.get("proposed_verdict") or report.get("verdict")
    ent = " · ".join(f"**{k}** `{alert[k]}`"
                     for k in ("src_ip", "dst_ip", "hostname", "user_name") if alert.get(k))
    summary = str(report.get("summary") or "").strip()
    return "\n\n".join(p for p in (f"Proposed verdict: `{verdict}`" if verdict else "", ent, summary) if p)


def _detection_records(alert: dict) -> list:
    """`(record, where)` for the alert and each campaign member, each followed by the further
    entities its hunt finding names (`entity_table.finding_records`, the reader the entity table
    uses): a travel pair's second address is the detection's own data as much as its first."""
    members = [(m, f"campaign member detection {member_label(m)}")
               for m in (alert.get("campaign_member_alerts") or [])[:40] if isinstance(m, dict)]
    out = []
    for row, where in [(alert, "alert")] + members:
        out += [(row, where)] + [(e, f"{where} {at}") for at, e in entity_table.finding_records(row)]
    return out


def _asset_candidates(alert: dict):
    """(name, kind, description) for every host and account the case is ABOUT: the alert's own
    entities plus each campaign member's and each contributing event's — an umbrella carries only
    its pivot entity, so its hosts live on the members."""
    rows = _detection_records(alert)
    rows += [(e, "contributing event")
             for e in (alert.get("contributing_events") or [])[:40] if isinstance(e, dict)]
    for row, where in rows:
        if row.get("hostname"):
            kind, basis = _host_kind(row)
            yield row["hostname"], kind, f"{where} host · {basis}"
        if row.get("user_name"):
            yield row["user_name"], "account", f"{where} user"


_NOTABLE_SEVERITY = 3
IOC_SEED_MAX = int(os.getenv("IRIS_IOC_SEED_MAX", "25"))


def _notable(e: dict) -> bool:
    level = str(e.get("severity_id") or "0").strip()
    return ((level.isdigit() and int(level) >= _NOTABLE_SEVERITY)
            or str(e.get("rule_id") or "").startswith("auth-fail"))


def _ioc_candidates(alert: dict):
    """(value, kind, context) for every indicator the case's own data carries: the alert's and each
    campaign member's addresses and queried name, a hunt finding's further ones among them, the
    public addresses and queried names on the contributing events the score counted, and what the
    (decoded) command lines on those reach."""
    events = [(e, f"contributing event {e.get('rule_id') or ''}".rstrip())
              for e in (alert.get("contributing_events") or [])[:40] if isinstance(e, dict) and _notable(e)]
    for row, where in _detection_records(alert):
        yield row.get("src_ip"), "ip-src", f"{where} source IP"
        yield row.get("dst_ip"), "ip-dst", f"{where} destination IP"
        yield row.get("dns_query"), "domain", f"{where} queried name"
    for row, where in events:
        for f, kind in (("src_ip", "ip-src"), ("dst_ip", "ip-dst")):
            if row.get(f) and is_public_address(str(row[f])):
                yield row[f], kind, f"{where} {f}"
        yield row.get("dns_query"), "domain", f"{where} queried name"
    for row, where in [(alert, "alert")] + events:
        if not row.get("cmd_line"):
            continue
        found = _deobfuscate(str(row["cmd_line"]))["iocs"]
        for col in ("obs_url", "obs_ip", "obs_hostname", "obs_hash"):
            yield from ((*_typed(col, x), f"{where} command line") for x in found[col])


def _file_ioc(case_id: int, tenant: str, value, kind: str, ctx: str, have: dict) -> int | None:
    """One IOC, unless it is the platform's or the tenant's own infrastructure — a resolver or a
    service address is convergence, not an actor. `have` maps existing values to ids (idempotence)."""
    if not value:
        return None
    value = str(value)
    if value in have:
        return have[value]
    role = infrastructure.role_of(value, tenant)
    if role:
        log.info("[iris] case %s: not filing %s as an IOC — %s, not an indicator", case_id, value, role)
        return None
    iid = add_ioc(case_id, value, kind, ctx)
    if iid:
        have[value] = iid
    return iid


def seed_case_artifacts(case_id: int, alert: dict) -> dict:
    """IOCs, assets and the anchor Timeline event from the ALERT — facts of the detection, written
    when the case opens so they never wait on an investigation. Idempotent against what IRIS STORES:
    an asset is matched by name on the raw table (listed or not, any type — IRIS refuses a same-name
    same-type add and a new type would duplicate it), and a tab that cannot be read is not written.

    `{"ioc_ids": {value: id}, "asset_ids": [...], "candidates": n, "failed": [names], "unreadable": [tabs]}`."""
    return {k: v for k, v in _seed_artifacts(case_id, alert).items() if not k.startswith("_")}


def _due(until: float | None) -> bool:
    """True once a copy may start no further step (`CONCLUDE_COPY_WALL_S`); a copy with no clock never is."""
    return until is not None and time.monotonic() >= until


def _ioc_plan(alert: dict, stored: set) -> tuple:
    """`(todo, over)`: of the alert's first IOC_SEED_MAX indicators, those not in `stored` to file, and the values
    past them, which no seed files — so a copy finished over several calls files no more than one would."""
    todo, over, seen = [], set(), set()
    for value, kind, ctx in _ioc_candidates(alert):
        if not value or str(value) in seen:
            continue
        seen.add(str(value))
        if str(value) in stored:
            continue
        if len(seen) > IOC_SEED_MAX:
            over.add(str(value))
        else:
            todo.append((value, kind, ctx))
    return todo, over


def _seed_artifacts(case_id: int, alert: dict, until: float | None = None) -> dict:
    """`seed_case_artifacts`, starting no IRIS step past `until`: what it did not reach is counted by tab under
    `left`, `written` counts what it added, and `_titles` holds the Timeline's titles for the report's events."""
    alert = alert if isinstance(alert, dict) else {}
    tenant = str(alert.get("tenant_id") or "")
    out = {"ioc_ids": {}, "asset_ids": [], "candidates": 0, "failed": [], "unreadable": [], "left": {},
           "written": 0, "_titles": set()}

    got = None if _due(until) else list_case_iocs(case_id)
    if got is None:
        out["left"]["iocs"] = len(_ioc_plan(alert, set())[0])
    elif got.get("error"):
        out["unreadable"].append("iocs")
    else:
        iocs = {str(r["ioc_value"]): r.get("ioc_id") for r in got.get("rows") or [] if r.get("ioc_value")}
        todo, over = _ioc_plan(alert, set(iocs))
        for i, (value, kind, ctx) in enumerate(todo):
            if _due(until):
                out["left"]["iocs"] = len(todo) - i
                break
            out["written"] += bool(_file_ioc(case_id, tenant, value, kind, ctx, iocs))
        if over:
            log.warning("[iris] case %s: %d indicator(s) past IRIS_IOC_SEED_MAX=%d not filed: %s",
                        case_id, len(over), IOC_SEED_MAX, ", ".join(sorted(over)))
        out["ioc_ids"] = iocs

    todo = {}
    for name, kind, desc in _asset_candidates(alert):
        todo.setdefault(str(name).lower(), (str(name), kind, desc))
    got = None if _due(until) else case_asset_rows(case_id)
    if got is None:
        out["left"]["assets"] = len(todo)
    elif got.get("error"):
        out["unreadable"].append("assets")
    else:
        stored = {str(r["asset_name"]).lower(): r.get("asset_id")
                  for r in got.get("rows") or [] if r.get("asset_name")}
        keys = list(todo)
        for i, key in enumerate(keys):
            name, kind, desc = todo[key]
            aid = stored.get(key)
            if not aid:
                if _due(until):
                    out["left"]["assets"] = sum(1 for k in keys[i:] if not stored.get(k))
                    break
                aid = add_asset(case_id, name, kind, desc)
                out["written"] += bool(aid)
            if aid:
                out["asset_ids"].append(aid)
                out.setdefault("asset_by_name", {})[key] = aid
            else:
                out["failed"].append(name)
        out["candidates"] = len(todo)
        if out["failed"]:
            log.warning("[iris] case %s: %d of %d asset(s) not written: %s", case_id,
                        len(out["failed"]), len(todo), ", ".join(out["failed"]))

    rule = alert.get("rule_id") or alert.get("alert_type") or "detection"
    title = f"Alert fired: {rule}"
    actions, more = capped(_action_events(alert), _TIMELINE_ACTIONS)
    if more:
        actions.append((actions[-1][0], f"{more} further action(s) not written to the Timeline",
                        f"Each is a log line in the case's `{CONTRIBUTING_EVENTS_FILE}-…` "
                        f"evidence file.", ()))
    got = None if _due(until) else list_case_timeline(case_id)
    if got is None:
        out["left"]["timeline"] = 1 + len(actions)
    elif got.get("error"):
        out["unreadable"].append("timeline")
    else:
        have = {str(e.get("event_title") or "") for e in got.get("rows") or []}
        out["_titles"] = set(have)
        events = []
        if title not in have:
            src = out["ioc_ids"].get(str(alert.get("src_ip")))
            events.append((title, entity_scope.seen_at(alert), _anchor_content(alert, {}),
                           {"asset_ids": out["asset_ids"], "ioc_ids": [src] if src else [], "in_summary": True}))
        names = out.get("asset_by_name") or {}
        for when, etitle, content, who_where in actions:
            if etitle in have:
                continue
            have.add(etitle)
            own = [names[str(n).lower()] for n in who_where if n and str(n).lower() in names]
            iocs = [i for v, i in out["ioc_ids"].items() if v and re.search(
                r"(?<![\w.])" + re.escape(str(v)) + r"(?![\w.])", content)]
            events.append((etitle, str(when or ""), content, {"asset_ids": own, "ioc_ids": iocs}))
        for i, (etitle, when, content, links) in enumerate(events):
            if _due(until):
                out["left"]["timeline"] = len(events) - i
                break
            out["written"] += bool(add_timeline_event(case_id, etitle, when, content,
                                                      category=incident_category(alert), **links))
            out["_titles"].add(etitle)
    if out["unreadable"]:
        log.warning("[iris] case %s: %s unreadable — not written, so nothing is duplicated",
                    case_id, ", ".join(out["unreadable"]))
    return out


def enrich_case(case_id: int, report: dict, alert: dict, until: float | None = None) -> dict:
    """Add what the INVESTIGATION found to the tabs the case opened with: the report's IOCs and its
    timeline, linked to the alert's assets so the Graph draws edges. The alert's own artifacts are
    `seed_case_artifacts`, re-run here so a case opened before it existed still gets them. No step starts
    past `until` (`_copy_artifacts`), and `left` counts by tab what it did not reach. Re-run safe: an IOC or
    a Timeline title the tab holds is not written again."""
    report =report if isinstance(report, dict) else {}
    seeded = _seed_artifacts(case_id, alert, until)
    iocs, asset_ids, left = seeded["ioc_ids"], seeded["asset_ids"], seeded["left"]
    written = seeded["written"]
    tenant = str(alert.get("tenant_id") or "")
    alert_text = json.dumps({k: v for k, v in alert.items() if k != case_origin.KEY}, default=str).lower()
    unverified = 0
    todo = [] if "iocs" in seeded["unreadable"] else list(report.get("iocs") or [])
    for i, ioc in enumerate(todo):
        if _due(until):
            left["report_iocs"] = len(todo) - i
            break
        val = ioc.get("value") if isinstance(ioc, dict) else ioc
        kind = ioc_type_of(val, alert)
        ctx = ioc.get("context", "") if isinstance(ioc, dict) else ""
        if val and str(val).strip().lower() not in alert_text:
            unverified += 1
            ctx = (ctx + " · " if ctx else "") + UNVERIFIED_IOC_MARK
        new = bool(val) and str(val) not in iocs
        written += int(bool(_file_ioc(case_id, tenant, val, kind, ctx, iocs)) and new)

    src = [iocs[str(alert["src_ip"])]] if str(alert.get("src_ip")) in iocs else []
    events = []
    for ev in ([] if "timeline" in seeded["unreadable"] else report.get("timeline") or []):
        if isinstance(ev, dict):
            title, when = ev.get("title", "event"), ev.get("time", "")
            detail, cat = ev.get("detail", ""), ev.get("category", "Unspecified")
        else:
            title = detail = str(ev)
            when, cat = entity_scope.seen_at(alert), "Unspecified"
        if fit_title("", str(title), where="the event content") not in seeded["_titles"]:
            events.append((str(title), str(when), str(detail), iris_event_category(cat)))
    for i, (title, when, detail, cat) in enumerate(events):
        if _due(until):
            left["report_timeline"] = len(events) - i
            break
        written += bool(add_timeline_event(case_id, title, when, detail, cat, asset_ids=asset_ids, ioc_ids=src,
                                           in_summary=cat in TIMELINE_MILESTONES))
    return {"iocs": len(iocs), "unverified_iocs": unverified, "assets": len(asset_ids),
            "asset_candidates": seeded["candidates"], "assets_failed": seeded["failed"],
            "unreadable": seeded["unreadable"], "left": {k: n for k, n in left.items() if n}, "written": written}


def _neighbours_md(st: dict) -> str:
    """The appendix's neighbour section for one enrichment state (`cep_iris_bridge.enrich`)."""
    if st.get("state") == "found":
        nbrs = st.get("neighbors") or []
        more = f" … and {len(nbrs) - 20} more" if len(nbrs) > 20 else ""
        return ", ".join(f"`{n.get('entity_id')}` ({n.get('edge_type')})" if isinstance(n, dict)
                         else f"`{n}`" for n in nbrs[:20]) + more
    if st.get("state") == "none":
        return (f"none found for `{st['entity']}`" if st.get("entity")
                else "none found — the alert names no host, source address or user")
    return (f"**UNAVAILABLE:** {st.get('reason') or 'no reason given'} — the entity graph was "
            "not read, so this is not an empty neighbourhood")


def _ti_md(st: dict) -> str:
    """The appendix's threat-intel section for one enrichment state (`cep_iris_bridge.enrich`)."""
    failed = "".join(f"\n\n**UNAVAILABLE for** {f}" for f in st.get("failed") or [])
    if st.get("state") == "found":
        verdict = {k: v for k, v in st.items() if k not in ("state", "failed")}
        return _json_block(verdict, 1500) + failed
    if st.get("state") == "none":
        head = (f"none found — `{st['asked']}` has no malicious or suspicious verdict"
                if st.get("asked") else "none found — the alert carries no global address to ask")
        not_asked = ", ".join(st.get("not_asked") or [])
        return head + (f" (providers not asked: {not_asked})" if not_asked else "") + failed
    return (f"**UNAVAILABLE:** {st.get('reason') or 'no reason given'} — no lookup answered, so "
            "this is not a clean verdict")


def register_detection_evidence(case_id: int, alert: dict, enrichment: dict | None = None) -> bool:
    """Evidence appendix — the triggering event as a structured 'why it fired' note
    (key fields + enrichment neighbours + TI), not a raw JSON dump. Both enrichment sections are
    always written: found, none found, or UNAVAILABLE with the reason."""
    en = enrichment or alert.get("_enrichment") or {}
    not_run = {"state": "unavailable", "reason": "enrichment was not run for this detection"}
    nb, ti = (en[k] if isinstance(en.get(k), dict) and en[k].get("state") else not_run
              for k in ("neighbors", "ti"))

    def g(*keys):
        for k in keys:
            v = alert.get(k)
            if v not in (None, ""):
                return v
        return "—"

    rows = [("Time", entity_scope.alert_anchor(alert) or "—"), ("Rule", g("rule_id", "alert_type")),
            ("Severity", g("severity_id", "severity")), ("Tenant", g("tenant_id")),
            ("Source IP", g("src_ip")), ("Dest IP", g("dst_ip")),
            ("Host", g("hostname", "host")), ("User", g("user_name", "user"))]
    md = "### Triggering event\n\n| Field | Value |\n|---|---|\n" + \
         "\n".join(f"| {k} | `{v}` |" for k, v in rows)
    md += "\n\n### 1-hop neighbours\n\n" + _neighbours_md(nb)
    md += "\n\n### Threat-intel\n\n" + _ti_md(ti)
    md += ("\n\n<details><summary>Raw alert</summary>\n\n" + _json_block(alert, 3000)
           + "\n</details>")
    return add_note(case_id, "Evidence Appendix — triggering event", md)


def link_related_cases(case_id: int, related_cids: list, shared_kind: str, shared_value: str) -> None:
    """Graph-link correlated cases: anchor the shared entity as an IOC (IRIS connects cases
    that share an IOC in its global graph) + a 'Related Cases' note. Best-effort."""
    if shared_value:
        add_ioc(case_id, str(shared_value), shared_kind,
                f"shared across {len(related_cids)} correlated cases")
    if related_cids:
        add_note(case_id, "Related Cases (graph)",
                 f"Correlated via shared **{shared_kind}** `{shared_value}`:\n\n"
                 + ", ".join(f"#{c}" for c in related_cids))


def close_case(child_cid: int, umbrella_cid: int, detail: str = "", cause: str = "", members: int = 0,
               analyst: bool = False, decided: dict | None = None) -> bool:
    """POST /manage/cases/close/<id> (v2.4.27, empty body).

    The reason is the store's: a `superseded` transition naming the campaign, written BEFORE the close,
    and `closed` with the same reason once IRIS has closed it (design G6). A close whose `superseded` is
    written and whose IRIS close is not is finished by the next call, from that row. The note is the
    reason rendered for the analyst. Refused when the child IS the umbrella, when the umbrella is not
    open or cannot be read (folding work into a closed or unknown case hides it), when the store holds
    no record of the child or cannot be written, and when an analyst reopened the child after a close. `cause` is
    the fold's reason as a code (the bridge's `FOLD_CAUSES`) and `members` the cases an incident folded whole brought
    with it — on the `superseded` row, what the chat says of the merge. `analyst`: an analyst's own merge tag, which is their
    hand on a case they reopened; a row of its own, since a store row's id answers once."""
    child, umbrella = int(child_cid), int(umbrella_cid)
    if child == umbrella:
        log.error("[iris] REFUSING to close case %s as superseded by itself", child)
        return False
    umb = get_case(umbrella)
    if not umb or case_dates(umb)[1]:
        log.error("[iris] REFUSING to close case %s: its campaign #%s is %s", child, umbrella,
                  "closed" if umb else "unreadable")
        return False
    try:
        tenant, epoch = _ident(child)
        lc = _case_state.life(_case_state.transitions(tenant, child, epoch))
        if lc["state"] == "closed" and lc["close_reason"] == CLOSE_SUPERSEDED and case_dates(get_case(child))[1]:
            return True
        if lc["state"] in ("deleted", "closed") or (lc["state"] == "reopened" and not analyst):
            log.error("[iris] REFUSING to close case %s: the store records it %s%s and IRIS shows it open — the "
                      "platform closes a case only in the fold it was superseded by, once", child,
                      lc["state"], f" ({lc['close_reason']})" if lc["close_reason"] else "")
            return False
        row = {"tenant_id": tenant, "case_id": child, "iris_epoch": epoch, "close_reason": CLOSE_SUPERSEDED}
        if lc["state"] != "superseded" or lc["superseded_by"] != umbrella:
            again = f":{lc['superseded_n'] + 1}" if analyst and lc["superseded_n"] else ""
            _case_state.put("case_transitions", [dict(row, transition_id=f"superseded:{umbrella}{again}", state="superseded",
                                                      snapshot_json=json.dumps({"umbrella": umbrella,
                                                                                "cause": str(cause or ""),
                                                                                "members": int(members or 0)}),
                                                      **decision_stamp.columns(decided))],
                            role="platform")
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        _not_written(child, e, "close_case")
        log.error("[iris] NOT closing case %s: its close could not be recorded in the store, and a close with "
                  "no recorded reason reads as an analyst's verdict", child)
        return False
    try:
        moved = _carried(tenant, child, epoch, umbrella)
    except Exception as e:                                        # noqa: BLE001 — the close stands, the table is said
        moved = None
        log.warning("[iris] case %s: what its fold carried could not be read (%r) — its close note has no table",
                    child, e)
    table = (transfer_table({"tasks": list(moved["tasks"].values()), "notes": list(moved["notes"].values()),
                             "files": list(moved["files"].values()), "census": moved["census"],
                             "units": list(moved["units"].values()), "triage": moved["triage"],
                             "verdict": moved["verdict"]}, umbrella, moved["note"])
             if moved else "_What moved was not recorded item by item: the container's notes and tasks name this "
                           "detection by its label._\n")
    if not add_note(child, PLATFORM_CLOSE_NOTE,
                    f"# Closed by the PLATFORM — no verdict reached\n\n"
                    f"**Reason:** Merged into #{umbrella} (`{CLOSE_SUPERSEDED}`), the incident's container\n\nNo "
                    f"analyst verdict was reached on this case and none should be read from its Closed state.\n\n"
                    + (detail or "") + "\n" + table):
        log.error("[iris] NOT closing case %s yet: its close note could not be written — the store's "
                  "`superseded` row stands and the next sweep finishes the close", child)
        return False
    if _post(f"/manage/cases/close/{child}", {}) is None:
        return False
    try:
        _case_state.put("case_transitions", [dict(row, transition_id=f"closed:{lc['closed_n'] + 1}", state="closed")],
                        role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        _not_written(child, e, "close_case closed")
    _append_summary(child, "platform", [{"kind": "superseded", "umbrella": umbrella}])
    return True


def case_dates(row: dict) -> tuple:
    """(opened, closed) as the strings IRIS gave, whichever of the two spellings it used."""
    r = row or {}
    return (str(r.get("case_open_date") or r.get("open_date") or ""),
            str(r.get("case_close_date") or r.get("close_date") or ""))


def get_case(case_id: int) -> dict:
    """Full case record incl. `case_description` (GET /manage/cases/<id>) — used to recover a
    case's entities when consolidating an existing backlog. {} on any miss."""
    data = _get(f"/manage/cases/{case_id}")
    payload = (data or {}).get("data") if isinstance(data, dict) else data
    return payload if isinstance(payload, dict) else {}


_ERR_ROWS = int(os.getenv("IRIS_ERROR_ROWS", "40"))
_ERR_DETAILS = int(os.getenv("IRIS_ERROR_DETAILS", "8"))


def record_task_error(case_id: int, task_id: int | None, title: str, reason,
                      revert: bool = True, detail: str | None = None) -> None:
    """Make a failed agent task VISIBLE instead of a silent To-Do: append the reason to a
    per-case 'Agent Task Errors' note (so the analyst can refine the playbook or act
    case-by-case) and revert the task to To-Do: the reconcile sweep re-drives the case and Kira
    re-runs the task by id (`_unfinished_agent_tasks`), up to the task's own attempts (`task_attempts`).

    `detail` is the part that makes a row actionable. The table alone said things like
    `JSONDecodeError('Extra data: line 3 column 1 (char 152)')` — an offset into a string nobody
    kept, from one of three model lanes, with no way to tell whether the prompt or the parser was
    at fault. Anything the caller can reconstruct the failure from goes in a fenced block below
    the table."""
    if not case_id:
        return
    now = datetime.now(timezone.utc)
    ts = now.isoformat(timespec="seconds")
    row = f"| {ts} | `{cell(title)}` | {cell(reason, where='the details below')} |"
    got = note_body_or_error(case_id, "Agent Task Errors")
    note, unread = "Agent Task Errors", ""
    if got.get("error"):
        note = f"Agent Task Errors{_GROUP_SEP}{now.isoformat(timespec='microseconds')}"
        unread = (f"**Agent Task Errors** could not be read ({inline(got['error'])}), so this failure is "
                  f"recorded here instead of being appended to it.\n\n")
        log.warning("[iris] case %s: 'Agent Task Errors' could not be read (%s) — this failure is "
                    "written to %r, the note is left as it is", case_id, got["error"], note)
    head = ("# ⚠️ Agent Task Errors\n\nAuto-recorded failures of dispatched TORA/VERA tasks — "
            "use these to refine the playbook or handle the case manually.\n\n" + unread
            + "| Time (UTC) | Task | Reason |\n|---|---|---|")
    existing = str(got.get("body") or "")
    rows: list = []
    details: list = []
    if existing and "| Time (UTC) |" in existing:
        table_part, _, detail_part = existing.partition("\n#### ")
        rows = [ln for ln in table_part.split("\n")
                if ln.startswith("| ") and not ln.startswith("| Time (UTC) |")
                and not ln.startswith("|---")]
        if detail_part:
            details = ["#### " + b for b in ("#### " + detail_part).split("#### ") if b.strip()]
    rows.append(row)
    if detail:
        details.append(f"#### {inline(title)} — {ts}\n\n```\n{detail}\n```")
    dropped_rows = max(0, len(rows) - _ERR_ROWS)
    rows = rows[-_ERR_ROWS:]
    body = head + "\n" + "\n".join(rows)
    if dropped_rows:
        body += (f"\n\n_… {dropped_rows} older failure row(s) dropped to keep this note bounded; "
                 f"the full history is in the agent ledger (`make case-replay`)._")
    kept: list = []
    used = len(body)
    for blk in reversed(details):
        if len(kept) >= _ERR_DETAILS or used + len(blk) + 4 > NOTE_MAX - 260:
            continue
        kept.insert(0, blk)
        used += len(blk) + 4
    dropped_det = len(details) - len(kept)
    if kept:
        body += "\n\n" + "\n\n".join(kept)
    if dropped_det:
        body += (f"\n\n_… {dropped_det} older failure detail block(s) dropped: the {len(kept)} most "
                 f"recent fit the {NOTE_MAX:,}-character note ceiling. The full detail for every "
                 f"failure is in the agent ledger (`make case-replay`)._")
    with acting_as("platform"):
        add_note(case_id, note, body)
    if revert and task_id:
        mark_task_todo(case_id, task_id)


def category(alert: dict) -> str:
    return playbooks.alert_category(alert)


STATE_UNAVAILABLE = "state_unavailable"
MEMBERS_IN_RECORD = int(os.getenv("CASE_RECORD_MEMBERS_MAX", "60"))
MEMBERS_REDUCED_IN_RECORD = int(os.getenv("CASE_RECORD_MEMBERS_REDUCED_MAX", "500"))
_MEMBER_KEEP = _MEMBER_ID_KEYS + ("priority", "mitre_techniques", "mitre_tactics", "rule_description",
                                  "ts", "refused", "detection_pillar") + PROVENANCE_KEYS
_MEMBER_ROLES = ("founding", "merged", "absorbed")
_RECORDED_ROLES = _MEMBER_ROLES + ("duplicate",)
RETURN_OWED, KEPT_APART, APART_LIFTED = "return_owed", "kept_apart", "apart_lifted"
_SPLIT_TRANSITIONS = (RETURN_OWED, KEPT_APART, APART_LIFTED)
TAG_COMMAND, TAG_GONE, ANALYST_JOINED = _case_state.TAG_COMMAND, _case_state.TAG_GONE, _case_state.ANALYST_JOINED
_TAG_TRANSITIONS = (TAG_COMMAND, TAG_GONE, ANALYST_JOINED)
_PLATFORM_TRANSITIONS = (("dispatched", "requeued", "exhausted", "completed_snapshot", "applied", "reopen_proposed", CARRIED, RETURNED, _case_state.AGING, _case_state.LINK_GROUP)
                         + _SPLIT_TRANSITIONS + _TAG_TRANSITIONS)
FINAL_REPORT_NOTE = "Final Incident Report"
COMPLETED_SNAPSHOT = _case_state.COMPLETED_SNAPSHOT
AGING = _case_state.AGING
LINK_GROUP = _case_state.LINK_GROUP
GROUP_EVIDENCE, GROUP_CAPACITY, GROUP_TARGET = (_case_state.GROUP_EVIDENCE, _case_state.GROUP_CAPACITY,
                                              _case_state.GROUP_TARGET)
STATE_COUNTS = {"write_failed": 0, "read_failed": 0}


class _NoRecord(Exception):
    """A case the store cannot answer for: `absent` (no alert row for this IRIS case), `unread` (IRIS gave no
    record of it: no such case, or no answer) or `iris` (its record names no epoch)."""

    def __init__(self, kind: str, detail: str):
        super().__init__(detail)
        self.kind, self.detail = kind, detail


def iris_epoch(record: dict | None) -> str:
    """Which incarnation of a case id a store row belongs to: IRIS's `case_uuid`, or its open date on an
    IRIS that gives none (U25). "" when the record carries neither: nothing is then read or written."""
    r = record if isinstance(record, dict) else {}
    uuid = str(r.get("case_uuid") or "").strip()
    if uuid:
        return uuid
    opened = case_dates(r)[0].strip()
    return f"open_date:{opened}" if opened else ""


def _epoch_of(case_id: int) -> str:
    detail = get_case(int(case_id))
    if not detail:
        raise _NoRecord("unread", f"case #{case_id} could not be read from IRIS")
    epoch = iris_epoch(detail)
    if not epoch:
        raise _NoRecord("iris", f"case #{case_id} carries neither `case_uuid` nor an open date, so no "
                                f"store row can be tied to it")
    return epoch


def _ident(case_id: int) -> tuple:
    """`(tenant, epoch)` of a case as the store holds it: the tenant bound when the platform opened the
    case — never one read from its title or its text."""
    epoch = _epoch_of(case_id)
    tenant = _case_state.tenant_of(int(case_id), epoch)
    if not tenant:
        raise _NoRecord("absent", f"the case state store holds no alert for case #{case_id}: the platform "
                                  f"did not open it, or opened it before its store existed")
    return tenant, epoch


def _not_answered(case_id, e: Exception, what: str, writing: bool = False) -> dict:
    """What a store tool answers when it cannot: `state_unavailable` (the store did not answer — wait;
    never an empty answer), `absent` (no record of this case), or the step that failed. A write that
    failed is logged `CASE_STATE_WRITE_FAILED` and counted apart from a read."""
    STATE_COUNTS["write_failed" if writing else "read_failed"] += 1
    if writing:
        log.error("[state] CASE_STATE_WRITE_FAILED %s case=%s: %s", what, case_id, e)
    if isinstance(e, decision_stamp.Unstamped):
        log.error("[state] UNSTAMPED_DECISION %s case=%s: %s", what, case_id, e)
        return {"error": f"{what} refused: {e}", STATE_UNAVAILABLE: True, "unstamped": True}
    if isinstance(e, _case_state.StateUnavailable):
        if getattr(e, "absent", False):
            log.error("[state] %s case=%s: %s — %s", what, case_id, e, _case_state.ABSENT)
            return {"error": f"the case state store has no such table: {e} — {_case_state.ABSENT}",
                    STATE_UNAVAILABLE: True, "table_absent": True}
        if not writing:
            log.warning("[state] %s case=%s: the case state store did not answer (%s)", what, case_id, e)
        return {"error": f"the case state store did not answer: {e}", STATE_UNAVAILABLE: True}
    if isinstance(e, _NoRecord):
        return {"error": e.detail, "absent": e.kind == "absent"}
    if not writing:
        log.warning("[state] %s case=%s failed: %r", what, case_id, e)
    return {"error": f"{what} failed: {e!r}"}


def _not_written(case_id, e: Exception, what: str) -> dict:
    return _not_answered(case_id, e, what, writing=True)


def _json_of(text) -> dict:
    """A JSON column of the store as a dict; {} when it is not one."""
    try:
        got = json.loads(text) if isinstance(text, str) and text else {}
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def _ident_of(alert: dict) -> str:
    return str(alert.get("event_id") or alert.get("alert_id") or alert.get("finding_id") or "").strip()


def alert_key(alert: dict) -> str:
    """The store's key of the alert a case is opened on: its rule and its own id, their digest when a URL has no room
    for them (a log can make up an id of any length), or the digest of its canonical JSON when it has no id. One event
    two rules fired on is two keys; one alert delivered twice is one."""
    a = alert if isinstance(alert, dict) else {}
    preset = a.get("alert_key")
    if isinstance(preset, str) and preset:
        return preset
    ident = _ident_of(a)
    key = f"id:{a.get('rule_id') or a.get('alert_type') or ''}:{ident}"
    return key if ident and len(key) <= 512 else f"sha:{_case_state.digest(key if ident else a)}"


def member_key(member: dict) -> str:
    """`case:<cid>` for a folded case, `alert:<rule>:<id>` for an absorbed detection, else `sha:<digest>` —
    so an alert Kafka delivers twice is one member, never two."""
    m = member if isinstance(member, dict) else {}
    cid = m.get("cid")
    if str(cid).isdigit() and int(cid):
        return f"case:{int(cid)}"
    ident = _ident_of(m)
    key = f"alert:{m.get('rule_id') or m.get('alert_type') or ''}:{ident}"
    return key if ident and len(key) <= 512 else "sha:" + _case_state.digest(
        key if ident else {k: v for k, v in m.items() if k not in ("cid", "fold_basis")})


def _triage_columns(verdict) -> dict:
    """TORA's triage at creation as the store's `triage_*` columns: its verdict, a failure — never shown
    as a verdict (A3-03) — or none."""
    t = triage_entry(verdict)
    if t["kind"] == "triage":
        try:
            conf = float(verdict.get("confidence")) if verdict.get("confidence") is not None else None
        except (TypeError, ValueError):
            conf = None
        return {"triage_state": "ok", "triage_verdict": str(t.get("verdict") or ""),
                "triage_confidence": conf, "triage_rationale": str(t.get("rationale") or "")}
    if t["kind"] == "triage_failed":
        return {"triage_state": "failed", "triage_verdict": "", "triage_confidence": None,
                "triage_rationale": f"{TRIAGE_FAILED}: {t['reason']}"}
    return {"triage_state": "not_triaged", "triage_verdict": "", "triage_confidence": None,
            "triage_rationale": str(t.get("reason") or "")}


def _severity_of(d: dict) -> int:
    try:
        return max(0, min(255, int(d.get("severity_id") or 0)))
    except (TypeError, ValueError):
        return 0


def _alert_row(tenant: str, key: str, alert: dict, verdict, kind: str) -> dict:
    text = json.dumps(alert, ensure_ascii=False, sort_keys=True, default=str)
    sim = alert.get("sim_run_id")
    pivot = (f"{alert['entity_kind']}={alert['entity_value']}"
             if alert.get("entity_kind") and alert.get("entity_value") else "")
    return {"tenant_id": tenant, "alert_key": key, "kind": kind, "alert_id": _ident_of(alert),
            "rule_id": str(alert.get("rule_id") or alert.get("alert_type") or ""), "pivot": pivot,
            "severity_at_create": _severity_of(alert),
            "sim_run_id": [str(x) for x in (sim if isinstance(sim, (list, tuple)) else [sim]) if x],
            **_triage_columns(verdict), "triage_insufficient": int(bool(alert.get("insufficient"))),
            "alert_json": text, "alert_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "received_at": alert.get("received_at") or None}



RETRY_FIRST_S = 30
RETRY_MAX_S = 900


def retry_delay(attempts: int) -> int:
    """Seconds before the next try of an alert IRIS refused `attempts` times: 30 s, doubling, at most 15 min."""
    return min(RETRY_FIRST_S * 2 ** max(0, int(attempts) - 1), RETRY_MAX_S)


def _ms_text(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]


def hold_for_retry(tenant: str, alert: dict, verdict, kind: str, *, received: dict, topic: str, known,
                   error: str, prev: dict | None = None, decided: dict | None = None) -> dict:
    """Keep an alert IRIS opened no case for in its `creating` row, with what its retry needs: the
    alert as it arrived, its topic, TORA's answer and precedent block, the tries so far and when the next is due.
    `prev` is the row a retry ran from: its key and first arrival hold, whatever key this run computed.

    `{"held": True, "alert_key", "attempts", "next_attempt_at"}`, or the store's error answer (`_not_written`: no
    `held`, `unstamped` and an `UNSTAMPED_DECISION` line for a call without its stamp) when the store did not take
    it: the caller must not let the alert go."""
    t = str(tenant or "").strip()
    a = alert if isinstance(alert, dict) else {}
    prev = prev or {}
    key = str(prev.get("alert_key") or alert_key(a))
    attempts = int(prev.get("attempts") or 0) + 1
    now = datetime.now(timezone.utc)
    due = _ms_text(datetime.fromtimestamp(now.timestamp() + retry_delay(attempts), timezone.utc))
    keep = json.dumps({"alert": received, "topic": topic, "verdict": verdict, "known": known},
                      ensure_ascii=False, sort_keys=True, default=str)
    row = dict(_alert_row(t, key, a, verdict, kind), state="creating",
               received_at=str(prev.get("received_at") or _ms_text(now)), attempts=attempts,
               next_attempt_at=due, last_error=str(error or ""), retry_json=keep, **decision_stamp.columns(decided))
    try:
        _case_state.put("case_alert", [row], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_written(f"new alert={key}", e, "hold_for_retry")
    log.warning("[state] RETRY_HELD alert=%s tenant=%s attempt=%d next=%s: %s", key, t, attempts, due, error)
    return {"held": True, "alert_key": key, "attempts": attempts, "next_attempt_at": due}



def retries_due(limit: int = 20) -> list | dict:
    """The held alerts whose next try is due; an error envelope when the store does not answer."""
    try:
        return _case_state.retries_due(limit)
    except (_case_state.StateUnavailable, ValueError) as e:
        log.warning("[state] RETRIES_UNREAD: %s", e)
        return _not_answered(0, e, "retries_due")


def receive_alert(tenant: str, alert: dict, kind: str, at: str, decided: dict | None = None) -> dict:
    """Record a detection the moment the bridge takes it: its `case_alert` row in `received`, the
    alert as it arrived, before anything is decided about it. A key the store already holds keeps its row, so a
    redelivered alert does not undo what became of it, and keeps its first arrival. `{"received": True, "state",
    "received_at"}`, or the store's error answer (`_not_written`: no `received`, `unstamped` and an
    `UNSTAMPED_DECISION` line for a call without its stamp) when the store did not record it: the caller must not
    let it go."""
    t = str(tenant or "").strip()
    a = alert if isinstance(alert, dict) else {}
    key = alert_key(a)
    try:
        held = _case_state.alert_by_key(t, key)
        if held:
            return {"received": True, "state": str(held.get("state") or ""), "existing": True,
                    "received_at": str(held.get("received_at") or at)}
        _case_state.put("case_alert", [dict(_alert_row(t, key, a, None, kind), state="received", received_at=at,
                                            **decision_stamp.columns(decided))], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_written(f"new alert={key}", e, "receive_alert")
    return {"received": True, "state": "received", "received_at": at}


def settle_alert(tenant: str, key: str, outcome: str, case_id: int = 0, verdict=None,
                 decided: dict | None = None) -> dict | None:
    """Give an alert's row the outcome the bridge reached: folded, a duplicate, filed, TORA's FP,
    dropped, unreadable, or what a retry reached. A row another writer settled (a case opened, a tenant held
    unmapped) keeps its own. A write the store refuses leaves the row as it was, which reads as not yet settled;
    a held one runs again and dedup answers it. One refused for its stamp is answered (`unstamped`,
    `state_unavailable`) and counted in the caller (`_stamp_refusal_is_counted`), so the bridge waits with the alert
    instead of moving past it; None otherwise."""
    t, k = str(tenant or ""), str(key or "")
    try:
        now = _case_state.alert_by_key(t, k)
        if not now or now.get("state") not in ("received", "creating"):
            return
        done = dict(state=outcome, case_id=int(case_id or 0), next_attempt_at=None,
                    iris_epoch=_epoch_of(int(case_id)) if case_id else "", **decision_stamp.columns(decided))
        if verdict:
            done.update(_triage_columns(verdict))
        _case_state.put("case_alert", [_case_state.again("case_alert", now, done)], role="platform")
    except decision_stamp.Unstamped as e:
        return _not_written(int(case_id or 0), e, "settle_alert")
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        log.error("[state] ALERT_OUTCOME_UNWRITTEN alert=%s outcome=%s: %s", k, outcome, e)
        return _not_written(f"settle alert={k}", e, "settle_alert")
    return None



_ALERT_BUCKETS = {"open": "open", "folded": "folded", "duplicate": "duplicate", "triaged_fp": "triaged_fp",
                  "filed": "filed", "dropped_stale": "dropped", "dropped_self_monitor": "dropped",
                  "dropped_no_tenant": "dropped", "dropped_non_alert": "dropped", "unmapped": "unmapped", "unreadable": "unreadable"}


def _seconds(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return int(f) if f == f and f >= 0 else None


def alert_stats(tenant_ids: list | None = None, days: float = 1.0) -> dict:
    """The alert table read for a person: per tenant, the alerts that arrived in the last `days` and
    what became of them, the median and p90 seconds from arrival to case, and the alerts still held for an IRIS
    retry, oldest first. One read for `make alert-stats` and the bot's /alerts. `{"tenants", "waiting", "days"}` or
    the store's error."""
    names = [str(x) for x in tenant_ids or []]
    since = int((time.time() - float(days) * 86400) * 1000)
    try:
        states = _case_state.alert_states(names, since)
        waiting = _case_state.alerts_waiting(names)
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_answered("-", e, "alert_stats")
    per: dict = {}
    for r in states:
        row = per.setdefault(r["tenant_id"], {"tenant_id": r["tenant_id"], "received": 0})
        n = int(r.get("alerts") or 0)
        row["received"] += n
        state = str(r.get("state") or "")
        bucket = "retrying" if state == "creating" and int(r.get("held") or 0) else _ALERT_BUCKETS.get(state, "unsettled")
        row[bucket] = row.get(bucket, 0) + n
        if state == "open":
            for q in ("to_case_p50_s", "to_case_p90_s"):
                if _seconds(r.get(q)) is not None:
                    row[q] = _seconds(r.get(q))
    for w in waiting:
        row = per.get(w.get("tenant_id"))
        if row is not None and "retry_oldest_s" not in row and _seconds(w.get("waiting_s")) is not None:
            row["retry_oldest_s"] = _seconds(w.get("waiting_s"))
    return {"tenants": [per[k] for k in sorted(per)], "waiting": waiting, "days": float(days)}


ALERTS_RECEIVED_PAGE = 5000
ALERTS_RECEIVED_MAX_DAYS = 31


def alerts_received(tenant_id: str, since_ms: int, until_ms: int, limit: int = ALERTS_RECEIVED_PAGE) -> dict:
    """Every alert of one tenant the bridge received between two instants (epoch ms), as the alert table holds it now:
    its outcome, case and epoch, the alert whole under `alert_json` (`case_state.alerts_received`). The range grader's
    and the replay gate's read. `{"rows", "more"}`, `more` when the window held more than
    `limit`, which is clamped to 1..ALERTS_RECEIVED_PAGE; `{"error", "refused": "WINDOW_TOO_LONG"}` for a window
    longer than ALERTS_RECEIVED_MAX_DAYS; or the store's error."""
    try:
        since, until, limit = int(since_ms), int(until_ms), min(max(int(limit), 1), ALERTS_RECEIVED_PAGE)
    except (TypeError, ValueError) as e:
        return {"error": f"alerts_received refused: {e}", "refused": "NOT_A_NUMBER"}
    if until - since > ALERTS_RECEIVED_MAX_DAYS * 86400000:
        return {"error": f"alerts_received refused: a window of {(until - since) / 86400000:.1f} days is longer than "
                         f"{ALERTS_RECEIVED_MAX_DAYS}", "refused": "WINDOW_TOO_LONG"}
    try:
        rows = _case_state.alerts_received(str(tenant_id or ""), since, until, limit + 1)
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_answered("-", e, "alerts_received")
    page, beyond = capped(rows, limit)
    return {"rows": page, "more": beyond > 0}


def alerts_held() -> dict:
    """How many alerts wait for an IRIS retry across the platform, and the oldest's wait in seconds: no tenant and
    no alert, for the bot's platform condition."""
    try:
        got = _case_state.alerts_held()
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_answered("-", e, "alerts_held")
    return {"held": int(got.get("held") or 0), "oldest_s": _seconds(got.get("oldest_s")) or 0}


def _adopt_created(tenant: str, row: dict, alert: dict):
    """A `creating` row left by a process that stopped between the IRIS add and its second write: the case
    IRIS may hold, found by the alert's id in `case_soc_id` (U26). `(cid, epoch)` of the one open case
    carrying it, else None — and the case is asked for again."""
    soc = _ident_of(alert)
    if not soc:
        return None
    rows = _iris_rows(_get(f"/manage/cases/filter?case_soc_id={quote(soc)}&page=1&per_page=5"),
                      "data", "cases") or []
    open_ = [r for r in rows if str(r.get("case_soc_id") or "") == soc and not case_dates(r)[1]]
    if len(open_) != 1:
        return None
    cid = int(open_[0].get("case_id") or 0)
    epoch = iris_epoch(get_case(cid)) if cid else ""
    if not epoch:
        return None
    _case_state.put("case_alert", [dict(row, state="open", case_id=cid, iris_epoch=epoch)], role="platform")
    log.warning("[state] OPEN_CASE_RECOVERED case=%s alert=%s: an earlier open stopped after IRIS made the "
                "case; its record is completed instead of a second case", cid, row["alert_key"])
    return cid, epoch


def _member_row(tenant: str, umbrella: int, epoch: str, member: dict, role: str, basis: str,
                state: str, counts: dict | None = None) -> dict:
    m = {k: v for k, v in (member or {}).items() if k not in ("cid", "fold_basis")}
    cid = member.get("cid") if isinstance(member, dict) else None
    cid = int(cid) if str(cid).isdigit() else 0
    ent = (f"{m['entity_kind']}={m['entity_value']}" if m.get("entity_kind") and m.get("entity_value")
           else next((f"{f}={m[f]}" for f in ("hostname", "user_name", "src_ip", "dst_ip") if m.get(f)), ""))
    when = entity_scope.parse_ts(m.get("time") or m.get("event_time") or m.get("ts"))
    c = counts or {}
    return {"tenant_id": tenant, "umbrella_case_id": int(umbrella), "iris_epoch": epoch,
            "member_key": member_key({"cid": cid, **m}), "role": role, "state": state,
            "member_case_id": cid, "member_iris_epoch": _epoch_of(cid) if cid else "",
            "fold_basis": str(basis or ""), "provenance": provenance_mark(m),
            "rule_id": str(m.get("rule_id") or m.get("alert_type") or ""), "entity": ent,
            "severity": _severity_of(m), "event_time": when.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] if when else None,
            "member_alert_json": json.dumps(m, ensure_ascii=False, sort_keys=True, default=str),
            **{k: int(c.get(k) or 0) for k in ("moved_tasks", "merged_answers", "copied_notes", "dropped_answers",
                                               "copied_files", "failed")},
            "unreadable": int(bool(c.get("unreadable")))}


def _held_unmapped(row: dict, e: UnmappedTenant, what: str) -> dict:
    """An alert of a tenant with no IRIS customer of its own (A6-07): its `case_alert` row as `unmapped`,
    the alert whole, where it waits for the tenant to be declared — no case and no IRIS Alert is made."""
    try:
        _case_state.put("case_alert", [dict(row, state=UNMAPPED)], role="platform")
    except (_case_state.StateUnavailable, ValueError) as err:
        return _not_written("new", err, what)
    log.error("[iris] UNMAPPED_TENANT %s refused tenant=%s alert=%s kind=%s system=%s: %s; the alert waits in "
              "the case state store as %r", what, row["tenant_id"], row["alert_key"], row["kind"],
              row.get("case_system") or _case_state.CASE_SYSTEM, e, UNMAPPED)
    return {"error": f"{what} refused: {e}", UNMAPPED: row["tenant_id"]}


def open_case(name: str, tenant: str, alert: dict, verdict: dict | None = None, kind: str = "detection",
              decided: dict | None = None) -> dict:
    """Open a case and record what it was opened on — the store's outbox (design §2.4.1): a `creating`
    row, the IRIS add (`create_case`), then the row again with the case id and its epoch. The same alert
    asked again (Kafka delivers it twice) answers the case already made. The platform opens no `campaign` case
    since an incident's container is one of its own cases; the kind is still read where the store
    holds one.

    `{"case_id", "iris_epoch"}`; `{"error", "state_unavailable": True}` when the store cannot be written
    — no case is made and the caller waits; `{"error", "unmapped": tenant}` when the tenant has no IRIS
    customer of its own — no case is made and the alert waits in the store (`_held_unmapped`); `{"error"}`
    when IRIS made none. A case IRIS made whose second row could not follow carries `case_id` and `error`
    both, and is counted."""
    a = alert if isinstance(alert, dict) else {}
    t = str(tenant or "").strip()
    if not t or str(a.get("tenant_id") or "").strip() != t:
        return {"error": f"open_case refused: tenant {tenant!r} is not the alert's {a.get('tenant_id')!r}"}
    if kind not in ("detection", "hunt", "campaign", "tuning"):
        return {"error": f"open_case refused: {kind!r} is not a kind of case the platform opens"}
    key = alert_key(a)
    row = dict(_alert_row(t, key, a, verdict, kind), **decision_stamp.columns(decided))
    try:
        held = _case_state.alert_by_key(t, key)
        if held and int(held.get("case_id") or 0) and held.get("state") == "open" \
                and iris_epoch(get_case(int(held["case_id"]))) == str(held.get("iris_epoch") or ""):
            log.info("[state] OPEN_CASE alert=%s asked again — case %s already holds it", key, held["case_id"])
            return {"case_id": int(held["case_id"]), "iris_epoch": held["iris_epoch"], "existing": True}
        if held and held.get("state") == "creating":
            got = _adopt_created(t, row, a)
            if got:
                return {"case_id": got[0], "iris_epoch": got[1], "existing": True}
        _case_state.put("case_alert", [dict(row, state="creating")], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_written("new", e, "open_case")
    try:
        cid = create_case(name=name, tenant=t, alert=a, verdict=verdict, kind=kind)
    except UnmappedTenant as e:
        return _held_unmapped(row, e, "open_case")
    except CustomersUnread as e:
        return {"error": f"open_case: {e} — its `creating` row stays for the next delivery"}
    if not cid:
        return {"error": "IRIS did not open the case — its `creating` row stays for the next delivery"}
    try:
        epoch = _epoch_of(cid)
        _case_state.put("case_alert", [dict(row, state="open", case_id=int(cid), iris_epoch=epoch)],
                        role="platform")
        triage_floor = guardrails.floor_codes((verdict or {}).get(guardrails.FLOOR_KEY))
        if triage_floor:
            _floor_put(t, int(cid), epoch, "triage", {"reasons": triage_floor})
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return dict(_not_written(cid, e, "open_case"), case_id=int(cid))
    log.info("[state] OPEN_CASE case=%s kind=%s tenant=%s alert=%s", cid, kind, t, key)
    return {"case_id": int(cid), "iris_epoch": epoch}




def record_member(umbrella_case_id: int, member: dict, role: str, basis: str = "", state: str = "moved",
                  counts: dict | None = None, analyst: bool = False, decided: dict | None = None) -> dict:
    """One detection of an umbrella (design §2.4.2): a case folded in (`member["cid"]`, roles founding
    and merged) or an alert absorbed with no case — or, on any open case, a `duplicate` of its signature,
    entity and event-time window (design G12). A fold writes `moving` BEFORE its tasks and notes move
    and `moved` with what moved after; the `moved` row of a case is the redirect child → umbrella. The
    member's tenant must be the umbrella's. An alert already recorded answers `already`. A case an
    analyst reopened after the platform closed it is refused before anything moves (`reopened`), unless `analyst`, their own
    merge tag; and so is one the store records closed or deleted (`ended`)."""
    if role not in _RECORDED_ROLES or state not in ("moving", "moved", "failed"):
        return {"error": f"record_member refused: role {role!r} / state {state!r}"}
    m = member if isinstance(member, dict) else {}
    try:
        tenant, epoch = _ident(umbrella_case_id)
        if str(m.get("tenant_id") or tenant) != tenant:
            return {"error": f"record_member refused: campaign #{umbrella_case_id} is {tenant!r}'s and the "
                             f"member names {m.get('tenant_id')!r}"}
        row = dict(_member_row(tenant, umbrella_case_id, epoch, m, role, basis, state, counts),
                   **decision_stamp.columns(decided))
        if state == "moving" and row["member_case_id"]:
            lc = _case_state.life(_case_state.transitions(tenant, row["member_case_id"], row["member_iris_epoch"]))
            if lc["state"] == "reopened" and not analyst:
                return {"error": f"record_member refused: case #{row['member_case_id']} was reopened by an analyst "
                                 f"after the platform closed it — the platform does not fold it again",
                        "reopened": True}
            if lc["state"] in ("closed", "deleted"):
                return {"error": f"record_member refused: the store records case #{row['member_case_id']} "
                                 f"{lc['state']} — nothing of it moves again", "ended": True}
        have = _case_state.member(tenant, umbrella_case_id, epoch, row["member_key"])
        if have and have.get("state") == state and state != "moving":
            return {"recorded": False, "already": True, "member_key": row["member_key"]}
        marked = _mark_container(tenant, umbrella_case_id, epoch, basis, decided) if role in _MEMBER_ROLES else False
        _case_state.put("case_members", [row], role="platform")
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return _not_written(umbrella_case_id, e, "record_member")
    return {"recorded": True, "member_key": row["member_key"], "first": have is None, "container_marked": marked}


def _mark_container(tenant: str, case_id: int, epoch: str, basis: str, decided: dict | None) -> bool:
    """Mark a case an incident's container, once: a `container` transition naming the basis its
    first member folded on. The role is the store's, asked of it each time — never held here, where a store wiped
    under a running iris-mcp would leave it unmarked; the case's name, Summary and fields stay its owner's and are
    not written for it. True when this call marked it."""
    if _case_state.container(tenant, case_id, epoch):
        return False
    _case_state.put("case_transitions", [{"tenant_id": tenant, "case_id": int(case_id), "iris_epoch": epoch,
                                          "transition_id": _case_state.CONTAINER, "state": _case_state.CONTAINER,
                                          "snapshot_json": json.dumps({"basis": str(basis or "")}, ensure_ascii=False),
                                          **decision_stamp.columns(decided)}],
                    role="platform")
    log.info("[state] CONTAINER case=%s tenant=%s basis=%s", case_id, tenant, inline(basis))
    return True


def is_container(record: dict | None) -> bool:
    """Whether a `case_record` answer is an incident's container: the role the store records (`role`), or an
    umbrella opened before containers (`kind` campaign)."""
    r = record if isinstance(record, dict) else {}
    return r.get("role") == _case_state.CONTAINER or r.get("kind") == "campaign"


def _member_view(row: dict, whole: bool) -> dict:
    m = _json_of(row.get("member_alert_json"))
    if not whole:
        events = sum(isinstance(e, dict) for e in m.get("contributing_events") or [])
        m = {**{k: m[k] for k in _MEMBER_KEEP if m.get(k) not in (None, "", [], {})}, **_declaration(m),
             "fired_on": list(fired_on.actions(m).values())}
        if events:
            m["contributing_events_omitted"] = f"{events} event(s), whole in this member's row and in the **{MEMBERS_FILE}** evidence file"
    return dict(m, cid=int(row.get("member_case_id") or 0) or None, fold_basis=row.get("fold_basis") or "", member_role=row.get("role"))


def _with_members(alert: dict, rows: list, summary: dict | None = None) -> dict:
    """An umbrella's alert with its members as the store holds them: the oldest and the latest `MEMBERS_IN_RECORD`
    whole, up to `MEMBERS_REDUCED_IN_RECORD` after the oldest reduced, any others counted and pointed to; the case
    ids folded in; the worst severity and every technique. `rows` are member rows oldest first: every one, or the
    ones `case_state.member_edges` read with `summary` (`case_state.member_summary`), which then gives the counts,
    the ids, the severity and the techniques of every member."""
    live = [r for r in rows if r.get("role") in _MEMBER_ROLES and r.get("state") in ("moving", "moved")]
    keep = MEMBERS_IN_RECORD // 2
    tail = len(live) - (MEMBERS_IN_RECORD - keep)
    views = [_member_view(r, i < keep or i >= tail) for i, r in enumerate(live)]
    views.sort(key=lambda m: (_alert_ms(m.get) is None, _alert_ms(m.get) or 0))
    s = summary or {"live": len(views), "member_cases": sorted({m["cid"] for m in views if m.get("cid")}),
                    "severity": max([0] + [int(r.get("severity") or 0) for r in live]), "techniques": []}
    total = max(int(s.get("live") or 0), len(views))
    out = dict(alert, campaign_member_alerts=views, campaign_members=list(s.get("member_cases") or []),
               campaign_members_total=total, severity_id=max(_severity_of(alert), int(s.get("severity") or 0)))
    if len(live) > MEMBERS_IN_RECORD:
        out["campaign_member_alerts_reduced"] = (
            f"{tail - keep} of {total} member(s) reduced to identity, declaration and band; every one is "
            f"whole in the **{CAMPAIGN_MEMBERS_NOTE}** note")
    if total > len(views):
        out["campaign_member_alerts_omitted"] = (
            f"{total - len(views)} of {total} member(s) are not in this record — those after the "
            f"{min(len(views), max(tail, 0))} oldest and before the {len(views) - max(tail, 0)} latest; every one is "
            f"whole in the **{CAMPAIGN_MEMBERS_NOTE}** note, its **{MEMBERS_FILE}** evidence file and `case_members`")
    have = list(alert.get("mitre_techniques") or [])
    for t in [t for m in views for t in (m.get("mitre_techniques") or [])] + list(s.get("techniques") or []):
        if t and t not in have:
            have.append(t)
    if have:
        out["mitre_techniques"] = have
    return out


def case_record(case_id: int) -> dict:
    """The case as the store holds it — what every decision about it reads:
    `{"case_id", "tenant_id", "iris_epoch", "kind", "alert", "triage", "verdict", "duplicates"}`. `alert` is
    the alert the case was opened on, whole (an umbrella's after its lookback, with its members), carrying
    `corroborating_engines` when its duplicates came from another named engine than it did; `verdict` the
    latest AI conclusion (without its report), None before one; `duplicates` the store's counts of the
    duplicates folded into it (`case_state.duplicate_counts`); an umbrella's `members` what all its members
    add up to (`case_state.member_summary`) with `folded`, the cases folded into it (`case_state.folded`).
    `{"error", "absent": True}` for a case the platform holds no record of; `{"error", "state_unavailable": True}`
    when the store did not answer."""
    members = None
    try:
        tenant, epoch = _ident(case_id)
        row = _case_state.alert(tenant, case_id, epoch)
        if not row:
            raise _NoRecord("absent", f"no alert row for case #{case_id}")
        alert = _json_of(row.get("alert_json"))
        if not alert:
            raise _NoRecord("absent", f"the alert recorded for case #{case_id} is not a JSON object")
        if str(alert.get("tenant_id") or "") != tenant:
            log.warning("[state] case %s: its recorded alert names tenant %r, the record %r — the record's "
                        "is used", case_id, alert.get("tenant_id"), tenant)
            alert["tenant_id"] = tenant
        kind = str(row.get("kind") or "")
        alert[case_origin.KEY] = case_origin.opened_on(kind, row)
        mark = None if kind == "campaign" else _case_state.container(tenant, case_id, epoch)
        if kind == "campaign" or mark:
            members = _case_state.member_summary(tenant, case_id, epoch)
            keep = MEMBERS_IN_RECORD // 2
            edges = _case_state.member_edges(tenant, case_id, epoch, keep + MEMBERS_REDUCED_IN_RECORD,
                                             MEMBERS_IN_RECORD - keep)
            alert = _with_members(alert, edges, members)
            members = dict(members, folded=_case_state.folded(tenant, case_id, epoch),
                           other_us=_case_state.other_us(tenant, case_id, epoch))
            if mark:
                alert["campaign"] = True
                alert.setdefault("campaign_reason", _json_of(mark.get("snapshot_json")).get("basis")
                                 or "the incident's container")
        v = _case_state.verdict(tenant, case_id, epoch)
        checks = _json_of((v or {}).get("checks_json"))
        ruled_out = (checks.get("scope") or {}).get("ruled_out_channels")
        dups = _case_state.duplicate_counts(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "case_record")
    engines = corroborating([own_engine(alert)] + list(dups.get("by_engine") or {}))
    if engines:
        alert["corroborating_engines"] = engines
    return {"case_id": int(case_id), "tenant_id": tenant, "iris_epoch": epoch, "kind": kind,
            **({"role": _case_state.CONTAINER} if members is not None else {}),
            "alert": alert, "duplicates": dups, **({"members": members} if members is not None else {}),
            "triage": {k[len("triage_"):]: row.get(k) for k in ("triage_state", "triage_verdict",
                                                                 "triage_confidence", "triage_rationale")},
            "verdict": (dict({k: v.get(k) for k in ("run_id", "dispatch_id", "trigger", "ai_proposed_verdict",
                                                    "ai_final_verdict", "ai_final_by", "ai_final_conclusion",
                                                    "result_key")}, checks_silent=silent_checks(v.get("checks_json")),
                             stopped=stopped_run.cause(v),
                             link_group_read=checks.get("link_group_read") or [],
                             scope={"ruled_out_channels": ruled_out} if isinstance(ruled_out, list) else {},
                             verdict_clause=str(checks.get("verdict_clause") or ""))
                        if v else None)}


def case_tenant(case_id: int) -> dict:
    """Whose case this is, as the store holds it: `{"case_id", "tenant_id", "iris_epoch"}`, or the same error answers as
    `case_record`. For a reader that needs nothing else of the case (`feedback_collector.kb_access`)."""
    try:
        tenant, epoch = _ident(case_id)
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "case_tenant")
    return {"case_id": int(case_id), "tenant_id": tenant, "iris_epoch": epoch}


def tenant_registered(tenant: str) -> dict:
    """Whether `aletheia-tenant-iris-customers` declares this tenant: `{"tenant_id", "registered"}`, or `{"error"}` when the
    registry cannot be read here. One declaring no tenant is unread, or every tenant would read as a stranger."""
    held = _tenant_customers()
    if not held:
        return {"error": f"{TENANT_CUSTOMER_DIR} declares no tenant on this pod"}
    return {"tenant_id": str(tenant or ""), "registered": str(tenant or "") in held}


def case_precedent(case_id: int) -> dict:
    """What the case's latest conclusion left for later cases (`precedents.draft`, kept on its verdict row by `conclude_case`), with
    the verdict it states and its tenant and epoch as the store holds them: `{"case_id", "tenant_id", "iris_epoch", "concluded",
    "run_id", "ai_final_verdict", "ai_final_by", "ai_final_conclusion", "silent", "precedent"}`. `concluded` False with no verdict
    row; `precedent` {} for a run that decided no matrix. The store's error answers otherwise, never an empty case."""
    try:
        tenant, epoch = _ident(case_id)
        v = _case_state.verdict(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "case_precedent")
    if not v or stopped_run.cause(v):
        return {"case_id": int(case_id), "tenant_id": tenant, "iris_epoch": epoch, "concluded": False, "precedent": {}}
    drafted = _json_of(v.get("checks_json")).get("precedent")
    return {"case_id": int(case_id), "tenant_id": tenant, "iris_epoch": epoch, "concluded": True,
            **{k: v.get(k) for k in ("run_id", "ai_final_verdict", "ai_final_by", "ai_final_conclusion")},
            "silent": silent_checks(v.get("checks_json")), "precedent": drafted if isinstance(drafted, dict) else {}}


def case_members(case_id: int, after: str = "", limit: int = 0) -> dict:
    """An umbrella's member rows a page at a time, in the order written, each with its alert whole under `alert`:
    `{"tenant_id", "iris_epoch", "rows", "total", "next"}` — `total` every member of the umbrella, `next` the `after`
    of the following page, "" after the last (`case_state.member_page`, at most `MEMBERS_PAGE` rows a page). A reader
    of every member asks again with `next` until it is "". Or the same error answers as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        page = _case_state.member_page(tenant, case_id, epoch, after, limit or _case_state.MEMBERS_PAGE)
        total = _case_state.member_count(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "case_members")
    return {"tenant_id": tenant, "iris_epoch": epoch, "total": total, "next": page["next"],
            "rows": [dict({k: v for k, v in r.items() if k != "member_alert_json"},
                          alert=_json_of(r.get("member_alert_json")),
                          decided=decision_stamp.of(r) or decision_stamp.UNSTAMPED) for r in page["rows"]]}


def case_umbrella(case_id: int) -> dict:
    """`{"umbrella": <case id> | None}`: the campaign a case's work moved to, from its `moved` member row."""
    try:
        tenant, epoch = _ident(case_id)
        got = _case_state.umbrella_of(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "case_umbrella")
    return {"umbrella": int(got["umbrella_case_id"]) if got else None}


LINK_KINDS = {"hostname": "host", "dst_ip": "destination asset", "src_ip": "source address", "user_key": "account",
              "user_name": "account", "session_id": "session", "swarm": "swarm of refused attempts",
              "link_group": "link group of one rule's fan-out from one shared source",
              "machine": "machine, by its identity"}
LINK_ACTORS = ("different", "absent", "same")
LINK_MAY_AFFECT, LINK_REFERENCE = "may affect impact", "reference"
LINK_WEIGH = f"{LINK_MAY_AFFECT}: weighed from the other side"


def _weight_rank(w) -> int:
    """A link's weight ranked: its own sign touching impact, then weighed from the other side, then reference."""
    w = str(w or "")
    return 3 if w.startswith(LINK_MAY_AFFECT) and not w.startswith(LINK_WEIGH) else 2 if w.startswith(LINK_WEIGH) \
        else 1 if w else 0


def record_link(case_id: int, linked_case_id: int, entity_kind: str, entity: str, actor: str, reason: str,
                window_s: int, event_time: str = "", linked_event_time: str = "", held: str = "",
                impact=None, decided: dict | None = None) -> dict:
    """Record a weak link between two cases of one tenant: one `case_links` row on each, its reason and both event
    times whole, and how the other case bears on each side's impact (`LINK_MAY_AFFECT`, `LINK_REFERENCE`): `impact`,
    [#linked_case_id's weight on #case_id, #case_id's on #linked_case_id], the bridge's over the two cases' alerts
    (`link_alerts`), "" when not given; then the platform's line on each Summary, with `held`, why the two were
    linked and not folded. A link already recorded answers `already`, writing nothing."""
    a, b, val = int(case_id or 0), int(linked_case_id or 0), str(entity or "").strip()
    if a <= 0 or b <= 0 or a == b or entity_kind not in LINK_KINDS or actor not in LINK_ACTORS or not val:
        return {"error": f"record_link refused: cases #{a} and #{b}, {entity_kind!r} {val!r}, actor {actor!r}"}

    def _ms(v):
        t = entity_scope.parse_ts(v)
        return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] if t else None

    basis = f"{entity_kind}={val}"
    try:
        tenant, ea = _ident(a)
        tb, eb = _ident(b)
        if tb != tenant:
            return {"error": f"record_link refused: case #{a} is {tenant!r}'s and case #{b} {tb!r}'s"}
        if any(r.get("link_id") == f"{b}|{basis}" for r in _case_state.links(tenant, [f"{a}|{ea}"])):
            return {"recorded": False, "already": True}
        impact = list(impact) if isinstance(impact, (list, tuple)) and len(impact) == 2 else ["", ""]
        rows = [{"tenant_id": tenant, "case_id": cid, "iris_epoch": epoch, "link_id": f"{other}|{basis}",
                 "linked_case_id": other, "linked_iris_epoch": other_epoch, "entity_kind": entity_kind, "entity": val,
                 "actor": actor, "reason": str(reason or ""), "window_s": int(window_s or 0),
                 "event_time": _ms(mine), "linked_event_time": _ms(theirs), "impact": str(weight or ""),
                 **decision_stamp.columns(decided)}
                for cid, epoch, other, other_epoch, mine, theirs, weight in (
                    (a, ea, b, eb, event_time, linked_event_time, impact[0]),
                    (b, eb, a, ea, linked_event_time, event_time, impact[1]))]
        _case_state.put("case_links", rows, role="platform")
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return _not_written(a, e, "record_link")
    said = sum(bool(_append_summary(cid, "platform", [{"kind": "linked", "case": other, "what": LINK_KINDS[entity_kind],
                                                        "entity": val, "actor": actor,
                                                        **({"held": str(held)} if held else {})}]))
               for cid, other in ((a, b), (b, a)))
    log.info("[state] LINK case=%s linked=%s %s actor=%s summary_lines=%d/2", a, b, basis, actor, said)
    return {"recorded": True, "said": said}


def link_alert(tenant: str, case_id: int, epoch: str) -> dict:
    """A case's alert as the store holds it, for weighing a link: an incident's with every technique its live members
    carry (`case_state.member_summary`)."""
    row = _case_state.alert(tenant, int(case_id), epoch)
    a = _json_of(row.get("alert_json")) if row else {}
    more = (_case_state.member_summary(tenant, int(case_id), epoch) or {}).get("techniques") or []
    return dict(a, mitre_techniques=list(dict.fromkeys([*(a.get("mitre_techniques") or []), *more]))) if more else a


def link_alerts(case_ids: list) -> dict:
    """`{"alerts": [[case id, its alert as `link_alert` reads it]]}` of each of `case_ids`, for the bridge to weigh the
    link between them (decision 13b); the same error answers as `case_record`."""
    out = []
    try:
        for c in dict.fromkeys(int(c) for c in case_ids or ()):
            tenant, epoch = _ident(c)
            out.append([c, link_alert(tenant, c, epoch)])
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(int((list(case_ids or ()) or [0])[0]), e, "link_alerts")
    return {"alerts": out}


def incident_links(case_id: int) -> dict:
    """The links of incident #case_id and of each case folded into it, for the bridge to weigh again as the incident
    grows (decision 13b) — but a link group's own link (the pattern itself) and one inside the
    incident: `{"alert": its alert (`link_alert`), "rows": [{"case_id", "link_id", "linked_case_id", "entity_kind",
    "entity", "impact", "back_link_id", "back_impact"}] — `back_` the other case's row of that link, "alerts": [[other
    case, its alert]]}`; the same error answers as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        folded = [f"{int(r['member_case_id'])}|{r.get('member_iris_epoch') or ''}"
                  for r in _case_state.folded(tenant, case_id, epoch)
                  if r.get("state") == "moved" and int(r.get("member_case_id") or 0)]
        mine = {int(case_id)} | {int(k.split("|", 1)[0]) for k in folded}
        rows = [r for r in _case_state.links(tenant, [f"{int(case_id)}|{epoch}", *folded])
                if r.get("entity_kind") != "link_group" and int(r.get("linked_case_id") or 0) not in mine]
        others = {int(r["linked_case_id"]): str(r.get("linked_iris_epoch") or "") for r in rows}
        back = {(int(r.get("case_id") or 0), r.get("link_id")): r
                for r in _case_state.links(tenant, sorted(f"{c}|{e}" for c, e in others.items()))}
        out = []
        for r in rows:
            bid = f"{int(r['case_id'])}|{r.get('entity_kind')}={r.get('entity')}"
            mirror = back.get((int(r["linked_case_id"]), bid))
            out.append(dict({k: r.get(k) for k in ("case_id", "link_id", "linked_case_id", "entity_kind", "entity",
                                                   "impact")},
                            back_link_id=bid if mirror else "", back_impact=(mirror or {}).get("impact")))
        got = {"alert": link_alert(tenant, int(case_id), epoch), "rows": out,
               "alerts": [[c, link_alert(tenant, c, e)] for c, e in others.items()]}
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "incident_links")
    return got


def relink(case_id: int, weights: list, decided: dict | None = None) -> dict:
    """Record again each link row `[case id, link id, weight on impact]` names whose weight changed, every other value
    as first recorded: the latest row's weight is the link's (`case_state.links`) — incident #case_id's links, weighed
    again by the bridge as it grew (`incident_links`). `{"written"}`; the same error answers as `record_link`."""
    try:
        tenant, _epoch = _ident(case_id)
        keys = {}
        for c in {int(w[0]) for w in weights or ()}:
            tc, ec = _ident(c)
            if tc != tenant:
                return {"error": f"relink refused: case #{c} is {tc!r}'s and incident #{case_id} {tenant!r}'s"}
            keys[c] = f"{c}|{ec}"
        have = {(int(r.get("case_id") or 0), r.get("link_id")): r for r in _case_state.links(tenant, list(keys.values()))}
        put = [_case_state.again("case_links", have[(int(c), lid)],
                                 {"impact": str(w), **decision_stamp.columns(decided)})
               for c, lid, w in weights or () if (int(c), lid) in have
               and str(have[(int(c), lid)].get("impact") or "") != str(w)]
        if put:
            _case_state.put("case_links", put, role="platform")
            log.info("[state] LINK weights of incident #%s weighed again: %d row(s) changed", case_id, len(put))
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return _not_written(case_id, e, "relink")
    return {"written": len(put)}


def case_links(case_id: int) -> dict:
    """The cases linked to a case, for Kira's view of a host's incident: its own links and, on an
    umbrella, those of the cases folded into it, each with the incident the linked case belongs to now — the umbrella
    its work moved to, else itself. `{"case_id", "tenant_id", "links"}`, every value whole; the same error answers
    as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        folded = [r for r in _case_state.folded(tenant, case_id, epoch)
                  if r.get("state") == "moved" and int(r.get("member_case_id") or 0)]
        mine = {int(case_id)} | {int(r["member_case_id"]) for r in folded}
        rows = _case_state.links(tenant, [f"{int(case_id)}|{epoch}"] + [
            f"{int(r['member_case_id'])}|{r.get('member_iris_epoch') or ''}" for r in folded])
        out, seen = [], set()
        for r in rows:
            other = int(r.get("linked_case_id") or 0)
            moved = _case_state.umbrella_of(tenant, other, str(r.get("linked_iris_epoch") or ""))
            incident = int(moved["umbrella_case_id"]) if moved else other
            key = (incident, r.get("entity_kind"), r.get("entity"))
            if other in mine or incident in mine or key in seen:
                continue
            seen.add(key)
            out.append(dict({k: r.get(k) for k in ("linked_case_id", "linked_iris_epoch", "entity_kind", "entity",
                                                   "actor", "reason", "window_s", "event_time", "linked_event_time",
                                                   "impact", "at")},
                            incident_case_id=incident, via_case_id=int(r.get("case_id") or 0)))
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "case_links")
    return {"case_id": int(case_id), "tenant_id": tenant, "links": out}


GROUP_PLAN_BUDGET = 9905
GROUP_PLAN_OTHER = ("contributing_events", "case_record", "playbook", "related_knowledge", "evidence_status", "platform",
                    "decoded_command", "adversarial_input", "corroborating_engines", "asset_criticality",
                    "attack_chain", "host_incident", "source_network", "topology")
GROUP_COLUMNS = ("case", "target", "seconds_after_alert", "values", "incidents")
_GROUP_LEADER = re.compile(r"#(\d+)\b")
_GROUP_TARGET_LINKS = ("hostname", "dst_ip", "machine")


def _group_members(tenant: str, case_id: int, epoch: str) -> tuple:
    """`(members, leader)` of the link group case #case_id leads — itself, or a case folded into it — or waits in: each
    member, oldest link first, `{"case_id", "iris_epoch", "in_group"[, "left"], "reported", "target", "t", "outcome",
    "why", "source", "lead_target"}` — `reported` when a run of its leader's conclusion is noted on it, the rest as the
    bridge recorded them when it joined, `lead_target` its leader's machine — and the leader a member waits on (None
    when it waits on none)."""
    folded = [r for r in _case_state.folded(tenant, case_id, epoch)
              if r.get("state") == "moved" and int(r.get("member_case_id") or 0)]
    mine = {int(case_id)} | {int(r["member_case_id"]) for r in folded}
    rows = _case_state.links(tenant, [f"{int(case_id)}|{epoch}"] + [
        f"{int(r['member_case_id'])}|{r.get('member_iris_epoch') or ''}" for r in folded])
    led, leader, seen = [], None, set()
    for r in rows:
        if r.get("entity_kind") != "link_group":
            continue
        m = _GROUP_LEADER.match(str(r.get("entity") or ""))
        lead, here, other = (int(m.group(1)) if m else 0), int(r.get("case_id") or 0), int(r.get("linked_case_id") or 0)
        if lead == here and here in mine and other not in mine and other not in seen \
                and (here == int(case_id) or " worm=#" not in str(r.get("entity") or "")):
            seen.add(other)
            led.append(r)
        elif lead == other and here == int(case_id):
            leader = lead
    members = []
    if led:
        keys = [f"{int(r['linked_case_id'])}|{r.get('linked_iris_epoch') or ''}" for r in led]
        trans: dict = {}
        for t in _case_state.queue_rows(keys).get("transitions") or []:
            if t.get("state") == LINK_GROUP:
                trans.setdefault(int(t.get("case_id") or 0), []).append(_json_of(t.get("snapshot_json")))
        for r in led:
            mcid = int(r["linked_case_id"])
            said = (trans.get(mcid) or [{}])[-1]
            joined = next((s for s in reversed(trans.get(mcid) or []) if "target" in s), {})
            row = {"case_id": mcid, "iris_epoch": str(r.get("linked_iris_epoch") or ""),
                   "in_group": int(said.get("leader") or 0) > 0, "reported": "leader_dispatch" in said,
                   **{k: joined.get(k) for k in ("target", "t", "outcome", "why", "source", "worm", "lead_target")}}
            if not row["in_group"] and said.get("left"):
                row["left"] = str(said["left"])
            members.append(row)
    return members, leader


def _target_links(tenant: str, members: list, group: set, source: str = "") -> dict:
    """The incidents linked on each member's `target` — a link on its destination address, on its host or on its machine
    by identity, by that value — outside its own `group` and outside every other link group of the same `source` it is
    in now, as its
    leader or as a member that has not left (`src_ip=<the shared source>`, a sibling pattern of the same fan-out, its
    leader linked to this group's; `worm=#<incident>`, another pattern of the same worm's victims): member case id →
    `[[the incident, the rule of the case on that target, its weight on impact (`LINK_MAY_AFFECT` when any link says
    so), whether it is on the member's own machine (`group_own_machine`)]]`, the weightiest first, then those on its
    own machine, then the nearest in event time, every value whole. A case of that group — its leader or a
    member — with evidence of its own (`GROUP_EVIDENCE`), or folded into an incident, is an incident on that target, a
    leader only where it holds a detection of its own (`_own_hosts`), not only its member; one that left it because no
    run of it could read it (`GROUP_CAPACITY`) is still a case of that fan-out, which its own run investigates: no
    incident there, and no sibling."""
    rows = [r for r in _case_state.links(tenant, [f"{m['case_id']}|{m['iris_epoch']}" for m in members])
            if r.get("entity_kind") in _GROUP_TARGET_LINKS and int(r.get("linked_case_id") or 0) not in group]
    targets = {m["case_id"]: {host_key.key_of(v) for v in m.get("target") or () if v} - {""} for m in members}
    rows = [r for r in rows if host_key.key_of(r.get("entity")) in targets.get(int(r.get("case_id") or 0), ())]
    seated = {(int(r.get("case_id") or 0), int((_GROUP_LEADER.match(str(r.get("entity") or "")) or [0, 0])[1]),
               f"{int(r.get('case_id') or 0)}|{r.get('iris_epoch') or ''}")
              for r in _case_state.links(tenant, sorted(
                  {f"{int(r['linked_case_id'])}|{r.get('linked_iris_epoch') or ''}" for r in rows}))
              if r.get("entity_kind") == "link_group" and str(r.get("entity") or "").endswith(f" {source}")} \
        if source and rows else set()
    trans: dict = {}
    for t in _case_state.queue_rows(sorted({k for _c, _lead, k in seated})).get("transitions") or []:
        trans.setdefault(int(t.get("case_id") or 0), []).append(t)
    kind = {c: _case_state.group_kind(trans.get(c) or []) for c, _lead, _k in seated}
    kin = {c for c, lead, _k in seated if kind[c] != _case_state.GROUP_EVIDENCE and (
        lead == c or kind[c] == _case_state.GROUP_CAPACITY or _case_state.group_of(trans.get(c) or [])["leader"] == lead)}
    own = {c: None for c, lead, _k in seated if lead == c and kind[c] == _case_state.GROUP_EVIDENCE}
    out: dict = {}
    rules: dict = {}
    gaps: dict = {}
    for r in rows:
        other, here = int(r.get("linked_case_id") or 0), int(r.get("case_id") or 0)
        moved = _case_state.umbrella_of(tenant, other, str(r.get("linked_iris_epoch") or ""))
        if other in kin and not moved:
            continue
        if other in own and not moved:
            own[other] = own[other] or _own_hosts(tenant, other, str(r.get("linked_iris_epoch") or ""))
            if host_key.key_of(r.get("entity")) not in own[other]:
                continue
        incident = int(moved["umbrella_case_id"]) if moved else other
        if incident in group:
            continue
        ms = [_event_ms(r.get(k)) for k in ("event_time", "linked_event_time")]
        gap = abs(ms[0] - ms[1]) if None not in ms else float("inf")
        gaps[(here, incident)] = min(gap, gaps.get((here, incident), gap))
        if other not in rules:
            got = _case_state.alert(tenant, other, str(r.get("linked_iris_epoch") or ""))
            rules[other] = _json_of((got or {}).get("alert_json")) if got else {}
        a = rules[other]
        on_own = group_own_machine(a, targets.get(here, ()))
        had = next((x for x in out.get(here, ()) if x[0] == incident), None)
        if had:
            had[2], had[3] = max(had[2], str(r.get("impact") or ""), key=_weight_rank), had[3] or on_own
            continue
        out.setdefault(here, []).append([incident, str(a.get("rule_id") or a.get("alert_type") or "?"),
                                         str(r.get("impact") or ""), on_own])
    for here, got in out.items():
        got.sort(key=lambda x: (-_weight_rank(x[2]), not x[3], gaps[(here, x[0])], x[0]))
    return out


def group_own_machine(alert, targets) -> bool:
    """Another source's reach of it is not: those take the row's `campaign_link_max` nearest."""
    a = alert if isinstance(alert, dict) else {}
    src = host_key.key_of(a.get("src_ip"))
    if not src or src in {host_key.key_of(v) for v in targets or ()} or src == host_key.key_of(host_key.own_address(a)):
        return True
    return any(attack_tactics.name_of(t).startswith("Exploit") for t in playbooks.alert_techniques(a))


def group_incidents_chars(slots: list) -> int:
    """The characters a row's incidents column adds to it (`group_row`) at most, of the incidents linked on its target,
    each `group_incident_chars`: every one on its own machine, the `campaign_link_max` widest of the rest, the number
    of the others, an empty values column."""
    own = [s[0] for s in slots if isinstance(s, list)]
    rest = [s for s in slots if not isinstance(s, list)]
    more = len(rest) - grouping_policy.current().campaign_link_max
    return sum(own) + sum(sorted(rest, reverse=True)[:grouping_policy.current().campaign_link_max]) + 6 \
        + (len(str(more)) + 2 if more > 0 else 0) if slots else 0


def group_incident_chars(incident, rule, own: bool = False):
    """The characters one incident takes in a row's incidents column at its widest weight, with its separator: a
    number, or `[number]` for one on the member's own machine (`group_own_machine`), which is always listed."""
    n = len(json.dumps([int(incident), str(rule), LINK_MAY_AFFECT])) + 2
    return [n] if own else n


def _own_hosts(tenant: str, case_id: int, epoch: str) -> set:
    """The machines case #case_id holds detections of its own on: its alert's and each one folded into it."""
    folded = [(int(r["member_case_id"]), str(r.get("member_iris_epoch") or ""))
              for r in _case_state.folded(tenant, case_id, epoch)
              if r.get("state") == "moved" and int(r.get("member_case_id") or 0)]
    out = set()
    for c, e in [(int(case_id), epoch), *folded]:
        got = _case_state.alert(tenant, c, e)
        out.add(str(host_key.of(_json_of(got.get("alert_json")) if got else {}).get("key") or ""))
    return out - {""}


def target_incidents(case_id: int, targets: list, group: list | None = None) -> dict:
    """The incidents linked on case #case_id's `targets` outside `group` (`_target_links`): `{"case_id", "incidents":
    [[incident, title, weight on impact]]}`. The bridge asks it of a case about to join a link group (playbook §3.8).
    The same error
    answers as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        got = _target_links(tenant, [{"case_id": int(case_id), "iris_epoch": epoch, "target": list(targets or ())}],
                            {int(case_id), *(int(c) for c in group or ())})
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "target_incidents")
    return {"case_id": int(case_id), "incidents": got.get(int(case_id)) or []}


def case_group(case_id: int) -> dict:
    """The link group case #case_id leads — itself, or a case folded into it — or is a member of (playbook §3.8):
    `{"case_id", "tenant_id", "role": "leader" | "member" | None, "leader", "members", "total"}`. A leader's `members`,
    oldest link first, as `_group_members` gives them; one still in the group and not yet covered by a run with the
    incidents linked on its target (`linked`, `_target_links`) and its alert whole (`alert`, None when the store holds
    none). A member's: `leader`. The same error answers as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        members, leader = _group_members(tenant, case_id, epoch)
        waiting = [m for m in members if m["in_group"] and not m["reported"]]
        worms = {int(m["worm"]) for m in members if isinstance(m.get("worm"), int)}
        src = next((str(m["source"]) for m in members if m.get("source")), "")
        linked = _target_links(tenant, waiting, {int(case_id)} | {m["case_id"] for m in members} | worms,
                               f"worm=#{min(worms)}" if worms else f"src_ip={src}" if src else "") if waiting else {}
        for m in waiting:
            got, n = linked.get(m["case_id"]) or [], grouping_policy.current().campaign_link_max
            rest = [x for x in got if not x[3]]
            show = [x for x in got if x[3] or any(x is y for y in rest[:n])]
            m["linked"] = [[i, rule, *([w.partition(":")[0]] if w else [])] for i, rule, w, _own in show] \
                + ([len(rest) - n] if len(rest) > n else [])
            got = _case_state.alert(tenant, m["case_id"], m["iris_epoch"])
            m["alert"] = _json_of(got.get("alert_json")) if got else None
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "case_group")
    role = "leader" if members else "member" if leader else None
    return {"case_id": int(case_id), "tenant_id": tenant, "role": role, "leader": int(case_id) if members else leader,
            "members": members, "total": len(members)}


GROUP_STAMPS = frozenset({"alert_key", "received_at", "detection_engine", "self_monitor_gate", "contributing_events",
                          "evidence_status", "refused", "account_tried", "attack_signals", "address_binding",
                          host_key.FIELD, known_env.KEY, "priority", "insufficient", "corroborating_engines",
                          "link_group", case_origin.KEY})
GROUP_LOOKBACK = "contributing_events"
_STAMPS = frozenset({"ingest_ts", "dlq_ts", "unparsed_ts", "ueba_promoted", "aletheia_pk", *PROVENANCE_KEYS})
_UEBA_FROM = 3
GROUP_OWN = frozenset({"time", "event_time", "ts", "event_id", "finding_id"})
_ENVELOPES = ((), ("_raw",), ("matched_events", "[]"))
_OWN_TIMES = ("time", "event_time", "ts")
_RECORD_IDS = (["eventrecordid"], ["recordnumber"], ["winlog", "record_id"])
GROUP_MEASURES = re.compile(r"bytes|pkts|packets|length|size|^(?:count|duration|duration_ms|time-taken|score|"
                            r"anomaly_score|anomaly_grade|grade)$")
_ID_NAME = re.compile(r"(?:id|inode|session|seq|sequence|number|offset)$")
_ID_TOKEN = re.compile(r"[{(]?[\w.:@+/=-]{1,128}[})]?")
_UUID = re.compile(r"[{(]?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}[})]?")
_SENSOR_IDS = frozenset({"aid", "agentid", "agent_id", "deviceid", "device_id", "sensorid", "sensor_id",
                         "host_identifier", "hostidentifier"})
_LOGGED_ON = frozenset({"hostname", "host_name", "computer", "computername", "computer_name", "devicename",
                        "device_name"})
GROUP_NAMES = "<target>"
_NAME = re.compile(r"[a-zA-Z][\w-]*(?:\.[\w-]+)*")
_TIME = re.compile(r"(?<![\d.])1[5-9]\d{8}(?:\d{3})?(?:\.\d+)?(?!\d)"
                   r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?")
_PAIR_NAMES, _PAIR_VALUES = ("@Name", "Name", "name", "Key", "key"), ("#text", "Value", "value", "text")
GROUP_TARGET_NAMES = frozenset({"dst_ip", "dst_hostname", "dst_host", "dest_ip", "dest_hostname", "destinationip",
                                "destinationhostname", "destination-address", "server_addr", "s-ip", "s-computername",
                                "dst_endpoint.ip", "dst_endpoint.hostname", "dst_endpoint.name", "http.hostname"})


def _time_seconds(text: str):
    """A time, epoch seconds or milliseconds or ISO, in epoch seconds; None when it is none."""
    if text.replace(".", "", 1).isdigit():
        return float(text) / (1000 if float(text) > 1e11 else 1)
    got = entity_scope.parse_ts(text.replace(",", "."))
    return got.replace(tzinfo=timezone.utc).timestamp() if got else None


def _keys(path: tuple) -> list:
    return [str(p).lower() for p in path if p != "[]"]


def group_field(path: tuple) -> str:
    """A leaf's field path as a row names it: its keys as written, `[]` where a list holds it."""
    return ".".join(path).replace(".[]", "[]")


def group_sensor(path: tuple) -> bool:
    """Whether the leaf at `path` is a sensor's id for the machine it runs on (CrowdStrike `aid`, Wazuh and Elastic
    `agent.id`, osquery `host_identifier`, `host.id`)."""
    keys = _keys(path)
    return bool(keys) and (keys[-1] in _SENSOR_IDS or keys[-2:] in (["agent", "id"], ["host", "id"]))


def group_class(path: tuple, v) -> str | None:
    """How the pattern digest reads a value that looks its event's own by its shape: a count or a size by its order of
    magnitude; `<sensor>`, a sensor's id (`group_sensor`); `<port>`, 1024 to 65535 under a name holding `port`, either
    side; `<id>`, a UUID anywhere, or one token of word characters and `.:@+/=-` with a digit, at most 128, under an
    id-like name. None for any other value: the digest reads it as it is."""
    keys = _keys(path)
    if not keys or isinstance(v, bool):
        return None
    text, k = group_text(v), re.sub(r"[^a-z0-9]", "", keys[-1])
    num = int(text) if text.isdigit() else float(text) if re.fullmatch(r"\d+\.\d+", text) else None
    if num is not None and GROUP_MEASURES.search(keys[-1]):
        return f"~1e{len(str(int(num)))}"
    if group_sensor(path):
        return "<sensor>"
    if isinstance(num, int) and ("port" in k or k in ("origp", "respp")) and 1024 <= num <= 65535:
        return "<port>"
    if _UUID.fullmatch(text) or _ID_NAME.search(k) and _ID_TOKEN.fullmatch(text) and any(c.isdigit() for c in text):
        return "<id>"
    return None


def group_noise(leaves) -> set:
    """The values the digest reads as an event's own (`group_own`, `group_class`, of `group_leaves`' leaves) that may be
    written inside another of its values: at least 4 characters, with a digit."""
    return {group_text(v) for p, v, *_o in leaves
            if (group_own(p) or group_class(p, v) in ("<sensor>", "<port>", "<id>"))
            and len(group_text(v)) >= 4 and any(c.isdigit() for c in group_text(v))}


def group_leaves(alert: dict) -> tuple:
    """`(leaves, reached)` of an alert as a link group reads it: `(path, value, record, at)` of every value of the alert
    and of the records it carries but the bridge's stamps and lookback — a path of its keys as written and `[]` where a
    list holds the value, the list's values in order, a {name, value} pair list read as name → value, `record` the
    object that holds it, `at` its place in each list on its path —; the machines its records name as reached
    (`GROUP_TARGET_NAMES`)."""
    leaves, reached, n = [], [], [0]
    a = alert if isinstance(alert, dict) else {}
    promoted = isinstance(a.get("aletheia"), dict) and a["aletheia"].get("ueba_promoted")

    def walk(v, path: tuple, record: int, at: tuple = ()) -> None:
        if isinstance(v, str) and path and str(path[-1]).lower() in ("raw", "_raw") and v.lstrip().startswith("{"):
            try:
                v = json.loads(v)
            except ValueError:
                pass
        if isinstance(v, list):
            v = _pairs(v) or v
        if isinstance(v, dict):
            n[0] += 1
            here = n[0]
            for k, x in run_marker.as_logged(v).items():
                if k not in _STAMPS and (path or k not in GROUP_STAMPS):
                    walk(_UEBA_FROM if promoted and not path and k == "severity_id" else x, path + (str(k),), here, at)
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, path + ("[]",), record, at + (i,))
        elif path and v is not None and v != "":
            v = str(v) if isinstance(v, datetime) else v
            keys = _keys(path)
            if keys and (keys[-1] in GROUP_TARGET_NAMES or ".".join(keys[-2:]) in GROUP_TARGET_NAMES):
                reached.append(str(v))
            leaves.append((path, v, record, at))
    walk(a, (), 0)
    return leaves, reached


def group_shape(items) -> list:
    """`(path, at, reading)` of each leaf (`group_leaves`) as one sorted list the pattern digest hashes: `(field,
    reading)` of each leaf no list holds, and for each list `(its field, its elements' shapes)` — each element read
    whole, the same way, so which element a value is in stays, its order and count alike."""
    out, lists = set(), {}
    for p, at, r in items:
        if "[]" not in p:
            out.add((group_field(p), r))
            continue
        i = p.index("[]")
        lists.setdefault(p[:i + 1], {}).setdefault(at[0], []).append((p[i + 1:], at[1:], r))
    for p, elements in lists.items():
        out.add((group_field(p), json.dumps(sorted({json.dumps(group_shape(e), ensure_ascii=False)
                                                    for e in elements.values()}), ensure_ascii=False)))
    return sorted(out)


def _pairs(x: list) -> dict | None:
    """A list of {name, value} pairs as name → value — each one name key and one value key, or a Windows `@Name`
    alone —; None for any other list."""
    out = {}
    for e in x:
        keys = list(e) if isinstance(e, dict) else []
        name = [k for k in keys if k in _PAIR_NAMES]
        value = [k for k in keys if k in _PAIR_VALUES]
        if len(name) != 1 or len(keys) != 1 + len(value) or len(value) > 1 or not value and name != ["@Name"] \
                or not isinstance(e[name[0]], str) or e[name[0]] in out:
            return None
        out[e[name[0]]] = e[value[0]] if value else None
    return out or None


def group_names(alert: dict, targets: list) -> list:
    """`targets`, the machine a link group's member reached, and each other name a record of `alert` gives it: a
    destination field (`GROUP_TARGET_NAMES`) of an object whose other destination field names one of `targets` — an
    endpoint's host name beside its address —, and the name a record logged on it gives its machine (`_LOGGED_ON`)
    when that is a domain name whose first label is a name of `targets` (`srv11.corp.example` for `srv11`). A name
    that only begins with the target's — `srv11.cdn-update.net` a query asked — is not one. Each whole, once."""
    out = [str(t) for t in targets or () if t]
    seen = {x.lower() for x in out}
    labels = {x.split(".", 1)[0] for x in seen if not case_literals.canonical_address(x)}

    def walk(v, path: tuple) -> None:
        if isinstance(v, str) and path and path[-1] in ("raw", "_raw") and v.lstrip().startswith("{"):
            try:
                v = json.loads(v)
            except ValueError:
                return
        if isinstance(v, dict):
            named = [str(x) for k, x in v.items() if isinstance(x, (str, int)) and x != "" and (
                str(k).lower() in GROUP_TARGET_NAMES or f"{path[-1] if path else ''}.{str(k).lower()}" in
                GROUP_TARGET_NAMES)]
            if any(x.lower() in seen for x in named):
                for x in named:
                    if x.lower() not in seen:
                        seen.add(x.lower())
                        out.append(x)
            for k, x in v.items():
                walk(x, path + (str(k).lower(),))
        elif isinstance(v, list):
            for x in v:
                walk(x, path)
        elif isinstance(v, str) and v.lower() not in seen and re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", v) \
                and (path[-1:] and path[-1] in _LOGGED_ON or list(path[-2:]) in (["host", "name"], ["agent", "name"])) \
                and v.split(".", 1)[0].lower() in labels and not case_literals.canonical_address(v):
            seen.add(v.lower())
            out.append(v)
    if out:
        walk(alert if isinstance(alert, dict) else {}, ())
    return out


def group_text(v) -> str:
    """A leaf's value as text, a string as it is."""
    return v if isinstance(v, str) else json.dumps(v)


def group_forms(names, noise=(), times=(), broad: bool = False):
    """How a link group reads a value of one alert (playbook §3.8): the machine it reached, by any of `names` — its
    exact address, its exact name, the name's first label, `LABEL$`, the label in a domain one of `names` is in, and
    when `broad` (the digest) any domain name the label begins — as `<target>`; each of `noise` written in it as
    `<event>`; a time at one of `times` (epoch seconds, to the ms) as `<time>`. Otherwise a name or an address that only
    begins like the target's is itself."""
    names = {str(n).lower() for n in names if n}
    hosts = {n for n in names if not case_literals.canonical_address(n)}
    labels = {n.split(".", 1)[0] for n in hosts}
    domains = {n.split(".", 1)[1] for n in hosts if "." in n}
    forms = names | labels | {f"{x}.{d}" for x in labels for d in domains} | {f"{x}$" for x in labels}
    long = [re.escape(x) + r"(?:\.[\w-]+)+" for x in sorted(labels) if broad and len(x) > 2]
    subs = [(re.compile(r"(?<![\w.$-])(?:" + "|".join(vs) + r")(?![\w$-]|\.\w)", re.I), token)
            for vs, token in ((long, "<target>"), ([re.escape(f) for f in sorted(
                {f for f in forms if len(f) > 2}, key=len, reverse=True)], "<target>"), (
                [re.escape(f) for f in sorted(set(noise), key=len, reverse=True)], "<event>")) if vs]

    def at(m) -> str:
        s = _time_seconds(m.group(0))
        return "<time>" if s is not None and round(s, 3) in times else m.group(0)

    def form(text: str) -> str:
        for rx, token in subs:
            text = rx.sub(token, text)
        return _TIME.sub(at, text) if times else text
    return form


def group_own(path: tuple) -> bool:
    """Whether the leaf at `path` is its event's own time or record id: a `GROUP_OWN` key at the top of an envelope."""
    return path[:-1] in _ENVELOPES and path[-1] in GROUP_OWN


def group_time(alert) -> tuple:
    """`(path, seconds)` of an alert's one primary time, the only time of its own a row leaves out:
    a sigma_poller finding's (`finding_id`) matched record's, `_raw`'s own — when the log says it happened, which a
    backfilled or late-shipped one gives days before its finding —; any other alert's own, `entity_scope.event_time`'s
    field. Seconds None for a hunt's discovery time, `(None, None)` when it has none."""
    a = alert if isinstance(alert, dict) else {}
    raw = a.get("_raw")
    if a.get("finding_id") and isinstance(raw, str) and raw.lstrip().startswith("{"):
        with contextlib.suppress(ValueError):
            raw = json.loads(raw)
    for path, rec in ((("_raw",), raw) if a.get("finding_id") else ((), None), ((), a)):
        k = next((k for k in _OWN_TIMES if isinstance(rec, dict) and entity_scope.parse_ts(rec.get(k))), None)
        if k:
            return path + (k,), None if rec is a and a.get("time_is_discovery") is True else entity_scope.event_seconds(
                {k: rec[k]})
    return None, None


def _own(alert: dict) -> tuple:
    """`(leaves, ids, times, own, t, sizes)` of `alert` as its link group's run reads it (`group_exemplar`): its leaves
    but its event's own — its primary time (`group_time`), a sigma_poller finding's own time beside it (the poller's
    envelope), a record id (`GROUP_OWN` at the top of an envelope, `_RECORD_IDS`) —; the record ids as text of at least
    4 characters, the primary time in epoch seconds to the ms, `own` `(path, value)` of each, its primary time `t`,
    and the length of each list it holds (`_sizes`)."""
    leaves = group_leaves(group_exemplar(alert))[0]
    path, t = group_time(alert)
    mine = {path, ("event_time",) if path and path[0] == "_raw" else path}
    rest, ids, own = [], set(), []
    for p, v, o, at in leaves:
        if any(_keys(p)[-len(k):] == k for k in _RECORD_IDS):
            continue
        if p in mine or group_own(p) and p[-1] not in _OWN_TIMES:
            own.append((p, v))
            if p not in mine and len(group_text(v)) >= 4:
                ids.add(group_text(v))
            continue
        rest.append((p, v, o, at))
    return rest, ids, {round(t, 3)} if t is not None else set(), own, t, _sizes(leaves)


def _sizes(leaves) -> dict:
    """`{(a list's field, its place in the lists that hold it): its length}`, of `group_leaves`' leaves."""
    out: dict = {}
    for p, _v, _o, at in leaves:
        for j, i in enumerate(x for x, k in enumerate(p) if k == "[]"):
            key = (group_field(p[:i + 1]), at[:j])
            out[key] = max(out.get(key, 0), at[j] + 1)
    return out


def _nest(f: str, got: dict, sizes: dict, at: tuple = ()):
    """A field's values `{place: value}` as the lists that hold them (`_sizes`): null where an element has none."""
    cut = [m.end() for m in re.finditer(r"\[\]", f)]
    if len(at) == len(cut):
        return got.get(at)
    return [_nest(f, got, sizes, at + (i,)) for i in range(sizes.get((f[:cut[len(at)]], at), 0))]


GROUP_SHIFTED, GROUP_UNSHIFTED = {"+s": 1}, {"+s": 0}


def group_shifted(text: str, d) -> str | None:
    if d is None or not _TIME.fullmatch(text):
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        n = len(text.split(".")[1]) if "." in text else 0
        got = Decimal(text) + Decimal(str(round(d, 3))) * (1000 if float(text) > 1e11 else 1)
        return f"{got:.{n}f}" if got == round(got, n) else None
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})([T ])(\d{2}:\d{2})(:\d{2})?(?:([.,])(\d+))?(.*)", text)
    frac = m.group(6) or ""
    when = datetime.strptime(f"{m.group(1)} {m.group(3)}{m.group(4) or ':00'}", "%Y-%m-%d %H:%M:%S") + timedelta(
        microseconds=int(frac[:6].ljust(6, "0") or 0), milliseconds=round(d * 1000))
    us = f"{when.microsecond:06d}"
    if us[len(frac):].strip("0") or not m.group(4) and when.second:
        return None
    return f"{when:%Y-%m-%d}{m.group(2)}{when:%H:%M}" + (f":{when:%S}" if m.group(4) else "") + (
        m.group(5) + us[:len(frac)] + frac[6:] if frac else "") + m.group(7)


def group_differs(exemplar: dict, target=()):
    """`differs(alert, target)`: `{field path: value}` of each value of `alert`, a link group member's whose machine is
    `target`, that `exemplar`, whose machine is `target`, does not hold at that field in that place, whole and as
    written: a field a list holds gives the member's whole list there (`group_field`'s `[]`) when any
    value of it differs, is missing or is more — as the lists that hold it, null where an element has none
    (`_nest`), when they are not the exemplar's —; one value at several fields, as text, is given once, under the fields
    joined by ` | `. A text that is the exemplar's at that field — at that place of its list — but for values the row
    gives, its own machine's names and its own event time and record id is given as that text and those
    (`group_reference`); a time that is the exemplar's shifted by the row's seconds (`group_shifted`) as GROUP_SHIFTED —
    once for a list each of whose times is —, so null means the exemplar's exactly. Not given: its event's own time and record id (`_own`); and its own machine's
    names — its exact address, a DNS form of its name, a
    sensor id in a record logged on it (`_LOGGED_ON`) — where the exemplar names its own; nor its lookback, its case's
    (`GROUP_LOOKBACK`). Each alert is read as its run reads its exemplar (`group_exemplar`): a record's text that is a
    copy of it is read as that copy. What a member's row carries, so the run that notes its verdict on it has read every
    value of its alert it differs in."""
    ex, ex_ids, ex_times, ex_own, t0, _n = _own(exemplar)
    held, held_at, held_own = _fields(ex), _fields(ex, 3), _fields(ex_own)
    theirs = group_forms(target or (), ex_ids, ex_times)

    def differs(alert: dict, target) -> dict:
        mine, ids, times, own, t, sizes = _own(alert)
        form = group_forms(target or (), ids, times)
        d = t - t0 if t is not None and t0 is not None else None
        logged = {o for p, v, o, _at in mine if (_keys(p)[-1] in _LOGGED_ON or _keys(p)[-2:] in (["host", "name"], [
            "agent", "name"])) and form(group_text(v)) == "<target>"}
        kept = [x for x in mine if not (x[2] in logged and group_sensor(x[0]))]
        fields, places = _fields(kept), _fields(kept, 3)
        at = {f for f, vs in fields.items() if any(form(group_text(v)) == "<target>" for v in vs)}
        joined, shaped, moved = {}, set(), set()
        for f, vs in fields.items():
            same = places[f] == held_at.get(f) and [
                group_text(a) == group_text(b) or form(group_text(a)) == theirs(group_text(b)) for a, b in zip(vs, held[f])]
            if not same:
                v = _nest(f, dict(zip(places[f], vs)), sizes) if "[]" in f else vs[0]
                shaped.add(f)
            elif all(same):
                continue
            elif all(x or group_shifted(group_text(b), d) == group_text(a) for a, b, x in zip(vs, held[f], same)):
                later = [group_text(a) != group_text(b) and group_shifted(group_text(b), d) == group_text(a)
                         for a, b in zip(vs, held[f])]
                v = dict(GROUP_SHIFTED) if all(later) else [dict(GROUP_SHIFTED) if x else a for a, x in zip(vs, later)]
                moved.add(f)
            else:
                v = vs if "[]" in f else vs[0]
            joined.setdefault(json.dumps(v, sort_keys=True, default=str) if isinstance(v, list) else group_text(
                v), (v, []))[1].append(f)
        out = {" | ".join(fs): v for v, fs in joined.values()}
        whole = shaped | moved
        swaps = _swaps({k: v for k, v in out.items() if not whole & set(k.split(" | "))}, held, [
            (held, {f: fields[f] for f in at - shaped if all(theirs(group_text(x)) == "<target>" for x in held[f])},
             GROUP_NAMES), (held_own, _fields(own), None)])
        return {k: v if whole & set(k.split(" | ")) else _referenced(k, v, held.get(k.split(" | ")[0], []), swaps)
                for k, v in out.items()}
    return differs


def _swaps(out: dict, held: dict, more: list) -> list:
    """`(place, a, b, token)` of each text `a` of the exemplar a member writes `b` (`group_differs`): its value at each
    field `out` gives (`token`, that field) — at `place` of its list, or None for a field no list holds —; and at each
    field of `more`, `[(exemplar's {field: values}, member's, token)]`: its machine's names (`GROUP_NAMES`), with a
    name's first label and each in upper case, and its event's own time and record id (token None: the pair itself)."""
    got = []
    for k, v in out.items():
        xs, vs = held.get(k.split(" | ")[0], []), v if isinstance(v, list) else [v]
        if len(xs) == len(vs):
            got += [(i if isinstance(v, list) else None, group_text(x), group_text(b), k) for i, (x, b) in
                    enumerate(zip(xs, vs))]
    for theirs, mine, token in more:
        for f, vs in mine.items():
            xs = theirs.get(f, [])
            for i, (x, v) in enumerate(zip(xs, vs) if len(xs) == len(vs) else ()):
                twins = [(group_text(x), group_text(v))]
                if token and _NAME.fullmatch(twins[0][0]) and _NAME.fullmatch(twins[0][1]):
                    twins += [(a.split(".", 1)[0], b.split(".", 1)[0]) for a, b in twins]
                    twins += [(a.upper(), b.upper()) for a, b in twins]
                got += [(None if token or "[]" not in f else i, a, b, token) for a, b in twins if a != b]
    return got


def _referenced(k: str, v, xs: list, swaps: list):
    """`v`, a member's value at field `k`, as references to its exemplar's `xs` there (`group_reference`): a list's
    each place, and one reference for the whole list when it is the same at each place."""
    if not isinstance(v, list):
        return group_reference(k, xs[0], v, None, swaps) if len(xs) == 1 else v
    if len(xs) != len(v):
        return v
    refs = [group_reference(k, x, a, i, swaps) for i, (x, a) in enumerate(zip(xs, v))]
    return refs[0] if all(isinstance(r, dict) and r == refs[0] for r in refs) else refs


def group_reference(k: str, x, v, place, swaps: list):
    """`v`, a member's value at field `k` (at `place` of its list), as its exemplar's `x` and what to write in it
: `{"alert's": [token, …]}`, `x` with each token's text of the exemplar written as the member's, in
    order (`group_resolve`) — a field the row gives (its field path; `group_values` writes its index), at the same place
    of a list —, the member's machine's names for the exemplar's (`GROUP_NAMES`), `[a, b]`: `a` written `b` — when that,
    the longest text first or last, gives `v` exactly and is shorter, each token it needs once; else `v` as it is."""
    if not (isinstance(x, str) and isinstance(v, str)) or x == v:
        return v
    pairs = [s for s in swaps if s[3] != k and s[0] in (None, place) and s[1] != x]
    by: dict = {}
    for _p, a, b, t in pairs:
        if a in x and b in v:
            by.setdefault(a, []).append((b, t))
    tokens = list(dict.fromkeys(json.dumps(ts[0][1] or [a, ts[0][0]]) for a, ts in sorted(
        by.items(), key=lambda i: -len(i[0])) if len({b for b, _t in ts}) == 1))
    for order in ([json.loads(t) for t in tokens], [json.loads(t) for t in reversed(tokens)]):
        if not order or group_resolve(x, {"alert's": order}, place, pairs) != v:
            continue
        for t in list(order):
            rest = [u for u in order if u is not t]
            if rest and group_resolve(x, {"alert's": rest}, place, pairs) == v:
                order = rest
        short = {"alert's": [0 if isinstance(t, str) and t != GROUP_NAMES else t for t in order]}
        return {"alert's": order} if len(json.dumps(short)) < len(json.dumps(v)) else v
    return v


def group_resolve(x, ref, place, swaps: list):
    """A row's value `ref` as written, on its exemplar's `x`, as the plan's prompt says to read it: `group_reference`'s
    `{"alert's": [token, …]}` — `x` with, token by token in order, each of its texts (`swaps`, `_swaps`', at `place` of
    a list) replaced by the member's —; any other `ref` itself."""
    if not (isinstance(ref, dict) and isinstance(ref.get("alert's"), list) and len(ref) == 1 and isinstance(x, str)):
        return ref
    for t in ref["alert's"]:
        for a, b in [t] if isinstance(t, list) else [(a, b) for p, a, b, tk in swaps if tk == t and p in (None, place)]:
            x = x.replace(a, b)
    return x


def group_exemplar(alert):
    """`alert` as its link group's run reads it: each record's `raw` (or `_raw`) JSON text that holds
    the record's own values again written `{"copy_of": "its record", "except": {…}, "without": […]}` — the record that
    holds it, but `raw`, with `except`'s keys as given and without `without`'s, as JSON with its keys sorted — when that
    gives the text exactly and is shorter; every other value as it is."""
    if isinstance(alert, list):
        return [group_exemplar(x) for x in alert]
    if not isinstance(alert, dict):
        return alert
    out = {k: group_exemplar(v) for k, v in alert.items()}
    for k in ("raw", "_raw"):
        text = alert.get(k)
        try:
            rec = json.loads(text) if isinstance(text, str) and text.lstrip().startswith("{") else None
        except ValueError:
            rec = None
        if not isinstance(rec, dict):
            continue
        ref = {"copy_of": "its record", "except": {x: v for x, v in rec.items() if x == k or alert.get(x, rec) != v},
               "without": [x for x in alert if x != k and x not in rec]}
        if _copy_of(alert, k, ref) == text and len(json.dumps(ref, ensure_ascii=False, default=str)) < len(text):
            out[k] = ref
    return out


def _copy_of(record: dict, key: str, ref: dict) -> str:
    """The JSON text `group_exemplar`'s `ref` at `record[key]` stands for."""
    keep = {x: v for x, v in record.items() if x != key and x not in ref["without"]}
    return json.dumps(dict(keep, **ref["except"]), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def group_plan_alert(alert: dict) -> tuple:
    """`(exemplar, lookback)`: `alert`, a link group leader's, as its plan reads it (`kira_agent.orchestrate`) — the exemplar
    (`group_exemplar`) without its known-environment record, its table and the alerts it absorbed — and its lookback apart."""
    ex = group_exemplar({k: v for k, v in alert.items() if k not in (known_env.KEY, "link_group", case_origin.KEY, "campaign_member_alerts")})
    if held := alert.get("campaign_member_alerts"):
        ex["campaign_member_alerts_omitted"] = f"{len(held)} alert(s) this case absorbed: `origin` names what they fired on, or counts it"
    return ex, ex.pop(GROUP_LOOKBACK, None)


def group_plan_chars(entities, alert, table, other: dict, origin: str = "x" * (case_origin.LEADER_CHARS - 2)) -> int:
    """The characters of a link group leader's plan prompt with its `entities`, `origin`, exemplar `alert` and `table` whole
    and each part of `other` (`{part: its characters}`) left out whole, as `whole.fit` writes that: the one cost the bridge
    closes a group by (`group_room`) and Kira fits its table by (`kira_agent._group_fit`)."""
    return len(json.dumps({"entities": entities, "origin": origin, "alert": alert, "link_group": table,
                           NOT_SHOWN: {k: f"all of it ({n:,} characters)" for k, n in other.items()}}, default=str))


def group_room(alert: dict, leader: int = 0, why: str = "", outcome=None) -> int:
    """The characters its link group's rows may take when `alert` leads it: GROUP_PLAN_BUDGET less its
    plan prompt without them (`group_plan_chars`): the entities its alert lists (`entity_table.for_plan`), its exemplar and
    its lookback's size (`group_plan_alert`), the table's head with `why` and `outcome`, each other part's note at the
    widest count. Its lookback is no condition of the table: the plan sheds it last, and a run that could not read it says so."""
    a = mark_injection(alert if isinstance(alert, dict) else {})
    ex, look = group_plan_alert(a)
    head = {"leader": int(leader or 9_999_999), "cases": 9_999, "why": why, "columns": list(GROUP_COLUMNS),
            "fields": [], "outcome": outcome, "rows": []}
    other = {k: len(json.dumps(look, default=str)) if k == GROUP_LOOKBACK else 9_999_999 for k in GROUP_PLAN_OTHER
             if look or k != GROUP_LOOKBACK}
    return GROUP_PLAN_BUDGET - group_plan_chars(entity_table.listing(entity_table.for_plan(
        a, None, decode_from_alert(a))), ex, head, other)

def _fields(leaves, part: int = 1) -> dict:
    """`{group_field: [each value at it, in order]}` — or each one's `part` of its leaf, its place (3)."""
    out: dict = {}
    for leaf in leaves:
        out.setdefault(group_field(leaf[0]), []).append(leaf[part])
    return out


def group_values(fields: list, differs: dict, shifted: list | None = None, first: bool = False) -> list:
    """A member's row values (`group_differs`) by the index of its table's `fields`, each field new to it appended to
    `fields`: null where the member holds its exemplar's value, none past its last; a reference's field (`group_reference`)
    by its index. `shifted`, the table's `+s`: the index of each field the `first` row writes GROUP_SHIFTED, appended
    after its other new fields, where a row's GROUP_SHIFTED is null and its exemplar's value GROUP_UNSHIFTED."""
    new = sorted((f for f in differs if f not in fields), key=lambda f: first and differs[f] == GROUP_SHIFTED)
    fields += new
    if first and shifted is not None:
        shifted += [fields.index(f) for f in new if differs[f] == GROUP_SHIFTED]

    def index(v):
        if isinstance(v, list):
            return [index(x) for x in v]
        return {"alert's": [fields.index(t) if isinstance(t, str) and t in fields else t for t in v["alert's"]]} \
            if isinstance(v, dict) and isinstance(v.get("alert's"), list) else v
    out = [index(differs.get(f)) for f in fields]
    for i in shifted or ():
        out[i] = None if out[i] == GROUP_SHIFTED else dict(GROUP_UNSHIFTED) if out[i] is None else out[i]
    while out and out[-1] is None:
        out.pop()
    return out


def group_row(case_id: int, target: list, t, t0, linked=(), values=()) -> list:
    """One member's row of its link group's table (`group_payload`): `[case id, its target — one value, or the address
    and the host when it names both —, its event time in seconds after the exemplar's (None when either has none)]`,
    then its values unlike the exemplar's by the table's `fields` (`group_values`) and the incidents already linked on
    its target, `[[incident, the rule of the case on it, its weight on impact], …, the number of the rest]`
    (`case_group`), when there are any. Every value whole."""
    target = [str(v) for v in target or () if v]
    dt = round(float(t) - float(t0), 3) if isinstance(t, (int, float)) and isinstance(t0, (int, float)) else None
    return [int(case_id), target[0] if len(target) == 1 else target, int(dt) if dt is not None and dt == int(dt) else dt] \
        + ([list(values)] if values or linked else []) + ([[list(x) if isinstance(x, (list, tuple)) else x
                                                              for x in linked]] if linked else [])


def group_payload(leader: int, alert: dict, members: list) -> dict:
    """Link group #leader as its run reads it (playbook §3.8): its exemplar is the leader's own
    `alert`, given whole as the run's alert, and each member still in the group is one row of where and when it landed
    — its primary time's seconds after the exemplar's (`group_time`) — and of every value of its own the exemplar,
    whose machine is the one the bridge recorded with each member (`lead_target`), does not hold but its event's own
    primary time and record id (`group_row`, `group_differs`), by the index of `fields`, each field path named once —
    a time the first row writes shifted by its seconds the default at its field (`+s`, `group_values`). `members` are
    `case_group`'s; one an
    earlier run of the leader covered (`reported`) keeps that conclusion and is counted in `covered_earlier`, not
    listed, and one whose alert the store could not give is not listed either (`alert_unread`): no run notes a member
    whose values it did not read. The outcome each member stated is one value in `outcome` when it is the same for all,
    else a column. The run's verdict covers exactly the rows its planner read (`kira_agent._group_fit`)."""
    mine = [m for m in members or [] if isinstance(m, dict) and m.get("in_group")]
    pending = [m for m in mine if not m.get("reported")]
    waiting = sorted((m for m in pending if isinstance(m.get("alert"), dict)), key=lambda m: m["case_id"])
    t0 = group_time(alert)[1]
    said = {json.dumps(m.get("outcome"), default=str) for m in waiting}
    one = len(said) <= 1
    differs, fields, rows = group_differs(alert, next((m["lead_target"] for m in mine if m.get("lead_target")), ())), [], []
    shifted: list = []
    case, target, after, values, incidents = GROUP_COLUMNS
    for m in waiting:
        row = group_row(m["case_id"], m.get("target") or [], m.get("t"), t0, m.get("linked") or (),
                        group_values(fields, differs(m["alert"], m.get("target") or []), shifted, not rows))
        if not one:
            row.insert(3, m.get("outcome"))
        rows.append(row)
    return {"leader": int(leader), "cases": 1 + len(rows), "why": next((m.get("why") for m in waiting if m.get("why")), ""),
            "columns": [case, target, after, *([] if one else ["outcome"]), values, incidents],
            **({"fields": fields} if fields else {}), **({"+s": shifted} if shifted else {}),
            **({"outcome": waiting[0].get("outcome")} if waiting and one else {}), "rows": rows,
            **({"covered_earlier": len(mine) - len(pending)} if len(mine) > len(pending) else {}),
            **({"alert_unread": len(pending) - len(waiting)} if len(pending) > len(waiting) else {})}


HOST_INCIDENT_ROWS = int(os.getenv("HOST_INCIDENT_ROWS", "30"))
HOST_INCIDENT_HOSTS = int(os.getenv("HOST_INCIDENT_HOSTS", "8"))
SAME_HOST_HEADING = "Same-host activity"
_TACTIC_BY_NAME = {" ".join(n.lower().replace("&", "and").split()): c for c, n in attack_chains.TACTIC_NAMES.items()}


def _host_tactics(fields: dict) -> list:
    """The ATT&CK tactic codes of one detection in attack order: the registry's (`attack_chains.tactics_of`), else
    the ones its alert declares."""
    codes = set(attack_chains.tactics_of(fields))
    if not codes:
        for t in playbooks.alert_tactics(fields):
            t = " ".join(str(t).replace("&", "and").split())
            codes.add(t.upper() if re.fullmatch(r"ta\d{4}", t) else _TACTIC_BY_NAME.get(t, ""))
    return [c for c in attack_chains.TACTIC_ORDER if c in codes]


def _host_lookup(hosts: list) -> list:
    """The keys the hosts are looked up by (`host_key.key_of`): a name's first DNS label, an address whole."""
    return sorted({host_key.key_of(h) for h in hosts} - {""})


def _event_ms(value) -> int | None:
    t = entity_scope.parse_ts(value)
    return int(t.replace(tzinfo=timezone.utc).timestamp() * 1000) if t else None


def _iso_ms(ms) -> str | None:
    if ms is None:
        return None
    return datetime.fromtimestamp(int(ms) / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _alert_ms(get) -> int | None:
    """An alert's event time in ms (`entity_scope.event_seconds`), None when it has none or only a hunt's discovery
    time. `get(field)` answers the field's value."""
    s = entity_scope.event_seconds({f: get(f) for f in ("time", "event_time", "ts", "time_is_discovery")})
    return None if s is None else int(round(s * 1000))


def _raw_value(text):
    try:
        return json.loads(text) if isinstance(text, str) and text.strip() else None
    except ValueError:
        return None


def _own_event_refs(row: dict) -> dict:
    """What a host-view row carries of the events its case's detection fired on: `event_ids`, and the time they span
    (`event_first`, `event_last`), which its alert's own time may not; {} when the detection names none. By the reading
    K2's records and K3's re-check hold a line to (`causal_edges`), so a case reads alike from either side."""
    refs = _case_state.host_event_refs(row)
    ids = causal_edges._alert_ids(refs)
    if not ids:
        return {}
    times = causal_edges._alert_times(refs)
    return {"event_ids": ids, **({"event_first": times[0].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                                  "event_last": times[-1].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]} if times else {})}


def _actor_of(fields: dict, tenant: str = "") -> str:
    """Who acted in a host-view row, as the fold reads it (`incident_keys.actors`), or "absent"."""
    said = [f"{k} `{v}`" for k, v in incident_keys.actors(dict(fields, tenant_id=fields.get("tenant_id") or tenant))]
    return ", ".join(said) or "absent"


def host_incident(case_id: int) -> dict:
    """The host's incident as the platform holds it, for Kira's plan and report. On each host the case
    names — an umbrella's: the hosts its members are on, most members first, at most HOST_INCIDENT_HOSTS — every other
    case and every detection an umbrella absorbed within incident_keys.WINDOW_S of the case's event time, oldest first,
    each with its kill-chain `stages`, its actor ("absent" when it names none), its lifecycle and how it was found: a
    recorded link (`case_links`, listed whatever its time: the bridge judged its window) or the same host in the store.
    A case's row also carries the events its detection fired on (`_own_event_refs`), which K2 reads it by.
    The cases folded into this one and what it absorbed are its own, never listed; a deleted case is not listed.

    At most HOST_INCIDENT_ROWS rows whole — every link that may affect impact whatever their number, then the other links,
    then the nearest in event time —; the others are counted with their case ids in `left_out`. `stages_before` / `stages_after`: the stages on these hosts earlier / later in attack
    order than this case's own. `unread`: what could not be read — not checked, never "nothing else on the host".
    The same error answers as `case_record` when the case itself cannot be read."""
    try:
        tenant, epoch = _ident(case_id)
        row = _case_state.alert(tenant, case_id, epoch)
        if not row:
            raise _NoRecord("absent", f"no alert row for case #{case_id}")
        alert = _json_of(row.get("alert_json"))
        campaign = str(row.get("kind") or "") == "campaign" or bool(_case_state.container(tenant, case_id, epoch))
        spread = _case_state.member_hosts(tenant, case_id, epoch) if campaign else []
        mine = {int(case_id)} | ({int(r.get("member_case_id") or 0) for r in _case_state.folded(tenant, case_id, epoch)}
                                 if campaign else set())
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "host_incident")
    own_host = host_key.of(alert)["key"]
    ranked = [own_host] + [host_key.key_of(r.get("a_host")) for r in spread]
    hosts, hosts_out = capped(dict.fromkeys(h for h in ranked if h), HOST_INCIDENT_HOSTS)
    times = [t for t in [_alert_ms(alert.get)] + [r.get(k) for r in spread for k in ("first_ms", "last_ms")]
             if t is not None]
    own_codes = set(_host_tactics(alert)) | {c for r in spread for rule in r.get("rules") or []
                                             for c in _host_tactics({"alert_type": rule, "rule_id": rule})}
    own_codes = [c for c in attack_chains.TACTIC_ORDER if c in own_codes]
    first, last = (min(times), max(times)) if times else (None, None)
    w_ms = incident_keys.WINDOW_S * 1000
    view: dict = {"case_id": int(case_id), "tenant_id": tenant, "hosts": hosts,
                  "window": {"seconds": incident_keys.WINDOW_S,
                             "from": _iso_ms(first - w_ms) if first is not None else None,
                             "to": _iso_ms(last + w_ms) if last is not None else None},
                  "this_case": {"time": _iso_ms(first), "last_time": _iso_ms(last), "stages": _stage_names(own_codes)}}
    unread: list = []
    if hosts_out:
        view["hosts_left_out"] = (f"{hosts_out} more host(s) this umbrella's members are on "
                                  f"were not looked at — each is on its member's row in the "
                                  f"**{CAMPAIGN_MEMBERS_NOTE}** note")
    if not hosts:
        unread.append("this case names no host, so no other case was looked for by host")
    if first is None:
        unread.append("this case carries no event time, so the incident window cannot be set: only its recorded "
                      "links are listed")
    lookup = _host_lookup(hosts) if first is not None else []
    got = case_links(case_id)
    links = got.get("links") if isinstance(got, dict) and isinstance(got.get("links"), list) else None
    if links is None:
        why = got.get("error") if isinstance(got, dict) else got
        unread.append(f"the recorded links could not be read ({inline(why)})")
        links = []
    by_link: dict = {}
    for k in links:
        c, may = int(k.get("linked_case_id") or 0), str(k.get("impact") or "").startswith(LINK_MAY_AFFECT)
        if c not in by_link or may and not str(by_link[c].get("impact") or "").startswith(LINK_MAY_AFFECT):
            by_link[c] = k
    found, absorbed, scanned = [], [], False
    try:
        found = _case_state.host_cases(tenant, lookup, [f"{c}|{k.get('linked_iris_epoch') or ''}"
                                                         for c, k in by_link.items() if c])
        scanned = True
        if len(found) >= _case_state.HOST_SCAN_MAX:
            unread.append(f"the store holds at least {_case_state.HOST_SCAN_MAX} cases on these hosts: the "
                          f"{_case_state.HOST_SCAN_MAX} newest by case id were read")
    except Exception as e:                                        # noqa: BLE001 — said, the rest is read
        unread.append(f"the same-host cases could not be read from the store ({inline(e)})")
    if lookup:
        try:
            absorbed = _case_state.host_absorbed(tenant, lookup, first - w_ms, last + w_ms)
        except Exception as e:                                    # noqa: BLE001
            unread.append(f"the detections umbrellas absorbed on these hosts could not be read ({inline(e)})")
    rows, untimed, deleted, outside, near = [], [], [], 0, []
    for r in found:
        cid = int(r.get("case_id") or 0)
        link = by_link.pop(cid, None)
        raw = {f: _raw_value(r.get(f"raw_{f}")) for f in _case_state.HOST_CASE_RAW}
        ms = _alert_ms(raw.get)
        if ms is None and link:
            ms = _event_ms(link.get("linked_event_time"))
        if cid in mine:
            continue
        if not link and ms is not None and first is not None and not first - w_ms <= ms <= last + w_ms:
            outside += 1
            continue
        near.append((r, cid, link, raw, ms))
    try:
        life = {int(e["case_id"]): e for e in _case_state.lifecycle(
            [{"case_id": cid, "iris_epoch": r["iris_epoch"]} for r, cid, _l, _r, _m in near]
            + [{"case_id": int(g["umbrella_case_id"]), "iris_epoch": g["iris_epoch"]} for g in absorbed])["cases"]}
    except Exception as e:                                        # noqa: BLE001
        unread.append(f"which of these cases are open could not be read ({inline(e)})")
        life = {}

    def _when(ms):
        if ms is None or first is None:
            return "untimed"
        return "before" if ms < first else "after" if ms > last else "during"

    def _row(ms, codes, **kw) -> dict:
        return dict(kw, time=_iso_ms(ms), stages=_stage_names(codes), when=_when(ms), _ms=ms, _codes=codes)

    for r, cid, link, raw, ms in near:
        lc = life.get(cid) or {}
        umbrella = int(lc.get("umbrella") or lc.get("superseded_by") or 0)
        if umbrella in mine:
            continue
        if lc.get("state") == "deleted":
            deleted.append(cid)
            continue
        if ms is None and not link:
            untimed.append(cid)
            continue
        fields = {f: r.get(f"f_{f}") for f in _case_state.HOST_CASE_FIELDS}
        kind = "campaign" if r.get("a_kind") == "campaign" or lc.get("container") else "case"
        own = fields.get("rule_name") or fields.get("alert_type") or fields.get("rule_id") or "not named"
        det = (f"campaign on {fields.get('entity_kind') or 'entity'} `{fields.get('entity_value') or '—'}`"
               if r.get("a_kind") == "campaign" else f"{own} (an incident's container)" if kind == "campaign"
               else own)
        rows.append(_row(ms, _host_tactics(dict(fields, mitre_tactics=raw.get("mitre_tactics"))),
                         case_id=cid, incident_case_id=umbrella or cid, kind=kind,
                         lifecycle=str(lc.get("state") or "not read"), detection=det, actor=_actor_of(fields, tenant),
                         host=str(r.get("a_host") or ""),
                         found_by="link" if link else "same host in the store",
                         **({"link": {k: link.get(k) for k in ("entity_kind", "entity", "actor", "reason", "impact")}}
                            if link else {}), **_own_event_refs(r)))
    for cid, link in by_link.items():
        if not cid or cid in mine:
            continue
        rows.append(_row(_event_ms(link.get("linked_event_time")), [], case_id=cid,
                         incident_case_id=int(link.get("incident_case_id") or cid), kind="case",
                         lifecycle="not read",
                         detection="not read — the store holds no open record of it" if scanned else "not read",
                         actor=f"{link.get('actor')} (the link's)", host=str(link.get("entity") or ""),
                         found_by="link",
                         link={k: link.get(k) for k in ("entity_kind", "entity", "actor", "reason", "impact")}))
    for g in absorbed:
        u = int(g.get("umbrella_case_id") or 0)
        if u in mine:
            continue
        if (life.get(u) or {}).get("state") == "deleted":
            deleted.append(u)
            continue
        names, more = list(g.get("actors") or []), int(g.get("actors_n") or 0) - len(g.get("actors") or [])
        actor = ", ".join(f"{a.split(' ', 1)[0]} `{a.split(' ', 1)[-1]}`" for a in names) or "absent"
        if more > 0:
            actor += f" and {more} more, each on its member's row in case #{u}'s **{CAMPAIGN_MEMBERS_NOTE}** note"
        if names and int(g.get("no_actor") or 0):
            actor += f"; {int(g['no_actor'])} name none"
        rule = str(g.get("a_rule") or "")
        rows.append(_row(g.get("first_ms"), _host_tactics({"alert_type": rule, "rule_id": rule,
                                                           "mitre_tactics": list(g.get("tactics") or [])}),
                         case_id=None, incident_case_id=u, kind="absorbed",
                         lifecycle=str((life.get(u) or {}).get("state") or "not read"), detection=rule or "not named",
                         actor=actor, host=str(g.get("a_host") or ""), found_by="same host in the store",
                         absorbed=int(g.get("n") or 0), last_time=_iso_ms(g.get("last_ms"))))

    def _gap(r):
        ms = r["_ms"]
        if ms is None or first is None:
            return float("inf")
        return 0 if first <= ms <= last else min(abs(ms - first), abs(ms - last))

    def _may(r):
        return str((r.get("link") or {}).get("impact") or "").startswith(LINK_MAY_AFFECT)

    ranked_rows = sorted(rows, key=lambda r: (not _may(r), r["found_by"] != "link", _gap(r), r["_ms"] or 0))
    keep, _out = capped(ranked_rows, max(HOST_INCIDENT_ROWS, sum(map(_may, rows))))
    rest = ranked_rows[len(keep):]
    keep.sort(key=lambda r: (r["_ms"] is None, r["_ms"] or 0))
    seen = {c for r in rows for c in r["_codes"]}
    order = attack_chains.TACTIC_ORDER
    if own_codes:
        lo, hi = order.index(own_codes[0]), order.index(own_codes[-1])
        view["stages_before"] = _stage_names([c for c in order if c in seen and order.index(c) < lo])
        view["stages_after"] = _stage_names([c for c in order if c in seen and order.index(c) > hi])
    else:
        view["stages_seen"] = _stage_names([c for c in order if c in seen])
        unread.append("this case's detection declares no kill-chain stage, so no stage is before or after it")
    view["rows"] = [{k: v for k, v in r.items() if not k.startswith("_")} for r in keep]
    if rest:
        cases = sorted({r["case_id"] for r in rest if r["case_id"]})
        camps = sorted({r["incident_case_id"] for r in rest if not r["case_id"]})
        view["left_out"] = (f"{len(rest)} more row(s) on these hosts, farther in event time, are not listed"
                            + (f" — case(s) {', '.join(f'#{c}' for c in cases)}" if cases else "")
                            + (f"; detections absorbed by campaign(s) {', '.join(f'#{c}' for c in camps)}, each in its "
                               f"**{CAMPAIGN_MEMBERS_NOTE}** note" if camps else ""))
    if untimed:
        view["untimed"] = (f"{len(untimed)} case(s) on these hosts carry no event time, so the window cannot be "
                           f"judged: {', '.join(f'#{c}' for c in sorted(untimed))}")
    if deleted:
        view["deleted"] = (f"{len(set(deleted))} case(s) on these hosts were deleted: "
                           f"{', '.join(f'#{c}' for c in sorted(set(deleted)))}")
    view["outside_window"] = outside
    if unread:
        view["unread"] = unread
    return view


def _stage_names(codes) -> list:
    return [attack_chains.TACTIC_NAMES.get(c, c) for c in codes or []]


def same_host_lines(view: dict | None) -> list:
    """The host view as whole Markdown lines: a table of its rows, then what it left out and what could not be read.
    [] without a view."""
    if not isinstance(view, dict):
        return []
    if view.get("error") or not isinstance(view.get("rows"), list):
        why = inline(view.get("error") or "the view carries no rows")
        return [why if why.startswith("NOT CHECKED") else f"NOT CHECKED — the host's other cases could not be read "
                                                           f"({why})"]
    rows = view["rows"]
    out = []
    if rows:
        out += ["| Time (UTC) | Case | Detection | Stage | Actor | Lifecycle | Found by | Weight on impact |",
                "|---|---|---|---|---|---|---|---|"]
        for r in rows:
            inc = r.get("incident_case_id")
            case = ((f"#{r['case_id']}" + (f" (in campaign #{inc})" if inc not in (None, r["case_id"]) else ""))
                    if r.get("case_id") else f"{r.get('absorbed') or 0} absorbed by campaign #{inc}")
            when = r.get("time") or "untimed"
            if r.get("last_time") and r.get("last_time") != r.get("time"):
                when += f" – {r['last_time']}"
            found = (f"link: same {LINK_KINDS.get((r.get('link') or {}).get('entity_kind'), 'asset')} "
                     f"`{(r.get('link') or {}).get('entity')}`, actor {(r.get('link') or {}).get('actor')}"
                     if r.get("found_by") == "link" else f"same host `{r.get('host')}` in the store")
            out.append("| " + " | ".join(cell(v) for v in (
                when, case, r.get("detection"), " · ".join(r.get("stages") or []) or "no stage declared",
                r.get("actor"), r.get("lifecycle"), found, (r.get("link") or {}).get("impact") or "—")) + " |")
    else:
        out.append("No other case or absorbed detection is on these hosts within the window.")
    notes = [f"_{inline(view[k])}._" for k in ("left_out", "untimed", "deleted", "hosts_left_out") if view.get(k)]
    notes += [f"_Not checked: {inline(u)}._" for u in view.get("unread") or []]
    return out + ([""] if rows and notes else []) + notes


_LINK_WEIGHED = re.compile(r"(?im)^[\s>*_`-]*LINK #(\d+):\s*actor\s+(attacker|admin|undetermined)\s*;\s*contributed\s+"
                           r"(yes|no|undetermined)\s*(?:—|–|-)?\s*(.*)$")


def linked_impact_md(view: dict | None, synthesis: str = "", reading: dict | None = None) -> str:
    """The Final Report's weighing of the linked cases that may affect impact (decision 13b): each one
    code flagged in the host view Kira was given (`host_incident`, its link's `impact`), with Kira's weighing from
    its synthesis — who acted, whether it contributed to the damage, the collected line it rests that on
    (`_LINK_WEIGHED`) — or NOT CHECKED where Kira wrote none; then the reference links, apart. Kira's line counts as
    cited only when it names or quotes a line this case collected (`incident_report.cited_line` over `reading`, the
    report's `incident_report.read`); else its weighing is not established. Code proposes, Kira concludes, the analyst
    decides. "" when no row carries a weighed link."""
    rows = [r for r in (view or {}).get("rows") or [] if isinstance(r, dict) and (r.get("link") or {}).get("impact")]
    if not rows:
        return ""
    may = [r for r in rows if str(r["link"]["impact"]).startswith(LINK_MAY_AFFECT)]
    ref = [r for r in rows if r not in may]
    said = {int(m.group(1)): m.groups()[1:] for m in _LINK_WEIGHED.finditer(synthesis or "")}
    got = reading if isinstance(reading, dict) and isinstance(reading.get("refs"), incident_report._Refs) else {}
    refs, lines = got.get("refs") or incident_report._Refs(), got.get("lines") or []
    own = set((view or {}).get("hosts") or [])
    out = ["### Linked cases that may affect impact",
           "Each case below has an identity of its own and a sign of its own touching impact; it stays its own case, "
           "linked to this one and never merged. Kira weighs who acted (the attacker or an administrator) and whether "
           "it contributed to the damage, on a collected log line; the analyst decides.", ""]
    if may:
        out += ["| Case | Detection | Why code flagged it | Who acted (Kira) | Contributed (Kira) | Line Kira cites |",
                "|---|---|---|---|---|---|"]
        for r in may:
            who, did, line = said.get(int(r.get("case_id") or 0)) or ("NOT CHECKED — not weighed by Kira",
                                                                       "NOT CHECKED", "")
            cite = incident_report.cited_line(line, lines, refs, lambda t: host_key.key_of(t) in own) \
                if line.strip() else ""
            if line.strip() and not cite:
                who, did = f"{who} — not established", f"{did} — not established"
            out.append("| " + " | ".join(cell(v) for v in (
                f"#{r.get('case_id')}", r.get("detection"), r["link"]["impact"], who, did,
                f"{line.strip()} {cite}" if cite else
                f"not established — no line this case collected holds it: {line.strip()}" if line.strip()
                else "none cited — not established")) + " |")
    else:
        out.append("No linked case was flagged as one that may affect impact.")
    out += ["", "### Reference links",
            "Linked for context only — no identity or no sign of its own touching impact; not weighed:", ""]
    out += [f"- #{r.get('case_id')} {inline(r.get('detection'))}: {inline(r['link']['impact'])}" for r in ref] \
        or ["- none"]
    if (view or {}).get("left_out"):
        out += ["", f"_{inline(view['left_out'])}._"]
    return "\n".join(out) + "\n\n"


def same_host_md(view: dict | None) -> str:
    """The Final Report's "Same-host activity" section from the host view Kira was given: the other
    cases and absorbed detections on the case's hosts with their stages — linked, never merged here. "" without a
    view."""
    lines = same_host_lines(view)
    if not lines:
        return ""
    head = []
    if not view.get("error") and isinstance(view.get("rows"), list):
        win = view.get("window") or {}
        own = view.get("this_case") or {}
        hosts = ", ".join(f"`{h}`" for h in view.get("hosts") or []) or "none named"
        secs = int(win.get("seconds") or 0)
        span = f"{secs // 3600} h" if secs and secs % 3600 == 0 else f"{secs} s"
        head.append(f"Other cases and detections on {hosts} from {win.get('from') or '—'} to {win.get('to') or '—'} "
                    f"({span} either side of this case's event time), oldest first. "
                    f"**Linked, not merged:** a merge needs a causal edge a check verified on both sides "
                    f"; this report claims none.")
        stages = " · ".join(own.get("stages") or []) or "no stage declared"
        rel = []
        if view.get("stages_before"):
            rel.append("before it on these hosts: " + " · ".join(view["stages_before"]))
        if view.get("stages_after"):
            rel.append("after it: " + " · ".join(view["stages_after"]))
        head.append(f"This case: {stages}" + (f" — {'; '.join(rel)}" if rel else "") + ".")
    table = "\n".join(ln for ln in lines if ln.startswith("|"))
    rest = [ln for ln in lines if ln and not ln.startswith("|")]
    return f"## {SAME_HOST_HEADING}\n" + "\n\n".join(head + ([table] if table else []) + rest) + "\n\n"


from agents import causal_edges, fold_proposals  # noqa: E402 — K3's, beside its two callers


def _propose_folds(case_id: int, row: dict, census: list, view: dict | None, umbrella: bool,
                   deadline: float | None = None) -> dict:
    """K3 once a conclusion is stored: `fold_proposals.propose` over the verdict row's checklist (`row`), the host
    view the run was given, the facts the store kept from the case's task results (`census`) — and from another
    case's, when a counting link cites a task answered there — and the own record of each other case such a link's
    line is cited for; each proposal recorded whole as a `fold_proposal` transition (its edges, the checks, what WOULD
    merge), then one platform line each on the Summary. No read and no line starts past `deadline`: what it did not
    read is unread, never absent. A fault costs the proposals, never the conclusion."""
    run, tenant = str(row.get("run_id") or ""), str(row.get("tenant_id") or "")
    try:
        ck = _json_of(row.get("checks_json"))
        evidence = {(int(case_id), int(r["task_id"])): _json_of(r.get("facts_json"))
                    for r in census or [] if isinstance(r, dict) and str(r.get("task_id") or "").isdigit()}
        tasks_on, records_of = fold_proposals.to_read(ck, case_id)
        unread, events = {}, {}
        for cid in sorted(set(tasks_on) | set(records_of)):
            if _due(deadline):
                unread[cid], events[cid] = "not read: the conclusion call's clock was spent", None
                continue
            try:
                t, ep = _ident(cid)
                if t != tenant:
                    raise ValueError(f"case #{cid} is {t!r}'s, not {tenant!r}'s")
                if cid in tasks_on:
                    evidence.update({(cid, int(r["task_id"])): _json_of(r.get("facts_json"))
                                     for r in _case_state.task_results(t, cid, ep)
                                     if str(r.get("task_id") or "").isdigit()})
                if cid in records_of:
                    got = _case_state.alert(t, cid, ep)
                    events[cid] = causal_edges._alert_ids(_json_of((got or {}).get("alert_json"))) if got else None
            except Exception as e:                                # noqa: BLE001 — that case's lines read as unread
                unread[cid] = inline(e)
                events[cid] = None
        props = fold_proposals.propose(case_id, ck, view, evidence, umbrella, run,
                                       {c: w for c, w in unread.items() if c in tasks_on}, events)
    except Exception as e:                                        # noqa: BLE001 — costs the proposals alone
        log.error("[state] FOLD_PROPOSAL case=%s run=%s NOT formed: %r", case_id, run, e)
        return {"error": f"the proposals could not be formed ({e!r})"}
    rows = [{"tenant_id": tenant, "case_id": int(case_id), "iris_epoch": row["iris_epoch"],
             "transition_id": f"{fold_proposals.STATE}:{run}:{p['key']}", "state": fold_proposals.STATE,
             "dispatch_id": str(row.get("dispatch_id") or ""), "reasons": [str(x) for x in p.get("reasons") or []],
             "snapshot_json": json.dumps(p, ensure_ascii=False, sort_keys=True, default=str)} for p in props]
    try:
        written = _case_state.put("case_transitions", rows, role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return dict(_not_written(case_id, e, "fold proposals"), proposals=len(props))
    said = [fold_proposals.summary_entry(p) for p in props if fold_proposals.shown(p)]
    if said and _due(deadline):
        log.warning("[state] FOLD_PROPOSAL case=%s run=%s: %d Summary line(s) NOT written — the call's clock was "
                    "spent; the store holds each proposal", case_id, run, len(said))
    line = bool(_append_summary(case_id, "platform", said)) if said and not _due(deadline) else False
    t = fold_proposals.tally(props)
    log.info("[state] FOLD_PROPOSAL case=%s run=%s proposals=%d merge_proposed=%d accepted=%d refused=%d "
             "separate=%d unformed=%d no_other_case=%d recorded=%d line=%d", case_id, run,
             t["proposals"], t["merge_proposed"], t["accepted"], t["refused"], t["separate"], t["unformed"],
             t["no_other_case"], written, int(line))
    return {"recorded": written, "line": line, "tally": t}


from agents import incident_split  # noqa: E402 — K4's, beside its caller
from agents import incident_report  # noqa: E402 — K5's and the eradication list's, beside what renders them


def _propose_split(case_id: int, row: dict, deadline: float | None = None) -> dict:
    """K4 once an incident's container concludes: `incident_split.propose` over the K2 census on the verdict row
    (`row`) and the cases the platform folded into it, recorded whole as one `split_proposal` transition for the
    bridge to apply. A case an analyst reopened or closed is no member here. A fault costs the split, never the
    conclusion."""
    run, tenant, epoch = str(row.get("run_id") or ""), str(row.get("tenant_id") or ""), str(row.get("iris_epoch"))
    try:
        rec = _case_state.alert(tenant, case_id, epoch) or {}
        if str(rec.get("kind") or "") != "campaign" and not _case_state.container(tenant, case_id, epoch):
            return {"skipped": "not an incident's container"}
        if _due(deadline):
            return {"error": "not formed: the conclusion spent the call's clock before it"}
        folded = [r for r in _case_state.folded_rows(tenant, case_id, epoch)
                  if r.get("state") == "moved" and int(r.get("member_case_id") or 0)]
        life = {int(e["case_id"]): e for e in _case_state.lifecycle(
            [{"case_id": int(r["member_case_id"]), "iris_epoch": str(r.get("member_iris_epoch") or "")}
             for r in folded])["cases"]}
        members = [{"cid": int(r["member_case_id"]), "alert": _json_of(r.get("member_alert_json"))} for r in folded
                   if _folded_by_platform(life.get(int(r["member_case_id"])))]
        snap = incident_split.propose(case_id, _json_of(rec.get("alert_json")), members,
                                      _json_of(row.get("checks_json")).get("edges"), tenant, run,
                                      joined=[c for c, e in life.items() if e.get("analyst_joined")])
        _case_state.put("case_transitions", [{
            "tenant_id": tenant, "case_id": int(case_id), "iris_epoch": epoch,
            "transition_id": f"{incident_split.STATE}:{run}", "state": incident_split.STATE,
            "dispatch_id": str(row.get("dispatch_id") or ""),
            "snapshot_json": json.dumps(snap, ensure_ascii=False, sort_keys=True, default=str)}], role="platform")
    except Exception as e:                                        # noqa: BLE001 — costs the split alone
        log.error("[state] SPLIT_PROPOSAL case=%s run=%s NOT formed: %r", case_id, run, e)
        return {"error": f"the split could not be formed ({e!r})"}
    log.info("[state] SPLIT_PROPOSAL case=%s run=%s groups=%d split=%d kept=%d held=%d — %s", case_id, run,
             snap["groups"], len(snap["split"]), len(snap["kept"]), len(snap["held"]), snap["why"])
    return {"recorded": True, "groups": snap["groups"], "split": len(snap["split"]), "kept": len(snap["kept"]),
            "held": len(snap["held"])}


def _folded_by_platform(e: dict | None) -> bool:
    """A case the platform's fold closed and nobody has touched since: superseded, or closed for the fold."""
    e = e if isinstance(e, dict) else {}
    return e.get("state") == "superseded" or (e.get("state") == "closed" and e.get("close_reason") == CLOSE_SUPERSEDED)


def incident_decisions(cases: list) -> dict:
    """What conclusions decided for the bridge to apply on these open cases (`case_state.pending_decisions`): each MERGE code
    accepted in a case's latest proposal run and its latest split, not yet answered by an `applied` row.
    `cases` are `{"case_id", "iris_epoch"}`. `{"decisions"}`, or the store's error answers."""
    try:
        keys = [f"{int(c['case_id'])}|{c['iris_epoch']}" for c in cases or []
                if isinstance(c, dict) and c.get("case_id") and c.get("iris_epoch")]
        return {"decisions": _case_state.pending_decisions(keys)}
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered("-", e, "incident_decisions")


def split_incident(container_cid: int, new_cid: int, cases: list, why: str, cause: str = "",
                   decided: dict | None = None) -> dict:
    """K4's move (the bridge's `_apply_split`): the cases `cases` leave incident #container as an incident of their
    own, held by `new_cid`, the earliest-opened of them. IRIS reopens it first; then the store says so — a
    `reopened` by the platform on it, each moved case's member row on #container `split`, and each other moved case a
    member of it (`moved`, so its redirect is it) with a `superseded` naming it. A case an analyst reopened, closed
    or deleted is not moved: their hand is final. `cause` is why as a code (the bridge's `_split_cause`), for the
    chat. `{"split", "moved", "refused"}` or `{"error"}`."""
    container, new = int(container_cid), int(new_cid)
    group = sorted({int(c) for c in cases or [] if str(c).isdigit()} | {new})
    try:
        tenant, epoch = _ident(container)
        t2, new_epoch = _ident(new)
        if t2 != tenant:
            return {"error": f"split_incident refused: case #{new} is {t2!r}'s and #{container} {tenant!r}'s"}
        rows = {int(r["member_case_id"]): r for r in _case_state.folded_rows(tenant, container, epoch)
                if r.get("state") == "moved" and int(r.get("member_case_id") or 0) in group}
        life = {int(e["case_id"]): e for e in _case_state.lifecycle(
            [{"case_id": c, "iris_epoch": str(rows[c].get("member_iris_epoch") or "")} for c in rows])["cases"]}
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(container, e, "split_incident")
    refused = [c for c in group if c not in rows or not _folded_by_platform(life.get(c)) or life[c].get("analyst_joined")]
    if new in refused:
        return {"error": f"split_incident refused: case #{new} is not a case the platform folded into #{container} "
                         f"and nobody touched since", "refused": refused}
    if _post(f"/manage/cases/reopen/{new}", {}) is None:
        return {"error": f"IRIS did not reopen case #{new} — nothing moved, the split is asked again"}
    moved = [c for c in group if c not in refused]
    reopen_n = int((_case_state.life(_case_state.transitions(tenant, new, new_epoch)).get("reopened_n") or 0)) + 1
    try:
        _case_state.put("case_transitions", [{
            "tenant_id": tenant, "case_id": new, "iris_epoch": new_epoch, "transition_id": f"reopened:{reopen_n}",
            "state": "reopened", "snapshot_json": json.dumps({"by": "platform", "split_from": container, "why": why,
                                                              "cause": str(cause or ""),
                                                              "cases": [c for c in moved if c != new]},
                                                             ensure_ascii=False)}]
            + [{"tenant_id": tenant, "case_id": c, "iris_epoch": str(rows[c].get("member_iris_epoch") or ""),
                "transition_id": f"superseded:{new}", "state": "superseded", "close_reason": CLOSE_SUPERSEDED,
                "snapshot_json": json.dumps({"umbrella": new, "cause": "split"}), **decision_stamp.columns(decided)}
               for c in moved if c != new],
            role="platform")
        _case_state.put("case_members", [_case_state.again("case_members", rows[c], {
            "role": "split", **decision_stamp.columns(decided)}) for c in moved], role="platform")
        others = [c for c in moved if c != new]
        if others:
            basis = f"split out of #{container} with #{new}: {why}"
            _mark_container(tenant, new, new_epoch, basis, decided)
            _case_state.put("case_members", [_case_state.again("case_members", rows[c], {
                "umbrella_case_id": new, "iris_epoch": new_epoch, "state": "moved", "fold_basis": basis,
                **decision_stamp.columns(decided)}) for c in others], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return dict(_not_written(container, e, "split_incident"), reopened=True)
    _append_summary(container, "platform", [{"kind": "split", "case": new, "why": why}])
    _append_summary(new, "platform", [{"kind": "split_from", "container": container, "why": why}])
    log.info("[state] SPLIT case=%s → new incident #%s moved=%s refused=%s — %s", container, new, moved, refused,
             inline(why))
    return {"split": True, "moved": moved, "refused": refused}


def carry_members(from_cid: int, to_cid: int, basis: str, decided: dict | None = None) -> dict:
    """An incident folded into an earlier-opened one (K0′ same host, K3's accepted MERGE): each live member row of
    #from written again on #to — a folded case as `moved`, so its redirect is #to; a detection #from absorbed as it
    was — its basis prefixed with `basis`. #from's own rows stay, its history. `{"carried"}` or the store's error
    answers."""
    try:
        tenant, epoch = _ident(int(from_cid))
        t2, to_epoch = _ident(int(to_cid))
        if t2 != tenant:
            return {"error": f"carry_members refused: case #{to_cid} is {t2!r}'s and #{from_cid} {tenant!r}'s"}
        rows = [r for r in _case_state.every_row(tenant, int(from_cid), epoch)
                if r.get("role") in _MEMBER_ROLES and r.get("state") in ("moving", "moved")]
        if rows:
            _mark_container(tenant, int(to_cid), to_epoch, basis, decided)
            _case_state.put("case_members", [_case_state.again("case_members", r, {
                "umbrella_case_id": int(to_cid), "iris_epoch": to_epoch,
                "fold_basis": f"{basis} · {r.get('fold_basis') or ''}".rstrip(" ·"),
                **decision_stamp.columns(decided)}) for r in rows], role="platform")
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(from_cid, e, "carry_members", writing=True)
    log.info("[state] CARRY case=%s → #%s members=%d", from_cid, to_cid, len(rows))
    return {"carried": len(rows)}


def case_fold_proposals(case_id: int) -> dict:
    """K3's proposals on a case, for measurement: its latest run's whole, their tally (`fold_proposals.tally`: formed,
    MERGE proposed, accepted by code, refused by the re-check's code, SEPARATE by reason, BLIND stages named, runs
    that formed none) and how many runs formed any. The same error answers as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        rows = [r for r in _case_state.transitions(tenant, case_id, epoch) if r.get("state") == fold_proposals.STATE]
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "case_fold_proposals")
    got = [dict(_json_of(r.get("snapshot_json")), transition_id=str(r.get("transition_id") or "")) for r in rows]
    runs = list(dict.fromkeys(str(p.get("run_id") or "") for p in got))
    latest = runs[-1] if runs else ""
    mine = [p for p in got if str(p.get("run_id") or "") == latest]
    return {"case_id": int(case_id), "tenant_id": tenant, "run_id": latest, "runs": len(runs), "proposals": mine,
            "tally": fold_proposals.tally(mine)}


CHAT_TOOLS = ("chat_events", "chat_queue", "chat_case", "chat_progress", "case_state_ready", "alert_stats",
              "alerts_held")
REPLAY_TOOLS = ("alerts_received",)
_CHAT_OPENED_KINDS = ("detection", "hunt", "campaign")
_CHAT_NAME = ("kind", "rule_name", "campaign_kind")


def _chat_name(c: dict | None) -> dict:
    """What the chat calls a case of `case_state.sla_cases`: its kind and its detection's name, an umbrella the kind
    of entity it pivots on — never the IRIS title, never the entity."""
    return {k: c[k] for k in _CHAT_NAME if c and c.get(k) is not None}


def _campaign_members(tenant: str, case_id: int, epoch: str) -> dict:
    """An umbrella's live members for the chat: how many, the IRIS cases folded into it (ids, ascending) and how
    many detections it took in without a case of their own. Ids only: a member row's entity stays here."""
    s = _case_state.member_summary(tenant, int(case_id), epoch)
    return {"members": s["live"], "member_cases": s["member_cases"], "member_alerts": s["live"] - s["with_case"]}


def _fold_events(rows: list) -> list:
    """The chat's events of `case_state.folds_since` rows: each with the case's name (`_chat_name` of its own row)
    and the codes and case numbers of its snapshot, nothing else."""
    out, names = [], {}

    def named(tenant: str, cid: int, epoch: str | None = None) -> dict:
        if (tenant, cid) not in names:
            try:
                names[(tenant, cid)] = _chat_name(_case_state.case_row(cid, epoch or _epoch_of(cid), [tenant]))
            except Exception as e:                                # noqa: BLE001 — the event goes, unnamed
                log.info("[state] chat: case %s could not be named (%r)", cid, e)
                names[(tenant, cid)] = {}
        return names[(tenant, cid)]
    for r in rows or []:
        tenant, cid, epoch = str(r["tenant_id"]), int(r["case_id"]), str(r["iris_epoch"])
        base = {"tenant_id": tenant, "case_id": cid, "iris_epoch": epoch, "transition_id": str(r["transition_id"]),
                "at_ms": int(r["at_ms"])}
        state, cause = str(r.get("state") or ""), str(r.get("cause") or "")
        if state == "superseded" and int(r.get("umbrella") or 0) and cause != "split":
            ev = dict(base, event="case_merged", container=int(r["umbrella"]), cause=cause or None,
                      members=int(r.get("members") or 0) or None,
                      container_name=named(tenant, int(r["umbrella"])) or None)
        elif state == "reopened" and str(r.get("reopened_by") or "") == "platform" and int(r.get("split_from") or 0):
            ev = dict(base, event="incident_split", container=int(r["split_from"]), cause=cause or None,
                      cases=[int(c) for c in r.get("cases") or []] or None)
        elif state == "reopened":
            rows_ = _case_state.transitions(tenant, cid, epoch)
            at = next((i for i, t in enumerate(rows_) if str(t.get("transition_id") or "") == base["transition_id"]),
                      len(rows_))
            lc = _case_state.life(rows_[:at])
            folded = lc.get("state") in ("superseded", "closed") and lc.get("close_reason") == CLOSE_SUPERSEDED
            ev = dict(base, event="case_reopened", by="analyst",
                      left=int(lc.get("superseded_by") or 0) or None if folded else None)
        elif state == "reopen_proposed" and int(r.get("proposed_by") or 0):
            ev = dict(base, event="reopen_proposed", proposed_by=cid, case_id=int(r["proposed_by"]))
            ev.update(named(tenant, int(r["proposed_by"])))
            out.append(ev)
            continue
        else:
            continue
        ev.update(named(tenant, cid, epoch))
        out.append(ev)
    return out


def _outcome_said(v: dict | None, now_ms: int) -> dict:
    """The chat's fields of a conclusion (`case_state.verdicts_of`, or an interim's `outcome`), codes and counts:
    `ai_verdict` (TP, FP, REVIEW), `ended` (where the run ended), `stop` (VERA's `no_conclusion` code), `tactics` (the
    kill-chain stages the case's own records show, in order), `next_tactics` (those its chain says may still come) and
    `evidence_age_s` (how long ago its newest evidence happened). A key the conclusion does not hold is left out."""
    v = v if isinstance(v, dict) else {}
    o = v["outcome"] if isinstance(v.get("outcome"), dict) else _json_of(v.get("outcome"))
    last = o.get("last_event_ms")
    verdict = str(o.get("verdict") or v.get("verdict") or "").strip().upper()
    tp_prog = _case_state.outcome_tp_progression(o) if verdict == "TP" else ""
    out = {"ai_verdict": "FP" if verdict in hypotheses.EXONERATING_VERDICTS else verdict,
           "ended": str(o.get("ended") or v.get("conclusion") or ""), "stop": str(o.get("stop") or ""),
           "tactics": list(o.get("tactics") or []), "next_tactics": list(o.get("next") or []),
           "tp_progression": tp_prog,
           "evidence_age_s": max(0, int(now_ms) - last) // 1000 if isinstance(last, int) and last > 0 else None}
    return {k: x for k, x in out.items() if x not in ("", [], None)}


def _with_outcome(events: list, held: dict, tenant_ids: list, now_ms: int) -> None:
    """Each `report_ready` and `sla` event in `events` with what the Final Report in force at its time concluded
    (`_outcome_said`): a `report_ready` its own run's, an SLA event the latest `concluded` of its case at or before it
    (none for a clock no report had reached). One read for all (`case_state.verdicts_of`)."""
    want = []
    for e in events:
        if e.get("event") == "report_ready":
            run = str(e.get("transition_id") or "").split(":", 1)[-1]
        elif e.get("event") == "sla":
            c = held.get((str(e["tenant_id"]), int(e["case_id"]), str(e["iris_epoch"]))) or {}
            run = next((t.split(":", 1)[-1] for at, t in reversed(c.get("reports") or [])
                        if at <= int(e.get("at_ms") or 0)), "")
        else:
            continue
        if run:
            want.append((e, {"case_id": e["case_id"], "iris_epoch": e["iris_epoch"], "run_id": run}))
    got = _case_state.verdicts_of(tenant_ids, [k for _e, k in want]) if want else {}
    for e, k in want:
        e.update(_outcome_said(got.get((str(e["tenant_id"]), int(k["case_id"]), str(k["iris_epoch"]), k["run_id"])),
                               now_ms))


def _gave_up_said(rows: list, rec: dict, now_ms: int) -> dict:
    """The chat's `agent_gave_up` fields from a case's transitions, oldest first, and its `exhausted` record
    (`case_state.gave_up`), codes and counts only — the chat edge says each in words:
    why Kira gave up (`reason`), after how many automatic attempts (the bridge's own count when the row holds it), the
    agent tasks left open, and how the LAST automatic run ended — its interim's `cause` (an older
    interim's own `no_conclusion` code in `why`, or its lane stop), or `no-interim` when that run wrote none (it failed
    or was stopped before its analysis) — with what that interim recorded: the open tasks by kind, the playbook checks
    left without a status, what its checklist left unanswered by stage, playbook and status (`gaps`), the sources its
    blind checks need (`needs`), the tasks handed back by code (`handed_back`), VERA's draft verdict, and the kill-chain
    stages and newest evidence of its report (`_outcome_said`)."""
    sent = [t for t in rows if t.get("state") == "dispatched" and not t.get("source_request")]
    attempts = rec.get("attempts")
    out = {"event": "agent_gave_up", "agent": "kira", "reason": rec["reason"], "open": len(rec["open"]),
           "attempts": attempts if isinstance(attempts, int) and not isinstance(attempts, bool) else len(sent)}
    last_run = str(sent[-1].get("dispatch_id") or "") if sent else ""
    tr = next((t for t in reversed(rows) if t.get("state") == "interim"
               and (not last_run or str(t.get("dispatch_id") or "") in ("", last_run))), None)
    if tr is None:
        return dict(out, cause="no-interim") if sent else out
    last = _json_of(tr.get("snapshot_json"))
    said = re.search(r"`no_conclusion: ([a-z-]+)`", " ".join(str(w) for w in last.get("why") or []))
    cause = last.get("cause") or ("reasoning-lane-deferred" if last.get("stopped") == "lane"
                                  else said.group(1) if said else "")
    kinds = last.get("open") if isinstance(last.get("open"), dict) else {}
    draft = str(last.get("verdict") or "").upper()
    out.update({"cause": cause, "open_investigate": kinds.get(task_kind.PHASE), "open_tora": kinds.get(task_kind.TORA),
                "open_vera": kinds.get(task_kind.VERA), "silent": last.get("silent"),
                "draft_verdict": draft if draft in ("TP", "FP") else "",
                "gaps": [{k: g.get(k) for k in ("stage", "family", "status", "n")} for g in last.get("gaps") or []
                         if isinstance(g, dict)],
                "needs": [{"source": k, "n": n} for k, n in sorted((last.get("needs") or {}).items())],
                "handed_back": [{"code": k, "n": n} for k, n in sorted((last.get("handed_back") or {}).items())]})
    o = _outcome_said({"outcome": last.get("outcome")}, now_ms) if isinstance(last.get("outcome"), dict) else {}
    out.update({k: o[k] for k in ("tactics", "evidence_age_s") if k in o})
    return {k: x for k, x in out.items() if x not in ("", [], None, 0) or k in ("open", "attempts")}


def chat_events(since_ms: int = 0, tenant_ids: list | None = None) -> dict:
    """What happened in these tenants after `since_ms` (the store's clock, ms), oldest first: `case_opened` and
    `campaign_opened` (a case's `open` row, an umbrella with its live members), `member_joined` (a member an umbrella
    took in: the IRIS case's id, 0 for a detection without one, and `member_ref`, a digest that tells members apart),
    `agent_gave_up` (Kira's `exhausted` transition: why, and how its last run ended, `_gave_up_said`), `report_ready`
    (Kira's first `concluded` of the case — a later run's is not announced again — with the band then, how long after
    the open, and what it concluded, `_with_outcome`) and `sla` (a clock of `case_state.clocks` breached or cleared,
    with what the Final Report in force then concluded) — each with the case's name
    (`_chat_name`; an umbrella's for `member_joined`). Then the folds: `case_merged` (a case closed into
    an incident's container, `container` its id, `cause` a code, `members` the cases an incident folded whole brought),
    `incident_split` (a split's reopen: `container` the incident it left, `cases` the others it took, `cause`),
    `case_reopened` (an analyst's reopen; `left` the incident a merged case left) and `reopen_proposed` (`proposed_by`
    the case on a closed incident's host) — case numbers and codes only, never a `why`. `{"events", "now_ms",
    "more"}`; with no `since_ms`, no events and the clock to start from. `more`: a source stopped at its limit, so the
    answer ends where the earlier one stopped and the rest is asked for from there."""
    now_ms = int(time.time() * 1000)
    if int(since_ms or 0) <= 0:
        return {"events": [], "now_ms": now_ms, "more": False}
    try:
        opened = _case_state.opened_since(tenant_ids or [], int(since_ms))
        formed = _case_state.formed_since(tenant_ids or [], int(since_ms))
        gave_up = _case_state.gave_up_since(tenant_ids or [], int(since_ms))
        joined = _case_state.joined_since(tenant_ids or [], int(since_ms))
        clocked = _case_state.clocked_since(tenant_ids or [], int(since_ms))
        folds = _case_state.folds_since(tenant_ids or [], int(since_ms))
        keys = [{"case_id": r["case_id"], "iris_epoch": r["iris_epoch"]}
                for r in clocked + gave_up + _case_state.open_cases(tenant_ids or [])]
        timed = _case_state.sla_cases(tenant_ids or [], keys, now_ms)
        held = {(c["tenant_id"], c["case_id"], c["iris_epoch"]): c for c in timed}
        events = []
        for r in opened:
            kind = str(r.get("kind") or "")
            if kind not in _CHAT_OPENED_KINDS:
                continue
            ev = dict(r, event="campaign_opened" if kind == "campaign" else "case_opened")
            if kind == "campaign":
                ev.update(_campaign_members(r["tenant_id"], r["case_id"], r["iris_epoch"]))
            events.append(ev)
        for r in formed:
            row = _case_state.case_row(int(r["case_id"]), r["iris_epoch"], [r["tenant_id"]])
            if row:
                events.append(dict(row, **_campaign_members(r["tenant_id"], r["case_id"], r["iris_epoch"]),
                                   event="campaign_opened", at_ms=r["at_ms"]))
        for r in joined:
            events.append({"event": "member_joined", "tenant_id": r["tenant_id"], "case_id": int(r["case_id"]),
                           "iris_epoch": r["iris_epoch"], "member_case_id": int(r.get("member_case_id") or 0),
                           "member_ref": _case_state.digest(str(r.get("member_key") or "")), "at_ms": r["at_ms"]})
        runs = _case_state.runs_of(tenant_ids or [], [{"case_id": r["case_id"], "iris_epoch": r["iris_epoch"]}
                                                      for r in gave_up]) if gave_up else {}
        for r in gave_up:
            mine = [t for t in runs.get((str(r["tenant_id"]), int(r["case_id"]), str(r["iris_epoch"]))) or []
                    if int(t.get("at_ms") or 0) <= int(r["at_ms"])]
            events.append(dict(tenant_id=str(r["tenant_id"]), case_id=int(r["case_id"]), iris_epoch=str(r["iris_epoch"]),
                               transition_id=str(r["transition_id"]), at_ms=int(r["at_ms"]),
                               **_gave_up_said(mine, _case_state.gave_up(r), now_ms)))
        for r in clocked:
            c = held.get((str(r["tenant_id"]), int(r["case_id"]), str(r["iris_epoch"])))
            if r.get("state") != "concluded" or c is None or c["reported"] != str(r.get("transition_id") or ""):
                continue
            at = int(r["at_ms"])
            events.append({"event": "report_ready", "tenant_id": c["tenant_id"], "case_id": c["case_id"],
                           "iris_epoch": c["iris_epoch"], "transition_id": str(r.get("transition_id") or ""),
                           "band": _case_state.band_at(c["bands"], at), "took_s": max(0, at - c["open_ms"]) // 1000,
                           "at_ms": at})
        events += _case_state.sla_events(timed, int(since_ms), now_ms)
        _with_outcome(events, held, tenant_ids or [], now_ms)
        events += _fold_events(folds)
        for e in events:
            for k, v in _chat_name(held.get((str(e["tenant_id"]), int(e["case_id"]), str(e["iris_epoch"])))).items():
                e.setdefault(k, v)
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered("-", e, "chat_events")
    cut = min([int(src[-1]["at_ms"]) for src in (opened, formed, gave_up, joined, clocked, folds)
               if len(src) >= _case_state.CHAT_LIMIT] or [0])
    if cut:
        events = [e for e in events if int(e["at_ms"]) <= cut]
    events.sort(key=lambda e: (int(e.get("at_ms") or 0), str(e.get("event"))))
    return {"events": events, "now_ms": now_ms, "more": bool(cut)}


def chat_queue(tenant_ids: list | None = None) -> dict:
    """These tenants' open cases as Kira's queue stands them (`case_state.queue`, asked without ranks, so it only
    reads): per tenant, the open cases, each band's count and its longest wait, the cases aged into their band,
    campaigns, cases Kira gave up on, and cases with an analyst's request waiting. `{"tenants", "at"}`."""
    try:
        keys = _case_state.open_cases(tenant_ids or [])
        q = _case_state.queue([{"case_id": k["case_id"], "iris_epoch": k["iris_epoch"]} for k in keys])
    except Exception as e:                                        # noqa: BLE001
        return _not_answered("-", e, "chat_queue")
    bands = tuple(_case_state.RANK)
    by = {t: {"tenant_id": t, "open": 0, **{b: 0 for b in bands}, **{f"{b}_oldest_s": 0 for b in bands},
              "aged_in": 0, "campaigns": 0, "gave_up": 0, "requests_waiting": 0}
          for t in sorted({t for t in tenant_ids or [] if tenants.valid(t)})}
    for e in q.get("order") or []:
        s = by.get(e.get("tenant_id"))
        if s is None or e.get("lifecycle") in ("superseded", "closed", "deleted"):
            continue
        band = e["band"] if e.get("band") in bands else "P3"
        s["open"] += 1
        s[band] += 1
        s[f"{band}_oldest_s"] = max(s[f"{band}_oldest_s"], int(e.get("waited_s") or 0))
        s["aged_in"] += int(bool(e.get("aged")))
        s["campaigns"] += int(bool(e.get("container")))
        s["gave_up"] += int(bool(e.get("exhausted")))
        s["requests_waiting"] += int(bool(e.get("requests_waiting")))
    return {"tenants": list(by.values()), "at": int(q.get("at") or time.time())}


def chat_case(case_id: int, tenant_ids: list | None = None) -> dict:
    """One case of these tenants as the store holds it, under the epoch IRIS gives its id now: its row's short
    columns, the detection's name and techniques, its band now (aged) and its lifecycle, Kira's automatic attempts,
    whether Kira gave up or concluded, the analyst requests waiting, and an umbrella's live members.
    `{"absent": True}` for a case none of these tenants holds — the same answer whether another tenant holds it,
    or IRIS has no such case; `{"error", "iris_unavailable": True}` when IRIS did not answer for it."""
    try:
        row = _case_state.case_row(int(case_id), _epoch_of(int(case_id)), tenant_ids or [])
        if not row:
            return {"absent": True, "case_id": int(case_id)}
        q = _case_state.queue([{"case_id": int(case_id), "iris_epoch": row["iris_epoch"]}])
        entry = next((x for x in q.get("order") or [] if x.get("tenant_id") == row["tenant_id"]), {})
        members = (_campaign_members(row["tenant_id"], int(case_id), row["iris_epoch"])
                   if row.get("kind") == "campaign" or entry.get("container") else None)
    except _NoRecord as e:
        if e.kind == "unread" and not _gone_from_iris(int(case_id)):
            return {"error": e.detail, "iris_unavailable": True}
        return {"absent": True, "case_id": int(case_id)}
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "chat_case")
    out = dict(row, band=entry.get("band") or row.get("band"), aged=bool(entry.get("aged")),
               waited_s=int(entry.get("waited_s") or 0), lifecycle=entry.get("lifecycle") or "open",
               attempts=int(entry.get("attempts") or 0), gave_up=bool(entry.get("exhausted")),
               concluded=bool(entry.get("concluded")), requests_waiting=int(entry.get("requests_waiting") or 0))
    if members is not None:
        out.update(members)
    return out


CHAT_PROGRESS_CASES = max(1, int(os.getenv("CHAT_PROGRESS_CASES", "20")))
CHAT_PROGRESS_READ_S = max(1.0, float(os.getenv("CHAT_PROGRESS_READ_S", "20")))


def chat_progress(tenant_ids: list | None = None, running: list | None = None) -> dict:
    """These tenants' open cases as the agents left them, per tenant: the cases no agent has
    started, those in progress with their agent tasks done and open (counts, never a title), those whose Final
    Report waits for an analyst, those Kira gave up on with agent tasks open, and those past a running SLA clock
    (`case_state.clocks`, the store's). The AI state is `case_progress.verdict`, the ladder `make agent-status`
    prints, on each case's IRIS notes and task board: read for at most CHAT_PROGRESS_CASES cases a call, the
    strictest band and the oldest first, and for no case after CHAT_PROGRESS_READ_S; the rest are listed
    `not_read`, the cases IRIS would not serve `unreadable`. Every case is a row with its id, band and name
    (`_chat_name`), so /progress and /cases list it whole. `running`: the cases the bridge's /health says Kira
    works now. `{"tenants", "at"}`."""
    now = time.time()
    try:
        cases = _case_state.sla_cases(tenant_ids or [], _case_state.open_cases(tenant_ids or []), int(now * 1000))
    except Exception as e:                                        # noqa: BLE001
        return _not_answered("-", e, "chat_progress")
    live = {int(c) for c in running or [] if str(c).isdigit()}
    by = {t: {"tenant_id": t, "open": 0, "not_started": [], "in_progress": [], "complete": [], "handoff": [],
              "past_sla": [], "unreadable": [], "not_read": []}
          for t in sorted({t for t in tenant_ids or [] if tenants.valid(t)})}
    deadline, read = time.monotonic() + CHAT_PROGRESS_READ_S, 0
    for c in sorted(cases, key=lambda c: (_case_state.RANK.get(c["band"], len(_case_state.RANK)), c["case_id"])):
        s = by.get(c["tenant_id"])
        if s is None:
            continue
        cid = c["case_id"]
        case = {"case_id": cid, "band": c["band"], **_chat_name(c)}
        s["open"] += 1
        s["past_sla"] += [dict(case, band=k["band"], clock=k["clock"], limit_s=k["limit_s"],
                               over_s=max(0, int(now * 1000) - k["due_ms"]) // 1000)
                          for k in c["clocks"] if k["breached"] and k["end_ms"] is None]
        if read >= CHAT_PROGRESS_CASES or time.monotonic() >= deadline:
            s["not_read"].append(case)
            continue
        read += 1
        try:
            board, notes = case_tasks_or_error(cid), list_case_notes(cid)
        except Exception as e:                                    # noqa: BLE001 — counted, never raised
            board, notes = {"error": repr(e)}, {}
        rows = notes.get("notes") if isinstance(notes, dict) and not notes.get("error") else None
        if not isinstance(board, dict) or board.get("error") or not isinstance(rows, list):
            s["unreadable"].append(case)
            continue
        r = case_progress.verdict({str(n.get("title") or "") for n in rows if isinstance(n, dict)},
                                  board.get("rows") or [], TASK_DONE, running=cid in live)
        if r["verdict"] == "NOT-STARTED":
            s["not_started"].append(case)
        elif r["verdict"] == "COMPLETE":
            s["complete"].append(case)
        elif r["verdict"] == "HANDOFF":
            s["handoff"].append(dict(case, open=len(r["open"])))
        else:
            s["in_progress"].append(dict(case, verdict=r["verdict"], done=r["done"], open=len(r["open"])))
    out = []
    for s in by.values():
        if s["not_read"]:
            s["read_cap"] = CHAT_PROGRESS_CASES
        out.append({k: v for k, v in s.items() if v != []})
    return {"tenants": out, "at": int(now)}


def record_transition(case_id: int, state: str, dispatch_id: str = "", detail: str = "",
                      rank: dict | None = None, queue_pos: int = 0, source_request: str = "",
                      decided: dict | None = None) -> dict:
    """One platform lifecycle transition of a case: `dispatched` (with the dispatch id the bridge made, the
    band, score and reasons it was dispatched in — `rank` — `queue_pos`, the newest case open then, which
    a failed run waits behind, and `source_request`, the analysts' requests it serves, if any), `requeued`,
    `exhausted` (no more automatic runs; `detail` the open agent task ids then), `completed_snapshot` (the
    board at the case's first COMPLETE, `detail` its JSON — once, under one id), `aging` (whether an incident ages
    now, `detail` its JSON, `case_state.ages_of`). Kira's queue counts the
    attempts from these (`case_queue`), never from the case's Timeline (A6-04)."""
    if state not in _PLATFORM_TRANSITIONS:
        return {"error": f"record_transition refused: {state!r} is not a platform transition"}
    if state in ("applied", "reopen_proposed", CARRIED, RETURNED) + _SPLIT_TRANSITIONS + _TAG_TRANSITIONS and not dispatch_id:
        return {"error": f"record_transition refused: {state!r} names the decision or case it answers"}
    tid = (state if state == COMPLETED_SNAPSHOT
           else f"{state}:{dispatch_id or hashlib.sha256(os.urandom(16)).hexdigest()[:16]}")
    row = {"transition_id": tid, "state": state, "dispatch_id": str(dispatch_id or ""),
           "snapshot_json": str(detail or ""), "queue_pos": int(queue_pos or 0),
           "source_request": str(source_request or ""), **decision_stamp.columns(decided)}
    if isinstance(rank, dict) and rank.get("band"):
        row.update(band=str(rank["band"]), score=int(rank.get("score") or 0),
                   reasons=[str(x) for x in rank.get("reasons") or []])
    try:
        tenant, epoch = _ident(case_id)
        _case_state.put("case_transitions", [dict(row, tenant_id=tenant, case_id=int(case_id), iris_epoch=epoch)],
                        role="platform")
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return _not_written(case_id, e, "record_transition")
    return {"recorded": True, "transition_id": tid}


def apart_from(case_id: int) -> dict:
    """The incidents a split keeps case #`case_id` apart from, as the store records it: `{"apart": [ids]}` — each the
    latest of its `kept_apart` and `apart_lifted` rows on this case deciding (`dispatch_id` `<other case>@<seconds>`,
    so a pair split again after a merge is a row of its own) — or the store's error answers. The bridge held this in
    its memory and a Redis key (`allkeys-lru`, a TTL): a restart or an eviction let the fold join again what a split
    had taken apart, and the next conclusion split it again."""
    try:
        tenant, epoch = _ident(case_id)
        last: dict = {}
        for r in _case_state.transitions(tenant, int(case_id), epoch):
            other = str(r.get("dispatch_id") or "").split("@")[0]
            if r.get("state") in (KEPT_APART, APART_LIFTED) and other.isdigit():
                last[int(other)] = r["state"]
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(case_id, e, "apart_from")
    return {"apart": sorted(c for c, st in last.items() if st == KEPT_APART)}


QUEUE_EPOCH_READS = max(1, BULK_MAX_ROUND_TRIPS - 3)


def case_queue(cases: list, ranks: list | None = None, request_quota: int = 3) -> dict:
    """Kira's queue as the store orders it (`case_state.queue`), the one order the bridge, `make agent-status`
    and sim-trace read: `{"order": [...], "absent": [...], "written", "rank_error", "aging", "at"}`, each entry
    with its band after aging, the band and score it was ranked in and why, its wait, its attempts since the
    last re-arm and where a failed run waits. `cases` are `{"case_id", "iris_epoch"}` (an IRIS list row's,
    `iris_epoch(row)`) or bare ids; a case whose epoch is not given, or matches no record, is looked up by its
    IRIS detail (U25), up to QUEUE_EPOCH_READS. `ranks` and `request_quota` see `case_state.queue`. `{"error",
    "state_unavailable": True}` when the store did not answer — never an empty queue."""
    refs = []
    for c in cases or []:
        c = c if isinstance(c, dict) else {"case_id": c}
        if str(c.get("case_id") or "").isdigit() and int(c["case_id"]):
            refs.append({"case_id": int(c["case_id"]), "iris_epoch": str(c.get("iris_epoch") or "")})
    try:
        got = _case_state.queue(refs, ranks, request_quota=request_quota) if any(r["iris_epoch"] for r in refs) \
            else None
        looked, moved = 0, False
        for r in refs:
            if (got is None or r["case_id"] in got["absent"]) and looked < QUEUE_EPOCH_READS:
                looked += 1
                try:
                    epoch = _epoch_of(r["case_id"])
                except _NoRecord:
                    continue
                moved = moved or epoch != r["iris_epoch"]
                r["iris_epoch"] = epoch
        if got is None or moved:
            first = int((got or {}).get("written") or 0)
            got = _case_state.queue(refs, ranks, request_quota=request_quota)
            got["written"] += first
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(0, e, "case_queue")
    return got


_EPOCH_OF_LISTED: dict = {}
_LISTED_LAST: dict = {}


def _gone_from_iris(case_id: int) -> bool:
    """Whether IRIS answers a case's detail with a client error — deleted — not a server or transport failure."""
    got = _get_or_error(f"/manage/cases/{int(case_id)}")
    return bool(re.search(r"returned HTTP 4\d\d\b", str(got.get("error") or "")))


def case_lifecycle(cases: list | None = None, epochs: dict | None = None, observe: bool = False) -> dict:
    """Each case's lifecycle as the store holds it (`case_state.lifecycle`): `{"cases": [...], "written",
    "unfolded", "write_error", "listed", "looked_up"}`, each entry with its state (open, superseded, closed,
    reopened, deleted), its close reason, the campaign it is folded into, its kind and whether its latest
    dispatch concluded; `recorded` False for a case the store holds no record of.

    With `cases` None, the IRIS case list is read here and every case on it answered; `observe` (the bridge's
    poll, only with the list) first records what IRIS shows — closes, reopens and, for a case the last listing
    carried and IRIS now answers with a client error, its deletion. `epochs` (`{case id: epoch}`) are the
    epochs the caller holds from the store's queue, before a list row's. A case whose epoch matches no record is
    looked up by its IRIS detail once per process, open cases first, up to QUEUE_EPOCH_READS a call.
    `{"error", "state_unavailable": True}` when the store did not answer — never an empty lifecycle."""
    listed = cases is None
    if not listed and observe:
        return {"error": "case_lifecycle refused: what IRIS shows is recorded only from its whole case list"}
    gone: list = []
    if listed:
        got = all_cases_or_error()
        if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("rows"), list):
            return {"error": f"the IRIS case list could not be read: {(got or {}).get('error') if isinstance(got, dict) else got}"}
        cases = [{"case_id": r.get("case_id") or r.get("id"), "iris_epoch": iris_epoch(r),
                  "closed": bool(case_dates(r)[1])} for r in got["rows"] if isinstance(r, dict)]
    known = {str(k): str(v) for k, v in (epochs or {}).items() if v}
    refs = []
    for c in cases or []:
        c = c if isinstance(c, dict) else {"case_id": c}
        if not (str(c.get("case_id") or "").isdigit() and int(c["case_id"])):
            continue
        cid = int(c["case_id"])
        given = known.get(str(cid)) or str(c.get("iris_epoch") or "")
        refs.append({"case_id": cid, "listed": given, "iris_epoch": _EPOCH_OF_LISTED.get((cid, given)) or given,
                     **({"closed": c["closed"]} if isinstance(c.get("closed"), bool) else {})})
    looked = 0
    if listed and observe:
        now = {r["case_id"]: r["iris_epoch"] for r in refs}
        for cid, epoch in list(_LISTED_LAST.items()):
            if cid not in now and looked < QUEUE_EPOCH_READS:
                looked += 1
                if _gone_from_iris(cid):
                    gone.append({"case_id": cid, "iris_epoch": epoch, "gone": True})
                    continue
                now[cid] = epoch
        _LISTED_LAST.clear()
        _LISTED_LAST.update(now)
    try:
        unfold = decision_stamp.stamp("analyst.reopen_unfold") if observe else None
        got = _case_state.lifecycle(refs + gone, observe, unfold)
        recorded = {e["case_id"] for e in got["cases"] if e.get("recorded")}
        todo = sorted((r for r in refs if r["case_id"] not in recorded
                       and (r["case_id"], r["listed"]) not in _EPOCH_OF_LISTED), key=lambda r: bool(r.get("closed")))
        again = []
        for r in todo:
            if looked >= QUEUE_EPOCH_READS:
                break
            looked += 1
            try:
                epoch = _epoch_of(r["case_id"])
            except _NoRecord:
                continue
            if r["listed"]:
                _EPOCH_OF_LISTED[(r["case_id"], r["listed"])] = epoch
            if epoch != r["iris_epoch"]:
                again.append(dict(r, iris_epoch=epoch))
        if again:
            more = _case_state.lifecycle(again, observe, unfold)
            fixed = {e["case_id"]: e for e in more["cases"]}
            got["cases"] = [fixed.pop(e["case_id"], e) for e in got["cases"]] + list(fixed.values())
            got["written"] += more["written"]
            got["unfolded"] += more["unfolded"]
            got["write_error"] = got["write_error"] or more["write_error"]
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered(0, e, "case_lifecycle")
    return dict(got, listed=len(refs) if listed else 0, looked_up=looked)


def tenant_for_customer(customer_id) -> str:
    """The tenant whose IRIS customer this is — `aletheia-tenant-iris-customers` read the other way; "" when no
    tenant, or more than one, declares it. Never `default`: an undeclared customer has no tenant. `CustomersUnread`
    when the map declares no tenant at all, as `customer_for_tenant`."""
    cust = str(customer_id or "").strip()
    if not cust.isdigit() or not int(cust):
        return ""
    held = _tenant_customers()
    if not held:
        raise CustomersUnread(f"{TENANT_CUSTOMER_DIR} declares no tenant on this pod: the tenant map is not read yet")
    names = {n for n, i in customer_ids().items() if i == int(cust)}
    hits = sorted(t for t, n in held.items() if n in names)
    return hits[0] if len(hits) == 1 else ""


def record_manual_case(case_id: int, decided: dict | None = None) -> dict:
    """An analyst's own case into the store as `kind=manual` (design G6), on the first request made on it, so
    the request has a record to stand on. Its tenant is the one its IRIS customer is declared for — never its
    name, never `default`; an undeclared customer leaves it `unserved`. Nothing is written on the case.
    `{"case_id", "iris_epoch", "tenant_id", "kind"}` (`existing` when the store already holds it)."""
    cid = int(case_id)
    detail = get_case(cid)
    epoch = iris_epoch(detail)
    if not detail or not epoch:
        return {"error": f"case #{cid} could not be read from IRIS, or names no epoch"}
    customer = detail.get("case_customer") or detail.get("customer_id") or detail.get("client_id")
    try:
        tenant = tenant_for_customer(customer)
    except CustomersUnread as e:
        return {"error": f"case #{cid}: {e}"}
    if not tenant:
        return {"error": f"case #{cid}: its IRIS customer {customer!r} is bound to no tenant in "
                         f"{TENANT_CUSTOMER_DIR}", "unserved": True}
    try:
        held = _case_state.tenant_of(cid, epoch)
        if held:
            return {"case_id": cid, "iris_epoch": epoch, "tenant_id": held, "existing": True}
        row = _alert_row(tenant, f"manual:{cid}:{epoch}", {"tenant_id": tenant, "source": "analyst", "case_id": cid},
                         None, "manual")
        _case_state.put("case_alert", [dict(row, state="open", case_id=cid, iris_epoch=epoch,
                                            **decision_stamp.columns(decided))], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_written(cid, e, "record_manual_case")
    log.info("[state] MANUAL_CASE case=%s tenant=%s customer=%s", cid, tenant, customer)
    return {"case_id": cid, "iris_epoch": epoch, "tenant_id": tenant, "kind": "manual"}


REQUESTS_NOTE = "Kira — Analyst requests"
REQUEST_FIELDS = ("anchor_task_id", "anchor_case_id", "generation", "source", "target_agent", "action", "args",
                  "requester_login", "attribution", "reason_len", "reason_sha", "runs", "queue_pos")


def request_reason(row: dict) -> str:
    """Why a request stands as it does, by its `reason_code` — the one wording the note and the Summary use."""
    code, args = str(row.get("reason_code") or ""), str(row.get("args") or "")
    redo = f"`{task_kind.redo_hint('tora')}` / `{task_kind.redo_hint('vera')}`"
    return {
        "": "",
        "containment": "the platform never executes containment — use this case's `[Response]` tasks",
        "unknown-arg": f"TORA and VERA take one ask, {redo}, the id of a TORA or VERA task on this case",
        "not-on-case": f"task #{args} is no TORA or VERA task on this case — {redo} names one of this case's",
        "not-a-request": (f"not a request — assign a task to **Kira Orchestrator**, or title it "
                          f"`{task_kind.ASK_KIRA}` or {redo}"),
        "customer-unbound": "the case's IRIS customer is bound to no tenant (`aletheia-tenant-iris-customers`)",
        "no-entity": ("the case names no entity to investigate — add an IOC or an Asset (a host, an address, an "
                      "account) and ask again"),
        "case-closed": "done after the case closed — not applicable",
        "case-folded": "the case was folded into a campaign during the run — not applicable here",
        "not-concluded": "the run did not conclude: tasks it dispatched are still open on the board",
        _case_state.INFRA: "the run stopped on the infrastructure — asked again, not counted against the case",
        "exhausted": "this case's request runs of the last 24 h are spent — it runs when the oldest is a day old",
        "returned": "the run that took it ended without answering it — waiting again",
        "edited": "the task was edited — the newer ask replaces this one",
        "task-gone": "the task is no longer an open request on the board",
        "unknown-check": f"`{args}` is no check of the catalogue, or not one of this task's playbook — `redo:<playbook>.<check>`",
        "check-not-run": f"no unit of `{args}` ran: its entries, the case's cap and the wall clock are on the run's task",
        "no-person": "no person's login is in this case's history, so the tag is not read as an analyst's",
    }.get(code, code)


def _request_line(r: dict, verdicts: list) -> str:
    """One request as the note lists it."""
    anchor = int(r.get("anchor_task_id") or 0)
    where = (f"task #{anchor}" + (f" on case #{int(r['anchor_case_id'])}" if r.get("anchor_case_id") else "")
             if anchor else {"tag": "a tag", "forecast": "a new log row"}.get(
                 r.get("source"), "the case itself (its owner is an agent account)"))
    ask = f"`{_sv(r.get('action'))}`" + (f" {_code(r.get('args'))}" if str(r.get("args") or "").strip() else "")
    who = f"**{_sv(r.get('requester_login')) or 'unknown'}** ({_sv(r.get('attribution')) or 'not attributed'})"
    out = (f"- {where} · {_sv(r.get('source'))} → {_sv(r.get('target_agent'))} · {ask} · asked by {who} · "
           f"**{_sv(r.get('state'))}**")
    why = request_reason(r)
    if why:
        out += f" — {why}"
    did = str(r.get("dispatch_id") or "")
    if did and r.get("state") == "served":
        runs = [v for v in verdicts if str(v.get("dispatch_id") or "") == did]
        if runs:
            i = verdicts.index(runs[-1])
            prev = str(verdicts[i - 1].get("result_key") or "") if i else ""
            now = str(runs[-1].get("result_key") or "")
            out += (f" · run `{_sv(runs[-1].get('run_id'))}`: {_note_ptr(FINAL_REPORT_NOTE)} — "
                    + ("first conclusion on this case" if not prev else "result unchanged" if prev == now
                       else f"result CHANGED from `{prev}` to `{now}`"))
        else:
            out += f" · dispatch `{did}`: no conclusion recorded for it"
    return out + "\n"


def write_requests_note(case_id: int, unrecorded: list | None = None) -> dict:
    """Render the "Kira — Analyst requests" note whole from the case's request rows — its one writer. A case
    the store holds no record of (its customer bound to no tenant) gets the lines the bridge passes as
    `unrecorded`, since no row can be written for it."""
    head = (f"# {REQUESTS_NOTE}\n\n_Rendered by the platform from its record of every request an analyst made on "
            f"this case: a task assigned to Kira Orchestrator, a task titled `{task_kind.ASK_KIRA}`, "
            f"`{task_kind.redo_hint('tora')}` or `{task_kind.redo_hint('vera')}`, a TORA/VERA task or a phase "
            f"reopened after the case completed, the case's owner set to an agent account, or a `redo:<check id>` tag. The platform never "
            f"edits the task: it sets it Done when served and On hold when it cannot be. Comment in a note of "
            f"your own — this one is rewritten._\n\n")
    if unrecorded is not None:
        lines = [_request_line(dict(u, state="unserved"), []) for u in unrecorded if isinstance(u, dict)]
        with acting_as("platform"):
            ok = add_note(case_id, REQUESTS_NOTE, head + "".join(lines))
        return {"written": bool(ok), "requests": len(lines)}
    try:
        tenant, epoch = _ident(case_id)
        rows = _case_state.requests_of(tenant, case_id, epoch)["latest"]
        verdicts = _case_state.verdicts(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "write_requests_note")
    with acting_as("platform"):
        ok = add_note(case_id, REQUESTS_NOTE, head + "".join(_request_line(r, verdicts) for r in rows))
    log.info("[state] REQUESTS_NOTE case=%s requests=%d written=%d", case_id, len(rows), int(bool(ok)))
    return {"written": bool(ok), "requests": len(rows)}


def _request_row(tenant: str, case_id: int, epoch: str, req: dict, state: str, **over) -> dict:
    row = {k: req[k] for k in REQUEST_FIELDS if req.get(k) is not None}
    for k in ("anchor_task_id", "anchor_case_id", "generation", "reason_len", "runs", "queue_pos"):
        row[k] = int(row.get(k) or 0)
    for k in ("args", "requester_login", "attribution", "reason_sha"):
        row[k] = str(row.get(k) or "")
    return dict(row, tenant_id=tenant, case_id=int(case_id), iris_epoch=epoch, state=state,
                reason_code=str(over.pop("reason_code", "") or ""), dispatch_id=str(over.pop("dispatch_id", "") or ""),
                **over)


def _answer_requests(case_id: int, rows: list) -> None:
    """A request answered: its task Done when served, On hold when not — the status route only, which writes
    neither title nor description (U8) — one line for each in Kira's section, and the note again."""
    lines = []
    for r in rows:
        anchor = int(r.get("anchor_task_id") or 0)
        if r.get("reason_code") in ("case-closed", "case-folded"):
            continue
        if anchor and r["state"] in ("served", "unserved"):
            on = int(r.get("anchor_case_id") or 0) or int(case_id)
            with acting_as("platform"):
                set_to = update_task_status(on, anchor, TASK_DONE if r["state"] == "served" else TASK_ON_HOLD)
            if not set_to:
                log.warning("[state] REQUEST case=%s task=%s: its status could not be set %s", case_id, anchor,
                            r["state"])
        lines.append({"kind": "request", "task": anchor, "on": int(r.get("anchor_case_id") or 0),
                      "by": r.get("requester_login"), "attribution": r.get("attribution"),
                      "source": r.get("source"), "action": r.get("action"), "state": r["state"],
                      "reason": request_reason(r)})
    if lines:
        _append_summary(int(case_id), "kira", lines)
    write_requests_note(case_id)


def record_request(case_id: int, request: dict) -> dict:
    """One analyst's request into the store (design G9) — the bridge's, once per (anchor task, generation):
    `pending`, or `unserved` for an ask code answers itself (containment, an argument TORA and VERA do not take,
    a task that is no request), answered at once. A new generation of an anchor supersedes the earlier one
    still waiting. A request the store already holds answers `already`; the note is rendered either way."""
    r = request if isinstance(request, dict) else {}
    state = str(r.get("state") or "pending")
    if state not in ("pending", "unserved"):
        return {"error": f"record_request refused: a request is recorded pending or unserved, not {state!r}"}
    try:
        tenant, epoch = _ident(case_id)
        held = _case_state.requests_of(tenant, case_id, epoch)["latest"]
        row = _request_row(tenant, case_id, epoch, r, state, reason_code=r.get("reason_code"))
        rid = _case_state.request_id(row)
        if any(h["request_id"] == rid for h in held):
            return {"recorded": False, "already": True, "request_id": rid}
        older = [h for h in held if row["anchor_task_id"] and int(h.get("anchor_task_id") or 0) == row["anchor_task_id"]
                 and h.get("state") in _case_state.REQUEST_WAITING]
        _case_state.record_request([row] + [_request_row(tenant, case_id, epoch, h, "superseded", reason_code="edited")
                                            for h in older])
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return _not_written(case_id, e, "record_request")
    log.info("[state] REQUEST case=%s request=%s source=%s target=%s action=%s state=%s by=%s", case_id, rid,
             row.get("source"), row.get("target_agent"), row.get("action"), state, row.get("requester_login"))
    if state == "unserved":
        _answer_requests(case_id, [row])
    else:
        write_requests_note(case_id)
    return {"recorded": True, "request_id": rid, "superseded": [h["request_id"] for h in older]}


def request_state(case_id: int, request_ids: list, state: str, reason_code: str = "", dispatch_id: str = "") -> dict:
    """The next state of a case's requests: `dispatched` (the bridge, with the run that took them), `exhausted`
    (the bridge, once, while the case's request runs of the day are spent), `superseded` (the bridge: the task
    left the board), `pending` with reason `infra` (Kira: the run stopped on the infrastructure), `served` or
    `unserved` (Kira's answer — the task's status, a line in Kira's section and the note follow). A request
    already served, unserved or superseded is never moved again. `pending` with reason `returned` (the bridge):
    the run that took it ended without an answer — Kira received it, so it counts."""
    if state not in ("dispatched", "exhausted", "superseded", "pending", "served", "unserved") \
            or (state == "pending" and reason_code not in (_case_state.INFRA, "returned")):
        return {"error": f"request_state refused: {state!r} / {reason_code!r}"}
    want = {str(x) for x in request_ids or []}
    try:
        tenant, epoch = _ident(case_id)
        held = [h for h in _case_state.requests_of(tenant, case_id, epoch)["latest"] if h["request_id"] in want
                and h.get("state") not in _case_state.REQUEST_ENDED and not (state == "exhausted"
                                                                              and h.get("state") == "exhausted")]
        rows = [_request_row(tenant, case_id, epoch, h, state, reason_code=reason_code, dispatch_id=dispatch_id
                             or (h.get("dispatch_id") if state in ("served", "unserved") else ""),
                             **({"runs": int(h.get("runs") or 0) + 1} if state == "dispatched" else {}))
                for h in held]
        if rows:
            _case_state.record_request(rows)
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        return _not_written(case_id, e, "request_state")
    if rows:
        log.info("[state] REQUEST_STATE case=%s requests=%s state=%s reason=%s dispatch=%s", case_id,
                 [_case_state.request_id(r) for r in rows], state, reason_code or "-", dispatch_id or "-")
        if state in ("served", "unserved"):
            _answer_requests(case_id, rows)
        else:
            write_requests_note(case_id)
    return {"recorded": len(rows), "request_ids": [_case_state.request_id(r) for r in rows]}


def case_requests(case_id: int) -> dict:
    """`{"tenant_id", "iris_epoch", "latest"}`: a case's requests, each at its latest state, oldest first — what
    Kira reads to serve the ones dispatched to it — or the same error answers as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        got = _case_state.requests_of(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "case_requests")
    return {"tenant_id": tenant, "iris_epoch": epoch, "latest": got["latest"]}


TAG_ROWS_PAGE = 100


def case_tag_rows(case_ids: list) -> dict:
    """`{"tags": {case id: [tag names]}}` of these cases, one `/manage/cases/filter` page per hundred: `/manage/cases/list`
    projects no tags, and the filter's `CaseDetailsSchema` carries them (`tags`, read in iris-web v2.4.29), so one read covers
    what a detail read per case would. Only the names leave here, never a case's description. A case the answer does not
    carry, or one with no `tags` field, is not in `tags`: unread, never empty. Or `{"error"}`."""
    ids = sorted({int(c) for c in case_ids or [] if str(c).isdigit() and int(c) > 0})
    out: dict = {}
    for i in range(0, len(ids), TAG_ROWS_PAGE):
        chunk = ",".join(str(c) for c in ids[i:i + TAG_ROWS_PAGE])
        got = _get_or_error(f"/manage/cases/filter?case_ids={chunk}&page=1&per_page={TAG_ROWS_PAGE}")
        if got.get("error"):
            return {"error": f"the open cases' tags could not be read: {got['error']}"}
        rows = _iris_rows(got.get("payload"), "data", "cases")
        if rows is None:
            return {"error": "the open cases' tags came back in an unrecognised shape"}
        for r in rows:
            if isinstance(r, dict) and int(r.get("case_id") or 0) and isinstance(r.get("tags"), list):
                out[int(r["case_id"])] = case_commands.titles(r["tags"])
    return {"tags": out}


def tag_commands(cases: list) -> dict:
    """`{"rows"}`: the tag commands and removals recorded on these `{"case_id", "iris_epoch"}` (`case_state.tag_commands`), or
    the store's error answers: a read that failed is never an empty one, which would act on every tag again."""
    try:
        keys = [f"{int(c['case_id'])}|{c['iris_epoch']}" for c in cases or []
                if isinstance(c, dict) and c.get("case_id") and c.get("iris_epoch")]
        return {"rows": _case_state.tag_commands(keys)}
    except Exception as e:                                        # noqa: BLE001 — answered, never raised
        return _not_answered("-", e, "tag_commands")


def _tag_line(cmd: dict, answer: dict | None) -> str:
    what = f"{_code(cmd.get('tag'))} on {_sv(cmd.get('where')) or 'the case'} · asked by: {_sv(cmd.get('asked_by')) or case_commands.NO_AUTHOR}"
    if cmd.get("refused"):
        return f"- {what} · **refused** — {_sv(cmd.get('why'))}\n"
    if cmd.get("kind") == case_commands.REDO:
        return f"- {what} · {_note_ptr(REQUESTS_NOTE)} answers it\n"
    if not answer:
        return f"- {what} · **waiting** for the bridge's sweep\n"
    over = [_sv(x) for x in answer.get("overrode") or []]
    return (f"- {what} · **{'done' if answer.get('applied') else 'refused'}** — {_sv(answer.get('outcome'))}"
            + (f" · overrode: {'; '.join(over)}" if over else "") + "\n")


def write_tag_note(case_id: int, unrecorded: list | None = None) -> dict:
    """Render the tag-command note whole from the case's rows, its one writer: each command and what became of it, what it
    overrode, and how much IRIS can say of who asked. `unrecorded`: the commands of a case the store holds no record of, since
    no row can be written for it."""
    head = (f"# {TAG_NOTE}\n\n_Rendered by the platform from its record of the commands read from this case's tags: "
            f"`merge:#<case>` folds this case's incident with that one, `redo:<playbook>.<check>` runs one check again. "
            f"A tag is acted on once; to ask again, remove it, wait for a sweep, and add it. IRIS records no author for a "
            f"tag, so nobody is named as having asked. Comment in a note of your own: this one is rewritten._\n\n")
    if unrecorded is not None:
        return {"written": bool(add_note(case_id, TAG_NOTE, head + "".join(_tag_line(c, None) for c in unrecorded
                                                                           if isinstance(c, dict))))}
    try:
        tenant, epoch = _ident(case_id)
        rows = _case_state.transitions(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "write_tag_note")
    answers = {str(r.get("transition_id") or "")[len("applied:"):]: _json_of(r.get("snapshot_json"))
               for r in rows if r.get("state") == "applied"}
    lines = [_tag_line(_json_of(r.get("snapshot_json")), answers.get(str(r.get("transition_id") or "")))
             for r in rows if r.get("state") == TAG_COMMAND]
    ok = add_note(case_id, TAG_NOTE, head + "".join(lines))
    log.info("[state] TAG_NOTE case=%s commands=%d written=%d", case_id, len(lines), int(bool(ok)))
    return {"written": bool(ok), "commands": len(lines)}


def agent_uids() -> dict:
    """`{"uids": {role: uid}}` of the agent accounts iris-mcp holds ready (`iris_mcp.identity`) — kira, tora,
    vera. The bridge never resolves a user itself."""
    return {"uids": _agent_uids_here()}


def task_requester(case_id: int, task_id: int) -> dict:
    """Who opened and who last updated a task, by login (design G9, G10): its detail's `task_userid_open` and
    `task_userid_update` (U8), each login from IRIS's user list. `{"open_uid", "open_login", "update_uid",
    "update_login"}` or `{"error"}`."""
    got = _get_or_error(f"/case/tasks/{int(task_id)}?cid={int(case_id)}")
    if got.get("error"):
        return {"error": got["error"]}
    d = got.get("payload")
    d = d.get("data") if isinstance(d, dict) and isinstance(d.get("data"), dict) else d
    if not isinstance(d, dict):
        return {"error": f"task #{task_id}: its detail is no object"}
    from iris_mcp import identity
    out = {}
    for k in ("open", "update"):
        uid = d.get(f"task_userid_{k}")
        uid = uid if isinstance(uid, int) and not isinstance(uid, bool) else None
        out[f"{k}_uid"], out[f"{k}_login"] = uid, identity.login_of(uid) if uid else ""
    if out["open_uid"] is None and out["update_uid"] is None:
        return {"error": f"task #{task_id}: its detail carries neither task_userid_open nor task_userid_update "
                         f"(keys {sorted(d)})"}
    return out


def _owner_of(row: dict):
    for k in ("owner_id", "case_owner_id"):
        if isinstance(row.get(k), int):
            return row[k]
    owner = row.get("owner")
    if isinstance(owner, dict):
        return owner.get("id") or owner.get("user_id")
    return None


ASSIGNED_PAGES = int(os.getenv("IRIS_ASSIGNED_PAGES", "2"))


def assigned_cases() -> dict:
    """A row whose owner the answer does not name is
    not taken as assigned — the filter may be ignored and answer every case (U34, G0-D8 not run): its role is
    in `unverified` and nothing of it is acted on."""
    from iris_mcp import identity
    uids = _agent_uids_here()
    out: dict = {"by_agent": {}, "unverified": [], "uids": uids}
    for role, uid in sorted(uids.items()):
        rows: list = []
        for page in range(1, ASSIGNED_PAGES + 1):
            got = _get_or_error(f"/manage/cases/filter?case_owner_id={int(uid)}&page={page}&per_page=100")
            if got.get("error"):
                return {"error": f"the cases owned by {role} could not be read: {got['error']}"}
            batch = _iris_rows(got.get("payload"), "data", "cases")
            if batch is None:
                return {"error": f"the cases owned by {role} came back in an unrecognised shape"}
            rows += batch
            if len(batch) < 100:
                break
        named = [r for r in rows if _owner_of(r) is not None]
        if rows and not named:
            out["unverified"].append(role)
            log.warning("[iris] ASSIGNED_UNVERIFIED role=%s: the owner filter answered %d case(s) naming no owner — "
                        "none taken as assigned (U34)", role, len(rows))
            continue
        out["by_agent"][role] = [
            {"case_id": int(r.get("case_id") or 0), "iris_epoch": iris_epoch(r),
             "opened_by_uid": r.get("user_id") if isinstance(r.get("user_id"), int) else None,
             "opened_by": identity.login_of(r.get("user_id"))}
            for r in named if _owner_of(r) == uid and int(r.get("case_id") or 0) and not case_dates(r)[1]]
    return out


def grant_case_access(case_id: int, roles: list) -> dict:
    """`{"granted": {role: uid | None}}`: each agent account given the case before a request run on it (design
    G9; owner does not carry access, G0 B3). None for a role whose account is not ready or whose grant failed."""
    from iris_mcp import identity
    return {"granted": {r: identity.assignee(int(case_id), role=r) for r in roles or [] if r in task_kind.AGENTS}}


def _record_census(case_id: int, task_id: int, title: str, body: str, run_id: str, identity: str = "",
                   facts: dict | None = None, window: str = "") -> None:
    """The census of a task result just written, into the store under its agent's role, with the question
    it answered, the facts code read from it and the window its statement read."""
    c = task_census(title, body)
    if c is None:
        return
    try:
        tenant, epoch = _ident(case_id)
        _case_state.put("task_results", [dict(c, tenant_id=tenant, case_id=int(case_id), iris_epoch=epoch,
                                              task_id=int(task_id), run_id=str(run_id or ""),
                                              task_identity=str(identity or ""),
                                              facts_json=json.dumps(facts, ensure_ascii=False, sort_keys=True,
                                                                    default=str) if facts else "",
                                              check_window=str(window or ""))],
                        role=c["agent"])
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        _not_written(case_id, e, f"task census of task {task_id}")


_CENSUS_KEYS = ("agent", "rows", "rows_platform", "failed", "handed_back", "handed_back_why", "tested_negative", "run_id",
                "task_identity", "facts_json", "check_window")


def _answered_row(r: dict) -> bool:
    """A census row that answers its question: rows or a tested negative, not failed, not returned by a split."""
    return bool(r) and not r.get("failed") and r.get("handed_back_why") != RETURNED and bool(
        int(r.get("rows") or 0) or r.get("tested_negative"))


def _carry_units(child_cid: int, camp_cid: int) -> list:
    """The check units' answers a folded case holds and its container does not, into the container's
    store under the same key (`task_kind.unit_key`): what its next run, its host's next case and the K2/K3 re-checks
    cite. A question the container answered keeps the container's answer. `[{"identity", "key", "run_id"}]` of each
    carried — the fold's record of them, which a split takes back (`return_split`)."""
    try:
        ct, ce = _ident(child_cid)
        ut, ue = _ident(camp_cid)
        if ct != ut:
            log.error("[state] case %s (%s) folded into %s (%s) — no check answer carried across tenants",
                      child_cid, ct, camp_cid, ut)
            return []
        held = {int(r.get("task_id") or 0): r for r in _case_state.task_results(ut, camp_cid, ue)}
        mine = [r for r in _case_state.task_results(ct, child_cid, ce)
                if task_kind.is_unit_key(r.get("task_id")) and _answered_row(r)
                and not _answered_row(held.get(int(r["task_id"])) or {})]
        if mine:
            _case_state.put("task_results", [dict({k: r.get(k) for k in _CENSUS_KEYS if r.get(k) is not None},
                                                  tenant_id=ut, case_id=int(camp_cid), iris_epoch=ue,
                                                  task_id=int(r["task_id"])) for r in mine], role="tora")
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        _not_written(camp_cid, e, f"check unit answers carried from case {child_cid}")
        return []
    return [{"identity": str(r.get("task_identity") or ""), "key": int(r["task_id"]), "run_id": str(r.get("run_id") or "")}
            for r in mine]


def _carry_census(child_cid: int, camp_cid: int, pairs: list) -> int:
    """The census rows of the answers a fold moved, onto the umbrella's tasks they now sit on."""
    try:
        ct, ce = _ident(child_cid)
        ut, ue = _ident(camp_cid)
        if ct != ut:
            log.error("[state] case %s (%s) folded into campaign %s (%s) — no census carried across tenants",
                      child_cid, ct, camp_cid, ut)
            return 0
        held = {int(r.get("task_id") or 0): r for r in _case_state.task_results(ct, child_cid, ce)}
        rows = [dict({k: held[int(old)].get(k) for k in _CENSUS_KEYS if held[int(old)].get(k) is not None},
                     tenant_id=ut, case_id=int(camp_cid), iris_epoch=ue, task_id=int(new))
                for old, new in pairs if str(old).isdigit() and new and int(old) in held]
        for agent in ("tora", "vera"):
            mine = [r for r in rows if r.get("agent") == agent]
            if mine:
                _case_state.put("task_results", mine, role=agent)
        return len(rows)
    except (_case_state.StateUnavailable, ValueError, _NoRecord) as e:
        _not_written(camp_cid, e, f"task census carried from case {child_cid}")
        return 0


def answered_work(case_id: int, view: dict | None = None) -> dict:
    """`{"answered": {identity: {"case_id", "task_id", "rows", "tested_negative", "facts", "window", "via",
    "tenant_id"}}}`: every question this case, and each case folded into it as an umbrella member, already
    answered — rows, or a tested negative — by the identity it was recorded under, and every
    check another case on its hosts answered (`view`, the host view `host_incident` gave the run, `via` host). The
    case's own answer comes first, then a member's, so a member's answer the fold carried across points at the
    umbrella's task; another case's only where neither holds one. `window` is the time the answer's statement read,
    "" when it was written before windows were kept; which answers a run may cite is `checks.reusable`'s. A
    hand-back or a failure is no answer. Never another tenant's: a case the view lists under another tenant is
    not read (`host_unread` says so, with each case that could not be read). The same error answers as
    `case_record`: a read that failed is never an empty one."""
    try:
        tenant, epoch = _ident(case_id)
        cases = [(int(case_id), epoch, "case")] + [
            (int(m["member_case_id"]), str(m.get("member_iris_epoch") or ""), "member")
            for m in _case_state.folded(tenant, case_id, epoch)
            if m.get("state") in ("moving", "moved") and int(m.get("member_case_id") or 0)
            and m.get("member_iris_epoch")]
        out: dict = {}
        for cid, ep, via in cases:
            _answers_of(out, tenant, cid, ep, via)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "answered_work")
    got: dict = {"answered": out}
    unread = _host_answers(out, tenant, {c for c, _e, _v in cases}, view)
    if unread:
        got["host_unread"] = unread
    return got


def _answers_of(out: dict, tenant: str, cid: int, epoch: str, via: str, checks_only: bool = False) -> None:
    """Each answered question of one case into `out`, by identity, an identity already held kept."""
    for r in _case_state.task_results(tenant, cid, epoch):
        ident = str(r.get("task_identity") or "")
        rows = int(r.get("rows") or 0)
        if not ident or ident in out or r.get("failed") or not (rows or r.get("tested_negative")) \
                or (checks_only and not (ident.startswith("check:") and r.get("check_window"))):
            continue
        out[ident] = {"case_id": cid, "task_id": int(r.get("task_id") or 0), "rows": rows,
                      "tested_negative": int(bool(r.get("tested_negative"))),
                      "facts": {k: v for k, v in _json_of(r.get("facts_json")).items() if k != incident_report.KEPT},
                      "window": str(r.get("check_window") or ""), "via": via, "tenant_id": tenant}


def _host_answers(out: dict, tenant: str, mine: set, view: dict | None) -> list:
    """The checks each other case of the host view answered, with their windows, into `out` (`via` host): its
    cases, nearest first as the view lists them, never one of another tenant's or one of this case's own. What
    could not be read, each case with why."""
    if not isinstance(view, dict) or not view.get("rows"):
        return []
    if str(view.get("tenant_id") or tenant) != tenant:
        return [f"the host view is tenant {view.get('tenant_id')!r}'s, not {tenant!r}'s: none of its cases was read"]
    unread = []
    for cid in dict.fromkeys(int(r.get("case_id") or 0) for r in view["rows"]
                             if isinstance(r, dict) and r.get("kind") in ("case", "campaign")):
        if not cid or cid in mine:
            continue
        try:
            t, ep = _ident(cid)
            if t != tenant:
                unread.append(f"case #{cid} is tenant {t!r}'s, not {tenant!r}'s: not read")
                continue
            _answers_of(out, tenant, cid, ep, "host", checks_only=True)
        except Exception as e:                                    # noqa: BLE001 — that case unread, the rest read
            unread.append(f"case #{cid}: {inline(e)}")
    return unread


def case_census(case_id: int) -> dict:
    """`{"rows": [...]}`: the latest census row of each agent task of a case (`retrieval_census` sums
    them), or the same error answers as `case_record`."""
    try:
        tenant, epoch = _ident(case_id)
        rows = _case_state.task_results(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "case_census")
    return {"rows": rows}


def write_members_note(case_id: int) -> dict:
    """Render an umbrella's "Campaign — members" note whole from its member rows, and, when the rows do
    not fit the note, every row whole into the evidence file it points to. The one writer of that note;
    the bridge's sweep calls it when an umbrella's rows have changed (design G5 (c))."""
    try:
        tenant, epoch = _ident(case_id)
        row = _case_state.alert(tenant, case_id, epoch)
        rows = _case_state.every_row(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "write_members_note")
    umbrella = _json_of((row or {}).get("alert_json"))
    members = [dict({k: v for k, v in r.items() if k != "member_alert_json"},
                    alert=_json_of(r.get("member_alert_json"))) for r in rows]
    note, overflow = members_note_md(umbrella, members)
    stored = None
    reduced = sum(1 for r in rows if r.get("role") in _MEMBER_ROLES and r.get("state") in ("moving", "moved")) \
        > MEMBERS_IN_RECORD
    if overflow or reduced:
        stored = store_evidence_file(case_id, MEMBERS_FILE, members, description=(
            f"Every detection folded into this campaign, {len(members)} member row(s), whole — the "
            f"'{CAMPAIGN_MEMBERS_NOTE}' note lists the ones that fit it."))
        note, overflow = members_note_md(umbrella, members, file_name=(stored or {}).get("name", ""))
    ok = add_note(case_id, CAMPAIGN_MEMBERS_NOTE, note)
    log.info("[state] MEMBERS_NOTE case=%s members=%d in_note=%d file=%s written=%d", case_id, len(members),
             len(members) - len(overflow), (stored or {}).get("name", "-"), int(bool(ok)))
    return {"written": bool(ok), "members": len(members), "overflow": len(overflow)}


def write_duplicates_note(case_id: int) -> dict:
    """Render a case's "Folded Duplicate Detections" note whole from its `duplicate` rows, and, when they do
    not fit the note, every row whole into the evidence file it points to. The one writer of that note; the
    bridge's sweep calls it once duplicates have folded in (design G12). A case with none is not written."""
    try:
        tenant, epoch = _ident(case_id)
        row = _case_state.alert(tenant, case_id, epoch)
        rows = _case_state.every_row(tenant, case_id, epoch, duplicates=True)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "write_duplicates_note")
    if not rows:
        return {"written": False, "duplicates": 0, "overflow": 0}
    case = _json_of((row or {}).get("alert_json"))
    dups = [dict({k: v for k, v in r.items() if k != "member_alert_json"}, alert=_json_of(r.get("member_alert_json")))
            for r in rows]
    note, overflow = duplicates_note_md(case, dups)
    stored = None
    if overflow:
        stored = store_evidence_file(case_id, DUPLICATES_FILE, dups, description=(
            f"Every duplicate detection folded into this case, {len(dups)} row(s), whole — the "
            f"'{DUPLICATES_NOTE}' note lists the ones that fit it."))
        note, overflow = duplicates_note_md(case, dups, file_name=(stored or {}).get("name", ""))
    ok = add_note(case_id, DUPLICATES_NOTE, note)
    log.info("[state] DUPLICATES_NOTE case=%s duplicates=%d in_note=%d file=%s written=%d", case_id, len(dups),
             len(dups) - len(overflow), (stored or {}).get("name", "-"), int(bool(ok)))
    return {"written": bool(ok), "duplicates": len(dups), "overflow": len(overflow)}


def ai_final(report: dict | None, synthesis: str, by: str) -> dict:
    """The verdict a conclusion states: none when nothing ran, as the Final Report decides."""
    ended = conclusion(report, synthesis)["state"]
    return {"ai_final_verdict": (_verdict_disposition(report or {})[0] if ended != NOT_INVESTIGATED else ""),
            "ai_final_by": by, "ai_final_conclusion": ended}


def report_outcome(report: dict | None, alert: dict | None, verdict: str = "", ended: str = "",
                   checks: dict | None = None) -> dict:
    """`{"verdict", "ended", "stop", "tactics", "next", "last_event_ms"}` of one run's report: the verdict it states
    (the verdict rule's TP, FP or REVIEW; a dismissal `hypotheses.EXONERATING_VERDICTS` names is FP), where the run
    ended (`conclusion`), VERA's `no_conclusion` code, the ATT&CK tactics the case's own records show as the Final
    Report's kill chain counts them — a stage of `attack_chains.chain_of_reason` (a detection that fired on the case,
    or a technique read off a recorded line; never a tactic the report only claims) or a tactic the detection
    declares — in kill-chain order, the stages the chain it matches says may still be coming, and the newest datable
    evidence of the case in epoch ms (`entity_scope.evidence_span`; none for a hunt dated by when it ran). A fault
    costs the tactics and the time, never the conclusion."""
    r = report if isinstance(report, dict) else {}
    a = alert if isinstance(alert, dict) else {}
    v = str(verdict or r.get("verdict") or r.get("proposed_verdict") or "").strip().upper()
    out = {"verdict": "FP" if v in hypotheses.EXONERATING_VERDICTS else v, "ended": str(ended or ""),
           "stop": str(r.get("no_conclusion") or "").strip(), "tactics": [], "next": [], "last_event_ms": 0}
    try:
        chain = attack_chains.chain_of_reason(a, r)
        seen = {s["tactic"] for s in chain["stages"]}
        seen |= {attack_chains.tactic_code(t) for t in playbooks.alert_tactics(a)}
        out["tactics"] = [t for t in attack_tactics.TACTICS if t in seen]
        out["next"] = [t for t in attack_tactics.TACTICS if t not in seen
                       and any(n["tactic"] == t and n["when"] == "may still be coming" for n in chain["not_seen"])]
        _lo, hi = entity_scope.evidence_span(a)
        if hi is not None and not a.get("time_is_discovery"):
            out["last_event_ms"] = int(hi.replace(tzinfo=timezone.utc).timestamp() * 1000)
        sc = checks.get("scope") if isinstance(checks, dict) and isinstance(checks.get("scope"), dict) else {}
        if out["verdict"] == "TP" and sc:
            prog = incident_report.compute_tp_progression(a, sc, chain, verdict="TP")
            if prog:
                out["tp_progression"] = prog
    except Exception as e:                                        # noqa: BLE001 — the conclusion stands without them
        log.warning("[state] the report's kill-chain stages could not be read for the chat (%r)", e)
    return out


def _conclusion_entry(report, synthesis: str, census: list, by: str, run_id: str, trigger: str,
                      previous: str, checks_json: str = "") -> dict:
    ended = conclusion(report, synthesis)
    cen = retrieval_census(census)
    return {"kind": "conclusion", "verdict": ai_final(report, synthesis, by)["ai_final_verdict"], "by": by,
            "state": ended["state"], "reason": ended["reasons"][0] if ended["state"] == NO_CONCLUSION else "",
            "confidence": (report or {}).get("confidence"), "run": run_id, "trigger": trigger,
            "rows": cen["rows"], "agent_tasks": cen["agent_tasks"], "answered": cen["answered"],
            "zeros": _zero_outcomes(cen), "previous": previous, **checklist_said(checks_json)}



def checklist_json(checks: dict | None, census: list, alert: dict, outcome: dict | None = None) -> str:
    """The `checks_json` of a verdict row: the run's checklist (`checks.census`, or `{}` from a caller that
    sent none), `cites` — the agent tasks whose rows it rests on and the events the detection fired on — and, for a
    link group's leader (playbook §3.8), `link_group_read`: the member cases in the table this run's planner read with
    its exemplar whole (`link_group.read`, kira_agent `orchestrate`). The bridge notes this conclusion on those members
    alone; one that joined after the run read its group waits for the next run (`_group_held`). `outcome`: what the
    chat says of the conclusion (`report_outcome`), read back by `chat_events`."""
    c = dict(checks) if isinstance(checks, dict) else {}
    if outcome:
        c["outcome"] = outcome
    if isinstance((alert or {}).get("link_group"), dict):
        c["link_group_read"] = sorted({int(x) for x in alert["link_group"].get("read") or []
                                       if isinstance(x, int) and not isinstance(x, bool)})
    tasks = sorted({int(r["task_id"]) for r in census or [] if isinstance(r, dict)
                    and str(r.get("task_id") or "").isdigit() and int(r.get("rows") or 0) > 0})
    events = sum(1 for e in entity_scope.own_events(alert or {})["events"] if isinstance(e, dict))
    c["cites"] = {"tasks": tasks, "checks": len(c.get("cited") or []), "events": events,
                  "lines": len(tasks) + len(c.get("cited") or []) + events}
    return json.dumps(c, ensure_ascii=False, sort_keys=True, default=str)


def checklist_said(checks_json) -> dict:
    """What the conclusion line says of the run's checklist: its statuses, the silent checks, what it cites."""
    c = _json_of(checks_json)
    if not c:
        return {}
    return {"checks_status": c.get("status") or {},
            "checks_silent": [f"{x.get('check')}@{x.get('id')}" if x.get("id") else str(x.get("why") or "")
                              for x in c.get("silent") or [] if isinstance(x, dict)],
            "cites": int((c.get("cites") or {}).get("lines") or 0)}


def silent_checks(checks_json) -> int:
    """How many playbook checks the run left without a status: a stored conclusion with one is not finished."""
    return len([x for x in _json_of(checks_json).get("silent") or [] if isinstance(x, dict)])


def _finish(case_id: int, row: dict, entry: dict, fresh: bool, board: list) -> dict:
    """A conclusion from its verdict row: the row (`fresh`, the run's own), the report note, the line,
    `concluded`. The one gate of a Final Incident Report: nothing of it is written while an
    agent task on `board` is open — `board` is read after the run's own tasks ended, and again by the sweep's
    `finish_conclusion` — and a run that left a playbook check without a status keeps its verdict row and
    writes no report (D10). `finish_conclusion` first reads what is already on the case."""
    run = str(row.get("run_id") or "")
    left = case_progress.agent_tasks(board, TASK_DONE)[1]
    if left:
        log.warning("[state] CONCLUDE case=%s run=%s NOT concluded: %d agent task(s) open %s — no verdict row, no "
                    "Final Incident Report", case_id, run, len(left), [t.get("id") for t in left])
        return {"concluded": False, "note": False, "line": False, "run_id": run, "silent": 0,
                "open_tasks": [t.get("id") for t in left], "open_by_kind": case_progress.open_by_kind(left)}
    if fresh:
        try:
            _case_state.put("case_verdicts", [row], role="kira")
        except (_case_state.StateUnavailable, ValueError) as e:
            return _not_written(case_id, e, "conclude_case")
    silent = silent_checks(row.get("checks_json"))
    if silent:
        log.warning("[state] CONCLUDE case=%s run=%s NOT concluded: %d playbook check(s) without a status — the "
                    "next run asks them again", case_id, run, silent)
        return {"concluded": False, "note": False, "line": False, "run_id": run, "silent": silent}
    key = secret_env.declared(SUMMARY_KEY_ENV)
    note = line = False
    if not fresh:
        got = note_body_or_error(case_id, FINAL_REPORT_NOTE)
        body = got.get("body") if isinstance(got, dict) else None
        note = isinstance(body, str) and hashlib.sha256(body.encode("utf-8")).hexdigest() == row.get("report_sha256")
        doc = _summary_read(case_id) if key else None
        line = bool(doc) and any(f"run `{run}`" in ln for ln in summary_sections.lines(doc, "kira", key))
    if not note:
        with acting_as("kira"):
            note = bool(add_note(case_id, FINAL_REPORT_NOTE, str(row.get("report_md") or ""),
                                 max_chars=REPORT_NOTE_MAX))
    if not line:
        line = bool(_append_summary(case_id, "kira", [entry]))
    done = note and line
    if done:
        try:
            _case_state.put("case_transitions", [{"tenant_id": row["tenant_id"], "case_id": int(case_id),
                                                  "iris_epoch": row["iris_epoch"], "transition_id": f"concluded:{run}",
                                                  "state": "concluded", "dispatch_id": str(row.get("dispatch_id") or "")}],
                            role="platform")
        except (_case_state.StateUnavailable, ValueError) as e:
            _not_written(case_id, e, "concluded transition")
            done = False
    log.info("[state] CONCLUDE case=%s run=%s fresh=%d note=%d line=%d concluded=%d", case_id, run,
             int(fresh), int(note), int(line), int(done))
    return {"concluded": done, "note": note, "line": line, "run_id": run, "silent": 0}


def _run_inputs(tenant: str, case_id: int, epoch: str, results: list) -> dict:
    """What a run of the case is given now (`case_state.run_inputs`), its check units read from `results`, and the
    members of the link group it leads (`group`, playbook §3.8): one that joined since a run read the group is new."""
    return dict(_case_state.run_inputs(tenant, case_id, epoch,
                                       [r for r in results or [] if task_kind.is_unit_key(r.get("task_id"))]),
                group=sorted(m["case_id"] for m in _group_members(tenant, case_id, epoch)[0] if m["in_group"]))


def rerun_due(case_id: int) -> dict:
    """Whether case #`case_id` runs again after its last automatic run: `case_state.rerun` over its
    transitions and what it is given now. The store's error answers when a read fails — never a decision on one."""
    try:
        tenant, epoch = _ident(case_id)
        rows = _case_state.transitions(tenant, case_id, epoch)
        now = _run_inputs(tenant, case_id, epoch, _case_state.task_results(tenant, case_id, epoch))
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "rerun_due")
    return _case_state.rerun(rows, now)


def _interim(case_id: int, row: dict, md: str, got: dict, report: dict | None, synthesis: str,
             prior: dict | None, results: list, outcome: dict | None = None) -> dict:
    """A run that did not conclude the case: the report it rendered, as the "Kira — Interim
    Analysis" note behind a status block — what is open, by kind, and why — and an `interim` transition carrying
    the same, which the bridge's re-queue reads, with what the run was given (`inputs`, from `results`, the case's
    `task_results` when its tasks ended) and VERA's verdict: the bridge runs the case again only when something is
    new since. No verdict row and no `concluded`: a Final Incident Report already on the case stays
    as it was written. For the chat, as codes and counts: what the run's checklist left
    unanswered by stage, playbook and status and the sources its blind checks need (`checks._gaps`), the agent tasks
    handed back by their code, and the report's kill-chain stages and newest evidence (`report_outcome`)."""
    run = str(row.get("run_id") or "")
    kinds = got.get("open_by_kind") or {}
    why = []
    if kinds:
        why.append(f"{sum(kinds.values())} agent task(s) on the case are not Done: "
                   + " · ".join(f"{n} {k}" for k, n in kinds.items()))
    if got.get("silent"):
        why.append(f"{got['silent']} playbook check(s) were left without a status")
    ended = conclusion(report, synthesis)
    stopped = "lane" if (report or {}).get("no_conclusion") == LANE_DEFERRED else ""
    code = str((report or {}).get("no_conclusion") or "").strip()
    cause = "no-report" if not report else code or ("silent-checks" if got.get("silent") else "tasks-open")
    if not report:
        why.append("no VERA deep dive reported on this run")
    elif ended["state"] == NO_CONCLUSION:
        why.append("the deep dive reached no conclusion: " + "; ".join(ended["reasons"]))
    earlier = (f"the one Kira's run `{prior.get('run_id')}` wrote predates these open tasks and is left as it was "
               f"written" if prior else "none yet")
    block = (f"## Interim analysis — not a Final Incident Report\n\n"
             f"Kira's run `{run}` ended without concluding this case:\n\n"
             + "\n".join(f"- {w}" for w in why) + "\n\n"
             + (f"**Next:** VERA's reasoning lane did not answer in time, so the bridge runs "
                f"the case again as it is, up to `BRIDGE_KIRA_MAX_ATTEMPTS` automatic runs in all, and then hands it "
                f"to an analyst. A Final Incident Report is written only when every agent task is Done.  \n"
                if stopped else
                f"**Next:** the bridge runs the case again only when something is new since this run — a member, a "
                f"detection, an analyst's request, a changed check answer — and the next run sends VERA for the open "
                f"investigation phases; with nothing new it is handed to an analyst now (`no_new_information`), and "
                f"after `BRIDGE_KIRA_MAX_ATTEMPTS` automatic runs in any case. A Final Incident Report is written only "
                f"when every agent task is Done.  \n")
             + f"**Final Incident Report on this case:** {earlier}.\n\n---\n\n")
    note = bool(add_note(case_id, INTERIM_NOTE, block + md, max_chars=REPORT_NOTE_MAX))
    checked = _json_of(row.get("checks_json"))
    try:
        inputs = dict(_run_inputs(row["tenant_id"], case_id, row["iris_epoch"], results),
                      group=_json_of(row.get("checks_json")).get("link_group_read") or [])
    except (_case_state.StateUnavailable, ValueError) as e:
        log.warning("[state] INTERIM case=%s run=%s: what the run was given could not be read (%s) — the bridge "
                    "runs it again as before", case_id, run, e)
        inputs = None
    try:
        _case_state.put("case_transitions", [{
            "tenant_id": row["tenant_id"], "case_id": int(case_id), "iris_epoch": row["iris_epoch"],
            "transition_id": f"interim:{run}", "state": "interim", "dispatch_id": str(row.get("dispatch_id") or ""),
            "snapshot_json": json.dumps({"open": kinds, "silent": int(got.get("silent") or 0), "why": why,
                                         "note": note, "inputs": inputs, "conclusion": ended["state"],
                                         "stopped": stopped, "cause": cause,
                                         "verdict": str((report or {}).get("verdict")
                                                        or (report or {}).get("proposed_verdict") or "").upper(),
                                         "gaps": checked.get("gaps") or [], "needs": checked.get("needs") or {},
                                         "handed_back": retrieval_census(results)["handed_back_why"],
                                         "outcome": outcome or {}},
                                        ensure_ascii=False, sort_keys=True)}], role="platform")
        recorded = True
    except (_case_state.StateUnavailable, ValueError) as e:
        _not_written(case_id, e, "interim transition")
        recorded = False
    log.info("[state] INTERIM case=%s run=%s open=%s silent=%d note=%d recorded=%d", case_id, run, kinds,
             int(got.get("silent") or 0), int(note), int(recorded))
    return {"note": note, "recorded": recorded, "open": kinds, "why": why}


def _copy_row(case_id: int, row: dict, snap: dict) -> str:
    """One `copy` transition of the run `row` stored: what its IOC, Asset and Timeline copy did and left. Its
    id, or "" when the store took none."""
    tid = f"copy:{row['run_id']}:{snap['n']}"
    try:
        _case_state.put("case_transitions", [{
            "tenant_id": row["tenant_id"], "case_id": int(case_id), "iris_epoch": row["iris_epoch"],
            "transition_id": tid, "state": "copy", "dispatch_id": str(row.get("dispatch_id") or ""),
            "snapshot_json": json.dumps(snap, ensure_ascii=False, sort_keys=True, default=str)}], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        _not_written(case_id, e, "copy transition")
        return ""
    return tid


def _copy_artifacts(case_id: int, row: dict, alert: dict, report: dict | None, started: float,
                    n: int | None = None) -> dict:
    """The case's IOC, Asset and Timeline tabs from the alert and the run's report (design G7), made as the
    platform AFTER the conclusion: no step starts past CONCLUDE_COPY_WALL_S from `started`, the start
    of the call, so the call ends inside its own clock and the copy never costs the conclusion.

    `n` numbers the run's `copy:<run>:<n>` rows; None writes none (a run that stored no conclusion: its next
    run copies again). The first copy (`n` 0) records the report's IOCs and Timeline before it starts and its
    outcome after; a later one, `finish_conclusion`'s, records its outcome when it wrote something or finished.
    A row whose copy is not done keeps the report's items whole, and the sweep copies the rest from it.
    `report` None: the run's report is not held, and the alert's own are copied."""
    held = None if report is None else {"iocs": list(report.get("iocs") or []),
                                        "timeline": list(report.get("timeline") or [])}
    first, tid = n == 0, ""
    if first:
        tid = _copy_row(case_id, row, {"run": row["run_id"], "n": 0, "done": False, "report": held})
        n = 1
    began = time.monotonic()
    try:
        with acting_as("platform"):
            got = enrich_case(case_id, report or {}, alert, started + CONCLUDE_COPY_WALL_S)
    except Exception as e:                                        # noqa: BLE001
        got = {"error": repr(e)}
    left = got.get("left") or {}
    done = not (got.get("error") or left or got.get("unreadable"))
    now = time.monotonic()
    snap = {"run": row["run_id"], "n": n, "done": done, "left": left, "written": int(got.get("written") or 0),
            "failed": len(got.get("assets_failed") or []), "unreadable": got.get("unreadable") or [],
            "error": got.get("error") or "", "copy_s": round(now - began, 1), "call_s": round(now - started, 1)}
    if not done:
        snap["report"] = held
    if n is not None and (first or done or snap["written"]):
        tid = _copy_row(case_id, row, snap) or tid
    log.log(logging.WARNING if got.get("error") or got.get("unreadable") else logging.INFO,
            "[state] COPY case=%s run=%s n=%s done=%d written=%d left=%s unreadable=%s failed=%d copy=%.1fs "
            "call=%.1fs row=%s%s", case_id, row["run_id"], n, int(done), snap["written"], left,
            snap["unreadable"], snap["failed"], snap["copy_s"], snap["call_s"], tid or "-",
            "" if done or n is None else " — the bridge's sweep copies the rest (finish_conclusion)")
    return dict(got, done=done, left=left, transition_id=tid)


def _cited_elsewhere(case_id: int, tenant: str, checks: dict | None) -> list:
    """The store's rows of the answers this run cited from another case on its host (`checks.reusable`): their facts and
    lines are in that case's census, not this one's. Never another tenant's. A case that cannot be read costs its own
    answers, said in the log, never the report."""
    want: dict = {}
    for c in ((checks or {}).get("cited") or []) if isinstance(checks, dict) else []:
        cid = int(c.get("case_id") or 0) if isinstance(c, dict) else 0
        if cid and cid != int(case_id):
            want.setdefault(cid, set()).add(str(c.get("task_id") or ""))
    out = []
    for cid, tasks in want.items():
        try:
            t, ep = _ident(cid)
            if t == tenant:
                out += [dict(r, cited_from=cid) for r in _case_state.task_results(t, cid, ep)
                        if str(r.get("task_id") or "") in tasks]
        except Exception as e:                                    # noqa: BLE001 — that case's answers unread
            log.warning("[state] case %s: the answers it cited from case #%s were not read for its report: %r",
                        case_id, cid, e)
    return out


GUARD_FLOOR = "guard_floor"


def guard_note(case_id: int, facts: dict) -> bool:
    """The analyst's record of what the injection guard neutralised on a case (`guardrails.RECORD_NOTE`):
    each payload whole, as written and decoded, every line of it behind the mark that keeps it from a
    model. The ONE place a decoded payload is stored. Its title is an agent's (`AGENT_NOTE_TITLES`), so no
    plan reads it as an analyst's note and no sweep carries it into knowledge. Never raises: the floor
    does not depend on the note."""
    try:
        f = facts if isinstance(facts, dict) else {}
        res = add_note(case_id, guardrails.RECORD_NOTE,
                       guardrails.record_md(f.get("hits") or [], f.get("failed") or []))
        ok = bool(res) and not (isinstance(res, dict) and res.get("error"))
    except Exception as e:                                        # noqa: BLE001
        log.warning("[iris] case %s: the injection guard's record note could not be written: %r", case_id, e)
        return False
    if not ok:
        log.warning("[iris] case %s: the injection guard's record note was NOT written (%s)", case_id, res)
    return ok


def _floor_stored(rows: list) -> list:
    """The floor codes a case's `guard_floor` transitions hold, each once, oldest first."""
    out: list = []
    for r in rows or []:
        if r.get("state") == GUARD_FLOOR:
            out += [c for c in guardrails.floor_codes(_json_of(r.get("snapshot_json"))) if c not in out]
    return out


def _floor_put(tenant: str, case_id: int, epoch: str, source: str, said: dict) -> None:
    """One `guard_floor` transition of a case: what set the floor (`said`: codes, positions, detector
    names, never a payload) and where it came from (`source`: a run, TORA's triage, a folded case)."""
    snap = {**{k: said.get(k) or [] for k in ("reasons", "fields", "detectors", "payloads")}, "source": source}
    _case_state.put("case_transitions", [{
        "tenant_id": tenant, "case_id": int(case_id), "iris_epoch": epoch, "transition_id": f"{GUARD_FLOOR}:{source}",
        "state": GUARD_FLOOR, "snapshot_json": json.dumps(snap, ensure_ascii=False, sort_keys=True, default=str)}],
        role="platform")
    log.warning("[state] GUARD_FLOOR case=%s source=%s reasons=%s: no agent closes this case as a false positive",
                case_id, source, ",".join(snap["reasons"]))


def _guard_floor(tenant: str, case_id: int, epoch: str, alert: dict, report: dict | None, run_id: str) -> list:
    """The floor on case #case_id as this conclusion finds it: what the store holds, the alert as scanned
    here, and what the run declared on its report (`guardrails.FLOOR_KEY`). What is new is stored before
    the verdict is. Raises the store's errors: a floor that cannot be read or kept concludes nothing."""
    stored = _floor_stored(_case_state.transitions(tenant, int(case_id), epoch))
    said = (report or {}).get(guardrails.FLOOR_KEY)
    said = said if isinstance(said, dict) else {"reasons": guardrails.floor_codes(said)}
    mine = guardrails.floor_reasons(mark_injection(alert if isinstance(alert, dict) else {}), run=guardrails.GuardRun())
    mine += [c for c in guardrails.floor_codes(said) if c not in mine]
    if any(c not in stored for c in mine):
        _floor_put(tenant, case_id, epoch, f"run-{run_id}", dict(said, reasons=mine))
    return stored + [c for c in mine if c not in stored]


def _held_by_guard(report: dict | None, floor: list) -> tuple:
    """`(report, the verdict it was held from)`: a report that dismisses the alert, on a case under the
    guard's floor, held at REVIEW with the reason leading its evidence gap; any other report as it is."""
    rep = {k: v for k, v in (report or {}).items() if k != guardrails.FLOOR_KEY}
    verdict = str(rep.get("proposed_verdict") or rep.get("verdict") or "").strip().upper()
    if not floor or verdict not in hypotheses.EXONERATING_VERDICTS:
        return (rep if report is not None else report), ""
    gap = (f"Proposed `{verdict}`, held at REVIEW by the platform: {guardrails.floor_said(floor)}. A case under "
           f"this floor is never closed as a false positive by an agent; an analyst decides it. What was "
           f"neutralised is in the note `{guardrails.RECORD_NOTE}`.")
    rep["proposed_verdict"] = "REVIEW"
    rep["evidence_gap"] = (gap + " " + str(rep.get("evidence_gap") or "")).strip()
    return rep, verdict


def conclude_case(case_id: int, alert: dict, report: dict | None = None, synthesis: str = "",
                  tasks: list | None = None, findings: list | None = None, readings: list | None = None,
                  by: str = "kira", proposed: str = "", run_id: str = "", dispatch_id: str = "",
                  trigger: str = "initial", checks: dict | None = None, same_host: dict | None = None,
                  precedent: dict | None = None, filled: dict | None = None) -> dict:
    """Kira's conclusion of one run, in the order that loses nothing (design §2.4.3): the verdict row
    with the rendered report, the Final Incident Report note, one conclusion line in Kira's section of
    the Summary, the `concluded` transition. A stop between the first and the last is finished by
    `finish_conclusion` from the stored report, without Kira. Then the IOC, Asset and Timeline copy
    (`_copy_artifacts`), on what is left of the call's clock: what it does not reach is the sweep's.

    Only when every agent task on the case is Done (`_finish`): `tasks` is the board the
    caller read after its run's own tasks ended, a strict read of it when not given. Otherwise the run's
    report is its interim analysis (`_interim`) and `{"concluded": False, "interim": {...}}` comes back — a
    normal outcome, not an error. `proposed` is VERA's verdict before the evidence gate, `by` whose verdict the
    conclusion states. A silent check in `checks` (`checks.census`) blocks conclusion. The row keeps that census,
    `filled` (checks outside the scored matrix) and each claim's citations. `same_host` holds the report's host
    view (`host_incident`) and fold proposals (`_propose_folds`, K3). `precedent` (`precedents.draft`) stays with
    the checklist for the HITL sweep to store (`case_precedent`). An incident's `alert` comes
    without its members (`conclusion_request`), which are read here. `{"concluded", "note", "line", "silent", "enriched",
    "proposals", …}`, or the store's error answers — nothing is written when the verdict row cannot be;
    `enriched["done"]` False with `left` is a copy the sweep finishes, not a failed conclusion."""
    started = time.monotonic()
    if not run_id:
        return {"error": "conclude_case refused: no run id to record the conclusion under"}
    try:
        tenant, epoch = _ident(case_id)
        results = _case_state.task_results(tenant, case_id, epoch)
        prior = _case_state.verdict(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "conclude_case")
    alert, unread = conclusion_request.members_now(alert, lambda: case_record(case_id))
    if unread:
        return unread
    prior = None if stopped_run.cause(prior) else prior
    if tasks is None:
        read = case_tasks_or_error(case_id)
        if read.get("error"):
            return {"error": f"conclude_case refused: the task board could not be read ({read['error']}) — "
                             f"whether every agent task is Done cannot be told"}
        tasks = read.get("rows") or []
    try:
        floor = _guard_floor(tenant, case_id, epoch, alert, report, str(run_id))
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_written(case_id, e, "conclude_case (the injection guard's floor)")
    report, held_from = _held_by_guard(report, floor)
    by = "kira" if held_from else by
    gone = {int(t.get("id") or t.get("task_id") or 0) for t in tasks if task_kind.returned(t)}
    census = [r for r in results if int(r.get("task_id") or 0) not in gone]
    reading: dict = {}
    md = render_final_report(alert, report or {}, tasks, synthesis, findings, readings, census, same_host, checks,
                             _cited_elsewhere(case_id, tenant, checks), reading)
    fin = ai_final(report, synthesis, by)
    outcome = report_outcome(report, alert, fin["ai_final_verdict"], fin["ai_final_conclusion"], checks=checks)
    vr = (report or {}).get("verdict_rule") if isinstance((report or {}).get("verdict_rule"), dict) else {}
    clause = str(vr.get("clause") or "").strip()
    from agents import verdict_snapshot
    checks = {**(checks if isinstance(checks, dict) else {}), **verdict_snapshot.stored(report, filled, reading, readings),
              **({"precedent": precedent} if precedent else {}), **({"verdict_clause": clause} if clause else {})}
    row = {"tenant_id": tenant, "case_id": int(case_id), "iris_epoch": epoch, "run_id": str(run_id),
           "dispatch_id": str(dispatch_id or ""), "trigger": str(trigger or ""),
           "ai_proposed_verdict": str(proposed or "").upper(), **fin,
           "result_key": result_key(fin["ai_final_verdict"], fin["ai_final_conclusion"]),
           "report_md": md, "report_sha256": hashlib.sha256(md.encode("utf-8")).hexdigest(),
           "checks_json": checklist_json(checks, census, alert, outcome)}
    previous = result_key(prior.get("ai_final_verdict"), prior.get("ai_final_conclusion")) if prior else ""
    log.info("[state] CONCLUDE case=%s run=%s rendered in %.1fs, a report of %d bytes over %d finding(s) — storing the "
             "verdict row", case_id, run_id, time.monotonic() - started, len(md.encode("utf-8")), len(findings or []))
    got = _finish(case_id, row, _conclusion_entry(report, synthesis, census, by, run_id, trigger, previous,
                                                  row["checks_json"]), fresh=True, board=tasks)
    if not got.get("concluded") and (got.get("open_tasks") or got.get("silent")):
        got["interim"] = _interim(case_id, row, md, got, report, synthesis, prior, results, outcome)
        got["stopped_row"] = stopped_run.store(case_id, row, report, got, prior, _case_state)
    stored = not (got.get("error") or got.get("open_tasks") or got.get("silent"))
    if stored and _due(started + CONCLUDE_COPY_WALL_S):
        log.warning("[state] FOLD_PROPOSAL case=%s run=%s NOT formed: the conclusion spent the call's clock",
                    case_id, run_id)
        got["proposals"] = {"error": "not formed: the conclusion spent the call's clock before them"}
    elif stored:
        a = alert if isinstance(alert, dict) else {}
        incident = a.get("campaign") is True or str(a.get("alert_type") or "").upper() == "CAMPAIGN"
        got["proposals"] = _propose_folds(case_id, row, census, same_host, incident, started + CONCLUDE_COPY_WALL_S)
        if incident:
            got["split"] = _propose_split(case_id, row, started + CONCLUDE_COPY_WALL_S)
    return dict(got, enriched=_copy_artifacts(case_id, row, alert, report or {}, started, 0 if stored else None),
                verdict=fin["ai_final_verdict"], **({guardrails.FLOOR_KEY: floor, "held_from": held_from} if floor else {}))


def finish_conclusion(case_id: int) -> dict:
    """The conclusion a run stored and did not finish — its verdict row is there, its `concluded`
    transition is not — completed from the stored report: the note, the line, the transition; then what its
    IOC, Asset and Timeline copy left, from the copy's row and the case's record. Code, not a new
    run, and through the same gate (`_finish`): an agent task open on the board read now finishes nothing.
    `{"pending": False}` when there is nothing to finish; `copy` is the copy this call made."""
    started = time.monotonic()
    try:
        tenant, epoch = _ident(case_id)
        v = _case_state.verdict(tenant, case_id, epoch)
        if not v:
            return {"pending": False}
        if stopped_run.cause(v):
            return {"pending": False, "stopped": stopped_run.cause(v)}
        rows = _case_state.transitions(tenant, case_id, epoch)
        run = v.get("run_id")
        mine = [r for r in rows if r.get("state") == "copy" and _json_of(r.get("snapshot_json")).get("run") == run]
        left = _case_state.copy_left(mine, whole=True)
        concluded = any(r.get("transition_id") == f"concluded:{run}" for r in rows)
        if concluded and not left:
            return {"pending": False, "concluded": True}
        census = _case_state.task_results(tenant, case_id, epoch)
    except Exception as e:                                        # noqa: BLE001
        return _not_answered(case_id, e, "finish_conclusion")
    row = dict(v, tenant_id=tenant, iris_epoch=epoch)
    got = {"concluded": True, "run_id": run}
    if not concluded:
        board = case_tasks_or_error(case_id)
        if board.get("error"):
            return {"pending": True, "concluded": False,
                    "error": f"the task board could not be read ({board['error']}) — nothing finished"}
        cen = retrieval_census(census)
        entry = {"kind": "conclusion", "verdict": v.get("ai_final_verdict"), "by": v.get("ai_final_by"),
                 "state": v.get("ai_final_conclusion"), "run": v.get("run_id"), "trigger": v.get("trigger"),
                 "rows": cen["rows"], "agent_tasks": cen["agent_tasks"], "answered": cen["answered"],
                 "zeros": _zero_outcomes(cen), "finished": True, **checklist_said(v.get("checks_json"))}
        got = _finish(case_id, row, entry, fresh=False, board=board.get("rows") or [])
        if not got.get("concluded"):
            return dict(got, pending=True)
    if left or not mine:
        rec = case_record(case_id)
        if not isinstance(rec, dict) or rec.get("error") or not isinstance(rec.get("alert"), dict):
            got["copy"] = {"done": False, "error": f"the case's record could not be read "
                                                   f"({(rec or {}).get('error') if isinstance(rec, dict) else rec})"}
        else:
            got["copy"] = _copy_artifacts(case_id, row, rec["alert"], left.get("report") if left else None,
                                          started, int(left.get("n") or 0) + 1 if left else 0)
    return dict(got, pending=True)


ALERT_KINDS = ("known_env", "tora_fp")
ALERT_SOURCE = "aletheia"
ALERT_STATUS = os.getenv("IRIS_ALERT_STATUS", "closed")
ALERT_RESOLUTION = {"known_env": os.getenv("IRIS_ALERT_RESOLUTION_KE", "legitimate,not applicable"),
                    "tora_fp": os.getenv("IRIS_ALERT_RESOLUTION_FP", "false positive")}
_ALERT_ROUTE = {"verified": False}
_ALERT_STORED = ("alert_title", "alert_source_ref", "alert_status_id", "alert_resolution_status_id",
                 "alert_severity_id", "alert_customer_id", "alert_context", "alert_source_content")


def _alert_vocab(slot: str, path: str) -> dict:
    """`{name.lower(): id}` of an IRIS alert vocabulary, read as G0-C1 reads it (each row's integer `*_id` and
    string `*_name`); cached only once non-empty."""
    if _VOCABS.get(slot):
        return _VOCABS[slot]
    got = {}
    for r in _iris_rows(_get(path)) or []:
        i = next((v for k, v in r.items() if k.endswith("_id") and isinstance(v, int) and not isinstance(v, bool)),
                 None)
        n = next((v for k, v in r.items() if k.endswith("_name") and isinstance(v, str) and v.strip()), None)
        if i is not None and n:
            got[n.strip().lower()] = i
    if got:
        _VOCABS[slot] = got
    return got


def _alert_pick(names: dict, wants: str):
    wants = [w.strip().lower() for w in str(wants or "").split(",") if w.strip()]
    exact = next((names[w] for w in wants if w in names), None)
    return exact if exact is not None else next((i for w in wants for n, i in names.items() if w in n), None)


def _alert_body(kind: str, tenant: str, a: dict, key: str, verdict: dict, known: dict, why: dict) -> tuple:
    """`(body, problems)`: the `/alerts/add` body — G0-C2's keys and C6's resolution — and the vocabulary
    that did not resolve. Every value whole: the alert, TORA's triage and the KE record ride in
    `alert_source_content`."""
    status = _alert_pick(_alert_vocab("alert_status", "/manage/alert-status/list"), ALERT_STATUS)
    resolution = _alert_pick(_alert_vocab("alert_resolution", "/manage/alert-resolutions/list"),
                             ALERT_RESOLUTION[kind])
    sev_name = _IRIS_SEVERITY[min(6, _severity_of(a))]
    severity = _severities().get(sev_name)
    problems = [f"no IRIS {what} named {want!r} (GET {path})" for got, what, want, path in (
        (status, "alert status", ALERT_STATUS, "/manage/alert-status/list"),
        (resolution, "alert resolution", ALERT_RESOLUTION[kind], "/manage/alert-resolutions/list"),
        (severity, "severity", sev_name, "/manage/severities/list")) if got is None]
    v = verdict if isinstance(verdict, dict) else {}
    ke = known if isinstance(known, dict) else {}
    passed = [m for m in ke.get("matched") or [] if m.get("result") == known_env.PASS]
    label = playbooks.behavior_label(a)
    if kind == "known_env":
        title = f"[{tenant}] {label} — known environment " + ", ".join(f"KE:{m['id']}" for m in passed)
        lines = ["**Filed as an IRIS Alert, not a case:** the tenant's declared known environment matched this "
                 "detection and every check of the entry passed. It is not in Kira's queue; escalate it to "
                 "open a case.", ""]
        for m in passed:
            lines.append(f"**Entry `KE:{m['id']}`** — {m.get('cause')} (owner {m.get('owner')}) · **pass**")
            lines += [f"- `{c.get('check')}` — **{c.get('result')}** — {c.get('why')}"
                      + (f" · rows {', '.join(map(str, c['rows']))}" if c.get("rows") else "")
                      for c in m.get("checks") or []]
        note = "; ".join(f"KE:{m['id']} — {m.get('cause')}" for m in passed)
    else:
        title = f"[{tenant}] {label} — TORA false positive (confidence {v.get('confidence')})"
        lines = ["**Filed as an IRIS Alert, not a case:** TORA's triage judged this detection a false positive "
                 f"with confidence {v.get('confidence')}, the model's own number. It is here for an analyst to review: "
                 "escalate it to open a case.", "",
                 f"**TORA's rationale:** {v.get('rationale') or '(none given)'}"]
        note = str(v.get("rationale") or "")
    ents = {f: a[f] for f in ("hostname", "user_name", "src_ip", "dst_ip", "process_path", "entity_kind",
                              "entity_value") if a.get(f) not in (None, "", [])}
    anchor = entity_scope.alert_anchor(a)
    lines += ["", f"**Detection:** rule `{a.get('rule_id') or a.get('alert_type') or '?'}` · entities "
                  + (", ".join(f"{k}={v_}" for k, v_ in ents.items()) or "none named")
              + ("" if anchor else " · it carries no event time: the alert's is when it was filed"),
              "**Source content:** the alert whole, TORA's triage, the known-environment record and why it "
              "was filed here."]
    when = anchor.replace(" ", "T") if anchor else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return ({"alert_title": title, "alert_description": "\n".join(lines),
             "alert_source": ALERT_SOURCE, "alert_source_ref": key, "alert_source_link": "",
             "alert_source_content": {"alert": a, "triage": v, "known_env": ke, "filed_because": why},
             "alert_context": {"tenant_id": tenant, "kind": kind, "alert_key": key, "entities": ents,
                               **{k: a[k] for k in PROVENANCE_KEYS if a.get(k)}},
             "alert_source_event_time": when,
             "alert_severity_id": severity, "alert_status_id": status, "alert_resolution_status_id": resolution,
             "alert_customer_id": customer_for_tenant(tenant), "alert_tags": f"aletheia,{tenant},{kind}",
             "alert_note": note, "alert_iocs": [], "alert_assets": []}, problems)


def _alert_answer(data) -> tuple:
    """`(alert id, epoch, problems)` from the add's `data`: an integer `alert_id`, and its `alert_uuid` (else
    its creation time) as the epoch store rows are tied to."""
    if not isinstance(data, dict):
        return 0, "", ["POST /alerts/add answered no `data` object (a 4xx or a transport failure is in the "
                       "warning above, with IRIS's message)"]
    aid = data.get("alert_id")
    if not isinstance(aid, int) or isinstance(aid, bool) or aid <= 0:
        return 0, "", [f"POST /alerts/add answered no integer `alert_id` (keys {sorted(data)})"]
    epoch = str(data.get("alert_uuid") or "").strip() or (
        f"created:{data['alert_creation_time']}" if data.get("alert_creation_time") else "")
    return aid, epoch, [] if epoch else [f"alert {aid}: the add answered neither `alert_uuid` nor "
                                         f"`alert_creation_time` (keys {sorted(data)})"]


def _alert_read_back(aid: int, body: dict) -> list:
    got = (_get(f"/alerts/{aid}") or {})
    got = got.get("data") if isinstance(got, dict) else None
    if not isinstance(got, dict):
        return [f"GET /alerts/{aid} answered no alert"]
    canon = lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False, default=str)  # noqa: E731
    return [f"`{k}` " + ("absent" if k not in got else "not stored as sent") + f" on GET /alerts/{aid}"
            for k in _ALERT_STORED if k not in got or canon(got[k]) != canon(body[k])]


def file_alert(kind: str, tenant: str, alert: dict, verdict: dict | None = None, known: dict | None = None,
               why: dict | None = None, decided: dict | None = None) -> dict:
    """File one detection as an IRIS Alert (KE2, A2-01) and record it in the case state store: a `creating`
    row before the add, then `filed` with the alert id, and a `filed` transition the HITL sweep's poll extends.
    The same alert asked again answers the alert already filed (IRIS does not deduplicate, G0-C6).

    `{"alert_id", "iris_epoch"}` (`existing` when filed before); `{"error", "route": [...]}` when the answer is
    not the documented route's — the filing failed and the caller carries the detection on;
    `{"error", "state_unavailable": True}` when the store did not answer — nothing is filed;
    `{"error", "unmapped": tenant}` as `open_case` answers it."""
    a = alert if isinstance(alert, dict) else {}
    t = str(tenant or "").strip()
    why = dict(why or {})
    if kind not in ALERT_KINDS:
        return {"error": f"file_alert refused: {kind!r} is not one of {', '.join(ALERT_KINDS)}"}
    if not t or str(a.get("tenant_id") or "").strip() != t:
        return {"error": f"file_alert refused: tenant {tenant!r} is not the alert's {a.get('tenant_id')!r}"}
    key = alert_key(a)
    row = dict(_alert_row(t, key, a, verdict, kind), case_system=_case_state.ALERT_SYSTEM,
               **decision_stamp.columns(decided))
    try:
        held = _case_state.alert_by_key(t, key, system=_case_state.ALERT_SYSTEM)
        if held and held.get("state") == "filed" and int(held.get("case_id") or 0):
            log.info("[iris] FILE_ALERT alert=%s asked again — IRIS Alert %s already holds it", key, held["case_id"])
            return {"alert_id": int(held["case_id"]), "iris_epoch": held["iris_epoch"], "existing": True}
        if held and held.get("state") == "creating":
            log.warning("[iris] FILE_ALERT alert=%s: an earlier filing stopped after its `creating` row — filed "
                        "again, so IRIS may hold it twice", key)
        _case_state.put("case_alert", [dict(row, state="creating")], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_written("alert", e, "file_alert")
    try:
        body, problems = _alert_body(kind, t, a, key, verdict, known, why)
    except UnmappedTenant as e:
        return _held_unmapped(row, e, "file_alert")
    except CustomersUnread as e:
        return {"error": f"file_alert: {e} — its `creating` row stays for the next delivery"}
    if problems:
        return {"error": "file_alert: " + "; ".join(problems), "route": problems}
    aid, epoch, problems = _alert_answer((_post("/alerts/add", body) or {}).get("data"))
    if not problems and not _ALERT_ROUTE["verified"]:
        problems = _alert_read_back(aid, body)
    if problems:
        log.error("[iris] ALERT_ROUTE_REFUSED alert=%s kind=%s: %s", key, kind, "; ".join(problems))
        return {"error": "file_alert: " + "; ".join(problems), "route": problems, "alert_id": aid}
    if not _ALERT_ROUTE["verified"]:
        _ALERT_ROUTE["verified"] = True
        log.info("[iris] ALERT_ROUTE verified: alert %s read back as sent (%s)", aid, ", ".join(_ALERT_STORED))
    try:
        _case_state.put("case_alert", [dict(row, state="filed", case_id=aid, iris_epoch=epoch)], role="platform")
        _case_state.put("case_transitions", [{
            "tenant_id": t, "case_system": _case_state.ALERT_SYSTEM, "case_id": aid, "iris_epoch": epoch,
            "transition_id": "filed", "state": "filed", "source_request": key,
            "snapshot_json": json.dumps(why, ensure_ascii=False, sort_keys=True, default=str)}], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return dict(_not_written(aid, e, "file_alert"), alert_id=aid, iris_epoch=epoch)
    log.info("[iris] FILE_ALERT alert=%s kind=%s tenant=%s iris_alert=%s", key, kind, t, aid)
    return {"alert_id": aid, "iris_epoch": epoch}


ALERTS_POLL_PAGE = int(os.getenv("IRIS_ALERTS_POLL_PAGE", "100"))
ALERTS_POLL_PAGES = int(os.getenv("IRIS_ALERTS_POLL_PAGES", "2"))
ALERTS_COMMENT_READS = max(0, BULK_MAX_ROUND_TRIPS - 2 - ALERTS_POLL_PAGES)
ALERT_VERDICTS = (("true positive", "TP_CONFIRMED"), ("false positive", "FP_DISMISSED"), ("legitimate", "BENIGN_ENV"))


def _alert_cases(row: dict) -> list:
    """The case ids an alert row links (escalation, merge): its `cases` list of ids or case objects."""
    out = []
    for c in row.get("cases") or [] if isinstance(row.get("cases"), list) else []:
        v = c.get("case_id") or c.get("id") if isinstance(c, dict) else c
        if str(v).isdigit() and int(v) > 0 and int(v) not in out:
            out.append(int(v))
    return out


def _alert_editors(row: dict) -> list:
    """The logins `modification_history` names (a dict by time, or a list), each once."""
    h = row.get("modification_history")
    entries = h.values() if isinstance(h, dict) else h if isinstance(h, list) else []
    return list(dict.fromkeys(str(e.get("user") or e.get("user_login") or "") for e in entries
                              if isinstance(e, dict) and (e.get("user") or e.get("user_login"))))


def alert_verdict(resolution_name: str) -> str:
    """The analyst's verdict a resolution name states, "" for one that states none."""
    n = str(resolution_name or "").strip().lower()
    return next((tag for word, tag in ALERT_VERDICTS if word in n), "")


def _alert_comments(aid: int) -> dict:
    """`{"comments": [text…]}` of one alert, every one whole, or `{"unread": why}`."""
    got = _get_or_error(f"/alerts/{int(aid)}/comments/list")
    rows = _iris_rows(got.get("payload")) if not got.get("error") else None
    if rows is None:
        return {"unread": got.get("error") or "the comment list came back in no list shape"}
    return {"comments": [str(r.get("comment_text") or r.get("comment") or "") for r in rows
                         if str(r.get("comment_text") or r.get("comment") or "").strip()]}


def alert_actions(page: int = 2) -> dict:
    """The platform's filed IRIS Alerts as IRIS holds them now, each `{alert_id, iris_epoch, tenant_id, kind,
    alert_key, alert, triage, filed, filed_at, event_time, now, verdict, escalated_cases, editors, comments, recorded}` —
    `alert`, `triage` the store's, `filed` the status and resolution the platform filed it with, `filed_at` IRIS's
    creation time, `event_time` what IRIS sorts by, `now` IRIS's, `verdict` the analyst's (a resolution changed from the filed one, or saved by an analyst),
    `recorded` the analyst-action transitions the store already holds. Bounded: `ALERTS_COMMENT_READS` comment reads and
    `ALERTS_POLL_PAGES` pages, the newest and those from `page` on (`left` counts the rest; asked from `next`, they come in turn).
    `{"alerts", "pages", "left", "next", "unread", "foreign"}` — `foreign` an alert of the platform's source the store does
    not hold under that id; `{"error", "unreadable": True}` when the newest page cannot be read or its rows carry no status
    and resolution: UNMEASURED, never none."""
    status = _alert_vocab("alert_status", "/manage/alert-status/list")
    resol = _alert_vocab("alert_resolution", "/manage/alert-resolutions/list")
    names = {**{f"s{i}": n for n, i in status.items()}, **{f"r{i}": n for n, i in resol.items()}}
    if not status or not resol:
        return {"error": "the IRIS alert status or resolution vocabulary could not be read", "unreadable": True}
    out = {"alerts": [], "pages": 0, "left": 0, "next": 2, "unread": 0, "foreign": 0}
    rows, older = [], max(2, int(page))
    for page in [1, *range(older, older + ALERTS_POLL_PAGES - 1)]:
        got = _get_or_error(f"/alerts/filter?alert_source={quote(ALERT_SOURCE)}&page={page}"
                            f"&per_page={ALERTS_POLL_PAGE}&sort=desc")
        data = (got.get("payload") or {}).get("data") if isinstance(got.get("payload"), dict) else None
        found = _iris_rows(data, "alerts") if not got.get("error") else None
        if found is None:
            out.update(next=page + 1, left=f"unknown: GET /alerts/filter page {page}: {got.get('error') or 'no alert list'}")
            if page == 1:
                return {"error": out["left"], "unreadable": True}
            break
        out["pages"] += 1
        rows += found
        total = data.get("total") if isinstance(data, dict) else None
        end = len(found) < ALERTS_POLL_PAGE or (isinstance(total, int) and page * ALERTS_POLL_PAGE >= total)
        out.update(next=2 if end else page + 1, left=max(0, total - len(rows)) if isinstance(total, int) else
                   0 if end else "unknown: the reply has no total")
        if end:
            break
    if rows and not any("alert_status_id" in r and "alert_resolution_status_id" in r for r in rows):
        return {"error": f"the alert rows carry no status and resolution (keys {sorted(rows[0])})", "unreadable": True}
    reads = ALERTS_COMMENT_READS
    for r in rows:
        aid, key = r.get("alert_id"), str(r.get("alert_source_ref") or "")
        tenant = str(r["alert_context"].get("tenant_id") or "") if isinstance(r.get("alert_context"), dict) else ""
        try:
            held = _case_state.alert_by_key(tenant, key, system=_case_state.ALERT_SYSTEM) if tenant and key else None
            if not held or held.get("state") != "filed" or int(held.get("case_id") or 0) != aid:
                out["foreign"] += 1
                continue
            epoch = str(held.get("iris_epoch") or "")
            done = [x.get("transition_id") for x in _case_state.transitions(
                tenant, aid, epoch, system=_case_state.ALERT_SYSTEM) if x.get("state") == "analyst"]
        except (_case_state.StateUnavailable, ValueError) as e:
            out["unread"] += 1
            log.warning("[iris] ALERT_ACTIONS alert=%s: the store did not answer (%s)", aid, e)
            continue
        kind = str(held.get("kind") or "")
        filed = {"status": names.get(f"s{_alert_pick(status, ALERT_STATUS)}", ""),
                 "resolution": names.get(f"r{_alert_pick(resol, ALERT_RESOLUTION.get(kind, ''))}", "")}
        now = {"status": names.get(f"s{r.get('alert_status_id')}", str(r.get("alert_status_id") or "")),
               "resolution": names.get(f"r{r.get('alert_resolution_status_id')}",
                                       str(r.get("alert_resolution_status_id") or ""))}
        editors = [u for u in _alert_editors(r) if u not in _platform_logins()]
        changed = now["resolution"] != filed["resolution"]
        a = {"alert_id": aid, "iris_epoch": epoch, "tenant_id": tenant, "kind": kind, "alert_key": key,
             "alert": _json_of(held.get("alert_json")), "triage": {k[len("triage_"):]: held.get(k) for k in (
                 "triage_state", "triage_verdict", "triage_confidence", "triage_rationale")},
             "filed": filed, "filed_at": r.get("alert_creation_time"), "now": now, "editors": editors,
             "event_time": r.get("alert_source_event_time"), "escalated_cases": _alert_cases(r), "recorded": done,
             "verdict": alert_verdict(now["resolution"]) if changed or editors else ""}
        if (a["verdict"] or a["escalated_cases"] or now["status"] != filed["status"]) \
                and analyst_action_id(a) not in done:
            if reads > 0:
                reads -= 1
                a.update(_alert_comments(aid))
            else:
                a["comments_left"] = True
        out["alerts"].append(a)
    log.info("[iris] ALERT_ACTIONS pages=%d alerts=%d acted=%d foreign=%d unread=%d left=%s", out["pages"],
             len(out["alerts"]), sum(1 for a in out["alerts"] if a["verdict"] or a["escalated_cases"]),
             out["foreign"], out["unread"], out["left"])
    return out


def _platform_logins() -> set:
    """The logins the platform and its agents write IRIS as (`iris_mcp.identity.ACCOUNT`): an edit by any other
    login is an analyst's."""
    try:
        from iris_mcp import identity
        return set(identity.ACCOUNT.values())
    except ImportError:
        return {"aletheia", "kira", "tora", "vera"}


def analyst_action_id(a: dict) -> str:
    """The store's transition id of what an analyst did with one alert: the same action read twice is one row."""
    what = {"verdict": a.get("verdict") or "", "status": (a.get("now") or {}).get("status") or "",
            "resolution": (a.get("now") or {}).get("resolution") or "", "cases": sorted(a.get("escalated_cases") or []),
            "case_verdict": a.get("case_verdict") or ""}
    return "analyst:" + _case_state.digest(what)


def record_alert_action(alert_id: int, iris_epoch: str, tenant: str, action: dict) -> dict:
    """What an analyst did with a filed IRIS Alert, kept on the alert's store row as an `analyst` transition (its
    status, resolution, verdict, the cases it was escalated to — the link — and the comments, whole). Written
    once per distinct action (`analyst_action_id`). `{"recorded", "transition_id"}`, or the store's error."""
    a = dict(action or {}, now=(action or {}).get("now") or {})
    tid = analyst_action_id(a)
    try:
        held = _case_state.alert_by_key(str(tenant), str(a.get("alert_key") or ""), system=_case_state.ALERT_SYSTEM)
        if not held or int(held.get("case_id") or 0) != int(alert_id) or str(held.get("iris_epoch")) != str(iris_epoch):
            return {"error": f"record_alert_action refused: the store holds no filed alert {alert_id} of tenant "
                             f"{tenant!r} under that key and epoch"}
        _case_state.put("case_transitions", [{
            "tenant_id": str(tenant), "case_system": _case_state.ALERT_SYSTEM, "case_id": int(alert_id),
            "iris_epoch": str(iris_epoch), "transition_id": tid, "state": "analyst",
            "source_request": ",".join(str(c) for c in a.get("escalated_cases") or []),
            "snapshot_json": json.dumps({k: a.get(k) for k in ("verdict", "case_verdict", "now", "filed", "editors",
                                                               "escalated_cases", "comments")},
                                        ensure_ascii=False, sort_keys=True, default=str)}], role="platform")
    except (_case_state.StateUnavailable, ValueError) as e:
        return _not_written(alert_id, e, "record_alert_action")
    log.info("[iris] ALERT_ACTION alert=%s tenant=%s verdict=%s case_verdict=%s cases=%s", alert_id, tenant,
             a.get("verdict") or "-", a.get("case_verdict") or "-", a.get("escalated_cases") or "-")
    return {"recorded": True, "transition_id": tid}


from agents.mcp_client import remote_tool as _remote_tool  # noqa: E402

def case_state_ready() -> dict:
    """Whether iris-mcp can write the case state store, and the build it resolved at its start: `{"ready": bool,
    "reason": str, "code_version": str}` (design §2.5). The bridge pauses its consumers while the store is not
    ready, and decides nothing while the build is not its own (`decision_stamp.writer_heard`). Over MCP a failure
    arrives as `{"error": …}`, which has no `ready` and so reads as not ready."""
    return dict(_case_state.status(), code_version=decision_stamp.code_version())


def identity_state() -> dict:
    """Each role's IRIS account and key as iris-mcp holds them (`iris_mcp.identity.identity_state`): what the
    bridge's Kira dispatch waits on and the pod's readiness reads (design G7). `{"error"}` where no identity
    module runs."""
    keys = _keyring()
    return keys.identity_state() if keys is not None else {"error": "no identity module here"}


P, K, T, V = ROLES
_IRIS_TOOLS = {
    case_tasks_or_error: ("read", (P, K)),
    open_cases_or_error: ("read", (P,)),
    all_cases_or_error: ("read", (P,)),
    note_body_or_error: ("read", (P,)),
    _find_note_id_or_error: ("read", (P,)),
    list_open_cases: ("read", (P,)),
    list_all_cases: ("read", (P,)),
    get_case: ("read", (P, K)),
    get_note_body: ("read", (P,)),
    list_case_notes: ("read", (P, K)),
    read_note: ("read", (P, K)),
    list_case_iocs: ("read", (P, K)),
    list_case_assets: ("read", (P, K)),
    case_asset_rows: ("read", (P,)),
    list_case_timeline: ("read", (P, K)),
    list_case_evidence: ("read", (P,)),
    list_evidence_files: ("read", (P, K)),
    read_evidence_rows: ("read", (K,)),
    read_evidence_rows_or_error: ("read", (P,)),
    case_state_ready: ("read", (P,)),
    retries_due: ("read", (P,)),
    identity_state: ("read", (P,)),
    case_record: ("read", (P, K)),
    case_tenant: ("read", (P,)),
    tenant_registered: ("read", (P,)),
    case_members: ("read", (P,)),
    case_umbrella: ("read", (P, K)),
    case_links: ("read", (P,)),
    case_group: ("read", (K,)),
    target_incidents: ("read", (P,)),
    link_alerts: ("read", (P,)),
    incident_links: ("read", (P,)),
    case_fold_proposals: ("read", (P,)),
    incident_decisions: ("read", (P,)),
    apart_from: ("read", (P,)),
    host_incident: ("read", (K,)),
    case_census: ("read", (K,)),
    task_attempts: ("read", (K,)),
    run_books: ("read", (P, K)),
    case_precedent: ("read", (P,)),
    answered_work: ("read", (K,)),
    case_requests: ("read", (K,)),
    rerun_due: ("read", (P,)),
    case_tag_rows: ("read", (P,)),
    tag_commands: ("read", (P,)),
    agent_uids: ("read", (P,)),
    task_requester: ("read", (P,)),
    assigned_cases: ("read", (P,)),
    alert_actions: ("read", (P,)),
    alerts_received: ("read", (P,)),
    chat_events: ("read", (P,)),
    chat_queue: ("read", (P,)),
    alert_stats: ("read", (P,)),
    alerts_held: ("read", (P,)),
    chat_case: ("read", (P,)),
    chat_progress: ("read", (P,)),
    summary_append: ("write", (P, K, T, V)),
    add_note: ("write", (P, K, V)),
    store_evidence_file: ("write", (P, T, V)),
    record_tool_evidence: ("write", (T, V)),
    mark_task_inprogress: ("write", (T, V)),
    record_task_result: ("write", (T, V)),
    record_unit_results: ("write", (T,)),
    record_checks_task: ("write", (T,)),
    record_task_attempts: ("write", (K,)),
    record_run_book: ("write", (K,)),
    record_unconcluded: ("write", (K,)),
    record_task_error: ("write", (K, T, V)),
    mark_task_done: ("write", (P, K, T, V)),
    mark_task_todo: ("write", (P,)),
    restore_task_title: ("write", (P,)),
    mark_investigation_tasks_done: ("write", (V,)),
    create_task: ("write", (K, P)),
    seed_playbook_tasks: ("write", (P, K)),
    seed_response_tasks: ("write", (K,)),
    conclude_case: ("write", (K,)),
    request_state: ("write", (P, K)),
    seed_case_artifacts: ("write", (P,)),
    add_timeline_event: ("write", (P,)),
    record_decision: ("write", (P,)),
    link_related_cases: ("write", (P,)),
    register_detection_evidence: ("write", (P,)),
    absorb_case_tasks: ("write", (P,)),
    absorb_case_evidence: ("write", (P,)),
    close_case: ("write", (P,)),
    open_case: ("write", (P,)),
    record_member: ("write", (P,)),
    record_link: ("write", (P,)),
    relink: ("write", (P,)),
    split_incident: ("write", (P,)),
    carry_members: ("write", (P,)),
    record_carried: ("write", (P,)),
    return_split: ("write", (P,)),
    record_transition: ("write", (P,)),
    finish_conclusion: ("write", (P,)),
    write_members_note: ("write", (P,)),
    write_duplicates_note: ("write", (P,)),
    case_queue: ("write", (P,)),
    case_lifecycle: ("write", (P,)),
    record_manual_case: ("write", (P,)),
    record_request: ("write", (P,)),
    write_requests_note: ("write", (P,)),
    write_tag_note: ("write", (P,)),
    grant_case_access: ("write", (P,)),
    file_alert: ("write", (P,)),
    hold_for_retry: ("write", (P,)),
    receive_alert: ("write", (P,)),
    settle_alert: ("write", (P,)),
    record_alert_action: ("write", (P,)),
}


ENVELOPE_IS_FALSE = ("summary_append", "close_case")


def _no_room_for_an_error(fn, lookup: bool) -> bool:
    """A declared return that cannot carry a failure: a row id, a bool a caller branches on, or — for
    a lookup — a note body."""
    ann = str(getattr(fn, "__annotations__", {}).get("return", "")).replace(" ", "")
    return (ann in ("int|None", "Optional[int]") or (lookup and ann == "str")
            or (not lookup and ann == "bool" and fn.__name__ in ENVELOPE_IS_FALSE))


def _envelope_is_not_an_answer(tool, lookup: bool):
    """A tool whose declared return has no room for an error, kept to that contract over MCP.

    The MCP client answers every failure with a truthy `{"error": …}`, which a caller's `if not cid:`
    reads as an id — so a CREATE's envelope is None: "no case was made" is the answer its caller
    already handles. A LOOKUP's is not: None and "" are how a lookup says ABSENT, and a failed lookup
    read as absent would re-run Kira on a finished case or let a lower verdict channel win. A
    lookup's envelope raises `IrisUnreadable`, the same as its body raises on the server. The
    contract is this module's to keep, so it is kept here, once.
    """
    falsy = False if tool.__name__ in ENVELOPE_IS_FALSE else None

    @wraps(tool)
    def call(*args, **kwargs):
        out = tool(*args, **kwargs)
        if not isinstance(out, dict):
            return out
        if lookup:
            raise IrisUnreadable(f"{tool.__name__}: {inline(out.get('error') or out)}")
        log.warning("[iris] %s returned %s where it declares %s — read as %s", tool.__name__, out,
                    "a bool" if falsy is False else "a row id", falsy)
        return falsy
    return call


def _stamp_refusal_is_counted(tool):
    """A writer of stamped rows, a refusal for its stamp (`unstamped`) counted in the CALLER's process, whichever
    side refused (`decision_stamp.failures`): the bridge's consumer pauses on the count."""
    @wraps(tool)
    def call(*args, **kwargs):
        out = tool(*args, **kwargs)
        if isinstance(out, dict) and out.get("unstamped"):
            decision_stamp.failed(f"{tool.__name__}: {out.get('error')}")
        return out
    call._counts_stamp_refusals = True
    return call


def _install_iris_mcp() -> dict:
    """Replace each registered function with its dual-role wrapper; return `{role: [tools]}`, what each
    listener serves (`iris_mcp.iris_mcp_server`). The reads that carry a whole corpus or file
    (`_BULK_CALLS`) get the clock their data needs: at 194 cases the shared 30 s cut `list_open_cases`
    and the bridge skipped its sweep."""
    by_role: dict = {r: [] for r in ROLES}
    for _fn, (_kind, _roles) in _IRIS_TOOLS.items():
        _reads = _kind == "read"
        _t = CORPUS_READ_TIMEOUT_S if _fn.__name__ in _BULK_CALLS else None
        _w = _remote_tool("iris", read_only=_reads, timeout=_t)(_fn)
        if "decided" in inspect.signature(_fn).parameters:
            _w = _stamp_refusal_is_counted(_w)
        if _no_room_for_an_error(_fn, _reads):
            _w = _envelope_is_not_an_answer(_w, _reads)
        globals()[_fn.__name__] = _w
        for _r in _roles:
            by_role[_r].append(_w)
    return by_role


IRIS_MCP_TOOLS = _install_iris_mcp()
