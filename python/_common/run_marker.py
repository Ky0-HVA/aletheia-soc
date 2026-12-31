"""The run marker: how one injection of events is told apart in the stores, and the filters that scope a read to it.

The attack simulator stamps `sim_run_id` (and the other REPLAY_STAMPS) on every event it sends; the gateway carries
unknown keys through and every vendor branch encodes the whole event into `raw`, a column of the lake. The
simulator's measurements and the platform's read-only tools (normalisation-health) scope a read with these, so the
filter is written once.
"""
from __future__ import annotations

import os
import re

REPLAY_STAMPS = ("sim_run_id", "sim_scenario", "sim_source", "sim_time_original", "sim_time_shift_s")
PROVENANCE_KEYS = tuple(k.strip() for k in os.getenv(
    "BRIDGE_PROVENANCE_KEYS", "sim_run_id,sim_scenario").split(",") if k.strip())
_STAMPED = tuple(dict.fromkeys((*PROVENANCE_KEYS, *REPLAY_STAMPS)))
RECEIVED = {"path": ("/historical", "/ingest", "/s3-pull"), "source_type": ("http_server", "socket")}


def as_logged(record: dict) -> dict:
    """A record without what was written on it on its way in: the simulator's stamps and the listener's (`RECEIVED`),
    both at its top level. The stored record keeps them: the measurements read them there."""
    received = record.get("source_type") in RECEIVED["source_type"]
    return {k: v for k, v in record.items() if k not in _STAMPED and not (received and v in RECEIVED.get(k, ()))}


_KEYS, _QUOTE = "|".join(map(re.escape, _STAMPED)), r"\\{0,63}[\"']"


def _received_text(key: str, values: tuple) -> tuple:
    """The field with a listener's value: as JSON or a Python pair, and as `k=v`, which no part of a URL is."""
    said = "|".join(map(re.escape, values))
    return (rf"{_QUOTE}{key}{_QUOTE}\s*[:,]\s*{_QUOTE}(?:{said}){_QUOTE}",
            rf"(?<![\w.?&=;/-]){key}\s*[=:]\s*[\"'`]?(?:{said})(?![\w./?&-])[\"'`]?")


_KIND = _received_text("source_type", RECEIVED["source_type"])
_ADDRESS = [rf"{field}(?=[\s\S]{{0,20000}}?{kind})" for field, kind in zip(_received_text("path", RECEIVED["path"]), _KIND)]
ADDED_TEXT = re.compile(
    rf"(?<=[(\[]){_QUOTE}(?:{_KEYS}){_QUOTE}\s*,\s*{_QUOTE}[^\"'\\]*{_QUOTE}(?=\s*[)\]])"
    rf"|{_QUOTE}(?:{_KEYS}){_QUOTE}"
    rf"(?:\s*:\s*(?:{_QUOTE}[^\"'\\]*{_QUOTE}|\[[^\]]*\]?|[\w.-]+))?\s*,?"
    rf"|\b(?:{_KEYS})\s*[=:]\s*['\"`]?[\w.:,-]+['\"`]?"
    rf"|\bsimrun-[0-9A-Za-z-]+|(?:{_ADDRESS[0]}|{_KIND[0]})\s*,?|{_ADDRESS[1]}|{_KIND[1]}")


_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def valid_run_id(run_id: str) -> bool:
    """A run id is a token, not free text. Rejected rather than escaped: this value is concatenated
    into SQL by `ch_predicate`, and a value that is not a plain token has no business being one."""
    return bool(_RUN_ID_RE.match(str(run_id or "")))


ALL_RUNS = "simrun-"


def named_in(statement: str) -> bool:
    """Whether a statement names a stamp of the simulator's or the run marker, in any case and with a LIKE pattern's
    escapes (`'%sim\\_run\\_id%'`) read through."""
    said = str(statement or "").replace("\\", "").lower()
    return any(k.lower() in said for k in (*_STAMPED, ALL_RUNS))


_ALL_WORDS = ("all", "sim", "simulated", "simulator")

_STORE_WORDS = ("store", "estate", "everything")


def resolve_run_id(run_id: str) -> str:
    """The scope these measurements run at, from whatever the operator typed — INCLUDING nothing.

    An unset RUN now means the SIMULATOR, not the whole store, and that is the correction rather
    than a convenience. Every number these tools produce is judged against ground truth the
    simulator declares: `expectations.py` owes alerts per pillar for scenarios it injected, campaign
    cohesion compares cases to the chains it wrote, G3 counts which of its scenarios reached a case,
    TORA ACCURACY counts injected attacks closed with no investigation. A case the simulator did not
    produce has no ground truth in any of them, so including it cannot make an answer better — it
    can only put cases in a denominator that nothing can score, which is exactly what the
    "95 case(s) attribute to NO chain" line was reporting.

    So the default is the scope the numbers mean something at, and the operator types nothing. A
    single run narrows it (`RUN=<id>`); `RUN=store` widens it back to everything, for the one caller
    that genuinely wants the estate and should have to say so.
    """
    raw = str(run_id or "").strip().lower()
    if raw in _STORE_WORDS:
        return ""
    if not raw or raw in _ALL_WORDS:
        return ALL_RUNS
    return run_id


def ch_predicate(run_id: str, col: str = "raw") -> str:
    """A ClickHouse WHERE fragment (`AND …`) scoping a read to one injection. `""` when unscoped."""
    if not valid_run_id(run_id):
        return ""
    return f" AND position({col}, '{run_id}') > 0"


_RUN_TS_RE = re.compile(r"^simrun-(\d{8}T\d{6})-")


def run_started_at(run_id: str):
    """When this injection began, read out of its own id — or None when the id does not carry one.

    The marker inside `raw` cannot scope everything: a CEP alert is built from an allowlist of twelve
    fields and carries no `raw`, so a case opened by the correlation tier is invisible to a
    marker-based filter. Time is the scope that still works there, and it is only trustworthy if it
    comes from the run itself rather than from whenever the operator got round to measuring."""
    import datetime as _dt

    m = _RUN_TS_RE.match(str(run_id or ""))
    if not m:
        return None
    try:
        return _dt.datetime.strptime(m.group(1), "%Y%m%dT%H%M%S").replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None


def scope_label(run_id: str) -> str:
    """What the report must SAY about what it counted. Never returns an empty string: a measurement
    that does not name its scope is the one a reader will assume was scoped."""
    if str(run_id or "") == ALL_RUNS:
        return ("scoped to the SIMULATOR's own traffic (every injection, the `simrun-` marker) — "
                "the estate's logs are excluded. Runs from earlier sweeps are IN, so this is the "
                "simulator's whole history rather than one sweep: `RUN=<id>` for a single one")
    started = run_started_at(run_id)
    return (f"scoped to injection {run_id}"
            + (f", injected from {started:%Y-%m-%d %H:%M:%S}Z" if started else
               " (no start time in the id — time-scoped rows fall back to their own window)")
            if valid_run_id(run_id)
            else "UNSCOPED — every tenant and every earlier run in the store, so these numbers "
                 "include traffic this injection did not produce and can only climb over time")
