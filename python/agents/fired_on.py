"""What an alert fired on: the action its rule matched, never who did it or where (the dedup key says those).

A rule's name does not say why it fired: "Shadow Copies Destroyed" is a backup agent's rotation and a ransomware's wipe
alike. The bridge calls an alert a repeat only when its case holds every action it names (`cep_iris_bridge/seen_actions`),
and the agents read the same words (`case_origin`), so what was compared is what is shown. Pure: no I/O."""
from __future__ import annotations

import json
import re

from _common import event_outcome
from _common.event_outcome import triggering_events
from agents import entity_table

DRIFTS = re.compile(r"""
    (?:(?<=/pods/)|(?<=/tmp/)|(?<=[\\/]temp[\\/]))\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}  # of a pod or a temporary
                                                             # file; elsewhere a UUID is a role, a class or an object
  | (?<=__psscriptpolicytest_)[a-z0-9]{8}\.[a-z0-9]{3}       # the probe file PowerShell writes at each start
  | (?<=[/-])[0-9a-f]{64}(?![0-9a-f])                        # a container's id in a path
  | (?<!\d)(?<!//)(?:1[5-9]\d{8}(?:\d{3}){0,3}              # an epoch, seconds to nanoseconds; no address after `//`
      | 20\d\d-?(?:0[1-9]|1[0-2])-?(?:[0-2]\d|3[01])        # a date, with its time when it has one
        (?:[t _-]?\d\d:?\d\d(?::?\d\d(?:\.\d+)?)?(?:z|[+-]\d\d:?\d\d)?)?)(?!\d)""", re.X)

_WHICH = re.compile(r"0x[0-9a-f]+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|\d+", re.I)
_OBJECT = re.compile(r"(?<=[/=])(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})(?=[/&?]|$)", re.I)
_CHANCE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|\S+\.tmp$|\d+")
_STARTER = re.compile(r"^\S{1,255}(?= started )")
SENSORS = ("falco", "tetragon")

_TOUCHED = (("file_path", "file"), ("file_hash", "hash"), ("reg_key", "registry key"), ("reg_value", "value"),
            ("target_user", "account"), ("target_process", "process"), ("image_loaded", "module"), ("wmi_target", "WMI target"))
_SIGN_IN = "3002"
FLOOD = (("rules", "rule", None), ("commands", "", None), ("files", "file", None), ("urls", "URL", _OBJECT),
         ("touched", "", None), ("names", "name", None), ("sentences", "", _WHICH))


def record(event: dict) -> dict:
    """An event with the columns of its stored record: a sequence and a score name an event by its id and `raw`, and
    only a few of its columns beside."""
    try:
        raw = json.loads(event["raw"]) if isinstance(event.get("raw"), str) else event.get("raw")
    except ValueError:
        raw = None
    return {**(raw if isinstance(raw, dict) else {}), **event}


def _t(value) -> str:
    return "" if value is None or isinstance(value, (dict, list)) else str(value).strip()


def said(ran: str, parent: str) -> str:
    """A command as an alert names it, in the words of Flink's `MatchExtractors.said`. What started it is part of what
    happened: `cmd.exe /c whoami` under a web server is no repeat of a monitoring agent's. Many Linux logs give no parent,
    and the command stands alone then."""
    return f"{parent} started {ran}" if ran and parent else ran


def _program(name: str) -> str:
    return _CHANCE.sub("0", name.lower())


def _worded(command: str) -> str:
    """What is compared of a command that comes with its parent in it (`said`)."""
    return _STARTER.sub(lambda m: _program(m[0]), command.lower())


def _domain(name: str) -> str:
    """The domain a queried name is under: a tunnel spells a new name per query. Three labels where the second is a
    registry's (`com.sa`)."""
    labels = name.rstrip(".").split(".")
    return ".".join(labels[-3 if len(labels[-1]) == 2 and len(labels[-2:][0]) <= 3 else -2:])


def _touched(e: dict, ioc: str, sensor: bool) -> list:
    """Each thing the event names beside its command, as (what is compared, what is read). Where it went is one for a
    runtime `sensor`, and for an event with no command whose record says it got through, by its machine and not its port:
    a scan or a spray that did not, or does not say, gives a new one per try, and a command says itself what it did."""
    through = not _t(e.get("cmd_line")) and event_outcome.said(e) in event_outcome.ACCEPTED
    out = [(f"{word} {_t(e.get(k))}",) * 2 for k, word in _TOUCHED if _t(e.get(k))
           and (k != "target_user" or through or _t(e.get("class_uid")) != _SIGN_IN)]
    if url := _t(e.get("url_path")) + (f"?{_t(e.get('url_query'))}" if _t(e.get("url_query")) else ""):
        out.append((_OBJECT.sub("0", f"URL {url}"), f"URL {url}"))
    if ioc:
        out.append((f"indicator {ioc}",) * 2)
    if name := _t(e.get("dns_query")):
        out.append((f"domain {_domain(name)}", f"name {name}"))
    if sensor and _t(e.get("dst_ip")):
        out.append((f"to {_t(e.get('dst_ip'))}:{_t(e.get('dst_port'))}",) * 2)
    elif through and (where := _t(e.get("dst_hostname")) or _t(e.get("dst_ip"))):
        out.append((f"to {where}",) * 2)
    return out


def _of_event(e: dict, ioc: str, own: bool, sensor: bool) -> tuple:
    """(what is compared, what is read) of the action one event names; ("", "") when it names none. A command says what
    was done by itself. Without one its source's own rule and sentence do: a firewall's rule id is its policy, and the
    attack is in the sentence. An alert that is its `own` event has the detection's rule there, which says nothing done."""
    touched = _touched(e, ioc, sensor)
    ran, by = _t(e.get("cmd_line")), _t(e.get("process_name"))
    rule, text = ("", "") if own or ioc else (_t(e.get("rule_id")), _t(e.get("rule_description")))
    if ran:
        parent = _t(e.get("parent_process_name"))
        first = (said(ran, _program(parent)), said(ran, parent))
    else:
        first = (" ".join(x for x in (rule, "" if sensor else _WHICH.sub("0", text), by) if x),
                 " · ".join(x for x in (text or rule, by) if x))
    return tuple(sep.join(x for x in side if x) for sep, side in zip((" | ", " · "), zip(first, *touched)))


def _of_steps(alert: dict, events: list) -> dict:
    """A repeated step names its first and last event of many: which two is chance, so its rule is what fired, and every
    command it lists."""
    steps, out = alert.get("steps") if isinstance(alert.get("steps"), dict) else {}, {}
    al = alert.get("aletheia") if isinstance(alert.get("aletheia"), dict) else {}
    sensor = al.get("vendor") in SENSORS and bool(entity_table.workloads(alert))
    for e in events:
        step, event = steps.get(e.get("step")) or {}, record(e)
        if int(step.get("count") or 1) > 1:
            out.setdefault(f"{_t(alert.get('rule_id'))} | {_t(step.get('rule_id'))}",
                           f"{step['count']} events of `{_t(step.get('rule_id')) or _t(e.get('step'))}`")
            out.update((_worded(c), c) for c in map(_t, step.get("commands") or []))
            continue
        key, said = _of_event(event, _t(al.get("ioc")), own=e is alert, sensor=sensor)
        out.setdefault(key, said)
    return out


def flood(alert: dict) -> dict:
    """The `repeat` of a flood's summary, {} for any other alert: its body is the flood's first event alone, and what it
    speaks for is in its lists."""
    got = alert.get("repeat") if isinstance(alert, dict) else None
    return got if isinstance(got, dict) and got.get("flood") else {}


def unnamed(alert: dict) -> bool:
    """Whether the alert speaks for an action it had no room to name: a flood's summary, or a repeated step."""
    steps = alert.get("steps") if isinstance(alert, dict) and isinstance(alert.get("steps"), dict) else {}
    return any((flood(alert).get("not_listed") or {}).get(key) for key, _word, _which in FLOOD) or any(
        isinstance(s, dict) and s.get("commands_not_listed") for s in steps.values())


def other_command(alert: dict, opened: dict) -> bool:
    """Whether the events `alert` names ran a command line, and none of them one the events of `opened` ran: whole lines,
    compared as `actions` compares them, what started them aside. False when either names no command, or `opened` had no
    room to name one it speaks for: which commands ran is UNKNOWN then, never "another"."""
    def ran(values) -> set:
        return {DRIFTS.sub("0", c.lower()) for c in map(_t, values) if c}
    mine, theirs = (ran(record(e).get("cmd_line") for e in triggering_events(a)) for a in (alert, opened))
    theirs |= ran(flood(opened).get("commands") or [])
    return bool(mine and theirs) and not unnamed(opened) and not any(
        t == c or t.endswith(f" started {c}") for c in mine for t in theirs)


def _listed(repeat: dict) -> dict:
    out = {}
    for key, word, which in FLOOD:
        for v in filter(None, map(_t, repeat.get(key) or [])):
            read = f"{word} {v}".strip()
            out.setdefault(f"domain {_domain(v)}" if key == "names" else _worded(read) if key == "commands" else
                           which.sub("0", read) if which else read, read)
    return out


def actions(alert: dict) -> dict:
    """Each action the alert names: `{what is compared, its random parts masked: the words a person reads, whole}`.
    Empty when it names none: what it fired on is UNKNOWN then, never "the same"."""
    a = alert if isinstance(alert, dict) else {}
    if isinstance(a.get("fired_on"), list):
        got = {_worded(_t(x)): _t(x) for x in a["fired_on"]}
    elif isinstance(a.get("contributors"), dict):
        got = {k: k for k in a["contributors"] if not str(k).startswith("severity_id")}
        got.update(_of_event(e, "", own=True, sensor=False) for e in map(record, triggering_events(a)))
    else:
        got = _of_steps(a, triggering_events(a))
    got = {**got, **_listed(flood(a))}
    return {DRIFTS.sub("0", k.lower()): read for k, read in got.items() if k.strip(" |")}
