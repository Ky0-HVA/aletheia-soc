"""What a runtime sensor's verdict (Falco) is about: its own rule, and the workload it fired in.

Its `hostname` is the node, which runs every workload, and `VENDOR_ALERT` is every rule it has. Deduped on those two, a
container escape was a repeat of another pod's readiness check, and one deployment's fifty pods on ten nodes were ten
cases. The rule alone does not say why it fired: "a process was spawned" is a start-up check and a reverse shell alike, so
an alert on something its case has not seen is a member the agents read, and no repeat (`seen_actions`)."""
from __future__ import annotations

import re

from agents import entity_table, fired_on, incident_keys

_DRAWN = "[bcdfghjklmnpqrstvwxz2456789]"
_POD_TAIL = re.compile(rf"(?:-(?:{_DRAWN}{{6,10}}|\d{{7,10}}))?-{_DRAWN}{{5}}$|-\d+$|(?<=/.{{58}}){_DRAWN}{{5}}$")


def of(alert: dict) -> tuple:
    """(the sensor's own rule, `<namespace>/<workload>@<cluster>`), "" for each its record does not name; ("", "") for
    any other alert. Pods of one workload are one; a pod named without its namespace is held to its node, as before.

    The cluster is the intake source the record came through (`source_id`, sealed at the door), because every cluster has
    a `default/web`. A record that came through none is held to its node: two nodes may be two clusters."""
    al = alert.get("aletheia") if isinstance(alert.get("aletheia"), dict) else {}
    raw = alert.get("_raw") if isinstance(alert.get("_raw"), dict) else {}
    if alert.get("alert_type") != "VENDOR_ALERT" or al.get("vendor") not in fired_on.SENSORS:
        return "", ""
    pod = next(iter(entity_table.workloads(alert)), "")
    where = str(raw.get("source_id") or alert.get("hostname") or "").strip().lower()
    return str(raw.get("rule_id") or "").strip(), f"{_POD_TAIL.sub('', pod)}@{where}" if pod and where else ""


def entity(alert: dict) -> str:
    """The entity such a verdict is deduped on, `workload=<namespace>/<workload>@<cluster>`; "" for any other alert.

    A fold through its producer's window does not take the window's bucket for that case: a check that repeats all day
    held every bucket of its workload, and an attacker's other command in it folded into the check's case."""
    box = of(alert)[1]
    return f"workload={box}" if box else ""


def actors(alert: dict, named) -> set:
    """`named` less the account a container runs as: it is its image's, not a person."""
    return {x for x in named if not (entity(alert) and x.startswith(incident_keys.PERSON_KINDS))}
