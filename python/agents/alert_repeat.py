"""What one vendor or IOC alert says of the events it speaks for (`repeat`, set by Flink's `AlertGate`): how many of one
unchanged detection since the last alert of it, or a flood's summary with the machines, accounts, addresses, commands,
files, URLs and other objects named since the last summary."""
from __future__ import annotations

_LISTS = (("rules", "detections"), ("hosts", "machines"), ("users", "accounts"), ("src_ips", "sources"),
          ("dst_ips", "destinations"), ("commands", "commands"), ("files", "files"), ("urls", "URLs"),
          ("touched", "what they touched"), ("names", "names looked up"), ("sentences", "what their source said"))
SHOWN = 500


def _of(alert) -> dict:
    got = alert.get("repeat") if isinstance(alert, dict) else None
    return got if isinstance(got, dict) else {}


def events(alert) -> str:
    """The events one alert row stands for: `1`, or how many since the alert before it, of how many since the first."""
    r = _of(alert)
    return f"{r.get('new')} more, {r.get('count')} from {r.get('first')} to {r.get('last')}" if r else "1"


def floods(case: dict, folded: list, code) -> str:
    """One paragraph per flood among the case's own alert and the ones folded into it: each summary lists what was named
    since the one before it, so theirs are added up. "" when there is none. `code` writes one value as inline code: these
    names are the attacker's to choose."""
    windows: dict = {}
    for a in [case, *folded]:
        if _of(a).get("flood"):
            windows.setdefault(str((a.get("dedup_window") or {}).get("id")), []).append(a)
    return "".join(_flood(of_one, code, opened=of_one[0] is case) for of_one in windows.values())


def _flood(alerts: list, code, opened: bool) -> str:
    """The flood these summaries tell of. A list shows `SHOWN` whole values and says how many more there are."""
    all_of = [_of(a) for a in alerts]
    said = []
    for key, name in _LISTS:
        got = list(dict.fromkeys(str(v) for r in all_of for v in r.get(key) or []))
        unnamed = sum(int((r.get("not_listed") or {}).get(key) or 0) for r in all_of)
        more = [f"{len(got) - SHOWN} more"] * (len(got) > SHOWN) + [f"{unnamed} event(s) naming others"] * bool(unnamed)
        if got:
            said.append(f"{name} ({len(got)}): {', '.join(map(code, got[:SHOWN]))}" + (f" and {', '.join(more)}" if more else ""))
    return (f"> ⚠️ **A flood**: {max(int(r.get('count') or 0) for r in all_of)} events from "
            f"{min(str(r.get('first')) for r in all_of)} to {max(str(r.get('last')) for r in all_of)}, past the detections "
            f"one rule sends by themselves in an hour. "
            + ("This case was opened on the first of them. " if opened else "Their summary folded into this case. ")
            + "Whether the others are the same as what this case looked at is UNKNOWN until they are read: a conclusion "
              "here is not theirs. " + " · ".join(said)
            + ". Every one is in `soc.events_recent` by this tenant and that time of arrival for seven days, and in the "
              "lake after that.\n\n")
