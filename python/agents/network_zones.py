"""Did this authentication come from where this principal normally works?

A domain admin logging in from the user-WiFi range is an anomaly no threat feed can tell you about
and the account's own history states plainly. `hunt_engine.net_baseline` derives that history from
the lake; this reads the operator-confirmed result and answers the question at triage time.

Confirmed baselines only. The learner emits a proposal precisely because its window may contain an
intrusion — the attacker's subnet would sit in the generated file looking exactly like a normal one.
Nothing here reads the learner's output directly: a human confirms it into the
`aletheia-network-baselines` ConfigMap first.

A principal with no confirmed baseline returns "unknown", never "outside". An empty allow-list would
make every login anomalous, which floods the queue and trains everyone to ignore the signal — the
same failure as a detection that matches nothing, in the opposite direction.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import logging
import os
import threading
import time

log = logging.getLogger("aletheia.netzones")

BASELINE_DIR = os.getenv("NETWORK_BASELINES_DIR", "/etc/aletheia-network-baselines")
RELOAD_S = int(os.getenv("NETWORK_BASELINES_RELOAD_S", "600"))

_LOCK = threading.Lock()
_DATA: dict[str, dict[str, list]] = {}
_LOADED_AT = 0.0


def _parse(path: str) -> dict[str, list]:
    out: dict[str, list] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line or ":" not in line:
                    continue
                who, nets = line.split(":", 1)
                who = who.strip().lower()
                cidrs = []
                for n in nets.split(","):
                    n = n.strip()
                    if not n:
                        continue
                    try:
                        cidrs.append(ipaddress.ip_network(n, strict=False))
                    except ValueError:
                        log.info("[netzones] %s: ignoring unparseable network %r", who, n)
                if who and cidrs:
                    out[who] = cidrs
    except FileNotFoundError:
        return {}
    except OSError as e:                                          # noqa: BLE001
        log.info("[netzones] %s unreadable (%r)", path, e)
    return out


def _parse_roles(path: str) -> list:
    """(glob, role) pairs, order preserved — first match wins. Lets `adm_* : domain_admin` cover a
    freshly created admin account that has no personal history yet."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line or ":" not in line:
                    continue
                glob, role = (x.strip() for x in line.split(":", 1))
                if glob and role:
                    out.append((glob.lower(), role.strip().lower()))
    except FileNotFoundError:
        return []
    except OSError as e:                                          # noqa: BLE001
        log.info("[netzones] %s unreadable (%r)", path, e)
    return out


def _fresh() -> dict:
    global _DATA, _LOADED_AT
    if _DATA and (time.monotonic() - _LOADED_AT) < RELOAD_S:
        return _DATA
    data = {"account": _parse(os.path.join(BASELINE_DIR, "accounts.txt")),
            "asset": _parse(os.path.join(BASELINE_DIR, "assets.txt")),
            "role_of": _parse_roles(os.path.join(BASELINE_DIR, "account_roles.txt")),
            "role_net": _parse(os.path.join(BASELINE_DIR, "roles.txt"))}
    with _LOCK:
        _DATA, _LOADED_AT = data, time.monotonic()
    return data


def _role_of(account: str, role_globs: list) -> str:
    for glob, role in role_globs:
        if fnmatch.fnmatch(account, glob):
            return role
    return ""


def assess(alert: dict) -> dict:
    """Is this alert's source address inside the principal's confirmed networks?"""
    try:
        if not isinstance(alert, dict):
            return {"status": "unknown", "reason": "no alert"}
        src = str(alert.get("src_ip") or "").strip()
        if not src:
            return {"status": "unknown", "reason": "the alert carries no src_ip"}
        try:
            ip = ipaddress.ip_address(src)
        except ValueError:
            return {"status": "unknown", "reason": f"src_ip {src!r} is not an address"}

        data = _fresh()
        findings = []
        for kind, field in (("account", "user_key"), ("asset", "hostname")):
            who = str(alert.get(field) or (alert.get("user_name") if kind == "account" else "") or "").strip().lower()
            if not who:
                continue
            nets = data.get(kind, {}).get(who)
            if not nets:
                role = _role_of(who, data.get("role_of", [])) if kind == "account" else ""
                role_nets = data.get("role_net", {}).get(role) if role else None
                if role_nets:
                    inside = any(ip in n for n in role_nets)
                    findings.append({"kind": kind, "principal": who,
                                     "status": "inside" if inside else "outside",
                                     "baseline": [str(n) for n in role_nets],
                                     "inherited_role": role})
                    continue
                findings.append({"kind": kind, "principal": who, "status": "unknown",
                                 "reason": "no confirmed baseline for this principal"})
                continue
            inside = any(ip in n for n in nets)
            findings.append({"kind": kind, "principal": who,
                             "status": "inside" if inside else "outside",
                             "baseline": [str(n) for n in nets]})
        if not findings:
            return {"status": "unknown", "reason": "the alert names no account or host", "src_ip": src}
        outside = [f for f in findings if f["status"] == "outside"]
        inside = [f for f in findings if f["status"] == "inside"]
        status = "outside" if outside else ("inside" if inside else "unknown")
        return {"status": status, "src_ip": src, "findings": findings}
    except Exception as e:                                        # noqa: BLE001
        log.info("[netzones] assess failed (%r)", e)
        return {"status": "unknown", "reason": "assessment failed"}


def summary_md(alert: dict) -> str:
    a = assess(alert)
    if a["status"] == "unknown" and "findings" not in a:
        return f"**Source network:** not assessed — _{a.get('reason', 'n/a')}_."
    parts = []
    for f in a.get("findings", []):
        label = "account" if f["kind"] == "account" else "host"
        role = f.get("inherited_role")
        via = (f" the **{role}** role baseline (this account has no personal history yet — inherited "
               f"because it matches the role)") if role else f" the normal range for {label} `{f['principal']}`"
        if f["status"] == "outside":
            parts.append(
                f"**Source network: OUTSIDE {via.strip()}.** "
                f"`{a['src_ip']}` is not in {' · '.join(f'`{n}`' for n in f['baseline'])}. "
                + ("A brand-new account first appearing from outside its role's expected networks is "
                   "the created-then-abused shape — treat as a tier violation and establish where the "
                   "account came from. " if role else
                   "This is where the account has authenticated from throughout the baseline window. ")
                + "Privileged access from an unusual network is a tier violation until proven "
                  "otherwise — establish how the credential came to be used there first.")
        elif f["status"] == "inside":
            parts.append(f"**Source network:** `{a['src_ip']}` is inside the confirmed range for "
                         f"{label} `{f['principal']}` ({' · '.join(f'`{n}`' for n in f['baseline'])}). "
                         f"Normal location — this does not make the activity benign, it removes one "
                         f"reason to suspect it.")
        else:
            parts.append(f"**Source network:** no confirmed baseline for {label} "
                         f"`{f['principal']}`, so location tells us nothing here. Run "
                         f"`make net-baseline` and confirm the result to make it tell us something.")
    return "\n\n".join(parts)


def for_kira(alert: dict) -> dict:
    a = assess(alert)
    return {"status": a["status"], "src_ip": a.get("src_ip", ""),
            "findings": a.get("findings", []), "reason": a.get("reason", "")}


def status() -> dict:
    d = _fresh()
    return {"dir": BASELINE_DIR,
            "accounts": len(d.get("account", {})), "assets": len(d.get("asset", {}))}
