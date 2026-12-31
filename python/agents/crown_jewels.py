"""What this asset is to the customer's business, and what an alert on it therefore means.

The same malware on a print server and on a SWIFT Alliance host are not the same incident. The
second one is worse for a reason that has nothing to do with the malware: reaching a payment rail
means network segmentation, a jump host, application authentication and usually a segregated zone
were all already crossed. The alert is not the intrusion — it is the first thing that happened to
be visible, late. Severity has to follow the asset, and the investigation has to run *backwards*
toward the entry path rather than outward from the alert.

TWO SOURCES, NEVER CONFLATED.

  declared   The operator states it in the `aletheia-crown-jewels` ConfigMap, one file per tenant
             (`<tenant>.txt`): a declaration holds for the tenant that made it and no other.
             Authoritative: business criticality is a property of the business, and no amount of
             telemetry establishes that a host runs the general ledger.
  observed   Inferred here from what the logs actually carry. A CANDIDATE — evidence that a host
             looks like a payment gateway, offered for confirmation. It raises investigation
             priority; it never silently becomes a declared fact, and the Summary always says
             which of the two produced the answer.

WHAT THE INFERENCE CAN AND CANNOT SEE. Verified against the Iceberg schema before writing this:
`hostname`, `process_name`, `dst_ip` and `raw.aletheia.product` exist. A role is read from the
host's name, its `process_name` and its products only, never from a command line (`cmd_line`): a
command is text the actor chose, and naming `lsass.exe` in one makes no host a domain controller
. **`dst_port` and
`src_port` do not exist anywhere in the DDL or the Flink sink.** So the textbook protocol
fingerprints — Modbus 502, DNP3 20000, S7comm 102, IEC-104 2404, SWIFT Alliance 48002/48003 — are
not available, and a classifier written against them would match nothing while looking like a
correctly configured estate. Everything below keys on fields the pipeline demonstrably carries.
"""
from __future__ import annotations

import logging
import os
import re

from _common import last_good, tenants

from . import source_systems

log = logging.getLogger("aletheia.crownjewels")

DECLARATION_DIR = os.getenv("CROWN_JEWELS_DIR", "/etc/aletheia-crown-jewels")

ROLES: dict[str, dict] = {
    "swift_payment": {
        "label": "SWIFT / interbank payment rail",
        "why": "Executes or authorises interbank funds transfer. Malware or a backdoor here is a "
               "direct financial-loss and regulatory-reporting event, not an IT incident.",
        "bypassed": ["network segmentation into the payment zone", "jump host / PAM",
                     "application authentication on the messaging interface",
                     "operator dual-control on message release"],
        "criticality": 100,
        "hostname": (r"swift", r"\bsaa\b", r"\bsag\b", r"alliance", r"\bswp\b"),
        "process": (r"^saa", r"^sag", r"swiftnet", r"alliance"),
        "product": (r"swift", r"alliance"),
    },
    "core_banking": {
        "label": "Core banking / general ledger",
        "why": "System of record for accounts and balances. Integrity loss affects every downstream "
               "report and reconciliation, and is a regulated reporting event.",
        "bypassed": ["network segmentation into the core zone", "jump host / PAM",
                     "database and application authentication"],
        "criticality": 95,
        "hostname": (r"t24", r"finacle", r"flexcube", r"corebank", r"\bcbs\b", r"temenos"),
        "process": (r"t24", r"finacle", r"flexcube", r"temenos"),
        "product": (r"temenos", r"finacle", r"flexcube", r"core.?bank"),
    },
    "card_switch": {
        "label": "Card / ATM / POS switch",
        "why": "Authorises card transactions. Compromise enables direct cash-out and falls under "
               "PCI-DSS incident obligations.",
        "bypassed": ["segmentation into the cardholder data environment", "jump host / PAM",
                     "HSM access control"],
        "criticality": 95,
        "hostname": (r"base24", r"postilion", r"\batm\b", r"\bpos\b", r"cardsw", r"\bhsm\b"),
        "process": (r"base24", r"postilion"),
        "product": (r"base24", r"postilion", r"card.?switch"),
    },
    "ot_scada": {
        "label": "OT / ICS / SCADA",
        "why": "Controls physical process. Compromise carries safety and availability consequences "
               "that no IT rollback undoes, and the environment usually cannot be patched on an IT "
               "schedule.",
        "bypassed": ["IT/OT boundary (firewall or data diode)", "DMZ historian relay",
                     "engineering-workstation access control"],
        "criticality": 100,
        "hostname": (r"scada", r"\bhmi\b", r"\bplc\b", r"\brtu\b", r"historian", r"\bews\b",
                     r"wonderware", r"ifix"),
        "process": (r"wonderware", r"ifix", r"pi.?server", r"citect", r"factorytalk"),
        "product": (r"scada", r"wonderware", r"ifix", r"citect", r"factorytalk", r"osisoft"),
    },
    "domain_controller": {
        "label": "Domain controller / directory",
        "why": "Authenticates the estate. Compromise is equivalent to compromising every account "
               "and host that trusts it, so containment scope is the whole domain.",
        "bypassed": ["tier-0 administrative isolation", "privileged access workstation"],
        "criticality": 90,
        "hostname": (r"^dc\d", r"\baddc\b", r"\bdc-", r"domaincontroller"),
        "process": (r"ntds", r"lsass\.exe"),
        "product": (r"active.?directory",),
    },
    "pki": {
        "label": "PKI / certificate authority",
        "why": "Issues the trust the estate relies on. A compromised CA lets an attacker mint "
               "identities that every other control will accept as legitimate.",
        "bypassed": ["offline-root separation", "tier-0 isolation"],
        "criticality": 90,
        "hostname": (r"\bca\d", r"\bpki\b", r"certsrv", r"\brootca\b", r"\bsubca\b"),
        "process": (r"certsrv",),
        "product": (r"certificate.?authority",),
    },
    "database": {
        "label": "Database of record",
        "why": "Holds the data the business runs on. Relevant to breach-notification scope even "
               "without service disruption.",
        "bypassed": ["application tier", "database authentication and network ACLs"],
        "criticality": 75,
        "hostname": (r"\bdb\d", r"\boracle\b", r"\bmssql\b", r"\bpg\b", r"database"),
        "process": (r"oracle", r"sqlservr", r"mysqld", r"postgres"),
        "product": (r"oracle", r"sql.?server", r"postgres", r"mysql"),
    },
    "backup": {
        "label": "Backup / recovery infrastructure",
        "why": "The recovery path itself. Ransomware operators target it first precisely so that "
               "recovery is not an option; compromise here changes the response strategy.",
        "bypassed": ["backup network isolation", "immutability / air-gap controls"],
        "criticality": 85,
        "hostname": (r"veeam", r"networker", r"commvault", r"\bbackup\b", r"\bbkp\b"),
        "process": (r"veeam", r"networker", r"commvault"),
        "product": (r"veeam", r"networker", r"commvault"),
    },
    "hypervisor": {
        "label": "Hypervisor / virtualisation control plane",
        "why": "Hosts many workloads at once. Compromise grants access below every guest OS "
               "control, so per-VM defences do not apply.",
        "bypassed": ["management network isolation", "vCenter/ESXi authentication"],
        "criticality": 85,
        "hostname": (r"esxi", r"vcenter", r"\bvmm\b", r"hyperv"),
        "process": (r"vpxd", r"hostd"),
        "product": (r"vmware", r"vsphere", r"hyper.?v"),
    },
    "jump_host": {
        "label": "Jump host / privileged access",
        "why": "The intended doorway into restricted zones. Compromise converts one foothold into "
               "reach across every zone the host is allowed to enter.",
        "bypassed": ["MFA on privileged access", "session recording / PAM policy"],
        "criticality": 85,
        "hostname": (r"\bjump\b", r"bastion", r"\bpam\b", r"\bjmp\b", r"terminal.?server"),
        "process": (r"cyberark", r"beyondtrust"),
        "product": (r"cyberark", r"beyondtrust", r"thycotic"),
    },
}

_CRIT_BANDS = ((90, "CROWN JEWEL"), (75, "BUSINESS CRITICAL"), (50, "IMPORTANT"), (0, "STANDARD"))
_ANNOUNCED: set[str] = set()


def _band(score: int) -> str:
    for floor, name in _CRIT_BANDS:
        if score >= floor:
            return name
    return "STANDARD"


def _compiled(role: dict, key: str):
    return [re.compile(p, re.I) for p in role.get(key, ())]


_OLD_FILE = "assets"


def tenant_of(name: str) -> str:
    """The tenant a declaration file is for, by its name `<tenant>.txt`, or "" when it names none."""
    stem, dot, ext = str(name or "").rpartition(".")
    return stem if dot and ext == "txt" and tenants.valid(stem) and stem != _OLD_FILE else ""


def parse(text: str) -> tuple:
    """({asset_id_lower: {role, criticality, note}}, everything wrong) of one tenant's file: one
    `<asset_id> : <role> [: note]` per line. One unsound line refuses the file."""
    out, bad = {}, []
    for i, raw in enumerate(str(text).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        bits = [b.strip() for b in line.split(":", 2)]
        if len(bits) < 2 or not bits[0] or any(c.isspace() for c in bits[0]):
            bad.append(f"line {i} `{line}` is not `<asset_id> : <role> [: note]`")
        elif bits[1] not in ROLES:
            bad.append(f"line {i}: `{bits[1]}` is not a role ({', '.join(ROLES)})")
        elif out.get(bits[0].lower(), {}).get("role") not in (None, bits[1]):
            bad.append(f"line {i}: `{bits[0]}` is declared `{out[bits[0].lower()]['role']}` and `{bits[1]}`")
        else:
            out[bits[0].lower()] = {"role": bits[1], "criticality": ROLES[bits[1]]["criticality"],
                                    "note": bits[2] if len(bits) > 2 else ""}
    return out, bad


def name_problem(name: str) -> str:
    """"" when `name` is a file the reader reads (`<tenant>.txt`), why not otherwise."""
    if tenant_of(name):
        return ""
    if str(name) == f"{_OLD_FILE}.txt":
        return (f"`{name}` names no tenant: it was the file every tenant shared, and a declaration is now one "
                f"tenant's `<tenant>.txt`")
    return f"`{name}` names no tenant: a file is `<tenant>.txt`"


def problems(name: str, text: str) -> list:
    """Everything wrong with one key of the `aletheia-crown-jewels` ConfigMap, [] when sound."""
    return [name_problem(name)] if name_problem(name) else parse(text)[1]


_FILES = last_good.Reader("crown-jewels", lambda: DECLARATION_DIR, name_problem, lambda _path, text: parse(text))


def _declared(tenant: str) -> dict:
    """{asset_id_lower: {role, criticality, note}} the TENANT declared, {} for no tenant: an asset name is one
    tenant's, and another tenant's `srv01` is another machine. A refused file is served as `last_good` says."""
    name = f"{tenant or ''}.txt"
    return (_FILES.read(name).value or {}) if tenant_of(name) else {}


def infer(asset_id: str = "", processes=(), products=()) -> list[dict]:
    """Roles this asset LOOKS like, from telemetry. Evidence, not a verdict — every hit reports
    the field and the literal token that matched so a reviewer can dismiss it."""
    hits = []
    host = str(asset_id or "").lower()
    procs = [str(p or "").lower() for p in (processes or [])]
    prods = [str(p or "").lower() for p in (products or [])]
    for name, role in ROLES.items():
        why = []
        for rx in _compiled(role, "hostname"):
            m = rx.search(host)
            if m:
                why.append(f"hostname matches `{m.group(0)}`")
                break
        for rx in _compiled(role, "process"):
            for p in procs:
                m = rx.search(p)
                if m:
                    why.append(f"process `{p}`")
                    break
            if why and why[-1].startswith("process"):
                break
        for rx in _compiled(role, "product"):
            for p in prods:
                if rx.search(p):
                    why.append(f"product `{p}`")
                    break
            if why and why[-1].startswith("product"):
                break
        if why:
            hits.append({"role": name, "label": role["label"], "criticality": role["criticality"],
                         "evidence": why, "source": "observed",
                         "confirmed_by_product": any(e.startswith("product") for e in why)})
    hits.sort(key=lambda h: -h["criticality"])
    return hits


def assess(alert: dict, assets: list | None = None) -> dict:
    """Criticality of the asset this alert names, declared first, inferred second."""
    try:
        if not isinstance(alert, dict):
            return {"known": False, "band": "STANDARD", "criticality": 0, "roles": [],
                    "source": "no alert", "asset": ""}
        asset = str(source_systems.affected_asset(alert).get("host")
                    or alert.get("entity_value") or "").strip()
        if not asset:
            return {"known": False, "band": "STANDARD", "criticality": 0, "roles": [],
                    "source": "the alert names no host", "asset": ""}

        dec = _declared(alert.get("tenant_id")).get(asset.lower())
        if dec:
            role = ROLES[dec["role"]]
            return {"known": True, "asset": asset, "criticality": dec["criticality"],
                    "band": _band(dec["criticality"]), "source": "declared by the operator",
                    "roles": [{"role": dec["role"], "label": role["label"],
                               "why": role["why"], "bypassed": role["bypassed"],
                               "evidence": [dec["note"]] if dec["note"] else [], "source": "declared"}]}

        procs, prods = [], []
        for a in (assets or []):
            if isinstance(a, dict) and str(a.get("asset_id", "")).lower() == asset.lower():
                prods = list(a.get("products") or [])
        if alert.get("process_name"):
            procs.append(str(alert["process_name"]))
        found = infer(asset, procs, prods)
        if found:
            top = found[0]
            role = ROLES[top["role"]]
            if asset.lower() not in _ANNOUNCED:
                _ANNOUNCED.add(asset.lower())
                log.warning("[crown] CANDIDATE %s looks like %s (%s) — undeclared. Confirm in the "
                            "aletheia-crown-jewels ConfigMap to make it authoritative.",
                            asset, role["label"], "; ".join(top["evidence"]))
            by_product = bool(top.get("confirmed_by_product"))
            return {"known": True, "asset": asset, "criticality": top["criticality"],
                    "band": _band(top["criticality"]),
                    "source": ("inferred from a product in the host's own logs — NOT operator-confirmed"
                               if by_product else
                               "inferred from telemetry — NOT confirmed by the operator"),
                    "confirmed_by_product": by_product,
                    "roles": [dict(h, why=ROLES[h["role"]]["why"],
                                   bypassed=ROLES[h["role"]]["bypassed"]) for h in found]}
        return {"known": False, "asset": asset, "criticality": 0, "band": "STANDARD",
                "source": "not declared, and telemetry shows no role signature", "roles": []}
    except Exception as e:                                        # noqa: BLE001
        log.info("[crown] assess failed (%r)", e)
        return {"known": False, "band": "STANDARD", "criticality": 0, "roles": [],
                "source": "assessment failed", "asset": ""}


def summary_md(alert: dict, assets: list | None = None) -> str:
    a = assess(alert, assets)
    if not a["known"]:
        return (f"**Business criticality:** not established — _{a['source']}_.\n\n"
                "Severity here reflects the detection only. If this host runs a payment, OT or "
                "directory function, declare it in the `aletheia-crown-jewels` ConfigMap so the "
                "next alert on it is prioritised on what it is, not only on what fired.")
    parts = [f"**Business criticality:** **{a['band']}** ({a['criticality']}/100) on "
             f"`{a['asset']}` — _{a['source']}_."]
    for r in a["roles"][:3]:
        parts.append(f"**{r['label']}** — {r['why']}")
        if r.get("evidence"):
            parts.append("_Basis: " + "; ".join(str(e) for e in r["evidence"] if e) + "._")
        parts.append("**To reach this asset, these layers were already crossed:** "
                     + " · ".join(r["bypassed"]))
    if a["criticality"] >= 75:
        parts.append("**Investigate backwards.** An alert on an asset this deep is unlikely to be "
                     "the first event — it is the first *visible* one. Establish the entry path and "
                     "the dwell time before assessing this alert in isolation. Silence from the "
                     "layers listed above is a detection gap to report, not evidence they held.")
    return "\n\n".join(parts)


def for_kira(alert: dict, assets: list | None = None) -> dict:
    a = assess(alert, assets)
    return {"asset": a["asset"], "criticality": a["criticality"], "band": a["band"],
            "established_from": a["source"],
            "roles": [{"role": r["role"], "label": r["label"], "why": r["why"],
                       "layers_already_bypassed": r["bypassed"]} for r in a["roles"][:3]],
            "investigate_entry_path_first": a["criticality"] >= 75}


def severity_floor(alert: dict, assets: list | None = None) -> int:
    """OCSF severity_id this alert should not fall below, given what it landed on. 0 = no floor.

    A DECLARED asset raises to Critical/High. For SOC-as-a-Service, where a tenant rarely declares,
    a role confirmed by a PRODUCT in the host's own logs (Temenos, SAP, vCenter — hard to spoof,
    unlike a hostname) raises to High: enough to matter, one notch below a human declaration. A role
    inferred from a hostname pattern alone stays context-only — a machine named `test-swift-poc`
    must not page anyone."""
    a = assess(alert, assets)
    src = a.get("source", "")
    if "declared" in src:
        return 5 if a["criticality"] >= 90 else 4 if a["criticality"] >= 75 else 0
    if a.get("confirmed_by_product"):
        return 4 if a["criticality"] >= 90 else 3 if a["criticality"] >= 75 else 0
    return 0
