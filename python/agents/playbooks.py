"""Declarative per-alert-type playbook loader.

A playbook says, per alert CATEGORY (endpoint · identity · network · public_service ·
cloud · container · email · ai_agent · generic), which VERA investigation phases run, which analyst
response tasks to pre-create, which investigation checklist to post, and what
focus/TORA-hints to seed. Which category an alert gets is declared by its detection, by the
control whose verdict it is, or by its producer (`resolve_playbook`), never inferred.

The playbooks, the attack playbooks, the check catalogue and the detection-to-playbook map are one
content bundle (`agents.content`): this module reads them from the bundle in force, never from a file.
A function that reads the bundle more than once is `content.pinned`: it reads one bundle from start to end.
Adding or adjusting a playbook is a content change; the bundle is built and checked by
scripts/content-bundle.py.
"""
from __future__ import annotations

import logging
import re
from typing import NamedTuple

from agents import content, source_systems

log = logging.getLogger("aletheia.playbooks")


def detection_playbook() -> dict:
    """{detection: playbook} of the bundle in force."""
    return content.current().detection_playbook


def detection_playbook_by_entity_kind() -> dict:
    """{detection: {entity_kind: playbook}} of the bundle in force."""
    return content.current().detection_playbook_by_entity_kind


PRODUCER_PLAYBOOK = {
    'TI_IOC_MATCH': 'network',
    'CAMPAIGN': 'generic',
}

SOURCE_DECLARED = frozenset({'VENDOR_ALERT'})

_DETECTION_KEYS = ("alert_type", "rule_id", "rule_name", "detector_name")

PARKED_PLAYBOOKS = {
    'email': "no mail-flow source is ingested (source_systems.py), so its phishing-delivery phases have "
             "nothing to read; mailbox takeover from the M365 audit is declared `identity`",
}


class PlaybookResolution(NamedTuple):
    playbook: str
    declared_by: str
    undeclared: str


def code_declared_playbooks() -> dict:
    """{playbook: who declares it} of every playbook code sends alerts to, so a bundle must hold each."""
    out = {"generic": "what an undeclared alert is planned on"}
    out.update({pb: f"producer {p}" for p, pb in PRODUCER_PLAYBOOK.items()})
    for vendor, spec in source_systems._SYSTEMS.items():
        for pb in [spec.get("playbook"), spec.get("in_container"), *(spec.get("by_class") or {}).values()]:
            if isinstance(pb, str) and pb:
                out.setdefault(pb, f"control {vendor}")
    return out


def attack_playbooks() -> dict:
    """The attack layer of the bundle in force: {name: playbook}."""
    return content.current().layer("attack")


@content.pinned
def playbook_named(name: str) -> dict:
    """A base or attack playbook by name, {} when neither layer holds it — what a branch opens."""
    return _all().get(name) or attack_playbooks().get(name) or {}


def _all() -> dict:
    """The base layer of the bundle in force: {category: playbook}."""
    return content.current().layer("base")


_UNDECLARED = "planned on generic — "


@content.pinned
def resolve_playbook(alert: dict) -> PlaybookResolution:
    """The playbook the alert's detection, the control whose verdict it is, or its producer DECLARES.

    Nothing is inferred from the alert's text, tactics or techniques. An alert nothing declares still
    gets `generic`, so the case has a plan, and `undeclared` says why that plan was not chosen for it:
    a fallback that looks like a choice would put the wrong questions in front of the planner with no
    sign that anyone decided them. It says what follows first, so a bound on its length cuts the
    detail, never the consequence.
    """
    if not isinstance(alert, dict):
        alert = {}
    det = _declared_detection(alert)
    if det:
        kind = str(alert.get("entity_kind") or "").strip().lower()
        by_kind = detection_playbook_by_entity_kind().get(det) or {}
        if kind in by_kind:
            return PlaybookResolution(by_kind[kind], f"detection {det} (entity_kind {kind})", "")
        return PlaybookResolution(detection_playbook()[det], f"detection {det}", "")
    producer = str(alert.get("alert_type") or "").strip()
    if producer in SOURCE_DECLARED:
        pb, basis = source_systems.declared_playbook(alert)
        if pb:
            return PlaybookResolution(pb, basis, "")
        return PlaybookResolution("generic", "", f"{_UNDECLARED}`{producer}`: {basis}")
    if producer in PRODUCER_PLAYBOOK:
        return PlaybookResolution(PRODUCER_PLAYBOOK[producer], f"producer {producer}", "")
    return PlaybookResolution("generic", "", _UNDECLARED + _nothing_declares(alert, producer))


def _declared_detection(alert: dict) -> str:
    """The first detection name on the alert that the bundle's map declares, or ""."""
    declared = detection_playbook()
    for key in _DETECTION_KEYS:
        det = str(alert.get(key) or "").strip()
        if det in declared:
            return det
    return ""


def _nothing_declares(alert: dict, producer: str) -> str:
    """Which name the registry would have to declare, or why no name can be given.

    A native detector's finding carries its rule and detector only by opaque ids, and the registry
    keys on the detector's NAME: a name that was read is the one to declare, and a name that could
    not be read is a permission or transport fault to fix first, not a declaration to add."""
    name = str(alert.get("detector_name") or "").strip()
    if name:
        return f"detector `{name}` ({producer}) is declared in no registry entry"
    unread = str(alert.get("detector_unreadable") or "").strip()
    if unread:
        al = alert.get("aletheia") if isinstance(alert.get("aletheia"), dict) else {}
        return f"detector `{al.get('detector_id') or '?'}` unreadable: {unread}"
    rule = str(alert.get("rule_id") or "").strip()
    ident = producer or rule or "no alert_type or rule_id"
    of = f" (rule `{rule}`)" if producer and rule and producer.lower() not in rule.lower() else ""
    return f"no detection or producer declares `{ident}`{of}"


def alert_category(alert: dict) -> str:
    """The declared playbook's name — `resolve_playbook(alert).playbook`."""
    return resolve_playbook(alert).playbook


_TACTIC_LABEL = {
    "reconnaissance": "Reconnaissance", "resource development": "Resource Development",
    "initial access": "Initial Access", "execution": "Code Execution",
    "persistence": "Persistence", "privilege escalation": "Privilege Escalation",
    "defense evasion": "Defense Evasion", "credential access": "Credential Access",
    "discovery": "Discovery / Reconnaissance", "lateral movement": "Lateral Movement",
    "collection": "Collection", "command and control": "C2 / Command & Control",
    "exfiltration": "Data Exfiltration", "impact": "Impact / Destruction",
}
_TA_CODE = {
    "ta0043": "reconnaissance", "ta0042": "resource development", "ta0001": "initial access",
    "ta0002": "execution", "ta0004": "privilege escalation", "ta0003": "persistence",
    "ta0005": "defense evasion", "ta0011": "command and control", "ta0006": "credential access",
    "ta0007": "discovery", "ta0008": "lateral movement", "ta0009": "collection",
    "ta0010": "exfiltration", "ta0040": "impact",
}
_TACTIC_RANK = {t: i for i, t in enumerate([
    "reconnaissance", "resource development", "initial access", "execution", "persistence",
    "privilege escalation", "defense evasion", "credential access", "discovery",
    "lateral movement", "collection", "command and control", "exfiltration", "impact"])}
_CONTRIB_LABEL = {
    "ioc_match": "C2 / Malicious IP Contact", "cloudtrail_root": "Cloud Root Account Abuse",
    "k8s_privesc": "Privilege Escalation (K8s)", "auth_chain_60s": "Brute-Force Authentication",
    "auth_fail": "Failed Authentication", "process_event": "Suspicious Process Execution",
    "sigma_low": "Sigma Rule Match", "sigma_medium": "Sigma Rule Match",
    "sigma_high": "Sigma Rule Match", "sigma_critical": "Sigma Rule Match",
}
_BEHAVIOR_HINTS = [
    ("Ransomware Activity",             ("ransomware", "vssadmin", "shadow copy", "shadowcopy", "lockbit", "wannacry", "bcdedit", "delete shadow")),
    ("Phishing",                        ("phish", "spearphish", "malicious attachment", " bec ")),
    ("Web Attack",                      ("sqli", "sql injection", "xss", "web attack", "webshell", "web shell", "lfi", "rfi", "waf", "directory traversal", "path traversal")),
    ("C2 Beaconing",                    ("beacon", "cnc", "command and control", "command-and-control", "dns tunnel", "cobalt strike", "cobaltstrike", "empire", " c2 ")),
    ("Cloud Root Account Abuse",        ("cloudtrail_root", "root_api_key", "root api")),
    ("Brute-Force / Credential Attack", ("brute", "password spray", "failed login", "auth-fail", "credential dump", "kerberoast", "lsass", "mimikatz")),
    ("Reconnaissance / Scanning",       ("portscan", "port scan", "nmap", "network scan", "recon")),
    ("Lateral Movement",                ("lateral", "psexec", "pass the hash", "pass-the-hash", "wmiexec", "smb")),
    ("Privilege Escalation",            ("privesc", "privilege escalation", "clusterrolebinding", "uac bypass", "setuid", "getsystem")),
    ("Persistence",                     ("persistence", "scheduled task", "registry run", "autostart", "startup folder", "cron job")),
    ("Data Exfiltration",               ("exfil", "data exfiltration", "large upload", "data transfer")),
    ("Malware Execution",               ("malware", "trojan", "backdoor", "malicious file")),
    ("MFA Fatigue Attack",              ("mfa fatigue", "mfa_fatigue", "push bombing")),
    ("Impossible Travel",               ("impossible travel", "impossible_travel")),
    ("Cloud Account Activity",          ("consolelogin", "console login", "cloudtrail", "iam ")),
    ("Behavioral Anomaly",              ("anomaly", "ueba", "rare process", "rare_process", "unusual", "behavior profile")),
    ("Suspicious Process Execution",    ("process", "powershell", "cmd.exe", "sysmon", "mshta", "rundll32", "wscript")),
    ("Suspicious DNS Activity",         ("dns",)),
    ("Threat-Intel IOC Match",          ("threat intel", "known bad", "blocklist", "blacklist", "ioc")),
]
_GENERIC_NAMES = {"sigma", "sigma-detector", "alert", "threat_score_crossed",
                  "campaign", "vendor_alert", "ueba_anomaly", "ad_anomaly", "none", ""}


def alert_techniques(alert: dict) -> list[str]:
    """Every ATT&CK technique the alert DECLARES, across the shapes producers use: a CEP rule ships
    `mitre_techniques`, an LLM report ships `mitre={'techniques': [...]}`, and `cep-rules` style
    ships a bare `mitre=[...]`. Deduplicated, order preserved, upper-cased."""
    m = alert.get("mitre")
    raw: list = list(m.get("techniques") or []) if isinstance(m, dict) else \
        (list(m) if isinstance(m, list) else [])
    v = alert.get("mitre_techniques")
    raw += v if isinstance(v, list) else ([v] if isinstance(v, str) and v else [])
    out: list[str] = []
    for t in raw:
        t = str(t).strip().upper()
        if t and t not in out:
            out.append(t)
    return out


def _norm_tactic(val) -> str:
    t = " ".join(str(val or "").strip().lower().replace("_", " ").replace("-", " ").replace("&", " and ").split())
    if t.startswith("attack."):
        t = t[7:].strip()
    return _TA_CODE.get(t, t)


def alert_tactics(alert: dict) -> list[str]:
    """All ATT&CK tactics on the alert, canonicalized to lowercase tactic names."""
    if not isinstance(alert, dict):
        return []
    raw: list = []
    m = alert.get("mitre")
    if isinstance(m, dict):
        raw += m.get("tactics") or []
    for k in ("mitre_tactics", "tactics"):
        v = alert.get(k)
        raw += v if isinstance(v, list) else ([v] if isinstance(v, str) and v else [])
    if not raw and isinstance(alert.get("tags"), list):
        for tag in alert["tags"]:
            s = str(tag or "").strip().lower()
            if s.startswith("attack.") and _norm_tactic(s) in _TACTIC_LABEL:
                raw.append(s)
    out = []
    for t in raw:
        norm = _norm_tactic(t)
        if norm and norm not in out:
            out.append(norm)
    return out


def _threat_score_behavior(alert: dict) -> str | None:
    """A composite-score case ('threat_score>=70') → the behavior(s) that drove it,
    from the ThreatScoreJob `contributors` map (top 2 by weight)."""
    if not (str(alert.get("detection_pillar")) == "threat_score"
            or str(alert.get("alert_type")) == "THREAT_SCORE_CROSSED"):
        return None
    contrib = alert.get("contributors")
    if not isinstance(contrib, dict) or not contrib:
        return "High-Risk Composite Score"
    ranked = sorted(((k, v) for k, v in contrib.items() if not str(k).startswith("severity_id")),
                    key=lambda kv: kv[1] if isinstance(kv[1], (int, float)) else 0, reverse=True)
    labels: list = []
    for k, _ in ranked:
        lbl = _CONTRIB_LABEL.get(str(k).split(":", 1)[0])
        if lbl and lbl not in labels:
            labels.append(lbl)
        if len(labels) == 2:
            break
    return " + ".join(labels) if labels else "High-Risk Composite Score"


def behavior_label(alert: dict) -> str:
    """A human-readable BEHAVIOR title for an IRIS case (not 'threat_score>=70')."""
    if str(alert.get("alert_type") or "").upper() == "CAMPAIGN" or alert.get("campaign"):
        return "Coordinated Campaign"
    ts = _threat_score_behavior(alert)
    if ts:
        return ts
    hay = " " + " ".join(str(x).lower() for x in (
        alert.get("rule_id", ""), alert.get("rule_name", ""), alert.get("rule_description", ""),
        alert.get("alert_type", ""), alert.get("class_uid", ""),
        " ".join(alert.get("tags", []) or []),
    )) + " "
    for label, needles in _BEHAVIOR_HINTS:
        if any(n in hay for n in needles):
            return label
    tactics = alert_tactics(alert)
    if tactics:
        best = max(tactics, key=lambda t: _TACTIC_RANK.get(t, -1))
        if best in _TACTIC_LABEL:
            return _TACTIC_LABEL[best]
    for key in ("rule_name", "alert_type", "rule_id"):
        v = str(alert.get(key) or "").strip()
        if not v or v.lower() in _GENERIC_NAMES:
            continue
        return v if (" " in v and not v.isupper()) else v.replace("_", " ").replace("-", " ").title()
    return "Security Alert"


@content.pinned
def playbook_for(alert: dict) -> dict:
    cat = alert_category(alert)
    pb = _all().get(cat) or _all().get("generic") or {}
    return {"category": cat, **pb}


def phase_defs_for(alert: dict) -> list[dict]:
    """VERA investigation phases for this alert's category (ordered)."""
    return playbook_for(alert).get("investigation_phases") or _DEFAULT_PHASES


RESPONSE_PHASES = {
    "preserve": "Preserve", "contain": "Contain", "eradicate": "Eradicate",
    "verify": "Verify", "recover": "Recover", "notify": "Notify",
    "lessons": "Lessons Learned",
}
BLAST_RADII = ("none", "single_ip", "single_host", "accounts", "network", "service", "data", "enterprise")
RESPONSE_TASK_KEYS = ("id", "action", "requires_approval", "approver_role", "reversible", "blast_radius",
                      "service_impact", "precautions", "auto_execute", "notify_legal_if_pii", "notify_dlp")


def response_task(entry) -> dict:
    """One response task as {**its declaration, "title"}."""
    if not isinstance(entry, dict):
        return {"id": "", "title": str(entry)}
    phase = RESPONSE_PHASES.get(str(entry.get("id") or "").split("-", 1)[0], "")
    action = str(entry.get("action") or "").strip()
    return {**entry, "title": f"{phase}: {action}" if phase else action}


def response_task_specs_for(alert: dict) -> list[dict]:
    return [response_task(t) for t in playbook_for(alert).get("response_tasks") or _DEFAULT_RESPONSE]


def response_tasks_for(alert: dict) -> list[str]:
    return [t["title"] for t in response_task_specs_for(alert)]


def stage_playbooks(tactic: str) -> list[str]:
    """The attack playbooks whose `stages` declare this ATT&CK tactic (`TA0011`): what looks for a campaign
    stage no detection evidenced (`attack_chains.match` `missing`)."""
    return [cat for cat, pb in attack_playbooks().items() if tactic in (pb.get("stages") or [])]


def checklist_for(alert: dict) -> list[str]:
    return playbook_for(alert).get("checklist") or []


def tora_hints_for(alert: dict) -> list[str]:
    return playbook_for(alert).get("tora_hints") or []


def _checks_by_kind(alert: dict) -> list[str]:
    """The playbooks whose checks run on an alert `generic` is the whole plan of, since `generic` has none: one per
    entity kind it holds (`incident_keys.entities`: a value that names one machine, person or source), as the map
    declares it per kind. An umbrella adds none: its members hold the entities and bring their own."""
    if _needs(alert) != ["generic"] or not isinstance(alert, dict) or alert.get("campaign_member_alerts"):
        return []
    from agents import incident_keys
    held = {kind for kind, _value in incident_keys.entities(alert)}
    if held & set(incident_keys.PERSON_KINDS):
        held.add(incident_keys.ENTITY_KIND_FIELD["user"])
    by_kind = [kp for kinds in detection_playbook_by_entity_kind().values() for kp in kinds.items()]
    return list(dict.fromkeys(pb for kind, pb in by_kind if incident_keys.ENTITY_KIND_FIELD.get(kind) in held))


def _needs(alert: dict) -> list[str]:
    """One alert's categories: its playbook, plus the detection's own declaration when the entity
    kind chose the playbook. The kind says WHAT to look at; why a score crossed or a baseline broke
    (which contributors, new for this entity, does a second rule agree) is asked by `generic`."""
    cats = [alert_category(alert)]
    det = _declared_detection(alert) if isinstance(alert, dict) else ""
    if det in detection_playbook_by_entity_kind() and detection_playbook()[det] not in cats:
        cats.append(detection_playbook()[det])
    return cats


def _members(alert: dict) -> list[dict]:
    return [m for m in (alert or {}).get("campaign_member_alerts") or [] if isinstance(m, dict)]


@content.pinned
def categories_for(alert: dict) -> list[str]:
    """Every playbook whose checks and branches run on this case: the ones that guide it (`guiding_categories`),
    then the ones an undeclared alert's entity kinds add (`_checks_by_kind`), which add no steps to a prompt."""
    added = [pb for a in [alert, *_members(alert)] for pb in _checks_by_kind(a)]
    return list(dict.fromkeys(guiding_categories(alert) + added))


@content.pinned
def guiding_categories(alert: dict) -> list[str]:
    """Every category whose steps, hints and checklist this case is given — the alert's own (`_needs`), UNIONED
    across a campaign's members.

    A `[CAMPAIGN]` umbrella carries a synthetic alert (`alert_type: CAMPAIGN`,
    `rule_id: CAMPAIGN:<field>:<value>`) whose own declaration is `generic`, however many member
    playbooks it spans. `seed_campaign_tasks` already knew this and seeds the task board from the
    members' union — "an incident spanning an SSH brute force and a privilege escalation would be
    investigated as neither". The planner did not: it was handed `generic`'s hints, so the board
    asked for a process-ancestry angle the agent tier was never briefed on.

    One answer to "what does this case need", used by both.
    """
    cats = _needs(alert)
    for m in _members(alert):
        cats += [c for c in _needs(m) if c not in cats]
    return cats


def _playbook_by_category(cat: str) -> dict:
    """The playbook for a base or attack category NAME."""
    return playbook_named(cat)


def _union_by_category(alert: dict, key: str) -> list:
    """`key` from every category that guides this case, deduplicated, order preserved."""
    out: list = []
    for cat in guiding_categories(alert):
        for item in _playbook_by_category(cat).get(key) or []:
            if item not in out:
                out.append(item)
    return out


@content.pinned
def campaign_hints(alert: dict) -> list[str]:
    """`tora_hints` for every category that guides the case (`guiding_categories`), deduplicated."""
    return _union_by_category(alert, "tora_hints") or tora_hints_for(alert)


@content.pinned
def campaign_checklist(alert: dict) -> list[str]:
    """`checklist` for every category that guides the case (`guiding_categories`), deduplicated."""
    return _union_by_category(alert, "checklist") or checklist_for(alert)


def scope_for(alert: dict) -> dict:
    """{"pivot": the ALERT FIELD this category's investigation revolves around}, "" when it names none.

    Only an address can drive the direction split (`entity_scope.direction_pivot`); a host or account
    pivot names the case's entity, and the split falls back to the alert's src_ip/dst_ip."""
    got = playbook_for(alert).get("scope")
    return {"pivot": str(got.get("pivot") or "") if isinstance(got, dict) else ""}


_STOPWORDS = frozenset((
    "which", "what", "where", "whether", "there", "these", "those", "after", "before", "about",
    "their", "other", "under", "since", "every", "shown", "alert", "check", "first", "found",
    "against", "during", "between", "within", "should", "could", "would", "still", "same", "does",
))


def hint_terms(hint: str) -> list[str]:
    """The content words a plan would have to reuse to be talking about this hint at all."""
    return sorted({w for w in re.findall(r"[a-z_][a-z_0-9.]{4,}", str(hint).lower())
                   if w not in _STOPWORDS})


def conformance(hints: list, plan_text: str) -> list[tuple[str, bool]]:
    """[(hint, taken_up)] — a word-overlap FLOOR, never a judgement that the hint was answered WELL.

    Two content words in common is weak evidence a plan addressed a hint. The negative half used to
    be stated as strong evidence -- "a plan reusing none of a hint's vocabulary is not asking about
    it" -- and that is FALSE when the hint is phrased abstractly. Measured on the `generic` set: a
    plan asking "Has sql01 triggered threat_score before, or is this the first time? Did any other
    rule fire on sql01 around this alert?" plainly takes up two of the four hints and scored 0/4,
    because the hints say `entity` where the plan says `sql01`.

    A term common to EVERY hint in the set is dropped before matching. It cannot distinguish which
    hint a plan addressed, so it only consumes one of the two slots -- and `entity` is worse than
    neutral, because it is a placeholder a good plan REPLACES with a concrete value. Penalising that
    substitution penalises the behaviour the hint is asking for.

    ONE discriminating term, not two — and the removal above is what makes one safe. The threshold of
    two was correct while `entity` and friends were still in the sets, because a term every hint
    shares matches everything and a single hit meant nothing. After the shared terms are dropped, the
    survivors are already specific, and requiring two of them only suppressed true positives: this
    docstring's OWN example scored 0/4 after the fix it describes, and a plan asking all four
    questions in plain words scored 1/4.

    Measured before changing it, on every playbook that declares hints:

        plan                        floor=2   floor=1
        the example above             0/4       2/4      ← the number this docstring claims
        a good, concrete plan         1/4       4/4
        an OFF-TOPIC plan             0/4       0/4      ← still fails, which is the point
        an empty plan                 0/4       0/4

    And cross-category, hints of X against a plan written for Y: the diagonal was full for all five
    playbooks and the off-diagonal 0 or 1 everywhere except `endpoint`, which then declared two
    hints and scored 2/2 on a `webapp` (now `public_service`) plan. `endpoint` now declares six
    hints, one question each; the table has not been re-measured since, so do not read it as the
    current cross-category picture.

    The residual limit is real and stays stated: a plan can address a hint entirely in its own words
    and score zero here. Read a low score on ONE case as noise; read a run where most cases score
    zero as worth opening a case to check by hand.
    """
    hay = str(plan_text or "").lower()
    per_hint = [(str(h), set(hint_terms(h))) for h in hints]
    shared: set = set()
    if len(per_hint) > 1:
        shared = set.intersection(*(t for _, t in per_hint))
    out: list[tuple[str, bool]] = []
    for h, terms in per_hint:
        discriminating = terms - shared or terms
        hit = sum(1 for t in discriminating if t in hay)
        out.append((h, bool(discriminating) and hit >= 1))
    return out


_DEFAULT_PHASES = [
    {"id": 1, "name": "Entity Graph",    "todo": "Map the edges of the entity the alert names — host, account or address"},
    {"id": 2, "name": "What fired",      "todo": "The rule and log line behind the alert; for a composite score, each contributor and the event that added it"},
    {"id": 3, "name": "Entity history",  "todo": "This entity's own 30-day history: has this rule, signal or behaviour been seen on it before"},
    {"id": 4, "name": "Corroboration",   "todo": "Other detections on the same entity within 24h of the alert — one signal is noise, two independent ones agree"},
    {"id": 5, "name": "After the alert", "todo": "What the entity did and reached in the 2h after the alert: sign-ins, processes or connections, whichever its kind produces"},
    {"id": 6, "name": "Synthesis",       "todo": "Verdict + MITRE map + IOCs + timeline"},
]
_DEFAULT_RESPONSE = ["Containment", "Eradication", "Recovery", "Lessons Learned"]
