"""Unified Playbook IR Skill Pack & step-by-step analyst/customer guidance.

Reads exclusively from `agents.playbooks` (pinned to one `agents.content` bundle per call)
and builds:
  1. Complete closed-loop IR skills for Kira, VERA, and TORA (steps -> evidence -> scope decision;
     never forwarding `decision_logic` to LLMs so deterministic ACH in `hypotheses.py` stands alone).
  2. Step-by-step DFIR-IRIS task guides (`[Investigate]` scope decisions, Case Summary runbook,
     opened attack-branch notes, AI interactive assistance commands, and 5-verdict closure rules).
"""
from __future__ import annotations

import logging
import re

from agents import case_origin, content, playbooks

log = logging.getLogger("aletheia.playbook_guide")

HYPOTHESIS_RULES = (
    "Start with ORIGIN. Identify the detector and observer, rule, triggering events, case opening decision and "
    "initial entities and window. Separate confirmed activity from investigative scope. Check gaps explicitly.",
    "Explain the trigger with competing causes. Test a legitimate session, an attack, activity combining both, "
    "and a reporting error. For each, cite what would support it and what independent observation would refute it. "
    "A similar prior case suggests a test only. Expand the hypotheses when new evidence contradicts the plan.",
    "Check related activity before the alert for entry or preparation. Cite each event and the link between them. "
    "Separate a legitimate action from the attack that may have prompted it. Mark unseen steps UNKNOWN or BLIND.",
)

SCOPE_AND_EVIDENCE_RULES = HYPOTHESIS_RULES + (
    "Every investigation step MUST resolve case scope explicitly using its `if_found` rule (adding new hosts, "
    "accounts, source/destination IPs, tokens, workloads, or branch playbooks) and `if_empty` boundary.",
    "Distinguish a blind source, a failed check, no entity logs, and a negative test on available logs. A zero "
    "count alone proves nothing. Keep investigating until no attack-related line remains and either complete "
    "required logs contradict the alert or the customer confirms the activity and there was no impact.",
    "A stage is confirmed only by its own counted check, entity and cited row. Separate pending activity, "
    "missing coverage and impact. A second host or tactic alone cannot prove spread. Verify the directed link "
    "and the outcome on the destination before reporting it.",
    "For REVIEW name the competing explanations, the next distinguishing observation, its source and owner. "
    "Reassess on new evidence or at shift handover. Verify the original rows and digest of a reused answer.",
    "Review campaign members and sibling detections on shared entities. Check their event identities and "
    "causal links before counting independent witnesses or inferring a shared incident.",
    "Pair every malicious indicator check with the check that would establish its `expected_outcomes.benign` "
    "reading. Baseline frequency, seen-before or fleet prevalence may only SUPPORT that benign "
    "reading and never refutes the malicious one: refuting or narrowing it needs an independent non-BLIND check "
    "showing the attack mechanism did not happen in the window, or a `known_env` entry whose `confirm` checks "
    "passed. A history match alone leaves the case open.",
)

AI_ASSISTANCE_STEPS = (
    "Ask Kira a follow-up question or adjust investigation scope: create a DFIR-IRIS task titled "
    "`@kira <your question or hypothesis>` (e.g. `@kira check whether host A reached any domain controller`).",
    "Force a full replan over new manual findings or newly absorbed alerts: create a DFIR-IRIS task titled "
    "`@kira replan` (or assign the task to the `kira` user).",
    "Re-run a single TORA check or deep-dive step fresh (ignoring cached store answers): add case tag "
    "`redo:<playbook>.<check>` (read every sweep), OR create task `@tora redo <task_id>` / `@vera redo <task_id>`.",
    "Merge two open incidents into one coordinated campaign manually: add case tag `merge:#<other_case_id>` "
    "(only works while both cases are open and share the same tenant).",
    "Approve or reject the knowledge-base precedent after verification: add `kb:approve` or `kb:reject` alongside "
    "one of the 5 closure verdict tags (`TP_CONFIRMED`, `TP_LATER`, `FP_DISMISSED`, `NEEDS_HUNT`, `BENIGN_ENV`).",
)

CAMPAIGN_STEPS = [
    {
        "playbook": "campaign",
        "id": 1,
        "name": "Campaign Kill Chain & Patient Zero",
        "todo": "Order every member detection and corroborating engine hit by event_time; trace the earliest "
                "entry vector (patient zero host, account, exposed service, or credential).",
        "checks": [],
        "evidence": "All campaign member alerts, timestamps, rule_id/detector_name, MITRE tactics (TA*), and Initial Access raw logs.",
        "if_found": "Lock patient-zero host/account and every intermediate pivot host into primary containment scope.",
        "if_empty": "If member timestamps agree but entry logs are missing/aged out, state root cause NOT ESTABLISHED and open the missing-stage attack playbook.",
    },
    {
        "playbook": "campaign",
        "id": 2,
        "name": "Shared Infrastructure & Coordinated Eviction Scope",
        "todo": "Cross-reference src_ip, dst_ip, domain, file hash, service account, and persistence across ALL members; "
                "plan ONE simultaneous containment window (accounts -> hosts -> egress) plus 48-72h post-eradication watch.",
        "checks": [],
        "evidence": "Shared external IPs/domains, reused credentials/OAuth grants, admin-share targets, and open eradication items across all members.",
        "if_found": "Evict every touched account, host, and C2/exfil egress in one coordinated change window and verify 0 recurrence for 48-72h.",
        "if_empty": "If members only share a NAT/monitoring infra address (`host_role`/`infrastructure`), do NOT treat unrelated hosts as lateral movement.",
    },
]

_CAMPAIGN_ESCALATE = (
    "Attack spans multiple ATT&CK stages, hosts, or accounts within one connected campaign window.",
    "Adversary shares C2 infrastructure, malware hash, or privileged credentials across >= 2 member cases.",
)
_CAMPAIGN_MISTAKES = (
    "Containing or resetting one compromised host/account ahead of sibling campaign footholds — alerts the attacker to pivot from untouched nodes.",
    "Closing a member case while absorbed/corroborating alerts or unseen attack stages in the umbrella remain uninvestigated.",
)


def _is_campaign(alert: dict | None) -> bool:
    if not isinstance(alert, dict):
        return False
    return (
        alert.get("campaign") is True
        or str(alert.get("alert_type") or "").strip().upper() == "CAMPAIGN"
        or bool(alert.get("campaign_member_alerts"))
    )


def _dedup_push(dst: list, items) -> None:
    for item in items or ():
        s = str(item or "").strip()
        if s and s not in dst:
            dst.append(s)


def _append_step(steps: list, pb_name: str, ph: dict) -> None:
    if not isinstance(ph, dict) or not ph.get("name"):
        return
    steps.append({
        "playbook": pb_name,
        "id": ph.get("id", len(steps) + 1),
        "name": str(ph["name"]),
        "todo": str(ph.get("todo") or ""),
        "checks": [str(c) for c in (ph.get("checks") or []) if c],
        "evidence": str(ph.get("evidence") or ""),
        "if_found": str(ph.get("if_found") or ""),
        "if_empty": str(ph.get("if_empty") or ""),
    })


def _merge_outcomes(outcomes: dict, pb: dict) -> None:
    src = pb.get("expected_outcomes")
    if not isinstance(src, dict):
        return
    for k in ("benign", "malicious", "ambiguous_needs_context"):
        _dedup_push(outcomes[k], src.get(k))


@content.pinned
def active_categories(alert: dict | None, opened: list | None = None) -> list[str]:
    """Ordered unique list of the base playbooks that guide the case plus any opened attack playbooks. One that only
    lends an undeclared alert its checks (`playbooks.categories_for`) gives no steps."""
    cats = list(playbooks.guiding_categories(alert or {}))
    for item in opened or ():
        pb = item.get("playbook") if isinstance(item, dict) else item
        name = str(pb or "").strip()
        if name and name not in cats:
            cats.append(name)
    return cats


@content.pinned
def merged_guidance(alert: dict | None, opened: list | None = None) -> dict:
    """Merge closed-loop steps, checklists, hints, outcomes, pitfalls, escalation, and SLAs across active playbooks."""
    cats = active_categories(alert, opened)
    is_camp = _is_campaign(alert)
    checklist: list[str] = []
    hints: list[str] = []
    steps: list[dict] = []
    outcomes: dict[str, list[str]] = {"benign": [], "malicious": [], "ambiguous_needs_context": []}
    mistakes: list[str] = []
    escalate: list[str] = []
    decision_logic: dict[str, str] = {}
    time_budget: dict[str, dict] = {}
    for cat in cats:
        pb = playbooks.playbook_named(cat)
        if not pb:
            continue
        _dedup_push(checklist, pb.get("checklist"))
        _dedup_push(hints, pb.get("tora_hints"))
        for ph in pb.get("investigation_phases") or []:
            _append_step(steps, cat, ph)
        _merge_outcomes(outcomes, pb)
        _dedup_push(mistakes, pb.get("common_mistakes"))
        _dedup_push(escalate, pb.get("escalate_if"))
        if pb.get("decision_logic"):
            decision_logic[cat] = str(pb["decision_logic"]).strip()
        if isinstance(pb.get("time_budget"), dict) and pb["time_budget"]:
            time_budget[cat] = pb["time_budget"]
    if is_camp:
        steps = list(CAMPAIGN_STEPS) + steps
        _dedup_push(escalate, _CAMPAIGN_ESCALATE)
        _dedup_push(mistakes, _CAMPAIGN_MISTAKES)
    steps.insert(0, dict(case_origin.STEP))
    return {
        "categories": cats, "is_campaign": is_camp, "checklist": checklist, "tora_hints": hints,
        "workflow_steps": steps, "expected_outcomes": outcomes, "common_mistakes": mistakes,
        "escalate_if": escalate, "decision_logic": decision_logic, "time_budget": time_budget,
    }


def _compact_step(st: dict) -> dict:
    return {
        "playbook": st["playbook"],
        "step": st["name"],
        "todo": st["todo"],
        **({"checks": st["checks"]} if st["checks"] else {}),
        **({"evidence": st["evidence"]} if st["evidence"] else {}),
        **({"if_found": st["if_found"]} if st["if_found"] else {}),
        **({"if_empty": st["if_empty"]} if st["if_empty"] else {}),
    }


@content.pinned
def kira_skill(
    alert: dict | None,
    *,
    categories: list[str] | None = None,
    hints: list[str] | None = None,
    checklist: list[str] | None = None,
    opened: list | None = None,
) -> dict:
    """Complete IR planner skill for Kira (deliberately excludes human-only `decision_logic`)."""
    g = merged_guidance(alert, opened)
    cats = list(categories or g["categories"])
    all_hints: list[str] = []
    _dedup_push(all_hints, hints)
    _dedup_push(all_hints, g["tora_hints"])
    all_checks: list[str] = []
    _dedup_push(all_checks, checklist)
    _dedup_push(all_checks, g["checklist"])
    return {
        "category": " + ".join(cats),
        "tora_hints": all_hints,
        "checklist": all_checks,
        "workflow_steps": [_compact_step(s) for s in g["workflow_steps"][:15]],
        "expected_outcomes": g["expected_outcomes"],
        "escalate_if": g["escalate_if"],
        "common_mistakes": g["common_mistakes"],
        "scope_and_evidence_rules": list(SCOPE_AND_EVIDENCE_RULES),
    }


@content.pinned
def tora_skill(alert: dict | None) -> dict:
    """Compact triage skill for TORA (fits 8K local context; omits `decision_logic`)."""
    g = merged_guidance(alert)
    scope_steps = [
        {"step": f"{s['playbook']}: {s['name']}", "evidence": s["evidence"],
         "if_found": s["if_found"], "if_empty": s["if_empty"]}
        for s in g["workflow_steps"][1:7] if s["if_found"] or s["if_empty"]
    ]
    return {
        "category": " + ".join(g["categories"]),
        "tora_hints": g["tora_hints"][:6],
        "benign_to_check": g["expected_outcomes"]["benign"][:4],
        "escalate_if": g["escalate_if"][:5],
        "scope_steps": scope_steps,
    }


def _format_step_line(s: dict) -> str:
    parts = [f"- [{s['playbook']}] {s['name']}: {s['todo']}"]
    if s["evidence"]:
        parts.append(f"evidence={s['evidence']}")
    if s["if_found"]:
        parts.append(f"if_found={s['if_found']}")
    if s["if_empty"]:
        parts.append(f"if_empty={s['if_empty']}")
    return " | ".join(parts)


def _opened_from_brief(checks_brief: str) -> list[dict]:
    """The playbooks a branch opened, as code wrote them on the checks brief's FIRST line (`checks.brief`), each one
    the bundle holds. The lines below carry log values: one reading ", and on `x` a branch opened" named no playbook."""
    m = re.search(r", and on `([^`]+)` a branch opened", (checks_brief or "").split("\n", 1)[0])
    names = [p.strip() for p in m.group(1).split("+")] if m else []
    return [{"playbook": p} for p in names if p and playbooks.playbook_named(p)]


@content.pinned
def vera_skill(alert: dict | None, checks_brief: str) -> dict:
    """VERA's IR skill as two parts of her prompt (`vera_agent._node_think`), the branches the checks brief says opened
    included: `skill_rules`, how a hypothesis is tested, short; `skill`, the steps, triggers and pitfalls, long, left out
    first. Both "" with no alert. Platform text only, so each is a part of its own beside the brief and the guard leaves
    it as written (`guardrails.PLATFORM_FIELDS`); the brief, which carries log values, is
    scanned. Playbook names come from the bundle, never from the brief's text."""
    if not isinstance(alert, dict) or not alert:
        return {"skill_rules": "", "skill": ""}
    g = merged_guidance(alert, _opened_from_brief(checks_brief))
    named = [c for c in g["categories"] if playbooks.playbook_named(c)]
    rules = ["[IR HYPOTHESIS RULES]", *HYPOTHESIS_RULES]
    lines = [f"[IR PLAYBOOK SKILL & SCOPE GUIDE — {' + '.join(named)}]"]
    lines.extend(_format_step_line(s) for s in g["workflow_steps"][:11])
    if g["expected_outcomes"]["benign"]:
        rules.append("Benign hypotheses to test (baseline frequency may support them, never refute an attack): " + " ; ".join(g["expected_outcomes"]["benign"][:5]))
    if g["escalate_if"]:
        lines.append("Escalate triggers: " + " ; ".join(g["escalate_if"][:5]))
    if g["common_mistakes"]:
        lines.append("Pitfalls to avoid: " + " ; ".join(g["common_mistakes"][:4]))
    return {"skill_rules": "\n".join(rules), "skill": "\n".join(lines)}


def check_question(check_id, question) -> tuple:
    """`(entity, asks)` of a check's failed question as `checks.vera_questions` writes it, `<entity> — <question>`,
    when the question is the catalogue's own words for `check_id` (`asks`, taken from the catalogue); () otherwise,
    and the whole question is then the payload's."""
    from agents import checks
    asks = str(checks.check_named(check_id).get("question") or "") if isinstance(check_id, str) else ""
    q = " ".join(str(question or "").split())
    tail = " — " + " ".join(asks.split())
    return (q[:-len(tail)], " ".join(asks.split())) if asks.strip() and q.endswith(tail) and len(q) > len(tail) else ()


def record_campaign_angle(slot: dict, cat: str, ph: dict, who: str, rule: str) -> None:
    """Accumulate a member detection's phase angle onto a Campaign PICERL slot."""
    for k in ("cats", "who", "rules", "checks"):
        slot.setdefault(k, [])
    slot["cats"].append(cat)
    slot["who"].append(who)
    slot["rules"].append(rule)
    _dedup_push(slot["checks"], ph.get("checks"))
    prefer = cat != "generic" or not slot.get("todo")
    if prefer and ph.get("todo"):
        slot["todo"] = str(ph["todo"])
    for field in ("evidence", "if_found", "if_empty"):
        val = str(ph.get(field) or "").strip()
        if val and (cat != "generic" or not slot.get(field)):
            slot[field] = val


def format_campaign_angle(name: str, slot: dict, rules_str: str) -> str:
    """Format one Campaign PICERL member angle with closed-loop checks, evidence, and scope bounds."""
    who = ", ".join(dict.fromkeys(slot.get("who") or ())) or "—"
    cats = ", ".join(dict.fromkeys(slot.get("cats") or ()))
    lines = [f"- **{name}** — {slot.get('todo', '')} _(member detection(s) {who} ({rules_str}); category: {cats})_"]
    cids = slot.get("checks") or []
    if cids:
        lines.append("  - **Checks:** " + ", ".join(f"`{c}`" for c in cids))
    if slot.get("evidence"):
        lines.append(f"  - **Evidence & alerts:** {slot['evidence']}")
    if slot.get("if_found"):
        lines.append(f"  - **If FOUND (expand scope):** {slot['if_found']}")
    if slot.get("if_empty"):
        lines.append(f"  - **If 0 ROWS / BLIND (scope boundary):** {slot['if_empty']}")
    return "\n".join(lines)


def phase_task_md(ph: dict) -> str:
    """Format one `[Investigate] <Phase>` IRIS task description with explicit scope & blind-spot rules."""
    if not isinstance(ph, dict):
        return ""
    lines = [str(ph.get("todo") or "").strip()]
    cids = [str(c) for c in (ph.get("checks") or []) if c]
    if cids:
        lines.append(f"- **Automated checks:** {', '.join(f'`{c}`' for c in cids)}")
    if ph.get("evidence"):
        lines.append(f"- **Evidence & alerts to verify (do not miss):** {ph['evidence']}")
    if ph.get("if_found"):
        lines.append(f"- **If FOUND (scope expansion):** {ph['if_found']}")
    if ph.get("if_empty"):
        lines.append(f"- **If 0 ROWS vs BLIND (scope boundary):** {ph['if_empty']}")
    return "\n".join(x for x in lines if x)


def _format_summary_step(idx: int, s: dict) -> str:
    lines = [f"{idx}. **[{s['playbook']}] {s['name']}** — {s['todo']}"]
    if s["checks"]:
        lines.append("   - **Checks:** " + ", ".join(f"`{c}`" for c in s["checks"]))
    if s["evidence"]:
        lines.append(f"   - **Evidence & alerts:** {s['evidence']}")
    if s["if_found"]:
        lines.append(f"   - **If FOUND (expand scope):** {s['if_found']}")
    if s["if_empty"]:
        lines.append(f"   - **If 0 ROWS / BLIND (scope boundary):** {s['if_empty']}")
    return "\n".join(lines)


def _guidance_lines(g: dict) -> list[str]:
    lines: list[str] = []
    out = g["expected_outcomes"]
    for label, items in (
        ("Benign readings to rule out", out["benign"]),
        ("Malicious confirmation markers", out["malicious"]),
        ("Ambiguous — requires external/owner context", out["ambiguous_needs_context"]),
        ("Escalate immediately if", g["escalate_if"]),
        ("Common mistakes to avoid", g["common_mistakes"]),
    ):
        if items:
            lines.append(f"- **{label}:**")
            lines.extend(f"  - {item}" for item in items)
    for cat, dl in g["decision_logic"].items():
        dl_lines = [ln.rstrip() for ln in str(dl).strip().splitlines() if ln.strip()]
        if dl_lines:
            lines.append(f"- **Decision rule (`{cat}`):**")
            lines.extend(f"  - `{ln}`" for ln in dl_lines)
    for cat, tb in g["time_budget"].items():
        if tb.get("total_minutes") is not None:
            lines.append(f"- **Target SLA (`{cat}`):** {tb['total_minutes']} min")
    return lines


@content.pinned
def analyst_case_guide_md(alert: dict | None, opened: list | None = None) -> list[str]:
    """Render full closed-loop checklist, scope decisions, decision guidance, and AI commands (no pipe tables)."""
    g = merged_guidance(alert, opened)
    cats = g["categories"] or ["generic"]
    cat_label = " + ".join(cats)
    whose = "playbook's" if len(cats) == 1 else "playbooks'"
    sections: list[str] = ["**Before testing hypotheses**\n" + "\n".join(f"- {s}" for s in HYPOTHESIS_RULES)]
    checklist = g["checklist"] or g["tora_hints"]
    if checklist:
        items = "\n".join(f"{i}. {c}" for i, c in enumerate(checklist, 1))
        sections.append(
            f"**After checking the origin and initial scope, use the `{cat_label}` {whose} checklist "
            f"({len(checklist)} of {len(checklist)} item(s)):**\n{items}"
        )
    if g["workflow_steps"]:
        step_lines = "\n".join(_format_summary_step(i, s) for i, s in enumerate(g["workflow_steps"], 1))
        sections.append(
            "**Step-by-step investigation & scope decisions (SOC Analyst / Customer self-guided):**\n"
            + step_lines
        )
    ref_lines = _guidance_lines(g)
    if ref_lines:
        sections.append("**Decision reference, escalation triggers & common pitfalls:**\n" + "\n".join(ref_lines))
    ai_lines = "\n".join(f"{i}. {x}" for i, x in enumerate(AI_ASSISTANCE_STEPS, 1))
    sections.append(f"**Step-by-step AI assistance & case closure commands:**\n{ai_lines}")
    return sections


@content.pinned
def opened_attack_note_md(alert: dict | None, opened: list | None) -> tuple[str, str]:
    """Return `(note_title, body_md)` for opened attack or cross-domain base branches, or `('', '')`."""
    att = playbooks.attack_playbooks()
    valid_pbs = set(att) | set(content.current().layer("base"))
    base_cats = set(playbooks.categories_for(alert or {}))
    pbs: list[str] = []
    why_lines: list[str] = []
    for item in opened or ():
        if not isinstance(item, dict):
            continue
        pb = str(item.get("playbook") or "").strip()
        if pb in valid_pbs and (pb in att or pb not in base_cats) and pb not in pbs:
            pbs.append(pb)
            if item.get("why"):
                why_lines.append(f"- `{pb}`: {item['why']}")
    if not pbs:
        return "", ""
    title = f"Playbook Guide — {', '.join(pbs)}"
    g = merged_guidance(alert, [{"playbook": p} for p in pbs])
    branch_steps = [s for s in g["workflow_steps"] if s["playbook"] in pbs]
    parts = [f"## Opened Playbook Guide (`{', '.join(pbs)}`)"]
    if why_lines:
        parts.append("**Why opened on this case:**\n" + "\n".join(why_lines))
    if branch_steps:
        parts.append(
            "**Branch steps & scope decisions:**\n"
            + "\n".join(_format_summary_step(i, s) for i, s in enumerate(branch_steps, 1))
        )
    ref = _guidance_lines({
        **g,
        "decision_logic": {k: v for k, v in g["decision_logic"].items() if k in pbs},
        "time_budget": {k: v for k, v in g["time_budget"].items() if k in pbs},
    })
    if ref:
        parts.append("**Branch decision & escalation reference:**\n" + "\n".join(ref))
    return title, "\n\n".join(parts)


def post_opened_guide_note(case_id: int, alert: dict | None, opened: list | None, add_note_fn, list_notes_fn) -> bool:
    """Idempotently post an opened attack-playbook guide note to DFIR-IRIS (best-effort)."""
    title, body = opened_attack_note_md(alert, opened)
    if not title or not body:
        return False
    try:
        listed = list_notes_fn(case_id) or {}
        rows = listed.get("notes", []) if isinstance(listed, dict) else listed
        if any(isinstance(n, dict) and str(n.get("title") or n.get("note_title") or "").strip() == title for n in rows):
            return False
        return bool(add_note_fn(case_id, title, body))
    except Exception as e:                                        # noqa: BLE001
        log.warning("[playbook-guide] failed to post opened guide note on case %s: %s", case_id, e)
        return False
