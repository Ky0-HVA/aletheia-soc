"""Loop B (§12.1 KB3): what a concluded incident leaves for later cases, and what later plans are offered from it. So a concluded run hands its conclusion a `draft` (Kira, kept on the
verdict row), the HITL sweep stores it as one `precedent` record per incident's container (`record_args`), and a later plan on the
same detection or playbook shape in this tenant is offered `candidates`: hypotheses and their refuting tests, labelled
as untested, with how often each stood across independent incidents.

A PRECEDENT IS NEVER EVIDENCE. A seed enters the case with blank cells and is tested on this case's own rows like any other
reading, and `hypotheses.verdict` reads neither it nor its cells, so a benign seed needs the refutation the rest need and clears
nothing. What a precedent concluded plays no part in a seed: its verdict is not in what a prompt is shown, and what orders the seeds
is how the hypothesis stood in each incident. The memory-loop measurement (kb-effect) reads all of this, and nothing here adjusts a score.

INDEPENDENCE IS THE CONTAINER: one incident, one count, however many cases were folded into it.
"""
from __future__ import annotations

import hashlib
import os
import re

from _common import case_memory, knowledge
from agents import hypotheses

SEEDS_MAX = int(os.getenv("KB_SEEDS_MAX", "4"))
RECORDS_READ = int(os.getenv("KB_SEED_RECORDS_READ", "200"))
SOURCES_KEPT = int(os.getenv("KB_SEED_SOURCES_KEPT", "12"))
ALIKE_AT = float(os.getenv("KB_SEED_ALIKE_AT", "0.6"))
GENERATIONS = 5
REFS_SHOWN = 3
CHECKS_SHOWN = 3
ENTITY_SLOT = "{E#}"
VALUE_SLOT = "{value}"
PREFIX_DETECTION, PREFIX_PLAYBOOK = "detection:", "playbook:"
_SYNTHETIC = "CAMPAIGN"
_NO_PLAYBOOK = ("generic", "")
_WORDS = re.compile(r"[^\W_]+", re.UNICODE)
_STOP = frozenset("a an and are as at be been by for from has have in is it its of on or that the this to was were which with e".split())
_LITERAL = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b|\b[0-9a-fA-F]{32,64}\b")
_SAYS = {hypotheses.REFUTED: 2, hypotheses.STOOD: 1, "blank": 0}


def shape_of(alert) -> dict:
    """What a case's shape is: the detections on it, an umbrella's members' (its own `CAMPAIGN:` rule is no detection's), and
    the playbooks it needs (`playbooks.categories_for`), `generic` saying nothing of a shape."""
    from agents import playbooks, source_systems
    a = alert if isinstance(alert, dict) else {}
    found: dict = {}
    for row in (a, *(m for m in a.get("campaign_member_alerts") or [] if isinstance(m, dict))):
        name = str(row.get("rule_id") or row.get("alert_type") or "").strip()
        if name and name.upper() != "HUNT" and not name.upper().startswith(_SYNTHETIC):
            found[name] = 1
    vendors = source_systems.detection_sources(a).get("vendors") or []
    kinds = sorted({kind for key, kind in (("user_name", "account"), ("actor_user", "account"), ("hostname", "host"),
                                          ("src_ip", "ip"), ("dst_ip", "ip"), ("workload", "workload")) if a.get(key)})
    return {"detections": sorted(found), "vendors": sorted(set(vendors)), "entity_kinds": kinds,
            "playbooks": sorted({str(c) for c in playbooks.categories_for(a) if str(c) not in _NO_PLAYBOOK})}


def shape_keys(shape) -> list:
    s = shape if isinstance(shape, dict) else {}
    return ([PREFIX_DETECTION + str(d) for d in s.get("detections") or []]
            + [PREFIX_PLAYBOOK + str(p) for p in s.get("playbooks") or []])


def templated(text, values=()) -> str:
    """`text` with no case in it: each entity value of the case it was written on as `{E#}`, wherever it stands as a whole value,
    and any address or hash still spelled as `{value}`. What a later plan reads, so it can copy nothing of another case."""
    out = " ".join(str(text or "").split())
    known = {" ".join(str(v).split()) for v in values or () if len(str(v or "").strip()) >= 3}
    for v in sorted(known, key=len, reverse=True):
        out = re.sub(rf"(?<![\w.\-:]){re.escape(v)}(?![\w.\-])", ENTITY_SLOT, out, flags=re.IGNORECASE)
    return _LITERAL.sub(VALUE_SLOT, out)


def _tokens(text) -> frozenset:
    return frozenset(w for w in _WORDS.findall(str(text or "").lower()) if w not in _STOP)


def claim_key(template) -> str:
    """One hypothesis's name across incidents: its words, none of its order. A seed keeps the key of what it was seeded from."""
    return hashlib.sha1(" ".join(sorted(_tokens(template))).encode()).hexdigest()[:16]


def _alike(a: frozenset, b: frozenset) -> bool:
    return bool(a and b) and len(a & b) / len(a | b) >= ALIKE_AT


def _cited(cell: dict, report: dict) -> dict:
    """A deciding cell as a pointer and whole values: the check's lines, a task's evidence file, or what VERA's test quoted."""
    out = {k: cell[k] for k in ("ref", "cell", "tests", "rows", "beyond", "alone", "check", "entity", "stage", "task_id", "evidence_file",
                                "cites") if cell.get(k) not in (None, "", [], {})}
    ref = report.get("refutation") if isinstance(report.get("refutation"), dict) else {}
    if str(cell.get("ref") or "").startswith("VERA's refutation test") and ref:
        out["cites"] = {k: ref[k] for k in ("query", "cited", "rows", "independent") if ref.get(k) not in (None, "", [])}
    return out


def _adopted(tokens: frozenset, benign: bool, seeds) -> dict:
    """The seed a plan's own reading took up, by its words on the same side, or {}."""
    return next((s for s in seeds or () if isinstance(s, dict) and bool(s.get("benign")) == bool(benign)
                 and _alike(tokens, _tokens(s.get("claim")))), {})


def read_of(contract) -> list:
    """The precedents this case was shown that carry a verdict, each `{ref, verdict, by, how}`: what the memory-loop measurement compares this
    case's verdict with. Pointers, kept beside the plan: no prompt reads this."""
    c = contract if isinstance(contract, dict) else {}
    out = {str(s.get("ref")): dict(s, how="same shape") for s in c.get("seed_sources") or [] if isinstance(s, dict) and s.get("verdict")}
    for i in c.get("items") or []:
        verdict = (i.get("content") or {}).get("analyst_verdict") if isinstance(i, dict) else None
        if verdict and i.get("kind") == knowledge.PRECEDENT:
            out.setdefault(str(i.get("ref")), {"ref": i.get("ref"), "verdict": verdict, "by": "analyst", "how": "similar"})
    return list(out.values())


def draft(alert, decided, ach, report, seeds, read, *, case_id, run_id, values=(), retrieval=None) -> dict:
    """What one concluded run leaves, kept on its verdict row: the shape, each reading with where it stood and the cells that
    decided it, the seeds it was offered as its own rows left them, the root cause if the report states one. {} with no decided
    matrix. Whole values and pointers: the record is the analyst's to read. `claim_template`, `predicts` and `refuted_if` are what
    a later plan is shown of it."""
    d = decided if isinstance(decided, dict) else {}
    if not d.get("matrix"):
        return {}
    a = alert if isinstance(alert, dict) else {}
    rep = report if isinstance(report, dict) else {}
    known = [*(values or ()), *(a.get(k) for k in case_memory.IDENTITY_FIELDS if k != "tenant_id")]
    plan = {h.get("id"): h for h in (ach or {}).get("hypotheses") or [] if isinstance(h, dict)}
    stood = {o["hypothesis"]: o for o in hypotheses.outcomes(d)}
    rows, winner_seed = [], {}
    for m in d["matrix"]:
        o, h = stood.get(m["id"], {}), plan.get(m["id"], {})
        template = templated(m.get("claim"), known)
        taken = _adopted(_tokens(template), m.get("benign"), seeds)
        row = {"id": m["id"], "claim": m.get("claim"), "claim_template": template, "benign": bool(m.get("benign")),
               "predicts": templated(h.get("predicts"), known), "refuted_if": templated(h.get("refuted_if"), known),
               "standing": o.get("standing"), "outcome": hypotheses.OUTCOME_OF.get(o.get("standing"), "blank"),
               "support": o.get("support", 0), "blank": o.get("blank", 0),
               "deciding": [_cited(c, rep) for c in m.get("cells") or [] if isinstance(c, dict) and c.get("decides")],
               "key": taken.get("key") or claim_key(template), **({"adopted_from": taken["id"]} if taken else {}),
               **({"opened_by": m["opened_by"]} if m.get("opened_by") else {})}
        rows.append(row)
        if taken and m["id"] == d.get("winner"):
            winner_seed = taken
    won = [m for m in d["matrix"] if m.get("id") == d.get("winner")]
    best = max((m.get("score") or 0 for m in won), default=0)
    if any(not m.get("benign") for m in won):
        best = max(best, (d.get("attack_side") or {}).get("score") or 0)
    shadow = []
    for s in d.get("seeded") or []:
        template = next((x.get("claim") for x in seeds or () if x.get("id") == s.get("id")), s.get("claim"))
        was = next((x for x in seeds or () if x.get("id") == s.get("id")), {})
        rows.append({"id": s.get("id"), "claim": s.get("claim"), "claim_template": template, "benign": bool(s.get("benign")),
                     "predicts": was.get("predicts") or "", "refuted_if": was.get("refuted_if") or "", "seeded": True,
                     "standing": "seeded", "outcome": s.get("outcome"), "support": s.get("support", 0), "blank": s.get("blank", 0),
                     "refute_tested": bool(s.get("refute_tested")),
                     "deciding": [_cited(c, rep) for c in s.get("cells") or [] if isinstance(c, dict) and c.get("decides")],
                     "key": s.get("key") or claim_key(template)})
        if s.get("outcome") == hypotheses.STOOD and (s.get("support") or 0) > best:
            shadow.append(s.get("id"))
    members = [a, *(m for m in a.get("campaign_member_alerts") or [] if isinstance(m, dict))]
    sim = next((x.get("sim_run_id") or "simulation" for x in members if simulated(x)), "")
    return {"case_id": case_id, "run_id": str(run_id or ""), "sim_run_id": str(sim or ""), "rule_id": str(a.get("rule_id") or a.get("alert_type") or ""),
            "recall_key": case_memory.embed_text(a), "identity": case_memory.identity_filter(a), "shape": shape_of(a),
            "hypotheses": rows, "root_cause": str(rep.get("root_cause") or ""),
            "decided": {"verdict": d.get("verdict"), "clause": d.get("clause"), "winner": d.get("winner"), "model": d.get("model"),
                        "winner_seed": winner_seed.get("id") or "", "winner_benign": any(
                            m.get("benign") for m in d["matrix"] if m.get("id") == d.get("winner")), "seed_would_lead": shadow},
            "seeds_shown": [{k: s.get(k) for k in ("id", "key", "benign", "label")} for s in seeds or () if isinstance(s, dict)],
            "precedents_read": list(read or ()), "retrieval": dict(retrieval or {})}


def record_args(tenant, case_id, iris_epoch, drafted: dict, *, generation: int = 0, verdict: str = "", closed_at: str = "",
                remediation=(), final=None) -> dict:
    """`knowledge.propose`'s arguments for one incident: its point, keyed on the container, so a re-sweep is free; at `observed`,
    a draft until an analyst reviews it. The analyst's verdict and the close are what the sweep read of IRIS; the AI's final
    verdict is the verdict row's."""
    d = drafted if isinstance(drafted, dict) else {}
    pid = case_memory.precedent_point_id(case_id, iris_epoch, generation)
    fin = final if isinstance(final, dict) else {}
    key = str(d.get("recall_key") or "")
    point = {"kind": case_memory.KIND_OBSERVED, "iris_case_id": int(case_id), "rule_id": d.get("rule_id"),
             "summary": f"{key} verdict={fin.get('ai_final_verdict') or (d.get('decided') or {}).get('verdict') or ''}",
             **(d.get("identity") or {}), "tenant_id": str(tenant)}
    if verdict:
        point["analyst_verdict"] = verdict
    if closed_at:
        point["closed_at"] = closed_at
        if verdict:
            point["adjudicated_at"] = closed_at
    body = case_memory.record_body(pid, key, point)
    body[knowledge.CASE_PRECEDENT] = {**d, "case_id": int(case_id), "iris_epoch": str(iris_epoch or ""),
                                      "ai_final": {k: fin.get(k) for k in ("ai_final_verdict", "ai_final_by", "ai_final_conclusion")},
                                      "remediation": list(remediation or ())}
    return {"tenant": tenant, "kind": knowledge.PRECEDENT, "natural_key": case_memory.natural_key(pid), "body": body,
            "author": "feedback-collector", "attestation": knowledge.OBSERVED, "review_condition": knowledge.REVIEW_ON_CASE,
            "source_refs": [{"type": "case", "case_id": int(case_id), "iris_epoch": str(iris_epoch or ""),
                             "run_id": d.get("run_id") or ""}],
            "case_id": int(case_id), "iris_epoch": iris_epoch, "carry": list(case_memory.STAMP_FIELDS),
            "shapes": shape_keys(d.get("shape"))}


def _verdict_of(rec: dict, body: dict) -> tuple:
    point = body.get("point") if isinstance(body.get("point"), dict) else {}
    if point.get("analyst_verdict"):
        return str(point["analyst_verdict"]), "analyst"
    said = ((body.get(knowledge.CASE_PRECEDENT) or {}).get("ai_final") or {}).get("ai_final_verdict")
    return (str(said), "ai") if said else ("", "")


def simulated(body: dict) -> bool:
    """Simulation is an exclusion, never a feature for a hypothesis."""
    return any(part.get("sim_run_id")
               for part in (body, body.get("point"), body.get(knowledge.CASE_PRECEDENT)) if isinstance(part, dict))


def investigated(rec, tenant, shape) -> bool:
    """Only a human-closed case may seed the planner. Missing legacy context requires an exact detection."""
    body = rec.get("body") or {}
    point, prior = body.get("point") or {}, body.get(knowledge.CASE_PRECEDENT) or {}
    if (simulated(body) or rec.get("stored_tenant", tenant) != tenant or point.get("tenant_id") != tenant
            or not point.get("closed_at") or not point.get("analyst_verdict") or not rec.get("basis_case_id")):
        return False
    previous = prior.get("shape") or {}
    exact = bool(set(previous.get("detections") or ()) & set(shape.get("detections") or ()))
    for key in ("vendors", "entity_kinds"):
        left, right = previous.get(key), shape.get(key)
        if not (set(left) & set(right) if left and right else exact):
            return False
    return exact or bool(set(previous.get("playbooks") or ()) & set(shape.get("playbooks") or ()))


def candidates(tenant, records, held, *, own=None, shapes=()) -> dict:
    """The hypotheses these records offer a plan on these `shapes`: `{"seeds", "sources", "read", "incidents", "this_incident",
    "of_a_source_read", "left_out"}`, at most `SEEDS_MAX`, ordered by how often each stood across independent incidents. Records of
    one incident are one source: `held` is `knowledge.containers`, and the newest record speaks for it. This incident's own are not
    offered back. A seed's view holds no verdict and no case's value: `sources`, which does, is for measuring and enters no prompt."""
    wanted = set(shapes or ())
    seen_group, clusters, order = {}, [], []
    out = {"read": 0, "this_incident": 0, "of_a_source_read": 0}
    source_of: dict = {}
    for rec in records or []:
        body = rec.get("body") if isinstance(rec.get("body"), dict) else {}
        prec = body.get(knowledge.CASE_PRECEDENT)
        point = body.get("point") if isinstance(body.get("point"), dict) else {}
        if not isinstance(prec, dict) or str(point.get("tenant_id") or tenant) != str(tenant) or simulated(body):
            continue
        out["read"] += 1
        cid = rec.get("basis_case_id")
        group = f"incident:{int((held.get(int(cid)) or {}).get('container') or cid)}" if cid is not None else f"record:{rec['record_id']}"
        if own is not None and group == f"incident:{int(own)}":
            out["this_incident"] += 1
            continue
        if group in seen_group:
            out["of_a_source_read"] += 1
            continue
        seen_group[group] = 1
        reviewed = rec.get("attestation") in (knowledge.VERIFIED, knowledge.ADJUDICATED) or bool(
            point.get("analyst_verdict") and point.get("closed_at"))
        named = set(rec.get("shapes") or ()) & wanted if wanted else set(rec.get("shapes") or ())
        said, by = _verdict_of(rec, body)
        ref = knowledge.ref(rec["record_id"], rec.get("revision"))
        source_of[ref] = {"ref": ref, "record_id": rec["record_id"], "revision": rec.get("revision"), "verdict": said, "by": by}
        for row in prec.get("hypotheses") or []:
            if not isinstance(row, dict) or not str(row.get("claim_template") or "").strip():
                continue
            tokens, key, benign = _tokens(row["claim_template"]), str(row.get("key") or ""), bool(row.get("benign"))
            c = next((x for x in clusters if x["benign"] == benign and (key == x["key"] or _alike(tokens, x["tokens"]))), None)
            if c is None:
                c = {"key": key or claim_key(row["claim_template"]), "tokens": tokens, "benign": benign, "by_group": {},
                     "claim": row["claim_template"], "predicts": "", "refuted_if": ""}
                clusters.append(c)
            now = str(row.get("outcome") or "blank")
            was = c["by_group"].get(group)
            if was is None or _SAYS.get(now, 0) > _SAYS.get(was["outcome"], 0):
                c["by_group"][group] = {"outcome": now, "reviewed": reviewed, "ref": ref,
                                        "detection": any(n.startswith(PREFIX_DETECTION) for n in named),
                                        "playbook": any(n.startswith(PREFIX_PLAYBOOK) for n in named),
                                        "checks": [x.get("check") for x in row.get("deciding") or []
                                                   if isinstance(x, dict) and x.get("check")]}
            c["refuted_if"] = c["refuted_if"] or str(row.get("refuted_if") or "")
            c["predicts"] = c["predicts"] or str(row.get("predicts") or "")
    ranked = []
    for c in clusters:
        rows = list(c["by_group"].values())
        n = {o: sum(r["outcome"] == o for r in rows) for o in _SAYS}
        ranked.append((c, rows, n))
    ranked.sort(key=lambda x: (-x[2][hypotheses.STOOD], -(x[2][hypotheses.STOOD] + x[2][hypotheses.REFUTED]),
                               x[2][hypotheses.REFUTED], -sum(r["reviewed"] for r in x[1]), x[0]["key"]))
    top = ranked[:SEEDS_MAX]
    if len(top) == SEEDS_MAX and len({x[0]["benign"] for x in top}) == 1:
        other = next((x for x in ranked[SEEDS_MAX:] if x[0]["benign"] != top[0][0]["benign"]), None)
        if other:
            top[-1] = other
    seeds, kept = [], {}
    for i, (c, rows, n) in enumerate(top, 1):
        reviewed = sum(r["reviewed"] for r in rows)
        refs = list(dict.fromkeys(r["ref"] for r in rows))
        for r in refs:
            kept[r] = source_of[r]
        checks = list(dict.fromkeys(x for r in rows for x in r["checks"]))
        seeds.append({"tenant_id": str(tenant), "id": f"{hypotheses.SEED_PREFIX}{i}", "key": c["key"], "claim": c["claim"],
                      "benign": c["benign"], "predicts": c["predicts"], "refuted_if": c["refuted_if"],
                      "label": (f"{hypotheses.SEED_LABEL} · stood {n[hypotheses.STOOD]} of {len(rows)} independent incident(s), "
                                f"refuted {n[hypotheses.REFUTED]}, blank {n['blank']} · "
                                f"same detection {sum(r['detection'] for r in rows)}, same playbook {sum(r['playbook'] for r in rows)} · "
                                f"reviewed by an analyst {reviewed}, draft {len(rows) - reviewed}"),
                      "counts": {"incidents": len(rows), "stood": n[hypotheses.STOOD], "refuted": n[hypotheses.REFUTED],
                                 "blank": n["blank"], "reviewed": reviewed},
                      "decided_by_checks": checks[:CHECKS_SHOWN], "refs": refs[:REFS_SHOWN]})
    return {**out, "seeds": seeds, "sources": list(kept.values())[:SOURCES_KEPT], "incidents": len(seen_group),
            "left_out": max(0, len(ranked) - len(seeds))}
