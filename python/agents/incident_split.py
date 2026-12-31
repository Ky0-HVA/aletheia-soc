"""Split an incident by evidence, after its container's conclusion.

The incident's cases — its container and each case folded into it — are joined into groups by what ties them: a
causal edge K2 counted between two of their records (`causal_edges.census`), or an actor they share — an account
or a source address, as the fold reads them (`incident_keys.actors`). A group other than the container's is SPLIT
only when both hold:

  * no causal edge ties it to the rest, and K2 tested that: every stage its records and the rest's sit at was read,
    the two sides sit at two different stages, and no pair check between them went unread;
  * it names a different actor from the rest, or it lies farther than the fold's window (`incident_keys.WINDOW_S`)
    from the rest in event time.

A group K2 could not test is HELD, never split on a zero it did not read. A case an analyst reopened or closed is not
a member here: it left the incident by their hand; a case an analyst's merge tag joined (`joined`) stays with the container,
whatever the evidence: they are the last word in both directions. Pure: the split group's earliest-opened case becomes its
container, and the bridge applies it (`cep_iris_bridge.app._apply_split`).
"""
from __future__ import annotations

from agents import attack_chains, entity_scope, incident_keys

STATE = "split_proposal"
_ANSWERED = ("answered", "negative")
_OWN = ("this case", "member")


def _iso(s: float | None) -> str | None:
    return entity_scope.parse_ts(s).strftime("%Y-%m-%dT%H:%M:%SZ") if s is not None else None


def _gap(a: tuple, b: tuple) -> float | None:
    if None in a or None in b:
        return None
    return max(0.0, a[0] - b[1], b[0] - a[1])


def _tested(g: set, rest: set, case_of: dict, edges: dict) -> str:
    """"" when K2 tested the stages between the group and the rest, else why not."""
    stage_of = {ref: s.get("id") for s in edges.get("stages") or [] for ref in s.get("records") or []}
    tactic = {s.get("id"): s.get("tactic") for s in edges.get("stages") or []}
    gs = {stage_of[r] for r, c in case_of.items() if c in g and r in stage_of}
    rs = {stage_of[r] for r, c in case_of.items() if c in rest and r in stage_of}
    if not gs:
        return "its detections declare no kill-chain stage, so K2 joined none of them to anything"
    if not rs:
        return "the rest of the incident declares no kill-chain stage, so K2 joined nothing to it"
    if gs == rs and len(gs) == 1:
        return "it and the rest sit at one stage only, and K2 joins two stages, never two records of one"
    unread = sorted({x.get("stage") for x in edges.get("stage_checks") or []
                     if x.get("stage") in gs | rs and x.get("status") not in _ANSWERED})
    if unread:
        return f"the edge checks of stage(s) {', '.join(map(str, unread))} were not answered"
    gt, rt = {tactic.get(s) for s in gs}, {tactic.get(s) for s in rs}
    for p in edges.get("pairs") or []:
        if (p.get("from") in gt and p.get("to") in rt) or (p.get("from") in rt and p.get("to") in gt):
            left = sorted(c for c, v in (p.get("checks") or {}).items() if v.get("status") == "unread")
            if left:
                return f"between {p.get('from_name')} and {p.get('to_name')} the check(s) {', '.join(left)} went unread"
    return ""


def propose(container: int, own: dict, members: list, edges: dict | None, tenant: str = "",
            run_id: str = "", joined=()) -> dict:
    """`{run_id, container, groups, split, kept, held, why}` for one incident. `own` is the container's own alert,
    `members` each case folded into it as `{cid, alert}`, `edges` the K2 census on its verdict row (`edges` of
    `checks.census`). `split`: each group to move out, `{cases, container, actors, rest_actors, span, gap_s,
    different_actor, far, why}` — what the split returns of the container's work is attributed by `actors`, never
    one of `rest_actors`; `kept`: groups that stay (why), `held`: groups K2 could not test (why)."""
    window_s = incident_keys.WINDOW_S
    out = {"run_id": str(run_id or ""), "container": int(container), "window_s": int(window_s), "groups": 0,
           "split": [], "kept": [], "held": [], "why": ""}
    if not isinstance(edges, dict) or edges.get("error"):
        out["why"] = ("the edge round did not run: " + str((edges or {}).get("error") or "no K2 census on the "
                                                                                          "verdict row")
                      + " — no group is split on edges nobody read")
        return out
    alerts = {int(container): own if isinstance(own, dict) else {}}
    for m in members or []:
        if isinstance(m, dict) and str(m.get("cid") or "").isdigit() and int(m["cid"]) != int(container):
            alerts[int(m["cid"])] = m.get("alert") if isinstance(m.get("alert"), dict) else {}
    if len(alerts) < 2:
        out["why"] = "no case is folded into this incident"
        return out
    case_of = {}
    for r in edges.get("records") or []:
        if not isinstance(r, dict) or r.get("role") not in _OWN:
            continue
        cid = r.get("case_id") if isinstance(r.get("case_id"), int) else None
        case_of[r.get("ref")] = int(container) if r.get("role") == "this case" or cid is None else cid
    parent = {c: c for c in alerts}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    for c in joined or ():
        if int(c) in parent:
            union(int(container), int(c))
    linked = 0
    for p in edges.get("pairs") or []:
        for x in p.get("links") or []:
            if not (isinstance(x, dict) and x.get("counts")):
                continue
            a = case_of.get(((x.get("cause") or {}).get("record") or {}).get("ref"))
            b = case_of.get(((x.get("effect") or {}).get("record") or {}).get("ref"))
            if a in parent and b in parent and a != b:
                union(a, b)
                linked += 1
    who = {c: incident_keys.actor_set(dict(a, tenant_id=a.get("tenant_id") or tenant)) for c, a in alerts.items()}
    by_actor: dict = {}
    for c, vals in who.items():
        for v in vals:
            by_actor.setdefault(v, []).append(c)
    for cs in by_actor.values():
        for c in cs[1:]:
            union(cs[0], c)
    groups: dict = {}
    for c in alerts:
        groups.setdefault(find(c), set()).add(c)
    out["groups"] = len(groups)
    home = groups[find(int(container))]
    times = {c: entity_scope.event_seconds(a) for c, a in alerts.items()}

    def span(cs):
        ts = [times[c] for c in cs if times[c] is not None]
        return (min(ts), max(ts)) if ts else (None, None)

    for root, g in sorted(groups.items()):
        if g is home:
            continue
        rest = set(alerts) - g
        g_act, r_act = set().union(*(who[c] for c in g)), set().union(*(who[c] for c in rest))
        gap = _gap(span(g), span(rest))
        far = gap is not None and gap > int(window_s)
        different = bool(g_act and r_act)
        row = {"cases": sorted(g), "container": min(g), "actors": sorted(g_act), "rest_actors": sorted(r_act),
               "span": [_iso(x) for x in span(g)], "gap_s": int(gap) if gap is not None else None,
               "different_actor": different, "far": far}
        if not (different or far):
            out["kept"].append(dict(row, why=("it names no actor of its own" if not g_act else
                                              "the rest names no actor to differ from")
                                    + (f", and it is {int(gap)} s from the rest, within the window of {int(window_s)} s"
                                       if gap is not None else ", and it carries no event time to set apart")))
            continue
        untested = _tested(g, rest, case_of, edges)
        if untested:
            out["held"].append(dict(row, why=f"no causal edge is known, and none was tested: {untested}"))
            continue
        said = []
        if different:
            said.append(f"a different actor ({', '.join(sorted(g_act)) or '—'} against "
                        f"{', '.join(sorted(r_act)) or '—'})")
        if far:
            said.append(f"{int(gap)} s from the rest in event time, past the window of {int(window_s)} s")
        stages = sorted({t for c in g for t in attack_chains.tactics_of(alerts[c])})
        out["split"].append(dict(row, why="no causal edge to the rest of the incident (K2 tested its stages"
                                 + (f": {', '.join(stages)}" if stages else "") + ") and " + " and ".join(said)))
    out["why"] = (f"{len(groups)} group(s) by {linked} counting edge(s) and shared actors: {len(out['split'])} split, "
                  f"{len(out['kept'])} kept, {len(out['held'])} held")
    return out
