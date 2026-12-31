"""cep_iris_bridge main — consume detection topics → triage → IRIS case → Kira."""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
import re
import threading
import time
import uuid

import httpx
from fastapi import FastAPI

from agents import (attack_chains, case_commands, conclusion_request, crown_jewels, entity_scope, entity_table, host_key, incident_keys, infrastructure,
                    case_literals, content, iris_enrich, knowledge_block, known_env, mcp_client, playbooks, task_kind)
from cep_iris_bridge import unfinished
from cep_iris_bridge import enrich as enricher
from cep_iris_bridge import container_verdict, data_path, forecast, priority, regrowth, score_evidence, score_fold, seen_actions, ueba_cache
from _common import attack_tactics, cache, decision_stamp, grouping_policy, last_good
from _common.whole import capped

log = logging.getLogger("aletheia.cep_iris_bridge")

CASE_NAME_MAX = int(os.getenv("BRIDGE_CASE_NAME_MAX", "120"))
SELF_MONITOR_TENANTS = {t.strip() for t in
                        os.getenv("SELF_MONITOR_TENANTS", "sys").split(",") if t.strip()}
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

KAFKA   = os.getenv("KAFKA_BROKERS", "redpanda.aletheia.svc.cluster.local:9092")
TOPICS  = os.getenv("BRIDGE_TOPICS", "soc-cep-alerts,soc-sigma-alerts,soc-anomaly-alerts,soc-ti-alerts,soc-hunt-alerts").split(",")
HUNT_TOPIC = os.getenv("HUNT_ALERT_TOPIC", "soc-hunt-alerts")
GROUP   = os.getenv("BRIDGE_GROUP", "cep-iris-bridge")
TORA_URL = os.getenv("TORA_URL", "http://tora-agent.aletheia.svc.cluster.local:8080")
KIRA_URL = os.getenv("KIRA_URL", "http://kira-agent.aletheia.svc.cluster.local:8080")


def _threshold_for(kind: str) -> int:
    """The burst threshold of an actor kind (`incident_keys.ACTOR_KINDS`, the only kinds `_maybe_campaign`'s burst
    reaches; a host or a destination only links, playbook §3.7), else the policy's `campaign_threshold`."""
    pol = grouping_policy.current()
    return pol.campaign_threshold_by_kind.get(kind, pol.campaign_threshold)


CAMPAIGN_EVIDENCE_CALLS = int(os.getenv("CAMPAIGN_EVIDENCE_CALLS", "5"))
CLOSED_CASE_TTL_S  = int(os.getenv("BRIDGE_CLOSED_CASE_TTL_S", "60"))
CAMPAIGN_LINK_KINDS = ("hostname", "dst_ip")
SWARM_PROFILE_TTL_S = 300
CAMPAIGN_LINK_RETRY_MAX = int(os.getenv("CAMPAIGN_LINK_RETRY_MAX", "2000"))
CAMPAIGN_LINK_RETRY_S = int(os.getenv("CAMPAIGN_LINK_RETRY_S", "21600"))
_CAMPAIGN_CLOSED: set = set()
_UNCOVERED_SAID: dict = {}
_GROUP_UNREAD: set = set()
_GROUP_LAGGING: set = set()
_LANE_RUNS: list = []
_LANE_HELD: dict = {}
_SWARM_SAID: dict = {}
SWARM_REPORT_EVERY_S = 900
_STALL_SAID: dict = {}
BRIDGE_RECONCILE_SECS  = int(os.getenv("BRIDGE_RECONCILE_SECS", "20"))
BRIDGE_RECONCILE_CASES = int(os.getenv("BRIDGE_RECONCILE_CASES", "300"))
BRIDGE_RECONCILE_STALE_SWEEPS = int(os.getenv("BRIDGE_RECONCILE_STALE_SWEEPS", "4"))
BRIDGE_SEED_BACKFILL   = int(os.getenv("BRIDGE_SEED_BACKFILL", "20"))
BRIDGE_CORRELATE_BACKFILL = int(os.getenv("BRIDGE_CORRELATE_BACKFILL", "20"))
BRIDGE_KIRA_MAX_INFLIGHT   = int(os.getenv("BRIDGE_KIRA_MAX_INFLIGHT", "2"))
BRIDGE_KIRA_MAX_ATTEMPTS   = int(os.getenv("BRIDGE_KIRA_MAX_ATTEMPTS", "3"))
BRIDGE_KIRA_ACCEPT_GRACE_S = 30.0
_PQ: dict = {}
_PQ_LAST: dict = {"by_id": {}, "order": [], "waiting": [], "aging": {}}


_KE_NOT_TRIAGED = {"triage": "not_triaged", "reason": "a known-environment pass filed this detection as an IRIS "
                   "Alert; TORA was not asked"}

_STATE = {"received": 0, "retried": 0, "retry_held": 0, "retry_closed": 0, "cases": 0, "escalated": 0, "promoted": 0, "campaigns": 0,
          "received_by_topic": {t.strip(): 0 for t in TOPICS if t.strip()},
          "hunt_untriaged": 0,
          "triage_failed": 0,
          "campaign_absorbed": 0, "deduped": 0, "reconciled": 0, "kira_dispatched": 0,
          "kira_dispatch_rejected": 0, "kira_dispatch_unknown": 0,
          "kira_dispatch_failed": 0, "kira_running": [],
          "recurrence_after_close": 0, "started": time.time(),
          "dropped_self_monitor": 0, "self_monitor_lookback_unavailable": 0,
          "dropped_stale": 0, "dropped_no_tenant": 0, "unfinished": unfinished.STATE,
          "campaign_close_failed": 0, "alert_unreadable": 0,
          "case_create_failed": 0,
          "unmapped_tenant": {},
          "identity_waits": 0, "identity_waiting": "",
          "board_unreadable": 0,
          "state_write_failed": 0, "state_unread": 0,
          "state_paused": 0,
          "stamp_failed": 0, "stamp_error": "",
          "sweep_waited": 0,
          "sweep_skipped": 0,
          "campaign_merged": 0,
          "precedent_recalled": 0, "precedent_noted": 0,
          "campaign_summary_deferred": 0,
          "absorbed_indexed": 0, "absorbed_index_full": 0, "linked": 0, "link_failed": 0, "link_over_cap": 0,
          "link_unmeasured": 0,
          "link_queued": 0, "link_retried": 0, "link_recovered": 0, "link_dropped": 0, "link_error": "",
          "kb_moved": 0, "kb_move_failed": 0, "kb_move_queued": 0, "kb_move_retried": 0, "kb_move_dropped": 0, "kb_move_error": "",
          "host_key": {b: 0 for b in (*host_key.BASES, "none")},
          "tora_fp": 0,
          "contributing_events_unstored": 0,
          "ke_evaluated": 0, "ke_matched": 0, "ke_pass": 0, "ke_fail": 0, "ke_unverified": 0,
          "ke_failed": 0,
          "pq_opened_without_signals": 0, "pq_recorded_band_sweeps": 0, "pq_held_at_create": 0,
          "pq_signals": priority.STATE,
          "address_binding": enricher.ADDRESS_STATE,
          "pq_ranked": 0, "queue_unread": 0, "queue_absent": 0,
          "lifecycle_unread": 0, "lifecycle_recorded": 0, "unfolded": 0, "fold_refused_reopened": 0,
          "manual_recorded": 0,
          "dedup_redelivered": 0, "dedup_declined": 0,
          "dedup_linked": 0,
          "iris_alerts": {"verified": False,
                          "filed": {"known_env": 0, "tora_fp": 0},
                          "failed": {"known_env": 0, "tora_fp": 0}, "last_error": "", "held_p3": 0},
          "requests": {"pending": 0, "accepted": 0, "served": 0, "unserved": 0, "exhausted": 0, "superseded": 0,
                       "agent_uids_known": False, "by_source": {s: 0 for s in ("addressed_task", "grammar", "reopen",
                                                                               "assigned_case")}},
          "swarm_formed": 0, "swarm_escaped": 0, "swarm_lane_runs": 0, "swarm_lane_held": 0, "swarm_reports": 0,
          "grown_unconcluded": 0,
          "umbrella_aged": 0, "umbrella_aged_failed": 0,
          "link_all_incidents": 0, "link_all_linked": 0, "link_all_pending": 0,
          "link_group_leaders": 0, "link_group_members": 0, "link_group_left": 0, "link_group_reported": 0,
          "link_group_held": 0, "link_group_failed": 0, "link_group_settling": 0,
          "outbreak_edges": 0, "outbreak_folded": 0, "outbreak_linked": 0,
          "host_linked": {"same_host_unproven": 0, "untriaged": 0, "outside_noise": 0, "host_shared": 0,
                          "unstable_host_key": 0},
          "actor_linked": {"G1": 0, "G2": 0, "G3": 0, "G4": 0, "G5": 0, "G6": 0, "G8": 0, "C1": 0},
          "g5_markers": {"repointed": 0, "dropped": 0}, "fold_refused_apart": 0,
          "incidents_merged": 0, "reopen_proposed": 0, "merges_applied": 0, "splits_applied": 0,
          "decisions_refused": 0, "decisions_retried": 0, "tag_merges_applied": 0, "tag_merges_refused": 0,
          "late_carry": {"waiting": 0, "moved": 0, "gave_up": 0}, "split_returned": 0, "split_not_returned": 0,
          "split_return_owed": 0,
          "data_path": None}
_LIFECYCLE: dict = {"at": 0.0, "by_id": None}
_EPOCHS: dict = {}
_INPROGRESS_SEEN: dict = {}
_KIRA_INFLIGHT: dict = {}
_KIRA_ADMIT = threading.Lock()
_SWEEP_LOCK = threading.Lock()
_REQUESTS: dict = {"uids": {}, "known": False, "unrecorded": {}}
_REQUEST_RUNS: set = set()
BRIDGE_REQUESTER_LOOKUPS = int(os.getenv("BRIDGE_REQUESTER_LOOKUPS", "10"))
BRIDGE_REQUESTS_PER_RUN = 3

UEBA_TOPIC = os.getenv("UEBA_TOPIC", "soc-ueba-signals")
UEBA_TTL_S = int(os.getenv("UEBA_TTL_S", "3600"))
UEBA_PROMOTE_THRESHOLD = int(os.getenv("UEBA_PROMOTE_THRESHOLD", "30"))
_UEBA_CACHE: dict = {}


def _kafka_conf(group: str) -> dict:
    return {
        "bootstrap.servers": KAFKA,
        "group.id": group,
        "auto.offset.reset": "earliest",
        "security.protocol": os.getenv("KAFKA_SECURITY_PROTOCOL", "SASL_SSL"),
        "sasl.mechanism": "SCRAM-SHA-256",
        "sasl.username": os.getenv("KAFKA_USER", ""),
        "sasl.password": os.getenv("KAFKA_PASSWORD", ""),
        "ssl.ca.location": os.getenv("KAFKA_CA", "/etc/ssl/aletheia-ca/ca.crt"),
    }


class _StoreDown(RuntimeError):
    """The case state store did not answer for a case this bridge needs it for (design §2.5): an alert
    waits in Kafka, a case waits for the next sweep — neither is read as having no record."""


class _Held(RuntimeError):
    """The alert's tenant has no IRIS customer of its own (A6-07): nothing was made in IRIS and the alert waits
    in the case state store as `unmapped` — handled, so its offset is stored."""


def _hold(tenant: str, got: dict, what: str):
    by = _STATE["unmapped_tenant"]
    by[tenant] = by.get(tenant, 0) + 1
    log.error("[bridge] UNMAPPED_TENANT tenant=%s: no %s made — %s. The alert waits in the case state store "
              "(`case_alert`, state unmapped); bind the tenant's IRIS customer in the registry (make tenant-iris-bind)", tenant,
              what, got.get("error"))
    raise _Held(got.get("error") or f"tenant {tenant!r} has no IRIS customer")


BRIDGE_STATE_PROBE_S = float(os.getenv("BRIDGE_STATE_PROBE_S", "5"))
BRIDGE_WRITER_BUILD_REREAD_S = 10.0


def _writer_build(ready=None) -> str:
    """Why iris-mcp cannot write this bridge's decisions now, "" when it reports this bridge's own build with the
    store's readiness (`ready`, asked here when not given). One build writes decisions: iris-mcp refuses a stamp of
    another build, and while this is not empty no stamp is made in this process, the consumer takes no alert, the
    sweep takes no step, and /health shows it as `build_wait`. `decision_stamp.writer_heard` keeps it and says each
    change once (`ONE_BUILD_WAIT` with both builds, then `ONE_BUILD_OK`)."""
    return decision_stamp.writer_heard("iris-mcp", iris_enrich.case_state_ready() if ready is None else ready)


def _consumer():
    try:
        from confluent_kafka import Consumer, TopicPartition
    except Exception as e:
        log.error("[bridge] confluent_kafka unavailable: %r — consumer disabled", e)
        return
    conf = dict(_kafka_conf(GROUP), **{"enable.auto.offset.store": False})
    stamps = decision_stamp.failures()[0]

    def waited_out() -> int:
        """The stamp failures of a wait that has ended, on any thread: shown, and no reason to pause again."""
        unmade = decision_stamp.failures()
        if unmade[0] != stamps:
            _STATE["stamp_failed"] += unmade[0] - stamps
            _STATE["stamp_error"] = unmade[1]
        return unmade[0]
    while True:
        try:
            while _writer_build():
                time.sleep(BRIDGE_STATE_PROBE_S)
            c = Consumer(conf)
            c.subscribe([t.strip() for t in TOPICS if t.strip()])
            log.info("[bridge] consuming %s @ %s", TOPICS, KAFKA)
            paused, probe_at, stamps = None, 0.0, waited_out()
            ask_at = time.monotonic() + BRIDGE_WRITER_BUILD_REREAD_S
            while True:
                if paused is not None:
                    late = c.poll(1.0)
                    if late is not None and not late.error():
                        back = TopicPartition(late.topic(), late.partition(), late.offset())
                        c.pause([back])
                        c.seek(back)
                        paused = [*paused, back]
                    if time.monotonic() >= probe_at:
                        probe_at = time.monotonic() + BRIDGE_STATE_PROBE_S
                        ready = iris_enrich.case_state_ready()
                        _writer_build(ready)
                        if isinstance(ready, dict) and ready.get("ready") is True and not decision_stamp.cannot():
                            c.resume(paused)
                            log.warning("[bridge] case state store answers again — alerts resume")
                            paused, ask_at, stamps = None, time.monotonic() + BRIDGE_WRITER_BUILD_REREAD_S, waited_out()
                    continue
                msg, down = None, None
                if time.monotonic() >= ask_at:
                    ask_at = time.monotonic() + BRIDGE_WRITER_BUILD_REREAD_S
                    down = _writer_build() or None
                if down is None:
                    try:
                        _drain_retries()
                    except Exception as e:            # noqa: BLE001 (a retry pass never stops the consumer)
                        log.warning("[bridge] retry pass failed: %r", e)
                    msg = c.poll(1.0)
                if msg is not None and msg.error():
                    msg = None
                if msg is not None:
                    alert, topic = {}, msg.topic() or ""
                    try:
                        alert = unfinished.read(msg.value())
                        down = unfinished.refused(msg, alert, _handle(alert, topic=topic)[0])
                    except _StoreDown as e:
                        down = str(e)
                    except (_Held, decision_stamp.StampFailed):
                        pass
                    except Exception as e:            # noqa: BLE001 — a row holds it, or it is delivered again
                        down = unfinished.kept(msg, alert, "hunt" if topic == HUNT_TOPIC else "detection", e)
                unmade = decision_stamp.failures()
                if unmade[0] != stamps:
                    _STATE["stamp_failed"] += unmade[0] - stamps
                    _STATE["stamp_error"], stamps = unmade[1], unmade[0]
                    down = f"a decision stamp was not made or not taken ({unmade[1]})" + (f"; {down}" if down else "")
                if down is not None:
                    paused = c.assignment()
                    c.pause(paused)
                    if msg is not None:
                        c.seek(TopicPartition(msg.topic(), msg.partition(), msg.offset()))
                    _STATE["state_paused"] += 1
                    log.warning("[bridge] alerts PAUSED: the case state store cannot record a case (%s) — "
                                "this alert is delivered again once it answers", down)
                    continue
                if msg is not None:
                    c.store_offsets(message=msg)
        except Exception as e:
            log.warning("[bridge] consumer loop error: %r — retry in 10s", e)
            time.sleep(10)


def _ueba_consumer():
    """Background thread — soc-ueba-signals → in-process TTL promotion cache."""
    try:
        from confluent_kafka import Consumer
    except Exception as e:
        log.error("[ueba] confluent_kafka unavailable: %r — promotion disabled", e)
        return
    conf = _kafka_conf("cep-iris-bridge-ueba")
    while True:
        try:
            c = Consumer(conf)
            c.subscribe([UEBA_TOPIC])
            log.info("[ueba] consuming %s", UEBA_TOPIC)
            while True:
                msg = c.poll(1.0)
                if msg is None or msg.error():
                    continue
                try:
                    sig = json.loads(msg.value())
                    ent = sig.get("entity_value")
                    tenant = str(sig.get("tenant_id") or "").strip()
                    if ent and not tenant:
                        log.warning("[ueba] signal on %s names no tenant_id — not cached", ent)
                    elif ent:
                        reasons = sig.get("reasons") if isinstance(sig.get("reasons"), list) else []
                        score = int(sig.get("ueba_deviation", 0))
                        now = time.time()
                        expiry = now + UEBA_TTL_S
                        also = {"user": incident_keys.PERSON_KINDS, "src_ip": ("src_hostname",)}
                        names = {str(ent)} | {str(sig[k]) for k in also.get(
                            str(sig.get("entity_kind") or "").strip().lower(), ()) if sig.get(k)}
                        for name in names:
                            ueba_cache.merge(
                                _UEBA_CACHE, tenant, name, score, expiry,
                                [str(r) for r in reasons], now=now,
                            )
                except Exception as e:
                    log.debug("[ueba] bad signal: %r", e)
        except Exception as e:
            log.warning("[ueba] consumer loop error: %r — retry in 10s", e)
            time.sleep(10)


def _ueba_promote(tenant: str, alert: dict) -> None:
    """Bump a Medium alert to High when its entity has a live UEBA deviation."""
    try:
        if int(alert.get("severity_id", 0) or 0) != 3:
            return
    except (TypeError, ValueError):
        return
    now = time.time()
    for ent in (alert.get("user_key") or alert.get("user_name"), alert.get("hostname"), alert.get("src_ip"), alert.get("device_ip")):
        if not ent:
            continue
        hit = _UEBA_CACHE.get((tenant, str(ent)))
        if hit and hit[1] > now and hit[0] >= UEBA_PROMOTE_THRESHOLD:
            reasons = hit[2] if len(hit) > 2 else []
            alert["severity_id"] = 4
            alert.setdefault("aletheia", {})["ueba_promoted"] = {
                "entity": ent, "deviation": hit[0], "reasons": reasons}
            _STATE["promoted"] += 1
            log.info("[ueba] promoted Medium→High: tenant=%s entity=%s dev=%s reasons=%s",
                     tenant, ent, hit[0], reasons)
            return


BRIDGE_IDENTITY_REREAD_S = float(os.getenv("BRIDGE_IDENTITY_REREAD_S", "10"))
_IDENTITY: dict = {"at": 0.0, "ok": None}


def _identity_ready() -> bool:
    """Whether Kira may be dispatched (design G7): kira, tora and vera each act under a ready IRIS key, and the
    case state store answers. While not, no run starts and no attempt is counted — an identity fault would
    otherwise spend every case's attempts and leave them EXHAUSTED — and `IRIS_IDENTITY_WAIT` is logged each
    time what is waited for changes. Read at most every BRIDGE_IDENTITY_REREAD_S."""
    now = time.monotonic()
    if _IDENTITY["ok"] is not None and now - _IDENTITY["at"] < BRIDGE_IDENTITY_REREAD_S:
        return bool(_IDENTITY["ok"])
    ids, store = iris_enrich.identity_state(), iris_enrich.case_state_ready()
    roles = ids.get("roles") if isinstance(ids, dict) else None
    if isinstance(roles, dict):
        waiting = [f"{r} {(roles.get(r) or {}).get('state') or 'unknown'}" for r in ("kira", "tora", "vera")
                   if (roles.get(r) or {}).get("state") != "ready"]
    else:
        waiting = [f"identity unread ({ids.get('error') if isinstance(ids, dict) else ids})"]
    if not (isinstance(store, dict) and store.get("ready") is True):
        waiting.append(f"store {(store or {}).get('reason') or (store or {}).get('error') or 'not ready'}"
                       if isinstance(store, dict) else f"store unread ({store})")
    said = "; ".join(waiting)
    if said != _STATE["identity_waiting"]:
        log.warning("[bridge] IRIS_IDENTITY_WAIT %s", f"{said} — Kira is not dispatched and no attempt is counted"
                    if said else "over — the agents' accounts are ready and the store answers")
        _STATE["identity_waiting"] = said
    if said:
        _STATE["identity_waits"] += 1
    _IDENTITY.update(at=now, ok=not said)
    return not said


def _dispatch_kira(case_id: int, alert: dict, tenant: str, q: dict | None = None,
                   requests: list | None = None, idle: bool = False) -> bool:
    """Start one Kira run for this case, or do nothing — the only way a run starts.

    Three sites dispatched and each kept its own books: case creation checked the slot and never
    counted the attempt, the campaign umbrella checked and recorded nothing, and only the reconcile
    sweep did both. So an umbrella ran beside whatever held the single slot, and the sweep — which
    skips a case only while it is in `_KIRA_INFLIGHT` — saw nothing in flight and could start it
    again: two plans write two `[VERA] deep dive` tasks, and the one whose run lost is never closed.
    The slot is held here, where the run is admitted; the attempt is the `dispatched` transition, with
    the band it ran in (`q`, the case's entry in the store's queue) and where it waits if it fails.

    `requests` (design G9): the analysts' requests this run serves, recorded `dispatched` with the run before
    Kira is asked — Kira reads them from the store — and handed back if it is not; such a run is `redo`, and
    its transition names them, so it costs the case's request quota, never its automatic attempts.

    An automatic run of the swarm lane starts only on its turn (`priority.swarm_turn`; `idle`: the
    sweep found no impact case to take the slot); an analyst's request is never held by a lane."""
    cid = int(case_id or 0)
    q = q if isinstance(q, dict) else {}
    if not _identity_ready():
        return False
    if time.time() < float(_STATE.get("kira_lanes_open_until") or 0):
        return False
    lane = priority.lane(q if q.get("band") else (alert or {}).get("priority"))
    if lane == priority.SWARM_LANE and not requests:
        held = priority.swarm_turn(_LANE_RUNS, time.time(), idle)
        if held:
            _LANE_HELD[cid] = held
            _STATE["swarm_lane_held"] += 1
            return False
    with _KIRA_ADMIT:
        if cid in _KIRA_INFLIGHT or len(_KIRA_INFLIGHT) >= BRIDGE_KIRA_MAX_INFLIGHT:
            return False
        _KIRA_INFLIGHT[cid] = time.monotonic()
    dispatch_id = uuid.uuid4().hex
    tried = int(q.get("attempts") or 0)
    if requests:
        took = iris_enrich.request_state(cid, list(requests), "dispatched", dispatch_id=dispatch_id)
        if not isinstance(took, dict) or took.get("error") or not took.get("recorded"):
            _KIRA_INFLIGHT.pop(cid, None)
            if not isinstance(took, dict) or took.get("error"):
                _STATE["state_write_failed"] += 1
                log.warning("[bridge] case %s: its requests %s could not be handed to a run (%s) — asked again "
                            "next sweep", cid, requests, took.get("error") if isinstance(took, dict) else took)
            return False
        requests = list(took.get("request_ids") or requests)
    if not _post_kira(cid, dispatch_id, "redo" if requests else "initial" if not tried else "reconcile"):
        _KIRA_INFLIGHT.pop(cid, None)
        if requests:
            iris_enrich.request_state(cid, requests, "pending", reason_code="infra", dispatch_id=dispatch_id)
        return False
    said = _pq_said(q, alert)
    if q.get("band"):
        rank = {"band": q["band"], "score": q.get("score"),
                "reasons": list(q.get("reasons") or []) + ([f"aged from {q['scored']}"] if q.get("aged") else [])}
    else:
        rank = alert.get("priority") if isinstance(alert, dict) else None
    if not requests:
        _LANE_RUNS.append((time.time(), priority.SWARM_IDLE if idle and lane == priority.SWARM_LANE else lane))
        del _LANE_RUNS[:-64]
        _STATE["swarm_lane_runs"] += lane == priority.SWARM_LANE
    _transition(cid, "dispatched", dispatch_id, said, rank=rank,
                queue_pos=max(int(_STATE.get("max_open_cid") or 0), cid),
                **({"source_request": ",".join(requests)} if requests else {}))
    if requests:
        _REQUEST_RUNS.add(cid)
        log.info("[bridge] scheduled Kira for case %s to serve request(s) %s (%s, dispatch %s, inflight=%d/%d)",
                 cid, requests, said, dispatch_id, len(_KIRA_INFLIGHT), BRIDGE_KIRA_MAX_INFLIGHT)
        return True
    log.info("[bridge] scheduled Kira for case %s (attempt %d, %s, dispatch %s, inflight=%d/%d)",
             cid, tried + 1, said, dispatch_id, len(_KIRA_INFLIGHT), BRIDGE_KIRA_MAX_INFLIGHT)
    _pq_note_dispatch(cid, tried + 1, said)
    return True


def _transition(cid: int, state: str, dispatch_id: str = "", detail: str = "", decided: dict | None = None,
                **queue) -> bool:
    """One lifecycle transition of a case into the store (`queue`: a dispatch's `rank` and `queue_pos`; `decided`: the
    stamp of a grouping transition, `decision_stamp.GROUPING_TRANSITIONS`); a refusal is counted and said, never
    raised."""
    got = iris_enrich.record_transition(int(cid), state, dispatch_id, detail, decided=decided, **queue)
    if isinstance(got, dict) and got.get("recorded"):
        return True
    _STATE["state_write_failed"] += 1
    log.warning("[bridge] case %s: transition %s NOT recorded (%s) — Kira's queue does not count it", cid,
                state, (got or {}).get("error") if isinstance(got, dict) else got)
    return False


def _dispatch_new(cid: int, alert: dict, tenant: str) -> bool:
    """A case just opened takes a free slot only at the head of Kira's queue: the store's queue,
    asked of it and the cases the last sweep left waiting. A slot freed between two sweeps went to whatever
    case opened next, so a P3 opened then passed a P1 that was waiting; the sweep fills it in queue order
    instead, and does so too when the store cannot answer."""
    if len(_KIRA_INFLIGHT) >= BRIDGE_KIRA_MAX_INFLIGHT:
        return False
    refs = [r for r in _PQ_LAST["waiting"] if r["case_id"] != int(cid) and r["case_id"] not in _KIRA_INFLIGHT]
    got = iris_enrich.case_queue(refs + [{"case_id": int(cid)}])
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("order"), list):
        _STATE["queue_unread"] += 1
        log.warning("[bridge] case %s left to the sweep: Kira's queue could not be read (%s)", cid,
                    got.get("error") if isinstance(got, dict) else got)
        return False
    order = got["order"]
    if not order or int(order[0]["case_id"]) != int(cid):
        _STATE["pq_held_at_create"] += 1
        log.info("[bridge] case %s left to the sweep: %s", cid, f"#{order[0]['case_id']} is ahead of it in "
                 f"Kira's queue" if order else "Kira's queue holds no record of it")
        return False
    return _dispatch_kira(cid, alert, tenant, order[0])


def _pq_said(q: dict, alert: dict) -> str:
    """The band a run is dispatched in and how long its case waited, for the log line and the case."""
    def dur(s):
        s = int(s)
        return f"{s // 3600}h{s % 3600 // 60:02d}m" if s >= 3600 else f"{s // 60}m{s % 60:02d}s"
    if q.get("band"):
        aged = f", aged from {q['scored']}" if q.get("aged") else ""
        return f"band {q['band']}{aged}, waited {dur(q.get('waited_s') or 0)} ({q.get('since')})"
    rec = alert.get("priority") if isinstance(alert, dict) and isinstance(alert.get("priority"), dict) else {}
    return f"band {rec['band']} at open" if rec.get("band") else "no band recorded"


def _pq_note_dispatch(cid: int, attempt: int, said: str) -> None:
    """The case says which band its run was dispatched in and how long it waited."""
    aging = _PQ_LAST.get("aging") or {}
    ages = (f"a case waiting {aging['P3'] / 3600:g} h in P3 moves to P2, and {aging['P2'] / 3600:g} h more in "
            f"P2 to P1" if aging.get("P3") and aging.get("P2") else "a waiting case moves up a band as it ages")
    try:
        iris_enrich.add_timeline_event(
            int(cid), f"Automated investigation attempt {attempt} dispatched — {said}",
            time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            f"**Queue:** {said}.  \n"
            f"**Order:** the highest band first (P1, P2, P3), oldest first within a band, umbrellas "
            f"before single detections; {ages}. The band's reasons are in the alert the platform recorded "
            f"for this case (`priority`), and in its `dispatched` transition.")
        iris_enrich.summary_append(int(cid), [{"kind": "dispatch", "attempt": attempt,
                                               "of": BRIDGE_KIRA_MAX_ATTEMPTS, "queue": said}])
    except Exception as e:                                            # noqa: BLE001
        log.info("[bridge] could not record the dispatch on case %s (%r)", cid, e)


def _post_kira(case_id: int, dispatch_id: str, trigger: str) -> bool:
    """Dispatch to Kira /orchestrate, which registers the run and answers 202 at once (409: the case
    is already running there). A connect failure means Kira is genuinely unreachable → record it on the
    case so the stall is visible instead of silent, and return False.

    The request names the case, the run and why it runs — never the alert or the tenant: Kira reads
    both from the case state store (`case_record`), which a request cannot change."""
    if not case_id:
        return False
    target = _absorb_target(case_id)
    if target and int(target) != int(case_id):
        log.info("[bridge] NOT dispatching Kira for case %s — superseded by campaign %s", case_id, target)
        return False
    def _mark_stalled(why: str, kind: str) -> None:
        """Say on the CASE that nothing is working it. One owner for both failure modes: a refused
        dispatch and an unreachable Kira leave the analyst in the same position, and only one of
        them used to say so. The note is refreshed in place on every failure; the Summary gets one
        platform line per kind of failure, not one per sweep while Kira stays down."""
        try:
            iris_enrich.add_note(case_id, "Kira — Dispatch Error",
                                 f"# Kira dispatch failed\n\n{why}\n\n"
                                 f"**This case can be worked manually now** — the Summary brief, the "
                                 f"Tasks-tab IR checklist and the raw evidence do not depend on the "
                                 f"agents. The reconcile loop retries the dispatch every sweep; "
                                 f"once Kira accepts, the case gets at most "
                                 f"{BRIDGE_KIRA_MAX_ATTEMPTS} run(s) in total, then waits for an "
                                 f"analyst.")
            if _STALL_SAID.get(int(case_id)) != kind and iris_enrich.summary_append(
                    case_id, [{"kind": "dispatch_error", "reason": why}]):
                _STALL_SAID[int(case_id)] = kind
        except Exception as note_err:                                   # noqa: BLE001
            log.error("[bridge] case %s: dispatch failed AND the case could not be marked — the "
                      "stall is now INVISIBLE to the analyst: %r", case_id, note_err)

    try:
        r = httpx.post(f"{KIRA_URL}/orchestrate",
                       json={"case_id": case_id, "dispatch_id": dispatch_id, "trigger": trigger},
                       timeout=httpx.Timeout(connect=3, read=5, write=5, pool=5))
    except (httpx.ConnectError, httpx.ConnectTimeout) as e:
        log.warning("[bridge] kira UNREACHABLE for case %s: %r", case_id, e)
        _mark_stalled(f"The bridge could not reach Kira (`{KIRA_URL}`): `{e}`.", "unreachable")
        _STATE["kira_dispatch_failed"] = _STATE.get("kira_dispatch_failed", 0) + 1
        return False
    except httpx.HTTPError as e:
        log.warning("[bridge] kira gave no answer for case %s within the client budget (%r)",
                    case_id, e)
        _STATE["kira_dispatch_unknown"] = _STATE.get("kira_dispatch_unknown", 0) + 1
        return True
    if r.status_code == 409:
        log.info("[bridge] kira is already running case %s", case_id)
        return True
    if r.status_code == 503:
        try:
            body = r.json()
        except ValueError:
            body = {}
        if isinstance(body, dict) and body.get("error") == "lanes_open":
            wait = float(body.get("retry_after_s") or 60)
            _STATE["kira_lanes_open_until"] = time.time() + wait
            _STATE["kira_dispatch_deferred"] = _STATE.get("kira_dispatch_deferred", 0) + 1
            log.warning("[bridge] kira has no LLM lane for %.0fs (breakers %s, last failure %s) — case %s and "
                        "the rest of the queue wait, no attempt spent", wait, body.get("breakers"),
                        body.get("last_failure"), case_id)
            return False
    if r.status_code >= 400:
        log.warning("[bridge] kira REFUSED case %s: HTTP %s", case_id, r.status_code)
        _mark_stalled(f"Kira refused the dispatch with **HTTP {r.status_code}**.",
                      f"refused HTTP {r.status_code}")
        _STATE["kira_dispatch_rejected"] = _STATE.get("kira_dispatch_rejected", 0) + 1
        return False
    _STATE["kira_dispatched"] = _STATE.get("kira_dispatched", 0) + 1
    _STALL_SAID.pop(int(case_id), None)
    return True


def _age_over(at: dt.datetime) -> int | None:
    """The age in days of an alert raised at `at` when it is past the policy's `case_max_age_days`, None when it is not:
    a detection older than that describes something already over, for retro-hunt on the lake, not the live queue."""
    age_d = (dt.datetime.now(dt.timezone.utc) - at).days
    return age_d if age_d > grouping_policy.current().case_max_age_days else None


def _alert_time(alert: dict) -> dt.datetime | None:
    """The alert's event time as an aware UTC datetime (`entity_scope.event_time`, the field order and the parsing
    the agents bound their search windows by); None when no producer supplied one."""
    t = entity_scope.event_time(alert)
    return t.replace(tzinfo=dt.timezone.utc) if t is not None else None


def _lifecycle() -> dict | None:
    """Every IRIS case's lifecycle as the store holds it, by id (`iris_enrich.case_lifecycle`), polled at
    most every CLOSED_CASE_TTL_S — None when it could not be read. The poll records what IRIS shows first
    (closes, reopens, deletions): this bridge is the store's one observer of IRIS. A failed read is held
    too, so an outage is not asked again by every alert of a burst."""
    now = time.time()
    if now - _LIFECYCLE["at"] < CLOSED_CASE_TTL_S:
        return _LIFECYCLE["by_id"]
    try:
        got = iris_enrich.case_lifecycle(None, {str(c): e for c, e in _EPOCHS.items()}, not decision_stamp.cannot())
    except Exception as e:   # noqa: BLE001 — a suppression guard must never take the pipeline down
        got = {"error": repr(e)}
    by_id = None
    if isinstance(got, dict) and not got.get("error") and isinstance(got.get("cases"), list):
        by_id = {int(e["case_id"]): e for e in got["cases"] if isinstance(e, dict) and e.get("case_id")}
        for cid in [c for c in _EPOCHS if c not in by_id]:
            _EPOCHS.pop(cid, None)
        for cid, e in by_id.items():
            if e.get("recorded"):
                _KIND[cid] = str(e.get("kind") or "")
            _CONTAINER_IDS.update([cid] if e.get("container") else [])
            _HOLDS_CASES.update(e.get("ever_in") or [])
            if e.get("umbrella") or e.get("member_role") == "unfolded":
                _UMBRELLA[cid] = int(e["umbrella"]) if e.get("umbrella") else None
        for u in got.get("unfolded") or []:
            _MEMBERS_DIRTY[int(u["umbrella"])] = True
            log.info("[bridge] case %s was reopened by an analyst after its fold — it has left campaign %s and "
                     "is its own case again", u["case_id"], u["umbrella"])
            _unfold_request(int(u["case_id"]), int(u["umbrella"]))
            with _UNFOLDED_LOCK:
                _UNFOLDED.append((int(u["case_id"]), int(u["umbrella"]), None))
        _STATE["lifecycle_recorded"] += int(got.get("written") or 0)
        _STATE["unfolded"] += len(got.get("unfolded") or [])
        if got.get("write_error"):
            _STATE["state_write_failed"] += 1
    else:
        _STATE["lifecycle_unread"] += 1
        log.info("[bridge] the cases' lifecycle could not be read (%s) — treating cases as not foldable",
                 got.get("error") if isinstance(got, dict) else got)
    _LIFECYCLE.update(at=now, by_id=by_id)
    if by_id is not None:
        _left_by_analyst()
    return by_id


_UNFOLDED: list = []
_UNFOLDED_LOCK = threading.Lock()


def _pop_unfolded():
    with _UNFOLDED_LOCK:
        try:
            return _UNFOLDED.pop(0)
        except IndexError:
            return None


def _push_unfolded(items: list) -> None:
    if not items:
        return
    with _UNFOLDED_LOCK:
        _UNFOLDED.extend(items)


def _left_by_analyst() -> None:
    if decision_stamp.cannot():
        return
    left = []
    while True:
        pair = _pop_unfolded()
        if pair is None:
            break
        c, u, since = pair
        try:
            inc = int(_absorb_target(u) or u)
            if not _set_apart(c, inc, iris_enrich.KEPT_APART, decided=decision_stamp.stamp("apart.analyst_reopen")):
                raise RuntimeError("the store did not record kept apart")
            _retire_markers(str((_member_alert(c) or {}).get("tenant_id") or ""), inc, [c], None)
        except Exception as e:                                   # noqa: BLE001 (said; the reopen itself stands)
            since = time.monotonic() if since is None else since
            keep = time.monotonic() - since < CAMPAIGN_LINK_RETRY_S
            if keep:
                left.append((c, u, since))
            log.warning("[bridge] case %s, reopened out of incident %s: NOT kept apart and its markers not retired "
                        "(%r): %s", c, u, e, "asked again at the next poll" if keep else
                        f"given up after CAMPAIGN_LINK_RETRY_S={CAMPAIGN_LINK_RETRY_S}s")
    _push_unfolded(left)


def _folded(e: dict) -> bool:
    """A case the fold superseded: its close recorded (and perhaps not yet made), or made, for the fold."""
    return e.get("state") == "superseded" or (e.get("state") == "closed"
                                              and e.get("close_reason") == iris_enrich.CLOSE_SUPERSEDED)


def _ended(e: dict) -> bool:
    return bool(e.get("closed")) or e.get("state") in ("closed", "deleted")


def _absorbable(cid) -> bool:
    """May this EXISTING case still absorb new activity as evidence?

    Only while it is OPEN. A closed case has had its verdict; appending a recurrence to it as a note
    is the one outcome nobody is watching — the analyst who closed it is not going to re-read it, so
    "we closed this as handled and the attack continued" becomes silence. That is the exact shape of
    an unpatched host still being hit by bots: the detection re-fires, and the only reason it stops
    being work is that a suppression key still points at the closed case.

    Unknown counts as NOT absorbable. The two failure directions are not symmetric — a redundant case
    is noise an analyst can close in a second, a swallowed recurrence is an incident nobody sees —
    and this platform prefers catching a layer too many.
    """
    return _absorb_target(cid) is not None


def _absorb_target(cid, _hops: int = 4):
    """The case new activity should be folded into, following campaign supersession — or None.

    Two closures look identical in IRIS and mean opposite things. An ANALYST closing a case is a
    verdict, so a recurrence must open new work. The BRIDGE closing a case as a campaign member is
    bookkeeping: that incident is still open under the umbrella, and a recurrence belongs THERE.
    Conflating the two turns every merge into a new case, which floods IRIS and starves the
    orchestrator behind the flood. Which close it was is the store's (`_lifecycle`), never a note; a
    case the poll has not seen yet is open.
    """
    life = _lifecycle()
    if life is None:
        return None
    cur = int(cid)
    for _ in range(_hops):
        e = life.get(cur) or {}
        if not _folded(e):
            return None if _ended(e) else cur
        nxt = _umbrella_of(cur)
        if not nxt or int(nxt) == cur:
            return None
        cur = int(nxt)
    return None


_UMBRELLA: dict = {}
_FOLD_CAUSE: dict = {}


def _umbrella_of(cid) -> int | None:
    c = int(cid)
    if c in _UMBRELLA:
        return _UMBRELLA[c]
    got = iris_enrich.case_umbrella(c)
    if isinstance(got, dict) and "umbrella" in got and not got.get("error"):
        _UMBRELLA[c] = int(got["umbrella"]) if got["umbrella"] else None
        return _UMBRELLA[c]
    if isinstance(got, dict) and got.get("absent"):
        _UMBRELLA[c] = None
    return None


def _retire_redirect(child, umbrella, why: str) -> None:
    """A redirect at a CLOSED umbrella, no longer followed by this process (`_drop_stale_marker`'s
    counterpart for the store's rows)."""
    _UMBRELLA[int(child)] = None
    _STATE["recurrence_after_close"] = _STATE.get("recurrence_after_close", 0) + 1
    log.info("[bridge] %s pointed at CLOSED campaign %s — no longer followed, this activity opens new work",
             why, umbrella)


def _open_members(members) -> set:
    """Members that are still open — the only ones an umbrella can legitimately be formed over.

    Without this, dropping a stale marker (its campaign was closed) would immediately rebuild an
    umbrella out of the SAME closed history that made the marker stale, since the entity's member
    bucket keeps the old ids for its full TTL. Unknown → keep the set as-is rather than refuse to
    correlate at all."""
    life = _lifecycle()
    if life is None:
        return {int(m) for m in members if not _holds_cases(int(m))}
    return {int(m) for m in members if not _ended(life.get(int(m)) or {}) and not _folded(life.get(int(m)) or {})
            and not _analysts(life.get(int(m)) or {}) and not _holds_cases(int(m))}


def _analysts(e: dict) -> bool:
    return e.get("state") == "reopened" and e.get("reopened_by") != "platform"


def _closed_known() -> bool:
    """Whether the cases' lifecycle could be READ at all.

    A pointer must never be retired on an unverified assumption. When the lifecycle is unreadable
    `_absorbable` correctly refuses — a swallowed recurrence is worse than a redundant case — but the
    old code ALSO retired the pointer and logged "pointed at CLOSED case N", a claim it had not
    checked. With the closed-case read left out of the routed tools that read returned None on every call, so
    the log asserted a closure for every marker on the platform and sent the investigation after the
    campaign chain for several rounds."""
    return _lifecycle() is not None


def _unmeasured_pointer(why: str, cid) -> None:
    """Refused because the closed-case list could not be read — counted apart from a real recurrence."""
    _STATE["absorb_unmeasured"] = _STATE.get("absorb_unmeasured", 0) + 1
    log.warning("[bridge] %s → case %s: the cases' lifecycle is UNREADABLE, refusing to absorb and KEEPING "
                "the pointer. Unmeasured, NOT a recurrence — check iris-mcp, the case state store, and that "
                "case_lifecycle is a platform tool in _IRIS_TOOLS (IRIS_TRANSPORT=mcp needs it there).", why, cid)


def _drop_stale_marker(marker: str, cid, why: str) -> None:
    """Retire a suppression pointer aimed at a closed case.

    `cache` has no delete, and letting it expire on its own would keep every later detection on that
    entity standalone for up to the marker's TTL (24h for a burst umbrella) — so it is overwritten
    with a 1s null, which `get_json` reads as absent. The next detections then form a FRESH umbrella
    over the open cases."""
    cache.set_json(marker, None, 1)
    _STATE["recurrence_after_close"] = _STATE.get("recurrence_after_close", 0) + 1
    log.info("[bridge] %s pointed at CLOSED case %s — retired, this activity opens new work (%s)",
             why, cid, marker)


def _recurrence_note(cid: int, prior_cid: int, alert: dict) -> None:
    """Say on the NEW case that this is the same detection returning after the prior case was closed.

    Without it the analyst sees an ordinary new case and has to rediscover the history. With it the
    first line answers the question that changes the response: this was handled once and came back, so
    the containment either did not hold or the root cause (an unpatched service) is still there.
    Also graph-links the two cases through the shared entity, so IRIS shows the repetition."""
    sig = enricher.dedup_signature(alert) or "?"
    ent = enricher.primary_entity(alert) or "?"
    kind, _, value = ent.partition("=")
    try:
        iris_enrich.add_note(
            cid, "Recurrence after closure",
            f"# Recurrence after closure\n\n"
            f"The same detection signature on the same entity re-fired **after case "
            f"#{prior_cid} was closed**, so this is a new case rather than a note on a finished one.\n\n"
            f"| Field | Value |\n|---|---|\n"
            f"| Signature | `{sig}` |\n| Entity | `{ent}` |\n| Prior case | #{prior_cid} (closed) |\n\n"
            f"**Read this first:** the activity was already triaged once. Either the prior verdict "
            f"was wrong, the containment did not hold, or the underlying exposure is unchanged — an "
            f"unpatched internet-facing service keeps being found by the same scanners. Check what "
            f"#{prior_cid} concluded before repeating its work.\n")
        ioc_type, ioc_value = _ioc(alert, kind, value)
        if ioc_value:
            iris_enrich.link_related_cases(cid, [prior_cid], ioc_type, ioc_value)
    except Exception as e:   # noqa: BLE001 — annotation must never block case creation
        log.info("[bridge] recurrence note failed for case %s: %r", cid, e)


def _dedup_probe(alert: dict) -> dict:
    """The alert with every value its entity table marks a sensor or infrastructure taken out."""
    skip = incident_keys.not_a_target(alert)
    probe = dict(alert)
    for f in (*enricher._ENTITY_PREF, "entity_value"):
        if str(probe.get(f) or "").strip().lower() in skip:
            probe[f] = None
    return probe


def _dedup_entity(alert: dict) -> str | None:
    """The host, else the person (playbook 3.3 D2: before `src_ip`, which a NAT or a VPN egress shares), else
    `primary_entity`, past any value that is a sensor or infrastructure. An alert naming nothing else still dedups
    on the sensor: one key beats a case per repeat. An account the alert only tried (`_account_tried`: a refused
    logon, a spray, an MFA push no record says was accepted) is no person to key on: one source's storm of pushes or
    guesses at many accounts is one window, and D1 keeps the accounts where G2 says the source carries people."""
    if container_verdict.entity(alert):
        return container_verdict.entity(alert)
    probe = _dedup_probe(alert)
    who = None if enricher.primary_entity({"hostname": probe.get("hostname")}) or _account_tried(alert) \
        else incident_keys.person(probe)
    if who:
        return f"{who[0]}={str(who[1]).lower()}"
    ent = enricher.primary_entity(probe) or enricher.primary_entity(alert)
    kind, _, label = (ent or "").partition("=")
    full = _host_fqdn(alert, label) if kind == "hostname" else ""
    return f"hostname={full}" if full else ent


def _producer_window(alert: dict) -> str:
    """Its producer's window (`dedup_window.id`: a vendor detection on a host, or one exact repeat), "" without one."""
    win = alert.get("dedup_window")
    return str(win.get("id") or "").strip() if isinstance(win, dict) else ""


def _dedup_key(tenant: str, alert: dict, entity: str | None = None, width: int | None = None,
               window: bool = False) -> str | None:
    """Cache key for the (signature, entity, time bucket) an incident dedups on: the event-time bucket, else the
    bucket of the bridge's own receipt (playbook 3.3 D3); None with neither, never one key for every timeless alert.
    `width`: the bucket's seconds, the policy's `dedup_bucket_s` unless a caller keys another window on it.
    `window`: the key of the window the alert's producer named instead (`_producer_window`), None when it named none.
    Only the alert's own dedup asks for that one (`_handle`, `_retire_markers`), beside its bucket key and never in
    its place: a link group, the D2 link and a spray's count are one source's in one bucket, whatever host and vendor
    rule a producer's window is of."""
    sig = enricher.dedup_signature(alert)
    ent = entity or _dedup_entity(alert) or _producer_window(alert)
    if not (sig and ent):
        return None
    if window:
        win = _producer_window(alert)
        return cache.cache_key("dedup", tenant, sig, ent, f"window:{win}") if win else None
    width = width or grouping_policy.current().dedup_bucket_s
    at = _alert_time(alert)
    if at is None:
        got = entity_scope.parse_ts(alert.get("received_at"))
        if got is None:
            return None
        return cache.cache_key("dedup", tenant, sig, ent,
                               f"received:{int(got.replace(tzinfo=dt.timezone.utc).timestamp() // width)}")
    bucket = int(at.replace(tzinfo=dt.timezone.utc).timestamp() // width)
    return cache.cache_key("dedup", tenant, sig, ent, bucket)


def _dedup_actors(alert: dict) -> list:
    """Who acted in the alert (`incident_keys.actor_set`), sorted: what its dedup window's case is compared on."""
    return sorted(container_verdict.actors(alert, incident_keys.actor_set(alert)))


def _dedup_tried_key(alert: dict, value: str) -> str | None:
    """Cache key of the accounts tried from one source value (`src_ip=…`, `session_id=…`) in the alert's spray
    window."""
    dk = _dedup_key(str(alert.get("tenant_id") or ""), alert, width=grouping_policy.current().spray_window_s)
    return cache.cache_key(dk, "tried", value) if dk else None


def _dedup_note_tried(alert: dict) -> None:
    """The account a tried-only alert names, under each source value it came from, for `_dedup_spray`'s count."""
    if not _account_tried(alert):
        return
    mine = _dedup_actors(alert)
    people = [x for x in mine if x.startswith(incident_keys.PERSON_KINDS)]
    for x in mine if people else ():
        key = _dedup_tried_key(alert, x) if x.split("=", 1)[0] in _PERSON_COUNTED else None
        if key:
            for p in people:
                cache.sadd(key, p, grouping_policy.current().dedup_ttl_s)


def _dedup_spray(alert: dict, value: str) -> bool:
    """Whether source value `value` tried the policy's `dedup_spray_min` or more distinct accounts in the alert's spray
    window: the positive evidence that its tried accounts are guesses, not the people behind it (FM-R4-01: below it, two
    or three people's own refused logons through an office NAT stay apart)."""
    key = _dedup_tried_key(alert, value)
    return bool(key) and len(cache.smembers(key) or ()) >= grouping_policy.current().dedup_spray_min


def _dedup_d1(alert: dict) -> list:
    """The actor set D1 compares and claims (playbook 3.3): `_dedup_actors` less the accounts a credential attack only
    tried (`_account_tried`) while a source or a session is left to name who acted — one sprayer's thirty guessed
    accounts are one actor's burst, not thirty. The accounts stay when nothing else is left (a burst of people's own
    failed logons is no one actor's), and when a source came with more than one person (G2: which of them tried, no
    evidence says) unless that source shows a spray in the window (`_dedup_spray`). A source address G1 reads as shared
    (`_dedup_shared_source`) is read with its target: one rule's repeats against one machine fold, two machines reached
    through a jump host are two cases."""
    mine = _dedup_actors(alert)
    rest = [x for x in mine if not x.startswith(incident_keys.PERSON_KINDS)]
    if rest and len(rest) < len(mine) and _account_tried(alert):
        tenant = str(alert.get("tenant_id") or "")
        crowd = any(len(cache.smembers(cache.cache_key("camp:who", tenant, *x.split("=", 1))) or ()) > 1
                    and not _dedup_spray(alert, x)
                    for x in rest if x.split("=", 1)[0] in _PERSON_COUNTED)
        mine = mine if crowd else rest
    dst = incident_keys.real(_dedup_probe(alert).get("dst_ip")).lower()
    if dst and _dedup_shared_source(alert, mine):
        mine = sorted(set(mine) | {f"dst_ip={dst}"})
    return mine


def _dedup_shared_source(alert: dict, mine: list) -> str:
    """G1 on a duplicate (playbook 3.2, 3.3): why the source address an alert that names no person is keyed on is
    positively shared — a shared host's address, one two machines held, or the declared VPN pool (`_source_weak`) — ""
    when it is not. An inside address bound to no machine is not evidence of sharing: its person-less burst still
    folds under D1."""
    ent = _dedup_entity(alert) or ""
    if not ent.startswith("src_ip=") or any(str(a).startswith(incident_keys.PERSON_KINDS) for a in mine):
        return ""
    return _source_weak(alert, ent.partition("=")[2], shared_only=True)[0]


LINK_GROUP_KIND = "link_group"
BRIDGE_GROUP_REPORTS_PER_SWEEP = int(os.getenv("BRIDGE_GROUP_REPORTS_PER_SWEEP", "50"))
_EVENT_TIME = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
    r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} \d{2}:\d{2}:\d{2}"
    r"|\b\d{1,2}/\d{1,2}/\d{2,4}\b|\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?\b"
    r"|(?<![\d.])1[5-9]\d{8}(?:\d{3})?(?:\.\d+)?(?!\d)")
_DROPPED = re.compile(r"(?i)((?:\\\\[^\\\s]+\\[a-z]\$|admin\$|%(?:temp|tmp|systemroot|windir)%|[a-z]:\\windows"
                      r"(?:\\temp)?|\\appdata\\local\\temp|/tmp|/var/tmp|/dev/shm)[\\/]+)[\w{}-]+(?=\.\w|[\s\"'^&|;]|$)")
_SERVICE_NAMES = frozenset({"service_name", "servicename"})


def _group_evidence(alert: dict) -> str:
    """Why `alert` is an investigation of its own and no link group's member, "" when it is not: the
    impact stage, or an action its target accepted with a person named as its actor."""
    if not isinstance(alert, dict) or priority.all_refused(alert):
        return ""
    if "TA0040" in _alert_tactics(alert):
        return "the impact stage (TA0040)"
    people = [x for x in _dedup_actors(alert) if x.startswith(incident_keys.PERSON_KINDS)]
    if people and priority.outcome(alert)[1] and not _account_tried(alert):
        return f"an action its target accepted, by {', '.join(f'`{x}`' for x in people)}"
    return ""


def _group_targets(alert: dict, src: str) -> list:
    """The machine a shared source reached: the alert's destination address, and the host it was logged on when that
    host is not the source's own (a log written on the target, Windows 5140); none when it names neither."""
    probe = _dedup_probe(alert)
    dst = incident_keys.real(probe.get("dst_ip")).lower()
    host = incident_keys.real(probe.get("hostname")).lower()
    if host:
        bound = _address_binding(alert, src)
        own = str(bound.get("hostname") or "").lower() if isinstance(bound, dict) else ""
        host = "" if own and own.split(".")[0] == host.split(".")[0] else host
    return [v for v in (dst, host) if v]


def _group_pattern(alert: dict, targets: list, reached: bool = True) -> str:
    """The pattern a link group's members share (playbook §3.8), as one digest: every field of the
    alert and of the records it carries but the bridge's stamps and lookback (`iris_enrich.group_leaves`), each value
    read with its target, `targets` — and, when `reached`, each machine its records name as reached — as one
    (`iris_enrich.group_forms`), and alike as `iris_enrich.group_own`, `group_class`, `group_noise`, `_EVENT_TIME`,
    `_DROPPED` and `_SERVICE_NAMES` say, a list as its elements (`iris_enrich.group_shape`); and the outcome class
    (refused, accepted, both, or none stated). Two alerts
    of one rule from one source that differ in anything else — a command line, a URL's query, a script, an account in
    a vendor record — are two groups. The digest only: each case keeps its alert whole, and a member's row carries its
    own value of what the digest read alike (`iris_enrich.group_differs`)."""
    leaves, names = iris_enrich.group_leaves(alert)
    form = iris_enrich.group_forms([*targets, *(names if reached else ())], iris_enrich.group_noise(leaves), broad=True)
    seen = []
    for path, v, _record, at in leaves:
        keys = [str(p).lower() for p in path if p != "[]"]
        seen.append((path, at, "<own>" if iris_enrich.group_own(path) else iris_enrich.group_class(path, v) or (
            "<service>" if keys[-1] in _SERVICE_NAMES or keys[-2:] == ["service", "name"] else
            _DROPPED.sub(r"\1<file>", _EVENT_TIME.sub("<time>", form(iris_enrich.group_text(v)))))))
    refused, accepted = priority.outcome(alert)
    seen.append((("outcome",), (), "refused" if priority.all_refused(alert) else
                 "both" if refused and accepted else "accepted" if accepted else "refused" if refused else "none stated"))
    return hashlib.sha256(json.dumps(iris_enrich.group_shape(seen), ensure_ascii=False).encode()).hexdigest()[:16]


def _group_of(alert: dict, d1: list) -> tuple:
    """(the link group's key, its open leader or None, why its source is shared, the group's record) of an alert from a
    positively shared source (`_source_weak`) that names no person and names its target (`_group_targets`); (None,
    None, "", {}) for any other alert, and for one with evidence of its own (`_group_evidence`). The key is one
    signature, one source, one bucket — whatever entity the alert's own dedup keys on — and one pattern
    (`_group_pattern`). A group holds the members whose rows fit its leader's plan prompt beside its exemplar (`room`,
    `iris_enrich.group_room` of the leader's alert); the next alert leads a new one, and an alert that
    leaves no room for one row leads none. The record carries what this alert adds (`cost`, its row), its `targets`,
    event time `t` and the room it would leave as a leader (`own`), written when it joins or leads."""
    if any(str(x).startswith(incident_keys.PERSON_KINDS) for x in d1) or _group_evidence(alert):
        return None, None, "", {}
    src = incident_keys.real(_dedup_probe(alert).get("src_ip")).lower()
    why = _source_weak(alert, src, shared_only=True)[0] if src else ""
    targets = iris_enrich.group_names(alert, _group_targets(alert, src)) if why else []
    dk = _dedup_key(str(alert.get("tenant_id") or ""), alert, f"src_ip={src}") if targets else None
    if not dk:
        return None, None, "", {}
    key = cache.cache_key(dk, "group", _group_pattern(alert, targets))
    lead, rec = _group_slot(key, alert, targets, why)
    if rec is None:
        return None, None, "", {}
    return key, lead, why, dict(rec, src=src)


def _group_slot(key: str, alert: dict, targets: list, why: str) -> tuple:
    """(the open leader of link group `key` this alert joins, or None when it leads a new one; the group's record with
    what this alert adds — `cost`, its row and each field path it names first, and the table's `fields` and `shifted`
    (its `+s`, the first row's) then; its
    `targets`, event time `t` and the room it would leave as a leader, `own`), or (None, None) when the alert leaves no
    room for one row as a leader. The room is its leader's plan prompt's (`iris_enrich.group_room`), on its leader's
    alert as the case holds it once a member joins (`ex`), the table's head saying `why`."""
    got = cache.get_json(key)
    got = got if isinstance(got, dict) and str(got.get("cid") or "").isdigit() else {}
    t = iris_enrich.group_time(alert)[1]
    ex = _member_alert(int(got["cid"])) if got else None
    fields, shifted, first = list(got.get("fields") or []), list(got.get("shifted") or []), not int(got.get("n") or 0)
    values = iris_enrich.group_values(fields, iris_enrich.group_differs(ex, got.get("tg"))(alert, targets), shifted,
                                      first) if isinstance(ex, dict) else []
    row = iris_enrich.group_row(int(got.get("cid") or 9_999_999) + int(got.get("n") or 0) + 1, targets, t,
                                got.get("t0", t), (), values)
    cost = len(json.dumps(row)) + 2 + sum(len(json.dumps(f)) + 2 for f in fields[len(got.get("fields") or []):]) \
        + (len(json.dumps(shifted)) + 8 if first and shifted else 0)
    room = {"room": int(got.get("room") or 0)}
    if isinstance(ex, dict) and not got.get("ex"):
        room = {"room": iris_enrich.group_room(ex, int(got["cid"]), why, _group_said(ex)), "ex": True}
    full = int(got.get("chars") or 0) + cost > room["room"]
    lead = _absorb_target(got["cid"]) if got and not full else None
    own = iris_enrich.group_room(alert, 0, why, _group_said(alert))
    if not lead and own < cost:
        return None, None
    return (int(lead) if lead else None), dict(got, cost=cost, fields=fields, shifted=shifted, targets=targets, t=t,
                                                own=own, **room)


def _group_said(alert: dict):
    """The outcome an alert's records state, as its link group's table writes it (`iris_enrich.group_payload`)."""
    return next((x.get("outcome") for x in priority.records(alert) if isinstance(x.get("outcome"), str)), None)


def _group_seat(cid: int, key: str, leader: int | None, rec: dict) -> None:
    """Case #cid's place in link group `key` recorded, as its leader's (`leader` None) or as a member of #leader's:
    the group's record (rows, characters and field paths so far, the leader's room and event time), the group a case
    is of (`case:group_src`), and the leader's settling (`_group_settling`), which each member stirs. A member's row is
    charged with the incidents its target holds (`listed`, `_group_target_held`), and as more are linked
    (`_group_grow`)."""
    head = int(leader or cid)
    settle = cache.cache_key("case:group_lead", head)
    cache.set_json(cache.cache_key("case:group_src", int(cid)),
                   [rec["src"], head, *((rec["worm"], rec["targets"][0]) if rec.get("worm") else ())],
                   grouping_policy.current().campaign_chain_ttl_s)
    if leader:
        slots = list(rec.get("listed") or ())
        col = iris_enrich.group_incidents_chars(slots)
        cache.set_json(cache.cache_key("case:group_inc", int(cid)),
                       {"key": key, "head": head, "s": slots, "col": col, "i": rec.get("listed_i") or []},
                       grouping_policy.current().campaign_chain_ttl_s)
        now = cache.get_json(key)
        chars = int((now if isinstance(now, dict) and now.get("cid") == rec.get("cid") else rec).get("chars") or 0)
        cache.set_json(key, dict({k: rec[k] for k in ("cid", "room", "ex", "t0", "tg", "fields", "shifted") if k in rec},
                                 n=int(rec.get("n") or 0) + 1, chars=chars + rec["cost"] + col),
                       grouping_policy.current().dedup_ttl_s)
        stir = cache.get_json(settle)
        if isinstance(stir, dict):
            cache.set_json(settle, dict(stir, last=time.time()), grouping_policy.current().dedup_ttl_s)
        return
    cache.set_json(key, {"cid": int(cid), "n": 0, "chars": 0, "room": rec["own"], "t0": rec["t"], "tg": rec["targets"]},
                   grouping_policy.current().dedup_ttl_s)
    cache.set_json(settle, {"last": time.time(), "closes": time.time() + grouping_policy.current().worm_p2_window_s,
                            **({"whole": True} if rec.get("worm") else {})}, grouping_policy.current().dedup_ttl_s)
    _STATE["link_group_leaders"] += 1


def _group_settling(cid) -> bool:
    """Whether case #cid leads a link group still forming (playbook §3.8): less than the policy's `worm_p2_window_s`
    since the group formed, and a member joined within `link_group_settle_s` (`worm_p1_settle_s` for a worm's victims'
    group); a worm's victims' group (`whole`) forms for the whole window, as a worm reaches its next victim minutes
    apart, unless it holds a P1 member: its band,
    the group's highest (`case_state.queue`), as the sweep last read it. Its run waits for the group, so one run reads
    it whole."""
    got = cache.get_json(cache.cache_key("case:group_lead", int(cid))) if cid else None
    if not isinstance(got, dict):
        return False
    now, pol = time.time(), grouping_policy.current()
    settle = pol.worm_p1_settle_s if got.get("whole") else pol.link_group_settle_s
    whole = bool(got.get("whole")) and (_PQ_LAST["by_id"].get(int(cid)) or {}).get("band") != "P1"
    return now < float(got.get("closes") or 0) and (whole or now - float(got.get("last") or 0) < settle)


def _group_open(cid) -> bool:
    """Whether a worm victim may still join the group case #cid leads: less than the policy's
    `worm_p2_window_s` since it formed, and no run of its leader dispatched (in flight, or counted in its queue entry
    as the sweep last read it). A later victim leads a group of its own."""
    got = cache.get_json(cache.cache_key("case:group_lead", int(cid))) if cid else None
    return isinstance(got, dict) and time.time() < float(got.get("closes") or 0) and int(cid) not in _KIRA_INFLIGHT \
        and not (_PQ_LAST["by_id"].get(int(cid)) or {}).get("attempts")


def _group_peer(inc, c, group: int) -> bool:
    """Whether incident `inc` (case `c`'s) is link group `group`'s own — its leader's incident or another member — so a
    member is not linked to it: its link to the leader stands for the group (playbook §3.8). A case linked to the group
    that runs on its own because its target holds an incident (`_group_join`'s `out`) is one of its own here too. Its
    links to every other incident, on its own target and its actor values, are made as any case's."""
    if not group:
        return False
    kin = cache.cache_key("case:group_out", int(c)), cache.cache_key("case:group_out", int(inc))
    return int(inc) in (int(group), int(_incident_of(group) or group)) \
        or group in (_group_member(c), _group_member(inc), *(cache.get_json(k) for k in kin))


def _group_member(cid) -> int:
    """The leader case #cid waits on as a link group's member, as the bridge last recorded it; 0 when none."""
    got = cache.get_json(cache.cache_key("case:group", int(cid))) if cid else None
    return int(got) if isinstance(got, int) and not isinstance(got, bool) and got > 0 else 0


def _group_now(cid) -> list | None:
    """Case #cid's link group record (`case:group_src`: its source, its leader[, worm, victim]) while it is in that
    group now: its leader, or a member that has not left it (`_group_leave`); None when it left or was in none."""
    got = cache.get_json(cache.cache_key("case:group_src", int(cid))) if cid else None
    if not isinstance(got, list) or len(got) < 2 or not str(got[1]).isdigit():
        return None
    return got if int(got[1]) == int(cid) or _group_member(cid) == int(got[1]) else None


def _group_target_held(tenant: str, cid: int, targets: list, leader: int, src: str) -> tuple:
    """(why case #cid runs on its own rather than in a link group, the leaders of its sibling groups, the incident it
    left on) (decision 13b): a case linked on its target outside the group that may affect impact
    (`_link_weight`) — every other one is reference, listed in its row, and the group stands
    (`iris_enrich.target_incidents`), as is one weighed only from the other side (`iris_enrich.LINK_WEIGH`); "" when
    none is. A case of another link group of the same shared source — another pattern of the same fan-out, or the same
    one in a later window — is an incident there only with an impact sign on that machine (decision 15a), or with
    evidence of its own (`_group_own`, a leader's or a member's that left on it) and a detection of its own on that target, not
    only its group's member there (`_group_own_on`). Else, in that group now (`_group_now`), its
    leader is a sibling, linked to this group's (`_group_siblings`); one that left it because no run of it could read
    it is still a case of the fan-out, which its own run investigates: no incident, no sibling. A read that fails is no
    incident: the case joins, and its row in the table still shows what its target holds."""
    try:
        got = iris_enrich.target_incidents(int(cid), targets, [int(leader)] if leader else [])
    except Exception as e:                                       # noqa: BLE001 — it joins; its row shows the target
        got = {"error": repr(e)}
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("incidents"), list):
        log.info("[bridge] case %s: whether its target holds an incident could not be read (%s)", cid,
                 got.get("error") if isinstance(got, dict) else got)
        return "", [], 0, {}
    held, kin, listed = [], set(), {}
    for i, rule, *weight in got["incidents"]:
        w, own = str((weight or [""])[0]), bool(weight[1:2] and weight[1])
        may = w.startswith(iris_enrich.LINK_MAY_AFFECT) and not w.startswith(iris_enrich.LINK_WEIGH)
        if not _group_lists(tenant, int(i), int(i), may, int(leader or 0), src, targets, kin):
            continue
        listed[int(i)] = iris_enrich.group_incident_chars(i, rule, own)
        if may:
            held.append((int(i), f"incident #{int(i)} ({rule}), which {w}"))
    return (f"its target `{'` / `'.join(targets)}` holds {', '.join(w for _i, w in held)}, so it is investigated on "
            f"its own" if held else ""), sorted(kin - {int(leader or 0)}), (held[0][0] if held else 0), listed


def _group_reweigh(cid: int, lead: int, src: str, out: str) -> bool:
    """Case #cid, held out of the link group of shared source `src` it joins or leads (#lead's) by `out`
    (`_group_target_held`), its links by its machine that may affect impact weighed again as that group's case
    (`_weights`' `fan`): an identity's state change that is the group's companion pattern is reference to it, whichever
    of the two was recorded first (decision 15b). Whether a weight changed; only a hold naming a state
    change is read again."""
    if not any(f"({t}" in out for t in grouping_policy.current().tables.state_change):
        return False
    try:
        got = iris_enrich.incident_links(int(cid))
        if not isinstance(got, dict) or got.get("error"):
            return False
        alerts = {int(c): x for c, x in got.get("alerts") or []}
        changed = []
        for r in got.get("rows") or []:
            was = str(r.get("impact") or "")
            if int(r["case_id"]) != int(cid) or r.get("entity_kind") not in _ON_MACHINE \
                    or not was.startswith(iris_enrich.LINK_MAY_AFFECT) or was.startswith(iris_enrich.LINK_WEIGH):
                continue
            other = int(r["linked_case_id"])
            on_here, on_other = _weights(int(cid), other, {int(cid): got.get("alert") or {},
                                                           other: alerts.get(other) or {}}, r.get("entity_kind"),
                                         (int(lead), src))
            if on_here != was and on_here.startswith(iris_enrich.LINK_REFERENCE):
                changed.append([int(cid), r["link_id"], on_here])
                if r.get("back_link_id") and str(r.get("back_impact") or "") != on_other:
                    changed.append([other, r["back_link_id"], on_other])
        wrote = iris_enrich.relink(int(cid), changed, decided=decision_stamp.stamp("link.reweigh_group")) \
            if changed else {}
        return bool(changed) and isinstance(wrote, dict) and not wrote.get("error")
    except Exception as e:                                       # noqa: BLE001 — it is held out, as weighed
        log.warning("[bridge] case %s: its links were not weighed again as its link group's case (%r)", cid, e)
        return False


def _group_lists(tenant: str, inc: int, c: int, may: bool, leader: int, src: str, targets: list, kin: set) -> bool:
    """Whether a member of case #leader's link group from shared source `src` lists incident #inc (case #c's) linked
    on its `targets` in its row (`iris_enrich._target_links`): none of its own group's (`_group_peer`); and a case of
    another link group of the same source, in it now (`_group_now`), only with an impact sign (`may`) or evidence and a
    detection of its own there — else its leader is a sibling, added to `kin`."""
    if leader and _group_peer(int(inc), int(c), int(leader)):
        return False
    of = cache.get_json(cache.cache_key("case:group_src", int(c)))
    if isinstance(of, list) and len(of) == 2 and of[0] == src and not may \
            and not (_group_own(int(c)) and _group_own_on(tenant, int(c), targets)) and _group_now(int(c)):
        kin.add(int(of[1]))
        return False
    return True


def _group_target_now(a: int, b: int, host: str) -> None:
    """A reference link leaves it in its
    group. One its leader's run is reading or read keeps that run's conclusion, and the link reaches its case. A worm's
    victim stays in its worm's group, its machine's other detections linked to the worm (§3.6)."""
    for mine in (a, b):
        lead = _group_member(mine)
        if not lead or int(lead) in _KIRA_INFLIGHT or _worm_kin(mine) \
                or (_PQ_LAST["by_id"].get(int(mine)) or {}).get("group_reported"):
            continue
        of = cache.get_json(cache.cache_key("case:group_src", int(mine)))
        try:
            tenant = str((_case_record(int(mine)) or {}).get("tenant_id") or "")
        except _Unread as e:
            log.info("[bridge] case %s: its record could not be read (%s) — it stays in its link group", mine, e)
            continue
        out, _kin, after, _listed = _group_target_held(tenant, int(mine), [host], int(lead), str((of or [""])[0]))
        if out:
            _group_leave(int(mine), int(lead), out, iris_enrich.GROUP_TARGET, after)
            cache.set_json(cache.cache_key("case:group_out", int(mine)), int(lead), grouping_policy.current().campaign_chain_ttl_s)


MACHINE_LINK = "machine"
_ON_MACHINE = ("hostname", "dst_ip", MACHINE_LINK)


def _machine_key(alert: dict, value) -> str:
    """The key of the one machine `value` names at `alert`'s time: a name by its first label; an address only as the
    machine the address view says held it alone then (G1, `_address_binding`) — a shared, unresolved, VPN-pool or
    infrastructure address names none; "" when it names none."""
    k = host_key.key_of(value)
    try:
        ipaddress.ip_address(k)
    except ValueError:
        return k
    bound = _address_binding(alert, k)
    return host_key.key_of(bound.get("hostname")) if isinstance(bound, dict) and bound.get("state") == "bound" else ""


def _sensors(alert: dict, on: str) -> set:
    """`sensor:<id>` of each sensor id `alert`'s records carry, for the machine `on` they were logged on. A sensor names
    one machine only while it logs for that one alone: one seen logging for two machines or more (a collector or a
    forwarder — a WEF collector's agent, a manager's own agent, a shipper on a log host) names none of them."""
    tenant, out = str(alert.get("tenant_id") or ""), set()
    for sid in {str(v).lower() for p, v, *_r in iris_enrich.group_leaves(alert)[0] if iris_enrich.group_sensor(p)}:
        seen = cache.cache_key("camp:sensor", tenant, sid)
        cache.sadd(seen, on, grouping_policy.current().campaign_chain_ttl_s)
        if cache.smembers(seen) <= {on}:
            out.add(f"sensor:{sid}")
    return out


def _machines(alert: dict, values=None) -> set:
    """The keys of the machines `alert` touches (`values`: only those named by these values), each as `_machine_key`
    reads it, and — of the machine its records were logged on, by `values` when it is one of them — its sensor's id
    (`_sensors`)."""
    probe = _dedup_probe(alert)
    on = _machine_key(alert, host_key.of(alert).get("key"))
    names = values if values is not None else \
        [on, *(incident_keys.real(probe.get(f)) for f in ("hostname", "device_ip", "src_ip", "dst_ip", "dst_hostname"))]
    out = {_machine_key(alert, v) for v in names} - {""}
    return out | (_sensors(alert, on) if on and on in out else set())


def _signs(alert: dict) -> tuple:
    """(its impact sign: the impact stage or credential access by a technique that is no state change, or by none named;
    the state-change techniques it names) — none on an action every record says was refused."""
    a = alert if isinstance(alert, dict) else {}
    if priority.all_refused(a):
        return "", []
    techs = {enricher.base_technique(str(t)).upper() for t in playbooks.alert_techniques(a)}
    tactics, tables = _alert_tactics(a), grouping_policy.current().tables

    def beyond(tactic):
        by = {x for x in techs if tactic in attack_tactics.tactics_of(x)}
        return not by or bool(by - set(tables.state_change))
    impact = next((f"{attack_tactics.TACTICS[t]} ({t})" for t in tables.impact_tactics if t in tactics and beyond(t)),
                  "")
    return impact, [t for t in tables.state_change if t in techs]


def _act_who(alert: dict, sources=frozenset()) -> str:
    """An alert's identity of its own: the persons it names as acting, else its source address when that is not one of
    `sources`; "" when it has none."""
    a = alert if isinstance(alert, dict) else {}
    people = [] if _account_tried(a) else [v for v in _dedup_actors(a) if v.startswith(incident_keys.PERSON_KINDS)]
    src = incident_keys.real(_dedup_probe(a).get("src_ip")).lower()
    return (", ".join(f"`{v}`" for v in people) + " acting" if people else
            f"its own source `{src}`" if src and src not in sources else "")


def _link_weight(alert, sources, on: bool = False) -> str:
    """How a linked case bears on the impact of the case it is linked to (decisions 13b, 15a):
    "may affect impact: …" — `alert`, its alert as the store holds it (`iris_enrich.link_alert`, an incident's with its
    members' techniques); `sources`, the other side's own source address and its link group's shared source; `on`, the
    link is by the machine —; "reference: …" with what it lacks otherwise."""
    who = _act_who(alert, sources)
    impact, change = _signs(alert)
    if impact and (who or on):
        return f"{iris_enrich.LINK_MAY_AFFECT}: " + (f"{who}, and a sign of its own, {impact}" if who else
                                                     f"a sign of its own, {impact}, on the machine itself")
    if who and change:
        return f"{iris_enrich.LINK_MAY_AFFECT}: {who}, and a sign of its own, " \
               f"{attack_tactics.name_of(change[0])} ({change[0]})"
    return f"{iris_enrich.LINK_REFERENCE}: " + (
        "no identity of its own (no person named, no source of its own)" if not who else
        "no sign of its own touching impact (no impact stage, credential access or state change of a machine)")


def _link_sources(cid: int, alert: dict) -> set:
    """Case #cid's own source address (`alert`, its alert) and its link group's shared source: what is no identity of
    its own on the other side of a link (`_link_weight`)."""
    of = cache.get_json(cache.cache_key("case:group_src", int(cid)))
    return {incident_keys.real(_dedup_probe(alert).get("src_ip")).lower(),
            *([str(of[0])] if isinstance(of, list) and of else [])} - {""}


def _weights(a: int, b: int, alerts: dict | None = None, kind: str = "", fan: tuple = ()) -> list:
    """[#b's weight on #a, #a's on #b] (`_link_weight`) over the two cases' alerts as the store holds them (`alerts`,
    else `iris_enrich.link_alerts`), linked by `kind`; ["", ""] when they cannot be read — the link is recorded
    unweighed. By the machine, a side whose impact sign alone weighs is weighed by the other side too when that is a
    link group's case (`iris_enrich.LINK_WEIGH`), and a link group's companion pattern is reference to its member and
    weighed by its own run (`_companion`; `fan`, the group #a joins or leads now)."""
    got = {"alerts": list((alerts or {}).items())} if alerts else iris_enrich.link_alerts([int(a), int(b)])
    by = {int(c): x for c, x in (got.get("alerts") or [])} if isinstance(got, dict) else {}
    if int(a) not in by or int(b) not in by:
        log.info("[bridge] the link between cases %s and %s is not weighed: their alerts were not read (%s)", a, b,
                 got.get("error") if isinstance(got, dict) else got)
        return ["", ""]
    x, y = by[int(a)], by[int(b)]
    on = kind in _ON_MACHINE
    base = [_link_weight(y, _link_sources(int(a), x), on), _link_weight(x, _link_sources(int(b), y), on)]
    out = list(base)
    for i, (me, mine, theirs) in enumerate(((int(a), x, y), (int(b), y, x))):
        if not on or not base[i].startswith(iris_enrich.LINK_MAY_AFFECT):
            continue
        impact, _change = _signs(theirs)
        pattern = "" if impact else _companion(me, mine, theirs, fan if i == 0 else ())
        if pattern:
            out[i] = f"{iris_enrich.LINK_REFERENCE}: {pattern}"
        grouped = isinstance(cache.get_json(cache.cache_key("case:gtarget", me)), dict)
        if (impact and grouped or pattern) and not base[1 - i].startswith(iris_enrich.LINK_MAY_AFFECT):
            out[1 - i] = f"{iris_enrich.LINK_WEIGH}: " \
                + (pattern or f"it touched the machine where that case shows {impact}") \
                + " — whether it contributed to the damage"
    return out


def _act_key(tenant: str, who: str, tech: str) -> str:
    return cache.cache_key("camp:act", tenant, who.lower(), tech)


def _act_seen(tenant: str, alert: dict, t) -> None:
    """Index a case's state change by its identity (`_act_who`) under each key of each machine it was done on — logged
    on or reached —, with that machine (a sensor's id is the machine it logs for: one machine, not two), its event time
    and whether a record says it failed: what `_companion` counts."""
    try:
        who, (_impact, change) = _act_who(alert), _signs(alert)
        if not (who and change and t is not None):
            return
        probe = _dedup_probe(alert)
        on = _machine_key(alert, host_key.of(alert).get("key"))
        keys = _machines(alert, [host_key.of(alert).get("key"),
                                 *(incident_keys.real(probe.get(f)) for f in ("dst_ip", "dst_hostname"))])
        failed = int(bool(priority.outcome(alert)[0]))
        for tech in change:
            for k in keys:
                cache.sadd(_act_key(tenant, who, tech), f"{k}|{int(t)}|{failed}|{on if k.startswith('sensor:') else k}",
                           grouping_policy.current().dedup_ttl_s)
    except Exception as e:                                       # noqa: BLE001 — its links are weighed as any case's
        log.warning("[bridge] a state change was not indexed by its identity (%r)", e)


def _fanned(cid: int, src: str, t: float) -> bool:
    """Whether case #cid is of shared source `src`'s fan-out within a dedup bucket of event time `t` (`case:fan`),
    whether or not it joined a link group."""
    got = cache.get_json(cache.cache_key("case:fan", int(cid)))
    return isinstance(got, list) and len(got) == 2 and got[0] == src and isinstance(got[1], (int, float)) \
        and abs(float(got[1]) - t) <= grouping_policy.current().dedup_bucket_s


def _companion(me: int, mine: dict, theirs: dict, fan: tuple = ()) -> str:
    """Why the state change `theirs` (an alert of a case linked to case #me by its machine) is case #me's link group's
    companion pattern (decision 15b), "" when it is not: #me is in a link group now — or joins or
    leads the one of `fan` (its leader, its shared source) —, and the same identity did each such act it did on #me's
    machine without a failure, within a dedup bucket of #me's event time, on two or more target machines of the group
    or of its source's fan-out in that bucket (`_act_seen`, `_fanned`), each counted once by whichever keys name it,
    whichever was recorded first. One that failed there, or ran on that machine alone, is not."""
    got = _group_now(me)
    who, (_impact, change) = _act_who(theirs), _signs(theirs)
    named = cache.get_json(cache.cache_key("case:gtarget", int(me)))
    t = _event_s(mine)
    lead, src = (int(got[1]), str(got[0])) if got else (int(fan[0] or 0), str(fan[1])) if fan else (0, "")
    if not (lead and who and change and isinstance(named, dict) and named and t is not None):
        return ""
    tenant = str(mine.get("tenant_id") or theirs.get("tenant_id") or "")
    acts, bucket = [], grouping_policy.current().dedup_bucket_s
    for tech in change:
        seen = [s.split("|") for s in cache.smembers(_act_key(tenant, who, tech)) if str(s).count("|") == 3]
        near = [(k, f, m) for k, at, f, m in seen if at.lstrip("-").isdigit() and abs(int(at) - t) <= bucket]
        here = {f for k, f, _m in near if k in named}
        if not here:
            continue
        if "1" in here:
            return ""
        machines: set = set()
        for k, m in sorted({(k, m) for k, f, m in near if f == "0"}):
            if m not in machines and any(
                    int(c) == lead or _group_member(int(c)) == lead or _fanned(int(c), src, t)
                    for c in cache.smembers(cache.cache_key("camp:gtarget", tenant, k)) if str(c).isdigit()):
                machines.add(m)
            if len(machines) >= 2:
                break
        if len(machines) < 2:
            return ""
        acts.append(f"{attack_tactics.name_of(tech)} ({tech})")
    return (f"the same act, {', '.join(acts)}, by {who.removesuffix(' acting')} on more than one target of link group "
            f"#{lead} in its window: that group's companion pattern, investigated in its own run"
            if acts else "")


def _reweigh(inc: int) -> None:
    """Incident #inc grew — a case folded into it, a detection absorbed —: once what a weight reads of its alert
    changed, each of its links is weighed again (`iris_enrich.incident_links`, `relink`), and a link group's member
    whose target a link now marks as one that may affect impact leaves its group (`_group_target_now`)."""
    try:
        key = cache.cache_key("link:weighed", int(inc))
        here = dict((iris_enrich.link_alerts([int(inc)]) or {}).get("alerts") or []).get(int(inc))
        basis = [_link_weight(here, set(), True), incident_keys.real(_dedup_probe(here or {}).get("src_ip")).lower()]
        if here is None or basis == cache.get_json(key):
            return
        got = iris_enrich.incident_links(int(inc))
        if not isinstance(got, dict) or got.get("error"):
            log.info("[bridge] incident %s: its links were not weighed again (%s)", inc,
                     got.get("error") if isinstance(got, dict) else got)
            return
        alerts = {int(c): x for c, x in got.get("alerts") or []}
        changed, rose = [], []
        for r in got.get("rows") or []:
            other = int(r["linked_case_id"])
            on_here, on_other = _weights(int(inc), other, {int(inc): got.get("alert") or {},
                                                           other: alerts.get(other) or {}}, r.get("entity_kind"))
            moved = [[c, lid, w] for c, lid, w, was in ((r["case_id"], r["link_id"], on_here, r.get("impact")),
                                                        (other, r.get("back_link_id"), on_other, r.get("back_impact")))
                     if lid and str(was or "") != w]
            changed += moved
            if r.get("entity_kind") in ("hostname", "dst_ip", MACHINE_LINK) \
                    and any(w.startswith(iris_enrich.LINK_MAY_AFFECT) for _c, _l, w in moved):
                rose.append((other, str(r.get("entity") or "")))
        wrote = iris_enrich.relink(int(inc), changed, decided=decision_stamp.stamp("link.reweigh")) if changed else {}
        if isinstance(wrote, dict) and wrote.get("error"):
            log.warning("[bridge] incident %s: its links' new weights were NOT recorded (%s)", inc, wrote["error"])
            return
        cache.set_json(key, basis, grouping_policy.current().campaign_chain_ttl_s)
        for other, entity in rose:
            _group_target_now(other, int(inc), entity)
    except Exception as e:                                       # noqa: BLE001 — the links stand as weighed
        log.warning("[bridge] incident %s: its links were not weighed again (%r)", inc, e)


_PAIRED = "addr:"


def _unheld(alert: dict, ip: str) -> bool:
    """Whether no machine ever reported address `ip` as its own in the address view around `alert`'s time — not a
    shared, changed-hands, VPN-pool, infrastructure or unread one."""
    got = _address_binding(alert, ip)
    return isinstance(got, dict) and got.get("state") == "unresolved" and got.get("holders") == 0


def _paired(alert: dict, targets) -> dict:
    """A link group member's target addresses that no machine reported in the address view, each paired by the
    member's own alert with the name it was logged on (a log written on the target): `{"addr:<address>": address}`
    — the key a case whose SOURCE is that address meets it by (`_machine_meet`). Only the member's own alert pairs
    them, never another case's."""
    on = host_key.of(alert)
    name = host_key.key_of(on.get("key")) if on.get("basis") in (host_key.NAMED, host_key.ON_HOST) else ""
    if not name or name not in {host_key.key_of(v) for v in targets or ()}:
        return {}
    out = {}
    for v in targets:
        k = host_key.key_of(v)
        try:
            ipaddress.ip_address(k)
        except ValueError:
            continue
        if _unheld(alert, k):
            out[f"{_PAIRED}{k}"] = v
    return out


def _machine_meet(tenant: str, cid: int, alert: dict, targets=None, group: int = 0) -> int:
    """Within
    incident_keys.WINDOW_S of event time: each member's `campaign_link_max` nearest, and every one that may affect
    impact (all on impact). `group`: the link group #cid joins, whose own cases it is not linked to
    (`_group_peer`). A source address no address-view row binds names a member's machine too when the member's own
    alert pairs it with its name (`_paired`), within ADDRESS_SLACK_S of it. The links recorded; never raises into case
    creation."""
    try:
        t = _event_s(alert)
        named = {**{k: v for v in targets for k in _machines(alert, [v])}, **_paired(alert, targets)} \
            if targets is not None else {}
        src = incident_keys.real(_dedup_probe(alert).get("src_ip")).lower()
        keys = set(named) if targets is not None else \
            _machines(alert) | ({f"{_PAIRED}{src}"} if src and _unheld(alert, src) else set())
        index, look = ("camp:gtarget", "camp:mach") if targets is not None else ("camp:mach", "camp:gtarget")
        for k in keys:
            cache.sadd(cache.cache_key(index, tenant, k), str(cid), grouping_policy.current().campaign_chain_ttl_s)
        if targets is not None:
            cache.set_json(cache.cache_key("case:gtarget", int(cid)), named, grouping_policy.current().campaign_chain_ttl_s)
        if t is None:
            return 0
        found: dict = {}
        for k in sorted(keys):
            slack = enricher.ADDRESS_SLACK_S if k.startswith(_PAIRED) else incident_keys.WINDOW_S
            cases, over = _window_read(cache.cache_key(look, tenant, k), t, skip={int(cid)}, slack=slack,
                                       must=lambda c: _full_why(_incident_of(c if targets is not None else cid)))
            if over:
                _STATE["link_over_cap"] += over
                log.info("[bridge] case %s: machine `%s` is on %d case(s) within the window past the %d newest read "
                         "for a link by machine identity, none of an incident with impact — not linked (counted)",
                         cid, k.removeprefix(_PAIRED), over, grouping_policy.current().component_max_cases)
            for c, span in cases:
                member, other = (int(cid), c) if targets is not None else (c, int(cid))
                inc = _incident_of(other)
                lead = group if targets is not None else _group_member(member) or member
                if inc is None or _worm_kin(member) or _group_peer(inc, other, lead):
                    continue
                gap = max(span[0] - t, t - span[1], 0.0)
                at = _iso(min(max(t, span[0]), span[1]))
                if (member, inc) not in found or gap < found[(member, inc)][0]:
                    found[(member, inc)] = (gap, other, k, (_iso(t), at) if targets is not None else (at, _iso(t)))
        made, near = 0, {}
        for (member, inc), (gap, other, k, times) in sorted(found.items(), key=lambda kv: kv[1][0]):
            near[member] = near.get(member, 0) + 1
            if near[member] > grouping_policy.current().campaign_link_max and not _link_weight(
                    _member_alert(int(inc)), _link_sources(member, {}), True).startswith(iris_enrich.LINK_MAY_AFFECT):
                continue
            target = (named if targets is not None else
                      cache.get_json(cache.cache_key("case:gtarget", member)) or {}).get(k) or k
            mine, theirs = _actors(_case_ents(member)), _actors(_case_ents(other))
            where = f"case #{other}" + (f" (in incident #{inc})" if int(inc) != int(other) else "")
            how = (f"by the source address its own alert pairs with its name, which no address-view row binds, "
                   f"{gap:.0f} s apart in event time (window {enricher.ADDRESS_SLACK_S} s)" if k.startswith(_PAIRED)
                   else f"by its identity (a name, an address it held at the time, its sensor), {gap:.0f} s apart in "
                        f"event time (window {incident_keys.WINDOW_S} s)")
            args = (int(member), int(inc), MACHINE_LINK, str(target), "absent" if not mine or not theirs else
                    "different", f"same machine `{k.removeprefix(_PAIRED)}` as link group member #{member}'s target "
                    f"`{target}`, {how}: {where} touches it as the machine reached, logged on or acting — linked, "
                    f"never merged", incident_keys.WINDOW_S, *times, "")
            decided = decision_stamp.stamp("machine.link")
            got = _record_link(args, decided)
            if got == "recorded":
                made += 1
            elif got != "already":
                _STATE["link_failed"] += 1
                _queue_link(args, decided)
        return made
    except Exception as e:                                       # noqa: BLE001 — a link never blocks a case
        log.warning("[bridge] case %s: its links by machine identity were not made (%r)", cid, e)
        return 0


def _group_siblings(lead: int, kin: list, src: str, targets: list) -> None:
    """Link group #lead's leader linked to each sibling group's (`_group_target_held`), once: two patterns of one
    person-less fan-out from shared source `src` reached the same machine, each investigated in its own leader's run."""
    for other in kin:
        once = cache.cache_key("group:sibling", *sorted((int(lead), int(other))))
        if cache.get_json(once):
            continue
        got = iris_enrich.record_link(
            int(lead), int(other), "src_ip", src, "absent",
            f"sibling link groups: case #{lead}'s and case #{other}'s, two patterns of one person-less fan-out from "
            f"shared source `{src}`, both reached `{'` / `'.join(targets)}`; each is investigated in its own leader's "
            f"run (playbook §3.8)", grouping_policy.current().dedup_bucket_s,
            decided=decision_stamp.stamp("group.sibling_link"))
        if isinstance(got, dict) and not got.get("error"):
            cache.set_json(once, True, grouping_policy.current().campaign_chain_ttl_s)


def _group_join(cid: int, leader: int, alert: dict, why: str, rec: dict, out: str = "", after: int = 0) -> bool:
    """Case #cid joins case #leader's link group: one link to the leader naming the group and the shared source, then
    the record that it waits on the leader's run, with its target, event time and outcome (`rec`, `_group_of`'s or
    `_worm_group`'s), the leader's table row. Its link first: a member its leader's run cannot list is never held.
    `out`: why it is linked to the group but runs on its own (`_group_target_held`) — recorded as having left it, after
    incident #`after`. False when it did not join: it is then queued on its own."""
    src, worm = rec.get("src") or "", int(rec.get("worm") or 0)
    target = "` / `".join(rec.get("targets") or ()) or "?"
    rule = enricher.dedup_signature(alert) or priority._rule(alert) or "?"
    reason = ((f"{why} — link group: the same pattern of `{rule}` on another victim of worm incident #{worm} as case "
               f"#{leader}; case #{cid} (victim `{target}`) keeps its own case and ") if worm else
              (f"{why}, so it is read with its target — link group: the same pattern of `{rule}` from source `{src}` "
               f"with no person named, within one {grouping_policy.current().dedup_bucket_s // 60}-min window as case "
               f"#{leader}; case #{cid} "
               f"(target `{target}`) keeps its own case and ")) \
        + (f"runs on its own: {out}" if out else f"is investigated in case #{leader}'s Kira run") \
        + (" (playbook §3.6, §3.8)" if worm else " (playbook §3.8)")
    try:
        got = iris_enrich.record_link(int(cid), int(leader), LINK_GROUP_KIND,
                                      f"#{int(leader)} " + (f"worm=#{worm}" if worm else f"src_ip={src}"),
                                      "absent", reason, grouping_policy.current().dedup_bucket_s,
                                      held=f"a link group's member: {why}",
                                      decided=decision_stamp.stamp("worm.join_link") if worm
                                      else decision_stamp.stamp("group.join_link"))
    except Exception as e:                                       # noqa: BLE001 — queued on its own instead
        got = {"error": repr(e)}
    if not isinstance(got, dict) or got.get("error"):
        _STATE["link_group_failed"] += 1
        log.warning("[bridge] case %s: its link to its group's leader #%s was not recorded (%s) — it is queued on its "
                    "own", cid, leader, got.get("error") if isinstance(got, dict) else got)
        return False
    said = _group_said(alert)
    if out:
        _group_leave(int(cid), int(leader), out, iris_enrich.GROUP_TARGET, after)
        cache.set_json(cache.cache_key("case:group_out", int(cid)), int(leader), grouping_policy.current().campaign_chain_ttl_s)
        return False
    if not _transition(int(cid), iris_enrich.LINK_GROUP, f"join@{int(leader)}",
                       json.dumps({"leader": int(leader), "rule": rule, "source": src, "why": why,
                                   "target": rec.get("targets") or [], "t": rec.get("t"), "outcome": said,
                                   "lead_target": rec.get("tg") or [],
                                   **({"worm": worm} if worm else {})}),
                       decided=decision_stamp.stamp("group.join")):
        _STATE["link_group_failed"] += 1
        return False
    cache.set_json(cache.cache_key("case:group", int(cid)), int(leader), grouping_policy.current().campaign_chain_ttl_s)
    _STATE["link_group_members"] += 1
    log.info("[bridge] case %s joined case %s's link group (%s from %s, target %s) — investigated in its run", cid,
             leader, rule, f"worm incident #{worm}" if worm else src, target)
    return True


def _group_leave(cid: int, leader: int, why: str, kind: str, after: int = 0) -> None:
    """Case #cid leaves case #leader's link group and is queued on its own: `why`, of `kind`
    (`iris_enrich.GROUP_EVIDENCE`, `GROUP_CAPACITY`, `GROUP_TARGET`); `after`, the incident linked on its target that
    it left on, which the queue runs first (`case_state.queue`)."""
    left = (decision_stamp.stamp("group.leave_target") if kind == iris_enrich.GROUP_TARGET else
            decision_stamp.stamp("group.leave_evidence") if kind == iris_enrich.GROUP_EVIDENCE else
            decision_stamp.stamp("group.leave_leader"))
    if _transition(int(cid), iris_enrich.LINK_GROUP, f"left@{int(time.time() * 1000)}",
                   json.dumps({"leader": 0, "was": int(leader), "left": str(why), "kind": kind,
                               **({"after": int(after)} if after else {})}), decided=left):
        cache.set_json(cache.cache_key("case:group", int(cid)), 0, grouping_policy.current().campaign_chain_ttl_s)
        if kind == iris_enrich.GROUP_EVIDENCE:
            cache.set_json(cache.cache_key("case:group_own", int(cid)), str(why), grouping_policy.current().campaign_chain_ttl_s)
        _STATE["link_group_left"] += 1
        log.info("[bridge] case %s left case %s's link group — %s; it is queued on its own", cid, leader, why)


def _group_own(cid, why: str = "") -> str:
    """Why case #cid, of a link group, has evidence of its own, so it is an incident on its target:
    a member's that took it out of its group (`_group_leave`), or — `why`, recorded once — that of its leader or of a
    case that left it: a detection with evidence of its own joined it (`_impact_joined`); "" when none."""
    key = cache.cache_key("case:group_own", int(cid))
    got = cache.get_json(key)
    if isinstance(got, str) or not why:
        return got if isinstance(got, str) else ""
    if _transition(int(cid), iris_enrich.LINK_GROUP, f"own@{int(time.time() * 1000)}",
                   json.dumps({"leader": 0, "own": str(why), "kind": iris_enrich.GROUP_EVIDENCE}),
                   decided=decision_stamp.stamp("group.own")):
        cache.set_json(key, str(why), grouping_policy.current().campaign_chain_ttl_s)
        log.info("[bridge] case %s, of a link group, has evidence of its own — %s; it is an incident on its target",
                 cid, why)
    return str(why)


def _group_own_on(tenant: str, inc: int, targets: list) -> bool:
    """Whether incident #inc holds a detection of its own on one of `targets` — its own case's or one folded into it
    (`camp:host`) —, not only a member of the link group it leads, which its same-host links stand for there."""
    keys = {host_key.key_of(t) for t in targets or ()} - {""}
    return any(_incident_of(int(c)) == int(inc) for k in keys
               for c in cache.smembers(cache.cache_key("camp:host", tenant, k)) if str(c).isdigit())


def _group_seated(cid) -> bool:
    """Whether case #cid was seated in a link group (`case:group_src`), its leader or a member, in it now or not."""
    return isinstance(cache.get_json(cache.cache_key("case:group_src", int(cid))) if cid else None, list)


def _group_read(v: dict) -> set:
    """The member cases the run that concluded `v` read whole (`iris_enrich.checklist_json`'s `link_group_read`, on
    `case_record`'s verdict); none when it says none."""
    got = v.get("link_group_read") if isinstance(v, dict) else None
    return {int(c) for c in got if isinstance(c, int) and not isinstance(c, bool)} if isinstance(got, list) else set()


def _group_held(cid: int, q: dict, seen: dict) -> bool:
    """Whether case #cid, a link group's member (`q`, its queue entry), waits on its leader's run this sweep (playbook
    §3.8). Its leader — or the incident its leader was folded into — investigates it; a conclusion is noted on it once
    (`_group_report`), and only one whose run's table held it (`_group_read`); a conclusion noted on it by an earlier
    run stands. A member that joined after the run read the group asks its leader for one more run (`_GROUP_UNREAD`, its attempts bound it); a leader that cannot run again
    (closed, exhausted, past its attempts) or that ended with no conclusion lets it go: it is queued on its own.
    `seen`: each leader's (incident, verdict, entry) read once a sweep. A record that cannot be read holds it till the
    next sweep."""
    leader = int(q.get("group_leader") or 0)
    if not leader:
        return False
    if leader not in seen:
        lead = _absorb_target(leader)
        lq = _PQ_LAST["by_id"].get(int(lead)) if lead else None
        v = None
        if not lead or (lq or {}).get("concluded_any"):
            try:
                rec = _case_record(int(lead or leader)) or {}
            except _Unread:
                seen.setdefault("_waiting", set()).add(int(cid))
                return True
            v = rec.get("verdict") if isinstance(rec.get("verdict"), dict) else None
        elif (lq or {}).get("exhausted"):
            v = {"dispatch_id": f"exhausted@{lq.get('auto_dispatch_id') or ''}", "ai_final_by": "the platform",
                 "ai_final_verdict": "none — handed to an analyst",
                 "link_group_read": (((lq.get("interim") or {}).get("inputs") or {}).get("group") or []),
                 "ai_final_conclusion": f"case #{lead}'s runs ended with no conclusion "
                                        f"({lq.get('exhausted_reason') or 'attempt_cap'}); an analyst works it and the "
                                        f"members its last run read"}
        seen[leader] = (int(lead) if lead else 0, v, lq or {})
    lead, v, lq = seen[leader]
    if lead and int(lead) != leader and not q.get("group_reported") and _worm_kin(cid):
        _group_leave(int(cid), leader, f"its leader #{leader} was folded into incident #{lead}, whose run reads that "
                                       f"incident's alert, not this group's pattern", iris_enrich.GROUP_CAPACITY)
        _src, _head, worm, host = cache.get_json(cache.cache_key("case:group_src", int(cid)))
        return _worm_group(str(q.get("tenant_id") or ""), int(worm), int(cid), str(host), again=True)
    run = str((v or {}).get("dispatch_id") or (v or {}).get("run_id") or "")
    read = bool(v) and int(cid) in _group_read(v)
    if read and run != str(q.get("group_reported") or ""):
        if seen.setdefault("_reports", 0) < BRIDGE_GROUP_REPORTS_PER_SWEEP:
            seen["_reports"] += 1
            _group_report(int(cid), leader, int(lead or leader), v)
        else:
            seen.setdefault("_lagging", set()).add(int(lead or leader))
            seen.setdefault("_waiting", set()).add(int(cid))
    if not read and q.get("group_reported"):
        _STATE["link_group_held"] += 1
        return True
    later = run != str(lq.get("dispatch_id") or "")
    again = bool(lead) and not lq.get("exhausted") and (later or int(lq.get("attempts") or 0) < BRIDGE_KIRA_MAX_ATTEMPTS)
    if v and not read and again and not later:
        _GROUP_UNREAD.add(int(lead))
    if read or (again if v else lead):
        _STATE["link_group_held"] += 1
        if not read:
            seen.setdefault("_waiting", set()).add(int(cid))
        return True
    _group_leave(int(cid), leader, f"its leader #{leader} ended with no conclusion of its run" if not v else
                 f"no run of its leader #{leader} read it, and none can run again", iris_enrich.GROUP_CAPACITY)
    return False


def _group_report(cid: int, leader: int, ran: int, v: dict) -> None:
    """The conclusion of the run that investigated link group member #cid — case #ran's, its leader #leader or the
    incident the leader folded into — on the member: a note naming the verdict and where the report is, then the record
    that it carries that run's (so it is written once)."""
    run = str(v.get("dispatch_id") or v.get("run_id") or "")
    verdict = str(v.get("ai_final_verdict") or v.get("ai_proposed_verdict") or "?")
    try:
        mine = (_case_record(int(cid)) or {}).get("alert") or {}
        n = sum(isinstance(e, dict) for e in mine.get("contributing_events") or [])
        look = f"{n} event(s), in the *{iris_enrich.CONTRIBUTING_EVENTS_FILE}* evidence file" if n else ""
    except _Unread:
        look = "its count unread"
    try:
        iris_enrich.add_note(int(cid), iris_enrich.LINK_GROUP_NOTE,
                             f"# Investigated by pattern in case #{ran}'s run\n\n"
                             f"This case is a member of case #{leader}'s link group (playbook §3.8): one pattern from one "
                             f"shared source against several machines in one window, no person named. Each alert kept its "
                             f"own case; the group is investigated in its leader's Kira run, which read the group's "
                             f"exemplar alert whole and this case's row — its target, event time and every value of its "
                             f"alert unlike the exemplar's — in its table.\n\n"
                             + (f"**Not read by that run:** this case's own lookback ({look}) — its context, not the "
                                f"pattern's. It stays on this case.\n\n" if look else "")
                             + f"**Verdict of that run:** {verdict} (by {v.get('ai_final_by') or 'Kira'}, run `{run}`).  \n"
                             f"**Conclusion:** {v.get('ai_final_conclusion') or '(none stated)'}  \n"
                             f"**Report:** the *{iris_enrich.FINAL_REPORT_NOTE}* note on case #{ran}.\n\n"
                             f"An analyst's request on this case runs it on its own.")
    except Exception as e:                                       # noqa: BLE001 — asked again next sweep
        log.warning("[bridge] case %s: its group's conclusion (case #%s) was not noted (%r)", cid, ran, e)
        return
    if _transition(int(cid), iris_enrich.LINK_GROUP, f"report@{int(ran)}@{run}",
                   json.dumps({"leader": int(leader), "leader_case": int(ran), "leader_dispatch": run,
                               "leader_verdict": verdict}), decided=decision_stamp.stamp("group.report")):
        _STATE["link_group_reported"] += 1


def _dedup_miss(rec, mine: list) -> str:
    """Why the case a dedup record names cannot take this alert as its duplicate (playbook 3.3 D1), "" when it can:
    the alert's actors are the case's or a part of them; both none is one rule's burst."""
    have = rec.get("actors") if isinstance(rec, dict) else None
    if not isinstance(have, list):
        return f"D1: case #{(rec or {}).get('cid')}'s dedup record names no actor set, so no actor is known to be shared"
    extra = sorted(set(mine) - set(have))
    if not extra:
        return ""
    return (f"D1: actor {', '.join(f'`{x}`' for x in extra)} is not case #{rec.get('cid')}'s "
            f"({', '.join(f'`{x}`' for x in have) or 'none'})")


def _dedup_actor_key(dk: str, mine: list) -> str:
    """The window's key for one actor set: a second actor in the window owns a case of its own beside the first."""
    return cache.cache_key(dk, "actors", *mine)


def _claim_ttl(alert) -> int:
    """How long a dedup record of `alert` names its case: the policy's `dedup_ttl_s`, or a hunt finding's own lookback
    when longer. A hunt re-reads its whole lookback on every run and its engine's dedup lives as long
    (`hunt_engine.iris_writer`); at 3600 s here, a finding the engine emitted again after it lost its marker opened a
    second case on the same rows."""
    ttl = grouping_policy.current().dedup_ttl_s
    if isinstance(alert, dict) and alert.get("detection_engine") == "hunt":
        try:
            ttl = max(ttl, min(int(alert.get("hunt_lookback_days") or 0), 365) * 86400)
        except (TypeError, ValueError):
            pass
    return ttl


def _dedup_folded_key(cid) -> str:
    return cache.cache_key("dedup:folded", int(cid))


def _dedup_claim(key: str, cid: int, actors, alert=None, of=None, folded: bool = False) -> None:
    """The case a dedup window's key names, with the actor set D1 compares; written when the case opens, when the key is
    re-pointed to its container, and on each fold of an event-time key (`_dedup_slides`): the key names its bucket, so
    the refresh only keeps the window's case for that bucket's late repeats (D3). It lives `_claim_ttl(alert)`.
    `of`: the actors of the case a D4 fold claimed the key for (`_handle`), kept beside `actors` and never in them —
    D1 compares the detection's own actors alone (an account a later detection only tried is not the account that
    case's person acted under, G1), and `of` only ever refuses (`_dedup_shared`: D2). `folded`: a duplicate's fold
    wrote the claim, so the key is not one a member alert of the case gives (`_retire_markers` walks those): it is
    listed under the case, and retired when cases leave its incident."""
    cache.set_json(key, {"cid": int(cid), "actors": sorted(actors or []), "of": sorted(of or [])},
                   _claim_ttl(alert))
    if folded:
        cache.sadd_longest(_dedup_folded_key(cid), key, _claim_ttl(alert))


def _dedup_claim_own(key: str, cid: int, d1: list, alert=None, of=None) -> None:
    """Claim for case `cid` the key actors `d1` hold under bucket or window `key` (`_dedup_actor_key`), unless it
    names an open case of theirs already. A duplicate's fold writes it (`of`, `folded`: `_dedup_claim`)."""
    okey = _dedup_actor_key(key, d1)
    ours = cache.get_json(okey)
    if not (isinstance(ours, dict) and ours.get("cid") and not _dedup_miss(ours, d1) and _absorb_target(ours["cid"])):
        _dedup_claim(okey, int(cid), d1, alert, of=of, folded=True)


def _window_record(wk: str, d1: list, alert=None) -> tuple:
    """(key, record, link) of a producer's window `wk` for an alert of actors `d1`. `record`: the dedup record to
    fold on — the window's own when its case is open and D1 takes these actors, else the one these actors hold under
    it (a second actor's detection in the window is a case of its own, and its repeats are that case's), else None; a
    window whose case is closed answers its record, for the recurrence. `key`: the one a case opened or folded for this
    alert claims — the window's, or these actors' own under it; None when G1 refuses the source the window would fold
    on (`_window_g1`): the window names no case for this alert, and its bucket alone decides it. `link`: (the window's
    open case, the D1 or G1 miss) when it refused them."""
    rec = _dedup_legacy(cache.get_json(wk))
    if not (isinstance(rec, dict) and rec.get("cid")):
        return wk, None, None
    held = _absorb_target(rec["cid"])
    weak = _window_g1(alert, d1, held) if held and isinstance(alert, dict) else ""
    if weak:
        return None, None, (int(held), weak)
    miss = _dedup_miss(rec, d1) if held else ""
    if not miss:
        return wk, rec, None
    own = _dedup_actor_key(wk, d1)
    mine = cache.get_json(own)
    if isinstance(mine, dict) and mine.get("cid") and not _dedup_miss(mine, d1) and _absorb_target(mine["cid"]):
        return own, mine, None
    return own, None, (int(held), miss)


def _window_g1(alert: dict, d1: list, cid) -> str:
    """G1 on a fold through a producer's window (playbook 3.2, 3.3): why the source address a person-less alert shares
    with the window's case `cid` is no one actor across the window, "" when it is — positively shared at this alert's
    time (`_source_weak`, `shared_only`: the declared VPN pool, a shared host's, one the address view says two machines
    held), or bound to another machine than the one the case's pivots recorded (`_case_pivots`: it changed hands). The
    address the record states as its own machine's (`device_ip`, a detection on its own host) is not asked: the window
    is keyed on that machine, so who acted is known. Read on the window path only."""
    if any(str(x).startswith(incident_keys.PERSON_KINDS) for x in d1):
        return ""
    own = host_key.own_address(alert)
    for x in d1:
        kind, _, ip = str(x).partition("=")
        if kind != "src_ip" or not ip or (own and host_key.key_of(ip) == own):
            continue
        why, ident = _source_weak(alert, ip, shared_only=True)
        if why:
            return why
        was = next((str(i) for k, v, i in _case_pivots(cid)
                    if k == "src_ip" and str(v).strip().lower() == ip.lower() and "@" in str(i)), "")
        if "@" in ident and was and was != ident:
            return (f"G1: source `{ip}` was `{was.partition('@')[2]}`'s on case #{int(cid)} and is "
                    f"`{ident.partition('@')[2]}`'s at this alert's time — it changed hands")
    return ""


def _dedup_slides(alert: dict) -> bool:
    """Whether a fold of `alert` may refresh its dedup key's life (D3): a key of its event time names that 10-minute
    bucket, so only that bucket's detections ever reach it; a `received:` key (no event time) is the bridge's own
    receipt clock and is never refreshed."""
    return _alert_time(alert) is not None


_DEDUP_LEGACY: dict = {}


def _dedup_legacy(rec):
    """A dedup record of the form written before D1 (`{"cid": N}`, no actor set), completed from case #N's recorded
    alert (`_member_alert`): its actors as D1 reads them; whether it rested on refused actions alone is recorded too
    (`_case_refused`) when nothing did at its open. Read once per case; a record that cannot be read stays as it was,
    and D1 then links rather than folds. Any other record as is."""
    if not (isinstance(rec, dict) and str(rec.get("cid") or "").isdigit()) or isinstance(rec.get("actors"), list):
        return rec
    cid = int(rec["cid"])
    if cid not in _DEDUP_LEGACY:
        a = _member_alert(cid)
        if not isinstance(a, dict):
            return rec
        if len(_DEDUP_LEGACY) >= 4096:
            _DEDUP_LEGACY.clear()
        _DEDUP_LEGACY[cid] = _dedup_d1(a)
        if _case_refused(cid) is None:
            cache.set_json(cache.cache_key("case:refused", cid), _was_refused(a), grouping_policy.current().campaign_chain_ttl_s)
    return dict(rec, actors=list(_DEDUP_LEGACY[cid]))


def _case_refused(cid) -> bool | None:
    """Whether case #cid rests on refused actions alone, as `_handle` recorded it when the case opened, and False once a
    duplicate whose action got through folded into it; None when nothing recorded it."""
    got = cache.get_json(cache.cache_key("case:refused", int(cid)))
    return got if isinstance(got, bool) else None


def _dedup_accepted(rec, alert: dict) -> str:
    """D3 before a swarm forms (playbook 3.3): why `alert`, whose action was not refused (S2), is no duplicate of the case
    its dedup record names, which rested on refused actions alone (`_case_refused`); "" otherwise. `_escape` asks the
    same only of an incident that is a swarm already; the bot's login that got through before its swarm's tenth case is
    the same act. Only positive evidence that it got through counts: a detection that reports failed attempts and
    carries no outcome (`_account_tried`: the spray hunt, the AD failures detector, a Flink tier's T1110) is the same
    spray, and joins the refused case."""
    if not (isinstance(rec, dict) and str(rec.get("cid") or "").isdigit()) or _was_refused(alert) \
            or _account_tried(alert):
        return ""
    if _case_refused(rec["cid"]) is not True:
        return ""
    refused, accepted = priority.outcome(alert)
    return (f"{accepted} of its actions were accepted" if accepted else
            "S2: no record says its action was refused") + \
        f", and case #{rec.get('cid')} rested on refused actions alone"


def _dedup_source(tenant: str, alert: dict) -> tuple:
    """(key, address) of the alert's source in its window when its dedup entity is a person (D2): read only to link a
    case of another person from that address, never to fold — its own namespace (`d2-link`), never the dedup key of
    an alert keyed on that address. (None, "") otherwise."""
    ent = _dedup_entity(alert) or ""
    src = incident_keys.real(_dedup_probe(alert).get("src_ip"))
    if not src or not ent.startswith(incident_keys.PERSON_KINDS):
        return None, ""
    dk = _dedup_key(tenant, alert, f"src_ip={src.lower()}")
    return (cache.cache_key(dk, "d2-link") if dk else None), src


def _dedup_shared(tenant: str, alert: dict, mine: list, rec=None) -> str:
    """D2 with G2 on an alert keyed on its source address that names no person: why that address is no actor to fold
    on into the case `rec` names — it came with more than one person in the window (`_note_people`) and that case names
    one — "" when it is not. A case that names no person takes a person-less repeat of its own actors: folding it there
    says nothing of who sat behind the address. A closed case's record refuses nothing by it: the detection re-fired after the case closed is the
    recurrence `_handle` notes on its new case, and a refusal there lost the tie to the closed case."""
    ent = _dedup_entity(alert) or ""
    if not ent.startswith("src_ip=") or any(a.startswith(incident_keys.PERSON_KINDS) for a in mine):
        return ""
    rec = rec if isinstance(rec, dict) else {}
    claimed = sorted(str(a) for a in rec.get("of") or () if str(a).startswith(incident_keys.PERSON_KINDS)) \
        if str(rec.get("cid") or "").isdigit() and _absorb_target(int(rec["cid"])) else []
    if not claimed and not any(str(a).startswith(incident_keys.PERSON_KINDS) for a in rec.get("actors") or ()):
        return ""
    addr = ent.partition("=")[2]
    who = sorted(str(p) for p in (cache.smembers(cache.cache_key("camp:who", tenant, "src_ip", addr)) or ()))
    if len(who) > 1:
        return (f"D2: source `{addr}` came with {len(who)} people within {incident_keys.WINDOW_S} s "
                f"({', '.join(f'`{p}`' for p in who)}) and this detection names none — which one, no evidence says")
    return (f"D2: the same source address names {', '.join(f'`{x}`' for x in claimed)} on case #{rec.get('cid')} — "
            f"a detection of another event folded this key there (D4) — and no person here: whose this detection "
            f"is, no evidence says" if claimed else "")


def _dedup_personless(dk: str, mine: list) -> str:
    """D2 on an alert keyed on its source address that names no person: why the person a case of that address in this
    window names is not known to be this detection's, with that case's id — ("", 0) when no such case is recorded."""
    rec = cache.get_json(cache.cache_key(dk, "d2-link"))
    if any(a.startswith(incident_keys.PERSON_KINDS) for a in mine) or not (isinstance(rec, dict) and rec.get("cid")):
        return "", 0
    theirs = sorted(a for a in rec.get("actors") or [] if a.startswith(incident_keys.PERSON_KINDS))
    return (f"D2: the same source address names {', '.join(f'`{x}`' for x in theirs) or 'a person'} on case "
            f"#{rec['cid']} and no person here — whose this detection is, no evidence says"), int(rec["cid"])


def _dedup_other_person(rec, mine: list) -> str:
    """Why a case the alert's source address keys in its window is another person's (D2), "" when it is not."""
    if not (isinstance(rec, dict) and rec.get("cid") and isinstance(rec.get("actors"), list)):
        return ""
    theirs = {a for a in rec["actors"] if a.startswith(incident_keys.PERSON_KINDS)}
    ours = {a for a in mine if a.startswith(incident_keys.PERSON_KINDS)}
    if not theirs or not ours or theirs == ours:
        return ""
    return (f"D2: the same source address names {', '.join(f'`{x}`' for x in sorted(ours))} here and "
            f"{', '.join(f'`{x}`' for x in sorted(theirs))} on case #{rec['cid']} — two people behind one address")


def _dedup_link(cid: int, target: int, alert: dict, why: str, kind: str = "", value: str = "",
                basis: dict | None = None) -> None:
    """Case `cid` opened beside case `target` a dedup rule named, and linked to it with the rule that failed
    (playbook 3.3): a link can become a fold later, a fold cannot be undone. D3 is the swarm's escape (`_escaped`).
    `basis`: how `target` was found when not through the dedup window — {"said", "window_s", "code"} of a D4 link
    (the two share an event, `_same_event`) or a score crossing's (`_score_place`); the window's own link says
    its signature, entity and bucket."""
    if not (kind and value):
        ent = _dedup_entity(alert) or ""
        k, _, v = ent.partition("=")
        kind, value = incident_keys.ENTITY_KIND_FIELD.get(k, k), v
        if kind not in iris_enrich.LINK_KINDS:
            kind, value = next(((k2, v2) for k2, v2 in incident_keys.entities(alert) if k2 in iris_enrich.LINK_KINDS),
                               ("", ""))
    if why.startswith("D3"):
        _escaped(int(target), int(cid), alert, why, kind or None, value or None,
                 decided=decision_stamp.stamp("escape.dedup"))
        return
    _STATE["dedup_linked"] += 1
    log.warning("[bridge] case %s opened beside case %s its dedup window named: %s — linked, not folded",
                cid, target, why)
    if not (kind and value):
        log.warning("[bridge] case %s: no entity to link it to case %s by — %s", cid, target, why)
        return
    if basis:
        said, window_s = f"{why} — {basis['said']}", int(basis.get("window_s") or 0)
        decided = decision_stamp.stamp("score.link") if basis.get("code") == "score.link" else \
            decision_stamp.stamp("dedup.same_event_link")
    else:
        said = (f"{why} — the same signature `{enricher.dedup_signature(alert) or '?'}` on {kind} `{value}` within "
                f"one {grouping_policy.current().dedup_bucket_s // 60}-min window as case #{target}")
        window_s, decided = grouping_policy.current().dedup_bucket_s, decision_stamp.stamp("dedup.miss_link")
    try:
        got = iris_enrich.record_link(int(cid), int(target), kind, str(value),
                                      "different" if _dedup_actors(alert) else "absent", said, window_s,
                                      held=f"not a duplicate: {why}",
                                      impact=_weights(int(cid), int(target), kind=kind), decided=decided)
        if isinstance(got, dict) and got.get("error"):
            log.warning("[bridge] case %s: its link to case %s was not recorded (%s)", cid, target, got["error"])
    except Exception as e:                                       # noqa: BLE001 — a link never blocks a case
        log.warning("[bridge] case %s: its link to case %s was not recorded (%r)", cid, target, e)


D4_PER_EVENT = 8
D4_PER_ENTITY = 32
_D4_MARK = ("src_ip", "dst_ip", "src_port", "dst_port", "user_name", "process_name", "process_pid")
_D4_GROUP_ID = ("session_id", "query_id", "traceID", "trace_id", "attack_id", "flow_id")


def _event_record(e: dict) -> dict:
    """An event record with what its `raw` holds under the keys it does not carry itself: a Flink tier names an event
    by its id, its time and `raw`, the gateway's whole event as JSON text (`MatchExtractors.eventRef`), so the machine
    it happened on is in there."""
    raw = e.get("raw")
    if isinstance(raw, str) and raw.lstrip()[:1] == "{":
        try:
            got = json.loads(raw)
        except ValueError:
            got = None
        if isinstance(got, dict):
            return {**got, **{k: v for k, v in e.items() if v not in (None, "")}}
    return e


def _event_mark(e: dict) -> list:
    """What an event record holds that tells it from another of its id in its second (`_D4_MARK`), as `field=value`."""
    out = []
    for k in _D4_MARK:
        v = str(e.get(k) if e.get(k) is not None else "").strip().lower()
        if v and v not in case_literals.NOT_A_VALUE:
            out.append(f"{k}={case_literals.canonical_address(v) or v}")
    return out


def _id_counts(eid: str, rec=None) -> bool:
    """Whether an event id is a counter, a message type or a group's id, not one event's own name: all digits (a
    FortiGate `logid`, a PAN `seqno`, a Windows EventRecordID, a Suricata `flow_id`), or the id its record `rec` also
    carries as its session's, query's, trace's, attack's or flow's (`_D4_GROUP_ID`)."""
    eid = str(eid).strip()
    if eid.isdigit():
        return True
    return isinstance(rec, dict) and any(str(rec.get(k) if rec.get(k) is not None else "").strip() == eid
                                         for k in _D4_GROUP_ID)


def _marks_agree(eid: str, a, b, counts: bool = False) -> bool:
    """Whether two records of one machine, id and second are one event by what they hold: no field both name differs,
    and for a counter id (`_id_counts`, or `counts`: either record said so) both name at least one."""
    a, b = (dict(x.split("=", 1) for x in m or () if "=" in str(x)) for m in (a, b))
    both = set(a) & set(b)
    if any(a[k] != b[k] for k in both):
        return False
    return bool(both) or not (counts or _id_counts(eid))


def _event_ref(e: dict, host: str = ""):
    """(machine key, event id, second, second, mark, whether its id counts, "") of one event record, on the machine it
    names (its own field, else its `raw`'s), else `host`; a machine of "" when neither names one; None when it has no
    id or no time. The last item is the hunt a row's id came from (`_event_refs`), "" for a record."""
    rec = _event_record(e)
    eid, t = str(rec.get("event_id") or "").strip(), entity_scope.event_time(e) or entity_scope.event_time(rec)
    if not eid or eid.lower() in case_literals.NOT_A_VALUE or t is None:
        return None
    s = int(t.replace(tzinfo=dt.timezone.utc).timestamp())
    return host_key.key_of(rec.get("hostname")) or host, eid, s, s, tuple(_event_mark(rec)), _id_counts(eid, rec), ""


_ROW_SEP = "\x1f"


def _row_of(alert: dict) -> str:
    """The hunt row a finding's alert is, as the D4 index names it: its hunt, and — when its engine said which of
    the hunt's rows it is (`hunt_row_key`, `iris_writer._finding_entity`) — that identity after `_ROW_SEP`. An
    alert that does not say (sent before the engine named it) is its hunt's and no particular row."""
    name = str(alert.get("hunt_name") or alert.get("rule_id") or "hunt").strip() or "hunt"
    key = alert.get("hunt_row_key")
    return f"{name}{_ROW_SEP}{key.strip()}" if isinstance(key, str) else name


def _row_hunt(row: str) -> str:
    return str(row or "").partition(_ROW_SEP)[0]


def _row_again(row: str, theirs: str) -> bool:
    """Whether two index names are one hunt's one row (its next run, its retro run): both say which row, and it is
    the same. The hunt's name alone is not that: two rows of one hunt are two findings."""
    return bool(row) and _ROW_SEP in row and row == theirs


def _event_refs(alert: dict) -> tuple:
    """(`_event_ref` of each event `alert`'s detection fired on, and a hunt row's ids over the span its row covers; how
    many of its events no index entry can vouch for). The alert's own record, its `_raw` and a hunt's row are on the
    alert's machine when they name none; an event a Flink tier matched (`matched_events`) is only on the machine it
    names — a chain's first step happened on another host than its last, whose fields the alert carries — never keyed
    under a machine it was not seen on. An event on no machine (an API's audit record, an IdP's sign-in) is keyed under
    none ("") by an id that is its own name; a counter or group id there names nothing and is counted. An id the row
    itself carries as its session's, query's, trace's or attack's (`_D4_GROUP_ID`) stays a ref, marked as one that
    counts: over a span it is held by no case, and the case that names it too is linked (`_d4_targets`). A row's id
    carries its hunt and which of its rows it is (the ref's last item, `_row_of`): no record says what the id names."""
    a = alert if isinstance(alert, dict) else {}
    host = host_key.of(a)["key"]
    out, loose = [], 0
    for e in entity_scope.triggering_events(a):
        own = e is a or e is a.get("_raw") or e is a.get("hunt_match")
        r = _event_ref(e, host if own else "")
        if r and (r[0] or not r[5]):
            out.append(r)
        elif r:
            loose += 1
    hunt = a.get("hunt_match") if isinstance(a.get("hunt_match"), dict) else {}
    lo, hi = (entity_scope.parse_ts(hunt.get(k)) for k in ("first_seen", "last_seen"))
    ids = list(dict.fromkeys(v for i in hunt.get("event_ids") or []
                             if (v := str(i or "").strip()) and v.lower() not in case_literals.NOT_A_VALUE))
    keyed = bool(lo or hi)
    loose += sum(1 for v in ids if _id_counts(v) or not keyed)
    if keyed:
        lo, hi = (int(x.replace(tzinfo=dt.timezone.utc).timestamp()) for x in (lo or hi, hi or lo))
        row = _row_of(a)
        out += [(host, v, lo, hi, (), _id_counts(v, hunt), row) for v in ids if not _id_counts(v)]
    return list(dict.fromkeys(out)), loose


def _full_names(alert: dict) -> dict:
    """{machine key: the full DNS names `alert` and the events it fired on give that machine}: `web01.corp.example`
    and `web01.dmz.example` are one key (`host_key.key_of`, the first label) and two machines (playbook 4.2 H2)."""
    a = alert if isinstance(alert, dict) else {}
    bound = a.get("address_binding") if isinstance(a.get("address_binding"), dict) else {}
    names = [host_key.named(a), a.get("fqdn"), bound.get("hostname") if bound.get("state") == "bound" else ""]
    names += [n for e in entity_scope.triggering_events(a) if isinstance(e, dict)
              for n in (_event_record(e).get("hostname"), _event_record(e).get("fqdn"))]
    out: dict = {}
    for n in names:
        v = str(n or "").strip().lower().rstrip(".")
        if "." in v and not case_literals.canonical_address(v):
            out.setdefault(host_key.key_of(v), set()).add(v)
    return out


def _two_machines(tenant: str, key: str, mine, theirs) -> str:
    """H2 on a fold that rests on machine key `key` (playbook 4.2, FM-13): why the key is not shown to be one machine
    on both sides, "" when it is. `mine`, `theirs`: the full names the alert and the case give it. Both known, they
    must be one name. One side knowing only the label, the fold is refused when two full names were seen under the
    key at all (`camp:hostfq`, with these)."""
    mine, theirs = ({str(n) for n in x or () if host_key.key_of(n) == key} for x in (mine, theirs))
    names = mine | theirs
    if not (mine and theirs):
        names |= {str(n) for n in cache.smembers(cache.cache_key("camp:hostfq", tenant, key)) or ()}
    if len(names) < 2:
        return ""
    return (f"H2: {len(names)} full names were seen under `{key}` ({', '.join(f'`{n}`' for n in sorted(names))}) — "
            f"one key, not one machine")


def _d4_key(tenant: str, host: str, eid: str) -> str:
    return cache.cache_key("d4", tenant, host, eid)


def _d4_entity_key(tenant: str, kind: str, value: str) -> str:
    return cache.cache_key("d4e", tenant, kind, value)


def _d4_split_key(tenant: str, cid: int) -> str:
    return cache.cache_key("d4:split", tenant, int(cid))


def _d4_entities(alert: dict, d1: list) -> list:
    """[(kind, value)] a case of `alert` is indexed under for a score crossing on that entity to link it
    (`_score_place`): the machine it names once a sensor's or an appliance's name is taken out
    (`_dedup_probe`: every flow through a firewall carries the firewall's) and each actor D1 reads off it — the
    person, the source address."""
    out = []
    host = host_key.of(alert)["key"]
    if host and host_key.key_of(host_key.named(_dedup_probe(alert))) == host:
        out.append(("host", host))
    for x in d1:
        k, _, v = str(x).partition("=")
        if k in ("user_key", "user_name", "src_ip") and v:
            out.append((k, v))
    return out


def _d4_record(tenant: str, cid: int, alert: dict, own: bool = True, events: bool = True) -> None:
    """Index case `cid` as holding the events `alert` fired on (`_event_refs`), with the actors D1 reads off it, what
    each event holds, the full names its machine was given (`_full_names`, H2), whether the event's id counts
    (`_id_counts`), the hunt whose row named it with no record (`row`) and the alert's key — and under each entity a
    score crossing may find it by to link it (`_d4_entities`), with the span of those events — for the life of a
    case's records (`campaign_chain_ttl_s`). `own`: the alert opened `cid`; False for a duplicate folded into it,
    which a later split of `cid` no longer vouches for (`_d4_live`). Never raises: an index is no reason a case did not open."""
    try:
        actors, by, now = _dedup_d1(alert), str(alert.get("alert_key") or ""), time.time()
        ttl = grouping_policy.current().campaign_chain_ttl_s
        refs = _event_refs(alert)[0]
        full = _full_names(alert)
        for host, eid, lo, hi, mark, counts, row in (refs if events else []):
            key = _d4_key(tenant, host, eid)
            held = [x for x in (cache.get_json(key) or []) if isinstance(x, dict)
                    and (x.get("cid"), x.get("lo"), x.get("hi"), x.get("mark")) != (int(cid), lo, hi, list(mark))]
            cache.set_json(key, (held + [{"cid": int(cid), "lo": lo, "hi": hi, "actors": actors, "by": by,
                                          "mark": list(mark), "own": bool(own), "at": now, "counts": bool(counts),
                                          "fq": sorted(full.get(host) or ()), "row": row}])[-D4_PER_EVENT:], ttl)
        t = _event_s(alert)
        span = [s for r in refs for s in (r[2], r[3])] or ([int(t)] if t is not None else [])
        if not span:
            return
        split = _d4_split(tenant, cid)
        for kind, value in _d4_entities(alert, actors):
            key = _d4_entity_key(tenant, kind, value)
            held = [x for x in (cache.get_json(key) or []) if isinstance(x, dict)]
            mine = next((x for x in held if x.get("cid") == int(cid) and bool(x.get("own")) == bool(own)
                         and float(x.get("at") or 0) > split), None)
            new = {"cid": int(cid), "own": bool(own), "at": now, "by": by,
                   "lo": min([*span, *([mine["lo"]] if mine else [])]),
                   "hi": max([*span, *([mine["hi"]] if mine else [])])}
            rest = [x for x in held if not (x.get("cid") == int(cid) and bool(x.get("own")) == bool(own))]
            if len(rest) >= D4_PER_ENTITY:
                keep = sorted((int(x["cid"]), i) for i, x in enumerate(rest) if _absorb_target(x.get("cid") or 0))
                rest = [rest[i] for _c, i in keep[:D4_PER_ENTITY - 1]]
            cache.set_json(key, rest + [new], ttl)
    except Exception as e:                                       # noqa: BLE001 — a record never blocks a case
        log.warning("[bridge] case %s: the events it holds were NOT indexed for D4 (%r)", cid, e)


def _d4_split(tenant: str, cid) -> float:
    """When cases last left incident #cid (a split, an analyst's reopen: `_retire_markers`), 0 when none did."""
    try:
        return float(cache.get_json(_d4_split_key(tenant, int(cid))) or 0)
    except (TypeError, ValueError):
        return 0.0


def _d4_live(tenant: str, x: dict) -> bool:
    """Whether an index entry still says where its events belong (G5): a duplicate folded into an incident some of
    whose cases have left since (`own` False, written before `_d4_split`) may be of a case that left — the entry names
    the incident only — so it vouches for nothing; a case's own events follow the case (`_absorb_target`)."""
    return bool(x.get("own", True)) or float(x.get("at") or 0) > _d4_split(tenant, x.get("cid") or 0)


def _d4_targets(tenant: str, refs: list, mine: str = "", key=_d4_key) -> tuple:
    """({open case: {"eid": an event id it holds, "actors": its entries', "hosts": the machines of those events,
    "fq": the full names they were given, "refs": the refs it holds, "again": whether one of them is one hunt's
    one row read again, "by": the alerts that brought them}}, how many of `refs` no open case holds,
    {open case: (an id it shares that proves no event, why)}) over the cases indexed as holding one of `refs`
    — the same machine and event id, a second within the other's span, nothing either record holds differing
    (`_marks_agree`) — each followed to its open container. An id that counts on either side (`_id_counts`: a
    counter, a session's or a query's id) is one event only between two records of one second: against a hunt row's
    span it proves nothing, and the case is answered third, to be linked. So is an id two different hunts' rows
    both hold with no record of the event on either side: a row stored before the gateway named each record
    carries its session's, query's, trace's or attack's id as `event_id`, and nothing in two rows says which kind
    this one is; one hunt's one row read again (its next run, its retro run: the same hunt and the same row
    identity, `_row_again`) still shares its events, a session's or a query's id among them. An entry
    the alert keyed `mine` wrote is its own earlier delivery, not another detection: a redelivered alert is decided
    again as it was the first time."""
    out: dict = {}
    near: dict = {}
    unheld = 0
    for host, eid, lo, hi, mark, counts, row in refs:
        held = False
        for x in cache.get_json(key(tenant, host, eid)) or []:
            if not isinstance(x, dict) or (mine and x.get("by") == mine):
                continue
            try:
                c, xl, xh = int(x["cid"]), int(x["lo"]), int(x["hi"])
            except (KeyError, TypeError, ValueError):
                continue
            both = bool(counts or x.get("counts"))
            if not (max(lo, xl) <= min(hi, xh) and _d4_live(tenant, x)):
                continue
            theirs = str(x.get("row") or "")
            again = _row_again(row, theirs)
            if both and (lo != hi or xl != xh) and not again:
                t = _absorb_target(c)
                if t:
                    near.setdefault(int(t), (eid, f"D4: event id `{eid}` is a counter's, a session's or a query's, "
                                                  f"not one event's own name, and one side holds it over a hunt "
                                                  f"row's span — no shared event is proven"))
                continue
            if row and (theirs or xl != xh) and theirs != row:
                t = _absorb_target(c)
                if t:
                    near.setdefault(int(t), (eid, f"D4: event id `{eid}` is held on both sides by a hunt row over "
                                                  f"its span (`{_row_hunt(row)}` here, "
                                                  f"`{_row_hunt(theirs) or 'a row stored before rows named their hunt'}` "
                                                  f"on the case{', another row of it' if _row_hunt(theirs) == _row_hunt(row) else ''}"
                                                  f") with no record of the event in hand — one event's "
                                                  f"own name or a session's, a query's or a trace's stored as one, "
                                                  f"nothing says: no shared event is proven"))
                continue
            if not (again or _marks_agree(eid, mark, x.get("mark"), both)):
                continue
            t = _absorb_target(c)
            if t:
                held = True
                got = out.setdefault(int(t), {"eid": eid, "actors": set(), "hosts": set(), "fq": set(),
                                              "refs": set(), "again": False, "by": set()})
                got["actors"] |= set(x.get("actors") or []) | incident_keys.unnamed(mark, x.get("mark"), xl == xh)
                got["refs"].add((host, eid, lo, hi))
                got["again"] = got["again"] or again
                got["by"].add(x.get("by"))
                got["hosts"].add(host)
                got["fq"] |= {str(n) for n in x.get("fq") or []}
        unheld += not held
    return out, unheld, {t: e for t, e in near.items() if t not in out}


def _same_event(tenant: str, alert: dict, d1: list) -> tuple:
    """D4 (playbook 3.3): (case, basis, [], the actors that case's entries of those events name) when every event
    `alert` fired on is already the evidence of one open incident and D1, D3 and G5 hold there; (None, "", links,
    []) otherwise, `links` naming the rule that failed for each open case holding one of its events, none when no
    open case holds one. More than one open incident holding its events is G4 as written: linked to all, folded
    into none — a carve-out that picked the earliest of two hunts' cases for a detection carrying the event's
    record was not approved and is gone. An alert with an event no case holds, or one whose
    machine it does not name, carries evidence of its own (a CEP chain's later step, a hunt row's other launches):
    it is linked. That is a dedup of one finding, never a pick
    among incidents: without it, once a second case held the row's event, every later run opened one more case,
    each linked to all the earlier ones. Several cases holding the row (one of its runs was refused somewhere and
    opened its own) are each asked, the earliest-opened that takes it is the one; none taking it, it is linked to
    every case that holds its events."""
    refs, loose = _event_refs(alert)
    targets, unheld, near = _d4_targets(tenant, refs, str(alert.get("alert_key") or ""))
    unheld += loose

    def link(t, why, eid=""):
        span = [s for r in refs for s in (r[2], r[3])]
        return (t, why, "", "", {"code": "dedup.same_event_link", "window_s": max(span) - min(span) if span else 0,
                                 "said": f"an event it fired on{f' (`{eid}`)' if eid else ''} is named as one case "
                                         f"#{t}'s detection fired on"})
    if not targets:
        return None, "", [link(t, why, eid) for t, (eid, why) in sorted(near.items())], []
    full = _full_names(alert)

    def judge(target, got) -> str:
        """Why case `target`, which holds every event of the alert, may not take it; "" when it may."""
        extra = sorted(set(d1) - got["actors"])
        if extra:
            return (f"D4 D1: actor {', '.join(f'`{x}`' for x in extra)} is not case #{target}'s "
                    f"({', '.join(f'`{x}`' for x in sorted(got['actors'])) or 'none'})")
        apart = next((w for h in sorted(got["hosts"])
                      if (w := _two_machines(tenant, h, full.get(h), got["fq"]))), "")
        if apart:
            return f"D4 {apart}: linked, never merged across machines"
        escape = _escape(target, alert) or _dedup_accepted({"cid": target}, alert)
        return (f"D3 — {escape}" if escape else "") or _apart_hold(tenant, target, alert)

    def taken(target, got):
        return target, f"D4 · the {len(refs)} event(s) it fired on (`{got['eid']}`…) are case #{target}'s detections'", \
            [], sorted(got["actors"])
    if len(targets) > 1:
        whole = {(r[0], r[1], r[2], r[3]) for r in refs}
        mine = [t for t in sorted(targets) if targets[t]["again"] and targets[t]["refs"] >= whole] \
            if refs and not unheld else []
        for t in mine:
            if not judge(t, targets[t]):
                return taken(t, targets[t])
        why = (f"D4 G4: its events are the evidence of {len(targets)} open incidents "
               f"({', '.join(f'#{t}' for t in sorted(targets))}) — which one, no evidence says")
        return None, "", [link(t, why, targets[t]["eid"]) for t in sorted(targets)], []
    (target, got), = targets.items()
    why = (f"D4: {unheld} of the {len(refs) + loose} events it fired on are no open case's — it carries evidence of "
           f"its own" if unheld else judge(target, got))
    if why:
        return None, "", [link(target, why, got["eid"])], []
    return taken(target, got)


SCORE_ENGINE = iris_enrich.SCORE_ENGINE
SCORE_LINKS_MAX = 5


def _summed(alert: dict, scored: list | None = None) -> tuple:
    """(the events `alert` rests on, who acted in those it fired on, the values that are a sensor's or an appliance's, who acted
    in any) for `score_fold`: beside those it fired on, a crossing's of its lookback that it summed (`score_fold.carrying`)."""
    kind = score_fold.scored(alert)[0] if score_fold.crossed(alert) else ""
    mine = score_fold.carrying(alert, (alert.get("contributing_events") or []) + (scored or [])) if kind else []
    refs = list(dict.fromkeys(_event_refs(alert)[0] + [r for e in mine if (r := _event_ref(e)) and r[0]]))
    fired = [_event_record(e) for e in entity_scope.triggering_events(alert)]
    everyone = score_fold.named(records := fired + [_event_record(e) for e in mine], _account_tried)
    return refs, score_fold.acted(fired, everyone, _account_tried, kind), \
        {host_key.key_of(v) for v in incident_keys.not_a_target(dict(alert, contributing_events=records))}, everyone


def _score_shared(tenant: str, alert: dict, kind: str, value: str, people: set, refs: list, sensors: set) -> str:
    """Why the entity a crossing was summed for is not one person's or one machine's, so its events are no one activity
    (playbook 3.2 G1, G2, 4.2 H2); "" when nothing says so. An appliance's score sums every flow it carried, an account
    no one holds what each machine's own did."""
    if kind == "host" and value in sensors:
        return f"`{value}` is the sensor or appliance that saw its events"
    if kind.startswith("user") and not any(p.startswith("user") for p in people) \
            and {r[0] for r in refs} != {host_key.key_of(value.split("\\")[0])}:
        return f"`{value}` is no one person's account"
    names = _full_names(alert)
    return (_shared_value(tenant, kind, value, 1) if kind == "src_ip" else "") or \
        next((w for h in sorted({r[0] for r in refs}) if (w := _two_machines(tenant, h, names.get(h), names.get(h)))), "")


def _score_place(tenant: str, alert: dict, scored: list) -> tuple:
    """The case is an open
    one that holds an event it summed (`score_fold.choose`), when nothing keeps the two apart; it is linked to the others
    that hold one. With no such case it goes on to the base dedup, among the crossings the same people acted in, and opens
    its own, linked to each open case found, earliest first, at most `SCORE_LINKS_MAX`: one that holds such an event, or
    one indexed under the scored entity (`_d4_entities`) with events inside the scoring window (`score_evidence._window`)
    — an address, a bare name or a DNS label is no proof of one activity, so an entity alone links and never folds."""
    kind, value, _field = score_fold.scored(alert)
    on, me = f"{kind} `{value}`" if kind else "no named entity", str(alert.get("alert_key") or "")
    refs, people, sensors, everyone = _summed(alert, scored)
    held = _d4_targets(tenant, refs, key=score_fold.held_key)[0]
    shared = _score_shared(tenant, alert, kind, value, people, refs, sensors | score_fold.sensors(held))
    of = "" if shared.startswith("H2") else score_fold.own_mark(kind, value)
    case, new = score_fold.choose(refs, people, everyone, held, me, of, bool(shared))
    apart = case and (_escape(case, alert) or _dedup_accepted({"cid": case}, alert) or _apart_hold(tenant, case, alert))
    found = {t: f"it holds the event `{got['eid']}` the score summed" for t, got in held.items() if apart or t != case}
    lo, hi = (int(x.replace(tzinfo=dt.timezone.utc).timestamp()) for x in score_evidence._window(alert)) if kind else (0, 0)
    into = case if case and not apart else None
    why = f"score: a score crossing on {on} " + (f"joined case #{into}" if into else "opens its own case: " + (
        apart or shared or ("another actor is in its events" if held else "no open case holds an event it summed")))
    for x in [] if into or not kind else score_fold.within(cache.get_json(_d4_entity_key(tenant, kind, value)), lo, hi, me):
        t = _absorb_target(int(x["cid"])) if _d4_live(tenant, x) else None
        if t:
            found.setdefault(int(t), f"case #{t} is indexed on it with events inside the scoring window")
    links = [(t, why, incident_keys.ENTITY_KIND_FIELD.get(kind, kind) if kind else "", value,
              {"code": "score.link", "window_s": max(0, hi - lo), "said": f"a score crossing on {on} found case #{t}: {how}"})
             for t, how in sorted(found.items())][:SCORE_LINKS_MAX]
    return into, f"score: a crossing on {on} summed {len(refs)} event(s), {len(refs) - new} of them already on case #{case}", \
        links, (decision_stamp.stamp("score.folded") if new else decision_stamp.stamp("score.repeat")) if into else None, \
        [] if value in sensors else sorted(score_fold.persons(people)), \
        of if not case and (shared or held) else ""


def _fold_duplicate(cid: int, as_sent: dict, alert: dict, decided: dict, basis: str = "", window: bool = False,
                    index: bool = True) -> tuple:
    """Fold a duplicate into its open case (design G12): its member row of role `duplicate` on that case in
    the store — the detection whole as its producer sent it, its run marker and the engine that raised it —
    and the case's "Folded Duplicate Detections" note marked for the sweep to render from the rows. Two
    engines folding onto one activity is corroboration, read from those rows (`case_record`). A duplicate
    delivered again is one row. `basis`: why it is one, the dedup key's when not given — its producer's window
    (`window`) or its event-time bucket; the case then holds its events too (`_d4_record`), unless it brought none
    (`index` False: a score crossing). An alert that fired on an action its case has not seen is absorbed (3.1a). The outcome
    and what decided it; () when the store would not take the row: the alert then opens a case. `_StoreDown`: it waits."""
    ent = _dedup_entity(alert)
    span = (f"the producer's window `{_producer_window(alert)}`" if window else
            f"{grouping_policy.current().dedup_bucket_s // 60}-min event-time window")
    other = seen_actions.unseen(cid, alert, _group_member(cid), held=bool(basis))
    basis = basis or (f"{'another action, ' if other else ''}same signature `{enricher.dedup_signature(alert) or '?'}` · entity `{ent or '?'}` · {span}" + seen_actions.said(alert)
                      + (incident_keys.account_said(alert) if str(ent).startswith("user_key=") else ""))
    if other or decided["reason_code"] == "score.folded":
        decided = decision_stamp.stamp("dedup.other_command") if other else decided
        if not _record_member_on_umbrella(int(cid), dict(as_sent, cid=None), basis, "absorbed", decided=decided):
            return ()
        seen_actions.told(cid, alert)
        _d4_record(str(alert.get("tenant_id") or ""), int(cid), alert, own=False, events=index)
        return "folded", decided
    got = iris_enrich.record_member(int(cid), dict(as_sent, cid=None), "duplicate", basis, decided=decided)
    got = got if isinstance(got, dict) else {"error": f"record_member answered {got!r}"}
    if got.get(iris_enrich.STATE_UNAVAILABLE):
        raise _StoreDown(got.get("error") or "record_member: the store did not answer")
    if got.get("error"):
        _STATE["dedup_declined"] += 1
        log.warning("[bridge] duplicate of case %s NOT recorded (%s) — it opens a case of its own", cid, got["error"])
        return ()
    if got.get("already"):
        _STATE["dedup_redelivered"] += 1
        return "duplicate", decided
    _STATE["deduped"] += 1
    try:
        _impact_joined(str(alert.get("tenant_id") or ""), int(_absorb_target(cid) or cid), alert, duplicate=True)
    except Exception as e:                                       # noqa: BLE001 — the row is recorded
        log.warning("[bridge] case %s: whether its duplicate gives it impact was NOT judged (%r)", cid, e)
    if index:
        _d4_record(str(alert.get("tenant_id") or ""), int(cid), alert, own=False)
    _DUPLICATES_DIRTY[int(cid)] = True
    return "duplicate", decided


_DUPLICATES_DIRTY: dict = {}
_DUPLICATES_WRITTEN: dict = {}


def _render_duplicates(cid: int, now: float) -> None:
    """The sweep's one write of a case's "Folded Duplicate Detections" note, from the store's rows."""
    if not _DUPLICATES_DIRTY.get(int(cid)):
        return
    if now - _DUPLICATES_WRITTEN.get(int(cid), -BRIDGE_MEMBERS_RENDER_S) < BRIDGE_MEMBERS_RENDER_S:
        return
    _DUPLICATES_WRITTEN[int(cid)] = now
    _DUPLICATES_DIRTY.pop(int(cid), None)
    got = iris_enrich.write_duplicates_note(int(cid))
    if not (isinstance(got, dict) and got.get("written")):
        _DUPLICATES_DIRTY[int(cid)] = True
        log.warning("[bridge] case %s: duplicates note NOT written (%s) — tried again after %ss", cid,
                    (got or {}).get("error") if isinstance(got, dict) else got, BRIDGE_MEMBERS_RENDER_S)


def _tora_triage(enriched: dict, ke: dict | None = None) -> tuple:
    """(verdict, knowledge) from TORA's L1 triage. `verdict["triage"]` is "ok" on TORA's answer and
    "failed" with a `reason` when there was none — the alert is then escalated by default, and that
    default is never a TORA verdict on the case (A3-03, PATTERN-013).

    `knowledge` is what the knowledge store answered TORA for this alert (`knowledge_block.ask`), the one retrieval: the
    case's note is rendered from it. None when TORA gave no answer, so the note says it was not read."""
    failed = {"verdict": "ESCALATE", "confidence": 0.0, "triage": "failed"}
    try:
        r = httpx.post(f"{TORA_URL}/triage", json={"alert": enriched, **({known_env.KEY: ke} if (ke or {}).get("matched") else {})},
                       timeout=120)
    except httpx.HTTPError as e:
        log.warning("[bridge] TORA triage FAILED (%r) — escalated by default", e)
        return dict(failed, reason=f"TORA could not be reached: {e!r}"), None
    if r.status_code >= 400:
        log.warning("[bridge] TORA triage FAILED (HTTP %s) — escalated by default", r.status_code)
        return dict(failed, reason=f"TORA answered HTTP {r.status_code}"), None
    try:
        tri = r.json()
    except ValueError as e:
        log.warning("[bridge] TORA triage FAILED (a body that is not JSON: %r) — escalated by default", e)
        return dict(failed, reason="TORA's answer was not JSON"), None
    tri = tri if isinstance(tri, dict) else {}
    said = tri.get("verdict")
    if not isinstance(said, dict) or not str(said.get("verdict") or "").strip():
        log.warning("[bridge] TORA triage FAILED (an answer with no verdict: %r) — escalated by default",
                    said)
        return dict(failed, reason=f"TORA answered with no verdict: {tri['error']}" if tri.get("error")
                    else "TORA answered with no verdict"), None
    known = tri.get("knowledge") if isinstance(tri.get("knowledge"), dict) else None
    if known and known.get("items"):
        _STATE["precedent_recalled"] = _STATE.get("precedent_recalled", 0) + 1
    return dict(said, triage="ok"), known


def _open_case(name: str, tenant: str, alert: dict, verdict: dict, kind: str, decided: dict) -> tuple:
    """`iris_enrich.open_case`, read: the new case id; None when IRIS made none or the call's answer was
    lost; `_StoreDown` when the store could not record a case and none was made — the alert waits; `_Held`
    when the tenant has no IRIS customer of its own — the alert waits in the store."""
    got = iris_enrich.open_case(name, tenant, alert, verdict, kind, decided=decided)
    got = got if isinstance(got, dict) else {}
    cid = int(got.get("case_id") or 0)
    if not cid and got.get(iris_enrich.STATE_UNAVAILABLE):
        raise _StoreDown(got.get("error") or "open_case: the store did not answer")
    if not cid and got.get(iris_enrich.UNMAPPED):
        _hold(tenant, got, "case")
    if cid and got.get("error"):
        _STATE["state_write_failed"] += 1
        log.error("[bridge] case %s was opened and its record NOT completed (%s) — it reads as having no "
                  "alert until the platform can record one", cid, got["error"])
    elif not cid and got.get("error"):
        log.warning("[bridge] open_case answered: %s", got["error"])
    return cid or None, str(got.get("error") or "")


def _done(alert: dict, outcome: str, cid: int = 0, verdict=None, *, decided: dict) -> tuple:
    """`_handle`'s `(outcome, case id)`, written on the alert's row first with the rule that `decided`
    it. An opened case and a held retry wrote their own."""
    if outcome not in ("open", "retrying"):
        with mcp_client.waits_its_turn():
            iris_enrich.settle_alert(str(alert.get("tenant_id") or ""), str(alert.get("alert_key") or ""), outcome,
                                     cid, verdict, decided=decided)
    if cid:
        score_fold.hold(str(alert.get("tenant_id") or ""), int(cid), _summed(alert), str(alert.get("alert_key") or ""), own=False)
    return outcome, cid


def _handle(alert: dict, topic: str = "", retry: dict | None = None) -> tuple:
    received = copy.deepcopy(alert)
    _STATE["retried" if retry else "received"] += 1
    by_topic = _STATE["received_by_topic"]
    by_topic[topic or "?"] = by_topic.get(topic or "?", 0) + 1
    hunt = topic == HUNT_TOPIC
    alert.pop(known_env.KEY, None)
    rendered = alert.pop("hunt_body", None)
    hunt_body = str(rendered or "") if hunt else ""
    if not (str(alert.get("alert_type") or "").strip() or str(alert.get("rule_id") or "").strip()):
        _STATE["dropped_non_alert"] = _STATE.get("dropped_non_alert", 0) + 1
        return "dropped_non_alert", 0
    tenant = str(alert.get("tenant_id") or "").strip()
    if not tenant:
        _STATE["dropped_no_tenant"] += 1
        log.error("[bridge] alert %s on %s names no tenant_id — no case opened",
                  alert.get("rule_id") or alert.get("alert_type"), topic or "?")
        return "dropped_no_tenant", 0
    if not retry:
        alert["alert_key"] = iris_enrich.alert_key(alert)
        with mcp_client.waits_its_turn():
            got = iris_enrich.receive_alert(tenant, alert, "hunt" if hunt else "detection",
                                            dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3],
                                            decided=decision_stamp.stamp("alert.received"))
        if not isinstance(got, dict) or not got.get("received"):
            raise _StoreDown((got or {}).get("error") if isinstance(got, dict) else repr(got))
        alert["received_at"] = str(got.get("received_at") or "")
        received.update(alert_key=alert["alert_key"], received_at=alert["received_at"])
    at = _alert_time(alert)
    if at is not None and not hunt:
        age_d = _age_over(at)
        if age_d is not None:
            _STATE["dropped_stale"] = _STATE.get("dropped_stale", 0) + 1
            log.info("[bridge] alert %s is %dd old (> %dd) — no case opened; it is in the lake for "
                     "retro-hunt", alert.get("alert_type") or alert.get("rule_id"),
                     age_d, grouping_policy.current().case_max_age_days)
            return _done(alert, "dropped_stale", decided=decision_stamp.stamp("alert.dropped_stale"))

    iris_enrich.lift_provenance(alert, entity_scope.triggering_events(alert))
    alert["detection_engine"] = enricher.detection_engine(alert, topic)
    as_sent = copy.deepcopy(alert)

    scored: list = []
    if (score_fold.crossed(alert)
            and tenant in SELF_MONITOR_TENANTS):
        if not score_evidence.scored_entity(alert):
            log.info("[bridge] %s score crossing names no scored entity — nothing to look back on; "
                     "opening the case unexamined", tenant)
        else:
            seen = score_evidence.scored_events(alert)
            if seen is None:
                alert["self_monitor_gate"] = score_evidence.GATE_UNAVAILABLE
                _STATE["self_monitor_lookback_unavailable"] = \
                    _STATE.get("self_monitor_lookback_unavailable", 0) + 1
                log.warning("[bridge] %s score crossing on %s=%s — evidence lookback unavailable; "
                            "opening the case rather than suppressing blind", tenant,
                            alert.get("entity_kind"), alert.get("entity_value"))
            elif not score_evidence.attack_signals(seen):
                _STATE["dropped_self_monitor"] = _STATE.get("dropped_self_monitor", 0) + 1
                log.info("[bridge] %s score crossing on %s=%s — no attack signal in %d scored "
                         "event(s); recorded, no case opened", tenant,
                         alert.get("entity_kind"), alert.get("entity_value"), len(seen))
                return _done(alert, "dropped_self_monitor", decided=decision_stamp.stamp("alert.dropped_self_monitor"))
            else:
                scored = seen

    events = score_evidence.fetch_contributing_events(alert)
    if events:
        alert["contributing_events"] = events
    alert["evidence_status"] = score_evidence.status_for(alert, events)
    alert["refused"] = priority.all_refused(alert)
    alert["account_tried"] = bool(_account_tried(alert))
    signals = score_evidence.attack_signals((events or []) + scored)
    if signals:
        alert["attack_signals"] = signals

    _ueba_promote(tenant, alert)
    _bind_host(alert)
    _act_seen(tenant, alert, _event_s(alert))

    _ABSORB_HELD.rows, _ABSORB_HELD.into, _ABSORB_HELD.decided = [], 0, None
    if _campaign_absorb(tenant, alert):
        return _done(alert, "folded", _ABSORB_HELD.into, decided=_ABSORB_HELD.decided)
    declined = list(getattr(_ABSORB_HELD, "rows", None) or [])
    dk = _dedup_key(tenant, alert)
    wk = _dedup_key(tenant, alert, window=True) if dk else None
    mine = _dedup_actors(alert) if dk else []
    if dk:
        _dedup_note_tried(alert)
    d1 = _dedup_d1(alert) if dk else []
    crossing, of = score_fold.crossed(alert), ""
    theirs: list = []
    sent = dict(as_sent, detection_engine=SCORE_ENGINE) if crossing else as_sent
    if crossing:
        same, basis, links, dup, who, of = _score_place(tenant, alert, scored)
        dk = dk and _dedup_actor_key(dk, who)
    else:
        same, basis, links, theirs = _same_event(tenant, alert, d1 if dk else _dedup_d1(alert))
        dup = decision_stamp.stamp("dedup.same_event") if same else None
    if same and (how := _fold_duplicate(int(same), sent, alert, dup, basis, index=not crossing)):
        for x in links:
            _dedup_link(int(same), x[0], alert, *x[1:])
        if not (_was_refused(alert) or _account_tried(alert)):
            cache.set_json(cache.cache_key("case:refused", int(same)), False,
                           grouping_policy.current().campaign_chain_ttl_s)
        if dk:
            lone = not _dedup_shared(tenant, alert, d1, {"cid": int(same), "actors": d1, "of": theirs})
            if wk:
                wkey2, wrec2, _wlink = _window_record(wk, d1, alert)
                if wkey2 and (wrec2 is None or not _absorb_target(wrec2["cid"])):
                    if lone or wkey2 == wk:
                        _dedup_claim(wkey2, int(same), d1, alert, of=theirs, folded=True)
                elif wkey2 == wk and lone and _dedup_shared(tenant, alert, d1, wrec2):
                    _dedup_claim_own(wk, int(same), d1, alert, theirs)
            held = _dedup_legacy(cache.get_json(dk))
            if not (isinstance(held, dict) and held.get("cid") and _absorb_target(held["cid"])):
                _dedup_claim(dk, int(same), d1, alert, of=theirs, folded=True)
            elif lone and (_dedup_miss(held, d1) or _dedup_shared(tenant, alert, d1, held)):
                _dedup_claim_own(dk, int(same), d1, alert, theirs)
        log.info("[bridge] duplicate folded into case %s (%s)", same, basis)
        _outbreak_step(tenant, int(same), alert, int(same), False, member=True)
        return _done(alert, how[0], int(same), decided=how[1])
    rec = _dedup_legacy(cache.get_json(dk)) if dk else None
    owner, recurrence_of = dk, None
    wkey, via_window = wk, False
    if wk:
        wkey, wrec, wlink = _window_record(wk, d1, alert)
        if wlink:
            links.append((wlink[0], wlink[1], "", ""))
        if wrec and (_absorb_target(wrec["cid"]) or not (rec and rec.get("cid"))):
            rec, via_window = wrec, True
    miss = (_dedup_miss(rec, d1) or _dedup_shared(tenant, alert, d1, rec)) if rec and rec.get("cid") else ""
    if miss:
        wkey, via_window = (_dedup_actor_key(wk, d1) if via_window else wkey), False
        if miss.startswith("D1") and any(x.startswith("dst_ip=") for x in d1):
            miss = f"{_dedup_shared_source(alert, d1)}, so it is read with its target — {miss}"
        held = _absorb_target(rec["cid"])
        if held:
            links.append((int(held), miss, "", ""))
        owner = _dedup_actor_key(dk, d1)
        rec = cache.get_json(owner)
        rec = rec if rec and rec.get("cid") and not _dedup_miss(rec, d1) \
            and not _dedup_shared(tenant, alert, d1, rec) else None
        if not rec and wkey and wkey != wk:
            rec = cache.get_json(wkey)
            rec = rec if isinstance(rec, dict) and rec.get("cid") and not _dedup_miss(rec, d1) \
                and not _dedup_shared(tenant, alert, d1, rec) and _absorb_target(rec["cid"]) else None
            via_window = bool(rec)
    src_key, src = _dedup_source(tenant, alert) if dk else (None, "")
    if src_key and not rec:
        theirs = cache.get_json(src_key)
        other = _dedup_other_person(theirs, mine)
        held = _absorb_target(theirs["cid"]) if other else None
        if held:
            links.append((int(held), other, "src_ip", src))
    if dk and not rec:
        other, theirs = _dedup_personless(dk, mine)
        held = _absorb_target(theirs) if other else None
        if held:
            links.append((int(held), other, "src_ip", (_dedup_entity(alert) or "").partition("=")[2]))
    if rec and rec.get("cid"):
        target = _absorb_target(rec["cid"])
        escape = (_escape(int(target), alert) or _dedup_accepted(rec, alert)) if target else ""
        apart = _apart_hold(tenant, int(target), alert) if target and not escape else ""
        if apart or escape:
            links.append((int(target), apart or f"D3 — {escape}", "", ""))
            owner = cache.cache_key(dk, "held", *d1)
            wkey = cache.cache_key(wk, "held", *d1) if wkey else None
            at, own, ours = owner, None, None
            for k in (wkey, owner):
                got = cache.get_json(k) if k else None
                if isinstance(got, dict) and got.get("cid") and not _dedup_miss(got, d1) \
                        and _absorb_target(got["cid"]):
                    at, own, ours = k, got, _absorb_target(got["cid"])
                    break
            dup = decision_stamp.stamp("dedup.duplicate_own_actors")
            if ours and not _escape(int(ours), alert) and not _dedup_accepted(own, alert) \
                    and not _apart_hold(tenant, int(ours), alert) \
                    and (how := _fold_duplicate(int(ours), sent, alert, dup, window=at != owner, index=not crossing)):
                if at != owner or _dedup_slides(alert):
                    _dedup_claim(at, int(ours), own.get("actors"), alert, of=own.get("of"), folded=True)
                _outbreak_step(tenant, int(ours), alert, int(ours), False, member=True)
                return _done(alert, how[0], int(ours), decided=how[1])
        elif target:
            dup = decision_stamp.stamp("dedup.duplicate")
            if how := _fold_duplicate(int(target), sent, alert, dup, window=via_window, index=not crossing):
                if target != int(rec["cid"]):
                    log.info("[bridge] dedup key followed supersession %s → campaign %s",
                             rec["cid"], target)
                if not via_window and (target != int(rec["cid"]) or _dedup_slides(alert)):
                    _dedup_claim(owner, int(target), rec.get("actors"), alert, of=rec.get("of"), folded=True)
                elif via_window and not container_verdict.entity(alert):
                    held = _dedup_legacy(cache.get_json(owner))
                    if not (isinstance(held, dict) and held.get("cid") and _absorb_target(held["cid"])):
                        _dedup_claim(owner, int(target), rec.get("actors"), alert, of=rec.get("of"), folded=True)
                if wkey:
                    _dedup_claim(wkey, int(target), rec.get("actors"), alert, of=rec.get("of"), folded=True)
                if not (_was_refused(alert) or _account_tried(alert)):
                    cache.set_json(cache.cache_key("case:refused", int(target)), False, grouping_policy.current().campaign_chain_ttl_s)
                log.info("[bridge] duplicate folded into case %s (sig=%s)",
                         target, enricher.dedup_signature(alert))
                _outbreak_step(tenant, int(target), alert, int(_absorb_target(target) or target), False,
                               member=True)
                return _done(alert, how[0], int(target), decided=how[1])
        else:
            recurrence_of = int(rec["cid"])
    group_key, leader, group_why, group_rec = _group_of(alert, d1)
    links = [x for x in links if not _group_peer(x[0], x[0], int(leader or 0))]

    enriched = enricher.enrich(alert)
    ke = _known_env(alert, events)
    took = known_env.route(ke, alert)
    filed = decision_stamp.stamp("ke.filed_p4")
    if took == known_env.P4 and _iris_alert("known_env", tenant, alert, _KE_NOT_TRIAGED, ke,
                                             {"hunt_finding": hunt_body} if hunt_body else None, decided=filed):
        return _done(alert, "filed", decided=filed)
    if hunt:
        verdict = {"triage": "not_triaged", "reason": "a hunt finding opens its case without TORA's "
                   "triage — its analytic is an analyst's written hypothesis"}
        known = {}
        _STATE["hunt_untriaged"] += 1
    else:
        stored = (retry or {}).get("verdict") or {}
        if stored and str(stored.get("triage") or "") != "failed":
            verdict, known = stored, (retry or {}).get("known")
        else:
            verdict, known = _tora_triage(enriched, ke)
        if verdict.get("triage") == "failed":
            _STATE["triage_failed"] += 1
        elif str(verdict.get("verdict")).upper() != "ESCALATE":
            _STATE["tora_fp"] += 1
            log.info("[bridge] TORA FP — no case opened: tenant=%s rule=%s entity=%s confidence=%s",
                     tenant, alert.get("rule_id") or alert.get("alert_type"),
                     enricher.primary_entity(alert) or "?", verdict.get("confidence"))
            fp = decision_stamp.stamp("tora.filed_fp")
            if _iris_alert("tora_fp", tenant, alert, verdict, ke, decided=fp):
                return _done(alert, "triaged_fp", 0, verdict, decided=fp)
        _STATE["escalated"] += 1
    if recurrence_of:
        _STATE["recurrence_after_close"] = _STATE.get("recurrence_after_close", 0) + 1
        log.info("[bridge] %s re-fired after case %s was CLOSED — opening a new case",
                 enricher.dedup_signature(alert), recurrence_of)

    alert["insufficient"] = score_evidence.insufficient(alert)
    signals = priority.current()
    alert["priority"] = priority.assess(alert, (enriched.get("_enrichment") or {}).get("ti"), signals,
                                        chain=_actor_chain(tenant, alert))
    _record_actor_stages(tenant, alert)
    if signals is None:
        _STATE["pq_opened_without_signals"] += 1
    if took == known_env.P3:
        _ke_hold(alert, ke)
    if ke.get("matched") or ke.get("near") or ke.get("problems"):
        alert[known_env.KEY] = ke
    flatten_entity(alert)
    name = f"[{tenant}] {playbooks.behavior_label(alert)}"
    if hunt:
        name = iris_enrich.fit_title(f"[{tenant}] {'[RETRO] ' if alert.get('hunt_mode') == 'retro' else ''}",
                                     alert.get('hunt_title') or playbooks.behavior_label(alert),
                                     limit=CASE_NAME_MAX, where="the case description")
    with mcp_client.waits_its_turn():
        cid, err = _open_case(name, tenant, alert, verdict, "hunt" if hunt else "detection",
                              decision_stamp.stamp("alert.opened"))
    if not cid:
        _STATE["case_create_failed"] += 1
        with mcp_client.waits_its_turn():
            held = iris_enrich.hold_for_retry(tenant, alert, verdict, "hunt" if hunt else "detection",
                                              received=received, topic=topic, known=known, error=err,
                                              prev=(retry or {}).get("row"),
                                              decided=decision_stamp.stamp("alert.retry_held"))
        if not isinstance(held, dict) or not held.get("held"):
            raise _StoreDown((held or {}).get("error") if isinstance(held, dict) else repr(held))
        _STATE["retry_held"] += 1
        log.error("[bridge] NO CASE ID for an ESCALATED detection (tenant=%s rule_id=%s sig=%s): %s — held for "
                  "its retry, attempt %s, next at %s", tenant, alert.get("rule_id"),
                  enricher.dedup_signature(alert), err or "IRIS answered no case id", held["attempts"],
                  held["next_attempt_at"])
        return "retrying", 0
    _STATE["cases"] += 1

    iris_enrich.seed_case_artifacts(cid, alert)
    seen_actions.told(cid, alert)
    if owner:
        _dedup_claim(owner, int(cid), d1, alert)
    if wkey:
        _dedup_claim(wkey, int(cid), d1, alert)
    _d4_record(tenant, int(cid), alert, events=not crossing)
    score_fold.hold(tenant, int(cid), _summed(alert, scored), str(alert.get("alert_key") or ""), own=True, of=of)
    cache.set_json(cache.cache_key("case:refused", int(cid)), _was_refused(alert), grouping_policy.current().campaign_chain_ttl_s)
    if src_key and not cache.get_json(src_key):
        _dedup_claim(src_key, int(cid), mine, alert)
    for target, why, kind, value, *how in {(x[0], x[2], x[3]): x for x in reversed(links)}.values():
        _dedup_link(int(cid), target, alert, why, kind, value, *how)
    if recurrence_of:
        _recurrence_note(cid, recurrence_of, alert)
    try:
        body = iris_enrich.precedent_note_md(known if isinstance(known, dict) else knowledge_block.unavailable(
            tenant, "tora", "TORA gave no answer, so the store was not read for this alert"))
        if body and iris_enrich.add_note(cid, "Seen before — prior handling", body):
            _STATE["precedent_noted"] = _STATE.get("precedent_noted", 0) + 1
    except Exception as e:                # noqa: BLE001 — a shortcut must never block a case
        log.info("[bridge] precedent note failed for case %s (%r)", cid, e)
    if hunt_body:
        try:
            iris_enrich.add_note(cid, "Hunt Finding", hunt_body)
        except Exception as e:                # noqa: BLE001 — a note must never block a case
            log.info("[bridge] hunt finding note failed for case %s (%r)", cid, e)
    iris_enrich.register_detection_evidence(cid, alert, enriched.get("_enrichment"))
    _store_contributing_events(cid, alert)

    joined = _maybe_campaign(tenant, alert, cid, _escalated(verdict), declined=declined, group=int(leader or 0))
    t = _event_s(alert)
    _machine_meet(tenant, int(cid), alert)
    if group_key and not joined:
        if t is not None:
            cache.set_json(cache.cache_key("case:fan", int(cid)), [group_rec["src"], t],
                           grouping_policy.current().dedup_ttl_s)
        _machine_meet(tenant, int(cid), alert, group_rec["targets"], int(leader or 0))
    out, kin, after, listed = _group_target_held(tenant, int(cid), group_rec["targets"], int(leader or 0),
                                                 group_rec["src"]) if group_key and not joined else ("", [], 0, {})
    if out and _group_reweigh(int(cid), int(leader or cid), group_rec["src"], out):
        out, kin, after, listed = _group_target_held(tenant, int(cid), group_rec["targets"], int(leader or 0),
                                                     group_rec["src"])
    if leader and not out and listed:
        now = cache.get_json(group_key)
        chars = int((now if isinstance(now, dict) and now.get("cid") == group_rec.get("cid") else group_rec).get(
            "chars") or 0)
        if chars + group_rec["cost"] + iris_enrich.group_incidents_chars(list(listed.values())) \
                > int(group_rec.get("room") or 0):
            leader = None
            group_key = group_key if group_rec["own"] >= group_rec["cost"] else None
        group_rec = dict(group_rec, listed=list(listed.values()), listed_i=list(listed))
    grouped = bool(leader) and not joined and _group_join(int(cid), int(leader), alert, group_why, group_rec, out,
                                                          after)
    leads = bool(group_key) and not leader and not joined and not out
    if grouped or leads:
        _group_seat(int(cid), group_key, int(leader) if grouped else None, group_rec)
        _group_siblings(int(leader if grouped else cid), kin, group_rec["src"], group_rec["targets"])
    for inc, kind, value, why in declined:
        _link_actor(tenant, int(_incident_of(cid) or cid), int(cid), kind, value, why, t, {int(inc): int(inc)},
                    group=int(leader or 0) if grouped else 0)
    if joined:
        return "open", int(cid)
    _topology_note(cid, alert)

    try:
        iris_enrich.seed_playbook_tasks(cid, alert)
    except Exception as e:  # noqa: BLE001 — best-effort; never block case creation
        log.info("[bridge] playbook-task seed failed for case %s (%r)", cid, e)

    if not grouped and not leads and not _group_member(cid) and not _group_settling(cid):
        _dispatch_new(cid, alert, tenant)
    return "open", int(cid)


BRIDGE_RETRY_EVERY_S = 30.0
BRIDGE_RETRY_BATCH = 20
_RETRY_NEXT = [0.0]


def _drain_retries() -> None:
    """Run again the alerts IRIS opened no case for, oldest due first. The first is the probe: while
    IRIS still opens nothing the pass stops there, so an outage costs one try per pass and the others keep their
    count. A run decides absorb, dedup and fold again on TORA's stored answer, and its outcome closes the stored
    row. A case that opens and waits for Kira is delivered; the queue holds it, not this."""
    now = time.monotonic()
    if now < _RETRY_NEXT[0]:
        return
    _RETRY_NEXT[0] = now + BRIDGE_RETRY_EVERY_S
    with mcp_client.waits_its_turn():
        rows = iris_enrich.retries_due(BRIDGE_RETRY_BATCH)
    if isinstance(rows, dict) and rows.get("error"):
        log.warning("[bridge] retries_due unread: %s", rows["error"])
        return
    for row in rows if isinstance(rows, list) else []:
        try:
            kept = json.loads(row.get("retry_json") or "{}")
        except ValueError:
            kept = {}
        alert = kept.get("alert") if isinstance(kept, dict) else None
        if not isinstance(alert, dict):
            log.error("[bridge] retry %s holds no readable alert — closed as unreadable", row.get("alert_key"))
            iris_enrich.settle_alert(str(row.get("tenant_id") or ""), str(row.get("alert_key") or ""), "unreadable",
                                     decided=decision_stamp.stamp("retry.unreadable"))
            continue
        alert["alert_key"] = str(row.get("alert_key") or "")
        topic = str(kept.get("topic") or "")
        try:
            outcome, cid = _handle(copy.deepcopy(alert), topic=topic,
                                   retry={"row": row, "verdict": kept.get("verdict"), "known": kept.get("known")})
        except _Held:
            outcome, cid = "unmapped", 0
        except decision_stamp.StampFailed as e:
            log.warning("[bridge] retries stop: the case state store cannot record (%s)", e)
            return
        except Exception as e:                    # noqa: BLE001 — a retry that raised waits for its next try
            left = unfinished.hold(str(row.get("tenant_id") or ""), alert, str(row.get("kind") or "detection"), topic=topic,
                                   error=repr(e), decided=decision_stamp.stamp("retry.held_again"), row=row,
                                   verdict=kept.get("verdict"), known=kept.get("known"))
            if left:
                log.warning("[bridge] retries stop at %s: %r — NOT held again: %s", row.get("alert_key"), e, left)
                return
            continue
        if outcome == "retrying":
            return
        _STATE["retry_closed"] += 1
        log.info("[bridge] retry %s closed: %s%s", row.get("alert_key"), outcome, f" (case {cid})" if cid else "")

def _known_env(alert: dict, events) -> dict:
    """Never raises: an assessment that fails is recorded UNVERIFIED, never as a pass."""
    def topology():
        try:
            r = httpx.post(f"{enricher.HUNT_URL}/topology/case", json=alert, timeout=10)
            return r.json() if r.status_code < 400 else None
        except (httpx.HTTPError, ValueError):
            return None
    try:
        rec = known_env.assess(alert, events, inventory=known_env.inventory_from(topology),
                               cap=score_evidence.MAX_EVENTS)
    except Exception as e:                                        # noqa: BLE001 — a record, never a block
        _STATE["ke_failed"] += 1
        log.warning("[bridge] KE1 assessment FAILED for %s — recorded unverified: %r",
                    alert.get("rule_id") or alert.get("alert_type"), e)
        return known_env.failed(alert, repr(e))
    _STATE["ke_evaluated"] += 1
    if rec["matched"]:
        _STATE["ke_matched"] += 1
        _STATE[f"ke_{rec['result']}"] += 1
    if rec["matched"] or rec["problems"]:
        log.info("[bridge] KE1 tenant=%s rule=%s entity=%s result=%s entries=%s %s — %s",
                 alert.get("tenant_id"), alert.get("rule_id") or alert.get("alert_type"),
                 enricher.primary_entity(alert) or "?", rec["result"],
                 ",".join(f"{m['id']}:{m['result']}" for m in rec["matched"]) or "-",
                 _provenance_said(alert), known_env.summary(rec))
    return rec


def _provenance_said(alert: dict) -> str:
    return " ".join(f"{k}={','.join(map(str, v)) if isinstance(v, list) else v or '-'}"
                    for k, v in ((k, alert.get(k)) for k in iris_enrich.PROVENANCE_KEYS))


def _confidence(verdict) -> float | None:
    try:
        return float((verdict or {}).get("confidence"))
    except (TypeError, ValueError):
        return None


def _ke2_said(outcome: str, kind: str, alert: dict, why: dict) -> None:
    log.info("[bridge] KE2 %s kind=%s tenant=%s rule=%s entity=%s confidence=%s entries=%s %s", outcome, kind,
             alert.get("tenant_id"), alert.get("rule_id") or alert.get("alert_type"),
             enricher.primary_entity(alert) or "?", why.get("confidence", "-"),
             ",".join(why.get("entries") or []) or "-", _provenance_said(alert))


def _iris_alert(kind: str, tenant: str, alert: dict, verdict: dict, ke: dict, why: dict | None = None, *,
                decided: dict) -> bool:
    """KE2 and A2-01: one detection that becomes an IRIS Alert instead of a case — `known_env`, a P4 pass, or
    `tora_fp`, a TORA FP. True when no case is owed: an IRIS Alert holds it. False when the filing failed, counted
    with its error: the caller carries the detection on, a TORA FP to its case and a P4 pass down the normal path. `_StoreDown` when the store did not answer and `_Held`
    when the tenant has no IRIS customer: the alert waits."""
    st = _STATE["iris_alerts"]
    why = dict(why or {}, kind=kind)
    if kind == "tora_fp":
        why["confidence"] = _confidence(verdict)
    else:
        why["entries"] = [m["id"] for m in ke.get("matched") or [] if m.get("result") == known_env.PASS]
    try:
        got = iris_enrich.file_alert(kind, tenant, alert, verdict, ke, why, decided=decided)
    except Exception as e:                                        # noqa: BLE001 — a filing must not lose the detection
        got = {"error": repr(e)}
    got = got if isinstance(got, dict) else {"error": f"file_alert answered {got!r}"}
    aid = got.get("alert_id")
    if isinstance(aid, int) and not isinstance(aid, bool) and aid > 0 and not got.get("route"):
        st["verified"] = True
        st["filed"][kind] += 1
        if got.get("error"):
            _STATE["state_write_failed"] += 1
            log.error("[bridge] IRIS Alert %s was filed and its store row NOT written (%s)", aid, got["error"])
        _ke2_said(f"filed IRIS Alert #{aid}{' (filed before)' if got.get('existing') else ''}, no case opened",
                  kind, alert, why)
        return True
    if got.get(iris_enrich.STATE_UNAVAILABLE):
        raise _StoreDown(got.get("error") or "file_alert: the store did not answer")
    if got.get(iris_enrich.UNMAPPED):
        _hold(tenant, got, "IRIS Alert")
    st["failed"][kind] += 1
    st["last_error"] = str(got.get("error") or got)
    _ke2_said("NOT filed, " + ("opening its case" if kind == "tora_fp" else "taking the normal path"), kind, alert, why)
    log.error("[bridge] KE2 could not file an IRIS Alert: %s", st["last_error"])
    return False


def _ke_hold(alert: dict, ke: dict) -> None:
    why = {"entries": [m["id"] for m in ke.get("matched") or [] if m.get("result") == known_env.PASS]}
    ids = ", ".join(f"KE:{i}" for i in why["entries"])
    alert["priority"] = priority.held_at(alert["priority"], "P3", f"known environment {ids} passed: held at P3")
    ke[known_env.TOOK] = f"held this case at P3: {ids} passed — {ke.get('would')}"
    _STATE["iris_alerts"]["held_p3"] += 1
    _ke2_said("held its case at P3", "known_env", alert, why)


def _store_contributing_events(cid: int, alert: dict) -> None:
    """Every contributing event the lookback took, as ONE evidence file on the case it opened.

    The case held them only as rendered text: Kira's §0 quotes ten, and the Timeline and the report's
    §7 render each one's host, account and addresses from code. A value read off any of the others had
    no source on the case that a reader, or the groundedness grade, could open. The file is that
    source, under the name Kira's §0 points to. Never raises: evidence must not stop a case opening."""
    evs = [e for e in (alert.get("contributing_events") or []) if isinstance(e, dict)]
    if not evs:
        return
    try:
        got = iris_enrich.store_evidence_file(
            cid, iris_enrich.CONTRIBUTING_EVENTS_FILE, evs,
            description=(f"The {len(evs)} contributing event(s) the bridge's evidence lookback took "
                         f"when it opened this case (it reads at most {score_evidence.MAX_EVENTS}), "
                         f"newest first: the events on the case's own entities in its window. "
                         f"Lookback: {alert.get('evidence_status') or 'not stated'}."))
    except Exception as e:       # noqa: BLE001 — evidence must never block a case
        got = {"error": repr(e)}
    if isinstance(got, dict) and got.get("name"):
        log.info("[bridge] case %s: %d contributing event(s) stored as evidence file %s",
                 cid, len(evs), got["name"])
        return
    _STATE["contributing_events_unstored"] += 1
    log.warning("[bridge] case %s: its %d contributing event(s) were NOT stored as an evidence file "
                "(%s) — they reach the Timeline with no file behind them", cid, len(evs),
                got["error"] if isinstance(got, dict) and got.get("error")
                else "the store refused; its [iris] line says why")


def flatten_entity(alert: dict) -> dict:
    """Copy `entity_kind`/`entity_value` onto the flat field the agents read. Mutates and returns.

    ThreatScore, UEBA and AD alerts carry their entity ONLY as `entity_kind`/`entity_value` — the
    comment on `incident_keys.entities` has said so since correlation was taught to read it. Correlation
    was the only reader taught. Every agent reads the FLAT field:

      * Kira's `_entities()` returns `{}`, so the TORA tasks it dispatches carry no entity;
      * TORA falls back to regex over the question text, reconstructing what the dispatcher knew;
      * `entity_scope.sql_predicate()` (VERA's evidence floor) returns "", so the floor — the
        deterministic backstop for a model that queried nothing — CANNOT RUN, and the case grades
        NEVER QUERIED;
      * `enrich_case` finds no asset candidate, so the Assets tab is empty and correct-looking.

    Measured: 33 of 41 graded cases NEVER QUERIED and 26 reported "the alert names no host, account
    or address" — the same alerts, three axes, one field read under the wrong name. Filled here
    rather than in each reader, because four places agreeing is four places to drift.

    Never overwrites a flat field the producer already set.
    """
    field = incident_keys.ENTITY_KIND_FIELD.get(str(alert.get("entity_kind") or "").strip().lower())
    value = str(alert.get("entity_value") or "").strip()
    if field and value and not str(alert.get(field) or "").strip():
        alert[field] = value
    return alert


def _bind_host(alert: dict) -> None:
    """Stamp the alert's host key (`host_key.of`) as `host_identity`, once, before it is absorbed or opens a case:
    the case's record keeps it, and the K0 links, the K1 host view and the K2 stage records read one key for one
    machine.

    An alert that names no host is first asked which machine its address was at its time, recorded as
    `address_binding`: its OWN address when the record states one (`device_ip`, an IIS line's `s-ip`: the machine
    whose log it is), else its SOURCE, the machine that acted (DNS exfil, a beacon). A destination is never asked. An address the estate
    shares (`infrastructure.role_of`, a resolver, loopback) is not asked: it is no pivot."""
    if host_key.FIELD in alert:
        return
    if "address_binding" not in alert and not host_key.key_of(host_key.named(alert)):
        own = host_key.own_address(alert)
        entity = str(alert.get("entity_value") or "").strip()
        src = str(alert.get("src_ip") or (entity if str(alert.get("entity_kind") or "").strip().lower() == "src_ip"
                                          else "")).strip()
        field, ip = ("device_ip", own) if own else ("src_ip", src)
        got = _address_binding(alert, ip)
        if got is not None:
            alert["address_binding"] = {"field": field, "ip": ip, **got}
            enricher.ADDRESS_STATE[got["state"]] += 1
            enricher.ADDRESS_STATE["by_field"][field][got["state"]] += 1
            if got["state"] == "bound":
                log.info("[bridge] %s address %s of %s was %s at its time — correlating on that host too (%s)",
                         "own" if field == "device_ip" else "source", ip,
                         alert.get("rule_id") or alert.get("alert_type"), got["hostname"], got["why"])
    alert[host_key.FIELD] = hk = host_key.of(alert)
    _STATE["host_key"][hk["basis"] or "none"] += 1


def _address_binding(alert: dict, ip: str) -> dict | None:
    """Which machine `ip` was at the alert's time (`enricher.address_holder`), or why that is not known; None when
    the address is not asked: not one, or one the estate shares."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    tenant = str(alert.get("tenant_id") or "")
    if incident_keys.generic(ip.lower()) or infrastructure.role_of(ip, tenant):
        return None
    pool = next((n for n in known_env.identity_declarations(tenant).get("vpn_pools") or () if addr in n), None)
    at = None if alert.get("time_is_discovery") else _alert_time(alert)
    if pool is not None:
        return {"state": "unresolved", "why": f"in the declared VPN pool {pool}: a session's address, which the VPN "
                                              f"session table resolves (not built)"}
    if at is None:
        return {"state": "unresolved", "why": "the alert carries no event time to resolve its address at"}
    return enricher.address_holder(tenant, ip, at)


_IOC_ROLE = {f: t for f, t in iris_enrich.IOC_FIELD_TYPES.items() if not f.startswith("obs_")}
_IOC_OBSERVED = {f: t for f, t in iris_enrich.IOC_FIELD_TYPES.items() if f.startswith("obs_")}


def _ioc(alert: dict, field: str | None, value) -> tuple:
    """(IRIS type, value) to file `value` under, read from `field` of `alert`; `other` when no typed field
    holds it — an indicator is never dropped for want of a type."""
    v = str(value or "").strip()
    if not v:
        return "", ""
    if field in _IOC_ROLE:
        return _IOC_ROLE[field], v
    low = v.lower()
    for col, kind in _IOC_OBSERVED.items():
        held = alert.get(col)
        if isinstance(held, list) and low in {str(o).strip().lower() for o in held}:
            return kind, v
    for o in (alert.get("obs_hash") if isinstance(alert.get("obs_hash"), list) else []):
        algo, _, digest = str(o).strip().lower().partition(":")
        if digest and low in (f"{algo}:{digest}", digest):
            return algo, digest
    return "other", v


def _inferred(alert: dict | None, kind: str | None) -> str:
    """What a fold's basis adds when it may rest on an inferred link: its bare-name account and the one host it is an
    actor with (`incident_keys.account_said`), on the person or the graph; a host `_bind_host` resolved, on a host."""
    if not isinstance(alert, dict):
        return ""
    said = ""
    if kind in (None, *incident_keys.PERSON_KINDS):
        ident = "" if _was_tried(alert) else incident_keys.account_actor(alert, _bare_host_weak)[1]
        said += incident_keys.account_said(alert, ident)
    bound = alert.get("address_binding")
    if kind == "hostname" and isinstance(bound, dict) and bound.get("state") == "bound":
        said += (f" — the host `{bound.get('hostname')}` is not in the alert: its "
                 f"{'own' if bound.get('field') == 'device_ip' else 'source'} address `{bound.get('ip')}` "
                 f"resolved to it as {bound.get('why')} (`soc.assets`)")
    return said


BRIDGE_MEMBERS_RENDER_S = int(os.getenv("BRIDGE_MEMBERS_RENDER_S", "120"))
_UMBRELLA_SEEN: dict = {}
_MEMBERS_DIRTY: dict = {}
_MEMBERS_WRITTEN: dict = {}


def _umbrella_state(camp_cid: int) -> dict | None:
    st = _UMBRELLA_SEEN.get(int(camp_cid))
    if st is None:
        a = _member_alert(int(camp_cid))
        if not isinstance(a, dict) or not a:
            return None
        sig = iris_enrich.case_signature(a)
        st = _UMBRELLA_SEEN[int(camp_cid)] = {"severity": sig["severity"], "entities": set(sig["entities"])}
    return st


def _record_member_on_umbrella(camp_cid: int, member: dict, basis: str, role: str,
                               counts: dict | None = None, *, decided: dict) -> bool:
    """Record a detection on its umbrella — a case folded in (`member["cid"]`) or an alert absorbed with
    no case — so the campaign SHOWS everything it took: its member row in the store (`record_member`,
    whole, no roster cap — A4-08), its platform line on the Summary, its entities on the artifacts tab,
    and its row in the "Campaign — members" note the sweep rewrites.

    The per-member basis is recorded with the member: the campaign-wide `campaign_reason` is the
    FOUNDING basis for a set that later grows on other bases. A member already recorded (an alert
    delivered twice) adds nothing. False when the store would not take the row — the caller must not
    swallow a detection it could not record."""
    if (_SWARM_PROFILE.get(int(camp_cid)) or (0, True))[1] is None:
        _SWARM_PROFILE.pop(int(camp_cid), None)
    got = iris_enrich.record_member(int(camp_cid), member, role, basis, "moved", counts, decided=decided)
    if not isinstance(got, dict) or got.get("error"):
        _STATE["state_write_failed"] += 1
        log.warning("[bridge] campaign %s: member %s NOT recorded (%s)", camp_cid, member.get("cid") or "—",
                    (got or {}).get("error") if isinstance(got, dict) else got)
        return False
    if got.get("already"):
        return True
    if member.get("cid"):
        seen_actions.joined(camp_cid, member["cid"])
        score_fold.joined(camp_cid, member["cid"])
        _HOLDS_CASES.add(int(camp_cid))
    try:
        _umbrella_ages(int(camp_cid), member)
    except Exception as e:                                       # noqa: BLE001 — the row is recorded
        _STATE["umbrella_aged_failed"] += 1
        log.warning("[bridge] campaign %s: whether it ages after member %s was NOT recorded (%r)", camp_cid,
                    member.get("cid") or "—", e)
    try:
        _impact_joined(str(member.get("tenant_id") or ""), int(camp_cid), member)
    except Exception as e:                                       # noqa: BLE001 — the row is recorded
        log.warning("[bridge] campaign %s: whether member %s gives it impact was NOT judged (%r)", camp_cid,
                    member.get("cid") or "—", e)
    _reweigh(int(camp_cid))
    try:
        st = _umbrella_state(camp_cid) or {"severity": 0, "entities": set()}
        mine = iris_enrich.case_signature(member)
        raised = mine["severity"] > st["severity"]
        st["severity"] = max(st["severity"], mine["severity"])
        if set(mine["entities"]) - st["entities"]:
            st["entities"] |= set(mine["entities"])
            iris_enrich.seed_case_artifacts(camp_cid, member)
        _PQ.pop(int(camp_cid), None)
        _MEMBERS_DIRTY[int(camp_cid)] = True
        line = {"kind": "merged" if role != "absorbed" else "absorbed", "basis": basis,
                "raw": iris_enrich._member_raw_line(member), "raised": raised,
                "severity": iris_enrich._sev_name(member)}
        if role != "absorbed":
            line["case"] = member.get("cid")
        else:
            ident = member.get("event_id") or member.get("alert_id") or member.get("finding_id")
            line["detection"] = (f"{member.get('rule_id') or member.get('alert_type') or '—'} "
                                 f"({ident or 'no id'})")
        _umbrella_lines(camp_cid, [line])
        if role == "absorbed":
            _STATE["campaign_summary_deferred"] += 1
        else:
            _say_lines(camp_cid)
    except Exception as e:                                       # noqa: BLE001 — the row is recorded
        log.info("[bridge] campaign %s: member %s recorded, its line or artifacts not (%r)",
                 camp_cid, member.get("cid", "—"), e)
    return True


_AGED: set = set()


def _queue_entry(cid: int) -> dict | None:
    """Case #cid's entry in Kira's queue as the store holds it (`iris_enrich.case_queue`), None when it holds none or
    did not answer."""
    got = iris_enrich.case_queue([{"case_id": int(cid), "iris_epoch": _EPOCHS.get(int(cid), "")}])
    if not isinstance(got, dict) or got.get("error"):
        return None
    return next((e for e in got.get("order") or [] if isinstance(e, dict) and int(e.get("case_id") or 0) == int(cid)),
                None)


def _umbrella_ages(camp: int, member: dict) -> None:
    """A member whose action got through, folded or absorbed into a container resting on refused actions alone, makes
    it age (NEW-4): the container's record again (`priority.umbrella`), and an `aging` transition
    that says so to Kira's queue, which reads the lane and the aging from it (`case_state.ages_of`) — the incident
    leaves the swarm lane. An incident folded whole brings its own aging. A member resting on refused actions alone,
    or one whose account was only tried (`_was_tried`: a spray's failure report with no outcome, NEW-R4-OL-3 — the
    same act `_dedup_accepted` reads as nothing got through), reads and writes nothing."""
    if camp in _AGED:
        return
    own = priority._recorded(member) or priority.assess(member)
    cid = int(member.get("cid") or 0)
    held = own.get("ages") is False or _was_tried(member)
    if held and cid and _is_campaign_case(cid) and (_queue_entry(cid) or {}).get("ages"):
        own, held = {k: v for k, v in own.items() if k != "ages"}, False
    if held:
        return
    q = _queue_entry(camp)
    if q is None:
        _STATE["umbrella_aged_failed"] += 1
        log.warning("[bridge] campaign %s: Kira's queue holds no entry for it — whether it ages after member %s is "
                    "not recorded", camp, cid or "—")
        return
    if q.get("ages"):
        _AGED.add(camp)
        return
    prior = dict((_member_alert(camp) or {}).get("priority") or {}, ages=False)
    rec = priority.umbrella(prior if prior.get("band") else None, [dict(member, priority=own)])
    if rec.get("ages") is False:
        return
    got = iris_enrich.record_transition(camp, iris_enrich.AGING, detail=json.dumps(
        {"ages": True, "band": rec["band"], "score": rec["score"], "reasons": rec["reasons"],
         "member": cid or None, "rule": priority._rule(member)}, ensure_ascii=False, sort_keys=True, default=str))
    if not (isinstance(got, dict) and got.get("recorded")):
        _STATE["umbrella_aged_failed"] += 1
        log.warning("[bridge] campaign %s: member %s got through, but its aging was NOT recorded (%s) — it stays in the "
                    "swarm lane", camp, cid or "—", (got or {}).get("error") if isinstance(got, dict) else got)
        return
    _AGED.add(camp)
    _STATE["umbrella_aged"] += 1
    log.info("[bridge] campaign %s: member %s (%s) got through — the incident ages and leaves the swarm lane", camp,
             cid or "—", priority._rule(member))


def _render_members(camp_cid: int, now: float) -> None:
    """The sweep's one write of an umbrella's members note and its waiting absorbed lines, when members
    joined since the last and BRIDGE_MEMBERS_RENDER_S has passed (design G5 (c))."""
    if not _MEMBERS_DIRTY.get(int(camp_cid), int(camp_cid) not in _MEMBERS_WRITTEN):
        return
    if now - _MEMBERS_WRITTEN.get(int(camp_cid), -BRIDGE_MEMBERS_RENDER_S) < BRIDGE_MEMBERS_RENDER_S:
        return
    _MEMBERS_WRITTEN[int(camp_cid)] = now
    got = iris_enrich.write_members_note(int(camp_cid))
    if isinstance(got, dict) and got.get("written"):
        _MEMBERS_DIRTY[int(camp_cid)] = False
    else:
        log.warning("[bridge] campaign %s: members note NOT written (%s) — tried again after %ss", camp_cid,
                    (got or {}).get("error") if isinstance(got, dict) else got, BRIDGE_MEMBERS_RENDER_S)
    _say_lines(camp_cid)


_SUMLINES_LOCK = threading.Lock()


def _umbrella_lines(camp_cid: int, add: list = (), take: bool = False, front: bool = False) -> list:
    """An umbrella's Summary lines waiting for its next write: `add` them (at the `front` for lines a
    failed write gave back); `take` claims every one. Under one lock, so no line is lost between threads."""
    key = cache.cache_key("camp:sumlines", camp_cid)
    with _SUMLINES_LOCK:
        held = cache.get_json(key) or []
        held = [*add, *held] if front else [*held, *add]
        cache.set_json(key, [] if take else held, grouping_policy.current().campaign_ttl_s)
    return held


def _say_lines(camp_cid: int) -> None:
    lines = _umbrella_lines(camp_cid, take=True)
    if lines and not iris_enrich.summary_append(int(camp_cid), lines):
        _umbrella_lines(camp_cid, lines, front=True)


FOLD_CAUSES = ("same_actor", "shared_entity", "same_host", "causal_edge", "entity_graph", "analyst_tag", "swarm",
               "outbreak")


def _fold_cause(cause: str, kind: str | None) -> str:
    """The fold's cause code: the caller's, else the kind of the one value two cases shared."""
    if cause in FOLD_CAUSES:
        return cause
    if kind:
        return "same_actor" if kind in incident_keys.ACTOR_KINDS else "same_host" if kind == "hostname" else "shared_entity"
    return "entity_graph"


def _merge_into_campaign(camp_cid: int, child_cid: int, kind: str | None, value: str | None,
                         reason: str = "", redraw_map: bool = True, founding: bool = False,
                         incident: bool = False, cause: str = "", analyst: bool = False, *, decided: dict) -> bool:
    """THE FOLD — the one path by which a case joins an incident: into
    `camp_cid`, the incident's container, the earliest-opened case of its chain still open. Its member row in the
    store, its work moved, then CLOSE the child: Merged into the container, not resolved. `founding`: one of the
    cases an incident was formed over. `incident`: the child holds an incident of its own (`_merge_incidents`), whose
    members are carried across with it. True once the child's work has moved and its row says so.

    `kind`/`value` are None where the cases are connected through the entity graph, a host or a causal edge
    rather than by one shared value — `reason` carries the basis instead. `cause` is that basis as a code
    (`FOLD_CAUSES`), the one the chat may say. `analyst`: an analyst's own merge tag (`_apply_tag_merge`), which is their
    hand on a case they reopened.

    Everything the child's work holds is carried and named: its tasks with their results,
    assessments and statuses, its notes, its evidence files, its answers in the store; what could not move is copied
    whole onto the container with its triage and Kira's conclusion (`record_carried`), and the child's close note
    carries the table of where each item went. A task a run still held is carried when the run ends (`_late_carry`)."""
    if child_cid == camp_cid or child_cid in _CAMPAIGN_CLOSED:
        return False
    if int(child_cid) in _REQUEST_RUNS:
        log.info("[bridge] case %s is not folded into incident %s while a run serves its analyst's request",
                 child_cid, camp_cid)
        return False
    if _is_campaign_case(child_cid) and not incident:
        log.info("[bridge] refusing to fold incident %s into incident %s as a member — it folds whole or not at all",
                 child_cid, camp_cid)
        return False
    if not analyst and cause != "causal_edge" and _incidents_apart(camp_cid, child_cid) \
            and not _analysts((_lifecycle() or {}).get(int(child_cid)) or {}):
        _STATE["fold_refused_apart"] += 1
        log.warning("[bridge] NOT folding case %s into incident %s — a split or an analyst's reopen keeps their incidents apart "
                    "(G5)", child_cid, camp_cid)
        return False
    _child_alert = _member_alert(int(child_cid)) or {}
    if incident:
        _child_alert = {k: v for k, v in _child_alert.items() if not k.startswith("campaign")}
    escape = "" if analyst else (_escape(int(camp_cid), _child_alert)
                                 or (_swarm_into(int(camp_cid), int(child_cid)) if incident else ""))
    if escape:
        _escaped(int(camp_cid), int(child_cid), _child_alert, escape, kind, value,
                 decided=decision_stamp.stamp("escape.fold"))
        return False
    basis = ((f"shared **{kind}** `{value}`" if kind and value else reason or "connected through the entity graph")
             + _inferred(_child_alert, None if reason or not (kind and value) else kind))
    _lbl = iris_enrich.fold_label(_child_alert, str(value or ""))
    def _absorb(fn, zero):
        try:
            return fn(int(child_cid), int(camp_cid), label=_lbl)
        except Exception as e:  # noqa: BLE001 — a half-merge is worse than an unabsorbed one
            log.warning("[bridge] absorbing %s from case %s into campaign %s RAISED (%r) — the fold "
                        "continues and its member row records it", fn.__name__, child_cid, camp_cid, e)
            return {**zero, "unreadable": True}

    role = "founding" if founding else "merged"
    member = {"cid": int(child_cid), **(_child_alert or {})}
    by_analyst = {"analyst": True} if analyst else {}
    intent = iris_enrich.record_member(int(camp_cid), member, role, basis, "moving", **by_analyst, decided=decided)
    if isinstance(intent, dict) and (intent.get("reopened") or intent.get("ended")):
        _STATE["fold_refused_reopened"] += int(bool(intent.get("reopened")))
        log.info("[bridge] incident %s: NOT folding case %s — %s", camp_cid, child_cid,
                 "an analyst reopened it after the platform closed it, so it is their case now"
                 if intent.get("reopened") else "the store records it closed")
        return False
    if not isinstance(intent, dict) or intent.get("error"):
        _STATE["state_write_failed"] += 1
        log.error("[bridge] incident %s: NOT folding case %s — its member row could not be recorded (%s); "
                  "nothing moved", camp_cid, child_cid,
                  (intent or {}).get("error") if isinstance(intent, dict) else intent)
        return False
    _CONTAINER_IDS.add(int(camp_cid))
    _absorbed_t = _absorb(iris_enrich.absorb_case_tasks,
                          {"moved": 0, "merged": 0, "already": 0, "dropped": 0, "failed": 0})
    _absorbed_n = _absorb(iris_enrich.absorb_case_notes, {"copied": 0, "skipped": 0, "failed": 0})
    _absorbed_e = {"copied": 0, "failed": 0, "left": 0}
    _files: dict = {}
    for _ in range(max(1, CAMPAIGN_EVIDENCE_CALLS)):
        _got = _absorb(iris_enrich.absorb_case_evidence, {"copied": 0, "already": 0, "failed": 0, "left": 0})
        _absorbed_e = {"copied": _absorbed_e["copied"] + int(_got.get("copied") or 0),
                       "failed": int(_got.get("failed") or 0), "left": int(_got.get("left") or 0),
                       "unreadable": bool(_got.get("unreadable"))}
        for _it in _got.get("items") or []:
            if isinstance(_it, dict) and _it.get("name") and (_it.get("outcome") != "already"
                                                               or _it["name"] not in _files):
                _files[_it["name"]] = _it
        if not (_absorbed_e["left"] and _got.get("copied")):
            break
    _manifest = {"tasks": _absorbed_t.get("items") or [], "notes": _absorbed_n.get("items") or [],
                 "files": list(_files.values()), "census": int(_absorbed_t.get("census_carried") or 0),
                 "units": _absorbed_t.get("units") or []}
    _carried = iris_enrich.record_carried(int(child_cid), int(camp_cid), _lbl, _manifest)
    if not (isinstance(_carried, dict) and _carried.get("recorded")):
        _STATE["state_write_failed"] += 1
        log.error("[bridge] incident %s: what case %s's fold carried was NOT recorded (%s) — its close note has no "
                  "table, and a split could not return it item by item", camp_cid, child_cid,
                  _carried.get("error") if isinstance(_carried, dict) else _carried)
    counts = {"moved_tasks": _absorbed_t["moved"], "merged_answers": _absorbed_t["merged"],
              "copied_notes": _absorbed_n["copied"], "dropped_answers": int(_absorbed_t.get("dropped") or 0),
              "copied_files": _absorbed_e["copied"],
              "failed": _absorbed_t["failed"] + _absorbed_n["failed"] + _absorbed_e["failed"] + _absorbed_e["left"],
              "unreadable": bool(_absorbed_t.get("unreadable") or _absorbed_n.get("unreadable")
                                 or _absorbed_e.get("unreadable"))}
    if (_record_member_on_umbrella(camp_cid, member, basis, role, counts, decided=decided) and redraw_map):
        _camp_alert = _member_alert(int(camp_cid))
        if isinstance(_camp_alert, dict):
            _topology_note(int(camp_cid), _camp_alert)
    carried: dict = {}
    if incident:
        carried = iris_enrich.carry_members(int(child_cid), int(camp_cid), f"with incident #{int(child_cid)}, {basis}",
                                            decided=decided)
        if not (isinstance(carried, dict) and "carried" in carried):
            _STATE["state_write_failed"] += 1
            log.error("[bridge] incident %s: the members of incident %s were NOT carried across (%s) — they still "
                      "redirect to it, and it to this one", camp_cid, child_cid,
                      carried.get("error") if isinstance(carried, dict) else carried)
        for c, u in list(_UMBRELLA.items()):
            if u == int(child_cid):
                _UMBRELLA[c] = int(camp_cid)
        _MEMBERS_DIRTY[int(camp_cid)] = True
    _UMBRELLA[int(child_cid)] = int(camp_cid)
    _FOLD_CAUSE[int(child_cid)] = _fold_cause(cause, kind)
    _reweigh(int(camp_cid))
    _carry_apart(int(child_cid), int(camp_cid))
    _kb_moved(int(child_cid), int(camp_cid), f"folded into #{int(camp_cid)}: {basis}")
    if iris_enrich.close_case(child_cid, camp_cid, detail=(
        f"This detection is part of one incident with case #{camp_cid} ({basis}). It was closed as **Merged into "
        f"#{camp_cid}, not resolved**: #{camp_cid} is the earliest-opened case of the chain still open, the "
        f"incident's container.\n\n"
        f"**The investigation continues on case #{camp_cid}**, which now holds this "
        f"detection's work: {_absorbed_t['moved']} task(s) moved there, "
        f"{_absorbed_t['merged']} recorded answer(s) merged into tasks it already had, "
        f"{int(_absorbed_t.get('dropped') or 0)} answer(s) not merged because that case had already answered "
        f"the same question, "
        f"{_absorbed_n['copied']} agent note(s) and {_absorbed_e['copied']} evidence file(s) carried across. "
        f"Its Final Incident Report covers this detection. The table below says where each item went.\n\n"
        f"Reopen this case only if the correlation is wrong — that is, if this detection is a "
        f"separate incident and not part of #{camp_cid}'s.\n"),
            cause=_fold_cause(cause, kind), members=int((carried or {}).get("carried") or 0) if incident else 0, **by_analyst,
            decided=decided):
        _CAMPAIGN_CLOSED.add(child_cid)
        _KIRA_INFLIGHT.pop(int(child_cid), None)
        if _absorbed_t.get("in_flight"):
            _late_carry_add(int(child_cid), int(camp_cid), _lbl)
        _retire_superseded_tasks(int(child_cid), int(camp_cid))
        _STATE["campaign_merged"] = _STATE.get("campaign_merged", 0) + 1
        log.info("[bridge] case %s Merged into #%s (%s)", child_cid, camp_cid,
                 f"{kind}={value}" if kind and value else reason or "graph component")
    else:
        _STATE["campaign_close_failed"] = _STATE.get("campaign_close_failed", 0) + 1
        log.error("[bridge] incident %s took the work of case %s but could NOT close it — the reconcile sweep "
                  "finishes a close the store records as `superseded`; until then the child stays open with "
                  "its work moved", camp_cid, child_cid)
    return True


_MANUAL_ASKED: set = set()


def _manual_record(cid: int, refused: list) -> bool:
    """An analyst's own case recorded `kind=manual` for its first request (design G6, G9): True once the
    store holds it, or once a customer bound to no tenant has been answered in the case's note (`refused`,
    the asks, said once — no row can be written without a tenant). False: asked again next sweep."""
    got = iris_enrich.record_manual_case(int(cid), decided=decision_stamp.stamp("analyst.manual_case"))
    if isinstance(got, dict) and got.get("kind") == "manual":
        _STATE["manual_recorded"] += 1
        log.info("[bridge] case %s: an analyst's request on their own case — recorded kind=manual under tenant %s",
                 cid, got.get("tenant_id"))
        return True
    if isinstance(got, dict) and got.get("existing"):
        return True
    if isinstance(got, dict) and got.get("unserved"):
        said = _REQUESTS["unrecorded"].setdefault(int(cid), [])
        said += [r for r in refused if r not in said]
        iris_enrich.write_requests_note(int(cid), said)
        log.warning("[bridge] case %s: an analyst's request on their own case is UNSERVED — %s", cid, got.get("error"))
        return True
    log.warning("[bridge] case %s: an analyst's request could not be recorded (%s) — asked again next sweep", cid,
                got.get("error") if isinstance(got, dict) else got)
    return False


def _unrecorded(cid: int, tasks: list) -> None:
    """A case the platform holds no record of: an analyst's own, or one opened before the store. Nothing is
    written on it and nothing is dispatched (design G6). A request made on it (`task_kind.request`) records
    it `kind=manual`, its tenant from its IRIS customer, so the next sweep records the request (G9); a
    customer bound to no tenant leaves the asks unserved, said once in the case's request note."""
    _STATE["alert_unreadable"] = _STATE.get("alert_unreadable", 0) + 1
    asks = [t for t in tasks or [] if task_kind.request(t, _REQUESTS["uids"])]
    if cid not in _MANUAL_ASKED and asks:
        if _manual_record(cid, [{"anchor_task_id": int(t.get("id") or 0), "source": "addressed_task",
                                 "target_agent": "kira", "action": "replan", "reason_code": "customer-unbound"}
                                for t in asks]):
            _MANUAL_ASKED.add(cid)
        return
    key = cache.cache_key("case:unreadable", cid)
    if not cache.get_json(key):
        cache.set_json(key, 1, grouping_policy.current().campaign_chain_ttl_s)
        log.warning("[bridge] case %s: the platform holds no record of it — an analyst's own case, or one opened "
                    "before the store: nothing is written on it and it is not dispatched", cid)


_KB_MOVES: list = []
_KB_MOVES_LOCK = threading.Lock()
KB_MOVES_MAX = int(os.getenv("BRIDGE_KB_MOVES_MAX", "2000"))


def _kb_tell(case: int, container: int, reason: str) -> str:
    """One move to the knowledge store: "" once it has it, else why not. Never raises."""
    try:
        rec = _case_record(int(case)) or _case_record(int(container)) or {}
        if not rec.get("tenant_id"):
            return ""
        return knowledge_block.case_moved(rec["tenant_id"], int(case), int(container), reason=reason,
                                          iris_epoch=str(rec.get("iris_epoch") or ""))
    except Exception as e:                                        # noqa: BLE001 — a fold is never stopped by this
        return repr(e)


def _kb_moved(case: int, container: int, reason: str) -> None:
    """A fold or a split moved this case, so what it concluded ends and its records follow `container`. A failure is
    counted and asked again next sweep, and the feedback sweep asks of every fold it reads: it never stops the fold. While
    a move waits the next goes behind it unasked: a store that is down costs one timeout a sweep, not one a fold."""
    why = "an earlier move still waits" if _KB_MOVES else _kb_tell(case, container, reason)
    if not why:
        _STATE["kb_moved"] += 1
        return
    _STATE["kb_move_failed"] += 1
    _STATE["kb_move_error"] = why
    log.warning("[bridge] case %s's move into #%s did NOT reach the knowledge store (%s) — asked again next sweep", case,
                container, why)
    with _KB_MOVES_LOCK:
        _KB_MOVES.append([int(case), int(container), reason])
        over = len(_KB_MOVES) - KB_MOVES_MAX
        if over > 0:
            del _KB_MOVES[:over]
            _STATE["kb_move_dropped"] += over
        _STATE["kb_move_queued"] = len(_KB_MOVES)


def _retry_kb_moves() -> int:
    """Ask the knowledge store again for what it did not take, oldest first; stops at the first refusal, which keeps its
    place. The moves it took."""
    with _KB_MOVES_LOCK:
        waiting = list(_KB_MOVES)
    done = 0
    for entry in waiting:
        _STATE["kb_move_retried"] += 1
        why = _kb_tell(*entry)
        if why:
            _STATE["kb_move_error"] = why
            break
        with _KB_MOVES_LOCK:
            _KB_MOVES.remove(entry)
        done += 1
        _STATE["kb_moved"] += 1
    with _KB_MOVES_LOCK:
        _STATE["kb_move_queued"] = len(_KB_MOVES)
    if not _KB_MOVES:
        _STATE["kb_move_error"] = ""
    return done


def _finish_fold(child_cid: int, camp_cid: int) -> None:
    """The close a fold recorded (`superseded`) and IRIS did not make, finished by the reconcile sweep — the
    fold's own close path. Asked of the store, so a restart in between loses nothing; a child an analyst
    reopened is never closed again (`close_case` refuses it)."""
    if iris_enrich.close_case(child_cid, camp_cid, detail=(
            f"This detection is part of the incident case #{camp_cid} holds, with its work. It is closed as "
            f"**Merged into #{camp_cid}, not resolved**; the first attempt to close it failed and this close is "
            f"the retry.\n"), decided=decision_stamp.stamp("fold.finish_close")):
        _CAMPAIGN_CLOSED.add(child_cid)
        _KIRA_INFLIGHT.pop(int(child_cid), None)
        _retire_superseded_tasks(int(child_cid), int(camp_cid))
        log.info("[bridge] campaign %s: child %s closed on retry", camp_cid, child_cid)
    else:
        _STATE["campaign_close_failed"] = _STATE.get("campaign_close_failed", 0) + 1
        log.error("[bridge] campaign %s: child %s still could not be closed", camp_cid, child_cid)


def _retire_superseded_tasks(child_cid: int, camp_cid: int) -> int:
    """Close the AGENT tasks on a case the umbrella has taken over, and say where the work went.

    Only the `aletheia`-tagged ones. The four [Response] tasks are the analyst's, and marking a
    human's containment task Done because a merge happened would be the platform reporting work it
    did not do. They are on a closed case and nothing dispatches them; the agent tasks are the ones
    that read as a pending queue.

    Best-effort per task: this runs inside the merge, and a task that will not close must not stop
    the fold — an unfolded campaign is a worse outcome than a stale checklist. A [TORA]/[VERA] task a run still
    holds stays open while the late carry waits for its result (`_late_carry`).
    """
    closed = 0
    waiting = int(child_cid) in _LATE_CARRY
    try:
        tasks = iris_enrich.list_case_tasks(child_cid) or []
    except Exception as e:                                   # noqa: BLE001
        log.info("[bridge] could not list tasks to retire on merged child %s (%r)", child_cid, e)
        return 0
    for t in tasks if isinstance(tasks, list) else []:
        if not isinstance(t, dict) or "aletheia" not in str(t.get("task_tags", "")).lower():
            continue
        if int(t.get("task_status_id") or 0) == iris_enrich.TASK_DONE:
            continue
        title = str(t.get("task_title") or "")
        if waiting and (task_kind.is_tora(title) or task_kind.is_vera(title)):
            continue
        tid = t.get("task_id") or t.get("id")
        try:
            if tid and iris_enrich.mark_task_done(child_cid, int(tid)):
                closed += 1
        except Exception as e:                               # noqa: BLE001
            log.info("[bridge] could not retire task %s on case %s (%r)", tid, child_cid, e)
    if closed:
        log.info("[bridge] retired %d agent task(s) on merged child %s → campaign %s",
                 closed, child_cid, camp_cid)
    return closed


CAMPAIGN_LATE_CARRY_S = int(os.getenv("CAMPAIGN_LATE_CARRY_S", "7200"))
CAMPAIGN_LATE_CARRY_PER_SWEEP = int(os.getenv("CAMPAIGN_LATE_CARRY_PER_SWEEP", "5"))
_LATE_CARRY: dict = {}
_LATE_KEY = "fold:late_carry"


def _late_carry_add(child: int, camp: int, label: str) -> None:
    _LATE_CARRY[int(child)] = {"camp": int(camp), "label": str(label or ""), "until": time.time() + CAMPAIGN_LATE_CARRY_S}
    cache.set_json(_LATE_KEY, {str(k): v for k, v in _LATE_CARRY.items()}, CAMPAIGN_LATE_CARRY_S)
    _STATE["late_carry"]["waiting"] = len(_LATE_CARRY)


def _late_carry() -> int:
    """One sweep's late carry: each folded case whose run still held a task, its work that ended since moved to its
    container and recorded (`record_carried`). The cases done with."""
    if not _LATE_CARRY:
        for k, v in (cache.get_json(_LATE_KEY) or {}).items():
            if str(k).isdigit() and isinstance(v, dict) and v.get("camp"):
                _LATE_CARRY.setdefault(int(k), v)
    done = 0
    for child, ent in sorted(_LATE_CARRY.items())[:max(0, CAMPAIGN_LATE_CARRY_PER_SWEEP)]:
        camp, lbl = int(ent["camp"]), str(ent.get("label") or "")
        try:
            t = iris_enrich.absorb_case_tasks(child, camp, label=lbl)
            moved = [it for it in t.get("items") or [] if it.get("outcome") in ("moved", "merged")]
            n = iris_enrich.absorb_case_notes(child, camp, label=lbl) if moved else {}
            e = iris_enrich.absorb_case_evidence(child, camp, label=lbl) if moved else {}
        except Exception as err:                                  # noqa: BLE001 — asked again next sweep
            log.warning("[bridge] late carry of case %s onto #%s RAISED (%r) — asked again next sweep", child, camp, err)
            continue
        if t.get("unreadable"):
            continue
        if moved or t.get("units"):
            iris_enrich.record_carried(child, camp, lbl, {"tasks": t.get("items") or [], "notes": n.get("items") or [],
                                                          "files": e.get("items") or [],
                                                          "census": int(t.get("census_carried") or 0),
                                                          "units": t.get("units") or []})
            _STATE["late_carry"]["moved"] += len(moved)
        left = int(t.get("in_flight") or 0)
        if left and time.time() < float(ent.get("until") or 0):
            continue
        _LATE_CARRY.pop(child, None)
        if left:
            _STATE["late_carry"]["gave_up"] += left
            log.warning("[bridge] late carry of case %s: %d task(s) still open after %d s — retired; the note on #%s "
                        "carries their status", child, left, CAMPAIGN_LATE_CARRY_S, camp)
        _retire_superseded_tasks(child, camp)
        done += 1
    cache.set_json(_LATE_KEY, {str(k): v for k, v in _LATE_CARRY.items()}, CAMPAIGN_LATE_CARRY_S)
    _STATE["late_carry"]["waiting"] = len(_LATE_CARRY)
    return done


class _Unread(RuntimeError):
    """Whether the platform holds a record of a case could not be told this time: the store, IRIS or
    iris-mcp did not answer. Never the same answer as "no record"."""


_KIND: dict = {}
_CONTAINER_IDS: set = set()
_HOLDS_CASES: set = set()


def _case_record(cid: int) -> dict | None:
    """The case as the store holds it (`iris_enrich.case_record`): the alert it was opened on, its
    tenant, its kind — None when the platform holds no record of it; `_Unread` when that cannot be told."""
    got = iris_enrich.case_record(int(cid))
    if isinstance(got, dict) and isinstance(got.get("alert"), dict) and got.get("tenant_id"):
        _KIND[int(cid)] = str(got.get("kind") or "")
        if iris_enrich.is_container(got):
            _CONTAINER_IDS.add(int(cid))
        if (got.get("members") or {}).get("member_cases"):
            _HOLDS_CASES.add(int(cid))
        return got
    if isinstance(got, dict) and got.get("absent"):
        _KIND[int(cid)] = ""
        return None
    raise _Unread(got.get("error") if isinstance(got, dict) else repr(got))


def _member_alert(cid: int, strict: bool = False) -> dict | None:
    """A case's real triggering alert — an umbrella's with every member it holds — as the platform
    recorded it when it opened the case (design G5). Never parsed out of the case's text: a log line
    rendered there cannot become the alert. None when there is no record or, unless `strict`, when it
    could not be read; `strict` raises `_Unread` for the second."""
    try:
        rec = _case_record(cid)
    except _Unread as e:
        if strict:
            raise
        log.info("[bridge] case %s: its record could not be read (%s)", cid, e)
        return None
    return rec["alert"] if rec else None


def _is_campaign_case(cid) -> bool:
    """True if `cid` holds an incident: an incident's container (the store's role) or an umbrella opened before
    containers (its `kind`), never by its name. Such a case is folded only whole, as an incident
    (`_merge_incidents`), never as a member. Unknown reads as not one."""
    if int(cid) not in _KIND:
        try:
            _case_record(int(cid))
        except _Unread:
            return False
    return _KIND.get(int(cid)) == "campaign" or int(cid) in _CONTAINER_IDS


def _holds_cases(cid) -> bool:
    return _is_campaign_case(cid) and (_KIND.get(int(cid)) == "campaign" or int(cid) in _HOLDS_CASES)


def _form_incident(tenant: str, members, basis: str, marker: str = "", marker_ttl: int | None = None,
                   cause: str = "", *, decided: dict) -> int | None:
    """One incident over `members`, open cases none of which holds one yet: its
    container is the earliest-opened of them — IRIS numbers cases in the order it opens them — and every other folds
    into it (`_merge_into_campaign`). No case is made: the container is a case an analyst already has, its Summary
    and fields theirs; the store records its role. The chain inside it runs in event time (its members), never the
    choice of container, which must not move while it is investigated. `marker`: the entity value whose later
    detections are absorbed into it. The container, or None when fewer than two open cases are left."""
    ids = sorted(_open_members(members))
    if len(ids) < 2:
        return None
    container = ids[0]
    folded = [m for m in ids[1:] if _merge_into_campaign(container, m, None, None, reason=basis, redraw_map=False,
                                                          founding=True, incident=_is_campaign_case(m), cause=cause, decided=decided)]
    if not folded:
        return None
    if marker:
        cache.set_json(marker, container,
                       grouping_policy.current().campaign_ttl_s if marker_ttl is None else marker_ttl)
    _STATE["campaigns"] += 1
    _MEMBERS_DIRTY[container] = True
    log.info("[bridge] incident formed: tenant=%s container=#%s (the earliest-opened) folded=%s — %s", tenant,
             container, folded, basis)
    a = _member_alert(container)
    if isinstance(a, dict):
        _topology_note(container, a)
    return container


def _merge_incidents(a: int, b: int, basis: str, cause: str = "", analyst: bool = False, *,
                     decided: dict) -> int | None:
    """Two incidents (each a container, or a case standing alone) become one: the later-opened folds into the
    earlier-opened, whole — its members with it (`_merge_into_campaign` with `incident`). The container after, or None
    when the fold did not happen."""
    first, later = sorted((int(a), int(b)))
    if first == later:
        return first
    held = _is_campaign_case(first)
    if not _merge_into_campaign(first, later, None, None, reason=basis, incident=_is_campaign_case(later), cause=cause,
                                analyst=analyst, decided=decided):
        return None
    _STATE["incidents_merged"] += 1
    _STATE["campaigns"] += int(not held)
    return first


_INSIDE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                   "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"))
_SUCCESS = ("success", "succeeded", "allowed", "accepted", "authenticated")


def _says_success(a: dict) -> bool:
    """Whether a detection says its attempt got in: by its rule's name, or by the outcome or status it carries."""
    named = " ".join(str(a.get(f) or "") for f in ("rule_id", "alert_type", "rule_name")).lower()
    said = {str(a.get(f) or "").strip().lower() for f in ("status", "outcome", "event_outcome", "auth_result")}
    return "success" in named or bool(said & set(_SUCCESS)) or str(a.get("status_id") or "") == "1"


def _outside_noise(alert: dict) -> str:
    """Why an alert is pre-compromise noise from outside: a scan, or a brute force that did not
    succeed, from an address on the internet that no machine of the estate holds; "" when it is not."""
    a = alert if isinstance(alert, dict) else {}
    src = str(a.get("src_ip") or (a.get("entity_value") if str(a.get("entity_kind") or "").lower() == "src_ip"
                                  else "") or "").strip()
    try:
        addr = ipaddress.ip_address(src)
    except ValueError:
        return ""
    if any(addr in n for n in _INSIDE if n.version == addr.version):
        return ""
    bound = a.get("address_binding")
    if isinstance(bound, dict) and bound.get("state") == "bound" and bound.get("field") == "src_ip":
        return ""
    techs = {enricher.base_technique(str(t)).upper() for t in playbooks.alert_techniques(a)}
    tactics = (set(attack_chains.tactics_of(a)) | {str(t).upper() for t in playbooks.alert_tactics(a)}
               | {x for t in techs for x in attack_tactics.tactics_of(t)})
    tables = grouping_policy.current().tables
    if "TA0043" in tactics or "RECONNAISSANCE" in tactics or techs & tables.noise_techniques:
        return f"a scan from {src}, an address on the internet"
    if ("T1110" in techs or attack_chains._detection(a) in tables.noise_detections) and not _says_success(a):
        return f"a brute force from {src}, an address on the internet, that did not succeed"
    return ""




def _shared_host(alert: dict) -> str:
    """Why the alert's host is shared by the estate — its declared infrastructure role, a sensor or appliance by its
    entity table, a domain controller or jump host by its declaration or name (`crown_jewels`) — or ""."""
    a = alert if isinstance(alert, dict) else {}
    hk = host_key.of(a)
    host, tenant = str(hk.get("key") or ""), str(a.get("tenant_id") or "")
    if not host:
        return ""
    for v in (host, hk.get("address")):
        role = infrastructure.role_of(v, tenant) if v else ""
        if role:
            return f"`{host}` is declared {role}"
    if host.lower() in incident_keys.not_a_target(a):
        return f"`{host}` is a sensor or appliance, not the machine acted on"
    try:
        roles = crown_jewels.assess({"hostname": host, "tenant_id": tenant}).get("roles") or []
    except Exception:                                             # noqa: BLE001 — a role lookup never blocks
        roles = []
    tables = grouping_policy.current().tables
    for r in roles:
        if r.get("role") in tables.shared_roles:
            return f"`{host}` is a {r.get('label') or r['role']} ({r.get('source') or 'by its name'})"
    for pattern in tables.shared_host_names:
        m = pattern.search(host.lower())
        if m:
            return f"`{host}` is a {pattern.label} (by its name, `{m}`)"
    return ""


def _escalated(verdict: dict | None) -> bool:
    """TORA's own ESCALATE (playbook §3.2 G7). A hunt opens untriaged and a triage that gave no answer opens its case
    escalated by default: neither is a verdict an outbreak may fold on."""
    v = verdict if isinstance(verdict, dict) else {}
    return v.get("triage") not in ("failed", "not_triaged") and str(v.get("verdict") or "").upper() == "ESCALATE"


_APART: dict = {}
APART_READ_S = 60.0


def _apart_of(cid: int) -> set:
    """The incidents case #cid is kept apart from. A store that does not answer leaves what was read last."""
    seen = _APART.get(int(cid))
    if seen is not None and time.monotonic() - seen[0] < APART_READ_S:
        return seen[1]
    ids = seen[1] if seen is not None else set()
    got = iris_enrich.apart_from(int(cid))
    if not isinstance(got, dict) or got.get("error"):
        log.warning("[bridge] case %s: which incidents a split kept it apart from could not be read (%s) — the last "
                    "read stands", cid, got.get("error") if isinstance(got, dict) else got)
        return ids
    ids = {int(x) for x in got.get("apart") or []}
    _APART[int(cid)] = (time.monotonic(), ids)
    return ids


def _kept_apart(a: int, b: int) -> bool:
    return int(b) in _apart_of(a) or int(a) in _apart_of(b)


def _set_apart(a: int, b: int, state: str, *, decided: dict) -> bool:
    """Record on both cases that a split or an analyst's reopen keeps them apart (`KEPT_APART`) or a merge lifted it (`APART_LIFTED`). The
    cache follows only what the store took: kept apart in memory alone, a restart folded the two back. False when
    either side was not recorded."""
    ok = True
    for x, y in ((int(a), int(b)), (int(b), int(a))):
        if not _transition(x, state, f"{y}@{int(time.time())}", json.dumps({"other": y}), decided=decided):
            ok = False
            continue
        seen = _APART.get(x)
        if seen is not None:
            _APART[x] = (seen[0], seen[1] | {y} if state == iris_enrich.KEPT_APART else seen[1] - {y})
    return ok


def _closed_incident(cid) -> int | None:
    """The incident a case belongs to when an analyst closed it (or deleted it): the first ended case on its path to
    a container — None when its incident is open, or the lifecycle unread."""
    life = _lifecycle()
    if life is None:
        return None
    cur = int(cid)
    for _ in range(4):
        e = life.get(cur) or {}
        if not _folded(e):
            return cur if _ended(e) else None
        nxt = _umbrella_of(cur)
        if not nxt or int(nxt) == cur:
            return None
        cur = int(nxt)
    return None


def _noise_incident(inc: int) -> str:
    """Why an incident is outside noise: every detection it holds is (`_outside_noise`); "" otherwise."""
    a = _member_alert(int(inc)) or {}
    seen = [a] + [m for m in a.get("campaign_member_alerts") or [] if isinstance(m, dict)]
    said = [_outside_noise(m) for m in seen if m]
    return said[0] if said and all(said) else ""


def _swarm_target(alert: dict) -> str:
    """What a detection was aimed at (playbook 3.5 S1): the destination by name or address, else the machine the record
    is on (never the source's), with the service at it; "-" when it names none."""
    a = alert if isinstance(alert, dict) else {}
    where = next((v.lower() for v in (incident_keys.real(a.get(f)) for f in ("dst_hostname", "dst_ip")) if v), "")
    if not where:
        host = host_key.of(a)
        where = host["key"] if host["basis"] in (host_key.NAMED, host_key.ON_HOST, host_key.OWN_BOUND,
                                                 host_key.OWN_ADDRESS) else ""
    service = incident_keys.real(a.get("app_name")).lower()
    return f"{where or '-'}/{service}" if service else (where or "-")


def _swarm_agent(alert: dict) -> str:
    """The family of the user-agent a detection's record carries (S1): its product token before the `/`, lower-cased —
    a swarm rotating browser builds is one family, `curl` another; "" when none."""
    a = alert if isinstance(alert, dict) else {}
    raw = a.get("_raw") if isinstance(a.get("_raw"), dict) else {}
    ua = str(a.get("http_user_agent") or raw.get("http_user_agent") or "").strip().lower()
    return re.split(r"[/\s;(]", ua, maxsplit=1)[0] if ua else ""


def _swarm_key(alert: dict) -> str:
    """The swarm a refused detection belongs to (playbook 3.5 S1): its signature (the base technique,
    else the rule), its event-time window, its target and its tenant — a spray on the VPN and one guess at an internal
    application in the same half hour are two swarms."""
    sig, t = enricher.dedup_signature(alert), _event_s(alert)
    if not sig or t is None:
        return ""
    width = grouping_policy.current().swarm_window_s
    return f"{sig}|{int(t // width)}|{_swarm_target(alert)}|{str(alert.get('tenant_id') or '').strip()}"


_SWARM_PROFILE: dict = {}


def _was_refused(alert: dict) -> bool:
    """Whether every action a detection rested on was refused: its own mark, else its events (an alert opened
    before the mark)."""
    mark = alert.get("refused")
    return mark if isinstance(mark, bool) else priority.all_refused(alert)


_TRIED_TECHNIQUES = ("T1110", "T1558.004", "T1621")
_REFUSED_TRIED = _TRIED_TECHNIQUES + ("T1078",)
_LOGON_RULES = ("auth-fail-", "auth-success-", "mfa-push-")
_LOGON_ACCEPTED_RULES = ("auth-success-", "mfa-push-approved")
_LOGON_WIN_IDS = {"4624", "4625", "4768", "4771", "4776"}
_LOGON_GROUPS = {"authentication_failed", "authentication_failures", "authentication_success",
                 "win_authentication_failed"}
_LOGON_IDP_TYPES = ("user.authentication.", "user.session.start")
_LOGON_O365_OPS = {"userloggedin", "userloginfailed"}
_LOGON_SIGNIN_LOGS = {"signinlogs", "noninteractiveusersigninlogs", "serviceprincipalsigninlogs",
                      "managedidentitysigninlogs"}


def _record_logon(x: dict) -> bool:
    """Whether record `x` carries positive evidence that it is a logon (see `_LOGON_RULES`)."""
    def low(v) -> str:
        return str(v or "").strip().lower()
    rule = low(x.get("rule_id"))
    win = x.get("winlog") if isinstance(x.get("winlog"), dict) else {}
    wz = x.get("data") if isinstance(x.get("data"), dict) else {}
    wz = wz.get("win") if isinstance(wz.get("win"), dict) else {}
    wz = wz.get("system") if isinstance(wz.get("system"), dict) else {}
    eid = low(x.get("EventID") or win.get("event_id") or wz.get("eventID")
              or (rule[len("win_eid_"):] if rule.startswith("win_eid_") else ""))
    groups = (x.get("rule") or {}).get("groups") if isinstance(x.get("rule"), dict) else x.get("rule_groups")
    groups = {low(g) for g in groups} if isinstance(groups, list) else set()
    return (rule.startswith(_LOGON_RULES) or eid in _LOGON_WIN_IDS or bool(groups & _LOGON_GROUPS)
            or low(x.get("eventType")).startswith(_LOGON_IDP_TYPES) or low(x.get("Operation")) in _LOGON_O365_OPS
            or low(x.get("category")) in _LOGON_SIGNIN_LOGS)


def _logon_events(a: dict) -> list:
    """The detection's record and the events its outcome is read on (`priority.outcome`)."""
    return [a] + [e for e in priority._acted_on(a) if e is not a]


def _is_logon(a: dict) -> bool:
    """Whether what a detection rests on is a logon (FM-R4-02): every event it acted on other than its own record —
    that record alone when it names none — or a record that event carries, has positive logon evidence."""
    acted = [e for e in priority._acted_on(a) if e is not a] or [a]
    return all(any(_record_logon(x) for x in priority.records(e)) for e in acted)


def _logon_accepted(a: dict) -> bool:
    """Whether an event the detection rests on is a logon or an MFA push its target accepted, by the gateway's rule."""
    return any(str(x.get("rule_id") or "").strip().lower().startswith(_LOGON_ACCEPTED_RULES)
               for e in _logon_events(a) for x in priority.records(e))


def _was_tried(alert: dict) -> bool:
    """Whether the account a detection names is only the one its logon tried: its own mark, else `_account_tried` (an
    alert opened before the mark)."""
    mark = alert.get("account_tried") if isinstance(alert, dict) else None
    return mark if isinstance(mark, bool) else bool(_account_tried(alert))


def _account_tried(alert: dict) -> str:
    """Why the account a detection names is the one its action tried, not one that acted (playbook 3.3 D1, 3.2 G2); ""
    when it may have acted. Tried: a logon every action of which was refused (`_REFUSED_TRIED`, or an event that is a
    logon whatever its rule's tag, `_is_logon`), or credential access against accounts (`_TRIED_TECHNIQUES`,
    `noise_detections`) that no record or name says got in. An account acts once its attempt succeeded, when a
    session or a process runs as it, and in any refused action that is no logon. D1's actor set (`_dedup_d1`), G2's
    people behind an address (`_note_people`) and a swarm's actors read this one rule."""
    a = alert if isinstance(alert, dict) else {}
    techs = playbooks.alert_techniques(a)
    det, noise = attack_chains._detection(a), grouping_policy.current().tables.noise_detections
    if _was_refused(a) and (any(t.startswith(_REFUSED_TRIED) for t in techs) or det in noise
                            or _is_logon(a)):
        return "every logon it rests on was refused"
    if not (any(t.startswith(_TRIED_TECHNIQUES) for t in techs) or det in noise):
        return ""
    if priority.outcome(a)[1] or _says_success(a) or _logon_accepted(a):
        return ""
    return (f"`{next((t for t in techs if t.startswith(_TRIED_TECHNIQUES)), det)}` tries accounts and no record says "
            f"it got in")


def _swarm_profile(inc: int) -> dict | None:
    """`{"rules", "tactics"}` of a swarm — an incident of two or more actors every detection of which rested on
    refused actions alone — or None. One actor's refused attempt followed by its success is one intrusion and folds
    as one. A swarm is memoised a few minutes: a detection joins one only when it adds no rule and no stage
    (`_escape`), so what it holds does not change."""
    if not _is_campaign_case(inc):
        return None
    hit = _SWARM_PROFILE.get(int(inc))
    if hit and time.time() - hit[0] < SWARM_PROFILE_TTL_S:
        return hit[1]
    a = _member_alert(int(inc)) or {}
    found = entity_table.swarm_of(a, refused=_was_refused, tried=_was_tried)
    seen = [x for x in [a] + [m for m in a.get("campaign_member_alerts") or [] if isinstance(m, dict)] if x]
    prof = ({"rules": set(found["rules"]), "tactics": {t for m in seen for t in attack_chains.tactics_of(m)},
             "targets": {_swarm_target(m) for m in seen}, "agents": {_swarm_agent(m) for m in seen}}
            if found else None)
    _SWARM_PROFILE[int(inc)] = (time.time(), prof)
    return prof


def _escape(inc: int, alert: dict) -> str:
    """Why `alert` must not join incident `inc`, "" when it may. Only a swarm
    holds a detection back: one joins it when it matches what the swarm raised, was refused (playbook 3.5 S2), is
    aimed at a target with a user-agent the swarm's detections carried (S1), reaches no stage the swarm did not, and
    touches no crown jewel. Short of any of them it is its own case."""
    prof = _swarm_profile(inc)
    if prof is None:
        return ""
    why = []
    rule = priority._rule(alert)
    if rule and rule not in prof["rules"]:
        why.append(f"its detection `{rule}` is not one the swarm raised")
    if not _was_refused(alert):
        refused, accepted = priority.outcome(alert)
        acted = len(priority._acted_on(alert))
        why.append(f"{accepted} of its actions were accepted" if accepted else
                   f"S2: {acted - refused} of the {acted} actions it rests on carry no refused outcome" if refused else
                   "S2: no record says its action was refused")
    target, agent = _swarm_target(alert), _swarm_agent(alert)
    if target not in prof.get("targets", {target}):
        why.append(f"S1: its target `{target}` is not the swarm's "
                   f"({', '.join(f'`{x}`' for x in sorted(prof['targets']))})")
    agents = prof.get("agents") or set()
    if agent and len(agents) == 1 and "" not in agents and agent not in agents:
        why.append(f"S1: its user-agent `{agent}` is not the `{next(iter(agents))}` every detection of the swarm carried")
    deeper = sorted(set(attack_chains.tactics_of(alert)) - prof["tactics"])
    if deeper:
        why.append(f"it reaches {', '.join(deeper)}, a stage the swarm did not")
    jewel = crown_jewels.assess(alert)
    if jewel.get("known"):
        why.append(f"it touches crown jewel {jewel.get('asset')}")
    return "; ".join(why)


def _swarm_into(inc: int, child: int) -> str:
    """Why incident `child` must not fold whole into `inc`: it is a swarm and `inc` is not — a real incident would
    then carry the swarm's members. "" otherwise."""
    if _swarm_profile(child) is not None and _swarm_profile(inc) is None:
        return "a swarm of refused attempts does not fold into an incident whose actions got through"
    return ""


def _escaped(inc: int, cid: int, alert: dict, why: str, kind: str | None, value: str | None, *,
             decided: dict) -> None:
    """Case `cid` stays out of swarm `inc`: counted, logged, and linked to it with why."""
    _STATE["swarm_escaped"] += 1
    log.warning("[bridge] case %s escapes swarm #%s: %s — linked, not folded", cid, inc, why)
    kind, value = (kind, value) if kind in iris_enrich.LINK_KINDS and value else ("swarm", f"#{inc}")
    try:
        got = iris_enrich.record_link(int(cid), int(inc), kind, str(value), "different",
                                      f"a swarm of refused attempts (#{inc}) shares {kind} `{value}` with this case; "
                                      f"escaped: {why}",
                                      grouping_policy.current().swarm_window_s, held=f"escaped the swarm: {why}",
                                      impact=_weights(int(cid), int(inc), kind=kind), decided=decided)
        if isinstance(got, dict) and got.get("error"):
            log.warning("[bridge] case %s: its link to swarm #%s was not recorded (%s)", cid, inc, got["error"])
    except Exception as e:                                       # noqa: BLE001 — a link never blocks a case
        log.warning("[bridge] case %s: its link to swarm #%s was not recorded (%r)", cid, inc, e)


SWARM_REPORT_NOTE = "Swarm — platform report"


def _swarm_report(cid: int) -> bool:
    """A swarm's report by code, whatever the swarm lane's turn: how many detections it holds, the
    rules, techniques and stages, how many were refused, its event-time span, every actor the record names. Rewritten
    when the count changed, at most every SWARM_REPORT_EVERY_S; a case that is no swarm is asked again then. True
    when written."""
    cid, now = int(cid), time.time()
    said = _SWARM_SAID.get(cid)
    if said and now - said[0] < SWARM_REPORT_EVERY_S:
        return False
    a = _member_alert(cid)
    if not a:
        return False
    found = entity_table.swarm_of(a, refused=_was_refused, tried=_was_tried)
    total = int(a.get("campaign_members_total") or 0) + 1
    _SWARM_SAID[cid] = (now, total if found else -1)
    if not found or (said and said[1] == total):
        return False
    seen = [a] + [m for m in a.get("campaign_member_alerts") or [] if isinstance(m, dict)]
    refused = sum(1 for m in seen if _was_refused(m))
    techniques = sorted({str(t) for m in seen for t in m.get("mitre_techniques") or [] if isinstance(t, str) and t})
    tactics = sorted({t for m in seen for t in attack_chains.tactics_of(m)})
    times = sorted(t for t in (_event_s(m) for m in seen) if t is not None)
    stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    left = total - len(seen)
    body = "\n".join([
        "# Swarm — counted by the platform", "",
        f"**Detections:** {total} ({len(seen)} in this case's record"
        + (f"; {left} more in the **Campaign — members** note and its evidence file)" if left > 0 else ")"),
        f"**Refused:** {refused} of the {len(seen)} in the record ({100 * refused // max(1, len(seen))} %) — a "
        "detection whose action got through, went a stage further or touched a crown jewel is not here: it escaped "
        "to its own case, linked to this one",
        f"**Rules:** {', '.join(f'`{r}`' for r in found['rules'])}",
        f"**Techniques:** {', '.join(techniques) or 'none recorded'} · **Stages:** {', '.join(tactics) or 'none'}",
        f"**Event time:** {stamp(times[0])} → {stamp(times[-1])}" if times else "**Event time:** not recorded",
        f"**Investigation:** the swarm lane — one Kira run in {grouping_policy.current().swarm_lane_every} free slots, "
        f"at most {grouping_policy.current().swarm_lane_per_hour} an hour, one run per swarm; until then this report "
        f"stands, and the question "
        f"what got through while the swarm ran is `{entity_table.SWARM_COVER_CHECK}`", "",
        f"## Actors ({len(found['actors'])} in the record)", "",
        *[f"- `{x}`" for x in found["actors"]]])
    try:
        ok = bool(iris_enrich.add_note(cid, SWARM_REPORT_NOTE, body))
    except Exception as e:                                       # noqa: BLE001 — a report never blocks the sweep
        log.info("[bridge] swarm #%s: its report was not written (%r)", cid, e)
        ok = False
    if not ok:
        _SWARM_SAID.pop(cid, None)
    _STATE["swarm_reports"] += ok
    return ok


def _swarm_step(tenant: str, cid: int, alert: dict) -> int | None:
    """A refused case no actor rule joined: into its swarm's incident when there is one, else index it under its
    swarm's key and form the incident once `swarm_min_cases` of them are open. The incident's
    container, or None."""
    key = _swarm_key(alert)
    if not key:
        return None
    marker = cache.cache_key("camp:case", tenant, "swarm", key)
    held = cache.get_json(marker)
    if held and _absorbable(held):
        target = int(_absorb_target(held) or held)
        return target if _merge_into_campaign(target, cid, None, None, cause="swarm",
                                              decided=decision_stamp.stamp("fold.swarm_join"),
                                              reason=f"the same swarm: `{key.split('|')[0]}` within "
                                                     f"{grouping_policy.current().swarm_window_s // 60} min, every "
                                                     f"action refused") else None
    near = cache.cache_key("camp:ent", tenant, "swarm-near", *key.split("|")[:2])
    for other in sorted({int(_absorb_target(m) or 0) for m in cache.smembers(near)} - {0}):
        prof = _swarm_profile(other)
        if prof is not None and _swarm_target(alert) not in prof["targets"]:
            _escaped(other, cid, alert, f"S1: its target `{_swarm_target(alert)}` is not the swarm's "
                                        f"({', '.join(f'`{x}`' for x in sorted(prof['targets']))})", "swarm", f"#{other}",
                     decided=decision_stamp.stamp("escape.swarm_target"))
    index = cache.cache_key("camp:ent", tenant, "swarm", key)
    cache.sadd(index, str(cid), grouping_policy.current().campaign_ttl_s)
    ids = sorted(m for m in _open_members(cache.smembers(index)) if _case_refused(m) is not False)
    pol = grouping_policy.current()
    if len(ids) < pol.swarm_min_cases:
        return None
    container = ids[0]
    basis = (f"one swarm: {len(ids)} cases of `{key.split('|')[0]}` within {pol.swarm_window_s // 60} min, every "
             f"action refused (≥ {pol.swarm_min_cases})")
    folded, formed = [], decision_stamp.stamp("fold.swarm_form")
    for m in ids[1:]:
        ok = (_merge_incidents(container, m, basis, cause="swarm", decided=formed) if _is_campaign_case(m) else
              _merge_into_campaign(container, m, None, None, reason=basis, redraw_map=False, founding=True,
                                   cause="swarm", decided=formed))
        if ok:
            folded.append(m)
    if not folded:
        return None
    cache.set_json(marker, container, grouping_policy.current().campaign_ttl_s)
    cache.sadd(near, str(container), grouping_policy.current().campaign_ttl_s)
    _STATE["campaigns"] += 1
    _STATE["swarm_formed"] += 1
    _MEMBERS_DIRTY[container] = True
    log.info("[bridge] swarm formed: tenant=%s container=#%s folded=%d — %s", tenant, container, len(folded), basis)
    return container


OUTBREAK_SLACK_S = 120


def _infection_edge(alert: dict) -> tuple | None:
    """None otherwise. `unproven` is why the edge is no proof of an infection (playbook §3.6 O1), "" when it is
    one: an action the target accepted, by no administrator's or default service account."""
    a = alert if isinstance(alert, dict) else {}
    src, dst, t = str(a.get("src_ip") or "").strip(), str(a.get("dst_ip") or "").strip(), _event_s(a)
    if not src or not dst or src == dst or t is None or _was_refused(a):
        return None
    try:
        s_ip, d_ip = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    except ValueError:
        return None
    if s_ip.is_loopback or d_ip.is_loopback or not all(any(x in n for n in _INSIDE) for x in (s_ip, d_ip)):
        return None
    tenant = str(a.get("tenant_id") or "")
    if infrastructure.role_of(dst, tenant) or infrastructure.role_of(src, tenant):
        return None
    techniques = {str(x) for x in a.get("mitre_techniques") or []}
    verdict = entity_scope.pillar(a) == "vendor_verdict" and str(a.get("class_uid") or "") == "2004"
    if not ("TA0008" in attack_chains.tactics_of(a) or "T1210" in techniques or verdict):
        return None
    _refused, accepted = priority.outcome(a)
    who = str(a.get("user_key") or a.get("user_name") or "").strip()
    bare, tables = who.lower().rsplit("\\", 1)[-1].split("@", 1)[0], grouping_policy.current().tables
    unproven = ("" if accepted else "O1: no record the exploit rests on says its target accepted it") or (
        f"O1: `{who}` is a default service or role account" if bare and (
            bare in tables.service_accounts or incident_keys.role_account(who.lower(), tenant)) else "") or (
        f"O1: `{who}` is an administrator's account" if bare and any(p.search(bare) for p in tables.admin_account)
        else "")
    return src, dst, float(t), unproven



def _victim_key(alert: dict, dst: str) -> tuple:
    """(the machine at `dst` at the alert's time, why that key is no stable machine identity — "" when it is one):
    the host bound to that address (`_address_binding`), else the address itself, which is no machine (§4.2 H2)."""
    got = _address_binding(alert, dst) or {}
    if got.get("state") == "bound":
        key = host_key.key_of(got.get("hostname"))
        return key, _host_collides(str(alert.get("tenant_id") or ""), key)
    return host_key.key_of(dst), f"`{dst}` was bound to no machine at the exploit's time, so its key is the address"


def _host_collides(tenant: str, host: str) -> str:
    """Why machine key `host` names more than one machine (H2, FM-13): two full names seen under it; "" otherwise."""
    names = sorted(str(n) for n in cache.smembers(cache.cache_key("camp:hostfq", tenant, host)))
    return (f"{len(names)} full names were seen under `{host}`: " + ", ".join(f"`{n}`" for n in names)
            if len(names) > 1 else "")


def _case_escalated(cid) -> bool:
    """TORA escalated case #cid when it opened (G7), as `_maybe_campaign` recorded it; unread is not."""
    return cache.get_json(cache.cache_key("case:esc", int(cid))) is True


_OUTBREAK_LINKED: set = set()


def _infect_entries(tenant: str, host: str) -> list:
    """[(case, edge time, proof `p`/`u`, flag `e`/`a`/`n`, the exploiting address)] of the exploit edges recorded
    against machine `host`."""
    out = []
    for m in cache.smembers(cache.cache_key("camp:infect", tenant, host)):
        x, _, rest = str(m).partition("|")
        at, _, rest = rest.partition("|")
        proof, _, rest = rest.partition("|")
        flag, _, via = rest.partition("|")
        try:
            out.append((int(x), float(at), proof, flag, via))
        except ValueError:
            continue
    return out


def _edge_proves(x: int, proof: str, flag: str) -> bool:
    """An edge recorded from case #x is an infection TORA stands behind (O1, G7): proven, and escalated itself (`e`) or a
    repeat its escalated container's verdict covers (`a`, `_verdict_covers`)."""
    return proof == "p" and (flag == "e" or (flag == "a" and _case_escalated(x)))


def _verdict_covers(tenant: str, sig: str, mine: int, te: float, alert: dict) -> bool:
    """A detection folded with no triage of its own (dedup, absorb) repeats an exploit TORA escalated in incident `mine`
    (G7, FM-R2-03): the same source machine and signature, an escalated case of that incident recorded it within
    incident_keys.WINDOW_S. A hunt never does (§3.2 G7: a hunt is no TORA verdict); nor does another act or another
    source the container's verdict never read. A worm's later victims of the same source stay covered (§3.6 OWNER)."""
    if priority._hunt(alert):
        return False
    here = _incident_of(mine)
    for m in cache.smembers(cache.cache_key("camp:infsrc", tenant, sig)):
        c, _, at = str(m).partition("|")
        try:
            c, at = int(c), float(at)
        except ValueError:
            continue
        if abs(at - te) <= incident_keys.WINDOW_S and here is not None and _incident_of(c) == here \
                and _case_escalated(c):
            return True
    return False


def _alert_tactics(alert: dict) -> set:
    """The ATT&CK tactics a detection evidences: its registered detection's, the ones it declares, and those of the
    techniques it declares."""
    a = alert if isinstance(alert, dict) else {}
    techs = {enricher.base_technique(str(t)).upper() for t in playbooks.alert_techniques(a)}
    return (set(attack_chains.tactics_of(a)) | {str(t).upper() for t in playbooks.alert_tactics(a)}
            | {x for t in techs for x in attack_tactics.tactics_of(t)})


_LOOKED_TACTICS = {"TA0007"}
_PHYSICAL_MEDIUM = ("T1052",)
_EDGE_ONLY = ("exploit_edge_only: no proven exploit out of `{host}`; only the outbreak's exploit edges join its "
              "incident, every other detection on its victims is linked (playbook §3.6)")


def _reaches_in(alert: dict, host: str, via: str = "") -> str:
    """The source address a detection on machine `host` names when it is another machine than `host` and than `via`'s
    (the address the worm's exploit came from), "" otherwise."""
    src = str(alert.get("src_ip") or "").strip()
    if not incident_keys.real(src) or incident_keys.generic(src):
        return ""
    key = _victim_key(alert, src)[0]
    return "" if key == host or (via and key == _victim_key(alert, via)[0]) else src


def _intrusion(alert: dict, host: str, arrival: float, via: str = "") -> str:
    """Why a detection on machine `host` is a hand on it other than the worm whose exploit from `via` arrived there at
    `arrival`, "" when it is not (see `_EDGE_ONLY`)."""
    if not isinstance(alert, dict) or priority.all_refused(alert):
        return ""
    techs = {str(x).upper() for x in playbooks.alert_techniques(alert)}
    tactics = _alert_tactics(alert)
    if (techs and all(x.startswith(_PHYSICAL_MEDIUM) for x in techs)) or (tactics and tactics <= _LOOKED_TACTICS):
        return ""
    src, t = _reaches_in(alert, host, via), _event_s(alert)
    if not src and t is not None and t >= arrival - OUTBREAK_SLACK_S:
        return ""
    stage = ", ".join(attack_chains.TACTIC_NAMES.get(x, x) for x in sorted(tactics)) or "a stage no tag names"
    return f"{stage} from `{src}`" if src else f"{stage} before the exploit arrived"


def _case_alerts(c: int, host: str) -> list:
    """Case #c's alert and its members on machine `host` (its alert alone when none names it); raises _Unread."""
    a = _member_alert(int(c), strict=True) or {}
    seen = [m for m in [a, *(a.get("campaign_member_alerts") or [])] if isinstance(m, dict) and m]
    return [m for m in seen if str(host_key.of(m).get("key") or "") == host] or seen[:1]


def _hop_out(c: int, host: str, arrival: float) -> float | None:
    """The event time of a proven exploit out of machine `host` at or after `arrival` that case #c holds — the worm's
    next hop, the one detection on its victim that may join it (`_EDGE_ONLY`); None when it holds none or cannot be
    read."""
    try:
        seen = _case_alerts(c, host)
    except _Unread:
        return None
    for m in seen:
        e = _infection_edge(m)
        if e and not e[3] and e[2] >= arrival - OUTBREAK_SLACK_S and _victim_key(m, e[0])[0] == host:
            return e[2]
    return None


def _case_intrusion(c: int, host: str, arrival: float, via: str = "") -> str:
    """Why case #c holds a hand on machine `host` other than the worm that arrived there from `via` at `arrival`
    (`_intrusion` of its alert or a member of it on that machine); "" when none does. A record that could not be read
    is one: whose intruder spreads cannot be told then."""
    try:
        here = _case_alerts(c, host)
    except _Unread as e:
        return f"its record could not be read ({e})"
    return next((f"{why} (`{priority._rule(m) or '?'}`)" for m in here if (why := _intrusion(m, host, arrival, via))),
                "")


def _host_rival(tenant: str, host: str, cid: int, theirs: int, mine: int, t: float, arrival: float,
                via: str = "") -> str:
    """G4 for a proven exploit OUT of machine `host` at `t` (NEW-3): why it may not join incident `theirs`, whose proven
    exploit from `via` arrived on `host` at `arrival`, as the outbreak spreading from `host`; "" otherwise. Another open
    incident than `theirs`, no outside noise, exploited `host` within incident_keys.WINDOW_S of `t` (FM-R2-01: two
    arrivals); or a case on `host` of any open incident but `theirs` — `mine`, the one the exploit out is in, among them
    (NEW-R6-FM-03) — holds another hand there (`_case_intrusion`): its intruder may be the one spreading. The same test
    whichever of the two exploits is processed first (R7-FM-02): `_outbreak_step` runs it on both sides."""
    def held(c) -> int | None:
        inc = _incident_of(c)
        return int(inc) if inc is not None and int(inc) != int(theirs) and not _noise_incident(int(inc)) else None
    for x, at, proof, flag, _via in _infect_entries(tenant, host):
        if abs(at - t) <= incident_keys.WINDOW_S and _edge_proves(x, proof, flag) and (other := held(x)):
            return (f"G4: `{host}` was also exploited from incident #{other} (case #{x}) within "
                    f"{incident_keys.WINDOW_S} s; no evidence says which intrusion on it this exploit out of it "
                    f"spreads")
    cases, over = _window_read(cache.cache_key("camp:host", tenant, host), t, skip={int(cid)},
                               keep=lambda c: held(c) is not None)
    if over:
        return (f"G4: `{host}` holds {len(cases) + over} cases of other open incidents than #{int(theirs)} within "
                f"{incident_keys.WINDOW_S} s, more than the {grouping_policy.current().component_max_cases} read for another hand on "
                f"it; one not read may be the intrusion this exploit out of it spreads")
    for c, _span in cases:
        other = held(c)
        why = _case_intrusion(c, host, arrival, via)
        if why:
            whose = "the exploit out's own incident" if other == int(mine) else "incident"
            return (f"G4: `{host}` also holds {whose} #{other}, whose case #{c} is another hand on it than "
                    f"incident #{int(theirs)}'s exploit ({why}); no evidence says which intrusion on it this exploit "
                    f"out of it spreads")
    return ""


def _worm_group(tenant: str, worm: int, c: int, host: str, alert: dict | None = None, again: bool = False) -> bool:
    """Case #c on victim
    machine `host`, LINKed to worm incident #worm (`_EDGE_ONLY`), joins or leads the link group of that worm's victim
    cases of its pattern still forming (one dedup bucket from its first victim, so one run a bucket) — §3.8's group: `_group_pattern` with the victim machine read as the target, one exemplar and
    a table of [case, the victim's names, seconds after the exemplar, its own values unlike the exemplar's, the
    incidents on that machine but the worm's]. Nothing
    merges. It stays a run of its own when it is no lone case still waiting for one — folded, an incident's
    container, in a group already, dispatched or concluded — or has evidence of its own (`_worm_evidence`); the band
    its leader runs in is its group's highest (`case_state.queue`). `again`: a member whose leader was folded takes a
    place anew (`_group_held`). True when it joined a group as a member."""
    if not again and cache.get_json(cache.cache_key("case:group_src", int(c))) is not None \
            or int(c) in _KIRA_INFLIGHT or _incident_of(c) != int(c):
        return False
    try:
        a = alert if isinstance(alert, dict) else _member_alert(int(c), strict=True)
    except _Unread:
        return False
    if not isinstance(a, dict) or not a or _worm_evidence(a, host):
        return False
    got = iris_enrich.case_queue([{"case_id": int(c), "iris_epoch": _EPOCHS.get(int(c), "")}])
    e = next((x for x in got.get("order") or [] if int(x.get("case_id") or 0) == int(c)), None) \
        if isinstance(got, dict) and not got.get("error") else None
    if not e or e.get("attempts") or e.get("container") or e.get("group_leader") or e.get("concluded_any"):
        return False
    names = list(dict.fromkeys([host, *(str(v).lower() for v in (a.get("hostname"), a.get("src_ip"),
                                                                  a.get("device_ip")) if incident_keys.real(v))]))
    key = cache.cache_key("worm-group", tenant, int(worm), _group_pattern(a, names, reached=False))
    why = (f"victims of worm incident #{int(worm)}: each case is one victim machine's own detection, linked to the "
           f"worm's incident and not merged (exploit_edge_only, playbook §3.6)")
    lead, rec = _group_slot(key, a, names, why)
    lead = lead if rec and lead == int(rec.get("cid") or 0) and _group_open(lead) else None
    if rec is None or not lead and rec["own"] < rec["cost"]:
        return False
    rec = dict(rec, src="", worm=int(worm))
    if lead and not _group_join(int(c), lead, a, why, rec):
        return False
    _group_seat(int(c), key, lead, rec)
    return bool(lead)


def _worm_evidence(alert: dict, host: str) -> str:
    who = (incident_keys.person(alert) or ("", ""))[1]
    bare, tables = who.lower().rsplit("\\", 1)[-1].split("@", 1)[0], grouping_policy.current().tables
    if bare and bare not in tables.no_one | tables.service_accounts and not bare.endswith("$"):
        return f"it names `{who}`"
    src = _reaches_in(alert, host)
    if src:
        return f"it reaches `{host}` from `{src}`"
    jewel = crown_jewels.assess(alert) if "TA0040" in _alert_tactics(alert) else {}
    return f"impact on crown jewel {jewel.get('asset')}" if jewel.get("known") else ""


def _worm_kin(cid) -> bool:
    """Whether case #cid is in a group of a worm's victims (`_worm_group`), not a shared source's (§3.8)."""
    got = cache.get_json(cache.cache_key("case:group_src", int(cid)))
    return isinstance(got, list) and got[:1] == [""]


def _put_candidate(found: dict, inc: int, cand: tuple) -> None:
    """One candidate per incident: a passing one replaces a failing one, so the order a store returns its entries in
    never lets a refused edge shadow a proving one of the same incident (FM-R2-03)."""
    if inc not in found or (found[inc][3] and not cand[3]):
        found[inc] = cand


def _outbreak_step(tenant: str, cid: int, alert: dict, mine: int, escalated: bool, member: bool = False) -> int:
    """WM-C: one outbreak, one incident, on proof (playbook §3.6). An exploit of one inside machine by
    another is recorded under the victim's machine (`camp:infect`) on every path, the dedup and the absorb too
    (`member`: a detection folded into incident `mine` with no case or triage of its own), with whether it proves an
    infection (O1, `_infection_edge`) and whether TORA escalated it. Only the worm's next hop joins its incident
    (`_EDGE_ONLY`): a proven exploit out of the victim within incident_keys.WINDOW_S after the
    exploit into it, whichever of the two is processed first — and only when the edge is proof, TORA escalated both
    sides (G7: an absorbed or duplicate edge by its escalated container, never a hunt's or a failed triage's), the
    victim is no shared host and its key one machine (H2), no other hand was on it (`_host_rival`, G4), the incident is
    no outside noise, kept apart, a swarm or closed, and it is the only one each side reaches (G4). Every other case on
    the victim, and every failed rule, is a LINK naming why. The incident after: `mine`, or its container."""
    mine = int(mine)
    if not _closed_known():
        return mine
    found: dict = {}
    edge = _infection_edge(alert)
    t = _event_s(alert)
    if edge:
        src, dst, te, unproven = edge
        victim, unstable = _victim_key(alert, dst)
        if victim:
            sig = f"{src}|{enricher.dedup_signature(alert) or '?'}"
            if escalated:
                cache.sadd(cache.cache_key("camp:infsrc", tenant, sig), f"{int(cid)}|{te}", grouping_policy.current().campaign_chain_ttl_s)
            flag = "e" if escalated else "a" if member and _verdict_covers(tenant, sig, mine, te, alert) else "n"
            cache.sadd(cache.cache_key("camp:infect", tenant, victim),
                       f"{mine}|{te}|{'u' if unproven else 'p'}|{flag}|{src}", grouping_policy.current().campaign_chain_ttl_s)
            _STATE["outbreak_edges"] += 1
            shared = _shared_host({"tenant_id": tenant, host_key.FIELD: {"key": victim, "basis": host_key.NAMED}})
            cases, over = _window_read(cache.cache_key("camp:host", tenant, victim), te - OUTBREAK_SLACK_S,
                                       te + incident_keys.WINDOW_S, {int(cid)}, 0, oldest=True,
                                       keep=lambda c: (i := _incident_of(c)) is not None and int(i) != mine)
            crowd = (f"G4: `{victim}` holds {len(cases) + over} cases of other open incidents that followed the "
                     f"exploit within {incident_keys.WINDOW_S} s, more than the {grouping_policy.current().component_max_cases} read; "
                     f"no evidence says which one this case belongs to") if over else ""
            for c, _span in cases:
                inc = _incident_of(c)
                if inc is not None and int(inc) != mine:
                    hop = _hop_out(c, victim, te)
                    _put_candidate(found, int(inc), (c, victim, f"`{victim}` ({dst}) was attacked from {src}, and its "
                                                                f"case #{c} followed within {incident_keys.WINDOW_S} "
                                                                f"s: one outbreak", unproven or (
                        "G7: this case was not escalated by TORA" if not escalated else "") or (
                        f"O1: {shared}" if shared else "") or (
                        f"O1: victim key `{victim}` is no stable machine identity — {unstable}" if unstable else "") or (
                        _EDGE_ONLY.format(host=victim) if hop is None else "") or (
                        "" if _case_escalated(c) else f"G7: case #{c} on `{victim}` was not escalated by TORA") or
                        crowd or _host_rival(tenant, victim, cid, mine, int(inc), hop, te, src), "victim"))
    hk = host_key.of(alert)
    host = str(hk.get("key") or "")
    if host and t is not None:
        shared = _shared_host(alert)
        unstable = (f"`{host}` is an address, not a machine bound to it" if hk.get("basis") == host_key.OWN_ADDRESS
                    or case_literals.canonical_address(host) else _host_collides(tenant, host))
        spreads = bool(edge) and not edge[3] and _victim_key(alert, edge[0])[0] == host
        for x, at, proof, flag, came in _infect_entries(tenant, host):
            if not (at - OUTBREAK_SLACK_S <= t <= at + incident_keys.WINDOW_S):
                continue
            inc = _incident_of(x)
            if inc is not None and int(inc) != mine:
                _put_candidate(found, int(inc), (x, host, f"`{host}` was attacked from incident #{inc}'s machine before "
                                                          f"this case (within {incident_keys.WINDOW_S} s): one "
                                                          f"outbreak", (
                    "" if proof == "p" else f"O1: the exploit of `{host}` recorded from incident #{inc} is no proof "
                                            f"of an infection") or (
                    "" if _edge_proves(x, "p", flag) else
                    f"G7: the exploit of `{host}` recorded from incident #{inc} was not escalated by TORA") or (
                    f"O1: {shared}" if shared else "") or (
                    f"O1: victim key `{host}` is no stable machine identity — {unstable}" if unstable else "") or (
                    "" if spreads else _EDGE_ONLY.format(host=host)) or (
                    "G7: this case was not escalated by TORA" if not escalated else "") or
                    _host_rival(tenant, host, cid, int(inc), mine, t, at, came), "forward"))
    sides: dict = {}
    for inc, (via, victim, basis, why, side) in sorted(found.items()):
        if not why and (_noise_incident(inc) or _incidents_apart(mine, inc) or _swarm_profile(inc) is not None
                        or _swarm_profile(mine) is not None):
            why = f"incident #{inc} is outside noise, kept apart or a swarm"
        found[inc] = (via, victim, basis, why, side)
        if not why:
            sides.setdefault(side, []).append(inc)
    for side, incs in sides.items() if len(sides) else ():
        if len(incs) > 1:
            for inc in incs:
                via, victim, basis, _w, _s = found[inc]
                found[inc] = (via, victim, basis, f"G4: the outbreak through `{victim}` reaches incidents "
                              f"{', '.join(f'#{i}' for i in sorted(incs))}; no evidence says which one this case "
                              f"belongs to", side)
    for inc, (via, victim, basis, why, side) in sorted(found.items()):
        if not why and _incidents_apart(mine, inc):
            why = f"incident #{inc} is kept apart from incident #{mine}"
        if not why:
            got = _merge_incidents(mine, inc, basis, cause="outbreak", decided=decision_stamp.stamp("fold.outbreak"))
            if got is not None:
                mine = got
                _STATE["outbreak_folded"] += 1
                log.info("[bridge] case %s: incident #%s joins the outbreak — container #%s", cid, inc, mine)
                continue
            why = f"incident #{inc} could not be folded"
        _STATE["outbreak_linked"] += 1
        if member and (int(mine), int(inc), victim) in _OUTBREAK_LINKED:
            continue
        actor, _m, _o = _actor_sides(mine, inc, via, alert)
        args = (int(mine), int(inc), "hostname", victim, actor, f"{why} — {basis}: linked, not folded",
                incident_keys.WINDOW_S, _iso(t) if t is not None else "", "", why)
        decided = decision_stamp.stamp("outbreak.link")
        got = _record_link(args, decided)
        if got not in ("recorded", "already"):
            _STATE["link_failed"] += 1
            _queue_link(args, decided)
        else:
            _OUTBREAK_LINKED.add((int(mine), int(inc), victim))
        log.info("[bridge] case %s: incident #%s not folded as one outbreak — %s", cid, inc, why)
        if why == _EDGE_ONLY.format(host=victim):
            if side == "victim":
                _worm_group(tenant, mine, int(via), victim)
            elif mine == int(cid):
                _worm_group(tenant, int(inc), int(cid), victim, None if member else alert)
    return mine


def _host_judge(tenant: str, cid: int, alert: dict, mine: int, escalated: bool, host: str, t0: float,
                t1: float, skip: set = frozenset(), scan: int | None = None, group: int = 0) -> tuple:
    """What machine `host` holds besides incident `mine` (case `cid`'s, `alert` its detection there) within
    incident_keys.WINDOW_S of event times [t0, t1], of its cases in that window the `scan` newest and every one of an
    incident with impact or a confirmed verdict (`_window_read`): (the other open incidents, nearest in event time
    first, each `(incident, (via case, span))`; the closed incidents `{incident: (via case, span)}`; why this side may
    not merge, `(code, why)` or None; the host key's H2 reading; how many of its cases in the window were not read).
    `skip`: cases not to read (this incident's own); `group`: the link group `mine` is a member of, whose own cases it
    is not linked to (`_group_peer`)."""
    scan = grouping_policy.current().component_max_cases if scan is None else scan
    cands: dict = {}
    closed: dict = {}
    others, unread = _window_read(cache.cache_key("camp:host", tenant, host), t0, t1, {int(cid), *skip},
                                  must=lambda c: _full_why(_incident_of(c)), bound=max(scan, 0))
    for c, span in others:
        inc = _incident_of(c)
        if inc is None:
            gone = _closed_incident(c)
            if gone is not None and not _noise_incident(gone):
                closed.setdefault(gone, (c, span))
            continue
        lead = _group_member(inc)
        inc = (_incident_of(lead) or inc) if lead else inc
        if int(inc) != int(mine) and not _group_peer(inc, c, group):
            cands.setdefault(int(inc), (c, span))
    some = bool(cands or closed)
    unstable = _host_unstable(tenant, alert, host) if some else ""
    h2 = (f"H2: host key `{host}` is no stable machine identity — {unstable}" if unstable else
          f"H2: host key `{host}` is one machine, "
          f"`{next(iter(cache.smembers(cache.cache_key('camp:hostfq', tenant, host))), host)}`")
    noise, shared = (_outside_noise(alert), _shared_host(alert)) if some else ("", "")
    ours = (("untriaged", "G7: TORA gave this case no positive ESCALATE") if not escalated else
            ("outside_noise", f"case #{int(cid)} is outside noise — {noise}") if noise else
            ("host_shared", shared) if shared else
            ("unstable_host_key", unstable) if unstable else None)
    ranked = sorted(cands.items(), key=lambda kv: (max(kv[1][1][0] - t1, t0 - kv[1][1][1], 0.0), kv[0]))
    return ranked, closed, ours, h2, unread


def _host_held(inc: int, ours: tuple | None) -> str:
    """Why incident `inc` on the machine is linked and not merged (playbook §3.7): this side's rule, else theirs."""
    code, why = ours or (("outside_noise", f"incident #{inc} is outside noise — {_noise_incident(inc)}")
                         if _noise_incident(inc) else
                         ("same_host_unproven", "no causal edge or actor in both cases' logs verified yet — "
                                                "an investigation decides (playbook §4.2)"))
    return f"{code}: {why}"


def _host_step(tenant: str, cid: int, alert: dict, entities: list, track, joined: int | None,
               escalated: bool, group: int = 0) -> int:
    """K0′ at intake, one machine (playbook §3.7): the host NEVER merges here. Each open incident with
    a case on this case's host (`host_key`) within incident_keys.WINDOW_S of its event time is LINKed to this case's
    incident, the link naming why it was not merged — `untriaged` (no positive TORA ESCALATE, G7), `outside_noise`
    (either side), `host_shared`, `unstable_host_key` (H2), else `same_host_unproven` — with the host key's H2
    reading, the actors on both sides (same, different or absent) and the span. A same-host merge waits for evidence an
    investigation verified (§4.2, K3 `_apply_merge`). A closed incident on the host is linked and its reopen proposed.
    The `campaign_link_max` incidents nearest in event time are linked; all of them when this case or its incident has
    impact or a confirmed verdict, and any that has one (`_full_why`): `link_all_batch` links
    here, the rest by the sweep (`_link_all`). The case's incident: `joined`, or the case itself. `group`: the link group
    a member joins, whose own cases it is not linked to (`_group_peer`)."""
    t = _event_s(alert)
    mine = int(joined or cid)
    host = str(host_key.of(alert).get("key") or "")
    held: dict = {}
    own = _impact(alert)
    made = 0
    if host and t is not None and _closed_known():
        ranked, closed, ours, h2, unread = _host_judge(tenant, cid, alert, mine, escalated, host, t, t, group=group)
        cap, batch = grouping_policy.current().campaign_link_max, grouping_policy.current().link_all_batch
        full = (own or _full_why(mine)) if len(ranked) > cap else ""
        behind = set()
        for n, (inc, (c, span)) in enumerate(ranked):
            held[inc] = _host_held(inc, ours)
            past = n >= cap
            theirs = _full_why(inc) if past and not full else ""
            if past and not (full or theirs):
                continue
            if past and made >= max(batch, cap):
                behind.add(mine if full else inc)
                continue
            code = held[inc].split(":", 1)[0]
            _STATE["host_linked"][code] = _STATE["host_linked"].get(code, 0) + 1
            _host_link(mine, inc, c, host, t, span, alert, held[inc],
                       h2 + (f"; linked past the {cap} nearest: incident #{mine if full else inc} has "
                             f"{full or theirs}" if past else ""),
                       decided=decision_stamp.stamp("host.impact_link") if past
                       else decision_stamp.stamp("host.same_host_link"))
            _LINKED_PAIRS.add((mine, inc, host))
            made += 1
            if past:
                _STATE["link_all_linked"] += 1
        if len(ranked) > made:
            _STATE["link_over_cap"] += len(ranked) - made
            log.info("[bridge] case %s: %d incident(s) on host %s within the window — linked to %d (the %d nearest in "
                     "event time%s), not to %s (each is in the host view)", cid, len(ranked), host, made, cap,
                     ", and those with impact or a confirmed verdict" if made > cap else "",
                     ", ".join(f"#{i}" for i, _ in ranked if (mine, i, host) not in _LINKED_PAIRS))
        if unread and (full or _full_why(mine)):
            behind.add(mine)
        for inc in behind:
            _link_all_later(tenant, inc)
        for gone, (c, span) in closed.items() if ours is None or ours[0] == "unstable_host_key" else ():
            if _reopen_proposal(mine, gone, c, host, t, span, alert):
                _STATE["reopen_proposed"] += 1
    if own and not _full_why(mine):
        try:
            _make_full(tenant, mine, f"case #{int(cid)} `{priority._rule(alert) or '?'}`: {own}", group=group,
                       budget=grouping_policy.current().link_all_batch - made)
        except Exception as e:                                   # noqa: BLE001 — a link never blocks a case
            log.warning("[bridge] case %s: incident #%s has impact — its links to every incident on its machines "
                        "were not made (%r)", cid, mine, e)
    try:
        _link_same_host(tenant, mine, entities, track, t, held, group)
    except Exception as e:                                       # noqa: BLE001 — a link never blocks a case
        log.warning("[bridge] case %s: its same-host links were not made (%r)", cid, e)
    return mine


_LINKED_PAIRS: set = set()
_LINK_ALL_LOCK = threading.Lock()
_CONFIRM_SEEN: set = set()


def _impact(alert: dict) -> str:
    """Why a detection gives its incident impact: the impact stage, or an action its target
    accepted; "" otherwise — a refused attempt, a detection with no outcome."""
    if not isinstance(alert, dict) or priority.all_refused(alert):
        return ""
    if "TA0040" in _alert_tactics(alert):
        return "the impact stage (TA0040)"
    accepted = priority.outcome(alert)[1]
    return f"{accepted} action(s) its target accepted" if accepted else ""


def _full_why(inc) -> str:
    """Why incident `inc` links to every incident on its machines (impact, or a confirmed verdict); "" when it links to
    the `campaign_link_max` nearest."""
    got = cache.get_json(cache.cache_key("camp:full", int(inc))) if inc else None
    return got if isinstance(got, str) else ""


def _link_all_queue(tenant: str = "", inc: int = 0, done: bool = False) -> list:
    """The incidents waiting for the sweep's `_link_all`, `tenant|incident` oldest first: `inc` added to them, or
    (`done`) taken off — idempotent."""
    key = cache.cache_key("camp:linkall")
    with _LINK_ALL_LOCK:
        held = [x for x in cache.get_json(key) or [] if isinstance(x, str)]
        if inc:
            item = f"{tenant}|{int(inc)}"
            held = [x for x in held if x != item] + ([] if done else [item])
            cache.set_json(key, held, grouping_policy.current().campaign_chain_ttl_s)
    _STATE["link_all_pending"] = len(held)
    return held


def _link_all_later(tenant: str, inc: int) -> None:
    if int(inc) not in {int(x.rpartition("|")[2]) for x in _link_all_queue() if x.rpartition("|")[2].isdigit()}:
        _link_all_queue(tenant, int(inc))


def _make_full(tenant: str, inc: int, why: str, budget: int | None = None, group: int = 0) -> None:
    """Incident `inc` has impact or a confirmed verdict: marked so (`_full_why`, once), and linked
    to every open incident on each machine its detections are on within incident_keys.WINDOW_S: `budget` links now
    (the policy's `link_all_batch` when None), the rest by the sweep. Idempotent: a link already made is asked for no
    more. `group`: the link group a case joining now is a member of (`_link_all`)."""
    if not inc or _full_why(inc):
        return
    budget = grouping_policy.current().link_all_batch if budget is None else budget
    cache.set_json(cache.cache_key("camp:full", int(inc)), str(why), grouping_policy.current().campaign_chain_ttl_s)
    _STATE["link_all_incidents"] += 1
    log.info("[bridge] incident #%s: %s — it is linked to every incident on its machines in the window", inc, why)
    if budget <= 0 or not _link_all(tenant, int(inc), budget, grouping_policy.current().component_max_cases, group):
        _link_all_later(tenant, int(inc))


def _impact_joined(tenant: str, inc: int, member: dict, duplicate: bool = False) -> None:
    """A detection or a case folded into incident `inc`: its impact, or the confirmed incident it was, makes `inc` link
    to every incident on its machines (`_make_full`); a machine it brings to an incident that already does is linked
    by the sweep — a `duplicate` brings none, its case's machine is linked."""
    if not isinstance(member, dict) or not inc:
        return
    lead = _group_member(inc)
    own = "" if not _group_seated(inc) else \
        _worm_evidence(member, str(host_key.of(member).get("key") or "")) if _worm_kin(inc) else _group_evidence(member)
    said = f"{'a duplicate' if duplicate else 'a detection'} `{priority._rule(member) or '?'}` joined it: {own}"
    if own and lead:
        _group_leave(int(inc), lead, said, iris_enrich.GROUP_EVIDENCE)
    elif own:
        _group_own(int(inc), said)
    cid = int(member.get("cid") or 0)
    if _full_why(inc):
        if not duplicate and str(host_key.of(member).get("key") or ""):
            _link_all_later(tenant, int(inc))
        return
    why = _impact(member) or (_full_why(cid) if cid else "")
    if why:
        _make_full(tenant, int(inc), f"{f'case #{cid}' if cid else 'a detection'} "
                                     f"`{priority._rule(member) or '?'}` joined it: {why}")


def _link_all(tenant: str, inc: int, budget: int, scan: int, group: int = 0) -> bool:
    """Link incident `inc` to every open incident on each machine its detections are on (its container's alert and
    every member), within incident_keys.WINDOW_S of their event times there, read from the `scan` newest cases of each
    machine in that window (`_host_judge`), at most `budget` links asked for; True when none is left, False when the
    budget ran out, a machine holds more such cases than were read, or the record could not be read (the sweep asks
    again). A link group's member is not
    linked to its group's own cases (`_group_peer`): `group`, else the group it is recorded in."""
    try:
        a = _member_alert(int(inc), strict=True)
    except _Unread as e:
        log.info("[bridge] incident #%s: its record could not be read (%s) — its links wait for the next sweep", inc, e)
        return False
    if not a or _incident_of(int(inc)) != int(inc):
        return True
    why = _full_why(inc) or "impact or a confirmed verdict"
    members = [m for m in a.get("campaign_member_alerts") or [] if isinstance(m, dict)]
    own = {int(inc)} | {int(m["cid"]) for m in members if str(m.get("cid") or "").isdigit()}
    hosts: dict = {}
    for m in [a, *members]:
        host, t = str(host_key.of(m).get("key") or ""), _event_s(m)
        if host and t is not None:
            t0, t1, rep = hosts.get(host, (t, t, m))
            hosts[host] = (min(t0, t), max(t1, t), rep)
    made, left = 0, False
    for host, (t0, t1, rep) in sorted(hosts.items()):
        c = int(rep.get("cid") or inc)
        ranked, _closed, ours, h2, unread = _host_judge(tenant, c, rep, int(inc), _case_escalated(c), host, t0, t1,
                                                        own, scan, group or _group_member(inc))
        if unread:
            left = True
            if scan >= grouping_policy.current().link_all_scan:
                _STATE["link_over_cap"] += unread
                log.info("[bridge] incident #%s: host %s holds %d case(s) within the window past the %d newest read "
                         "for its links (link_all_scan) — each is in the host view", inc, host, unread, scan)
        for other, (via, span) in ranked:
            if (int(inc), int(other), host) in _LINKED_PAIRS:
                continue
            if made >= budget:
                return False
            t = t1 if span[0] > t1 else t0 if span[1] < t0 else max(t0, span[0])
            got = _host_link(int(inc), int(other), via, host, t, span, rep, _host_held(other, ours),
                             f"{h2}; linked past the {grouping_policy.current().campaign_link_max} nearest: incident "
                             f"#{inc} has {why}", decided=decision_stamp.stamp("host.sweep_link"))
            _LINKED_PAIRS.add((int(inc), int(other), host))
            made += 1
            _STATE["link_all_linked"] += got == "recorded"
    return not left or scan >= grouping_policy.current().link_all_scan


_LINK_ALL_PER_SWEEP = 10


def _link_all_sweep() -> None:
    """The sweep's turn: the _LINK_ALL_PER_SWEEP oldest queued incidents each linked to every
    incident on its machines, `link_all_batch` links each; one with none left leaves the queue, one with more
    goes to its back."""
    key = cache.cache_key("camp:linkall")
    for item in _link_all_queue()[:_LINK_ALL_PER_SWEEP]:
        tenant, _, inc = item.rpartition("|")
        try:
            done = not inc.isdigit() or _link_all(tenant, int(inc), grouping_policy.current().link_all_batch,
                                                  grouping_policy.current().link_all_scan)
        except Exception as e:                                   # noqa: BLE001 — asked again next sweep
            done = False
            log.warning("[bridge] incident #%s: its links to every incident on its machines were not made (%r)", inc, e)
        with _LINK_ALL_LOCK:
            held = [x for x in cache.get_json(key) or [] if x != item]
            cache.set_json(key, held if done else held + [item], grouping_policy.current().campaign_chain_ttl_s)
    _link_all_queue()


def _confirmed(cid: int, q: dict | None) -> None:
    """Kira's conclusion on open case #cid confirmed it (`ai_final_verdict` TP): its incident links to
    every incident on its machines (`_make_full`). The verdict is read once per dispatch. A link group's run concludes
    on its pattern, not on its leader's machine: no evidence of the leader's own (`_group_own`), so the same fan-out a
    window later is one group again, its leader linked to this one (`_group_siblings`)."""
    q = q if isinstance(q, dict) else {}
    seen = (int(cid), str(q.get("dispatch_id") or ""))
    if not q.get("concluded_any") or seen in _CONFIRM_SEEN:
        return
    inc = _incident_of(int(cid)) or int(cid)
    if _full_why(inc):
        _CONFIRM_SEEN.add(seen)
        return
    try:
        rec = _case_record(int(cid)) or {}
    except _Unread:
        return
    _CONFIRM_SEEN.add(seen)
    v = rec.get("verdict") if isinstance(rec.get("verdict"), dict) else {}
    if str(v.get("ai_final_verdict") or "").upper() == "TP":
        why = (f"case #{int(cid)} was confirmed: verdict TP by {v.get('ai_final_by') or 'Kira'} (run "
               f"`{v.get('run_id') or '?'}`)")
        _make_full(str(rec.get("tenant_id") or q.get("tenant_id") or ""), int(inc), why)


def _host_fqdn(alert: dict, host: str) -> str:
    """The full DNS name the alert gives its machine `host`, lower-cased; "" for a first label, an address or another key."""
    a = alert if isinstance(alert, dict) else {}
    bound = a.get("address_binding") if isinstance(a.get("address_binding"), dict) else {}
    raw = a.get("_raw") if isinstance(a.get("_raw"), dict) else {}
    for name in (host_key.named(a), a.get("fqdn"), raw.get("fqdn"),
                 bound.get("hostname") if bound.get("state") == "bound" else ""):
        v = str(name or "").strip().lower().rstrip(".")
        if "." in v and not case_literals.canonical_address(v) and host_key.key_of(v) == host:
            return v
    return ""


def _host_unstable(tenant: str, alert: dict, host: str) -> str:
    """Why `host`, this alert's machine key, is no stable identity for one machine (playbook §4.2 H2, FM-13), "" when it
    is: an address, kept when no machine is bound to it; a first DNS label no full name was seen under, which two
    machines in two domains share; or two full names seen under the one key."""
    if host_key.of(alert).get("basis") == host_key.OWN_ADDRESS or case_literals.canonical_address(host):
        return f"`{host}` is an address, not a machine bound to it"
    names = sorted(str(n) for n in cache.smembers(cache.cache_key("camp:hostfq", tenant, host)))
    if not names:
        return f"only the first label `{host}` was seen, which machines in two domains share"
    if len(names) > 1:
        return f"{len(names)} full names were seen under `{host}`: " + ", ".join(f"`{n}`" for n in names)
    return ""


def _actor_sides(mine: int, inc: int, via: int, alert: dict) -> tuple:
    """(`same`, `different` or `absent`, this case's actors, theirs): who acted on each side of a link."""
    actors = _actors(_case_ents(mine)) + _actors(incident_keys.entities(alert))
    theirs = _actors(_case_ents(via)) + (_actors(_case_ents(inc)) if inc != via else [])
    low = {(k, str(v).lower()) for k, v in theirs}
    return ("absent" if not actors or not theirs else "same" if low & {(k, str(v).lower()) for k, v in actors}
            else "different"), actors, theirs


def _host_link(mine: int, inc: int, via: int, host: str, t: float, span: tuple, alert: dict, held: str,
               h2: str = "", *, decided: dict) -> str:
    """Link this case's incident to an incident on its host (§3.7), `held` the rule that kept it from a merge first:
    recorded on both, said on both Summaries; a refusal is queued and asked again. The store's answer."""
    actor, actors, theirs = _actor_sides(mine, inc, via, alert)
    where = f"case #{via}" + (f" (in incident #{inc})" if inc != via else "")
    args = (int(mine), int(inc), "hostname", host, actor,
            f"{held} — same host `{host}`, {max(span[0] - t, t - span[1], 0.0):.0f} s apart in event time (window "
            f"{incident_keys.WINDOW_S} s); actor {actor}: this case {_said(actors)}; {where}: {_said(theirs)}"
            + (f"; {h2}" if h2 else "") + " — linked, not merged", incident_keys.WINDOW_S, _iso(t),
            _iso(min(max(t, span[0]), span[1])), held)
    got = _record_link(args, decided)
    if got not in ("recorded", "already"):
        _STATE["link_failed"] += 1
        _queue_link(args, decided)
    return got


def _reopen_proposal(mine: int, gone: int, via: int, host: str, t: float, span: tuple, alert: dict) -> bool:
    """A case on a closed incident's host within the window (K0′): a closed case takes no fold, so this one holds the
    incident from here — linked to the closed one, with a reopen proposal recorded for the analyst to decide."""
    actor, _m, _o = _actor_sides(mine, gone, via, alert)
    why = (f"same host `{host}`, {max(span[0] - t, t - span[1], 0.0):.0f} s apart in event time, and case #{gone} "
           f"was closed by an analyst: a closed case takes no fold, so #{mine} holds this incident from here")
    args = (int(mine), int(gone), "hostname", host, actor, why, incident_keys.WINDOW_S, _iso(t),
            _iso(min(max(t, span[0]), span[1])), "a closed incident takes no fold — reopen it to merge")
    decided = decision_stamp.stamp("reopen.proposal_link")
    got = _record_link(args, decided)
    if got not in ("recorded", "already"):
        _queue_link(args, decided)
    if got == "already":
        return False
    _transition(int(mine), "reopen_proposed", str(int(gone)), json.dumps({"case": int(gone), "why": why}))
    iris_enrich.summary_append(int(mine), [{"kind": "reopen_proposed", "case": int(gone), "why": why}])
    log.info("[bridge] case %s: case %s on host %s is closed — linked, reopen proposed, no fold", mine, gone, host)
    return True


def _actor_keys(tenant: str, alert: dict) -> list:
    return [cache.cache_key("chain:actor", tenant, k, v) for k, v in incident_keys.entities(alert)
            if k in incident_keys.ACTOR_KINDS]


def _actor_chain(tenant: str, alert: dict) -> dict:
    out: dict = {}
    for key in _actor_keys(tenant, alert):
        for t, dets in (cache.get_json(key) or {}).items():
            out[t] = sorted(set(out.get(t) or ()) | set(dets or ()))
    return out


def _record_actor_stages(tenant: str, alert: dict) -> None:
    """Add this detection's stages to its actor values' chains — none when every action it rests on was
    refused (`priority.stages`), so a swarm of turned-away attempts builds no chain for anyone it shares a
    value with."""
    own = priority.stages(alert)
    if not own:
        return
    for key in _actor_keys(tenant, alert):
        got = cache.get_json(key) or {}
        for t, dets in own.items():
            got[t] = sorted(set(got.get(t) or ()) | set(dets))
        cache.set_json(key, got, grouping_policy.current().campaign_chain_ttl_s)


_ABSORB_HELD = threading.local()


def _campaign_absorb(tenant: str, alert: dict, held: list | None = None) -> bool:
    """Dedup BEFORE a case opens: if this alert's entity ALREADY has an open [CAMPAIGN] (marker
    present), fold it in WITHOUT opening a full IRIS case and return True. The umbrella already
    represents the incident, so a rule that bursts doesn't create→merge→close hundreds of
    near-duplicate cases (that churn is what flooded IRIS). The first cases that FORM a campaign
    still go through `_open_case` + `_maybe_campaign` (they need real case ids to reach threshold).
    Counted (not noted) to keep churn ~zero; visible as `campaign_absorbed` on /health. Graceful
    no-op without Redis (no marker → False → the normal create path runs).

    Every matching marker is resolved first (playbook §3.2): absorbed only when all lead to ONE incident (G4), within
    the window of its core members (G3) and none of its values is on an incident kept apart from it (G5). `held` gets
    (incident, kind, value, why) of each it was not absorbed into, for the case it opens to link; by default this
    thread's `_ABSORB_HELD`, which `_handle` reads."""
    if held is None:
        held = _ABSORB_HELD.rows = []
    ents = incident_keys.entities(alert)
    _note_people(tenant, alert, ents)
    piv = [(k, v, i) for k, v, i in _actor_reading(alert, ents)[0] if not _shared_value(tenant, k, v, 1)]
    swarm = _swarm_key(alert) if _was_refused(alert) else ""
    targets: dict = {}
    for kind, value, ident in piv + ([("swarm", swarm, "")] if swarm else []):
        marker = cache.cache_key("camp:case", tenant, kind, incident_keys.marker_name(value, ident))
        camp_cid = cache.get_json(marker)
        weak = _marker_weak(camp_cid, kind, value, ident) if camp_cid and kind != "swarm" and _absorbable(camp_cid) else ""
        if weak:
            log.info("[bridge] %s is not absorbed on the incident marker %s=%s — %s; it opens its own case",
                     alert.get("rule_id") or alert.get("alert_type"), kind, value, weak)
            continue
        if camp_cid and _absorbable(camp_cid):
            camp_cid = _absorb_target(camp_cid)
            escape = _escape(int(camp_cid), alert) if camp_cid else ""
            if escape:
                _STATE["swarm_escaped"] += 1
                log.warning("[bridge] %s escapes swarm #%s (%s=%s): %s — opening its own case",
                            alert.get("rule_id") or alert.get("alert_type"), camp_cid, kind, value, escape)
                continue
            if camp_cid:
                targets.setdefault(int(camp_cid), (kind, value))
        elif camp_cid:
            if _closed_known():
                _drop_stale_marker(marker, camp_cid, f"campaign marker {kind}={value}")
            else:
                _unmeasured_pointer(f"campaign marker {kind}={value}", camp_cid)
    out: dict = {}
    reach, cut = _actor_incidents(tenant, piv, _event_s(alert)) if targets else ({}, 0)
    cands = {**{i: v[0] for i, v in reach.items()}, **{i: i for i in targets}}
    camp_cid = _choose_incident(None, _event_s(alert), cands, out,
                                "its incident markers and the incidents its actor values reach") \
        if targets and not cut else None
    camp_cid = camp_cid if camp_cid in targets else None
    if cut:
        out.update({int(i): (int(v), f"G4: its actor values reach more than {grouping_policy.current().component_max_cases} incidents "
                                     f"in the window ({cut} case(s) past them not read); no evidence says which one "
                                     f"this detection belongs to") for i, v in cands.items()})
    why = _apart_hold(tenant, camp_cid, alert) if camp_cid else ""
    if why:
        out[int(camp_cid)], camp_cid = (int(camp_cid), why), None
    for inc, (_via, why) in sorted(out.items()):
        kind, value = targets[inc] if inc in targets else reach[inc][1:]
        log.info("[bridge] %s is not absorbed into incident %s (%s=%s) — %s; it opens its own case, linked",
                 alert.get("rule_id") or alert.get("alert_type"), inc, kind, value, why)
        held.append((inc, kind, value, why))
    if camp_cid:
        kind, value = targets[int(camp_cid)]
        new, full = _absorb_index_plan(int(camp_cid), ents)
        took = decision_stamp.stamp("absorb.swarm") if kind == "swarm" else seen_actions.absorbed(camp_cid, alert)
        if not _record_member_on_umbrella(camp_cid, {"cid": None, **alert},
                                          f"absorbed on **{kind}** `{value}` — no case opened"
                                          + _inferred(alert, kind)
                                          + (" · indexed under this campaign: "
                                             + ", ".join(f"{k} `{v}`" for k, v in new) if new else "")
                                          + (f" · {len(full)} of its entities not indexed (this campaign's index "
                                             f"holds {grouping_policy.current().absorb_index_max}); each is in this "
                                             f"member row"
                                             if full else ""), "absorbed", decided=took):
            log.warning("[bridge] could not record %s on campaign %s (%s=%s) — opening a case "
                        "instead. Absorbing without the member row would drop the detection",
                        alert.get("rule_id") or alert.get("alert_type"), camp_cid, kind, value)
            _STATE["campaign_absorb_declined"] = _STATE.get("campaign_absorb_declined", 0) + 1
            return False
        seen_actions.told(camp_cid, alert)
        _STATE["campaign_absorbed"] = _STATE.get("campaign_absorbed", 0) + 1
        log.info("[bridge] absorbed %s into campaign %s (%s=%s) — no new case",
                 alert.get("rule_id") or alert.get("alert_type"), camp_cid, kind, value)
        _absorbed_into_graph(tenant, int(camp_cid), alert, new, full, core=kind != "swarm")
        _outbreak_step(tenant, int(camp_cid), alert, int(camp_cid), False, member=True)
        _ABSORB_HELD.into, _ABSORB_HELD.decided = int(camp_cid), took
        return True
    return False


def _actor_incidents(tenant: str, piv: list, t: float | None) -> tuple:
    """({incident: (case, kind, value)} of the open incidents a case carrying one of `piv` as the same identity is a
    core member of (G1, G6), that case within incident_keys.WINDOW_S of event time `t` (G3); how many such cases of
    incidents past the policy's component_max_cases read were not — not 0, a rival may be among them)."""
    out: dict = {}
    over = 0
    if t is None:
        return out, over
    for kind, value, ident in piv:
        incs: dict = {}

        def first(c, kind=kind, ident=ident):
            if (kind, ident) not in {(k, i) for k, _v, i in _case_pivots(c)}:
                return False
            up = _umbrella_of(c)
            inc = (None if _weak_fold(c) else _absorb_target(up)) if up else \
                _absorb_target(c) if _holds_cases(c) else None
            if inc is None or int(inc) in out or int(inc) in incs.values():
                return False
            incs[c] = int(inc)
            return True
        cases, cut = _window_read(cache.cache_key("camp:entL", tenant, kind, value), t, keep=first)
        over += cut
        for c, _span in cases:
            out.setdefault(incs[c], (int(c), kind, value))
    return out, over


_CASE_ENTS_LOCK = threading.Lock()


def _case_ents(cid) -> list:
    """A case's entities as the graph index holds them (`case:ents`); an umbrella's, those it absorbed."""
    return [(k, v) for k, v in (cache.get_json(cache.cache_key("case:ents", int(cid))) or [])]


def _event_s(alert) -> float | None:
    """An alert's event time in epoch seconds; None when it has none or only a hunt's discovery time."""
    return entity_scope.event_seconds(alert)


def _note_time(cid: int, t: float | None) -> None:
    """Widen the span of event time a case's index covers (`case:at`), what the weak link's window reads."""
    if t is None:
        return
    key = cache.cache_key("case:at", int(cid))
    with _CASE_ENTS_LOCK:
        got = cache.get_json(key)
        lo, hi = (float(got[0]), float(got[1])) if isinstance(got, list) and len(got) == 2 else (t, t)
        if got is None or t < lo or t > hi:
            cache.set_json(key, [min(lo, t), max(hi, t)], grouping_policy.current().campaign_chain_ttl_s)


def _absorb_index_plan(camp_cid: int, ents: list) -> tuple:
    """(to index, left out) of an absorbed detection's entities on its umbrella: the values its index does not hold
    yet, at most `absorb_index_max` in all."""
    have = _case_ents(camp_cid)
    seen = {(k, str(v).strip().lower()) for k, v in have}
    new, full = [], []
    for k, v in ents:
        if (k, str(v).strip().lower()) in seen:
            continue
        seen.add((k, str(v).strip().lower()))
        (new if len(have) + len(new) < grouping_policy.current().absorb_index_max else full).append((k, v))
    return new, full


def _index_on_umbrella(tenant: str, camp_cid: int, ents: list, t: float | None = None) -> None:
    """Index entities under an umbrella as a case's own are (`_maybe_campaign`): the long-lived graph index, its
    entity list and the span of event time it covers. Idempotent; with none, the umbrella's empty index is recorded
    only when it holds nothing."""
    with _CASE_ENTS_LOCK:
        have = _case_ents(camp_cid)
        seen = {(k, str(v).strip().lower()) for k, v in have}
        add = [(k, v) for k, v in ents if (k, str(v).strip().lower()) not in seen]
        if add or not have:
            cache.set_json(cache.cache_key("case:ents", int(camp_cid)), [[k, v] for k, v in have + add],
                           grouping_policy.current().campaign_chain_ttl_s)
    for k, v in add:
        cache.sadd(cache.cache_key("camp:entL", tenant, k, v), str(camp_cid), grouping_policy.current().campaign_chain_ttl_s)
    _note_time(camp_cid, t)


def _absorbed_into_graph(tenant: str, camp_cid: int, alert: dict, new: list, full: list, core: bool = True) -> None:
    """An absorbed detection's entities indexed under its umbrella, and the umbrella linked to the other incidents on
    a host or destination it reached only through this detection. Best-effort: the detection is recorded already.
    `core`: absorbed on an actor's marker, so its time widens the umbrella's span (G3); a swarm member's does not."""
    try:
        _index_on_umbrella(tenant, camp_cid, new, _event_s(alert) if core else None)
        _add_pivots(camp_cid, _actor_reading(alert)[0])
        _STATE["absorbed_indexed"] += len(new)
        _STATE["absorbed_index_full"] += len(full)
        if full:
            log.warning("[bridge] campaign %s: %d entit(y/ies) of absorbed %s NOT indexed — its index holds "
                        "absorb_index_max=%d; each is in the detection's member row", camp_cid, len(full),
                        alert.get("rule_id") or alert.get("alert_type"), grouping_policy.current().absorb_index_max)
        path = [(k, v) for k, v in new if k in CAMPAIGN_LINK_KINDS]
        if path:
            _comp, track = _component_ctx(tenant, camp_cid, _case_ents(camp_cid))
            _link_same_host(tenant, camp_cid, path, track, _event_s(alert))
    except Exception as e:                                       # noqa: BLE001 — the member row is recorded
        log.warning("[bridge] campaign %s: absorbed %s recorded, its entities not indexed (%r)", camp_cid,
                    alert.get("rule_id") or alert.get("alert_type"), e)


def _actors(ents) -> list:
    """The ACTOR entities among `ents`, as written."""
    return [(k, v) for k, v in ents or () if k in incident_keys.ACTOR_KINDS and str(v).strip()]


def _said(ents: list) -> str:
    return ", ".join(f"{k} `{v}`" for k, v in sorted(set(ents))) or "no actor (no account, address or session)"


def _iso(t: float) -> str:
    return entity_scope.parse_ts(t).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _incident_of(cid) -> int | None:
    """The open incident a case is part of: the umbrella its work moved to, else the case itself — None when that
    one is closed."""
    return _absorb_target(_umbrella_of(cid) or cid)


_CORE_CAUSES = ("same_actor", "causal_edge", "analyst_tag", "entity_graph")
_PERSON_COUNTED = ("src_ip", "session_id")


def _source_weak(alert: dict, ip: str, shared_only: bool = False) -> tuple:
    """(why a source address is no actor to merge on, "" when it is one; its identity). G1: an address on the internet
    no declaration makes a NAT, LB, proxy or VPN (`entities` leaves those out); an inside address only when one machine
    held it at the event time (`_address_binding`) and that machine is no shared host (`_shared_host`). The identity
    then names the machine, so the address a DHCP or VPN pool gives another machine later is another actor. An
    ordinary workstation's own address stays one: a lateral movement from it is the chain (F6). `shared_only`: only
    the positive evidence of sharing — the declared VPN pool, a shared host's address, an address the address view
    says two machines held (`enrich.held_by`'s `shared`) — never "no one machine's"."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ("" if shared_only else f"G1: source `{ip}` is not an address"), ""
    tenant = str(alert.get("tenant_id") or "")
    pool = next((n for n in known_env.identity_declarations(tenant).get("vpn_pools") or () if addr in n), None)
    if pool is not None:
        return f"G1: source `{ip}` is in the declared VPN pool {pool}, a session's address", ""
    if not any(addr in n for n in _INSIDE if n.version == addr.version):
        return "", ip.lower()
    got = alert.get("address_binding")
    if not (isinstance(got, dict) and got.get("field") == "src_ip" and str(got.get("ip") or "") == ip):
        got = _address_binding(alert, ip)
    if not (isinstance(got, dict) and got.get("state") == "bound" and got.get("hostname")):
        if shared_only:
            return (f"G1: inside address `{ip}` is shared: {got.get('why')}"
                    if isinstance(got, dict) and got.get("state") == "shared" else ""), ""
        return (f"G1: inside address `{ip}` was no one machine's at the event time "
                f"({(got or {}).get('why') or 'an address the estate shares'})", "")
    host = str(got["hostname"]).strip().lower()
    shared = _shared_host({"hostname": host, "tenant_id": tenant})
    if shared:
        return f"G1: inside address `{ip}` is `{host}`'s, a shared host: {shared}", ""
    return "", f"{ip.lower()}@{host}"


def _bare_host_weak(alert: dict, key: str) -> str:
    """Why machine `key` holds the alert's bare-name account to no one actor (G1): shared, or two machines' (H2)."""
    return _shared_host(alert) or _two_machines(str(alert.get("tenant_id") or ""), key, _full_names(alert).get(key), ())


def _actor_reading(alert: dict, ents: list | None = None) -> tuple:
    """([kind, value, identity] of each actor value an alert may be merged on (G1), [(kind, value, why)] of each it may
    not). A session is one; an account by `incident_keys.account_actor` (a bare name only as the pair with its one
    host), never one a credential attack only tried (`_account_tried`); a source address by `_source_weak`."""
    piv, weak = [], []
    for k, v in incident_keys.entities(alert) if ents is None else ents:
        if k not in incident_keys.ACTOR_KINDS:
            continue
        if k in incident_keys.PERSON_KINDS:
            tried = _account_tried(alert)
            why, ident = ((f"G1: account `{v}` is the one tried, not who acted ({tried})", "") if tried
                          else incident_keys.account_actor(alert, _bare_host_weak))
        elif k == "src_ip":
            why, ident = _source_weak(alert, str(v).strip())
        else:
            why, ident = "", str(v).strip().lower()
        if why:
            weak.append((k, v, why))
        else:
            piv.append([k, v, ident])
    return piv, weak


def _case_pivots(cid) -> list:
    """(kind, value, identity) a case may be merged on, as its index holds them (`case:piv`); for a case indexed before
    that, read from its recorded alert and kept."""
    key = cache.cache_key("case:piv", int(cid))
    got = cache.get_json(key)
    if not isinstance(got, list):
        a = _member_alert(int(cid))
        if not isinstance(a, dict):
            return []
        got = _actor_reading(a)[0]
        cache.set_json(key, got, grouping_policy.current().campaign_chain_ttl_s)
    return [tuple(x) for x in got if isinstance(x, (list, tuple)) and len(x) == 3]


def _add_pivots(cid: int, piv: list) -> None:
    """An absorbed detection's pivots added to its umbrella's (`case:piv`), as its entities are to `case:ents`."""
    have = [list(x) for x in _case_pivots(cid)]
    seen = {(x[0], x[2]) for x in have}
    add = [list(x) for x in piv or () if (x[0], x[2]) not in seen]
    if add:
        cache.set_json(cache.cache_key("case:piv", int(cid)), have + add, grouping_policy.current().campaign_chain_ttl_s)


def _note_people(tenant: str, alert: dict, ents: list) -> None:
    """The alert's person, under each address or session it came from, for G2's count (`_shared_value`). Not when the
    account it names is one its action only tried (`_account_tried`): a refused logon, or a spray, brute force or
    AS-REP roast none of whose actions got in names who was tried, not who sat behind the address, so a
    spray from one attacker's address counts no people, with an outcome on its events or without one. A refused
    action that is no logon (a blocked upload or execution) names who did it and is counted."""
    who = None if _account_tried(alert) else incident_keys.person(alert)
    for k, v in ents if who else ():
        if k in _PERSON_COUNTED:
            cache.sadd(cache.cache_key("camp:who", tenant, k, v), f"{who[0]}={str(who[1]).lower()}",
                       incident_keys.WINDOW_S)


def _shared_value(tenant: str, kind: str, value, incoming: int = 0) -> str:
    """Why an actor value is shared, so no actor to merge on (playbook §3.2 G2), "" when it is not: its GLOBAL bucket —
    every case carrying it (`camp:entL`), and `incoming`, a detection not indexed yet — over its kind's cap
    (`campaign_bucket_by_kind`), or an address or a session that came with more than one person within
    incident_keys.WINDOW_S (`_note_people`)."""
    pol = grouping_policy.current()
    cap = pol.campaign_bucket_by_kind.get(kind, pol.component_max_bucket)
    n = len(cache.smembers(cache.cache_key("camp:entL", tenant, kind, value)) or ()) + incoming
    if n > cap:
        return f"G2: {kind} `{value}` is on {n} cases, over the {cap} its kind is capped at (campaign_bucket_by_kind)"
    who = sorted(str(p) for p in (cache.smembers(cache.cache_key("camp:who", tenant, kind, value)) or ())
                 if kind in _PERSON_COUNTED)
    if len(who) > 1:
        return (f"G2: {kind} `{value}` came with {len(who)} people within {incident_keys.WINDOW_S} s: "
                + ", ".join(f"`{p}`" for p in who))
    return ""


def _weak_fold(cid) -> str:
    """Why a folded case is no core member of the incident it is in (playbook §2, G6), read from each fold's recorded
    cause on its way there (`fold_cause`, this process's own folds first): one not an actor or a verified edge
    (`_CORE_CAUSES`). "" when every fold on the way is one, or the case is not folded."""
    life = _lifecycle() or {}
    cur = int(cid)
    for _ in range(4):
        e = life.get(cur) or {}
        if _folded(e):
            cause, nxt = str(_FOLD_CAUSE.get(cur) or e.get("fold_cause") or ""), \
                int(e.get("superseded_by") or 0) or _umbrella_of(cur)
        elif cur in _FOLD_CAUSE and _umbrella_of(cur):
            cause, nxt = _FOLD_CAUSE[cur], _umbrella_of(cur)
        else:
            return ""
        if not nxt or int(nxt) == cur:
            return ""
        if cause not in _CORE_CAUSES:
            return (f"case #{cur} joined incident #{int(nxt)} by `{cause or 'a cause the store does not record'}`, "
                    f"not by an actor or a verified edge")
        cur = int(nxt)
    return ""


def _marker_weak(camp_cid, kind: str, value, ident: str) -> str:
    """Why an incident marker on an actor value may not take this detection (playbook §3.2), "" when it may: its case
    joined by a weak cause (G6), or the incident holds the value, an actor only with its machine, as another's (G1)."""
    weak = _weak_fold(camp_cid)
    if weak:
        return f"G6: {weak}"
    if ident != str(value).strip().lower() and (kind, ident) not in {(k, i) for k, _v, i in _case_pivots(camp_cid)}:
        return f"G1: incident #{camp_cid} holds {'inside address' if kind == 'src_ip' else kind} `{value}` as another machine's"
    return ""




def _members_of(inc) -> set:
    """The cases folded into incident #inc as this process knows them: each whose redirect names it (`_UMBRELLA`, which
    the lifecycle poll fills and every fold, carry and split re-points)."""
    inc = int(inc)
    return {int(c) for c, u in list(_UMBRELLA.items()) if u is not None and int(u) == inc and int(c) != inc}


def _core_span(inc) -> tuple | None:
    """(first, last) event time of incident #inc's core members: its container and each case joined by an actor or a
    verified edge (`_weak_fold` none). None when none is timed."""
    core = [int(inc)] + sorted(c for c in _members_of(inc) if not _weak_fold(c))
    spans = [s for c in core if (s := _case_span(c)) is not None]
    return (min(s[0] for s in spans), max(s[1] for s in spans)) if spans else None


def _window_miss(inc, t) -> str:
    """Why a detection at event time `t` may not join incident #inc (G3), "" when it is within incident_keys.WINDOW_S
    of the incident's core members."""
    if t is None:
        return f"G3: this detection carries no event time, so its distance from incident #{inc} cannot be judged"
    span = _core_span(inc)
    if span is None:
        return f"G3: incident #{inc}'s core members carry no event time, so the window cannot be judged"
    gap = max(span[0] - t, t - span[1], 0.0)
    if gap > incident_keys.WINDOW_S:
        return (f"G3: {gap:.0f} s in event time from incident #{inc}'s core members ({_iso(span[0])} – "
                f"{_iso(span[1])}), past the {incident_keys.WINDOW_S} s window")
    return ""


def _container_of(cid) -> int:
    """The case at the end of case #cid's fold redirects (`_umbrella_of`), open or not: the lifecycle is not read."""
    cur = int(cid)
    for _ in range(4):
        nxt = _umbrella_of(cur)
        if not nxt or int(nxt) == cur:
            break
        cur = int(nxt)
    return cur


def _incidents_apart(a, b) -> bool:
    """Whether a split or an analyst's reopen keeps the incident of case #a apart from that of case #b (G5): a kept-apart row on either case or
    its container naming the other side, or a case now in it. Unread is not apart."""
    try:
        sides = [{int(x), _container_of(x)} for x in (a, b)]
        if sides[0] & sides[1]:
            return False
        for mine, other in ((sides[0], sides[1]), (sides[1], sides[0])):
            for x in mine:
                for y in _apart_of(x):
                    if int(y) in other or _container_of(y) in other:
                        return True
    except Exception as e:                                       # noqa: BLE001 — a guard read never blocks a case
        log.warning("[bridge] whether incidents of #%s and #%s are kept apart could not be read (%r)", a, b, e)
    return False


def _fold_guard(cid, inc, t) -> str:
    """Why case #cid (None: a detection with no case yet) may not join incident #inc — G5, then G3 — "" when it may."""
    if cid is not None and _incidents_apart(cid, inc):
        return f"G5: a split or an analyst's reopen keeps this case's incident apart from incident #{inc}"
    return _window_miss(inc, t)


def _choose_incident(cid, t, cands: dict, held: dict | None, what: str) -> int | None:
    """The one incident of `cands` ({incident: the case that names it}) case #cid may join: those `_fold_guard` refuses
    are out, and of the rest exactly one (G4), else none — several within the window are each linked. `held` gets
    {incident: (case, why)} of every one not taken."""
    ok, out = {}, {}
    for inc, via in sorted(cands.items()):
        why = _fold_guard(cid, inc, t)
        if why:
            out[int(inc)] = (int(via), why)
        else:
            ok[int(inc)] = int(via)
    if len(ok) > 1:
        ids = sorted(ok)
        pair = next(((x, y) for i, x in enumerate(ids) for y in ids[i + 1:] if _incidents_apart(x, y)), None)
        why = (f"G5: {what} reach incidents #{pair[0]} and #{pair[1]}, which a split or an analyst's reopen keeps apart, and "
               f"this detection is within the window of both" if pair else
               f"G4: {what} reach incidents {', '.join(f'#{i}' for i in ids)}; no evidence says which one this "
               f"detection belongs to")
        out.update({i: (ok[i], why) for i in ids})
        ok = {}
    for inc, v in out.items() if held is not None else ():
        held.setdefault(inc, v)
    return next(iter(ok), None)


def _founders(cid: int, t, members, held: dict | None = None) -> set:
    """Of the open cases an incident would be formed over with case #cid, those it may be: within incident_keys.WINDOW_S
    of its event time `t` (G3), nearest first, none kept apart from one already taken (G5), none in an incident `held`
    already names (another step refused it). `held` gets {case: (case, why)} of the rest, for a link."""
    keep = {int(cid)}
    named = set(held or ())
    members = [m for m in members if int(m) not in named and _incident_of(m) not in named]

    def gap(m):
        span = _case_span(m)
        return None if span is None or t is None else max(span[0] - t, t - span[1], 0.0)
    gaps = {int(m): gap(m) for m in members if int(m) != int(cid)}
    for m in sorted(gaps, key=lambda m: (gaps[m] is None, gaps[m] or 0.0, m)):
        g = gaps[m]
        if t is None:
            why = f"G3: this detection carries no event time, so its distance from case #{m} cannot be judged"
        elif g is None:
            why = f"G3: case #{m} carries no event time, so the window cannot be judged"
        elif g > incident_keys.WINDOW_S:
            why = f"G3: case #{m} is {g:.0f} s away in event time, past the {incident_keys.WINDOW_S} s window"
        elif any(_incidents_apart(m, k) for k in keep):
            why = f"G5: a split or an analyst's reopen keeps case #{m}'s incident apart from one this case would be formed with"
        else:
            keep.add(m)
            continue
        if held is not None:
            held.setdefault(m, (m, why))
    return keep


def _apart_hold(tenant: str, target: int, alert: dict) -> str:
    """G5 on a path that folds a detection with no case of its own (absorb, dedup): why incident #target may not take
    it — a case carrying one of its actor values within incident_keys.WINDOW_S of its event time (one past it is no
    place the detection could belong, G3) is in an incident kept apart from #target — "" when none is."""
    t = _event_s(alert)
    seen: set = set()

    def other(c) -> bool:
        inc = _incident_of(c)
        if inc is None or int(inc) == int(target) or int(inc) in seen:
            return False
        seen.add(int(inc))
        return True
    for k, v in incident_keys.entities(alert):
        if k not in incident_keys.ACTOR_KINDS:
            continue
        cases, over = _window_read(cache.cache_key("camp:entL", tenant, k, v), t, untimed=True, keep=other)
        if over:
            return (f"G5: {k} `{v}` is carried within the window by cases of {len(cases) + over} incidents besides "
                    f"#{target}, more than the {grouping_policy.current().component_max_cases} read; one not read may be kept apart "
                    f"from it")
        for c, _span in cases:
            inc = _incident_of(c)
            if _incidents_apart(target, inc):
                return (f"G5: case #{c} carries {k} `{v}` too, and its incident #{inc} is kept apart from #{target}: "
                        f"which one this detection belongs to no evidence says")
    return ""


def _carry_apart(child: int, camp: int) -> None:
    """G5 inherited (FM-14): what a split or an analyst's reopen keeps a folded case apart from, its container is kept apart
    from too, so a later fold into either is checked against the whole incident. Never raises into the fold."""
    try:
        for y in sorted(_apart_of(child)):
            if int(camp) in (int(y), _container_of(y)) or int(y) in _apart_of(camp):
                continue
            if not _set_apart(int(camp), int(y), iris_enrich.KEPT_APART, decided=decision_stamp.stamp("apart.carried")):
                log.warning("[bridge] incident %s: kept apart from #%s through case %s, NOT recorded", camp, y, child)
    except Exception as e:                                       # noqa: BLE001 — the fold stands; said
        log.warning("[bridge] incident %s: what case %s is kept apart from was not carried to it (%r)", camp, child, e)


def _retire_markers(tenant: str, old: int, leaving, new: int | None) -> dict:
    """G5 after cases left incident #old (F11): a split into #new, or an analyst's reopen (`new` None). Each absorb
    marker and dedup key of theirs that still names #old is re-pointed at #new when only they carry its value, and
    dropped when #old carries it too, or on a reopen, so the next detection is correlated anew, never absorbed blind.
    {"repointed", "dropped"}."""
    old, leaving = int(old), {int(c) for c in leaving}
    stay = ({old} | _members_of(old)) - leaving
    got = {"repointed": 0, "dropped": 0}
    cache.set_json(_d4_split_key(tenant, old), time.time(), grouping_policy.current().campaign_chain_ttl_s)

    def names_old(at) -> bool:
        tgt = _absorb_target(at) if at is not None else None
        return int(at) not in leaving and (int(at) == old or (tgt is not None and int(tgt) == old))

    def actor_values(cases) -> set:
        return {(k, v) for c in cases for k, v in _case_ents(c) if k in incident_keys.ACTOR_KINDS} \
            | {(k, incident_keys.marker_name(v, i)) for c in cases for k, v, i in _case_pivots(c)}

    ours = {(k, str(v).strip().lower()) for k, v in actor_values(stay)}
    for k, v in sorted(actor_values(leaving), key=str):
        marker = cache.cache_key("camp:case", tenant, k, v)
        at = cache.get_json(marker)
        if not str(at or "").isdigit() or not names_old(int(at)):
            continue
        if new is None or (k, str(v).strip().lower()) in ours:
            cache.set_json(marker, None, 1)
            got["dropped"] += 1
        else:
            cache.set_json(marker, int(new), grouping_policy.current().campaign_ttl_s)
            got["repointed"] += 1

    def dedup_keys(cases) -> dict:
        out = {}
        for c in sorted(cases):
            a = _member_alert(c)
            dk = _dedup_key(tenant, a) if isinstance(a, dict) else None
            if dk:
                mine = _dedup_d1(a)
                both = [k for k in (dk, _dedup_key(tenant, a, window=True)) if k]
                out |= dict.fromkeys({x for k in both for x in (k, _dedup_actor_key(k, mine),
                                                                cache.cache_key(k, "held", *mine))}
                                     | {k for k in [_dedup_source(tenant, a)[0]] if k}, a)
        return out

    theirs = dedup_keys(leaving)
    shared = dedup_keys(stay) if theirs and new is not None else {}
    for key in sorted(theirs):
        rec = cache.get_json(key)
        if not (isinstance(rec, dict) and str(rec.get("cid") or "").isdigit()) or not names_old(int(rec["cid"])):
            continue
        if new is None or key in shared:
            cache.set_json(key, None, 1)
            got["dropped"] += 1
        else:
            _dedup_claim(key, int(new), rec.get("actors"), theirs[key], of=rec.get("of"))
            got["repointed"] += 1
    folded = {k for c in sorted(stay) for k in cache.smembers(_dedup_folded_key(c)) or ()} - set(theirs)
    kept = dedup_keys(stay) if folded else {}
    for key in sorted(folded - set(kept)):
        rec = cache.get_json(key)
        if isinstance(rec, dict) and str(rec.get("cid") or "").isdigit() and names_old(int(rec["cid"])):
            cache.set_json(key, None, 1)
            got["dropped"] += 1
    for k, n in got.items():
        _STATE["g5_markers"][k] += n
    if any(got.values()):
        log.info("[bridge] cases %s left incident %s%s: %d marker(s)/dedup key(s) re-pointed, %d dropped (G5)",
                 sorted(leaving), old, f" for #{new}" if new else " (reopened by an analyst)", got["repointed"],
                 got["dropped"])
    return got


def _link_actor(tenant: str, mine: int, cid: int, kind: str, value, why: str, t: float | None,
                via: dict | None = None, group: int = 0, same: str = "") -> int:
    """LINK incident `mine` (case `cid`'s) to the open incidents of the other cases carrying an actor value it was not
    merged on, with the rule that failed (playbook §3.1 step 8): `via` `{incident: case}` names them, else every case of
    the value within incident_keys.WINDOW_S of `t`, the `campaign_link_max` incidents nearest in time, but those holding
    it as the identity `same` (the same actor: a step's to merge). A refused link is queued. `group`: the link group a
    member joins, whose own cases it is not linked to (`_group_peer`). The links recorded; never raises."""
    rule = why.split(":", 1)[0]
    try:
        if via is None:
            found: dict = {}
            others, over = _window_read(cache.cache_key("camp:entL", tenant, kind, value), t,
                                        skip={int(cid), int(mine)}, untimed=True)
            if over:
                _STATE["link_over_cap"] += over
                log.info("[bridge] case %s: %s=%s is on %d case(s) within the window past the %d newest read for a "
                         "link — not linked (counted)", cid, kind, value, over, grouping_policy.current().component_max_cases)
            for c, span in others:
                inc = _incident_of(c)
                if (inc is None or int(inc) == int(mine) or _group_peer(inc, c, group)
                        or (kind, same) in {(k, i) for k, _v, i in _case_pivots(c)}):
                    continue
                gap = max(span[0] - t, t - span[1], 0.0) if span and t is not None else 0.0
                if int(inc) not in found or gap < found[int(inc)][0]:
                    found[int(inc)] = (gap, c)
            via = {inc: c for inc, (_g, c) in sorted(found.items(), key=lambda kv: (kv[1][0], kv[0]))
                   [:grouping_policy.current().campaign_link_max]}
        made = 0
        for inc, c in sorted(via.items()):
            if int(inc) == int(mine) or _group_peer(inc, c, group):
                continue
            span = _case_span(c)
            where = f"case #{c}" + (f" (in incident #{inc})" if int(inc) != int(c) else "")
            args = (int(mine), int(inc), kind, str(value), "same",
                    f"{why} — {where} carries {kind} `{value}` too: linked, not merged", incident_keys.WINDOW_S,
                    _iso(t) if t is not None else "",
                    _iso(min(max(t, span[0]), span[1])) if t is not None and span else "", why)
            decided = decision_stamp.stamp("actor.declined_link")
            got = _record_link(args, decided)
            if got == "recorded":
                made += 1
                _STATE["actor_linked"][rule] = _STATE["actor_linked"].get(rule, 0) + 1
                log.info("[bridge] case %s LINKED to incident %s on %s=%s, not merged — %s", cid, inc, kind, value, why)
            elif got != "already":
                _STATE["link_failed"] += 1
                _queue_link(args, decided)
        return made
    except Exception as e:                                       # noqa: BLE001 — a link never blocks a case
        log.warning("[bridge] case %s: its links on %s=%s were not made (%r) — %s", cid, kind, value, e, why)
        return 0


def _link_same_host(tenant: str, cid: int, entities: list, track, t: float | None, held: dict | None = None,
                    group: int = 0) -> int:
    """LINK a case to the incident of each other case sharing one of its PATH values (CAMPAIGN_LINK_KINDS) within
    incident_keys.WINDOW_S of event time whose actor differs or is absent — no fold, no close. One
    machine never merges at intake (`_host_step`, playbook §3.7): `held` is the why of each incident on the host it
    linked; a destination only links. A case of the same actor is the actor steps', never a link here. Recorded on both cases with the value, the window and the reason, and said on
    both Summaries (`iris_enrich.record_link`). The links recorded; never raises into case creation."""
    path = [(k, v) for k, v in entities if k in CAMPAIGN_LINK_KINDS]
    if not path:
        return 0
    if t is None or not _closed_known():
        _STATE["link_unmeasured"] += 1
        log.info("[bridge] case %s shares a host or destination — not linked: %s", cid,
                 "it carries no event time, so the window cannot be judged" if t is None
                 else "the cases' lifecycle is unreadable, so which incident is open cannot be told")
        return 0
    mine = {int(c) for c in track} | {int(cid)}
    my_actors = _actors(_case_ents(cid)) + _actors(entities)
    mine_low = {(k, str(v).strip().lower()) for k, v in my_actors}
    made = 0
    for kind, value in path:
        members, over = _window_read(cache.cache_key("camp:entL", tenant, kind, value), t, skip=mine, untimed=True)
        if over:
            _STATE["link_over_cap"] += over
            log.info("[bridge] case %s: %s=%s is on %d other case(s) within the window past the %d newest read for a "
                     "link — not linked (counted)", cid, kind, value, over, grouping_policy.current().component_max_cases)
        found: dict = {}
        for c, span in members:
            inc = _incident_of(c)
            if inc is None or int(inc) in mine or _group_peer(inc, c, group):
                continue
            if kind == "hostname" and int(inc) in (held or {}):
                continue
            if span is None:
                _STATE["link_unmeasured"] += 1
                continue
            gap = max(span[0] - t, t - span[1], 0.0)
            theirs = _actors(_case_ents(c)) + (_actors(_case_ents(inc)) if int(inc) != c else [])
            if mine_low & {(k, str(v).strip().lower()) for k, v in theirs}:
                log.info("[bridge] case %s and case %s share %s=%s and an actor — the fold's to decide, not a link",
                         cid, c, kind, value)
                continue
            if int(inc) not in found or gap < found[int(inc)][0]:
                found[int(inc)] = (gap, c, span, theirs)
        ranked, cap = sorted(found.items(), key=lambda kv: (kv[1][0], kv[0])), grouping_policy.current().campaign_link_max
        if len(ranked) > cap:
            _STATE["link_over_cap"] += len(ranked) - cap
            log.info("[bridge] case %s: %d incident(s) on %s=%s within the window — linked to the %d nearest in "
                     "time, not to %s", cid, len(ranked), kind, value, cap,
                     ", ".join(f"#{i}" for i, _ in ranked[cap:]))
        for inc, (gap, via, span, theirs) in ranked[:cap]:
            actor = "absent" if not my_actors or not theirs else "different"
            where = f"case #{via}" + (f" (in campaign #{inc})" if inc != via else "")
            reason = (f"same {iris_enrich.LINK_KINDS.get(kind, kind)} `{value}`, {gap:.0f} s apart in event time "
                      f"(window {incident_keys.WINDOW_S} s); this case: {_said(my_actors)}; {where}: {_said(theirs)}"
                      + (f" — linked, not folded: {held[inc]}" if (held or {}).get(inc) else ""))
            args = (int(cid), inc, kind, value, actor, reason, incident_keys.WINDOW_S, _iso(t),
                    _iso(min(max(t, span[0]), span[1])), str((held or {}).get(inc) or ""))
            decided = decision_stamp.stamp("path.same_value_link")
            got = _record_link(args, decided)
            if got == "recorded":
                made += 1
                log.info("[bridge] case %s LINKED to case %s — %s; not merged", cid, inc, reason)
            elif got != "already":
                _STATE["link_failed"] += 1
                log.warning("[bridge] case %s: the link to case %s was NOT recorded (%s) — queued, asked again each "
                            "sweep", cid, inc, got)
                _queue_link(args, decided)
    return made


_LINK_RETRY: list = []
_LINK_RETRY_LOCK = threading.Lock()


def _record_link(args: tuple, decided: dict) -> str:
    """`iris_enrich.record_link(*args)` with the stamp that `decided` it, each side's row weighed on impact
    (`_weights`): "recorded", "already",
    or why the store refused it — a missing table as `table absent — restart clickhouse`, the error kept on /health
    as `link_error`. A link this bridge saw recorded is "already", asked of nothing."""
    seen = cache.cache_key("link:made", int(args[0]), int(args[1]), str(args[2]), str(args[3]).strip())
    if cache.get_json(seen):
        return "already"
    on = args[2] in ("hostname", "dst_ip", MACHINE_LINK)
    read = iris_enrich.link_alerts([int(args[0]), int(args[1])]) if on else {}
    alerts = {int(c): x for c, x in (read.get("alerts") or [])} if isinstance(read, dict) else {}
    weights = _weights(int(args[0]), int(args[1]), alerts or None, kind=str(args[2]))
    got = iris_enrich.record_link(*args, impact=weights, decided=decided)
    if isinstance(got, dict) and (got.get("recorded") or got.get("already")):
        cache.set_json(seen, True, grouping_policy.current().campaign_chain_ttl_s)
    if isinstance(got, dict) and got.get("recorded"):
        _STATE["linked"] += 1
        _STATE["link_error"] = ""
        if on:
            _group_target_now(int(args[0]), int(args[1]), str(args[3]))
            _group_grow(int(args[0]), int(args[1]), alerts, weights)
        return "recorded"
    if isinstance(got, dict) and got.get("already"):
        return "already"
    why = got.get("error") if isinstance(got, dict) else got
    why = (f"table absent — restart clickhouse (kubectl -n aletheia rollout restart deploy/clickhouse): {why}"
           if isinstance(got, dict) and got.get("table_absent") else str(why))
    _STATE["link_error"] = why
    return why


def _group_grow(a: int, b: int, alerts: dict, weights: list) -> None:
    """Each of cases #a and #b that waits on its link group leader's run, its target just linked to the other: the
    group charged with the row's incidents column grown by it (`iris_enrich._target_links`: every one on its own
    machine and `campaign_link_max` of the rest listed, each at its widest, then the number of the others), so the
    leader's run reads every row the bridge let join."""
    for me, other, w in ((a, b, weights[0]), (b, a, weights[1])):
        key = cache.cache_key("case:group_inc", int(me))
        got, lead = cache.get_json(key), _group_member(me)
        if not isinstance(got, dict) or not lead or int(lead) != int(got.get("head") or 0) or int(lead) in _KIRA_INFLIGHT:
            continue
        inc, of = int(_incident_of(other) or other), cache.get_json(cache.cache_key("case:group_src", int(me))) or [""]
        kin = cache.get_json(cache.cache_key("case:group_src", int(other)))
        if len(of) > 2 and (inc == int(of[2]) or isinstance(kin, list) and kin[2:3] == of[2:3] and _group_now(other)):
            continue
        theirs = alerts.get(int(other)) or {}
        may = str(w).startswith(iris_enrich.LINK_MAY_AFFECT) and not str(w).startswith(iris_enrich.LINK_WEIGH)
        targets = list((cache.get_json(cache.cache_key("case:gtarget", int(me))) or {}).values())
        if inc in (got.get("i") or ()) or not _group_lists(str(theirs.get("tenant_id") or ""), inc, int(other), may,
                                                          int(lead), str(of[0]), targets, set()):
            continue
        slots = [*got["s"], iris_enrich.group_incident_chars(inc, theirs.get("rule_id") or theirs.get("alert_type")
                                                              or "?", iris_enrich.group_own_machine(theirs, targets))]
        col = iris_enrich.group_incidents_chars(slots)
        rec = cache.get_json(got["key"])
        if isinstance(rec, dict) and int(rec.get("cid") or 0) == int(got["head"]):
            cache.set_json(got["key"], dict(rec, chars=int(rec.get("chars") or 0) + col - int(got["col"])),
                           grouping_policy.current().dedup_ttl_s)
        cache.set_json(key, dict(got, s=slots, col=col, i=[*got["i"], inc]), grouping_policy.current().campaign_chain_ttl_s)


def _queue_link(args: tuple, decided: dict) -> None:
    with _LINK_RETRY_LOCK:
        _LINK_RETRY.append([time.monotonic(), args, decided])
        over = len(_LINK_RETRY) - CAMPAIGN_LINK_RETRY_MAX
        if over > 0:
            del _LINK_RETRY[:over]
            _STATE["link_dropped"] += over
            log.warning("[bridge] %d refused link(s) dropped: CAMPAIGN_LINK_RETRY_MAX=%d wait already", over,
                        CAMPAIGN_LINK_RETRY_MAX)
        _STATE["link_queued"] = len(_LINK_RETRY)


def _retry_links() -> int:
    """Ask the store again for the links it refused, oldest first; stops at the first refusal, which keeps its place.
    The links recorded."""
    made = 0
    with _LINK_RETRY_LOCK:
        cutoff = time.monotonic() - CAMPAIGN_LINK_RETRY_S
        old = [e for e in _LINK_RETRY if e[0] < cutoff]
        if old:
            _LINK_RETRY[:] = [e for e in _LINK_RETRY if e[0] >= cutoff]
            _STATE["link_dropped"] += len(old)
            log.warning("[bridge] %d refused link(s) dropped after CAMPAIGN_LINK_RETRY_S=%ds unrecorded: %s", len(old),
                        CAMPAIGN_LINK_RETRY_S, ", ".join(f"#{e[1][0]}↔#{e[1][1]}" for e in old))
        waiting = list(_LINK_RETRY)
    done, refused = set(), ""
    for entry in waiting:
        args = entry[1]
        _STATE["link_retried"] += 1
        got = _record_link(args, entry[2])
        if got not in ("recorded", "already"):
            refused = got
            break
        done.add(id(entry))
        if got == "recorded":
            made += 1
            _STATE["link_recovered"] += 1
            log.info("[bridge] case %s LINKED to case %s on a retry — %s; not merged", args[0], args[1], args[5])
    with _LINK_RETRY_LOCK:
        _LINK_RETRY[:] = [e for e in _LINK_RETRY if id(e) not in done]
        _STATE["link_queued"] = len(_LINK_RETRY)
    if refused:
        log.info("[bridge] %d refused link(s) still wait: %s", _STATE["link_queued"], refused)
    return made


def _core_member(m) -> bool:
    """Whether a member of an incident's record is core (playbook §2): a case folded in by an actor or a verified edge
    (`_weak_fold` none), or a detection absorbed on an actor's marker."""
    if not isinstance(m, dict):
        return False
    if m.get("cid"):
        return not _weak_fold(int(m["cid"]))
    basis = str(m.get("fold_basis") or "")
    return basis.startswith("absorbed on **") and not basis.startswith("absorbed on **swarm**")


def _case_span(cid: int) -> tuple | None:
    """(first, last) event time, epoch seconds, of what a case's index covers — read from its record when the index
    holds none, and kept. None when nothing on it is timed."""
    got = cache.get_json(cache.cache_key("case:at", int(cid)))
    if isinstance(got, list) and len(got) == 2:
        return float(got[0]), float(got[1])
    a = _member_alert(int(cid)) or {}
    times = [s for m in [a, *(m for m in a.get("campaign_member_alerts") or [] if _core_member(m))]
             if (s := _event_s(m)) is not None]
    if not times:
        return None
    for s in (min(times), max(times)):
        _note_time(cid, s)
    return min(times), max(times)


def _window_read(key: str, t0: float | None, t1: float | None = None, skip=(), slack: float = incident_keys.WINDOW_S,
                 untimed: bool = False, oldest: bool = False, keep=None, must=None,
                 bound: int | None = None) -> tuple:
    """A case index read for a decision (alert-grouping playbook, owner decisions 13b, 15a): the window test runs on the
    WHOLE index before any bound. The cases of set `key` but `skip`, newest first (`oldest`: oldest first), whose event
    span lies within `slack` s of event times [t0, t1] — one with no span, or a read with no time, only when `untimed`
    (it cannot be ruled out) — and `keep(case)`, a cheap read, takes; then the bound: ([(case, span)] of the first
    `bound` of them and every one `must(case)` names, never cut; how many more were not read). The second is never
    "none there": a merge decided on the read fails safe to a LINK, a link not made is counted."""
    bound = grouping_policy.current().component_max_cases if bound is None else bound
    t1 = t0 if t1 is None else t1
    read, free, over = [], 0, 0
    for c in sorted({int(c) for c in cache.smembers(key) if str(c).isdigit()} - {int(s) for s in skip},
                    reverse=not oldest):
        span = _case_span(c) if t0 is not None else None
        if (span is None and not untimed) or (span is not None and max(span[0] - t1, t0 - span[1], 0.0) > slack) \
                or (keep is not None and not keep(c)):
            continue
        held = must is not None and bool(must(c))
        if held or free < bound:
            read.append((c, span))
            free += not held
        else:
            over += 1
    return read, over


def _component_of(seed_cid: int, seed_entities: list, ent_members, case_ents,
                  *, max_cases: int, max_bucket: int, max_hops: int,
                  bucket_by_kind: dict | None = None) -> set:
    """Connected component of case ids reachable from the seed through shared, non-generic
    entities. `ent_members(kind, value) -> iterable[cid]`; `case_ents(cid) -> list[(kind, value)]`.
    Pure and side-effect free so it can be tested without Redis. A bucket larger than max_bucket
    is shared infrastructure and is NOT traversed — else one NAT egress merges the tenant."""
    caps = bucket_by_kind or {}

    def bucket_for(kind: str) -> int:
        return caps.get(kind, max_bucket)

    comp = {int(seed_cid)}
    seen_ent = set()
    frontier = list(seed_entities or [])
    for _ in range(max_hops):
        nxt = []
        for kind, val in frontier:
            key = (kind, str(val).strip().lower())
            if not key[1] or key in seen_ent:
                continue
            seen_ent.add(key)
            members = list(ent_members(kind, val) or [])
            if len(members) > bucket_for(kind):
                continue
            for c in members:
                try:
                    c = int(c)
                except (TypeError, ValueError):
                    continue
                if c in comp:
                    continue
                comp.add(c)
                if len(comp) >= max_cases:
                    return comp
                nxt.extend(case_ents(c) or [])
        frontier = nxt
        if not frontier:
            break
    return comp



def _actor_tracks(comp: set, case_ents, actor_kinds=incident_keys.ACTOR_KINDS, shared=None) -> list:
    """Split one connected component into ACTOR TRACKS — one per distinct intruder.

    The component walk answers "what is connected"; it cannot answer "by whom". Two attackers moving
    down the SAME path at the SAME time share every host on it, so a component is exactly what they
    look like — and merging them hands an analyst one incident whose evidence describes two, with one
    verdict closing both. Separating them is the job, not a refinement of it.

    The partition traverses ACTOR entities only — credentials, source addresses, sessions: who is
    acting. It deliberately does NOT traverse hostname or dst_ip: the path is shared by construction,
    and letting it bridge is precisely the merge that must not happen. So two intruders who touched
    the same web server stay two tracks unless they also share an account, an address or a session.

    Pure and side-effect free, like `_component_of`, so both halves of the behaviour can be tested
    without Redis: that a concentrated single-actor chain stays ONE, and that two actors on one path
    stay TWO.

    Returns a list of case-id sets, largest first. A component with no actor entity at all returns
    one track per case — nothing identifies an actor, so nothing licenses claiming they share one.

    The bridge reads each case's pivots (`_case_pivots`: (kind, value, identity), the values G1 lets it merge on,
    joined by identity) and `shared(kind, value)`, why a value G2 refuses (`_shared_value`): such a value joins no one.
    """
    kinds = set(actor_kinds)
    said: dict = {}

    def usable(e) -> bool:
        if e[0] not in kinds or not str(e[1]).strip():
            return False
        if shared is not None and (e[0], e[1]) not in said:
            said[(e[0], e[1])] = shared(e[0], e[1])
        return not said.get((e[0], e[1]))

    ents_of: dict = {}
    for c in comp:
        ents_of[int(c)] = {(e[0], str(e[2] if len(e) > 2 else e[1]).strip().lower())
                           for e in (case_ents(int(c)) or []) if usable(e)}
    parent = {c: c for c in ents_of}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    by_ent: dict = {}
    for c, ents in ents_of.items():
        for e in ents:
            by_ent.setdefault(e, []).append(c)
    for members in by_ent.values():
        for other in members[1:]:
            union(members[0], other)

    tracks: dict = {}
    for c in ents_of:
        tracks.setdefault(find(c), set()).add(c)
    return sorted(tracks.values(), key=len, reverse=True)


def _campaign_decision(alerts: list) -> tuple:
    """Do these cases warrant ONE investigation, and why? Returns (mode, label) or (None, None).
      chain        — they form a known intrusion shape (strongest)
      multi_stage  — >=3 tactics, each from a different detection, but no named shape (novel, P6)
      focused      — >=N cases concentrated in ONE tactic (a single-phase assault, P4)

    Both fallbacks count only what the chain matcher would credit, under its rules. A member whose
    detection evidences no stage — a composite score, an unmapped rule — says nothing about a phase,
    so it cannot pad a single tactic's case count into an assault. And one detection declaring three
    tactics is one observation: counted as three stages, a lone multi-tactic detection (or its burst)
    is a novel multi-stage intrusion on its own."""
    m = attack_chains.match(alerts)
    if m.get("matched"):
        return ("chain", m.get("label") or m.get("chain"))
    by: dict = {}
    staged: set = set()
    for a in alerts:
        for t in attack_chains.tactics_of(a):
            by.setdefault(t, set()).add(attack_chains._detection(a))
            if a.get("cid") is not None:
                staged.add(a.get("cid"))
    if attack_chains._distinct_stages(by) >= 3:
        return ("multi_stage", "multi-stage activity spanning "
                + ", ".join(attack_chains.TACTIC_NAMES.get(t, t) for t in sorted(by)))
    if len(by) == 1 and len(staged) >= grouping_policy.current().campaign_same_tactic_min:
        t = next(iter(by))
        return ("focused", f"focused {attack_chains.TACTIC_NAMES.get(t, t)} assault "
                           f"({len(staged)} cases)")
    return (None, None)




def _shape_credit(alerts: list) -> tuple:
    """`(mode, label, {case id})`: the shape `_campaign_decision` reads in `alerts` (each with its `cid`) and the cases it
    credits (playbook §3.4 C1) — a chain's covered stages, a fallback's cases whose detection evidences a stage;
    `(None, None, set())` with no shape."""
    mode, label = _campaign_decision(alerts)
    if not mode:
        return None, None, set()
    if mode == "chain":
        got = {c for cids in (attack_chains.match(alerts).get("covered") or {}).values() for c in cids}
    else:
        got = {a.get("cid") for a in alerts if attack_chains.tactics_of(a)}
    return mode, label, {int(c) for c in got if c is not None}


def _refused_pick(tenant: str, pick, alert: dict, held: dict, barred: dict) -> int | None:
    """`pick`, the incident one step chose, unless an earlier step or the absorb refused it (`barred`, G3–G5), or one of
    the alert's actor values is on an incident kept apart from it (`_apart_hold`, G5) — then None, `held` naming why."""
    if pick is None or int(pick) in barred:
        return None
    why = _apart_hold(tenant, int(pick), alert)
    if why:
        held.setdefault(int(pick), (int(pick), why))
        return None
    return int(pick)


def _maybe_campaign(tenant: str, alert: dict, cid: int, escalated: bool = False, replay: bool = False,
                    declined=(), group: int = 0) -> bool:
    """Put this case into its incident so the incident is investigated ONCE: the
    incident of its ACTOR track (an account, a source address or a session it shares), else one formed over that
    track by its shape or by a burst on one actor value — cross-host, the actor rule — or the
    exploiter's incident of an outbreak. The incidents on its HOST are only linked (`_host_step`, playbook §3.7). Every
    fold goes into the earliest-opened case of the chain still open, its container (`_merge_into_campaign`). Returns
    True iff THIS case was folded into another (→ the caller skips its own investigation); the case may instead become
    the container. `escalated`: TORA's own ESCALATE (G7: an outbreak fold needs it). `replay`: the reconcile sweep
    re-indexes a case whose index was lost or never written (G8) — it merges nothing anew, it links. `declined`: the
    absorb's (incident, kind, value, why) of each incident it refused this alert (G3–G5), which no step here may merge
    it into; `_handle` links them. `group`: the leader of the link group this case joins (playbook §3.8) — a case no
    step folds is linked to no other case of its group (`_group_peer`): its link to its leader stands for them, and a
    group of thirty is not thirty times every link. Graceful no-op without Redis."""
    if alert.get("campaign") or str(alert.get("alert_type") or "").upper() == "CAMPAIGN":
        return False
    entities = incident_keys.entities(alert)
    host = str(host_key.of(alert).get("key") or "")
    if not entities and not host:
        return False
    cache.set_json(cache.cache_key("case:ents", cid),
                   [[k, v] for k, v in entities], grouping_policy.current().campaign_chain_ttl_s)
    for kind, value in entities:
        cache.sadd(cache.cache_key("camp:entL", tenant, kind, value), str(cid), grouping_policy.current().campaign_chain_ttl_s)
    if host:
        cache.sadd(cache.cache_key("camp:host", tenant, host), str(cid), grouping_policy.current().campaign_chain_ttl_s)
        fq = _host_fqdn(alert, host)
        if fq:
            cache.sadd(cache.cache_key("camp:hostfq", tenant, host), fq, grouping_policy.current().campaign_chain_ttl_s)
    cache.set_json(cache.cache_key("case:esc", cid), bool(escalated), grouping_policy.current().campaign_chain_ttl_s)
    _note_time(cid, _event_s(alert))
    for kind, value in entities:
        cache.sadd(cache.cache_key("camp:ent", tenant, kind, value), str(cid), grouping_policy.current().campaign_ttl_s)
    _note_people(tenant, alert, entities)
    piv, held = _actor_reading(alert, entities)
    cache.set_json(cache.cache_key("case:piv", cid), piv, grouping_policy.current().campaign_chain_ttl_s)
    usable = []
    for kind, value, ident in piv:
        why = _shared_value(tenant, kind, value)
        if why:
            held.append((kind, value, why))
        else:
            usable.append((kind, value, ident))
    if not entities:
        after = _outbreak_step(tenant, cid, alert, int(cid), escalated and not replay)
        after = _host_step(tenant, cid, alert, [], {int(cid)}, after if after != int(cid) else None, escalated,
                           group=group)
        return int(after) != int(cid) and _umbrella_of(cid) is not None
    comp, track = _component_ctx(tenant, cid, entities)
    joined = None
    t = _event_s(alert)
    weak_members: dict = {}
    if replay:
        held += [(kind, value, "G8: the reconcile sweep re-correlates a case its index lost or never held, and "
                               "merges nothing anew") for kind, value, _i in usable]
        usable = []
    barred = {int(inc): why for inc, _k, _v, why in declined or ()}
    live = None if replay else _campaign_of_track(tenant, cid, track, weak_members, t)
    live = _refused_pick(tenant, live, alert, weak_members, barred)
    if live and _merge_into_campaign(live, cid, None, None, reason=f"same actor track as incident #{live}",
                                     cause="same_actor", decided=decision_stamp.stamp("fold.actor_track")):
        joined = live
    if joined is None and not replay:
        joined = _maybe_campaign_component(tenant, cid, entities, comp=comp, track=track, held=weak_members,
                                           refused=set(barred) | {i for i, (_c, w) in weak_members.items()
                                                                  if w[:3] in ("G4:", "G5:", "G6:")})
    marked: dict = {}
    skip: set = set()
    for kind, value, ident in usable if joined is None else ():
        marker = cache.cache_key("camp:case", tenant, kind, incident_keys.marker_name(value, ident))
        camp_cid = cache.get_json(marker)
        why = _marker_weak(camp_cid, kind, value, ident) if camp_cid and _absorbable(camp_cid) else ""
        if why:
            log.info("[bridge] case %s: the incident marker %s=%s is not followed — %s", cid, kind, value, why)
            held.append((kind, value, why))
            skip.add((kind, value))
            continue
        if camp_cid and not _absorbable(camp_cid):
            if _closed_known():
                _drop_stale_marker(marker, camp_cid, f"incident marker {kind}={value}")
            else:
                _unmeasured_pointer(f"incident marker {kind}={value}", camp_cid)
            camp_cid = None
        if camp_cid:
            skip.add((kind, value))
            camp_cid = _absorb_target(camp_cid)
            if int(camp_cid) not in {int(c) for c in track}:
                log.info("[bridge] case %s shares %s=%s with incident %s but is in a different actor track — not "
                         "merging", cid, kind, value, camp_cid)
                continue
            if int(camp_cid) in weak_members or int(camp_cid) in barred:
                log.info("[bridge] case %s: the incident marker %s=%s names incident %s, which an earlier step refused"
                         " — not merging", cid, kind, value, camp_cid)
                continue
            marked.setdefault(int(camp_cid), (kind, value))
    rivals = {i: c for i, (c, w) in weak_members.items() if w[:3] in ("G4:", "G5:")} \
        | {i: i for i, w in barred.items() if w[:3] in ("G4:", "G5:")}
    pick = _choose_incident(cid, t, {**rivals, **{i: i for i in marked}}, weak_members,
                            "its actor values' incident markers") if marked else None
    pick = _refused_pick(tenant, pick, alert, weak_members, barred) if pick in marked else None
    if pick is not None and _merge_into_campaign(pick, cid, *marked[pick],
                                                 decided=decision_stamp.stamp("fold.actor_marker")):
        joined = pick
    for kind, value, ident in usable if joined is None else ():
        if (kind, value) in skip:
            continue
        marker = cache.cache_key("camp:case", tenant, kind, incident_keys.marker_name(value, ident))
        members = _open_members(cache.smembers(cache.cache_key("camp:ent", tenant, kind, value)))
        members &= {int(c) for c in track} | {int(cid)}
        members = {m for m in members if m == int(cid) or (kind, ident) in {(k, i) for k, _v, i in _case_pivots(m)}}
        members = _founders(cid, t, members, weak_members)
        if len(members) < _threshold_for(kind):
            continue
        joined = _form_incident(tenant, members, f"shared **{kind}** `{value}` (≥ threshold {_threshold_for(kind)} "
                                                 f"for this entity kind)", marker,
                                cause=_fold_cause("", kind), decided=decision_stamp.stamp("fold.burst"))
        if joined is not None:
            break
    if joined is None and not replay and _was_refused(alert):
        joined = _swarm_step(tenant, cid, alert)
    after = _outbreak_step(tenant, cid, alert, int(joined or cid), escalated and not replay)
    after = _host_step(tenant, cid, alert, entities, track, after if after != int(cid) else None, escalated,
                       group=group)
    apart = [(k, v, incident_keys.elsewhere(v, i), i) for k, v, i in usable]
    for kind, value, why, same in [(*h, "") for h in held] + [a for a in apart if a[2]]:
        _link_actor(tenant, int(after), cid, kind, value, why, t, group=group, same=same)
    mine = {(k, i) for k, _v, i in piv}
    for inc, (c, why) in sorted(weak_members.items()):
        theirs = _case_pivots(c)
        kind, value = next(((k, v) for k, v, i in theirs if (k, i) in mine), theirs[0][:2] if theirs else ("", ""))
        if not kind:
            said = {(k, str(v).strip().lower()) for k, v in entities}
            kind, value = next(((k, v) for k, v in _case_ents(c) if k in iris_enrich.LINK_KINDS
                                and (k, str(v).strip().lower()) in said), ("", ""))
        if kind:
            _link_actor(tenant, int(after), cid, kind, value, why, t, {inc: c}, group=group)
    return int(after) != int(cid) and _umbrella_of(cid) is not None




def _component_ctx(tenant: str, cid: int, entities: list) -> tuple:
    """(component, my actor track) for this case — the walk both campaign layers need.

    Returns `(comp, mine)` where `comp` is every case reachable through a traversable entity and
    `mine` is narrowed to the ACTOR TRACK this case acts in. Two intruders moving down the same path
    at the same time share every host on it, so a component is exactly what they look like: the
    narrowing is what keeps them two incidents, and every consumer of a component must go through it.
    """
    def _members(kind, value):
        return cache.smembers(cache.cache_key("camp:entL", tenant, kind, value))

    comp = _component_of(cid, entities, _members, _case_ents,
                         max_cases=grouping_policy.current().component_max_cases,
                         max_bucket=grouping_policy.current().component_max_bucket,
                         max_hops=grouping_policy.current().component_max_hops,
                         bucket_by_kind=grouping_policy.current().campaign_bucket_by_kind)
    tracks = _actor_tracks(comp, _case_pivots, shared=lambda k, v: _shared_value(tenant, k, v))
    mine = comp
    if len(tracks) > 1:
        mine = next((t for t in tracks if int(cid) in t), {int(cid)})
        log.info("[bridge] component of case %s splits into %d actor track(s) — using only the one "
                 "this case acts in (%d of %d case(s))", cid, len(tracks), len(mine), len(comp))
    return comp, mine


def _campaign_of_track(tenant: str, cid: int, track, held: dict | None = None, t: float | None = None) -> int | None:
    """The incident this case's own ACTOR TRACK already belongs to — its container — or None.

    ONE owner for "has this incident got a case already", asked before anything may form a rival. Only a case the
    actor partition puts in THIS case's track may pull it in; consulting the raw component here would be the blend
    that partition exists to refuse. A member that joined its incident by a weak cause pulls nothing in (playbook §3.2
    G6, `_weak_fold`): `held` gets `{incident: (that case, why)}`, for a link, and the other members are still asked.
    Of the incidents left, the one within the window of event time `t` (G3) not kept apart from this case (G5), and
    only when it is one (G4, `_choose_incident`); a case standing alone that a split or an analyst's reopen keeps apart from
    one of them is an incident too (F12)."""
    found: dict = {}
    for c in sorted(track):
        if int(c) == int(cid):
            continue
        ccid = _umbrella_of(c)
        weak = _weak_fold(c) if ccid else ""
        if weak:
            inc = _absorb_target(ccid)
            if inc is not None and held is not None:
                held.setdefault(int(inc), (int(c), f"G6: {weak}"))
            continue
        if not ccid:
            if _holds_cases(c) and _absorbable(c):
                found.setdefault(int(_absorb_target(c) or c), int(c))
            continue
        if not _absorbable(ccid):
            if _closed_known():
                _retire_redirect(c, ccid, f"the redirect of case {c}")
            else:
                _unmeasured_pointer(f"the redirect of case {c}", ccid)
            continue
        found.setdefault(int(_absorb_target(ccid) or ccid), int(c))
    if not found:
        return None
    life = _lifecycle() or {}
    for c in sorted({int(c) for c in track} - {int(cid)} - set(found)):
        e = life.get(c) or {}
        if not (_ended(e) or _folded(e) or _holds_cases(c) or _umbrella_of(c) is not None) \
                and any(_incidents_apart(c, f) for f in list(found)):
            found.setdefault(c, c)
    pick = _choose_incident(cid, t, found, held, "its actor track's cases")
    if pick is not None and _analysts(life.get(pick) or {}):
        if held is not None:
            held.setdefault(pick, (pick, f"G5: case #{pick} is an analyst's own, reopened out of an incident"))
        return None
    return pick


def _maybe_campaign_component(tenant: str, cid: int, entities: list, comp=None, track=None,
                              held: dict | None = None, refused=frozenset()) -> int | None:
    """If this case's ACTOR TRACK makes an attack chain (or a multi-stage / focused shape), ONE incident over the
    whole track — even when its cases share no single entity, which is exactly the pivot a same-entity threshold
    cannot see. Its container is the track's earliest-opened open case (`_form_incident`). The container this case
    is in after, or None.

    `comp`/`track` come from the caller's single walk: recomputing them was a second traversal of the same index and
    a second place for the narrowing to drift.

    Playbook §3.2: an incident one of them is already part of is joined only when it is one, in the window and not kept
    apart (`_choose_incident`); a shape is read only over the cases within the window of this one's event time, none
    kept apart (`_founders`). §3.4 C1: only the cases the shape credits fold (`_shape_credit`), this one among them —
    joining an incident too needs this case to add a stage to its shape. `held` gets {incident: (case, why)} of the
    rest, for a link. `refused`: incidents an earlier step or the absorb refused (G4, G5), never joined here."""
    if track is None:
        _comp_all, track = _component_ctx(tenant, cid, entities)
    t = (_case_span(cid) or (None,))[0]
    comp = _open_members(track) | {int(cid)}
    if len(comp) < grouping_policy.current().campaign_chain_threshold:
        return None
    found: dict = {}
    for c in sorted(comp):
        ccid = _umbrella_of(c)
        if ccid and int(ccid) != cid:
            weak = _weak_fold(c)
            if weak:
                inc = _absorb_target(ccid)
                if held is not None:
                    held.setdefault(int(inc or ccid), (int(c), f"G6: {weak}"))
                continue
            if not _absorbable(ccid):
                if _closed_known():
                    _retire_redirect(c, ccid, f"the redirect of component case {c}")
                else:
                    _unmeasured_pointer(f"the redirect of component case {c}", ccid)
                continue
            found.setdefault(int(_absorb_target(ccid) or ccid), int(c))
    if found:
        target = _choose_incident(cid, t, found, held, "its actor track's shape")
        if target is None or int(target) in refused:
            return None
        inc, own = _member_alert(int(target)), _member_alert(int(cid))
        why = _apart_hold(tenant, int(target), own) if isinstance(own, dict) else ""
        if why:
            if held is not None:
                held.setdefault(int(target), (int(found[target]), why))
            return None
        seen = [inc] + list(inc.get("campaign_member_alerts") or []) if isinstance(inc, dict) else []
        alerts = [dict(m, cid=-1 - i) for i, m in enumerate(seen) if isinstance(m, dict)] \
            + ([dict(own, cid=int(cid))] if isinstance(own, dict) else [])
        if int(cid) not in _shape_credit(alerts)[2]:
            if held is not None:
                held.setdefault(int(target), (int(found[target]), f"C1: case #{cid} adds no stage to incident "
                                                                  f"#{target}'s shape"))
            return None
        return target if _merge_into_campaign(
            target, cid, None, None, reason=f"already part of incident #{target}'s component",
            decided=decision_stamp.stamp("fold.chain_join")) else None
    comp = _founders(cid, t, comp, held)
    if len(comp) < grouping_policy.current().campaign_chain_threshold:
        return None
    alerts = [dict(a, cid=int(m)) for m in sorted(comp)
              if isinstance(a := _member_alert(int(m)), dict)]
    if len({a["cid"] for a in alerts}) < grouping_policy.current().campaign_chain_threshold:
        if len(comp) >= grouping_policy.current().campaign_chain_threshold:
            log.warning("[bridge] component of case %s has %d live case(s) but only %d member "
                        "alert(s) could be read from their records — the SHAPE is UNMEASURED, not "
                        "absent, so no incident is formed; it reads on the cohesion report as "
                        "fragmentation", cid, len(comp), len({a["cid"] for a in alerts}))
        return None
    mode, label, credited = _shape_credit(alerts)
    if not mode:
        return None
    fold = {int(m) for m in comp} & credited if int(cid) in credited else set()
    if len(fold) < max(2, grouping_policy.current().campaign_chain_threshold):
        fold = set()
    rest = ({int(m) for m in comp} - fold) if fold else credited & {int(m) for m in comp}
    for m in sorted(rest - {int(cid)}) if held is not None else ():
        held.setdefault(int(_incident_of(m) or m), (m, f"C1: case #{m if fold else cid} adds no stage to the {mode} "
                                                       f"({label}) its actor track makes"))
    if not fold:
        return None
    log.info("[bridge] %s across %d case(s) via entity graph (%s) — forming an incident of the %d it credits", mode,
             len(alerts), label, len(fold))
    return _form_incident(tenant, fold, f"{mode}: {label}", cache.cache_key("camp:comp", tenant, str(min(fold))),
                          grouping_policy.current().campaign_chain_ttl_s, decided=decision_stamp.stamp("fold.chain"))


BRIDGE_DECISIONS_PER_SWEEP = int(os.getenv("BRIDGE_DECISIONS_PER_SWEEP", "10"))


def _apply_decisions() -> int:
    """Apply what conclusions decided on the open cases of this sweep's queue (`iris_enrich.incident_decisions`): a
    MERGE code accepted (`_apply_merge`), a split (`_apply_split`) and the work a split still owes (`_apply_return`).
    Each is answered once, by an `applied` transition under its own id: what was done, or why not. The decisions
    answered."""
    keys = [{"case_id": int(c), "iris_epoch": q.get("iris_epoch")} for c, q in (_PQ_LAST.get("by_id") or {}).items()
            if isinstance(q, dict) and q.get("iris_epoch")]
    if not keys:
        return 0
    got = iris_enrich.incident_decisions(keys)
    if not isinstance(got, dict) or not isinstance(got.get("decisions"), list):
        log.warning("[bridge] the decisions of conclusions could not be read (%s) — none applied this sweep",
                    got.get("error") if isinstance(got, dict) else got)
        return 0
    done = 0
    cycled = _tag_cycles(got["decisions"])
    for d in got["decisions"][:max(0, BRIDGE_DECISIONS_PER_SWEEP)]:
        out = {"merge": _apply_merge, "split": _apply_split, "return": _apply_return,
               "tag_merge": lambda x: _apply_tag_merge(x, cycled)}.get(d.get("kind"), lambda _d: None)(d)
        if out is None:
            _STATE["decisions_retried"] += 1
            continue
        if not out.get("applied"):
            _STATE["decisions_refused"] += 1
        if _transition(int(d["case_id"]), "applied", str(d["transition_id"]), json.dumps(out, default=str)):
            done += 1
            if d.get("kind") == "tag_merge":
                _tag_answered(int(d["case_id"]), out)
    return done


def _apply_merge(d: dict) -> dict | None:
    """A MERGE code accepted on case #`case_id`'s conclusion against incident #`target` (K3): the two incidents
    become one through the fold path, the later-opened into the earlier-opened. One direction accepted is enough:
    the pair already one incident answers `already`. Never past an analyst: a closed incident takes no fold, a case
    they reopened stays theirs."""
    a, b = int(d["case_id"]), int(d.get("target") or 0)
    ia, ib = _incident_of(a), _incident_of(b)
    base = {"decision": "merge", "case": a, "target": b, "run_id": d.get("run_id")}
    if ia is None or ib is None:
        return dict(base, applied=False, outcome=f"not applied: the incident of #{a if ia is None else b} is closed "
                                                 f"or unread — a closed incident takes no fold")
    if int(ia) == int(ib):
        return dict(base, applied=True, outcome=f"already one incident, #{ia}", container=int(ia))
    life = _lifecycle() or {}
    mine = [x for x in (ia, ib) if _analysts(life.get(int(x)) or {})]
    if mine:
        return dict(base, applied=False, outcome=f"not applied: an analyst reopened #{mine[0]} — it is theirs")
    if _kept_apart(ia, ib):
        _set_apart(ia, ib, iris_enrich.APART_LIFTED, decided=decision_stamp.stamp("apart.lifted_causal"))
    got = _merge_incidents(ia, ib, f"a causal edge code verified on case #{a}'s conclusion (K3, run "
                                   f"{d.get('run_id') or '?'}): {d.get('why') or 'see its fold proposal'}",
                           cause="causal_edge", decided=decision_stamp.stamp("fold.causal_edge"))
    if got is None:
        return dict(base, applied=False, outcome=f"not applied: the fold of #{max(ia, ib)} into #{min(ia, ib)} was "
                                                 f"refused (its log line says why)")
    _STATE["merges_applied"] += 1
    outcome = f"#{max(ia, ib)} Merged into #{got}, the earlier-opened"
    iris_enrich.summary_append(int(got), [{"kind": "fold_applied", "on": a, "outcome": outcome}])
    log.info("[bridge] K3 MERGE applied: case %s ↔ incident %s → %s", a, b, outcome)
    return dict(base, applied=True, outcome=outcome, container=int(got))


def _tag_cycles(decisions: list) -> set:
    """The incidents the pending merge tags point at each other through: `(from, to)` pairs a cycle holds. Read over every
    pending tag, before a sweep's cap cuts them, or the first of a pair would fold before the second is seen."""
    edges = []
    for d in decisions:
        if d.get("kind") == "tag_merge":
            a, b = _incident_of(int(d["case_id"])), _incident_of(int(d.get("target") or 0))
            if a is not None and b is not None and int(a) != int(b):
                edges.append((int(a), int(b)))
    return case_commands.on_a_cycle(edges)


def _member_cases(cid: int) -> list:
    """The cases folded into incident #cid, as its member rows hold them; [] for a case holding none, or an unread page."""
    out, after = [], ""
    while True:
        got = iris_enrich.case_members(int(cid), after=after) if after else iris_enrich.case_members(int(cid))
        if not isinstance(got, dict) or got.get("error"):
            return out
        out += [int(r["member_case_id"]) for r in got.get("rows") or []
                if isinstance(r, dict) and r.get("state") == "moved" and int(r.get("member_case_id") or 0)]
        after = str(got.get("next") or "")
        if not after:
            return out


def _overrides(ia: int, ib: int, ra: dict, rb: dict) -> list:
    """What an analyst's merge goes past, in words: the guards under which code only links, a split that
    kept the pair apart, and a case they reopened."""
    said = []
    for inc, rec in ((ia, ra), (ib, rb)):
        said += [f"#{inc}: {w}" for w in (_noise_incident(inc), _shared_host(rec.get("alert") or {})) if w]
    if _kept_apart(ia, ib):
        said.append(f"a split kept #{ia} and #{ib} apart")
    life = _lifecycle() or {}
    said += [f"#{x} was reopened by an analyst after a fold" for x in (ia, ib) if _analysts(life.get(int(x)) or {})]
    return said


def _joined_by_analyst(cases, container: int, tag: str) -> None:
    """Each case an analyst's merge joined, recorded on the case: K4 does not split it back, and their reopen ends it."""
    for c in dict.fromkeys(int(x) for x in cases):
        if c != int(container):
            _transition(c, iris_enrich.ANALYST_JOINED, f"{int(container)}@{int(time.time())}",
                        json.dumps({"container": int(container), "tag": tag}))


def _apply_tag_merge(d: dict, cycled=frozenset()) -> dict | None:
    """An analyst's `merge:#A` on case #`case_id`: the two incidents become one through the fold path, with
    the carry and the chat notice of any fold, the later-opened into the earlier-opened, which holds the chain whichever of
    the two the tag sits on. What it overrides is said (`_overrides`), since the analyst is the last word over
    the guards that only link and over a split. A closed target, another tenant, the case itself or a cycle of tags is refused
    before anything moves, and said on the case. None: not told yet, asked again next sweep."""
    a, b = int(d["case_id"]), int(d.get("target") or 0)
    cmd = (d.get("groups") or [{}])[0]
    tag = str(cmd.get("tag") or f"merge:#{b}")
    base = {"decision": "tag_merge", "case": a, "target": b, "tag": tag, "asked_by": str(cmd.get("asked_by") or "")}

    def refused(code: str, why: str) -> dict:
        _STATE["tag_merges_refused"] += 1
        log.info("[bridge] tag `%s` on case %s refused (%s): %s", tag, a, code, why)
        return dict(base, applied=False, refused=code, outcome=f"{why} Nothing moved.")
    if a == b:
        return refused("itself", f"#{a} cannot fold into itself.")
    try:
        ra, rb = _case_record(a), _case_record(b)
    except _Unread:
        return None
    if not ra or not rb:
        return refused("no_record", f"The platform holds no record of case #{a if not ra else b}.")
    if ra["tenant_id"] != rb["tenant_id"]:
        return refused("tenant", f"Case #{b} is another tenant's.")
    if "tuning" in (ra.get("kind"), rb.get("kind")):
        return refused("no_detection", f"Case #{a if ra.get('kind') == 'tuning' else b} is a review of proposals, no incident.")
    if _lifecycle() is None:
        return None
    ia, ib = _incident_of(a), _incident_of(b)
    if ia is None or ib is None:
        return refused("closed", f"The incident of #{a if ia is None else b} is closed, and a closed incident takes no fold: "
                                 f"reopen it first.")
    ia, ib = int(ia), int(ib)
    if ia == ib:
        _joined_by_analyst((a, b), ia, tag)
        return dict(base, applied=True, container=ia, outcome=f"Already one incident, #{ia}.")
    if (ia, ib) in cycled:
        return refused("cycle", f"The tags on #{ia} and #{ib} point at each other. Remove one and add the other again.")
    said = _overrides(ia, ib, ra, rb)
    apart = _kept_apart(ia, ib)
    later = max(ia, ib)
    joined = [later, *_member_cases(later)]
    _CAMPAIGN_CLOSED.discard(later)
    got = _merge_incidents(ia, ib, f"an analyst's tag `{tag}` on case #{a} ({base['asked_by'] or 'nobody named'})"
                           + (f"; it overrode: {'; '.join(said)}" if said else ""), cause="analyst_tag", analyst=True,
                           decided=decision_stamp.stamp("analyst.merge_tag"))
    if got is None:
        return None
    if apart:
        _set_apart(ia, ib, iris_enrich.APART_LIFTED, decided=decision_stamp.stamp("apart.lifted_tag"))
    _joined_by_analyst(joined, got, tag)
    _LIFECYCLE["at"] = 0.0
    _STATE["tag_merges_applied"] += 1
    log.info("[bridge] tag `%s` on case %s applied: #%s Merged into #%s%s", tag, a, later, got,
             f" (overrode: {'; '.join(said)})" if said else "")
    return dict(base, applied=True, container=int(got), overrode=said,
                outcome=f"#{later} Merged into #{got}, the earlier-opened, which holds the incident.")


def _tag_answered(cid: int, out: dict) -> None:
    """A tag's answer: the note whole from the store on the case it sits on, and one line where the incident stands."""
    iris_enrich.summary_append(int(out.get("container") or cid), [{"kind": "tag_command", "tag": out.get("tag"),
                                                                   "outcome": out.get("outcome")}])
    iris_enrich.write_tag_note(int(cid))


def _apply_split(d: dict) -> dict | None:
    """A split code decided on incident #`case_id`'s conclusion (K4): each group leaves it as an incident of its own,
    held by the group's earliest-opened case, reopened (`iris_enrich.split_incident`); the other cases' work moves
    there from their own boards, what the container holds of the group's work comes back to it (`_return_split`), the
    new incident is investigated on its own (a request to Kira, design G10), and the two stay linked and kept apart.
    None when IRIS did not reopen a case: asked again next sweep."""
    container = int(d["case_id"])
    out = {"decision": "split", "container": container, "run_id": d.get("run_id"), "groups": []}
    for g in d.get("groups") or []:
        new = int(g.get("container") or 0)
        cases = [int(c) for c in g.get("cases") or [] if str(c).isdigit()]
        why = str(g.get("why") or "no causal edge and a different actor or a gap past the window")
        if not new or new not in cases:
            out["groups"].append({"cases": cases, "applied": False, "outcome": "no case of its own to reopen"})
            continue
        got = iris_enrich.split_incident(container, new, cases, why, cause=_split_cause(g),
                                         decided=decision_stamp.stamp("split.k4"))
        if not isinstance(got, dict) or not got.get("split"):
            err = got.get("error") if isinstance(got, dict) else got
            if "did not reopen" in str(err):
                return None
            out["groups"].append({"cases": cases, "applied": False, "outcome": f"refused: {err}"})
            continue
        moved = [int(c) for c in got.get("moved") or []]
        _UMBRELLA[new] = None
        _CAMPAIGN_CLOSED.discard(new)
        for c in dict.fromkeys((new, *moved)):
            _kb_moved(c, new, f"split out of incident #{container}: {why}")
        _kb_moved(container, container, f"split: incident #{container} gave up cases {moved}: {why}")
        for c in moved:
            if c != new:
                _UMBRELLA[c] = new
                _CONTAINER_IDS.add(new)
                _absorb_back(c, new, container)
        back = _return_split(container, new, moved, g)
        unrecorded = []
        if back.get("error") or back.get("left"):
            _STATE["split_return_owed"] += 1
            if not _transition(new, iris_enrich.RETURN_OWED, f"{container}@{int(time.time())}", json.dumps(
                    {"container": container, "moved": moved, "actors": g.get("actors") or [],
                     "rest_actors": g.get("rest_actors") or [], "left": back.get("left"),
                     "error": back.get("error")})):
                unrecorded.append("return_owed")
        if not _set_apart(container, new, iris_enrich.KEPT_APART, decided=decision_stamp.stamp("apart.split")):
            unrecorded.append("kept_apart")
        if unrecorded:
            log.error("[bridge] K4 split %s → #%s applied in IRIS, but the store did not record %s: the work it still "
                      "owes is not offered again and a restart may fold the two back — re-record them once the store "
                      "answers", container, new, ", ".join(unrecorded))
        _LIFECYCLE["at"] = 0.0
        _carry_apart(container, new)
        _retire_markers(str((_member_alert(container) or _member_alert(new) or {}).get("tenant_id") or ""),
                        container, [new, *moved], new)
        _MEMBERS_DIRTY[container] = True
        if new in _CONTAINER_IDS:
            _MEMBERS_DIRTY[new] = True
        _record_request(new, {"anchor_task_id": 0, "generation": _gen(f"split:{new}:{container}"), "source": "reopen",
                              "target_agent": "kira", "action": "investigate-separately",
                              "args": f"split out of incident #{container}", "requester_login": "",
                              "attribution": "the platform — a split by evidence", "state": "pending"})
        _split_link(container, new, why)
        _STATE["splits_applied"] += 1
        log.info("[bridge] K4 split applied: incident %s → new incident #%s with %s — %s", container, new, moved, why)
        out["groups"].append({"cases": cases, "applied": True, "container": new, "moved": moved,
                              "refused": got.get("refused") or [], "why": why, "returned": back,
                              **({"unrecorded": unrecorded} if unrecorded else {})})
    out["applied"] = any(g.get("applied") for g in out["groups"])
    return out


def _absorb_back(child: int, new: int, container: int) -> None:
    """A case split out with its group: its work — still on its own board — moved to the group's container, each task
    with the status its fold into #container recorded before it retired the board (`restore`), and recorded like any
    fold's (`record_carried`), so the next split can return it."""
    lbl = iris_enrich.fold_label(_member_alert(int(child)) or {}, "")
    got: dict = {}
    for key, fn, kw in (("tasks", iris_enrich.absorb_case_tasks, {"restore": int(container)}),
                        ("notes", iris_enrich.absorb_case_notes, {}), ("files", iris_enrich.absorb_case_evidence, {})):
        try:
            got[key] = fn(int(child), int(new), label=lbl, **kw)
        except Exception as e:                                    # noqa: BLE001 — the split stands, the work is said
            log.warning("[bridge] split: %s from case %s onto #%s RAISED (%r)", fn.__name__, child, new, e)
            got[key] = {}
    iris_enrich.record_carried(int(child), int(new), lbl, {
        "tasks": got["tasks"].get("items") or [], "notes": got["notes"].get("items") or [],
        "files": got["files"].get("items") or [], "census": int(got["tasks"].get("census_carried") or 0),
        "units": got["tasks"].get("units") or []})


def _split_cause(g: dict) -> str:
    """A split group's reason as the code the chat says: no causal edge, and a different actor, a gap past the
    window, or both."""
    actor, far = bool(g.get("different_actor")), bool(g.get("far"))
    return "no_edge_actor_gap" if actor and far else "no_edge_gap" if far else "no_edge_actor"


def _return_split(container: int, new: int, moved: list, g: dict) -> dict:
    """What incident #container holds of the split group's work, back on #new (`iris_enrich.return_split`), one call:
    its counts with `left` what its clock did not reach, or the error said. The rest is owed (`_apply_return`)."""
    got = iris_enrich.return_split(int(container), int(new), moved, g.get("actors") or [], g.get("rest_actors") or [])
    if not isinstance(got, dict) or got.get("error"):
        _STATE["state_write_failed"] += 1
        log.error("[bridge] split of #%s: the group's work was NOT returned to #%s (%s) — owed, asked again next "
                  "sweep", container, new, got.get("error") if isinstance(got, dict) else got)
        return {"error": str(got.get("error") if isinstance(got, dict) else got)}
    _STATE["split_returned"] += int(got.get("returned") or 0)
    _STATE["split_not_returned"] += int(got.get("not_returned") or 0)
    return {k: got.get(k) for k in ("returned", "restored", "results_back", "attributed", "notes", "files", "census",
                                    "units", "units_withdrawn", "not_returned", "left")}


def _apply_return(d: dict) -> dict | None:
    """The work a split still owes incident #`case_id` (`RETURN_OWED`), returned from #`target` one call a sweep. None
    while some is left or the call failed: the decision stays pending and is asked again; answered once none is."""
    snap = (d.get("groups") or [{}])[0]
    container, new = int(d.get("target") or snap.get("container") or 0), int(d["case_id"])
    back = _return_split(container, new, [int(c) for c in snap.get("moved") or []], snap)
    if back.get("error") or back.get("left"):
        return None
    log.info("[bridge] K4 split of #%s: the work it owed #%s is back", container, new)
    return {"decision": "return", "applied": True, "container": container, "case": new, "returned": back}


def _split_link(container: int, new: int, why: str) -> None:
    """The two incidents a split made, linked on the host they share (else the new one's): a split is not a verdict
    that they are unrelated, only that no evidence joins them."""
    a = _member_alert(int(new)) or {}
    host = host_key.of(a).get("key") or host_key.of(_member_alert(int(container)) or {}).get("key")
    if not host:
        return
    t = _event_s(a)
    args = (int(container), int(new), "hostname", str(host), "different", f"split by evidence: {why}",
            incident_keys.WINDOW_S, _iso(t) if t is not None else "", _iso(t) if t is not None else "",
            "a split by evidence: no causal edge joins them")
    decided = decision_stamp.stamp("split.link")
    if _record_link(args, decided) not in ("recorded", "already"):
        _queue_link(args, decided)


def _topology_note(cid: int, alert: dict) -> None:
    """Post a Network Topology note: the case's entities + 1-hop neighbours as TABLES + a
    monitoring-coverage callout. IRIS v2.4.27 does NOT render mermaid, so the primary view is a
    table (matching Kira's campaign report); the raw mermaid is kept collapsed for anyone who
    pastes it into a renderer, and the case Graph tab is the visual view. Best-effort: it runs
    inside case creation and campaign formation, so a malformed answer must end here."""
    try:
        r = httpx.post(f"{enricher.HUNT_URL}/topology/case", json=alert, timeout=10)
        if r.status_code >= 400:
            return
        topo = r.json()
    except (httpx.HTTPError, ValueError):
        return
    if not isinstance(topo, dict):
        return
    nodes = topo.get("nodes") or []
    if not nodes:
        return
    edges = topo.get("edges") or []
    cov = topo.get("coverage", {})
    blind = cov.get("blind_spots", [])

    def _mon(n: dict) -> str:
        prods = ", ".join(f"`{p}`" for p in (n.get("products") or []))
        if n.get("type") == "sensor":
            return f"reporting appliance{f' ({prods})' if prods else ''} — not an endpoint host"
        if n.get("blind_spot"):
            return "🚨 blind spot (no endpoint product)"
        if n.get("inventory") == "absent":
            return "not in asset inventory — coverage unknown"
        if n.get("inventory") == "unreadable":
            return "asset inventory unreadable — coverage unknown"
        return prods or "_n/a_"

    node_rows = "\n".join(
        [f"| `{n.get('id', '')}` | {n.get('type', '')} | {n.get('hop', '')} | {_mon(n)} |"
         for n in nodes[:60]]
        + ([f"| _…{len(nodes) - 60} more entit(ies), on the Graph tab_ | | | |"] if len(nodes) > 60 else []))
    edge_rows = "\n".join(
        [f"| `{e.get('src', '')}` | {e.get('edge_type', '')} | `{e.get('dst', '')}` |"
         for e in edges[:60]]
        + ([f"| _…{len(edges) - 60} more relationship(s), on the Graph tab_ | | |"]
           if len(edges) > 60 else [])) or "| _none_ | | |"

    nb = topo.get("neighbours") or {}
    caveats = []
    if nb.get("state") == "unavailable":
        caveats += [f"**⚠️ Neighbours UNAVAILABLE:** {nb.get('reason')} — an empty table here is a "
                    f"missing answer, not an empty neighbourhood.", ""]
    if nb.get("unexpanded"):
        left = [str(x) for x in nb["unexpanded"]]
        caveats += [f"**{len(left)} entit{'y' if len(left) == 1 else 'ies'} not expanded** (the per-case "
                    f"neighbour budget): {', '.join(f'`{x}`' for x in left)} — their neighbours "
                    f"were not asked for, so they are absent here, not empty.", ""]
    appliances = cov.get("appliances")
    body = [
        "# Network Topology", "",
        "## Entities (every member detection + 1-hop neighbours)" if alert.get("campaign")
        else "## Entities (alert + 1-hop neighbours)",
        "| Entity | Type | Hop | Monitoring |", "|---|---|---|---|", node_rows, "",
        "## Relationships", *caveats,
        "| Source | Relationship | Target |", "|---|---|---|", edge_rows, "",
        f"**Coverage:** {cov.get('covered_hosts', 0)}/{cov.get('total_hosts', 0)} hosts monitored"
        + (f" ({appliances} reporting appliance(s) not counted as hosts)." if appliances else "."),
    ]
    if cov.get("readable") is False:
        body.append("**⚠️ Monitoring coverage UNKNOWN** — the asset inventory could not be read, so "
                    "this case does not know where the estate is blind. Absence of a blind-spot "
                    "list here is absence of the answer, not an all-clear.")
    elif blind:
        body.append(f"**⚠️ Monitoring blind spots:** {', '.join(blind)}")
    body += [
        "", "_The case **Graph** tab renders this visually (vis.js); IRIS notes don't render mermaid._",
        "", "<details><summary>Mermaid source</summary>", "", "```", topo.get("mermaid", ""),
        "```", "</details>",
    ]
    iris_enrich.add_note(cid, "Network Topology", "\n".join(body))


def _named_tenant(name: str) -> str:
    """The `[tenant]` an IRIS case name starts with — a label an analyst can edit, compared with the
    tenant the store recorded and never used in its place (A6-05)."""
    s = re.sub(r"^#\d+\s*-\s*", "", (name or "").strip())
    m = re.match(r"\[([^\]]+)\]", s)
    return m.group(1) if m else ""


_NAME_SAID: set = set()


def _say_named_tenant(cid: int, name: str, tenant: str) -> None:
    named = _named_tenant(name)
    if named and named != tenant and cid not in _NAME_SAID:
        _NAME_SAID.add(cid)
        log.warning("[bridge] case %s is named `[%s]` and the platform recorded it for tenant %s — the "
                    "record decides; the name is the analyst's and decides nothing", cid, named, tenant)


def _reap_stale_inprogress(cid: int, tasks: list) -> int:
    """Revert this case's [TORA]/[VERA] task stuck In-Progress ≥ BRIDGE_RECONCILE_STALE_SWEEPS sweeps to
    To-Do (a dead claim: a crashed agent, a restarted pod). Returns how many are still In-Progress and
    not reverted — the case is being worked. A human's task is never counted or touched."""
    seen = _INPROGRESS_SEEN.get(cid) or {}
    live = {}
    for t in tasks:
        tid = t.get("id")
        title = t.get("task_title")
        if not tid or not task_kind.is_platform(t) or not (task_kind.is_tora(title) or task_kind.is_vera(title)) \
                or not str(t.get("task_status", "")).lower().startswith("in progress"):
            continue
        n = seen.get(tid, 0) + 1
        if n >= BRIDGE_RECONCILE_STALE_SWEEPS:
            iris_enrich.mark_task_todo(cid, tid)
            log.info("[bridge] reconcile reverted stale In-Progress task %s (case %s)", tid, cid)
        else:
            live[tid] = n
    if live:
        _INPROGRESS_SEEN[cid] = live
    else:
        _INPROGRESS_SEEN.pop(cid, None)
    return len(live)


def _case_complete(q: dict | None, tasks: list) -> bool:
    """The agents finished this case = every agent-owned task (`[Investigate]`/`[TORA]`/`[VERA]`) is Done
    AND the store records a `concluded` transition for its latest dispatch (`q`, its entry in Kira's queue).
    Never a note title: renaming or deleting the Final Incident Report changes nothing here (A4-06). A run that
    left a playbook check without a status is never `concluded` (`iris_enrich._finish`, D10), so such a case
    is not COMPLETE here: the sweep sends it to Kira again, within its attempts."""
    return task_kind.agent_work_done(tasks, iris_enrich.TASK_DONE) and bool((q or {}).get("concluded"))


def _kira_running() -> dict | None:
    """{case_id: age_s} of the runs Kira reports on its /health, or None when it cannot be read."""
    try:
        r = httpx.get(f"{KIRA_URL}/health", timeout=5)
        rows = r.json().get("running") if r.status_code < 400 else None
    except (httpx.HTTPError, ValueError) as e:
        log.warning("[bridge] kira /health unreadable (%r) — dispatch slots left as they are", e)
        return None
    if not isinstance(rows, list):
        log.warning("[bridge] kira /health carries no running list — dispatch slots left as they are")
        return None
    return {int(x["case_id"]): x.get("age_s") for x in rows if isinstance(x, dict) and x.get("case_id")}


def _sync_slots_with_kira(now: float) -> None:
    """Kira owns whether a run is alive. A slot whose case Kira no longer runs is free (it finished,
    failed or its pod restarted); a run Kira reports that this bridge did not start (a bridge restart)
    holds a slot. Unreadable → nothing changes."""
    running = _kira_running()
    _STATE["kira_running_read"] = running is not None
    if running is None:
        return
    for cid in [c for c, t0 in list(_KIRA_INFLIGHT.items())
                if c not in running and now - t0 > BRIDGE_KIRA_ACCEPT_GRACE_S]:
        _KIRA_INFLIGHT.pop(cid, None)
    for cid in running:
        _KIRA_INFLIGHT.setdefault(cid, now)
    _STATE["kira_running"] = sorted(running)


_CONCLUSION_SEEN: set = set()
BRIDGE_FINISH_PER_SWEEP = int(os.getenv("BRIDGE_FINISH_PER_SWEEP", "20"))
BRIDGE_COPY_PER_SWEEP = int(os.getenv("BRIDGE_COPY_PER_SWEEP", "1"))


def _exhaust(cid: int, q: dict, aletheia: list, why: dict, again: bool = False) -> None:
    """No more automatic runs of the case — the one way it is handed to an analyst: said once on
    the case, its note and its Summary line, and stored as `exhausted` with the agent tasks open and why (`why`):
    `attempt_cap`, or `no_new_information` with the run another would repeat and the earlier runs that ended the
    same way given the same (`iris_enrich.rerun_due`). An analyst's request still runs it. An
    incident's `uncovered` (`regrowth.growth`), the cases that joined after the run whose conclusion is stored, are
    named on the note and in the stored record; `again`, for a case already handed over, rewrites the note alone."""
    open_agent = sorted({int(t["id"]) for t in aletheia if str(t.get("id") or "").isdigit()
                         and not task_kind.is_response(t.get("task_title"))
                         and t.get("task_status_id") != iris_enrich.TASK_DONE})
    reason, run = str(why.get("reason") or "attempt_cap"), str(why.get("run") or "")
    tried, same = int(q.get("attempts") or 0), [str(r) for r in why.get("same_as") or []]
    left, actions = [int(c) for c in why.get("uncovered") or []], int(why.get("actions") or 0)
    if missed := regrowth.statement(left, actions):
        log.warning("[bridge] incident %s, past its %d run(s) or handed over: %s", cid, BRIDGE_KIRA_MAX_ATTEMPTS, missed)
    if reason == "attempt_cap":
        if not again:
            log.warning("[bridge] case %s hit BRIDGE_KIRA_MAX_ATTEMPTS=%d and is no longer re-dispatched — see its "
                        "'Kira — automatic re-drive EXHAUSTED' note", cid, BRIDGE_KIRA_MAX_ATTEMPTS)
        said = (f"Kira was dispatched **{BRIDGE_KIRA_MAX_ATTEMPTS}** time(s) for this case, the first dispatch "
                + ("included (`BRIDGE_KIRA_MAX_ATTEMPTS`), and its stored conclusion does not cover what joined since."
                   if missed else "included, and no run completed it (`BRIDGE_KIRA_MAX_ATTEMPTS`)."))
    else:
        if not again:
            log.warning("[bridge] case %s: run %s ended without a conclusion and nothing is new since it — %s after "
                        "attempt %d of %d, not re-dispatched%s", cid, run or "-", reason, tried,
                        BRIDGE_KIRA_MAX_ATTEMPTS, f"; runs {same} ended the same way given the same" if same else "")
        said = (f"Kira's run `{run}`, attempt {tried} of {BRIDGE_KIRA_MAX_ATTEMPTS}, ended without a conclusion, "
                f"and nothing it was given is new since: no member or detection joined the case, no analyst "
                f"asked, and no check answer changed (`{reason}`). Another run would repeat it"
                + (f", as run(s) {', '.join(f'`{r}`' for r in same)} already did" if same else "")
                + f". Its partial report is the **{iris_enrich.INTERIM_NOTE}** note: the open phases and the blank "
                  f"cells there are what is left.")
    if missed:
        said = ("When it was handed over: " if again else "") + said + f"\n\n{missed}"
    try:
        wrote = iris_enrich.add_note(
            int(cid), "Kira — automatic re-drive EXHAUSTED",
            f"# ⛔ This case is no longer re-dispatched automatically\n\n{said} **Nothing will retry it on its "
            f"own:** it is handed to an analyst, with {len(open_agent)} agent task(s) open.\n\n"
            f"To ask for another run, assign a task to **Kira Orchestrator**, or title one "
            f"`{task_kind.ASK_KIRA}`: the request runs apart from this cap (up to "
            f"{BRIDGE_KIRA_MAX_ATTEMPTS} request run(s) a day) and is answered in the **Kira — "
            f"Analyst requests** note. Otherwise work the open tasks by hand.\n\n"
            f"Why each attempt failed is in the **Kira — Orchestration Error** / "
            f"**Kira — Dispatch Error** notes and the **Agent Task Errors** note.")
        if wrote:
            _UNCOVERED_SAID[int(cid)] = (left, actions)
        if again:
            return
        left, actions = (left, actions) if wrote else ([], 0)
        iris_enrich.summary_append(int(cid), [{"kind": "exhausted", "attempts": tried, "reason": reason,
                                               "repeats": run, "note": "Kira — automatic re-drive EXHAUSTED"}])
        _transition(cid, "exhausted", str(q.get("dispatch_id") or ""),
                    json.dumps({"open": open_agent, "reason": reason, "run": run, "same_as": same,
                                "attempts": tried, **{k: v for k, v in (("uncovered", left), ("actions", actions)) if v}}, sort_keys=True))
    except Exception as e:                                            # noqa: BLE001
        log.info("[bridge] could not record the exhausted state on case %s (%r)", cid, e)


def _record_requeue(cid: int, tried: int, agent_tasks: list, q: dict, verdict: dict | None = None,
                    new: list | None = None) -> None:
    """Say on the CASE that an automated run happened, did not complete it, and went to the back of
    its band: the analyst sees an action that failed, not a case nobody touched. The store records it
    (`requeued`), so a restart does not say it twice. Why, from the store: the interim analysis the run wrote
    with agent tasks open (`q["interim"]`), phases that arrived after a conclusion, a
    stored conclusion (`verdict`) that left playbook checks without a status (D10), or one that was not stored
    (`conclusion_request.words`); `new`, what is new since an interim run (`iris_enrich.rerun_due`), why it runs again."""
    left = [t for t in agent_tasks or [] if not task_kind.is_response(t.get("task_title"))
            and t.get("task_status_id") != iris_enrich.TASK_DONE]
    phases = sum(1 for t in left if task_kind.is_phase(t.get("task_title")))
    silent = int((verdict or {}).get("checks_silent") or 0)
    open_ = f"{len(left)} agent task(s) not Done" + (f", {phases} of them investigation phase(s)" if phases else "")
    what = (f"{open_} — its run wrote the '{iris_enrich.INTERIM_NOTE}' note, not a Final Incident Report, and the "
            f"next run sends VERA for the open phases" if left and q.get("interim")
            else f"{open_}, opened after its Final Incident Report — the next run sends VERA for them"
            if left and q.get("concluded")
            else open_ if left
            else f"its run left {silent} playbook check(s) without a status, so it did not conclude the case; "
                 f"the next run asks them again" if silent
            else conclusion_request.words(agent_tasks, q, verdict)) + (
        f"; new since that run: {', '.join(str(n) for n in new)}" if new else "")
    band = q.get("band")
    where = f"band {band}" if band else "its band"
    log.warning("[bridge] case %s: attempt %d/%d did not complete it — re-queued at the back of %s",
                cid, tried, BRIDGE_KIRA_MAX_ATTEMPTS, where)
    _transition(cid, "requeued", str(q.get("auto_dispatch_id") or q.get("dispatch_id") or ""), what)
    try:
        iris_enrich.add_timeline_event(
            int(cid), f"Automated investigation attempt {tried} of {BRIDGE_KIRA_MAX_ATTEMPTS} did not "
                      f"complete — re-queued",
            time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
            f"**What ran:** Kira's orchestration, attempt {tried} of {BRIDGE_KIRA_MAX_ATTEMPTS}.  \n"
            f"**Result:** it ended without completing the case — {what}.  \n"
            f"**Next:** re-queued at the BACK of {where}, behind every case of that band already "
            f"waiting; higher bands go first, and the next attempt runs when its turn comes.  \n"
            f"**Why:** the *Agent Task Errors* and *Kira — Orchestration Error* notes name each failure.")
        iris_enrich.summary_append(int(cid), [{"kind": "requeue", "attempt": tried,
                                               "of": BRIDGE_KIRA_MAX_ATTEMPTS, "what": what,
                                               "band": where}])
    except Exception as e:                                            # noqa: BLE001
        log.info("[bridge] could not record the re-queue on case %s (%r)", cid, e)


def _pq_queue(open_cases: list) -> bool:
    """Kira's queue this sweep, as the store orders it (`iris_enrich.case_queue`): one read
    for every open case — its band after aging, its attempts, where a failed run waits, whether it was told
    no more runs follow — so a restart changes no place in it. Each case the bridge holds an entry for is
    ranked again with the signals read now (`priority.rescore`), and a band that changed goes to the store
    with the read, which records it. Signals that cannot be read leave the stored bands, counted here and
    said by `priority.refresh`. False when the store did not answer: the sweep dispatches nothing then."""
    now = time.time()
    signals = priority.refresh(now)
    refs = [{"case_id": int(c.get("case_id") or c.get("id") or 0), "iris_epoch": iris_enrich.iris_epoch(c)}
            for c in open_cases if isinstance(c, dict) and (c.get("case_id") or c.get("id"))]
    open_ids = {r["case_id"] for r in refs}
    for cid in [c for c in list(_PQ) if c not in open_ids]:
        _PQ.pop(cid, None)
    ranks = []
    for cid, ent in list(_PQ.items()):
        stored = _PQ_LAST["by_id"].get(cid)
        got = priority.rescore(ent, signals, stored) if stored else None
        if got and (got["band"], got["score"]) != (stored.get("scored"), stored.get("score")):
            ranks.append(dict(got, case_id=cid))
    got = iris_enrich.case_queue(refs, ranks or None, request_quota=BRIDGE_KIRA_MAX_ATTEMPTS)
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("order"), list):
        _STATE["queue_unread"] += 1
        log.warning("[bridge] Kira's queue could not be read from the store (%s) — NO case dispatched this "
                    "sweep", got.get("error") if isinstance(got, dict) else got)
        return False
    order = [e for e in got["order"] if isinstance(e, dict)]
    _PQ_LAST["by_id"] = {int(e["case_id"]): e for e in order}
    _EPOCHS.update({int(e["case_id"]): str(e.get("iris_epoch") or "") for e in order if e.get("iris_epoch")})
    _PQ_LAST["order"] = [int(e["case_id"]) for e in order]
    _PQ_LAST["aging"] = got.get("aging") or {}
    _STATE["queue_absent"] = len(got.get("absent") or [])
    _STATE["pq_ranked"] += int(got.get("written") or 0)
    if got.get("rank_error"):
        _STATE["state_write_failed"] += 1
    if signals is None:
        _STATE["pq_recorded_band_sweeps"] += 1
    return True


def _pq_health(eligible: list) -> dict:
    """The queue by band for /health and `make agent-status`: how many wait in each band, the longest
    wait, how many were aged into it, and the head of the walk with its band and wait."""
    by_id = _PQ_LAST["by_id"]
    by_band = {b: {"waiting": 0, "oldest_waited_s": 0, "aged_in": 0} for b in priority.RANK}
    for cid in eligible:
        e = by_id.get(cid)
        if not e or e.get("band") not in by_band:
            continue
        slot = by_band[e["band"]]
        slot["waiting"] += 1
        slot["oldest_waited_s"] = max(slot["oldest_waited_s"], int(e.get("waited_s") or 0))
        slot["aged_in"] += int(bool(e.get("aged")))
    head = [dict({"case": cid}, **{k: (by_id.get(cid) or {}).get(k) for k in ("band", "scored", "waited_s", "aged")})
            for cid in capped(eligible, 5)[0]]
    return {"bands": by_band, "head_bands": head, "from": "store",
            "unranked": sum(1 for cid in eligible if (by_id.get(cid) or {}).get("ranked_by") in (None, "unranked")),
            "signals": ("read" if priority.current() is not None
                        else f"the stored bands — {priority.STATE['signals_error']}")}


_WAITING = ("pending", "exhausted")
_ENDED = ("served", "unserved", "superseded")


def _gen(text: str) -> int:
    """A request's generation when no task text makes it: the digest of what identifies the ask."""
    return int(hashlib.sha256(text.encode("utf-8")).hexdigest()[:8], 16)


def _agent_uids() -> dict:
    """The agent accounts' uids (`iris_enrich.agent_uids`), asked once per sweep; the last answer stands when
    iris-mcp cannot say, or holds none yet (it restarted): an account does not change its uid."""
    got = iris_enrich.agent_uids()
    uids = got.get("uids") if isinstance(got, dict) and not got.get("error") else None
    uids = {k: int(v) for k, v in (uids or {}).items() if k in task_kind.AGENTS and str(v).isdigit()}
    if uids:
        _REQUESTS["uids"] = uids
    _REQUESTS["known"] = bool(uids)
    return _REQUESTS["uids"]


def _requester(cid: int, tid: int, budget: list) -> dict | None:
    """Who opened and last updated task `tid` (`iris_enrich.task_requester`), or None when this sweep's detail
    reads are spent: the request is recorded on a later sweep, attributed."""
    if budget[0] <= 0:
        return None
    budget[0] -= 1
    got = iris_enrich.task_requester(int(cid), int(tid))
    return got if isinstance(got, dict) else {"error": repr(got)}


def _record_request(cid: int, row: dict) -> bool:
    got = iris_enrich.record_request(int(cid), dict(row, queue_pos=max(int(_STATE.get("max_open_cid") or 0),
                                                                        int(cid))))
    if isinstance(got, dict) and (got.get("recorded") or got.get("already")):
        if got.get("recorded"):
            log.info("[bridge] case %s: request %s recorded (%s %s → %s, %s)", cid, got.get("request_id"),
                     row.get("source"), row.get("action"), row.get("target_agent"), row.get("state"))
        return bool(got.get("recorded"))
    _STATE["state_write_failed"] += 1
    log.warning("[bridge] case %s: a request could not be recorded (%s) — asked again next sweep", cid,
                got.get("error") if isinstance(got, dict) else got)
    return False


def _asks_on_board(cid: int, tasks: list, q: dict | None, budget: list, home: int = 0) -> int:
    """The analysts' asks on a case's board recorded in the store — on the case, or, for a folded child, on
    its campaign `home` with the child as their provenance (design G10). A redo names a TORA or VERA task of
    THIS board, never one found by id elsewhere: IRIS does not tie a task id to its case on every route. An ask
    code answers itself (containment, an argument TORA and VERA do not take, a task that is no request) is
    recorded unserved. Returns how many were recorded."""
    held = {r.get("request_id") for r in (q or {}).get("requests") or []}
    mine = {int(t["id"]): t for t in tasks if str(t.get("id") or "").isdigit()}
    new = 0
    for tid, t in mine.items():
        ask = task_kind.request(t, _REQUESTS["uids"])
        gen = task_kind.generation(t)
        if not ask or f"{tid}:{gen}" in held:
            continue
        state, code = ("unserved", ask["action"]) if ask["action"] in ("containment", "unknown-arg",
                                                                        "not-a-request") else ("pending", "")
        if ask["action"] == "redo":
            old = mine.get(int(ask["args"]))
            kind = task_kind.is_tora if ask["target"] == "tora" else task_kind.is_vera
            if not (old and task_kind.is_platform(old) and kind(old.get("task_title"))):
                state, code = "unserved", "not-on-case"
        who = _requester(cid, tid, budget)
        if who is None:
            continue
        text = task_kind.normal(t.get("task_title")) + "\n" + str(t.get("task_description") or "")
        new += _record_request(home or cid, {
            "anchor_task_id": tid, "anchor_case_id": cid if home else 0, "generation": gen,
            "source": ask["source"], "target_agent": ask["target"], "action": ask["action"], "args": ask["args"],
            "requester_login": who.get("open_login") or "",
            "attribution": ("task opener" if who.get("open_login")
                            else f"not attributed — {who.get('error') or 'the task names no opener'}"),
            "reason_len": len(text), "reason_sha": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "state": state, "reason_code": code})
    return new


def _reopens(cid: int, tasks: list, q: dict | None, budget: list) -> int:
    """The platform tasks an analyst reopened after the case completed, each a `reopen` request (design G10):
    `task_kind.reopened` against the snapshot the store holds. Not while a run is in flight — the platform
    writes tasks on a completed case only in a run the bridge dispatched. One request per reopen: a task
    reopened again after its request ended is a new one."""
    snap = (q or {}).get("snapshot")
    if not snap or int(cid) in _KIRA_INFLIGHT:
        return 0
    held = [r for r in (q or {}).get("requests") or [] if r.get("source") == "reopen"]
    new = 0
    for t in task_kind.reopened(tasks, snap):
        tid = int(t.get("id") or 0)
        mine = [r for r in held if int(r.get("anchor_task_id") or 0) == tid]
        if not tid or any(r.get("state") not in _ENDED for r in mine):
            continue
        who = _requester(cid, tid, budget)
        if who is None:
            continue
        before, now = t.get("snapshot_updated_by"), who.get("update_uid")
        moved = before is not None and now is not None and now != before
        title = t.get("task_title")
        new += _record_request(cid, {
            "anchor_task_id": tid, "generation": _gen(f"reopen:{tid}:{len(mine)}"), "source": "reopen",
            "target_agent": "tora" if task_kind.is_tora(title) else "vera",
            "action": "investigate" if task_kind.is_phase(title) else "redo", "args": str(tid),
            "requester_login": who.get("update_login") or "" if moved else "",
            "attribution": ("reopened in the task's form" if moved else
                            "unknown — a status changed on the board, which IRIS does not attribute (U8)"
                            if before is not None else
                            "unknown — the completed snapshot holds no updater to compare (U8)"),
            "state": "pending"})
    return new


def _unfold_request(cid: int, umbrella: int) -> None:
    """A folded child an analyst reopened (G6 `unfolded`) is asked to be investigated on its own (design G10)."""
    _record_request(cid, {"anchor_task_id": 0, "generation": _gen(f"unfolded:{cid}:{umbrella}"), "source": "reopen",
                          "target_agent": "kira", "action": "investigate-separately",
                          "args": f"left incident #{int(umbrella)}", "requester_login": "",
                          "attribution": "unknown — IRIS does not attribute a case reopen", "state": "pending"})


def _assigned(by_id: dict) -> None:
    """A case with no record is recorded `kind=manual` first, its tenant from its IRIS customer —
    a customer bound to no tenant leaves it unserved, said once. Owner changed back and forth, or a task
    assigned to Kira, asks again."""
    if not _REQUESTS["uids"]:
        return
    got = iris_enrich.assigned_cases()
    if not isinstance(got, dict) or got.get("error"):
        log.warning("[bridge] the cases assigned to an agent could not be read (%s) — none recorded this sweep",
                    got.get("error") if isinstance(got, dict) else got)
        return
    _REQUESTS["unverified"] = list(got.get("unverified") or [])
    for role, rows in sorted((got.get("by_agent") or {}).items()):
        uid = _REQUESTS["uids"].get(role)
        for row in rows if uid else []:
            cid = int(row.get("case_id") or 0)
            gen = _gen(f"assigned:{cid}:{uid}")
            q = by_id.get(cid)
            if not cid or f"0:{gen}" in {r.get("request_id") for r in (q or {}).get("requests") or []}:
                continue
            if q is None:
                if cid not in _MANUAL_ASKED and _manual_record(cid, [{
                        "anchor_task_id": 0, "source": "assigned_case", "target_agent": role, "action": "assigned",
                        "requester_login": row.get("opened_by") or "", "reason_code": "customer-unbound"}]):
                    _MANUAL_ASKED.add(cid)
                continue
            _record_request(cid, {
                "anchor_task_id": 0, "generation": gen, "source": "assigned_case", "target_agent": role,
                "action": {"kira": "replan", "tora": "tora-only", "vera": "deep-dive"}[role],
                "args": f"owner {role}", "requester_login": row.get("opened_by") or "",
                "attribution": "case opener — who set the owner is not read (U27)", "state": "pending"})


def _settle_requests(cid: int, tasks: list, q: dict | None) -> None:
    """What a case's waiting requests became since they were recorded: an ask whose task is gone from the
    board, or no longer an open request, is superseded; one dispatched to a run that ended without an answer
    goes back to waiting, counted (Kira received it); one waiting while the case's request runs of the day are
    spent is marked `exhausted`, once."""
    reqs = (q or {}).get("requests") or []
    asks = {int(t["id"]) for t in tasks if str(t.get("id") or "").isdigit()
            and task_kind.request(t, _REQUESTS["uids"])}
    sources = ("addressed_task", "grammar") if _REQUESTS["known"] else ("grammar",)
    gone = [r["request_id"] for r in reqs if r.get("state") in _WAITING and r.get("source") in sources
            and not r.get("anchor_case_id") and int(r.get("anchor_task_id") or 0) not in asks]
    if gone:
        iris_enrich.request_state(cid, gone, "superseded", reason_code="task-gone")
    lost = [r for r in reqs if r.get("state") == "dispatched"]
    if lost and int(cid) not in _KIRA_INFLIGHT and _STATE.get("kira_running_read"):
        log.warning("[bridge] case %s: request(s) %s were dispatched to a run that ended without answering them — "
                    "an analyst's waits again", cid, [r["request_id"] for r in lost])
        forecast.hand_back(cid, lost, iris_enrich.request_state)
    spent = [r["request_id"] for r in reqs if r.get("state") == "pending"]
    if spent and not (q or {}).get("requested"):
        iris_enrich.request_state(cid, spent, "exhausted", reason_code="exhausted")


def _snapshot(cid: int, tasks: list) -> None:
    """The board at the case's first COMPLETE and its Final Incident Report note, written once as the store's
    `completed_snapshot` (design G10): a platform task Done here and open later is an analyst's reopen."""
    got = iris_enrich._find_note_id_or_error(int(cid), iris_enrich.FINAL_REPORT_NOTE)
    snap = dict(task_kind.snapshot(tasks), final_report_note=got.get("id") if isinstance(got, dict) else None)
    _transition(cid, iris_enrich.COMPLETED_SNAPSHOT, "", json.dumps(snap, sort_keys=True))


def _requests_health() -> dict:
    """/health `requests`: the open cases' requests as the store held them at this sweep's queue read, and
    the asks no row could be written for."""
    out = {"pending": 0, "accepted": 0, "served": 0, "unserved": 0, "exhausted": 0, "superseded": 0,
           "agent_uids_known": bool(_REQUESTS["known"]),
           "by_source": {s: 0 for s in ("addressed_task", "grammar", "reopen", "assigned_case", "tag")}}
    for e in (_PQ_LAST.get("by_id") or {}).values():
        for r in e.get("requests") or []:
            st = r.get("state")
            if st == "superseded":
                out["superseded"] += 1
                continue
            out["accepted"] += 1
            out["by_source"][r.get("source")] = out["by_source"].get(r.get("source"), 0) + 1
            out["served" if st == "served" else "unserved" if st == "unserved" else "pending"] += 1
            out["exhausted"] += int(st == "exhausted")
    for said in _REQUESTS["unrecorded"].values():
        for r in said:
            out["accepted"] += 1
            out["unserved"] += 1
            out["by_source"][r.get("source")] = out["by_source"].get(r.get("source"), 0) + 1
    if _REQUESTS.get("unverified"):
        out["owner_filter_unverified"] = list(_REQUESTS["unverified"])
    return out


def _reconcile_window(cases: list) -> list:
    """The sweep's walk order: Kira's queue as the store ordered it (`_pq_queue`), then the open cases it
    holds no record of, which are never dispatched. Above BRIDGE_RECONCILE_CASES the window rotates over that
    order, so every open case is still visited across sweeps even when cases past their attempts fill a window."""
    by_id = {int(c.get("case_id") or c.get("id") or 0): c for c in cases if isinstance(c, dict)}
    ordered = [by_id[cid] for cid in _PQ_LAST["order"] if cid in by_id]
    held = set(_PQ_LAST["order"])
    ordered += [c for cid, c in by_id.items() if cid not in held]
    cap = max(1, BRIDGE_RECONCILE_CASES)
    if len(ordered) <= cap:
        _STATE["reconcile_cursor"] = 0
        return ordered
    start = _STATE.get("reconcile_cursor", 0) % len(ordered)
    _STATE["reconcile_cursor"] = (start + cap) % len(ordered)
    return (ordered[start:] + ordered[:start])[:cap]


def _lane_order(cases: list) -> list:
    """The walk with the swarm lane's cases first when its turn is due — after the cases an analyst
    asked to run, which the store already puts first — so the slot that frees is its; the walk otherwise."""
    if priority.swarm_turn(_LANE_RUNS, time.time(), False):
        return cases
    by_id = _PQ_LAST["by_id"]

    def first(c):
        q = by_id.get(int(c.get("case_id") or c.get("id") or 0)) or {}
        return 0 if q.get("requested") else 1 if priority.lane(q) == priority.SWARM_LANE else 2
    return sorted(cases, key=first)


_SWEEP_WAIT = {"why": ""}


def _sweep_waits() -> str:
    """Why this sweep takes no step, "" when it runs: this bridge can make no stamp now (`decision_stamp.cannot`:
    iris-mcp on another build or not heard yet, no policy revision). Steps of the sweep change the store, IRIS or
    the cache first and stamp after (a reopen's kept apart, a confirmed incident's links, the links of a case whose
    index was lost): taken while no stamp can be made they would not be asked again, so none is taken, and each
    waits where the store, IRIS or the queue holds it. iris-mcp's build is asked at the start of every sweep, one
    read: no sweep starts through an iris-mcp replaced since the consumer last asked, and a bridge whose consumer
    does not run still hears it. An ask that is not answered leaves what was heard before. Each change is said
    once."""
    _writer_build()
    why = decision_stamp.cannot()
    if why != _SWEEP_WAIT["why"]:
        _SWEEP_WAIT["why"] = why
        if why:
            log.warning("[bridge] reconcile sweep WAITS: no decision stamp can be made (%s). No case is dispatched, "
                        "no decision applied and no refused link asked again until one can", why)
        else:
            log.warning("[bridge] reconcile sweep runs again: a decision stamp can be made")
    if why:
        _STATE["sweep_waited"] += 1
    return why


def _reconcile_open_cases_once() -> int | None:
    """For each OPEN case, drive it to completion — never drop one:
      • an analyst's request          → recorded once; the case is P1 and runs for its requests alone
                                        (design G9, G10), its automatic budget untouched.
      • no `aletheia` task            → never orchestrated → dispatch Kira.
      • has tasks, agents finished    → COMPLETE (all agent tasks Done + `concluded` stored) → skip; its
                                        board the first time is the snapshot a reopen is read against.
      • has tasks, actively worked    → a task is In-Progress this sweep → leave it alone.
      • has tasks, idle + unfinished  → a run that ended with agent tasks open (its interim analysis,
                                        phases a fold brought after a conclusion) or stalled mid-run
                                        (crash / stale image / LLM outage) → re-queued at the back of its
                                        band and Kira dispatched again, BRIDGE_KIRA_MAX_ATTEMPTS runs in all;
                                        then `exhausted`, the case an analyst's. A run that wrote its interim
                                        analysis runs again only when something is new since it
                                        (`iris_enrich.rerun_due`); otherwise `exhausted` at once,
                                        `no_new_information`. Idempotent: `create_task`
                                        reuses same-title tasks and notes upsert, so no duplication.
    One sweep at a time: None when another is running (`POST /reconcile` answers `busy`). Run through `_sweep` only,
    which takes no step while this bridge can make no stamp."""
    if not _SWEEP_LOCK.acquire(blocking=False):
        log.info("[bridge] a reconcile sweep is already running — this one is not started")
        return None
    try:
        _cases = iris_enrich.open_cases_or_error()
        open_cases = _cases.get("rows") if isinstance(_cases, dict) and not _cases.get("error") else _cases
        if not isinstance(open_cases, list):
            _STATE["sweep_skipped"] = _STATE.get("sweep_skipped", 0) + 1
            n = _STATE["sweep_skipped"]
            log.warning("[bridge] open_cases_or_error returned %s, not a list of rows — NO case orchestrated this "
                        "cycle (%d consecutive skip%s): %.200r",
                        type(open_cases).__name__, n, "" if n == 1 else "s", open_cases)
            return 0
        if _STATE.get("sweep_skipped"):
            log.warning("[bridge] reconcile sweep RECOVERED after %d consecutive skip(s)",
                        _STATE["sweep_skipped"])
        _STATE["sweep_skipped"] = 0
        now = time.monotonic()
        _sync_slots_with_kira(now)
        open_ids = {int(c.get("case_id") or c.get("id") or 0) for c in open_cases}
        for cid in [c for c in _INPROGRESS_SEEN if c not in open_ids]:
            _INPROGRESS_SEEN.pop(cid, None)
        for cid in [c for c in _DUPLICATES_DIRTY if c not in open_ids]:
            _DUPLICATES_DIRTY.pop(cid, None)
        n = 0
        seeded = 0
        stepped_aside: list = []
        gave_up: dict = {}
        grown: list = []
        correlated = 0
        finished = 0
        copied = 0
        eligible: list = []
        waiting: list = []
        lane_held: list = []
        group_seen: dict = {}
        pending = {"group_settling": 0, "group_lagging": 0, "unread": 0, "dispatched": 0}
        _LANE_HELD.clear()
        _STATE["max_open_cid"] = max((int(c.get("case_id") or c.get("id") or 0) for c in open_cases if isinstance(c, dict)), default=0)
        _agent_uids()
        if not _pq_queue(open_cases):
            return 0
        _lifecycle()
        _apply_decisions()
        _late_carry()
        _link_all_sweep()
        _assigned(_PQ_LAST["by_id"])
        lookups = [BRIDGE_REQUESTER_LOOKUPS]
        for cid in [c for c in _REQUEST_RUNS if c not in _KIRA_INFLIGHT]:
            _REQUEST_RUNS.discard(cid)
        for case in _lane_order(_reconcile_window(open_cases)):
            cid = case.get("case_id") or case.get("id")
            if not cid:
                continue
            cid = int(cid)
            q = _PQ_LAST["by_id"].get(cid)
            camp = _umbrella_of(cid)
            if camp and camp != cid:
                if (q or {}).get("lifecycle") == "superseded":
                    _finish_fold(cid, camp)
                kids = iris_enrich.case_tasks_or_error(cid)
                if not kids.get("error"):
                    _asks_on_board(cid, kids.get("rows") or [], _PQ_LAST["by_id"].get(camp), lookups, home=camp)
                continue
            try:
                _confirmed(cid, q)
            except Exception as e:                               # noqa: BLE001 — asked again next sweep
                log.warning("[bridge] case %s: whether its verdict confirmed it was not read (%r)", cid, e)
            board = iris_enrich.case_tasks_or_error(cid)
            if board.get("error"):
                _STATE["board_unreadable"] += 1
                pending["unread"] += 1
                log.warning("[bridge] case %s SKIPPED this cycle — its task board could not be read "
                            "(%s). Re-dispatching on an unreadable board would re-run agents that may "
                            "already have finished.", cid, board["error"])
                continue
            tasks = board.get("rows") or []
            aletheia = [t for t in tasks if task_kind.is_platform(t)]
            if _is_campaign_case(cid):
                _render_members(cid, time.monotonic())
            _render_duplicates(cid, time.monotonic())
            if q is not None:
                if _asks_on_board(cid, tasks, q, lookups) + _reopens(cid, tasks, q, lookups):
                    continue
                _settle_requests(cid, tasks, q)
                if q.get("requested") and cid not in _KIRA_INFLIGHT:
                    asked = [r["request_id"] for r in q.get("requests") or []
                             if r.get("state") in _WAITING][:BRIDGE_REQUESTS_PER_RUN]
                    owners = {r.get("target_agent") for r in q.get("requests") or []
                              if r.get("request_id") in asked and r.get("source") == "assigned_case"}
                    if owners:
                        iris_enrich.grant_case_access(cid, sorted(owners | {"kira"}))
                    eligible.append(cid)
                    if _dispatch_kira(cid, {}, str(q.get("tenant_id") or ""), q, requests=asked):
                        _STATE["reconciled"] += 1
                        n += 1
                    else:
                        waiting.append({"case_id": cid, "iris_epoch": q["iris_epoch"]})
                    continue
                if q.get("requests_waiting") or cid in _REQUEST_RUNS:
                    continue
            swarm_lane = priority.lane(q) == priority.SWARM_LANE
            cover, early = {"grew": False, "uncovered": [], "actions": 0, "unknown": ""}, None
            if (q or {}).get("concluded_any") and not swarm_lane:
                try:
                    early = _case_record(cid) if cid not in _KIND or _is_campaign_case(cid) else None
                    if _is_campaign_case(cid):
                        cover = regrowth.growth(q, (early or {}).get("members"), cid)
                except _Unread as e:
                    cover = {"grew": None, "uncovered": None, "unknown": f"its record could not be read ({e})"}
            if cover["unknown"]:
                _STATE["state_unread"] += 1
                pending["unread"] += 1
                log.warning("[bridge] case %s SKIPPED this cycle — whether a case joined the incident since its last "
                            "run could not be read (%s)", cid, cover["unknown"])
                continue
            grew = bool((q or {}).get("concluded_any")) and (cid in _GROUP_UNREAD or bool(cover["grew"]))
            left = cover["uncovered"] or []
            if left and (q["attempts"] >= BRIDGE_KIRA_MAX_ATTEMPTS or q["exhausted"]):
                grown.append(cid)
            if aletheia:
                complete = _case_complete(q, aletheia) and not grew and not left and not cover["actions"]
                rest = (q or {}).get("copy_left") or {}
                asked = (cid, str((q or {}).get("dispatch_id") or ""), str(rest.get("transition_id") or ""))
                copying = bool(complete and rest and _STATE.get("kira_running_read")
                               and cid not in (_STATE.get("kira_running") or []) and copied < BRIDGE_COPY_PER_SWEEP)
                if finished < BRIDGE_FINISH_PER_SWEEP and asked not in _CONCLUSION_SEEN and (
                        copying or not complete and task_kind.agent_work_done(aletheia, iris_enrich.TASK_DONE)):
                    finished += 1
                    copied += copying
                    _CONCLUSION_SEEN.add(asked)
                    got = iris_enrich.finish_conclusion(cid)
                    if isinstance(got, dict) and got.get("pending") and got.get("concluded") and not complete:
                        log.info("[bridge] case %s: the conclusion run %s stored was finished from the store",
                                 cid, got.get("run_id"))
                        complete = True
                    made = got.get("copy") if isinstance(got, dict) else None
                    if isinstance(made, dict):
                        log.log(logging.INFO if made.get("done") else logging.WARNING,
                                "[bridge] case %s: the IOC/Asset/Timeline copy of run %s %s", cid, got.get("run_id"),
                                "is finished" if made.get("done") else
                                f"is not finished — {made.get('written', 0)} written, left {made.get('left') or '-'}, "
                                f"unreadable {made.get('unreadable') or '-'}, error {made.get('error') or '-'}; "
                                f"store row {made.get('transition_id') or rest.get('transition_id') or '-'}")
                if complete:
                    if q is not None and q.get("snapshot") is None:
                        _snapshot(cid, aletheia)
                    _KIRA_INFLIGHT.pop(cid, None)
                    forecast.ask(cid, q, _case_record, iris_enrich.run_books, _record_request)
                    continue
                if _reap_stale_inprogress(cid, aletheia):
                    continue
            if cid in _KIRA_INFLIGHT:
                pending["dispatched"] += 1
                continue
            try:
                rec = early if early is not None else _case_record(cid)
            except _Unread as e:
                _STATE["state_unread"] += 1
                pending["unread"] += 1
                log.warning("[bridge] case %s SKIPPED this cycle — its record could not be read (%s)", cid, e)
                continue
            if rec and rec.get("kind") in ("manual", "tuning"):
                continue
            alert = rec["alert"] if rec else None
            tenant = rec["tenant_id"] if rec else ""
            if rec:
                _say_named_tenant(cid, str(case.get("case_name") or ""), tenant)
            unreadable = not alert
            if unreadable:
                alert = {}
            if not aletheia and seeded < BRIDGE_SEED_BACKFILL:
                try:
                    iris_enrich.seed_playbook_tasks(cid, alert)
                    seeded += 1
                except Exception as e:  # noqa: BLE001 — best-effort; never block the sweep
                    log.info("[bridge] reconcile checklist seed failed for case %s (%r)", cid, e)
            if unreadable:
                _unrecorded(cid, tasks)
                continue
            if correlated < BRIDGE_CORRELATE_BACKFILL \
                    and not cache.get_json(cache.cache_key("case:ents", cid)):
                correlated += 1
                if _is_campaign_case(cid):
                    _index_on_umbrella(tenant, cid, [] if _KIND.get(cid) == "campaign"
                                       else incident_keys.entities(alert), _event_s(alert))
                else:
                    try:
                        tri = (rec or {}).get("triage") or {}
                        _maybe_campaign(tenant, alert, cid, _escalated({"triage": tri.get("state"),
                                                                        "verdict": tri.get("verdict")}), replay=True)
                        if not cache.get_json(cache.cache_key("case:ents", cid)):
                            cache.set_json(cache.cache_key("case:ents", cid), [], grouping_policy.current().campaign_chain_ttl_s)
                    except Exception as e:  # noqa: BLE001 — best-effort; never block the sweep
                        log.info("[bridge] reconcile correlation failed for case %s (%r)", cid, e)
            q = _PQ_LAST["by_id"].get(cid)
            if q is None:
                _STATE["state_unread"] += 1
                pending["unread"] += 1
                log.warning("[bridge] case %s SKIPPED this cycle — Kira's queue holds no entry for it", cid)
                continue
            if cid not in _PQ:
                _PQ[cid] = priority.entry(alert)
            if int(q.get("group_leader") or 0) and _group_held(cid, q, group_seen):
                continue
            if _group_settling(cid):
                _STATE["link_group_settling"] += 1
                pending["group_settling"] += 1
                continue
            if cid in _GROUP_UNREAD and cid in _GROUP_LAGGING | group_seen.get("_lagging", set()):
                pending["group_lagging"] += 1
                continue
            missed = {"uncovered": left, "actions": cover["actions"]}
            if q["attempts"] >= BRIDGE_KIRA_MAX_ATTEMPTS or q["exhausted"]:
                stepped_aside.append(cid)
                gave_up[cid] = q.get("exhausted_reason") or "attempt_cap"
                if not q["exhausted"]:
                    _exhaust(cid, q, aletheia, {"reason": "attempt_cap", **missed})
                elif regrowth.restate(*missed.values(), _UNCOVERED_SAID.get(cid), q.get("exhausted_record")):
                    _exhaust(cid, q, aletheia, dict(q.get("exhausted_record") or {}, **missed), again=True)
                continue
            tried = q["attempts"]
            if tried and not q["requeued"] and not grew:
                due = iris_enrich.rerun_due(cid) if q.get("interim") is not None else {}
                if not isinstance(due, dict) or due.get("error"):
                    _STATE["state_unread"] += 1
                    pending["unread"] += 1
                    log.warning("[bridge] case %s SKIPPED this cycle — whether anything is new since its last run "
                                "could not be read (%s)", cid, due.get("error") if isinstance(due, dict) else due)
                    continue
                if due.get("rerun") is False:
                    stepped_aside.append(cid)
                    gave_up[cid] = str(due.get("reason") or "")
                    grown += [cid] if left else []
                    _exhaust(cid, q, aletheia, dict(due, **missed))
                    continue
                _record_requeue(cid, tried, aletheia, q, (rec or {}).get("verdict"), due.get("new"))
            eligible.append(cid)
            if swarm_lane and _is_campaign_case(cid):
                _swarm_report(cid)
            if _dispatch_kira(cid, alert, tenant, q):
                _STATE["reconciled"] += 1
                n += 1
                _GROUP_UNREAD.discard(cid)
            elif cid in _LANE_HELD:
                lane_held.append((cid, alert, tenant, q))
            else:
                waiting.append({"case_id": cid, "iris_epoch": q["iris_epoch"]})
        for cid, alert, tenant, q in lane_held:
            if len(_KIRA_INFLIGHT) >= BRIDGE_KIRA_MAX_INFLIGHT:
                break
            if _dispatch_kira(cid, alert, tenant, q, idle=True):
                _LANE_HELD.pop(cid, None)
                _STATE["reconciled"] += 1
                n += 1
                _GROUP_UNREAD.discard(cid)
        _STATE["kira_exhausted"] = len(stepped_aside)
        _STATE["grown_unconcluded"] = len(grown)
        _GROUP_LAGGING.clear()
        _GROUP_LAGGING.update(group_seen.get("_lagging", ()))
        _PQ_LAST["waiting"] = waiting
        pending["group_waiting"] = len(group_seen.get("_waiting", ()))
        _STATE["queue"] = {"eligible": len(eligible), "head": capped(eligible, 5)[0], "pending": pending,
                           "swarm_lane": {"held": len(_LANE_HELD), "held_head": capped(sorted(_LANE_HELD), 5)[0],
                                          "held_why": sorted(set(_LANE_HELD.values())),
                                          "runs_last_hour": sum(1 for at, ln in _LANE_RUNS if ln == priority.SWARM_LANE
                                                                and time.time() - at < 3600),
                                          "every": grouping_policy.current().swarm_lane_every,
                                          "per_hour": grouping_policy.current().swarm_lane_per_hour},
                           "exhausted": sorted(stepped_aside),
                           "exhausted_why": {str(c): gave_up[c] for c in sorted(gave_up)},
                           "sweep_s": round(time.monotonic() - now, 1), "at": int(time.time()),
                           **_pq_health(eligible)}
        _STATE["requests"] = _requests_health()
        return n
    finally:
        _SWEEP_LOCK.release()


def _sweep() -> int | None:
    """One reconcile sweep (`_reconcile_open_cases_once`), the one way it is run: none while this bridge can make no
    stamp (`_sweep_waits`), 0."""
    return 0 if _sweep_waits() else _reconcile_open_cases_once()


def _reconcile_loop() -> None:
    priority.refresh()
    while True:
        time.sleep(BRIDGE_RECONCILE_SECS)
        try:
            _sweep()
        except Exception as e:
            log.warning("[bridge] reconcile sweep error: %r", e)
        try:
            if not decision_stamp.cannot():
                _retry_links()
            _retry_kb_moves()
        except Exception as e:                                   # noqa: BLE001 — what waits stays queued
            log.warning("[bridge] refused links not asked again this sweep (%r)", e)


app = FastAPI(title="cep-iris-bridge")


@app.get("/health")
async def health():
    return {"status": "ok", "role": "cep-iris-bridge", "cache_backend": cache.backend(),
            "declarations": last_good.status(), "content": content.status(), **_STATE,
            "build_wait": decision_stamp.build_wait(),
            "iris_alerts": dict(_STATE["iris_alerts"])}


@app.post("/reconcile")
def _reconcile_route():
    n = _sweep()
    wait = _SWEEP_WAIT["why"]
    return {"busy": True} if n is None else {"reconciled": n, **({"waiting": wait} if wait else {})}


@app.on_event("startup")
def _start():
    decision_stamp.start("cep-iris-bridge")
    decision_stamp.writer_awaited("iris-mcp", "no alert is consumed, no sweep runs and no grouping decision is made; "
                                              "alerts wait in Kafka")
    threading.Thread(target=_consumer, daemon=True).start()
    threading.Thread(target=_ueba_consumer, daemon=True).start()
    threading.Thread(target=data_path.loop, args=(_STATE, _kafka_conf(GROUP)), name="data-path", daemon=True).start()
    threading.Thread(target=_reconcile_loop, daemon=True).start()


if __name__ == "__main__":
    import uvicorn
    content.start()
    uvicorn.run(app, host="0.0.0.0", port=8080)
