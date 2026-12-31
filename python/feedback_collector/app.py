"""S9.2 — the HITL feedback collector.

`case_sweep` polls IRIS for closed cases that carry an analyst's verdict and
hands each to `process_close`, which routes the verdict through:

    - qdrant_writer.write_outcome  (the knowledge store's record, then its Qdrant index point)
    - sigma_scorer.update          (a named skip until the rule lifecycle has a store, OSR-1)
    - score_weight_nudger.nudge    (Pillar 2 weight learning)
    - case_outcomes.write          (the FP ledger, ClickHouse soc.case_outcomes)

The AI-vs-analyst matrix is the FP ledger's (`soc.ai_agreement`): each row carries the analyst's verdict beside the
AI's. TORA reports its triage verdict here (`POST /tora-verdict`, signed), and an alert its gate turned away
becomes its ledger row then, as no case will carry it.

`POST /iris/case-closed` takes the same payload under a shared-secret HMAC;
nothing in IRIS calls it (see case_sweep).

The knowledge store's API is here too (`/kb/…`): this service is the store's one writer of adjudicated
records already, it holds the database's application credential, and no new always-on service is needed for a
store written a few times a minute. It listens on its own port (`KB_PORT`, `kb_api`), and nothing else does, so the
NetworkPolicy's allowlist on that port is who may reach `/kb/*`. Agents hold no credential to the database. A proposal is
inert, so it is unsigned. A read is not inert, since one crossing tenants is a leak: `kb_access` asks the read credential
and takes the tenant from the case before any store is asked. A step that raises or ends trust is signed, and the reviewer
it names is recorded as NOT verified, because a signature proves the caller, not the name.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hmac
import hashlib
import json
import logging
import os
import re
import time
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request

from feedback_collector import (case_outcomes, case_sweep, kb_access, qdrant_writer, retrieval, sigma_scorer,
                                score_weight_nudger, tuning)
from _common import cache, decision_stamp, detection_proposal, knowledge, secret_env, tora_verdict, utc
from _common.metrics import counter

log = logging.getLogger("aletheia.feedback.app")
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

WEBHOOK_SECRET = secret_env.declared("IRIS_WEBHOOK_SECRET")
if not WEBHOOK_SECRET:
    log.error("[feedback] IRIS_WEBHOOK_SECRET is empty or a template placeholder — every signed "
              "request (webhook, containment approval) is refused until it is declared")
DEFAULT_HUNT   = os.getenv("DEFAULT_NEEDS_HUNT_NAME", "dormant_account_burst")
IDEMPOTENCY_TTL_S = int(os.getenv("HITL_IDEMPOTENCY_TTL_S", "86400"))
IDEM_CLAIM_S = int(os.getenv("HITL_IDEMPOTENCY_CLAIM_S", "300"))

VALID_TAGS = set(case_sweep.VALID_TAGS)

SWEEP_INTERVAL_S = int(os.getenv("HITL_SWEEP_INTERVAL_S", "900"))
TUNING_INTERVAL_S = int(os.getenv("TUNING_INTERVAL_S", "86400"))
TUNING_FIRST_S = int(os.getenv("TUNING_FIRST_S", "600"))
KB_EXPIRE_INTERVAL_S = int(os.getenv("KB_EXPIRE_INTERVAL_S", "3600"))
WRITER_BUILD_REREAD_S = 60.0
KB_PORT = 8081

_EVENTS = counter("feedback_events_total", "HITL feedback events", ["verdict", "result"])
_SWEEPS = counter("feedback_sweeps_total", "HITL reconcile sweeps", ["result"])
for _r in ("ok", "error"):
    _SWEEPS.labels(_r).inc(0)

app = FastAPI(title="Aletheia Feedback Collector")
kb_api = FastAPI(title="Aletheia Knowledge API")
_KB_SERVER = None


@app.on_event("startup")
def _startup():
    if not WEBHOOK_SECRET:
        log.error("[feedback] IRIS_WEBHOOK_SECRET is UNSET — every webhook will be "
                  "rejected 401 (fail-closed). Set the secret to enable the HITL loop.")
    if not case_outcomes.configured():
        log.error("[feedback] the FP ledger is OFF: %s", case_outcomes.UNCONFIGURED)
    if SWEEP_INTERVAL_S > 0:
        asyncio.create_task(_sweep_loop())
        log.info("[feedback] reconcile sweep every %ds (nothing in IRIS calls /iris/case-closed; "
                 "the sweep is what drives Qdrant memory, the FP ledger and the weight nudger)",
                 SWEEP_INTERVAL_S)
    else:
        log.warning("[feedback] HITL_SWEEP_INTERVAL_S=0 — nothing will drive the HITL loop, so "
                    "agent memory, rule scoring and weight nudging stay frozen")
    asyncio.create_task(_writer_loop())
    if TUNING_INTERVAL_S > 0:
        asyncio.create_task(_tuning_loop())
    else:
        log.warning("[feedback] TUNING_INTERVAL_S=0 — no tuning proposal is made; POST /tuning still runs one")
    if not knowledge.configured():
        log.error("[feedback] the knowledge store cannot be reached: %s. No adjudicated close is stored or indexed "
                  "until it can; each is retried", knowledge.UNCONFIGURED)
    if not secret_env.declared(knowledge.READ_SECRET_ENV):
        log.error("[feedback] %s is unset or a template placeholder: every read of the knowledge store is refused",
                  knowledge.READ_SECRET_ENV)
    if not secret_env.declared(detection_proposal.SECRET_ENV):
        log.error("[feedback] %s is unset or a template placeholder: every detection VERA proposes is refused",
                  detection_proposal.SECRET_ENV)
    if not secret_env.declared(tora_verdict.SECRET_ENV):
        log.error("[feedback] %s is unset or a template placeholder: every verdict TORA reports is refused, and "
                  "no alert its gate turns away reaches the FP ledger", tora_verdict.SECRET_ENV)
    if KB_EXPIRE_INTERVAL_S > 0:
        asyncio.create_task(_kb_expiry_loop())


async def _sweep_loop() -> None:
    """Poll IRIS forever. Runs the sync sweep off the event loop so a slow IRIS never blocks
    /health — this pod's readiness probe is what a kubelet restarts it on."""
    while True:
        await asyncio.sleep(SWEEP_INTERVAL_S)
        try:
            res = await asyncio.to_thread(case_sweep.sweep, process_close)
            if res.get("error"):
                raise RuntimeError(res["error"])
            _SWEEPS.labels("ok").inc()
        except Exception as e:                              # noqa: BLE001 — the loop must outlive one bad pass
            _SWEEPS.labels("error").inc()
            log.warning("[feedback] sweep pass failed: %r", e)


async def _writer_loop() -> None:
    """Hear iris-mcp's build with the store's readiness, every WRITER_BUILD_REREAD_S: iris-mcp writes the collector's
    one grouping decision, the weekly [TUNING] case, and refuses a stamp of another build. `decision_stamp.writer_heard`
    keeps what was heard for /health's `build_wait` and says each change once; an ask that fails says nothing."""
    from agents import iris_enrich
    while True:
        try:
            decision_stamp.writer_heard("iris-mcp", await asyncio.to_thread(iris_enrich.case_state_ready))
        except Exception as e:                              # noqa: BLE001 (asked again; what was heard stands)
            log.warning("[feedback] iris-mcp's build was not asked: %r", e)
        await asyncio.sleep(WRITER_BUILD_REREAD_S)


async def _tuning_loop() -> None:
    """The proposals, once a day, off the event loop. A failed run is said and run again the next day."""
    await asyncio.sleep(TUNING_FIRST_S)
    while True:
        await asyncio.to_thread(tuning.run)
        await asyncio.sleep(TUNING_INTERVAL_S)


def _kb_expire_once() -> int:
    """Move what is past its `valid_until` to `expired`, in every tenant holding a record, and bring the index up to the
    store: what ended leaves it, or its point keeps taking a slot in every search until a rebuild. A tenant whose index
    could not be reached is said and asked again next pass."""
    moved = 0
    for tenant in knowledge.tenants_known():
        moved += len(knowledge.expire_due(tenant))
        try:
            qdrant_writer.reindex(tenant)
        except knowledge.KnowledgeError as e:
            log.warning("[feedback] tenant %s's index was not brought up to its store: %s", tenant, e)
    return moved


async def _kb_expiry_loop() -> None:
    while True:
        await asyncio.sleep(KB_EXPIRE_INTERVAL_S)
        try:
            moved = await asyncio.to_thread(_kb_expire_once)
            if moved:
                log.info("[feedback] %d knowledge record(s) expired", moved)
        except Exception as e:                              # noqa: BLE001 — the loop must outlive one bad pass
            log.warning("[feedback] the knowledge expiry pass failed: %r", e)


def _verify_sig(body: bytes, sig: str | None) -> bool:
    if not WEBHOOK_SECRET or not sig:
        return False
    expected = hmac.new(WEBHOOK_SECRET.encode(), body,
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)


def _trigger_hunt(case: dict) -> dict:
    """`NEEDS_HUNT` → fire the analyst's chosen hunt, or the configured default. `{"ok": …}`.

    C42. This POSTed and then logged "fired %s" without reading the status, so a rejected trigger
    read exactly like a fired one. The rejection is not hypothetical: the hunt name comes from
    `case["needs_hunt"]`, lifted verbatim out of the alert the case's record holds by `case_sweep` and
    validated nowhere, and `hunt_engine.scheduler` answers 404 for any name not in `HUNTS` —
    including a hunt whose yaml failed to load, which `_load_hunts` drops with only a `log.error`.
    A rejected trigger never reaches `_fire`, so unlike an in-hunt failure it leaves no
    hunt-run record either: nothing anywhere records that the analyst's explicit request
    for a retro hunt was dropped."""
    hunt = case.get("needs_hunt") or case.get("hunt") or DEFAULT_HUNT
    try:
        r = httpx.post(f"http://hunt-engine.aletheia.svc.cluster.local:8080/trigger/{hunt}",
                       timeout=10)
    except Exception as e:
        log.warning("[hunt-trigger] %r requested for alert=%s could not be reached: %r — the "
                    "analyst's NEEDS_HUNT is DROPPED and nothing else records it",
                    hunt, case.get("alert_id"), e)
        return {"ok": False, "hunt": hunt, "err": repr(e)}
    if r.status_code >= 400:
        log.warning("[hunt-trigger] hunt-engine REFUSED %r (HTTP %s): %s — the analyst's NEEDS_HUNT "
                    "is DROPPED. A 404 means the name is not in HUNTS: either it is not in hunts/, "
                    "or its yaml failed to load (the engine logs '[load] … skipped').",
                    hunt, r.status_code, r.text)
        return {"ok": False, "hunt": hunt, "status": r.status_code, "err": r.text}
    log.info("[hunt-trigger] fired %s for alert=%s", hunt, case.get("alert_id"))
    return {"ok": True, "hunt": hunt}


@app.get("/health")
def health():
    from agents import content
    return {"status": "ok", "role": "feedback-collector", "iris_alerts": dict(case_sweep.ALERTS),
            "kb_reads": kb_access.counts(), "content": content.status(), "build_wait": decision_stamp.build_wait(),
            "kb_api": {"port": KB_PORT, "listening": bool(_KB_SERVER is not None and _KB_SERVER.started)}}


def process_close(payload: dict) -> dict[str, Any]:
    """Route ONE analyst verdict to every learning sink. The whole of the HITL loop.

    Split out of the HTTP handler because the webhook is not what drives this — nothing in IRIS
    sends one, so `case_sweep` polls for closed cases and calls this directly. Both entries share the
    Redis idempotency key, which is what makes a repeated sweep free: a case already processed
    returns `{"deduped": true}` without touching a rule, a weight or a vector.

    THE ANALYST'S DECISION WINS. One learning event per (case, alert), and what it teaches is the
    verdict the analyst holds NOW. The same verdict read again — on the next sweep, or through
    another channel (the Outcome, then the note) — changes nothing. A DIFFERENT verdict on an alert
    already learned is a CORRECTION, returned as `corrected`: each sink moves from the verdict it
    holds to the new one, so the case still counts once. Kept at the old verdict, a reopened FP → TP
    case would stay recalled by TORA as a false positive and counted against its rule.
    """
    verdict_tag = str(payload.get("verdict_tag", "")).upper()
    if verdict_tag not in VALID_TAGS:
        _EVENTS.labels(verdict_tag or "empty", "bad_tag").inc()
        raise ValueError(f"verdict_tag must be one of {sorted(VALID_TAGS)}")

    case        = payload.get("case", {})
    alert_id    = case.get("alert_id") or payload.get("alert_id")
    tenant_id   = str(case.get("tenant_id") or payload.get("tenant_id") or "").strip()
    iris_case_id = payload.get("iris_case_id") or case.get("iris_case_id")
    contributors = case.get("contributors") or {}
    if not tenant_id:
        _EVENTS.labels(verdict_tag, "deferred").inc()
        log.warning("[feedback] case=%s %s NOT learned this sweep: the close names no tenant_id (its "
                    "alert could not be read) — retried on the next sweep", iris_case_id, verdict_tag)
        return {"deferred": "no tenant_id", "verdict_tag": verdict_tag, "iris_case_id": iris_case_id}

    idem_key = cache.cache_key("hitl_seen", str(iris_case_id), str(alert_id))
    prior = cache.get_json(idem_key)
    prior = prior if isinstance(prior, dict) else None
    _now = time.time()
    moved = dict((prior or {}).get("moved") or {})
    if prior is None:
        durable = _applied(iris_case_id)
        if "error" in durable:
            return _deferred(verdict_tag, iris_case_id, durable["error"])
        was, held = durable["alerts"].get(str(alert_id), ""), {}
        part = (durable.get("pending") or {}).get(str(alert_id))
        if part:
            was, held = part["was"], {k: part["verdict"] for k in part["held"]}
        elif was == verdict_tag:
            return _deduped(verdict_tag, iris_case_id, durable=True)
        if part and "nudge" in part["held"]:
            if isinstance(part.get("nudged"), dict):
                moved["nudge"] = part["nudged"]
        elif str(alert_id) in durable["nudged"]:
            moved["nudge"] = durable["nudged"][str(alert_id)]
    elif prior.get("done"):
        if prior.get("verdict") == verdict_tag:
            return _deduped(verdict_tag, iris_case_id)
        was, held = str(prior.get("verdict") or ""), {}
    else:
        if (_now - float(prior.get("claimed_at") or 0)) < IDEM_CLAIM_S:
            log.info("[feedback] case=%s %s claimed %.0fs ago and not finished — leaving it to that "
                     "attempt", iris_case_id, verdict_tag, _now - float(prior.get("claimed_at") or 0))
            return {**_deduped(verdict_tag, iris_case_id), "in_flight": True}
        was, held = str(prior.get("was") or ""), dict(prior.get("held") or {})
    corrected = bool(was) and was != verdict_tag
    if held:
        log.info("[feedback] resuming case=%s %s — sinks already moved: %s", iris_case_id,
                 verdict_tag, ",".join(f"{k}={v}" for k, v in sorted(held.items())))
    if corrected:
        log.warning("[feedback] case=%s alert=%s: CORRECTION %s → %s — the analyst's current verdict "
                    "replaces the one learned", iris_case_id, alert_id, was, verdict_tag)

    def _marker(done: bool, claimed_at: float) -> None:
        cache.set_json(idem_key, {"done": done, "verdict": verdict_tag, "was": was, "held": held,
                                  "moved": moved, "claimed_at": claimed_at},
                       ttl_s=IDEMPOTENCY_TTL_S)

    _marker(False, _now)
    out: dict[str, Any] = {"verdict_tag": verdict_tag,
                            "alert_id": alert_id,
                            "tenant_id": tenant_id}
    if corrected:
        out["corrected"] = {"from": was, "to": verdict_tag}

    def _sink(name: str, fn) -> None:
        """Move one sink from the verdict it holds to `verdict_tag`, unless it already holds it.

        `fn` gets the verdict the sink holds — "" when it never learned this alert — which is what a
        non-idempotent sink undoes. `ok: False` without `permanent` leaves the sink where it was, so
        the next sweep retries exactly it; the sinks report failure without raising. `permanent` is
        a state no retry can change, and retrying it would keep the close from ever finishing — a
        loop, not a repair."""
        holds = held.get(name, was)
        if holds == verdict_tag:
            out[name] = {"ok": True, "skipped": f"already holds {verdict_tag}"}
            return
        try:
            res = fn(holds)
        except Exception as e:                                   # noqa: BLE001
            out[name] = {"ok": False, "err": str(e)}
            return
        out[name] = res if isinstance(res, dict) else {"ok": True, "result": res}
        if out[name].get("ok", True) or out[name].get("permanent"):
            held[name] = verdict_tag
            if "applied" in out[name]:
                moved[name] = out[name]["applied"]

    def _outstanding() -> list:
        return sorted(k for k, v in out.items()
                      if isinstance(v, dict) and v.get("ok") is False and not v.get("permanent"))

    _sink("qdrant", lambda _holds: qdrant_writer.write_outcome(
        tenant_id, alert_id or f"case-{iris_case_id}", case, verdict_tag,
        iris_case_id=iris_case_id,
        observed_case_id=payload["member_case_id"] if "member_case_id" in payload else iris_case_id))

    ledger = case_outcomes.configured()
    if ledger:
        _sink("outcome", lambda _holds: case_outcomes.write([case_outcomes.row(payload, verdict_tag)]))

    rule_id = case.get("rule_id")
    if rule_id and ledger and held.get("outcome", was) != verdict_tag:
        out["sigma"] = {"ok": False, "err": "waits on the FP ledger write of this verdict"}
    elif rule_id:
        _sink("sigma", lambda _holds: sigma_scorer.update(rule_id, verdict_tag))

    if contributors:
        _sink("nudge", lambda holds: score_weight_nudger.nudge(
            contributors, verdict_tag, undo=holds, applied=moved.get("nudge")))

    if verdict_tag == "NEEDS_HUNT":
        _sink("hunt_trigger", lambda _holds: _trigger_hunt(case))

    if not _outstanding():
        _sink("durable", lambda _holds: _mark_feedback_applied(
            iris_case_id, alert_id, verdict_tag,
            sorted(k for k, v in held.items() if v == verdict_tag), moved.get("nudge")))

    outstanding = _outstanding()
    if outstanding:
        _marker(False, 0)
        landed = sorted(k for k, v in held.items() if v == verdict_tag)
        if any(k in landed for k in _ONCE_SINKS):
            rec = _mark_feedback_applied(iris_case_id, alert_id, verdict_tag, landed,
                                         moved.get("nudge"), pending={"was": was, "held": landed})
            if not rec.get("ok"):
                log.warning("[feedback] case=%s alert=%s: the in-progress record did not land (%s) — "
                            "if the Redis key is lost before the retry, %s run again", iris_case_id,
                            alert_id, rec.get("err"), ",".join(k for k in landed if k in _ONCE_SINKS))
        _EVENTS.labels(verdict_tag, "partial").inc()
        out["retry_pending"] = outstanding
        log.warning("[feedback] %s case=%s PARTIAL — %s did not land and will be retried on the "
                    "next sweep (landed: %s). The sweep still counts this case as processed; "
                    "`retry_pending` on the return is the honest signal.",
                    verdict_tag, iris_case_id, ",".join(outstanding),
                    ",".join(sorted(k for k, v in held.items() if v == verdict_tag)) or "none")
        return out
    _marker(True, _now)
    _EVENTS.labels(verdict_tag, "corrected" if corrected else "processed").inc()
    log.info("[feedback] %s — %s", verdict_tag, json.dumps(out, default=str))
    return out


_APPLIED_VERDICT = re.compile(r"\*\*Verdict:\*\*\s*`([A-Z_]+)`")
_APPLIED_ALERT = re.compile(r"^- `([^`]+)`(?: `([A-Z_]+)`)?(?: nudged `([^`]*)`)?(?: counted)?$", re.M)
_APPLIED_CORRECTION = re.compile(r"^- `[^`]+` `[A-Z_]+` → `[A-Z_]+`[^\n]*$", re.M)
_APPLIED_PENDING = re.compile(r"^\* `([^`]+)` `([A-Z_]*)` → `([A-Z_]+)` held `([a-z_,]*)`(?: nudged `([^`]*)`)?(?: counted)?$", re.M)
_ONCE_SINKS = ("nudge", "hunt_trigger")


def _applied(case_id) -> dict:
    """What the case's feedback note says was learned — the durable half of the idempotency key.

    `{"alerts": {alert id: verdict in force}, "nudged": {alert id: what its nudge moved},
    "history": [correction lines]}`, or `{"error": why}` when the note could not be read or says
    nothing it can be read as. Per ALERT, like the Redis key: a campaign's members are closed under the
    umbrella's case id. A note without per-alert verdicts holds every alert under its one
    `**Verdict:**`. An alert with no readable `nudged` record is absent from `nudged`: its move is then
    not reversed, because what it moved is unknown.

    UNREADABLE IS NOT "NEVER LEARNED". Read as absent, one failed read after the Redis key has gone
    would learn the case a second time, and move the weights twice for one incident."""
    if not str(case_id).isdigit():
        return {"alerts": {}, "nudged": {}, "history": []}
    from agents import iris_enrich
    try:
        got = iris_enrich.note_body_or_error(int(case_id), iris_enrich.FEEDBACK_APPLIED_NOTE)
    except Exception as e:                                   # noqa: BLE001
        return {"error": f"note read raised {e!r}"[:300]}
    if not isinstance(got, dict) or got.get("error"):
        return {"error": str(got.get("error") if isinstance(got, dict) else got)[:300]}
    if got.get("absent") is True:
        return {"alerts": {}, "nudged": {}, "history": []}
    body = got.get("body")
    if not isinstance(body, str) or not body.strip():
        return {"error": "the note is on the case but came back empty"}
    m = _APPLIED_VERDICT.search(body)
    alerts, nudged = {}, {}
    for alert, verdict, record in _APPLIED_ALERT.findall(body):
        verdict = verdict or (m.group(1) if m else "")
        if verdict not in VALID_TAGS:
            return {"error": f"the note lists alert {alert!r} under no verdict it can be read as"}
        alerts[alert] = verdict
        try:
            record = json.loads(record) if record else None
        except ValueError:
            record = None
        if isinstance(record, dict):
            nudged[alert] = record
    pending = {}
    for alert, was, verdict, held, record in _APPLIED_PENDING.findall(body):
        try:
            record = json.loads(record) if record else None
        except ValueError:
            record = None
        pending[alert] = {"was": was, "verdict": verdict, "held": [x for x in held.split(",") if x],
                          "nudged": record if isinstance(record, dict) else None}
    if not alerts and not pending:
        return {"error": "the note is on the case and names no alert"}
    return {"alerts": alerts, "nudged": nudged,
            "history": _APPLIED_CORRECTION.findall(body), **({"pending": pending} if pending else {})}


def _deduped(verdict: str, case_id, durable: bool = False) -> dict:
    """A close already learned under the verdict read now."""
    _EVENTS.labels(verdict, "deduped").inc()
    log.info("[feedback] case=%s already learned as %s%s", case_id, verdict,
             " (durable note; the Redis marker had gone)" if durable else "")
    out = {"deduped": True, "verdict_tag": verdict, "iris_case_id": case_id}
    if durable:
        out["durable"] = True
    return out


def _deferred(verdict: str, case_id, why: str) -> dict:
    """Nothing learned THIS sweep: whether the close was already learned is unknown. Counted by the
    sweep on its own, because it is neither a close processed nor one deduplicated."""
    _EVENTS.labels(verdict, "deferred").inc()
    log.warning("[feedback] case=%s %s NOT learned this sweep — its feedback note could not be "
                "read (%s), and without it a close already learned would be counted a second time",
                case_id, verdict, why)
    return {"deferred": why, "verdict_tag": verdict, "iris_case_id": case_id}


def _mark_feedback_applied(case_id, alert_id, verdict_tag: str, sinks, nudged=None,
                           pending: dict | None = None) -> dict:
    """Write the verdict now in force for this alert, what its nudge moved (`nudged`) and the
    correction that put it there, onto the case — the durable half of the idempotency key.
    `{"ok": …}`, run as a sink.

    Rebuilt from the note it READ, never from a guess: written over an unreadable note it would drop
    every other alert the case has learned, and the next sweep would learn them all again."""
    if not str(case_id).isdigit():
        return {"ok": True, "skipped": "no case id to hold the note"}
    from agents import iris_enrich
    now = _applied(case_id)
    if "error" in now:
        return {"ok": False, "err": f"the note could not be read, so it was not rewritten: "
                                    f"{now['error']}"}
    alerts, history = dict(now["alerts"]), list(now["history"])
    pend = dict(now.get("pending") or {})
    if pending is not None:
        pend[str(alert_id)] = {"was": pending.get("was") or "", "verdict": verdict_tag,
                               "held": sorted(pending.get("held") or ()), "nudged": nudged}
        records, lines = dict(now["nudged"]), []
    else:
        pend.pop(str(alert_id), None)
        before = alerts.get(str(alert_id), "")
        if before and before != verdict_tag:
            history.append(f"- `{alert_id}` `{before}` → `{verdict_tag}` at "
                           f"{dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
        alerts[str(alert_id)] = verdict_tag
        records, lines = {**now["nudged"], str(alert_id): nudged}, []
    for a, v in sorted(alerts.items()):
        record = json.dumps(records[a], sort_keys=True) if isinstance(records.get(a), dict) else ""
        lines.append(f"- `{a}` `{v}`" + (f" nudged `{record}`" if record and "`" not in record else ""))
    plines = []
    for a, q in sorted(pend.items()):
        rec = json.dumps(q["nudged"], sort_keys=True) if isinstance(q.get("nudged"), dict) else ""
        plines.append(f"* `{a}` `{q['was']}` → `{q['verdict']}` held `{','.join(q['held'])}`"
                      + (f" nudged `{rec}`" if rec and "`" not in rec else ""))
    body = (f"**Verdict:** `{verdict_tag}`\n\n**Alerts applied:**\n" + ("\n".join(lines) or "none")
            + ("\n\n**In progress** (these sinks hold the new verdict; the rest are retried):\n"
               + "\n".join(plines) if plines else "")
            + ("\n\n**Corrections:**\n" + "\n".join(history) if history else "")
            + f"\n\n**Sinks:** {', '.join(sorted(sinks)) or 'nothing'}\n")
    if iris_enrich.add_note(int(case_id), iris_enrich.FEEDBACK_APPLIED_NOTE, body) is not True:
        return {"ok": False, "err": "the note write was not confirmed — once the Redis key expires "
                                    "this close would be learned again"}
    return {"ok": True}


@app.post("/iris/case-closed")
async def case_closed(request: Request,
                      x_iris_signature: str | None = Header(default=None)):
    """Kept for a signed caller that does not exist today. IRIS v2.4.27's webhook module ships
    disabled and sends only static headers, so it cannot produce this HMAC. If a proxy ever does,
    this path works unchanged; the sweep dedups against it."""
    body = await request.body()
    if not _verify_sig(body, x_iris_signature):
        _EVENTS.labels("unknown", "bad_sig").inc()
        raise HTTPException(401, "invalid signature")
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        _EVENTS.labels("unknown", "bad_json").inc()
        raise HTTPException(400, "body is not valid JSON")
    try:
        return process_close(payload)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/reconcile")
async def reconcile(request: Request,
                    x_iris_signature: str | None = Header(default=None)):
    """Run the sweep now. HMAC-gated for the same reason `/review` is: it moves rule scores and
    threat-score weights, which is privileged even though every input comes from IRIS."""
    body = await request.body()
    if not _verify_sig(body, x_iris_signature):
        raise HTTPException(401, "invalid signature")
    try:
        limit = int(json.loads(body or b"{}").get("max_cases") or 0)
    except (json.JSONDecodeError, ValueError, TypeError):
        limit = 0
    try:
        res = await asyncio.to_thread(case_sweep.sweep, process_close, limit, True)
    except Exception as e:                                  # noqa: BLE001
        _SWEEPS.labels("error").inc()
        raise HTTPException(500, repr(e))
    if res.get("error"):
        _SWEEPS.labels("error").inc()
        raise HTTPException(502, res["error"])
    _SWEEPS.labels("ok").inc()
    return res


@app.post("/tuning")
async def tuning_run(request: Request,
                     x_iris_signature: str | None = Header(default=None)):
    """Run the tuning proposals now: decisions read, proposals made and recorded, and — unless the body says
    `{"present": false}` — the open ones presented in this week's [TUNING] case. HMAC-gated like `/reconcile`:
    it opens a case and writes the proposal record."""
    body = await request.body()
    if not _verify_sig(body, x_iris_signature):
        raise HTTPException(401, "invalid signature")
    try:
        present = json.loads(body or b"{}").get("present")
    except (json.JSONDecodeError, ValueError, AttributeError):
        present = None
    res = await asyncio.to_thread(tuning.run, None, None if present is None else bool(present))
    if res.get("error"):
        raise HTTPException(502, res["error"])
    return res


def _kb_error(e: Exception) -> HTTPException:
    """One store error as its status: a tenant or a step refused, a record this tenant does not hold, a store down."""
    if isinstance(e, knowledge.NotFound):
        return HTTPException(404, str(e))
    if isinstance(e, knowledge.NotATenant):
        return HTTPException(422, str(e))
    if isinstance(e, knowledge.Refused):
        return HTTPException(409, str(e))
    return HTTPException(503, str(e))


_KB_ERRORS = (knowledge.KnowledgeError, knowledge.NotATenant)
_KB_PROPOSED = ("attestation", "valid_until", "review_condition", "source_refs", "case_id", "iris_epoch",
                "indexed_by_writer", "carry")


def _kb_signed(request: Request, body: bytes, signature) -> None:
    """The read credential, before anything of the request is read. HTTP 401, or 503 when this collector holds none."""
    query = request.url.query
    try:
        kb_access.credential(request.method, request.url.path + (f"?{query}" if query else ""), body, signature)
    except kb_access.Refused as e:
        raise HTTPException(e.status, str(e))


async def _kb_tenant(named, case_id=None, *, caseless: bool = True) -> tuple:
    """`(tenant, path)` of a read that carried the credential (`kb_access.tenant_for`), off the event loop: the case's
    record is a round trip to iris-mcp."""
    try:
        return await asyncio.to_thread(kb_access.tenant_for, named, case_id, caseless=caseless)
    except kb_access.Refused as e:
        raise HTTPException(e.status, str(e))


@kb_api.post("/kb/propose")
def kb_propose(payload: dict):
    """A new record or a revision nobody has reviewed: `claimed` or `observed`, never more, so unsigned."""
    try:
        return knowledge.propose(payload.get("tenant_id"), str(payload.get("kind") or ""),
                                 str(payload.get("natural_key") or ""), payload.get("body"),
                                 author=str(payload.get("author") or ""),
                                 **{k: payload[k] for k in _KB_PROPOSED if payload.get(k) is not None})
    except _KB_ERRORS as e:
        raise _kb_error(e)


async def _kb_asked(request: Request, signature: str | None) -> dict:
    """The body of a signed read: the signature first, then what it says."""
    body = await request.body()
    _kb_signed(request, body, signature)
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        raise HTTPException(400, "body is not valid JSON")
    if not isinstance(payload, dict):
        raise HTTPException(400, "body is not a JSON object")
    return payload


@kb_api.post("/kb/retrieve")
async def kb_retrieve(request: Request, x_knowledge_signature: str | None = Header(default=None)):
    """What the store holds that bears on one case: the one call Kira, TORA, VERA and the analyst's note read. Signed, and
    for the tenant the case's record holds; only triage names no case. The answer says which way its tenant was known."""
    payload = await _kb_asked(request, x_knowledge_signature)
    caller = str(payload.get("caller") or "")
    tenant, path = await _kb_tenant(payload.get("tenant_id"), payload.get("case_id"), caseless=caller == kb_access.TRIAGE)
    try:
        got = await asyncio.to_thread(retrieval.retrieve, tenant, payload.get("view"), caller=caller,
                                      case_id=payload.get("case_id"), known_env=payload.get("known_env"))
    except _KB_ERRORS as e:
        raise _kb_error(e)
    return {**got, kb_access.PATH_KEY: path}


@kb_api.post("/kb/changes")
async def kb_changes(request: Request, x_knowledge_signature: str | None = Header(default=None)):
    """The change records whose window touches `since`..`until`, for the tenant the case's record holds: what Kira tells
    announced work by (`agents.change_records.ask`). Signed; a caller that names no case is refused."""
    payload = await _kb_asked(request, x_knowledge_signature)
    tenant, path = await _kb_tenant(payload.get("tenant_id"), payload.get("case_id"), caseless=False)
    since, until = utc.parse(payload.get("since")), utc.parse(payload.get("until"))
    if not since or not until:
        raise HTTPException(422, "name the span: `since` and `until`")
    try:
        got = await asyncio.to_thread(knowledge.changes, tenant, since, until)
    except _KB_ERRORS as e:
        raise _kb_error(e)
    return {"tenant_id": tenant, "records": got, kb_access.PATH_KEY: path}


@kb_api.post("/kb/cases/{case_id}/moved")
async def kb_case_moved(case_id: int, request: Request, x_iris_signature: str | None = Header(default=None)):
    """A fold or a split moved a case: what it concluded is superseded and its records follow the container. Signed: it
    ends trust. The bridge counts a failure and asks again, and the sweep asks of every fold it reads."""
    body = await request.body()
    if not _verify_sig(body, x_iris_signature):
        raise HTTPException(401, "invalid signature")
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        raise HTTPException(400, "body is not valid JSON")
    try:
        done = await asyncio.to_thread(knowledge.supersede_for_case, payload.get("tenant_id"), case_id,
                                       str(payload.get("iris_epoch") or ""), actor=str(payload.get("actor") or ""),
                                       reason=str(payload.get("reason") or ""),
                                       container_case_id=payload.get("container_case_id"))
    except _KB_ERRORS as e:
        raise _kb_error(e)
    return {"superseded": len(done)}


@kb_api.get("/kb/records")
async def kb_list(request: Request, tenant_id: str, kind: str | None = None, attestation: str | None = None,
                  case_id: int | None = None, in_force: bool = False, after: str = "", limit: int = knowledge.PAGE,
                  x_knowledge_signature: str | None = Header(default=None)):
    """One tenant's records at their current revision, a page at a time. Signed; a list for a case takes its record's tenant."""
    _kb_signed(request, b"", x_knowledge_signature)
    tenant, path = await _kb_tenant(tenant_id, case_id)
    try:
        return {"records": await asyncio.to_thread(knowledge.list_records, tenant, kind=kind, attestation=attestation,
                                                   case_id=case_id, in_force=in_force, after=after, limit=limit),
                kb_access.PATH_KEY: path}
    except _KB_ERRORS as e:
        raise _kb_error(e)


@kb_api.get("/kb/records/{record_id}")
async def kb_record(request: Request, record_id: str, tenant_id: str, revision: int | None = None,
                    x_knowledge_signature: str | None = Header(default=None)):
    _kb_signed(request, b"", x_knowledge_signature)
    tenant, path = await _kb_tenant(tenant_id)
    try:
        return {**await asyncio.to_thread(knowledge.read, tenant, record_id, revision), kb_access.PATH_KEY: path}
    except _KB_ERRORS as e:
        raise _kb_error(e)


@kb_api.get("/kb/records/{record_id}/history")
async def kb_history(request: Request, record_id: str, tenant_id: str, x_knowledge_signature: str | None = Header(default=None)):
    _kb_signed(request, b"", x_knowledge_signature)
    tenant, path = await _kb_tenant(tenant_id)
    try:
        return {**await asyncio.to_thread(knowledge.history, tenant, record_id), kb_access.PATH_KEY: path}
    except _KB_ERRORS as e:
        raise _kb_error(e)


_KB_STEPS = {"observe": (knowledge.observe, ("actor", "source_refs")),
             "verify": (knowledge.verify, ("actor", "reviewer", "confirm", "reason", "valid_until")),
             "approve": (knowledge.approve, ("actor", "reviewer", "reason", "valid_until")),
             "revoke": (knowledge.revoke, ("actor", "reason")),
             "supersede": (knowledge.supersede, ("actor", "reason", "by_record_id"))}


@kb_api.post("/kb/records/{record_id}/{step}")
async def kb_step(record_id: str, step: str, request: Request, x_iris_signature: str | None = Header(default=None)):
    """A step up the attestation scale, or one that ends a record. Signed, like `/review`."""
    body = await request.body()
    if not _verify_sig(body, x_iris_signature):
        raise HTTPException(401, "invalid signature")
    if step not in _KB_STEPS:
        raise HTTPException(404, f"no step `{step}`: {', '.join(_KB_STEPS)}")
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        raise HTTPException(400, "body is not valid JSON")
    fn, allowed = _KB_STEPS[step]
    try:
        return await asyncio.to_thread(fn, payload.get("tenant_id"), record_id,
                                       **{k: payload[k] for k in allowed if payload.get(k) is not None})
    except TypeError as e:
        raise HTTPException(400, f"`{step}` needs more than was sent: {e}")
    except _KB_ERRORS as e:
        raise _kb_error(e)


@app.post("/propose-detection")
async def propose_detection(request: Request, x_proposal_signature: str | None = Header(default=None)):
    """Queue an agent's detection for human review: 503 until the rule lifecycle has a store (`rule_proposals`).
    Signed with the proposer's credential, not the reviewer's, and checked first: an unsigned call is still 401."""
    body = await request.body()
    if not detection_proposal.verified(body, x_proposal_signature):
        raise HTTPException(401, "invalid signature")
    from feedback_collector import rule_proposals
    raise HTTPException(503, rule_proposals.UNAVAILABLE)


@app.post("/tora-verdict")
async def tora_verdict_report(request: Request, x_verdict_signature: str | None = Header(default=None)):
    """TORA's triage verdict on one alert: an alert its gate turned away becomes its FP-ledger row
    (`case_outcomes.gate_write`). Signed with TORA's own credential (`_common.tora_verdict`)."""
    body = await request.body()
    if not tora_verdict.verified(body, x_verdict_signature):
        raise HTTPException(401, "invalid signature")
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        raise HTTPException(400, "body is not valid JSON")
    if not isinstance(payload, dict):
        raise HTTPException(400, "body is not a JSON object")
    got = await asyncio.to_thread(case_outcomes.gate_write, payload)
    if got.get("refused"):
        raise HTTPException(422, got["refused"])
    if not got.get("ok"):
        raise HTTPException(503, f"the FP ledger row was NOT written: {got.get('err')}")
    return got


@app.post("/containment-decision")
async def containment_decision(request: Request,
                               x_iris_signature: str | None = Header(default=None)):
    """Record an analyst's APPROVE/REJECT of a containment recommendation.

    Records only. This endpoint holds no containment credential, calls no vendor API and cannot
    isolate anything — `response_actions` renders commands for a human to run and the platform still
    executes none of them. The gap this closes is the AUDIT one: nothing recorded who authorised an
    action against a customer's estate, or that a recommendation was read and refused.

    `analyst` is required and is NOT defaulted to a service account: an unattributed approval is a
    record that looks complete and answers nobody.
    """
    body = await request.body()
    if not _verify_sig(body, x_iris_signature):
        raise HTTPException(401, "signature required — an unauthenticated approval is not an approval")
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        raise HTTPException(400, "body is not valid JSON")
    case_id, decision = payload.get("case_id"), str(payload.get("decision") or "").upper()
    analyst = str(payload.get("analyst") or "").strip()
    if not str(case_id or "").isdigit():
        raise HTTPException(400, "case_id is required")
    if decision not in ("APPROVED", "REJECTED"):
        raise HTTPException(400, "decision must be APPROVED or REJECTED")
    if not analyst:
        raise HTTPException(400, "analyst is required — an unattributed approval is not an approval")
    from agents import iris_enrich
    _action, _why = str(payload.get("action") or ""), str(payload.get("rationale") or "")
    got = await asyncio.to_thread(
        iris_enrich.record_decision,
        int(case_id), _action, decision, analyst, _why,
        iris_enrich.containment_receipt(int(case_id), _action, decision, analyst, _why))
    got = got if isinstance(got, dict) else {"error": f"record_decision answered {got!r}"}
    if got.get("refused"):
        raise HTTPException(502, f"the decision was refused — NOT recorded, nothing was written: "
                                 f"{got['refused']}")
    if not got.get("record_id"):
        raise HTTPException(503 if got.get(iris_enrich.STATE_UNAVAILABLE) else 502,
                            f"the decision was NOT confirmed as recorded ({got.get('error') or got}). "
                            f"Resubmitting is safe: the same decision is recorded once")
    shown = {"note": got.get("note"), "timeline": got.get("timeline")}
    out = {"recorded": True, "case_id": int(case_id), "decision": decision, "analyst": analyst,
           "executed": False, "record_id": got["record_id"], "record": got.get("record"),
           "in_force": got.get("in_force"), **shown}
    unshown = [f"the {what}: {said}" for what, said in (("note", shown["note"]), ("Timeline event", shown["timeline"]))
               if said not in ("written", "already recorded")]
    if unshown:
        out["incomplete"] = (f"{'; '.join(unshown)} ({got.get('why') or 'no reason given'}); the record is kept, "
                             f"and resubmitting shows it once")
    return out


@app.get("/detection-proposals")
def detection_proposals(status: str = "proposed"):
    from feedback_collector import rule_proposals
    raise HTTPException(503, rule_proposals.UNAVAILABLE)


@app.post("/detection-proposals/{rule_id}/review")
async def review_proposal(rule_id: str, request: Request,
                          x_iris_signature: str | None = Header(default=None)):
    body = await request.body()
    if not _verify_sig(body, x_iris_signature):
        raise HTTPException(401, "invalid signature")
    from feedback_collector import rule_proposals
    raise HTTPException(503, rule_proposals.UNAVAILABLE)


if __name__ == "__main__":
    import threading

    import uvicorn

    from agents import content
    decision_stamp.start("feedback-collector")
    decision_stamp.writer_awaited("iris-mcp", "no [TUNING] case is opened; the proposals wait for a later pass")
    content.start()
    _KB_SERVER = uvicorn.Server(uvicorn.Config(kb_api, host="0.0.0.0", port=KB_PORT, lifespan="off", log_config=None))
    threading.Thread(target=_KB_SERVER.run, name="kb-api", daemon=True).start()
    uvicorn.run(app, host="0.0.0.0", port=8080)
