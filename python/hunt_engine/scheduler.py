"""Hunt scheduler — long-running service.

Loads every YAML under /etc/aletheia/hunts at startup, registers cron
triggers via APScheduler. On each fire:
  1. resolve tenant scope (all → list_tenants(), or explicit list);
  2. for each tenant: run hunt SQL through `runner.execute`;
  3. store every row it returned as a lead in soc.hunt_leads (`leads.write`), whatever its severity;
  4. for each finding (a row of severity 3 and up): emit it as an alert on `soc-hunt-alerts`
     (`iris_writer.emit`) — the bridge opens, folds and dispatches its case, as it does every pillar's;
  5. append a row to soc.hunt_runs (`_record_run`), which says which hunts ran and how.

A FastAPI app exposes /health and POST /trigger/{hunt_name} for manual
runs (Sprint 9 HITL "NEEDS_HUNT" verdict triggers this).
"""
from __future__ import annotations

import datetime as dt
import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Annotated

from apscheduler.executors.pool import ThreadPoolExecutor
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import FastAPI, HTTPException, Query

from hunt_engine import ch, entity_graph, iris_writer, runner, topology
from hunt_engine import leads as leads_store

log = logging.getLogger("aletheia.hunt.scheduler")
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

HUNTS_DIR    = Path(os.getenv("HUNTS_DIR", "/etc/aletheia/hunts"))
RETRO_HUNT_CRON = os.getenv("RETRO_HUNT_CRON", "0 3 * * *")

HUNT_MAX_CONCURRENCY = int(os.getenv("HUNT_MAX_CONCURRENCY", "2"))
scheduler = BackgroundScheduler(
    timezone="UTC",
    executors={"default": ThreadPoolExecutor(max_workers=HUNT_MAX_CONCURRENCY)},
    job_defaults={"misfire_grace_time": None})
app       = FastAPI(title="Aletheia Hunt Scheduler")
HUNTS:    dict[str, dict] = {}
RAN = {"started": time.time(), "ok_at": None, "operations": {}}


RUN_COLUMNS = ("ts", "hunt_name", "hunt_title", "tenant_id", "mode", "status", "findings", "error",
               "mitre_tactics", "mitre_techniques", "outcomes", "leads_written", "leads_failed", "leads_error")


def _record_run(hunt: dict, tenant: str, findings: int, status: str,
                err: str | None = None, mode: str = "live", outcomes: dict | None = None,
                leads: dict | None = None) -> None:
    leads = leads or {}
    row = (dt.datetime.now(dt.timezone.utc), hunt["name"], hunt.get("title") or "", tenant, mode, status,
           int(findings), err or "",
           [str(t) for t in hunt.get("mitre_tactics") or []], [str(t) for t in hunt.get("mitre_techniques") or []],
           {str(k): int(v) for k, v in (outcomes or {}).items()},
           int(leads.get("written") or 0), int(leads.get("failed") or 0), str(leads.get("error") or ""))
    try:
        ch.client().insert("soc.hunt_runs", [row], column_names=RUN_COLUMNS)
    except Exception as e:
        log.warning("[record] hunt-run record for %s/%s was NOT stored (%r) — this run will read "
                    "as never having happened", hunt.get("name"), tenant, e)


_FIRING: dict = {}
_FIRING_LOCK = threading.Lock()


def _fire(hunt_name: str, mode: str = "live",
          ingest_days: int | None = None, horizon_days: int | None = None) -> dict:
    with _FIRING_LOCK:
        busy = _FIRING.get(hunt_name)
        if busy is None:
            _FIRING[hunt_name] = {"mode": mode, "since": dt.datetime.utcnow().isoformat() + "Z"}
    if busy is not None:
        log.info("[hunt %s] %s run skipped: a %s run started %s is still in flight", hunt_name, mode,
                 busy["mode"], busy["since"])
        return {"hunt": hunt_name, "skipped": f"a {busy['mode']} run started {busy['since']} is still in flight"}
    try:
        return _fire_once(hunt_name, mode, ingest_days, horizon_days)
    finally:
        with _FIRING_LOCK:
            _FIRING.pop(hunt_name, None)


def _fire_once(hunt_name: str, mode: str = "live",
               ingest_days: int | None = None, horizon_days: int | None = None) -> dict:
    hunt = HUNTS[hunt_name]
    tenants = hunt.get("tenants", ["all"])
    enum_error = None
    if tenants == ["all"] or "all" in tenants:
        try:
            tenants = runner.list_tenants(mode, ingest_days)
        except Exception as e:
            log.error("[hunt %s] list_tenants failed: %r", hunt_name, e)
            enum_error = str(e)
            tenants = []
    if enum_error is not None:
        _record_run(hunt, "-", 0, "error",
                    err=f"tenant enumeration failed, no tenant was hunted: {enum_error}",
                    mode=mode)
    summary = {"hunt": hunt_name, "mode": mode, "tenants_considered": len(tenants),
               "tenants_run": 0, "findings": 0, "leads": 0, "leads_failed": 0, "deduped": 0, "emitted": 0,
               "errors": 1 if enum_error else 0,
               "outcomes": dict.fromkeys(iris_writer.FINDING_OUTCOMES, 0)}
    if enum_error:
        summary["last_error"] = f"list_tenants: {enum_error}"[:300]
    for tenant in tenants:
        outcomes = dict.fromkeys(iris_writer.FINDING_OUTCOMES, 0)
        leads = {"written": 0, "failed": 0}
        found = 0
        try:
            rows = runner.execute(hunt, tenant, mode, ingest_days, horizon_days)
            summary["tenants_run"] += 1
            try:
                leads["written"] += leads_store.write(hunt, tenant, rows, mode)
            except Exception as e:                               # noqa: BLE001
                leads["failed"] += len(rows)
                leads["error"] = f"{tenant}: {e!r}"[:300]
                log.error("[hunt %s] tenant=%s: %d lead(s) NOT stored: %r", hunt_name, tenant, len(rows), e)
            findings = sorted((r for r in rows if r["severity_id"] >= 3 and not hunt.get("operations")), key=iris_writer._dedup_ts)
            found = len(findings)
            for i, f in enumerate(findings):
                try:
                    if iris_writer.is_duplicate(hunt, f, mode):
                        outcomes["deduped"] += 1
                        continue
                    rendered_sql = runner.render_sql(hunt, tenant, mode, ingest_days, horizon_days)
                    outcomes[iris_writer.emit(hunt, f, rendered_sql, mode=mode)] += 1
                except Exception as e:
                    outcomes[iris_writer.failure_outcome(e)] += 1
                    outcomes["not_processed"] += found - i - 1
                    raise
            _record_run(hunt, tenant, found, "ok", mode=mode, outcomes=outcomes, leads=leads)
            if mode == "live":
                RAN["ok_at"] = time.time()
        except Exception as e:
            log.exception("[hunt %s] tenant=%s mode=%s failed", hunt_name, tenant, mode)
            _record_run(hunt, tenant, found, "error", err=str(e), mode=mode, outcomes=outcomes, leads=leads)
            summary["errors"] += 1
            summary.setdefault("last_error", f"{tenant}: {e!r}"[:300])
        summary["findings"] += found
        summary["leads"] += leads["written"]
        summary["leads_failed"] += leads["failed"]
        for k, v in outcomes.items():
            summary["outcomes"][k] += v
    summary["deduped"] = summary["outcomes"]["deduped"] + summary["outcomes"]["deduped_at_emit"]
    summary["emitted"] = summary["outcomes"]["emitted"]
    if hunt_name in RAN["operations"] and mode == "live" and not summary["errors"] + summary["leads_failed"]:
        RAN["operations"][hunt_name] = time.time()
    log.info("[hunt %s] DONE %s", hunt_name, summary)
    return summary


def _fire_all_retro(ingest_days: int | None = None, horizon_days: int | None = None) -> dict:
    """Retro sweep — run EVERY hunt windowed on ingest_ts (backfill). Scheduled daily
    (RETRO_HUNT_CRON) and exposed at POST /retro for a one-off after an onboarding backfill."""
    log.info("[retro] sweep start — %d hunts (ingest_days=%s horizon_days=%s)",
             len(HUNTS), ingest_days, horizon_days)
    out = {"mode": "retro", "hunts": {}}
    unwindowed = sorted(n for n, h in HUNTS.items() if "{{ window }}" not in str(h.get("sql") or ""))
    if unwindowed:
        log.info("[retro] skipped — no {{ window }} to put on ingest time: %s", ", ".join(unwindowed))
    for name in [n for n in HUNTS if n not in unwindowed]:
        out["hunts"][name] = _fire(name, "retro", ingest_days, horizon_days)
    for name in [n for n, h in out["hunts"].items() if h.get("skipped")]:
        out["hunts"][name] = _fire(name, "retro", ingest_days, horizon_days)
    busy = sorted(n for n, h in out["hunts"].items() if h.get("skipped"))
    hs = [h for h in out["hunts"].values() if not h.get("skipped")]
    out["emitted"] = sum(h["emitted"] for h in hs)
    out["summary"] = {
        "hunts": len(out["hunts"]),
        "skipped_no_window": unwindowed,
        "skipped_in_flight": busy,
        "tenants_considered_max": max((h.get("tenants_considered", 0) for h in hs), default=0),
        "hunts_that_ran": sum(1 for h in hs if h.get("tenants_run", 0) > 0),
        "hunts_with_errors": sum(1 for h in hs if h.get("errors", 0) > 0),
        "findings": sum(h["findings"] for h in hs),
        "leads": sum(h["leads"] for h in hs),
        "leads_failed": sum(h["leads_failed"] for h in hs),
        "emitted": out["emitted"],
        "finding_outcomes": {k: sum(h["outcomes"][k] for h in hs)
                             for k in iris_writer.FINDING_OUTCOMES},
    }
    _why = {k: v for k, v in out["summary"]["finding_outcomes"].items() if v and k != "emitted"}
    if out["summary"]["findings"] > out["emitted"]:
        out["summary"]["not_emitted_because"] = _why
    if out["summary"]["hunts_that_ran"] == 0:
        out["summary"]["note"] = (
            "no hunt reached a tenant — retro windows on ingest_ts; check that soc.events_all has "
            "rows with a recent ingest_ts (and see 'last_error' on the hunts that errored)")
        log.warning("[retro] sweep reached NO tenant — %s", out["summary"]["note"])
    for name, h in out["hunts"].items():
        if h.get("last_error"):
            log.warning("[retro] %s errored: %s", name, h["last_error"])
    log.info("[retro] sweep done — %s", out["summary"])
    return out


_retro_lock = threading.Lock()
_RETRO: dict = {"running": False, "started": None, "finished": None,
                "source": None, "summary": None, "error": None}


def _retro_start(ingest_days: int | None = None, horizon_days: int | None = None,
                 source: str = "cron") -> bool:
    """Take the sweep slot and run it on a background thread. False if one is already in flight.

    The slot is taken HERE, not inside the thread: acquiring after the caller has been told 'started'
    would report a sweep that never began."""
    if not _retro_lock.acquire(blocking=False):
        return False
    _RETRO.update(running=True, started=dt.datetime.utcnow().isoformat() + "Z",
                  finished=None, source=source, summary=None, error=None)

    def _body() -> None:
        try:
            _RETRO["summary"] = _fire_all_retro(ingest_days, horizon_days)["summary"]
        except Exception as e:                      # noqa: BLE001 — a failed sweep must not kill the thread silently
            _RETRO["error"] = repr(e)
            log.exception("[retro] sweep failed")
        finally:
            _RETRO.update(running=False, finished=dt.datetime.utcnow().isoformat() + "Z")
            _retro_lock.release()

    threading.Thread(target=_body, name="retro-sweep", daemon=True).start()
    return True


def _load_hunts() -> None:
    if not HUNTS_DIR.is_dir():
        log.error("HUNTS_DIR not found: %s", HUNTS_DIR)
        return
    for p in sorted(HUNTS_DIR.glob("*.yaml")):
        if p.name.startswith("_"):
            continue
        try:
            h = runner.load(p)
            HUNTS[h["name"]] = h
            if h.get("operations"):
                RAN["operations"].setdefault(h["name"], 0.0)
            scheduler.add_job(_fire, CronTrigger.from_crontab(h["schedule"]),
                              args=[h["name"]], id=h["name"],
                              max_instances=1, coalesce=True)
            log.info("[load] %s @ %s", h["name"], h["schedule"])
        except Exception as e:
            log.error("[load] %s skipped: %r", p, e)


@app.get("/health")
def health():
    from _common import cache as _cache
    from agents import content
    return {"status": "ok", "hunts_loaded": len(HUNTS),
            "scheduler_running": scheduler.running, **RAN,
            "cache_backend": _cache.backend(), "content": content.status()}


@app.post("/trigger/{hunt_name}")
def trigger(hunt_name: str):
    if hunt_name not in HUNTS:
        raise HTTPException(404, detail="unknown hunt")
    return _fire(hunt_name)


@app.post("/retro", status_code=202)
def retro(ingest_days: int | None = None, horizon_days: int | None = None):
    """Start an ingest-time retro sweep across ALL hunts and return immediately.

    It used to run the sweep inside the request. That is minutes to tens of minutes — every hunt's
    query over the lake, one after another — so every caller needed a read timeout large enough for
    a workload that grows, and when the guess was wrong the client reported a failure while the sweep
    carried on in the pod. Now the duration is the server's business and the client asks
    `/retro/status`; no timeout has to be guessed anywhere.

    `ingest_days` widens the arrival window (default RETRO_INGEST_LOOKBACK_DAYS); `horizon_days` =
    only events older than this (event time) count as backfill (default RETRO_LIVE_HORIZON_DAYS)."""
    if not _retro_start(ingest_days, horizon_days, source="api"):
        raise HTTPException(409, detail={
            "error": "a retro sweep is already running",
            "started": _RETRO["started"], "source": _RETRO["source"]})
    return {"accepted": True, "started": _RETRO["started"], "hunts": len(HUNTS),
            "poll": "/retro/status"}


@app.get("/retro/status")
def retro_status():
    """Whether a sweep is in flight, and the summary of the last one that finished."""
    out = dict(_RETRO)
    if out["running"] and out["started"]:
        started = dt.datetime.fromisoformat(out["started"].rstrip("Z"))
        out["elapsed_s"] = int((dt.datetime.utcnow() - started).total_seconds())
    return out


@app.post("/retro/{hunt_name}")
def retro_one(hunt_name: str, ingest_days: int | None = None, horizon_days: int | None = None):
    if hunt_name not in HUNTS:
        raise HTTPException(404, detail="unknown hunt")
    return _fire(hunt_name, "retro", ingest_days, horizon_days)


@app.get("/hunts")
def list_hunts():
    return [{"name": n, "title": h["title"], "schedule": h["schedule"]}
            for n, h in HUNTS.items()]


def _read_or_503(what: str, read, *args, **kwargs):
    """The read's answer, or 503 carrying the error — never an empty answer in its place."""
    try:
        return read(*args, **kwargs)
    except Exception as e:                                    # noqa: BLE001 — any read fault
        log.warning("[api] %s read FAILED: %r", what, e)
        raise HTTPException(503, detail=f"{what} unreadable: {e!r}"[:500]) from e


TenantId = Annotated[str, Query(min_length=1)]


@app.get("/entity/neighbors")
def entity_neighbors(entity: str, tenant_id: TenantId):
    return {"entity": entity, "tenant_id": tenant_id,
            "neighbors": _read_or_503("entity graph", entity_graph.neighbors, tenant_id, entity)}


@app.post("/topology/case")
def topology_case(alert: dict):
    return topology.case_topology(alert)


def main() -> int:
    from agents import content
    content.start()
    _load_hunts()
    try:
        scheduler.add_job(lambda: _retro_start(source="cron"),
                          CronTrigger.from_crontab(RETRO_HUNT_CRON),
                          id="_retro_sweep", max_instances=1, coalesce=True)
        log.info("[load] retro sweep @ %s", RETRO_HUNT_CRON)
    except Exception as e:
        log.error("[load] retro sweep registration failed: %r", e)
    scheduler.start()
    log.info("[scheduler] started, hunts=%d (+ retro sweep)", len(HUNTS))
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
    return 0


if __name__ == "__main__":
    sys.exit(main())
