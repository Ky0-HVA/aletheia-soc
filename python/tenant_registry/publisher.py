"""The publisher of `soc-tenant-registry`: the registry's outbox, then the registry itself.

Every `POLL_S` it publishes what the outbox holds, oldest first. Every `REFRESH_S`, and on its first pass, it
publishes the whole registry and then the heartbeat, so a reader that started from any offset holds every record
within one refresh and can tell a loaded table from an empty one. One replica: the outbox keeps a change while
this pod is away, and a second pod finds the pass held and waits.

AT LEAST ONCE, IN ORDER. One partition and one request in flight keep the broker's order the order sent; an
outbox row is marked only after every record of its pass has a delivery report without an error. A pass that
failed is sent again whole, so a record can arrive twice and never out of order.

WHILE THE REGISTRY CANNOT BE READ it keeps refreshing the last state it rendered, signed again at each refresh, so a
reader's records never go stale because PostgreSQL is away; it revokes nothing meanwhile. A publisher that has never
rendered publishes nothing.

Its Redpanda user may write this one topic. Lag is read on its own on every loop turn, also after a failed pass,
and is on `/metrics`, `/health` and in `make tenant-registry-status`, which reads the outbox itself.

IT RECORDS ACTIVATIONS. It reads `record.ACTIVATIONS_TOPIC`, where the normalizer files the
intake's signal of each accepted use of a credential its record says is not activated, and records the first one
(`store.activate`); an offset is committed only after the registry took it, so a registry or a pod that was away
reads it again. The same topic carries each intake pod's `record.REPORTING` signal, sent every
`record.REPORTING_EVERY_S` with no customer traffic needed. The topic has one partition, so having READ a report sent
at T means every signal appended before it was read too: `read_through` is the newest such T (never later than this
pod's clock), and the deadline revokes a credential no use activated only up to it (`store.expire_unactivated`).
Nothing read, a consumer that cannot fetch, or an intake that does not report: nothing is revoked.
"""
from __future__ import annotations

import json
import logging
import math
import os
import threading
import time

from _common.secret_env import declared
from tenant_registry import record, store

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("aletheia.tenant_registry.publisher")

KAFKA = os.getenv("KAFKA_BROKERS", "redpanda.aletheia.svc.cluster.local:9092")
POLL_S = float(os.getenv("TENANT_REGISTRY_POLL_S", "2"))
REFRESH_S = float(os.getenv("TENANT_REGISTRY_REFRESH_S", "60"))
MAX_REFRESH_S = record.MAX_REFRESH_S
DELIVERY_TIMEOUT_S = 30
STALE_S = max(60.0, 10 * POLL_S)

_STATE = {"started": time.time(), "last_ok": None, "last_refresh": None, "last_error": None, "last_error_at": None,
          "passes_ok": 0, "passes_failed": 0, "passes_standby": 0, "records_sent": 0, "pending": None,
          "oldest_pending_s": None, "lag_read_at": None, "lag_error": None, "records": None, "version": None,
          "rendered_at": None, "registry_unreachable_since": None, "snapshot_refreshes": 0}
_SNAPSHOT = {"value": None}
EXPIRE_EVERY_S = 60.0
REPORTERS_KEPT_S = 86400
_ACT = {"read_through": None, "reporters": {}, "reports": 0, "read": 0, "outcomes": {}, "last_error": None,
        "last_error_at": None, "expired": 0, "last_expire": None, "last_expire_error": None}


def _producer():
    from confluent_kafka import Producer
    return Producer({
        "bootstrap.servers": KAFKA,
        "security.protocol": os.getenv("KAFKA_SECURITY_PROTOCOL", "SASL_SSL"),
        "sasl.mechanism": "SCRAM-SHA-256",
        "sasl.username": declared("KAFKA_USER"),
        "sasl.password": declared("KAFKA_PASSWORD"),
        "ssl.ca.location": os.getenv("KAFKA_CA", "/etc/ssl/aletheia-ca/ca.crt"),
        "acks": "all",
        "max.in.flight.requests.per.connection": 1,
        "message.timeout.ms": DELIVERY_TIMEOUT_S * 1000,
    })


def deliver(producer, messages: list) -> None:
    """Produce `messages` in order and wait for every delivery report. Raises `NotDelivered`."""
    reports = []
    try:
        for key, value in messages:
            producer.produce(record.TOPIC, key=key.encode(), value=value,
                             on_delivery=lambda err, _msg: reports.append(err))
    except Exception as e:                                       # noqa: BLE001 - the broker's refusal, named
        raise store.NotDelivered(f"{KAFKA} refused a record before sending it: {e!r}") from None
    deadline = time.monotonic() + DELIVERY_TIMEOUT_S + 5
    while len(reports) < len(messages) and time.monotonic() < deadline:
        producer.poll(0.2)
    if len(reports) < len(messages):
        raise store.NotDelivered(f"{len(messages) - len(reports)} of {len(messages)} records have no delivery report "
                                 f"from {KAFKA} within {DELIVERY_TIMEOUT_S + 5}s")
    failed = [e for e in reports if e is not None]
    if failed:
        raise store.NotDelivered(f"{len(failed)} of {len(messages)} records were refused by {KAFKA}: {failed[0]}")


def _reported(sig: dict, now: float) -> str:
    """A pod's reporting signal: `read_through` moves to its `sent_at`, never past `now` nor back."""
    try:
        sent, pod = float(sig["sent_at"]), sig["pod"]
    except (TypeError, ValueError, KeyError):
        return "malformed"
    if not isinstance(pod, str) or not pod or not math.isfinite(sent):
        return "malformed"
    at = min(sent, now)
    _ACT["read_through"] = max(at, _ACT["read_through"] or at)
    seen = _ACT["reporters"]
    seen[pod] = max(at, seen.get(pod, at))
    for gone in [p for p, t in seen.items() if t < now - REPORTERS_KEPT_S]:
        del seen[gone]
    return "reporting"


def activation_outcome(value, now: float) -> str:
    """What one message of the activations topic does: `reporting` for an intake pod's reporting signal,
    `store.activate`'s outcome for an activation signal, `malformed` for anything else (both are decision `signal`
    in tenant `sys`). Raises `store.RegistryError` when the registry could not take it, so it is read again."""
    try:
        ev = json.loads(value)
        ik = ev["aletheia"]["intake"]
        sig = ik["signal"]
        reason = sig["reason"]
    except (TypeError, ValueError, KeyError):
        return "malformed"
    if ev.get("tenant_id") != "sys" or ik.get("decision") != "signal":
        return "malformed"
    if reason == record.REPORTING:
        return _reported(sig, now)
    if reason != record.ACTIVATED:
        return "malformed"
    try:
        used = float(sig["used_at"])
    except (TypeError, ValueError, KeyError):
        return "malformed"
    return store.activate(sig.get("credential_id"), used, now)


def activation_turn(consumer, now: float) -> str:
    """One poll of the activations topic: a message is recorded, then its offset committed; on a registry error
    the consumer is put back on that message. Only a reporting signal read moves `read_through`: an idle poll is
    also what a broker that is down, a refused login or a lost assignment look like."""
    msg = consumer.poll(1.0)
    if msg is None:
        return "idle"
    err = msg.error()
    if err is not None:
        _ACT.update(last_error=str(err), last_error_at=now)
        return "error"
    try:
        outcome = activation_outcome(msg.value(), now)
    except store.RegistryError as e:
        consumer.seek(_partition(msg.topic(), msg.partition(), msg.offset()))
        _ACT.update(last_error=str(e), last_error_at=now)
        return "retry"
    consumer.commit(message=msg, asynchronous=False)
    if outcome == "reporting":
        _ACT["reports"] += 1
        return outcome
    _ACT["read"] += 1
    _ACT["outcomes"][outcome] = _ACT["outcomes"].get(outcome, 0) + 1
    if outcome not in ("activated", "already"):
        log.warning("[activations] a reported use was %s (offset %s)", outcome, msg.offset())
    return outcome


def _partition(topic: str, partition: int, offset: int):
    from confluent_kafka import TopicPartition
    return TopicPartition(topic, partition, offset)


def _activation_consumer():
    from confluent_kafka import Consumer
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "security.protocol": os.getenv("KAFKA_SECURITY_PROTOCOL", "SASL_SSL"),
        "sasl.mechanism": "SCRAM-SHA-256",
        "sasl.username": declared("KAFKA_USER"),
        "sasl.password": declared("KAFKA_PASSWORD"),
        "ssl.ca.location": os.getenv("KAFKA_CA", "/etc/ssl/aletheia-ca/ca.crt"),
        "group.id": record.ACTIVATIONS_GROUP,
        "enable.auto.commit": False,
        "auto.offset.reset": "earliest",
    })
    consumer.subscribe([record.ACTIVATIONS_TOPIC])
    return consumer


def _activation_loop() -> None:
    consumer = None
    while True:
        try:
            consumer = consumer or _activation_consumer()
            if activation_turn(consumer, time.time()) in ("retry", "error"):
                time.sleep(POLL_S)
        except Exception as e:                                   # noqa: BLE001 - the loop outlives any one turn
            _ACT.update(last_error=repr(e), last_error_at=time.time())
            log.warning("[activations] turn raised: %r", e)
            time.sleep(POLL_S)


def expire_turn(now: float) -> list:
    """The deadline's revocations, at most every `EXPIRE_EVERY_S`, up to the newest reporting signal read."""
    if _ACT["last_expire"] is not None and now - _ACT["last_expire"] < EXPIRE_EVERY_S:
        return []
    _ACT["last_expire"] = now
    try:
        gone = store.expire_unactivated(_ACT["read_through"], now)
    except store.RegistryError as e:
        _ACT["last_expire_error"] = str(e)
        return []
    _ACT.update(expired=_ACT["expired"] + len(gone), last_expire_error=None)
    if gone:
        log.info("[activations] %d credential(s) revoked as %s: no valid use before their deadline",
                 len(gone), record.NOT_ACTIVATED)
    return gone


def _rendered(snapshot: dict, now: float) -> None:
    _SNAPSHOT["value"] = snapshot
    _STATE.update(rendered_at=now, registry_unreachable_since=None)


def run_pass(send, now: float) -> dict:
    """One pass and its trace in `_STATE`. A pass that failed leaves the refresh due. When the registry cannot be
    read and a refresh is due, the last rendered state is refreshed instead."""
    refresh = _STATE["last_refresh"] is None or now - _STATE["last_refresh"] >= REFRESH_S
    try:
        got = store.publish_pass(send, refresh=refresh, now=now, rendered=lambda snap: _rendered(snap, now))
    except store.Unavailable as e:
        _STATE.update(passes_failed=_STATE["passes_failed"] + 1, last_error=str(e), last_error_at=now)
        _STATE["registry_unreachable_since"] = _STATE["registry_unreachable_since"] or now
        if not (refresh and _SNAPSHOT["value"] is not None):
            return {"error": str(e)}
        try:
            got = store.publish_snapshot(send, _SNAPSHOT["value"], now)
        except (store.RegistryError, record.NotSigned) as e2:
            return {"error": f"{e}; the refresh from the last rendered state failed too: {e2}"}
        _STATE.update(snapshot_refreshes=_STATE["snapshot_refreshes"] + 1, last_refresh=now,
                      records_sent=_STATE["records_sent"] + got["sent"])
        return {**got, "error": str(e), "from_snapshot": True}
    except store.RegistryError as e:
        _STATE.update(passes_failed=_STATE["passes_failed"] + 1, last_error=str(e), last_error_at=now)
        return {"error": str(e)}
    if not got["held"]:
        _STATE["passes_standby"] += 1
        return got
    _STATE.update(passes_ok=_STATE["passes_ok"] + 1, last_ok=now, records_sent=_STATE["records_sent"] + got["sent"],
                  records=got["records"], version=got["version"])
    if refresh:
        _STATE["last_refresh"] = now
    return got


def read_lag(now: float) -> None:
    """The outbox's lag by its own read, whatever the pass did. Unmeasured is absent, never zero."""
    try:
        got = store.lag(now)
    except store.RegistryError as e:
        _STATE.update(pending=None, oldest_pending_s=None, lag_error=str(e))
        return
    _STATE.update(pending=got["pending"], oldest_pending_s=got["oldest_pending_s"], lag_read_at=now, lag_error=None)


def _loop() -> None:
    producer, said = None, None
    while True:
        try:
            producer = producer or _producer()
            got = run_pass(lambda messages: deliver(producer, messages), time.time())
            if got.get("from_snapshot"):
                log.warning("[publisher] registry unreachable; refreshed %d record(s) from the state rendered at "
                            "version %d: %s", got["records"], got["version"], got["error"])
            elif got.get("error") and got["error"] != said:
                log.warning("[publisher] pass failed: %s", got["error"])
            elif got.get("sent"):
                log.info("[publisher] sent %d record(s) for %d outbox row(s)%s; registry version %d, %s pending at "
                         "the last lag read", got["sent"], got["rows"], " with a full refresh" if got["refreshed"]
                         else "", got["version"], "unmeasured" if _STATE["pending"] is None else _STATE["pending"])
            said = got.get("error")
        except Exception as e:                                   # noqa: BLE001 - the loop outlives any one pass
            _STATE.update(passes_failed=_STATE["passes_failed"] + 1, last_error=repr(e), last_error_at=time.time())
            log.warning("[publisher] pass raised: %r", e)
        expire_turn(time.time())
        read_lag(time.time())
        time.sleep(POLL_S)


def health(now: float) -> tuple:
    """(body, ready). Ready is a good pass within `STALE_S`; a standby pass and a refresh from the last rendered
    state are not one. `serving` says where the records come from."""
    ready = _STATE["last_ok"] is not None and now - _STATE["last_ok"] <= STALE_S
    serving = ("nothing: never rendered" if _SNAPSHOT["value"] is None
               else "last rendered state: registry unreachable" if _STATE["registry_unreachable_since"]
               else "registry")
    return {"status": "ok" if ready else "degraded", "role": "tenant-registry-publisher", "topic": record.TOPIC,
            "serving": serving, **_STATE,
            "activations": dict(_ACT, reporters=dict(_ACT["reporters"]))}, ready


def metrics(now: float) -> str:
    """The Prometheus text of this pod's counters. Written here: the image carries no prometheus_client."""
    rows = (
        ("tenant_registry_outbox_pending", "gauge", "Outbox rows not yet published, read on every loop turn",
         _STATE["pending"]),
        ("tenant_registry_outbox_oldest_pending_seconds", "gauge", "Age of the oldest unpublished outbox row",
         _STATE["oldest_pending_s"]),
        ("tenant_registry_last_publish_ok_age_seconds", "gauge", "Seconds since the last good pass",
         None if _STATE["last_ok"] is None else now - _STATE["last_ok"]),
        ("tenant_registry_last_refresh_age_seconds", "gauge", "Seconds since the last full refresh and heartbeat",
         None if _STATE["last_refresh"] is None else now - _STATE["last_refresh"]),
        ("tenant_registry_live_records", "gauge", "Credential records the registry publishes", _STATE["records"]),
        ("tenant_registry_registry_unreachable_seconds", "gauge",
         "Seconds the registry has not been readable while the last rendered state is refreshed; 0 when readable",
         None if _SNAPSHOT["value"] is None else (0.0 if not _STATE["registry_unreachable_since"]
                                                  else now - _STATE["registry_unreachable_since"])),
        ("tenant_registry_snapshot_refreshes_total", "counter", "Refreshes sent from the last rendered state",
         _STATE["snapshot_refreshes"]),
        ("tenant_registry_version", "gauge", "The registry's newest change", _STATE["version"]),
        ("tenant_registry_passes_ok_total", "counter", "Passes that published and marked", _STATE["passes_ok"]),
        ("tenant_registry_passes_failed_total", "counter", "Passes that marked nothing", _STATE["passes_failed"]),
        ("tenant_registry_records_sent_total", "counter", "Records the broker acknowledged", _STATE["records_sent"]),
        ("tenant_registry_activations_read_total", "counter", "Activation signals the registry took", _ACT["read"]),
        ("tenant_registry_activation_reports_read_total", "counter", "Intake reporting signals read", _ACT["reports"]),
        ("tenant_registry_activation_read_through_age_seconds", "gauge",
         "Seconds since the newest intake reporting signal read was sent; absent while none was read, and then the "
         "deadline revokes nothing", None if _ACT["read_through"] is None else now - _ACT["read_through"]),
        ("tenant_registry_unactivated_revoked_total", "counter",
         "Credentials the activation deadline revoked since start", _ACT["expired"]),
        ("tenant_registry_activation_reported_after_revocation_total", "counter",
         "In-time uses whose report came after the deadline revoked the credential",
         _ACT["outcomes"].get("reported_after_revocation", 0)),
    )
    out = []
    for name, kind, doc, value in rows:
        out += [f"# HELP {name} {doc}", f"# TYPE {name} {kind}"]
        if value is not None:
            out.append(f"{name} {float(value):.3f}")
    return "\n".join(out) + "\n"


async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    path, now = scope.get("path", "/"), time.time()
    body, ready = health(now)
    if path == "/metrics":
        status, ctype, payload = 200, b"text/plain; version=0.0.4", metrics(now).encode()
    else:
        status, ctype = (503 if path == "/ready" and not ready else 200), b"application/json"
        payload = json.dumps(body).encode()
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", ctype)]})
    await send({"type": "http.response.body", "body": payload})


def main() -> int:
    if not 0 < REFRESH_S <= MAX_REFRESH_S:
        log.error("[publisher] TENANT_REGISTRY_REFRESH_S=%s is outside (0, %s]: readers would drop the records as "
                  "stale before the next refresh", REFRESH_S, MAX_REFRESH_S)
        return 2
    threading.Thread(target=_loop, daemon=True).start()
    threading.Thread(target=_activation_loop, daemon=True).start()
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
