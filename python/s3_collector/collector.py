"""The S3 collector: one pod that pulls every tenant's `s3-pull`
sources and hands what it reads to the intake.

WHAT IT READS IS THE REGISTRY'S. Its sources are the records of `soc-tenant-registry`, loaded by the same rule
as the intake (`record.loaded`: signed, fresh, not older in both). A source is pulled while its record is active;
suspended, revoked or deleted it is left alone on the next turn. A record is held `record.TABLE_TTL_S` after it
was published, as the intake holds it, so both tiers stop a source at the same time.

IT NEVER NAMES A TENANT. Each batch goes to the intake's `s3-pull` listener with the source's own derived token
(`record.collector_secret`); the intake decides the tenant from the registry and the normalizer seals it. A
`tenant_id` inside a fetched object is the sender's claim and is moved aside there like any other.

THE CUSTOMER'S KEY IS A FILE, NEVER A RECORD. `s3.credential_ref` names the entries of Secret
`s3-source-credentials`, mounted as a directory and read at every turn, so a key added, rotated or removed needs
no restart. A source without its key waits and says so.

AN OBJECT IS READ ONCE, OLDEST FIRST, AND MARKED ONLY AFTER THE INTAKE ANSWERED. The intake answers 200 once
Redpanda holds the batch, and 401 when it would not accept it (`record.VRL_DOOR`): on anything but 200 the object
stays unread and the count of acknowledged events stays where it was, so a stopped read resumes there. Delivery is
at least once: the batch in flight when the pod is killed is sent again.

FRAMING ONLY. An object is lines; gzip is opened. A line that is a JSON object the intake's decoder takes is one
event, sent as written; a line that is exactly `{"Records": [...]}` (the envelope CloudTrail writes) is one event
per record, read one record at a time, so no event is the size of an object; any other line (not JSON, not an
object, or JSON only to Python: NaN, Infinity, a number beyond a 64-bit float, a lone surrogate, nesting deeper
than the intake's decoder) travels whole as `message`, so one line never makes the intake refuse a batch. Nothing is
cut: a line longer than `MAX_LINE_BYTES` is read past, refused whole by name and counted, and the object's other
lines are read.

AN OBJECT THAT CANNOT BE READ BACKS OFF. Its attempt is counted before the fetch, so even a read that kills the
process counts; after `state.FAILED_AFTER` it is tried after the others and not before its `retry_at`
(`state.backoff`). A version is retired only when a complete listing no longer shows it (state.py).
"""
from __future__ import annotations

import array
import gzip
import io
import json
import logging
import math
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request

from _common.secret_env import declared, is_unset
from s3_collector.state import State
from tenant_registry import record

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("aletheia.s3_collector")

KAFKA = os.getenv("KAFKA_BROKERS", "redpanda.aletheia.svc.cluster.local:9092")
INTAKE_URL = os.getenv("S3_COLLECTOR_INTAKE_URL", "https://vector-intake-collector.aletheia.svc.cluster.local:"
                       f"{record.COLLECTOR_PORT}{record.COLLECTOR_PATH}")
INTAKE_CA = os.getenv("S3_COLLECTOR_INTAKE_CA", "/etc/vector-intake-ca/ca.crt")
CREDENTIALS_DIR = os.getenv("S3_SOURCE_CREDENTIALS_DIR", "/etc/s3-source-credentials")
STATE_PATH = os.getenv("S3_COLLECTOR_STATE", "/var/lib/s3-collector/state.db")
CREDENTIAL_REF = re.compile(r"^s3c_[0-9a-f]{16}$")

LIST_INTERVAL_S = 300
OBJECTS_PER_TURN = 20
BATCH_EVENTS = 500
BATCH_BYTES = 1024 * 1024
MAX_LINE_BYTES = 16 * 1024 * 1024
SEND_TIMEOUT_S = 150
IDLE_S = 5.0
RETRY_AFTER_S = 60


class Refused(Exception):
    """The intake answered 401: it would not accept this source's batch now."""


class NotSent(Exception):
    """The intake did not answer 200. Nothing of the batch is counted as sent. `status` is the HTTP answer, None
    when there was none."""

    def __init__(self, text: str, status: int = None):
        super().__init__(text)
        self.status = status


class Gone(Exception):
    """The object version that was listed is no longer in the bucket."""



class Registry:
    """The collector's copy of soc-tenant-registry. `feed` is the only way a record gets in."""

    def __init__(self):
        self.table, self.lock = {}, threading.Lock()
        self.received = self.loaded = 0
        self.dropped: dict = {}
        self.last_at = None

    def feed(self, key: str, value, now: float) -> bool:
        with self.lock:
            self.received += 1
            self.last_at = now
            ok = record.loaded(self.table, key, value, now)
            self.loaded += ok
            if not ok and value is not None:
                why = _drop_reason(self.table, key, value, now)
                self.dropped[why] = self.dropped.get(why, 0) + 1
                if self.dropped[why] == 1:
                    (log.info if why in ("not_fresh", "superseded") else log.warning)(
                        "[registry] a record under %s was not loaded: %s (first of its reason; counted in /metrics)",
                        key, why)
        return ok

    def counts(self) -> dict:
        with self.lock:
            return {"received": self.received, "loaded": self.loaded, "dropped": dict(self.dropped),
                    "last_message_at": self.last_at}


    def view(self, now: float) -> dict:
        """What may be pulled at `now`: the active `s3-pull` records still held, one per source, and how old the
        table is. Nothing is pulled before a heartbeat is held, or after it left the table."""
        with self.lock:
            held = [r for r in self.table.values() if now - int(r.get("published_at") or 0) <= record.TABLE_TTL_S]
        hb = next((r for r in held if r.get("type") == record.HEARTBEAT), None)
        if hb is None:
            return {"loaded": False, "age_s": None, "stale": False, "sources": [], "inactive": []}
        age = now - int(hb["published_at"])
        mine = [r for r in held if r.get("type") == record.CREDENTIAL and r.get("channel") == record.S3_PULL
                and isinstance(r.get("s3"), dict)]
        active = {}
        for r in sorted(mine, key=lambda r: str(r.get("credential_id"))):
            if r.get("state") == record.ACTIVE:
                active[(r["tenant_id"], r["source_id"])] = r
        inactive = sorted({(r["tenant_id"], r["source_id"], r.get("reason") or r.get("state")) for r in mine
                           if (r["tenant_id"], r["source_id"]) not in active})
        return {"loaded": True, "age_s": age, "stale": age > record.STALE_AFTER_S,
                "sources": [active[k] for k in sorted(active)], "inactive": inactive}


def _drop_reason(table: dict, key: str, value, now: float) -> str:
    """Why `record.loaded` refused a value, by the same three tests: `unverified` (no envelope, a signature neither key
    holds, an unknown format or another key's record), `not_fresh` (outside the allowed age; a replay from the topic's
    start is mostly this), `superseded` (older in both version and time than the record held)."""
    rec = record.verified(value, key)
    if rec is None:
        return "unverified"
    if not record.fresh(rec, now):
        return "not_fresh"
    return "superseded"


def consume(registry: Registry) -> None:
    """Read the registry's topic from its first record, for the life of the process. Nothing is committed: a
    restart reads it all again, and the publisher rewrites every record at each refresh."""
    from confluent_kafka import Consumer
    consumer = Consumer({
        "bootstrap.servers": KAFKA,
        "security.protocol": os.getenv("KAFKA_SECURITY_PROTOCOL", "SASL_SSL"),
        "sasl.mechanism": "SCRAM-SHA-256",
        "sasl.username": declared("KAFKA_USER"),
        "sasl.password": declared("KAFKA_PASSWORD"),
        "ssl.ca.location": os.getenv("KAFKA_CA", "/etc/ssl/aletheia-ca/ca.crt"),
        "group.id": f"s3-collector-registry-{socket.gethostname()}",
        "enable.auto.commit": False,
        "auto.offset.reset": "earliest",
    })
    consumer.subscribe([record.TOPIC])
    said = None
    since, silent_said = time.time(), False
    while True:
        msg = consumer.poll(1.0)
        if msg is None:
            if not silent_said and time.time() - since > SILENT_SAY_S and registry.counts()["received"] == 0:
                silent_said = True
                log.warning("[registry] no message of %s in %d s since the reader subscribed (assignment: %s): the "
                            "group %s has not formed or the publisher sends nothing; nothing is pulled until a "
                            "heartbeat loads", record.TOPIC, SILENT_SAY_S,
                            [f"{tp.topic}[{tp.partition}]" for tp in consumer.assignment()] or "none",
                            f"s3-collector-registry-{socket.gethostname()}")
            continue
        if msg.error():
            if str(msg.error()) != said:
                said = str(msg.error())
                log.warning("[registry] %s", said)
            continue
        registry.feed((msg.key() or b"").decode("utf-8", "replace"), msg.value(), time.time())



def credentials(ref: str, directory: str = None):
    """The read-only key filed under `ref`, or None while it is not there. A session token is optional."""
    if not CREDENTIAL_REF.fullmatch(str(ref or "")):
        return None
    out = {}
    for name in ("access-key", "secret-key", "session-token"):
        try:
            with open(os.path.join(directory or CREDENTIALS_DIR, f"{ref}.{name}"), encoding="utf-8") as f:
                out[name] = f.read().strip()
        except OSError:
            out[name] = ""
    if is_unset(out["access-key"]) or is_unset(out["secret-key"]):
        return None
    return out


def s3_client(s3: dict, creds: dict):
    """A boto3 S3 client for one source: its own endpoint, region and key, path-style, SigV4."""
    import boto3
    from botocore.config import Config
    return boto3.client(
        "s3", endpoint_url=s3["endpoint"], region_name=s3["region"],
        aws_access_key_id=creds["access-key"], aws_secret_access_key=creds["secret-key"],
        aws_session_token=creds["session-token"] or None,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, connect_timeout=10,
                      read_timeout=60, retries={"max_attempts": 3, "mode": "standard"}))


def list_pages(client, s3: dict):
    """The bucket's objects under the source's prefix, a page at a time: (key, etag, last_modified, size)."""
    for page in client.get_paginator("list_objects_v2").paginate(Bucket=s3["bucket"], Prefix=s3["prefix"]):
        yield [(o["Key"], str(o["ETag"]).strip('"'), o["LastModified"].timestamp(), int(o["Size"]))
               for o in page.get("Contents") or []]


class _Raw(io.RawIOBase):
    """A streamed object body as the raw stream a buffered reader wants."""

    def __init__(self, body):
        self.body = body

    def readable(self):
        return True

    def readinto(self, b):
        data = self.body.read(len(b))
        b[:len(data)] = data
        return len(data)


class LineRefused:
    """A line longer than MAX_LINE_BYTES: read past, never held or cut. It keeps its place in the object."""

    def __init__(self, line: int, size: int):
        self.line, self.size = line, size


class _Odd(ValueError):
    """A line Python's json reads and the intake's JSON decoder refuses."""


def _odd_constant(name):
    raise _Odd(f"{name} is not JSON")


def _number(text):
    if math.isinf(float(text)):
        raise _Odd(f"the number {text[:40]} overflows a 64-bit float")
    return 0


_CHECK = json.JSONDecoder(object_pairs_hook=lambda pairs: 0, parse_float=_number, parse_int=_number,
                          parse_constant=_odd_constant)
_ENVELOPE = re.compile(r'[ \t\n\r]*\{[ \t\n\r]*"Records"[ \t\n\r]*:[ \t\n\r]*\[')
_SPACE = re.compile(r"[ \t\n\r]*")
_NEST = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"|[\[\]{}]')
_HIGH_ESCAPE = re.compile(r"\\u[dD][89a-fA-F]")
_LENIENT = json.JSONDecoder(object_pairs_hook=lambda pairs: 0, parse_float=lambda t: 0, parse_int=lambda t: 0,
                            parse_constant=lambda t: 0)
MAX_DEPTH = 127


def _odd(text: str, i: int, j: int):
    """Why the JSON value at text[i:j] (Python's json read it) is refused by the intake's decoder, or None."""
    if text.count("[", i, j) + text.count("{", i, j) > MAX_DEPTH:
        depth = top = 0
        for m in _NEST.finditer(text, i, j):
            c = m.group()
            if c in "[{":
                depth += 1
                top = max(top, depth)
            elif c in "]}":
                depth -= 1
        if top > MAX_DEPTH:
            return f"it nests {top} levels, the intake's decoder {MAX_DEPTH}"
    if _HIGH_ESCAPE.search(text, i, j):
        stack = [json.loads(text[i:j])]
        while stack:
            v = stack.pop()
            if isinstance(v, dict):
                stack.extend(v.keys())
                stack.extend(v.values())
            elif isinstance(v, list):
                stack.extend(v)
            elif isinstance(v, str):
                try:
                    v.encode("utf-8")
                except UnicodeEncodeError:
                    return "it holds a lone surrogate escape"
    return None


def _value(text: str, i: int):
    """(end, why the intake's decoder refuses it or None) for the JSON value Python's json reads at text[i];
    ValueError when no value starts there."""
    try:
        try:
            _v, j = _CHECK.raw_decode(text, i)
        except _Odd as e:
            _v, j = _LENIENT.raw_decode(text, i)
            return j, str(e)
    except RecursionError:
        raise ValueError("nested beyond what Python's json reads") from None
    return j, _odd(text, i, j)


def _message(text: str) -> str:
    return json.dumps({"message": text}, ensure_ascii=False, separators=(",", ":"))


def _envelope(text: str):
    """(the records' [start, end, ...] offsets, one byte per record: 1 when the intake's decoder refuses it) when
    the line is exactly `{"Records": [...]}`, else None. Each record is read and dropped: the line is held once, not
    parsed whole."""
    m = _ENVELOPE.match(text)
    if not m:
        return None
    spans, odd, i = array.array("q"), bytearray(), _SPACE.match(text, m.end()).end()
    try:
        if text.startswith("]", i):
            i += 1
        else:
            while True:
                j, why = _value(text, i)
                odd.append(why is not None)
                spans.extend((i, j))
                i = _SPACE.match(text, j).end()
                if text.startswith(",", i):
                    i = _SPACE.match(text, i + 1).end()
                elif text.startswith("]", i):
                    i += 1
                    break
                else:
                    return None
    except ValueError:
        return None
    i = _SPACE.match(text, i).end()
    if not text.startswith("}", i) or _SPACE.match(text, i + 1).end() != len(text):
        return None
    return spans, odd


def _read_line(stream, number: int):
    """The next line (bytes, without its end), a LineRefused, or None at the end of the object."""
    line = stream.readline(MAX_LINE_BYTES + 1)
    if not line:
        return None
    if len(line) <= MAX_LINE_BYTES or line.endswith(b"\n"):
        return line.rstrip(b"\r\n")
    size = len(line)
    del line
    while True:
        more = stream.readline(1 << 20)
        size += len(more)
        if not more or more.endswith(b"\n"):
            return LineRefused(number, size - (1 if more.endswith(b"\n") else 0))


def events_of(body):
    """Each place of one object, in order: the JSON text of one event, or a LineRefused. Framing only: lines, gzip
    opened, the `Records` envelope split. A line or record that is a JSON object the intake's decoder takes is sent as
    it was written; anything else, a NaN or an overflowing number included, travels whole as `message`."""
    raw = io.BufferedReader(_Raw(body), buffer_size=1 << 16)
    stream = gzip.GzipFile(fileobj=raw) if raw.peek(2)[:2] == b"\x1f\x8b" else raw
    number = 0
    while True:
        number += 1
        line = _read_line(stream, number)
        if line is None:
            return
        if isinstance(line, LineRefused):
            yield line
            continue
        text = line.decode("utf-8", "replace")
        del line
        if _SPACE.match(text).end() == len(text):
            continue
        records = _envelope(text)
        if records is not None:
            spans, odd = records
            for n in range(len(spans) // 2):
                i, j = spans[2 * n], spans[2 * n + 1]
                yield text[i:j] if text.startswith("{", i) and not odd[n] else _message(text[i:j])
            continue
        start = _SPACE.match(text).end()
        try:
            j, why = _value(text, start)
            whole = _SPACE.match(text, j).end() == len(text)
        except ValueError:
            why, whole = "not JSON", False
        yield text if whole and why is None and text.startswith("{", start) else _message(text)



def _tls():
    """The intake's leaf must chain to the intake's CA. Its names are the customers', so the name is not compared."""
    ctx = ssl.create_default_context(cafile=INTAKE_CA)
    ctx.check_hostname = False
    return ctx


def send(token: str, lines: list, url: str = None, context=None) -> None:
    """One batch to the intake's `s3-pull` listener. Returns only on 200, which the intake gives once Redpanda
    holds the batch. The log type is not sent: the intake takes the registry record's."""
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/x-ndjson"}
    req = urllib.request.Request(url or INTAKE_URL, data=b"".join(lines), method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=SEND_TIMEOUT_S, context=context or _tls()) as r:
            status = r.status
    except urllib.error.HTTPError as e:
        status = e.code
    except (OSError, ssl.SSLError) as e:
        raise NotSent(f"the intake could not be reached: {e!r}") from None
    if status == 401:
        raise Refused("the intake answered 401")
    if status != 200:
        raise NotSent(f"the intake answered HTTP {status}", status)


def _missing(e: Exception) -> str:
    """The S3 error code when it says the listed version is not there (deleted, or replaced under its key), else ""."""
    code = str(((getattr(e, "response", None) or {}).get("Error") or {}).get("Code") or "")
    return code if code in ("NoSuchKey", "404", "PreconditionFailed", "412") else ""


def read_object(state: State, rec: dict, obj: dict, client, deliver=send) -> int:
    """Read one listed object version to its end and hand its events to the intake. Returns the events
    acknowledged in this call. The attempt is counted (and committed) before the fetch, so a read that kills the
    process counts too; the row is marked read only after the last batch was acknowledged."""
    s3 = rec["s3"]
    tenant, source = rec["tenant_id"], rec["source_id"]
    token = record.collector_secret(rec["credential_id"], tenant, source)
    state.attempt(obj)
    try:
        body = client.get_object(Bucket=s3["bucket"], Key=obj["key"], IfMatch=f'"{obj["etag"]}"')["Body"]
    except Exception as e:                                       # noqa: BLE001 - the store's own error, classified
        code = _missing(e)
        if code:
            raise Gone(f"the store answered {code} for the listed version (etag {obj['etag']})") from None
        raise
    seen, skip, batch, size, sent, first = 0, int(obj["events_done"]), [], 0, 0, 0

    def flush(upto):
        try:
            deliver(token, batch)
        except NotSent as e:
            raise NotSent(f"{e} for places {first}..{upto} of the object", e.status) from None
        state.progress(obj, upto)
    try:
        for event in events_of(body):
            seen += 1
            if seen <= skip:
                continue
            if isinstance(event, LineRefused):
                state.line_refused(obj, seen, event.line, event.size)
                log.warning("[read] %s/%s: %s line %d is %d bytes, longer than the %d held: refused whole (never cut) "
                            "and counted; the object's other lines are read", tenant, source, obj["key"], event.line,
                            event.size, MAX_LINE_BYTES)
                continue
            line = (event + "\n").encode("utf-8")
            if batch and (len(batch) >= BATCH_EVENTS or size + len(line) > BATCH_BYTES):
                flush(seen - 1)
                sent += len(batch)
                batch, size = [], 0
            if not batch:
                first = seen
            batch.append(line)
            size += len(line)
        if batch:
            flush(seen)
            sent += len(batch)
        state.done(obj, max(seen, skip))
    finally:
        close = getattr(body, "close", None)
        if close:
            close()
    return sent



_REGISTRY = None
SILENT_SAY_S = 120
_STATE = {"started": time.time(), "turns": 0, "last_turn_at": None, "registry": None, "state_checked": False}
_HELD = {}


def _lost_state(state: State, view: dict, now: float) -> None:
    """Once per process, at the first loaded registry: an empty state while the registry holds sources older than one
    listing interval means every object of theirs is read again (a lost volume duplicates their events)."""
    if _STATE["state_checked"] or not view["loaded"]:
        return
    _STATE["state_checked"] = True
    if not state.empty():
        return
    old = [r for r in view["sources"] if (r["s3"].get("created_at") or now) <= now - LIST_INTERVAL_S]
    if old:
        log.warning("[state] %s holds no object while the registry has %d s3-pull source(s) created more than %d s ago "
                    "(%s): every object of their buckets will be read again from the start, and if this collector "
                    "read them before (its volume s3-collector-state was lost) their events will be stored twice",
                    state.path, len(old), LIST_INTERVAL_S,
                    ", ".join(f"{r['tenant_id']}/{r['source_id']}" for r in old))


def turn(state: State, registry: Registry, now: float, client_for=s3_client, deliver=send) -> int:
    """One pass over every active source: list its bucket when that is due, then read up to OBJECTS_PER_TURN of
    its unread objects, oldest first. Returns how many objects were read to their end."""
    view = registry.view(now)
    _STATE.update(turns=_STATE["turns"] + 1, last_turn_at=now,
                  registry={k: view[k] for k in ("loaded", "age_s", "stale")})
    _lost_state(state, view, now)
    for tenant, source, why in view["inactive"]:
        state.note(tenant, source, f"not pulled: the registry publishes it as {why}", now=now)
    done = 0
    for rec in view["sources"]:
        tenant, source, s3 = rec["tenant_id"], rec["source_id"], rec["s3"]
        creds = credentials(s3.get("credential_ref"))
        if creds is None:
            state.note(tenant, source, f"waiting for its key: Secret s3-source-credentials holds no "
                       f"{s3.get('credential_ref')}.access-key and .secret-key (make tenant-s3-credential-set "
                       f"TENANT={tenant} SOURCE={source})", now=now)
            continue
        if now < _HELD.get((tenant, source), 0):
            continue
        client = client_for(s3, creds)
        last = state.db.execute("SELECT last_list_at FROM sources WHERE tenant = ? AND source = ?",
                                (tenant, source)).fetchone()
        if last is None or last["last_list_at"] is None or now - last["last_list_at"] >= LIST_INTERVAL_S:
            try:
                new, back = 0, []
                for page in list_pages(client, s3):
                    n, b = state.listed(tenant, source, page, now)
                    new, back = new + n, back + b
                state.list_done(tenant, source, now=now)
                state.note(tenant, source, "", now=now)
                if new:
                    log.info("[list] %s/%s: %d new object version(s) in %s", tenant, source, new, s3["bucket"])
                for key, etag, why in back:
                    log.warning("[list] %s/%s: %s (etag %s) is listed again after it was retired (%s): it is read "
                                "again", tenant, source, key, etag, why)
                for key, etag, why in state.retire(tenant, source, now):
                    log.warning("[gone] %s/%s: %s (etag %s) retired unread: %s", tenant, source, key, etag, why)
            except Exception as e:                               # noqa: BLE001 - one source's bucket, named
                state.list_done(tenant, source, error=f"the bucket could not be listed: {e!r}", now=now)
                log.warning("[list] %s/%s: %s could not be listed: %r", tenant, source, s3["bucket"], e)
                continue
        for obj in state.next_objects(tenant, source, OBJECTS_PER_TURN, now):
            try:
                sent = read_object(state, rec, obj, client, deliver)
                done += 1
                log.info("[read] %s/%s: %s read, %d event(s) acknowledged", tenant, source, obj["key"], sent)
            except Refused:
                state.release(obj)
                state.note(tenant, source, "the intake answered 401 for this source's batch: its registry record "
                           "is not active there, or the intake's table is not loaded; the object stays unread",
                           refused=True, now=now)
                _HELD[(tenant, source)] = now + RETRY_AFTER_S
                log.warning("[send] %s/%s: the intake refused the batch (401); %s stays unread", tenant, source,
                            obj["key"])
                break
            except NotSent as e:
                if e.status is not None and 400 <= e.status < 500:
                    state.failed(obj, str(e))
                else:
                    state.release(obj)
                _HELD[(tenant, source)] = now + RETRY_AFTER_S
                log.warning("[send] %s/%s: %s; %s stays unread", tenant, source, e, obj["key"])
                break
            except Gone as e:
                state.failed(obj, str(e))
                state.list_due(tenant, source)
                log.warning("[read] %s/%s: %s: %s; it is retired only if the next listing no longer shows it",
                            tenant, source, obj["key"], e)
            except Exception as e:                               # noqa: BLE001 - one object, named and counted
                state.failed(obj, repr(e))
                row = state.db.execute("SELECT attempts, retry_at FROM objects WHERE tenant = ? AND source = ? AND "
                                       "key = ? AND etag = ?", (tenant, source, obj["key"], obj["etag"])).fetchone()
                log.warning("[read] %s/%s: %s could not be read (attempt %d): %r%s", tenant, source, obj["key"],
                            row["attempts"], e, f"; failed, next attempt not before {_iso(row['retry_at'])} "
                            f"(make s3-source-retry TENANT={tenant} SOURCE={source} to try now)"
                            if row["retry_at"] else "")
    return done


def _iso(epoch) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(epoch)))


def health(state: State, now: float) -> tuple:
    """(body, ready). Ready is a registry table that holds a heartbeat: before that nothing is pulled. `reader` says
    what the topic gave: no message at all is a reader that never got its partition (a group that did not form),
    which no loaded/not-loaded flag tells apart from refused records."""
    ready = bool((_STATE["registry"] or {}).get("loaded"))
    reader = _REGISTRY.counts() if _REGISTRY is not None else None
    return {"status": "ok" if ready else "degraded", "role": "s3-collector", **_STATE, "reader": reader,
            "sources": state.summary()}, ready


def metrics(state: State) -> str:
    """Prometheus text, one series per source. A value never measured is absent, not zero."""
    out = []

    def series(name, kind, doc, rows):
        out.extend([f"# HELP {name} {doc}", f"# TYPE {name} {kind}"])
        out.extend(f'{name}{{{labels}}} {float(value):.3f}' for labels, value in rows if value is not None)
    rows = state.summary()

    def lab(r, **more):
        pairs = {"tenant": r["tenant"], "source": r["source"], **more}
        return ",".join(f'{k}="{v}"' for k, v in pairs.items())
    series("s3_collector_objects", "gauge", "Object versions listed, by state",
           [(lab(r, state=k), r[k]) for r in rows for k in ("listed", "read", "failed", "gone", "waiting")])
    series("s3_collector_events_acknowledged_total", "counter", "Events the intake acknowledged",
           [(lab(r), r["events"]) for r in rows])
    series("s3_collector_list_failures_total", "counter", "Listings of the bucket that failed",
           [(lab(r), r["list_failures"]) for r in rows])
    series("s3_collector_refused_batches_total", "counter", "Batches the intake answered 401",
           [(lab(r), r["refused"]) for r in rows])
    series("s3_collector_lines_refused_total", "counter", "Lines longer than MAX_LINE_BYTES, refused whole",
           [(lab(r), r["lines_refused"]) for r in rows])
    series("s3_collector_last_read_object_timestamp_seconds", "gauge", "LastModified of the newest object read",
           [(lab(r), r["last_read_object"]) for r in rows])
    series("s3_collector_oldest_unread_object_timestamp_seconds", "gauge", "LastModified of the oldest object not read",
           [(lab(r), r["oldest_unread_object"]) for r in rows])
    if _REGISTRY is not None:
        got = _REGISTRY.counts()
        out += ["# HELP s3_collector_registry_messages_total Messages of soc-tenant-registry the reader received, by "
                "what became of them",
                "# TYPE s3_collector_registry_messages_total counter",
                f's3_collector_registry_messages_total{{result="loaded"}} {got["loaded"]}']
        out += [f's3_collector_registry_messages_total{{result="{why}"}} {n}' for why, n in sorted(got["dropped"].items())]
        out += ["# HELP s3_collector_registry_received_total Messages of soc-tenant-registry the reader received",
                "# TYPE s3_collector_registry_received_total counter",
                f"s3_collector_registry_received_total {got['received']}"]
    reg = _STATE["registry"] or {}
    out += ["# HELP s3_collector_registry_age_seconds Age of the registry heartbeat the collector holds",
            "# TYPE s3_collector_registry_age_seconds gauge"]
    if reg.get("age_s") is not None:
        out.append(f"s3_collector_registry_age_seconds {float(reg['age_s']):.3f}")
    return "\n".join(out) + "\n"


def _loop(state: State, registry: Registry) -> None:
    while True:
        try:
            done = turn(state, registry, time.time())
        except Exception as e:                                   # noqa: BLE001 - the loop outlives any one turn
            done = 0
            log.warning("[turn] raised: %r", e)
        if not done:
            time.sleep(IDLE_S)


def main() -> int:
    if not declared(record.COLLECTOR_ENV) or not declared(record.SECRET_ENV):
        log.error("[s3-collector] %s or %s is unset or a template placeholder: declare tenant-registry-credentials "
                  "(make secrets-fill)", record.COLLECTOR_ENV, record.SECRET_ENV)
        return 2
    global _REGISTRY
    state, registry = State(STATE_PATH), Registry()
    _REGISTRY = registry
    def feed_forever():
        while True:
            try:
                consume(registry)
            except Exception as e:                               # noqa: BLE001 - named, then retried
                log.warning("[registry] the reader of %s stopped (%r); starting it again in 10 s", record.TOPIC, e)
                time.sleep(10)
    threading.Thread(target=feed_forever, daemon=True).start()
    threading.Thread(target=_loop, args=(state, registry), daemon=True).start()
    reader = State(STATE_PATH)

    async def app(scope, receive, send_):
        if scope["type"] != "http":
            return
        path, now = scope.get("path", "/"), time.time()
        body, ready = health(reader, now)
        if path == "/metrics":
            status, ctype, payload = 200, b"text/plain; version=0.0.4", metrics(reader).encode()
        else:
            status, ctype = (503 if path == "/ready" and not ready else 200), b"application/json"
            payload = json.dumps(body, default=str).encode()
        await send_({"type": "http.response.start", "status": status, "headers": [(b"content-type", ctype)]})
        await send_({"type": "http.response.body", "body": payload})

    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
