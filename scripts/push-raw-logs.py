#!/usr/bin/env python3
"""Push a directory of log files into the intake's syslog listener under ONE source's key, each line once, as the file
holds it.

  push-raw-logs.py --dir D --tenant T --key-file K --host H [--port 30514] [--only GLOB …] [--rate EPS] [--limit N]
                   [--record F] [--dry-run]
  push-raw-logs.py --resume F --key-file K

The key puts a line in its tenant: the intake looks up the `alsk_` key at the start of each line in the tenant
registry, checks the sender's address against the source's declared networks and removes the key before the line
goes on (docs/onboarding-a-log-source.md, not in this release). K is a file outside the repository holding the key `make
tenant-credential-issue` printed for the source; it is read at run time, sent at the start of every line and written
nowhere else, not into the run record. T names the tenant the key was issued for, in the record and for `measure`;
the intake decides the tenant from the key alone. A line the intake refuses goes to soc-dlq with its reason.

Every file under D is read, its subdirectories too, the oldest written first (a rotated file before the one
that replaced it). What a file is comes from its first bytes, not its name, so `syslog.1`,
`messages-20261020.gz` and `auth.log.2.gz` read alike:
  * gzip, bzip2 or xz: decompressed, each line as it is;
  * a CSV with a `_raw` column (a Splunk export): each row as RFC 5424, `_time` the TIMESTAMP with its
    offset written `+07:00` (RFC 3339: Splunk's `+0700` made the decoder drop every frame), HOSTNAME the
    row's `hostname=` when it has one, APP-NAME nil — the gateway names the vendor from the device line
    itself, and a guessed tag once sent every Junos and Cisco row to the Palo Alto mapper;
  * any other text: each line as it is (a relay's syslog line, a JSON export line).
Not sent, each named in the record with why: code or a document (`.py`, `.sh`, `.md`, `.docx`, `.pdf`…), a
binary file (a NUL byte in its first 64 KiB — a vendor's own log format, a UTF-16 export), zstd or zip (unpack
them first), a CSV that is not a Splunk export, an empty file. The listener frames on newlines, so a CR or LF inside a line is sent as a space and the line
counted `flattened`; an empty line is not sent and is counted `empty`.

--rate is events/s over the run (default 4000; 0 = as fast as the socket takes them). The intake discards none of
an accepted source's lines: when the link to the normalizer is full, the intake stops reading the connection and the
send waits. No tenant has a rate of its own, so a fast run slows every tenant's senders on that replica. A run that
fell behind does not catch up in a burst.

Files go one after another, each with its UTC start and end in the run record, so the lake's rows are
told apart by file by `ingest_ts`. The record (JSON, default $RAW_PUSH_DIR/<run>.json, RAW_PUSH_DIR default
.aletheia-out/raw-push) is written after
every file, every 30 s and when the run stops; a line counted `sent` was handed to the socket, and the
run's end waits for the listener to close the connection, so all of it was read. --resume <record> sends
what that record has not, to the tenant it names: its finished files are skipped, a partial one starts
after its last sent line.

exit 0 done · 2 refused, nothing sent · 3 the connection failed (resumable)

  push-raw-logs.py measure [<run record>] [--tenant T]   (on the cluster host: kubectl; T defaults to the record's)

Where each file's lines went, by file: the tenant's lake rows (`soc.events_all`, by `ingest_ts` inside the
file's send window) by vendor, product and class, the records of `soc-unparsed` and `soc-dlq` (by record
time) by the gateway's hint, tag and drop reason, each column's fill by vendor, and the event days the rows
landed on. Counts only: no field value of a log is printed or written. The report goes beside the record
(`<run>-measure.txt` and `.json`). exit 0 · 2 a source could not be read.
"""
from __future__ import annotations

import argparse
import bz2
import csv
import datetime as dt
import fnmatch
import gzip
import io
import json
import lzma
import os
import re
import socket
import subprocess
import sys
import time
import zlib
from collections import Counter
from pathlib import Path

_HOST_RE = re.compile(r"hostname=([^|\s]+)")
_OFFSET_RE = re.compile(r"([+-]\d{2})(\d{2})$")
_NEWLINE = re.compile(r"[\r\n]")
_PRI = "<134>"
BATCH = 500
SAVE_S = 30
SHOW_S = 10


class Refused(Exception):
    pass


def utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


REPO = Path(__file__).resolve().parent.parent
PORT = 30514
RECORDS = Path(os.getenv("RAW_PUSH_DIR") or REPO / ".aletheia-out" / "raw-push")
_KEY = re.compile(r"alsk_[A-Za-z0-9]{40}")
_MAGIC = ((b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"),
          (b"PK\x03\x04", "zip"))
_OPEN = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}
SNIFF = 65536
_NOT_LOGS = (".py", ".sh", ".ps1", ".bat", ".js", ".ts", ".go", ".java", ".c", ".h", ".rb", ".pl",
             ".md", ".rst", ".html", ".htm", ".ipynb", ".docx", ".doc", ".pdf", ".xlsx", ".xls", ".pptx",
             ".yaml", ".yml", ".toml", ".ini", ".cfg")


def read_key(path: str) -> bytes:
    """The syslog key held in PATH, a file outside the repository. Refused, never echoed, when it is not one."""
    f = Path(path).expanduser().resolve()
    if f == REPO or REPO in f.parents:
        raise Refused(f"{path} is inside the repository: a key is given at run time from a file outside it")
    try:
        key = f.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as e:
        raise Refused(f"{path}: cannot read it ({type(e).__name__})") from None
    if not _KEY.fullmatch(key):
        raise Refused(f"{path} does not hold one syslog key (alsk_ and 40 letters or digits): a webhook token or "
                      f"anything else is refused by the syslog listener")
    return key.encode("ascii")


def files_of(root: str, only: list[str]) -> list[Path]:
    """Every file under ROOT, the oldest written first: a rotated file before the one that replaced it, so
    the lines arrive in the order they were logged."""
    base = Path(root).expanduser()
    if not base.is_dir():
        raise Refused(f"{base}: not a directory")
    out = [f for f in base.rglob("*") if f.is_file() and not any(p.startswith(".") for p in f.relative_to(base).parts)
           and (not only or any(fnmatch.fnmatch(f.name, g) for g in only))]
    if not out:
        raise Refused(f"no file under {base}" + (f" matching {' '.join(only)}" if only else ""))
    return sorted(out, key=lambda f: (f.stat().st_mtime, str(f)))


def framing(path: Path) -> tuple[str, str]:
    """(how the file is read, why it is not sent — "" when it is)."""
    if path.name.lower().endswith(_NOT_LOGS):
        return "skip", f"{path.suffix.lower()}: code or a document, not a log"
    with open(path, "rb") as fh:
        head = fh.read(8)
    kind = next((k for m, k in _MAGIC if head.startswith(m)), "")
    if kind in ("zstd", "zip"):
        return kind, f"{kind}-compressed: no reader here, unpack it first"
    try:
        with (_OPEN[kind](path, "rb") if kind else open(path, "rb")) as fh:
            body = fh.read(SNIFF)
    except (OSError, EOFError, lzma.LZMAError) as e:
        return kind or "lines", f"unreadable: {type(e).__name__}"
    if not body.strip():
        return kind or "lines", "empty"
    if b"\x00" in body:
        return kind or "lines", "binary (a NUL byte in its first 64 KiB): not log lines"
    if kind:
        return kind, ""
    if path.name.lower().endswith(".csv"):
        head = next(csv.reader(io.StringIO(body.decode("utf-8", "replace"))), [])
        if "_raw" not in head:
            return "csv", "a CSV without a `_raw` column: not a Splunk export, its rows are not log lines"
        return "splunk_csv", ""
    return "lines", ""


class Corrupt(Exception):
    """The file stopped reading part-way: a damaged archive past what the sniff read, a bad CSV."""


def records(path: Path, how: str):
    """(frame, flattened) per source record in file order; frame None for an empty line. A file that
    stops reading part-way raises Corrupt naming the record it reached, never the socket's OSError."""
    n = 0
    try:
        for frame, flat in _records(path, how):
            n += 1
            yield frame, flat
    except (EOFError, zlib.error, lzma.LZMAError, csv.Error, OSError) as e:
        raise Corrupt(f"unreadable after record {n:,}: {type(e).__name__}: {e}") from None


def _records(path: Path, how: str):
    if how == "splunk_csv":
        csv.field_size_limit(1 << 30)
        with open(path, newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.DictReader(fh):
                raw = row.get("_raw") or ""
                if not raw.strip():
                    yield None, False
                    continue
                flat = bool(_NEWLINE.search(raw))
                if flat:
                    raw = _NEWLINE.sub(" ", raw)
                ts = _OFFSET_RE.sub(r"\1:\2", (row.get("_time") or "").strip()) or "-"
                m = _HOST_RE.search(raw)
                yield f"{_PRI}1 {ts} {m.group(1) if m else '-'} - - - - {raw}".encode("utf-8", "replace"), flat
        return
    with (_OPEN[how](path, "rb") if how in _OPEN else open(path, "rb")) as fh:
        for line in fh:
            line = line.rstrip(b"\r\n")
            if not line.strip():
                yield None, False
                continue
            flat = b"\r" in line
            yield (line.replace(b"\r", b" ") if flat else line), flat


class Sender:
    def __init__(self, host: str, port: int, rate: int, key: bytes):
        self.sock = socket.create_connection((host, port), timeout=30)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
        self.rate = rate
        self.due = time.monotonic()
        self.prefix = key + b" "

    def send(self, frames: list[bytes]) -> None:
        if self.rate:
            self.due = max(self.due, time.monotonic() - 0.2) + len(frames) / self.rate
        self.sock.sendall(b"".join(self.prefix + f + b"\n" for f in frames))
        if self.rate:
            wait = self.due - time.monotonic()
            if wait > 0:
                time.sleep(wait)

    def close(self) -> str:
        """Half-close, then wait for the listener to close: everything sent was read."""
        self.sock.shutdown(socket.SHUT_WR)
        self.sock.settimeout(120)
        try:
            while self.sock.recv(65536):
                pass
        except socket.timeout:
            return "the listener did not close the connection within 120 s after the last line"
        finally:
            self.sock.close()
        return ""


def save(rec: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, indent=1) + "\n")
    tmp.replace(path)


def new_record(args, port: int, files: list[Path]) -> dict:
    run = "rawpush-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    root = Path(args.dir).expanduser()
    entries = []
    for f in files:
        how, why = framing(f)
        entries.append({"file": str(f.relative_to(root)), "path": str(f.resolve()), "framing": how, "read": 0,
                        "sent": 0, "empty": 0, "flattened": 0, "bytes": 0, "started": None, "ended": None,
                        "status": "skipped" if why else "pending", "skipped": why})
    return {"run": run, "tenant": args.tenant, "dir": str(root.resolve()),
            "dest": None if args.dry_run else f"{args.host}:{port}", "port": port,
            "rate": args.rate, "limit": args.limit, "dry_run": args.dry_run,
            "started": utc(), "ended": None, "status": "running", "error": "", "files": entries}


def push_file(entry: dict, sender: Sender | None, limit: int, rec: dict, out: Path) -> None:
    skip = entry["read"]
    entry["started"] = entry["started"] or utc()
    entry["status"] = "sending"
    batch, flats, empties, size, last_save, last_show, t0, sent0 = [], 0, 0, 0, time.monotonic(), \
        time.monotonic(), time.monotonic(), entry["sent"]

    def flush():
        nonlocal batch, flats, empties, size
        if sender and batch:
            sender.send(batch)
        entry["sent"] += len(batch)
        entry["read"] += len(batch) + empties
        entry["flattened"] += flats
        entry["empty"] += empties
        entry["bytes"] += size
        batch, flats, empties, size = [], 0, 0, 0

    try:
        for i, (frame, flat) in enumerate(records(Path(entry["path"]), entry["framing"])):
            if i < skip:
                continue
            if limit and entry["sent"] + len(batch) >= limit:
                entry["status"] = "limited"
                break
            if frame is None:
                empties += 1
                continue
            batch.append(frame)
            flats += flat
            size += len(frame) + 1
            if len(batch) >= BATCH:
                flush()
                now = time.monotonic()
                if now - last_show >= SHOW_S:
                    eps = (entry["sent"] - sent0) / max(now - t0, 1e-6)
                    print(f"  {entry['file']}: {entry['sent']:,} sent, {eps:,.0f}/s", flush=True)
                    last_show = now
                if now - last_save >= SAVE_S:
                    save(rec, out)
                    last_save = now
    except Corrupt as e:
        entry["status"], entry["skipped"] = "corrupt", str(e)
        print(f"  ✗ {entry['file']}: {e} — the records before it are sent, the rest of this file is not", flush=True)
    flush()
    entry["ended"] = utc()
    if entry["status"] == "sending":
        entry["status"] = "done"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", help="the directory of logs to send, its subdirectories too")
    ap.add_argument("--tenant", help="the tenant the key was issued for, named in the run record")
    ap.add_argument("--key-file", help="a file outside the repository holding the source's alsk_ key")
    ap.add_argument("--host", help="the address the intake is reached at")
    ap.add_argument("--port", type=int, default=PORT, help=f"the intake's syslog port (default {PORT}, its NodePort)")
    ap.add_argument("--only", action="append", default=[], help="send only files whose name matches this glob")
    ap.add_argument("--rate", type=int, default=4000, help="events/s over the run; 0 = unpaced")
    ap.add_argument("--limit", type=int, default=0, help="lines per file; 0 = all")
    ap.add_argument("--record", help=f"run record path (default {RECORDS}/<run>.json)")
    ap.add_argument("--resume", help="a run record: send what it has not")
    ap.add_argument("--dry-run", action="store_true", help="read and count, send nothing")
    args = ap.parse_args()
    try:
        if args.resume:
            out = Path(args.resume)
            rec = load_record(out)
            if rec.get("dry_run"):
                raise Refused(f"{out} is a dry run's record — nothing was sent to resume")
            if not rec.get("tenant"):
                raise Refused(f"{out} names no tenant — a record from before the per-tenant push; push again")
            args.host, port = args.host or rec["dest"].rsplit(":", 1)[0], int(rec["dest"].rsplit(":", 1)[1])
            if not args.key_file:
                raise Refused("--key-file is required: the record holds no key")
            key = read_key(args.key_file)
            args.rate, args.dry_run = rec["rate"], False
            limit = rec.get("limit") or 0
            for e in rec["files"]:
                if e["status"] not in ("done", "skipped", "limited", "corrupt") and not Path(e["path"]).is_file():
                    raise Refused(f"{e['path']}: the record's file is gone")
        else:
            if not args.dir:
                raise Refused("name the directory to send (--dir)")
            if not args.tenant or not re.match(r"^[a-z0-9_-]{1,32}$", args.tenant):
                raise Refused("--tenant is required: the tenant the key was issued for, a registry tenant id")
            if not args.dry_run and not args.host:
                raise Refused("--host is required unless --dry-run")
            if not args.dry_run and not args.key_file:
                raise Refused("--key-file is required unless --dry-run: the key puts the lines in their tenant")
            key = read_key(args.key_file) if args.key_file else b""
            port = args.port
            rec = new_record(args, port, files_of(args.dir, args.only))
            out = Path(args.record or RECORDS / f"{rec['run']}{'-dry' if args.dry_run else ''}.json")
            limit = args.limit
    except (Refused, OSError, ValueError, KeyError) as e:
        print(f"  ✗ refused: {e}", file=sys.stderr)
        return 2

    todo = [e for e in rec["files"] if e["status"] not in ("done", "limited", "skipped", "corrupt")]
    skipped = [e for e in rec["files"] if e["status"] in ("skipped", "corrupt")]
    print(f"[{rec['run']}] tenant {rec['tenant']}: {len(todo)} file(s) → "
          f"{'(dry run)' if args.dry_run else rec['dest']} at {'unpaced' if not args.rate else f'{args.rate:,}/s'}"
          f"{f', {len(skipped)} not sent' if skipped else ''}; record {out}", flush=True)
    sender = None
    rc = 0
    try:
        if not args.dry_run:
            sender = Sender(args.host, port, args.rate, key)
        for e in todo:
            print(f"── {e['file']} ({e['framing']})", flush=True)
            push_file(e, sender, limit, rec, out)
            save(rec, out)
        if sender:
            rec["error"] = sender.close()
        rec["status"] = "dry-run" if args.dry_run else "done"
    except OSError as err:
        rec["status"], rec["error"] = "failed", f"{type(err).__name__}: {err}"
        rc = 3
    except KeyboardInterrupt:
        rec["status"], rec["error"] = "failed", "interrupted"
        rc = 3
    rec["ended"] = utc()
    save(rec, out)

    w = max(len(e["file"]) for e in rec["files"])
    print(f"\n{'file':<{w}}  {'framing':<10} {'sent':>11} {'empty':>7} {'flat':>6} {'MB':>8}  status")
    for e in rec["files"]:
        print(f"{e['file']:<{w}}  {e['framing']:<10} {e['sent']:>11,} {e['empty']:>7,} {e['flattened']:>6,} "
              f"{e['bytes'] / 1e6:>8.1f}  {e['status']}")
    total = sum(e["sent"] for e in rec["files"])
    print(f"{'total':<{w}}  {'':<10} {total:>11,}")
    for e in (x for x in rec["files"] if x["status"] in ("skipped", "corrupt")):
        print(f"  not sent{' (rest of file)' if e['status'] == 'corrupt' else ''}: {e['file']} — {e['skipped']}")
    if rc:
        print(f"\n  ✗ {rec['error']} — resume with --resume {out}", file=sys.stderr)
    else:
        print(f"\n  {rec['status']}: {out}" + (f" ({rec['error']})" if rec["error"] else ""))
    return rc



KUBECTL = os.environ.get("KUBECTL", "kubectl").split()
NS = os.environ.get("NS", "aletheia")
SETTLE = dt.timedelta(minutes=15)
COVERAGE = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol", "hostname", "src_hostname", "dst_hostname",
            "user_name", "actor_user", "target_user", "user_key", "rule_id", "rule_description", "activity_id",
            "severity_id", "outcome", "direction", "device_name", "device_ip", "app_name", "url_path", "fqdn",
            "http_status", "bytes_out", "session_id")
_TAG = re.compile(r"^[A-Za-z][\w.-]{0,40}$")


class Unread(Exception):
    pass


def _at(iso: str) -> dt.datetime:
    return dt.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=dt.timezone.utc)


def _lit(t: dt.datetime) -> str:
    return f"toDateTime64('{t.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}', 3, 'UTC')"


def ch(sql: str) -> list:
    r = subprocess.run(KUBECTL + ["-n", NS, "exec", "deploy/clickhouse", "--", "clickhouse-client", "-q",
                                  sql + " FORMAT JSONEachRow"], capture_output=True, text=True, timeout=900)
    if r.returncode:
        raise Unread(f"clickhouse-client rc {r.returncode}: {(r.stderr or r.stdout).strip()}")
    return [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]


def topic(name: str, t0: dt.datetime, t1: dt.datetime, tenant: str, which) -> tuple[Counter, int, str]:
    """The topic's records between t0 and t1 (record time), the tenant's counted by file and by what the
    gateway wrote about them; the other tenants' as one number; "" when the read ended clean, else why not."""
    script = ('T=""; command -v timeout >/dev/null 2>&1 && T="timeout 1800"; '
              f"$T rpk topic consume {name} -o @{int(t0.timestamp() * 1000)}:{int(t1.timestamp() * 1000)} "
              "-f '%d\\t%v\\n'; echo \"@@E $?\"")
    seen, other, end = Counter(), 0, None
    with open(os.devnull, "w") as null:
        p = subprocess.Popen(KUBECTL + ["-n", NS, "exec", "pod/redpanda-0", "-c", "redpanda", "--", "sh", "-c", script],
                             stdout=subprocess.PIPE, stderr=null, text=True, errors="replace")
        for line in p.stdout:
            if line.startswith("@@E "):
                end = line.split()[1]
                continue
            ts, _, value = line.partition("\t")
            if not ts.isdigit():
                continue
            try:
                d = json.loads(value)
            except ValueError:
                seen[("?", "not JSON", "", "")] += 1
                continue
            if d.get("tenant_id") != tenant:
                other += 1
                continue
            f = which(dt.datetime.fromtimestamp(int(ts) / 1000, dt.timezone.utc))
            if name == "soc-unparsed":
                tag = str(d.get("appname") or "")
                peeled = (d.get("aletheia") or {}).get("unwrapped") or []
                seen[(f, d.get("unparsed_hint") or "", tag if _TAG.match(tag) else ("<other>" if tag else ""),
                      "+".join(map(str, peeled)))] += 1
            else:
                seen[(f, d.get("dlq_reason") or "", d.get("dlq_component") or "", d.get("dlq_vendor") or "")] += 1
        if p.wait() and not seen and not other:
            raise Unread(f"rpk topic consume {name} rc {p.returncode}")
    return seen, other, "" if end == "0" else f"INCOMPLETE: the read of {name} ended with rc {end or 'none'}"


def load_record(path: Path) -> dict:
    """A push run's record, or Refused naming what the file is instead."""
    try:
        rec = json.loads(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise Refused(f"{path}: cannot read it ({e.strerror})") from None
    except ValueError:
        raise Refused(f"{path} is not JSON — a push run record is {RECORDS}/<run>.json") from None
    missing = [k for k in ("run", "dest", "files") if not isinstance(rec, dict) or k not in rec]
    if missing:
        what = " (it is a measurement's output)" if path.stem.endswith("-measure") else ""
        raise Refused(f"{path} is not a push run record{what}: no {', '.join(missing)} — "
                      f"the records are {RECORDS}/<run>.json")
    return rec


def run_records(root: Path | None = None) -> list[Path]:
    """The push runs' records under ROOT, newest last: not a dry run's, not a measurement's."""
    return sorted((p for p in (root or RECORDS).glob("*.json") if not p.stem.endswith(("-dry", "-measure"))),
                  key=lambda p: p.stat().st_mtime)


def measure(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="push-raw-logs.py measure")
    ap.add_argument("record", nargs="?", help=f"a run record (default: the newest under {RECORDS})")
    ap.add_argument("--tenant", help="default: the tenant the record pushed to")
    args = ap.parse_args(argv)
    have = run_records()
    src = Path(args.record) if args.record else (have[-1] if have else None)
    if src is None or not src.is_file():
        print(f"  ✗ {f'no run record under {RECORDS}' if src is None else f'{src} does not exist'}. "
              f"The push writes {RECORDS}/<run>.json where it ran (RAW_PUSH_DIR sets the directory); the records "
              f"here:", file=sys.stderr)
        for p in have or []:
            print(f"      {p}", file=sys.stderr)
        if not have:
            print("      (none)", file=sys.stderr)
        return 2
    try:
        rec = load_record(src)
    except Refused as e:
        print(f"  ✗ refused: {e}. The records here:", file=sys.stderr)
        for p in have or []:
            print(f"      {p}", file=sys.stderr)
        return 2
    args.tenant = args.tenant or rec.get("tenant") or ""
    if not re.match(r"^[a-z0-9][a-z0-9_-]{0,62}$", args.tenant):
        print(f"  ✗ refused: {args.tenant!r} is not a tenant id — {src} names none; set TENANT=", file=sys.stderr)
        return 2
    print(f"[raw-push-measure] {src} (tenant {args.tenant})")
    sent = sorted((e for e in rec["files"] if e["started"]), key=lambda e: e["started"])
    if rec.get("dry_run") or not sent:
        print(f"  ✗ refused: {src} sent nothing", file=sys.stderr)
        return 2
    starts = [_at(e["started"]) for e in sent]
    t0, t1 = starts[0], _at(rec["ended"] or utc())
    names = [e["file"] for e in sent]

    def which(t: dt.datetime) -> int:
        return max([0] + [i for i, s in enumerate(starts) if t >= s])

    pick = "0" if len(starts) == 1 else \
        "multiIf(" + ", ".join(f"ingest_ts < {_lit(s)}, {i}" for i, s in enumerate(starts[1:])) + f", {len(starts) - 1})"
    where = f"WHERE tenant_id = '{args.tenant}' AND ingest_ts >= {_lit(t0)} AND ingest_ts < {_lit(t1 + SETTLE)}"
    try:
        lake = ch(f"SELECT {pick} AS f, ifNull(toString(device_vendor), '') AS vendor, "
                  f"ifNull(toString(device_product), '') AS product, class_uid AS class, count() AS n, "
                  f"toString(min(time)) AS first, toString(max(time)) AS last FROM soc.events_all {where} "
                  f"GROUP BY f, vendor, product, class ORDER BY f, n DESC")
        fill = ch(f"SELECT ifNull(toString(device_vendor), '') AS vendor, count() AS n, "
                  + ", ".join(
                      "countIf(if(class_uid = 0, isNotNull(activity_id), toString(activity_id) NOT IN ('', '0'))) AS activity_id"
                      if c == "activity_id" else f"countIf(toString({c}) NOT IN ('', '0')) AS {c}"
                      for c in COVERAGE)
                  + f" FROM soc.events_all {where} GROUP BY vendor ORDER BY n DESC")
        days = ch(f"SELECT toString(event_day) AS day, count() AS n FROM soc.events_all {where} "
                  f"GROUP BY day ORDER BY day")
        unparsed, other_u, cut_u = topic("soc-unparsed", t0, t1 + dt.timedelta(minutes=2), args.tenant, which)
        dlq, other_d, cut_d = topic("soc-dlq", t0, t1 + dt.timedelta(minutes=2), args.tenant, which)
    except (Unread, subprocess.TimeoutExpired, OSError) as e:
        print(f"  ✗ UNREAD: {e}", file=sys.stderr)
        return 2

    by = {i: {"lake": 0, "unparsed": 0, "dlq": 0} for i in range(len(sent))}
    for r in lake:
        by[int(r["f"])]["lake"] += int(r["n"])
    for k, n in unparsed.items():
        if k[0] != "?":
            by[k[0]]["unparsed"] += n
    for k, n in dlq.items():
        if k[0] != "?":
            by[k[0]]["dlq"] += n
    w = max(len(x) for x in names)
    out = [f"{rec['run']} → tenant {args.tenant}: lake rows by ingest_ts in each file's send window, topic "
           f"records by record time; {SETTLE.seconds // 60} min allowed for the lake to commit after the run",
           "", f"{'file':<{w}}  {'sent':>10} {'lake':>10} {'unparsed':>9} {'dlq':>7} {'missing':>9}"]
    for i, e in enumerate(sent):
        b = by[i]
        out.append(f"{e['file']:<{w}}  {e['sent']:>10,} {b['lake']:>10,} {b['unparsed']:>9,} {b['dlq']:>7,} "
                   f"{e['sent'] - b['lake'] - b['unparsed'] - b['dlq']:>9,}")
    out.append("  missing = sent − lake − unparsed − dlq: a throttle drop, a lake commit not yet made, a line split "
               "or joined on the way, or a row past the window")
    early = t1 + SETTLE - dt.datetime.now(dt.timezone.utc)
    if early.total_seconds() > 0:
        out.append(f"  ⚠ measured {int(early.total_seconds() // 60) + 1} min before the lake's {SETTLE.seconds // 60} min "
                   f"settle ended: lake counts are a floor and 'missing' is not yet loss — measure again after "
                   f"{(t1 + SETTLE).strftime('%H:%M')} UTC")
    out += ["", "lake rows: vendor / product / class_uid — n — event time first … last"]
    for i, name in enumerate(names):
        rows = [r for r in lake if int(r["f"]) == i]
        if rows:
            out.append(f"  {name}")
            out += [f"    {r['vendor'] or '∅'} / {r['product'] or '∅'} / {r['class']} — {int(r['n']):,} — "
                    f"{r['first']} … {r['last']}" for r in rows]
    out += ["", "soc-unparsed: hint / syslog tag / layers peeled — n"]
    for (f, hint, tag, peeled), n in sorted(unparsed.items(), key=lambda kv: (-1 if kv[0][0] == "?" else kv[0][0], -kv[1])):
        out.append(f"  {names[f] if f != '?' else '?'}: {hint or '∅'} / {tag or '∅'} / {peeled or '∅'} — {n:,}")
    out += ["", "soc-dlq: reason / component / vendor — n"]
    for (f, reason, comp, vendor), n in sorted(dlq.items(), key=lambda kv: (-1 if kv[0][0] == "?" else kv[0][0], -kv[1])):
        out.append(f"  {names[f] if f != '?' else '?'}: {reason or '∅'} / {comp or '∅'} / {vendor or '∅'} — {n:,}")
    out.append(f"  (other tenants' records in the window: unparsed {other_u:,}, dlq {other_d:,})")
    out += [f"  ✗ {cut} — its counts are a floor" for cut in (cut_u, cut_d) if cut]
    out += ["", "column fill by vendor (share of rows with a value; columns with none left out)"]
    for r in fill:
        n = int(r["n"])
        cols = [f"{c} {100 * int(r[c]) / n:.0f}%" for c in COVERAGE if int(r[c])]
        out.append(f"  {r['vendor'] or '∅'} ({n:,}): " + (" · ".join(cols) or "nothing"))
    out += ["", "event days (UTC): " + " · ".join(f"{d['day']} {int(d['n']):,}" for d in days)]
    text = "\n".join(out)
    print(text)
    base = src.with_name(src.stem + "-measure")
    base.with_suffix(".txt").write_text(text + "\n")
    base.with_suffix(".json").write_text(json.dumps(
        {"run": rec["run"], "tenant": args.tenant, "files": names, "by_file": by, "lake": lake, "fill": fill,
         "days": days, "unparsed": [list(k) + [n] for k, n in unparsed.items()],
         "dlq": [list(k) + [n] for k, n in dlq.items()], "other_tenants": {"unparsed": other_u, "dlq": other_d},
         "incomplete": [c for c in (cut_u, cut_d) if c]},
        indent=1) + "\n")
    print(f"\n  → {base.with_suffix('.txt')}")
    return 0


if __name__ == "__main__":
    sys.exit(measure(sys.argv[2:]) if sys.argv[1:2] == ["measure"] else main())
