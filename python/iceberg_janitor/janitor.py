"""Iceberg WORM Janitor — daily CronJob (Archive-Table pattern).

Promotes partitions older than RETENTION_DAYS from the HOT table
(`soc.events`, staging bucket, mutable) into the COLD table
(`soc.events_archive`, vault bucket, WORM-locked).

Flow per run:
  1. Scan HOT for data files belonging to partitions with `time < cutoff`.
  2. S3 server-side copy each file from staging → vault.
        - Idempotent: head_object on vault → skip if present.
  3. s3.put_object_retention(vault, COMPLIANCE, +365d) per copied file.
        - WORM lock is applied BEFORE catalog commit so a crash
          between copy and commit leaves locked (safe) orphans rather
          than unlocked (vulnerable) data reachable through the manifest.
        - Worst case: locked orphans cost storage until retention expires;
          this is an acceptable trade-off vs data-loss risk.
  4. cat.load_table(COLD).add_files([vault_paths])
        - Atomic Iceberg commit; manifest now includes vault locations.
  5. HOT.delete(filter=LessThan('time', cutoff))
        - Iceberg snapshot removes references to old files; objects
          remain in staging until an orphan sweep (expiry, step 0, removes
          snapshots from the metadata only).
  0. Every run, before the rest: HOT snapshots older than a day are expired
     from the metadata (their files stay until an orphan sweep).

Safety properties:
  - We never delete from vault. The 365d COMPLIANCE Object-Lock is the
    compliance backstop; even if this script is compromised, it cannot
    erase locked data.
  - We never copy back from vault → staging. Promotion is one-way.
  - add_files() is the ONLY mutation of soc.events_archive. The janitor
    never rewrites or compacts the archive table, so a file's size at
    promotion time is its size for WORM_RETAIN_DAYS — there is no later
    pass that can bin-pack it. This used to be stated as a fact ("already
    128 MB optimal at promotion time, compaction runs daily"); it is now
    CHECKED, because a backfill breaks it: backfilled events carry old
    `time`, so their partitions are past compaction's --max-age-days on
    arrival and are promoted having never been packed. See
    _packed_watermark().
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import sys
import urllib.request
from typing import Iterable, NamedTuple

import boto3
from botocore.exceptions import ClientError
from pyiceberg.catalog import load_catalog
from pyiceberg.expressions import LessThan
from pyiceberg.table import Table

log = logging.getLogger("aletheia.janitor")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")

RETENTION_DAYS    = int(os.getenv("RETENTION_DAYS", "7"))
WORM_RETAIN_DAYS  = int(os.getenv("WORM_RETAIN_DAYS", "365"))
WORM_MIN_FILE_BYTES = int(os.getenv("WORM_MIN_FILE_BYTES", str(64 * 1024 * 1024)))
COMPACTION_MIN_INPUT_FILES = int(os.getenv("COMPACTION_MIN_INPUT_FILES", "5"))
WORM_DEFER_MAX_DAYS = int(os.getenv("WORM_DEFER_MAX_DAYS", "30"))
STAGING_BUCKET    = os.getenv("STAGING_BUCKET", "soc-staging")
VAULT_BUCKET      = os.getenv("VAULT_BUCKET",   "soc-vault")
HOT_TABLE         = os.getenv("ICEBERG_TABLE_HOT",     "soc.events")
ARCHIVE_TABLE     = os.getenv("ICEBERG_TABLE_ARCHIVE", "soc.events_archive")
S3_ENDPOINT       = os.getenv("S3_ENDPOINT")
CATALOG_URI       = os.getenv("CATALOG_URI")


class FileToMigrate(NamedTuple):
    staging_key:    str
    vault_key:      str
    vault_uri:      str
    event_time_max: dt.datetime
    size_bytes:     int


def _s3():
    return boto3.client("s3",
        endpoint_url=S3_ENDPOINT,
        aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"],
        aws_secret_access_key=os.environ["AWS_SECRET_ACCESS_KEY"],
        region_name=os.getenv("AWS_REGION", "us-east-1"))


def _catalog():
    cfg = {
        "uri":                  CATALOG_URI,
        "s3.endpoint":          S3_ENDPOINT,
        "s3.access-key-id":     os.environ["AWS_ACCESS_KEY_ID"],
        "s3.secret-access-key": os.environ["AWS_SECRET_ACCESS_KEY"],
        "s3.path-style-access": "true",
        "s3.region":            os.getenv("AWS_REGION", "us-east-1"),
    }
    token = os.getenv("CATALOG_REST_BEARER_TOKEN")
    if token:
        cfg["token"] = token
    return load_catalog("aletheia", **cfg)


def _list_expired_files(hot: Table, cutoff: dt.datetime) -> list[FileToMigrate]:
    """Enumerate staging data files belonging to partitions older than cutoff.

    S4.6 — extract the file-level upper bound on `time` from Iceberg
    column statistics so we can compute event-time WORM retention.
    Iceberg `DataFile.upper_bounds` carries Avro-encoded bytes per
    column id; `time` is field_id=4 in our schema.
    """
    scan = hot.scan(row_filter=LessThan("time", cutoff))
    out: list[FileToMigrate] = []
    seen: set[str] = set()
    for task in scan.plan_files():
        path = task.file.file_path
        if not path:
            continue
        for prefix in (f"s3://{STAGING_BUCKET}/", f"s3a://{STAGING_BUCKET}/"):
            if path.startswith(prefix):
                key = path[len(prefix):]
                if key in seen:
                    continue
                seen.add(key)
                vault_key = key.replace("warehouse/events/",
                                        "warehouse/events_archive/", 1)

                evt_max = _file_time_upper(task.file, cutoff)
                out.append(FileToMigrate(
                    staging_key    = key,
                    vault_key      = vault_key,
                    vault_uri      = f"s3://{VAULT_BUCKET}/{vault_key}",
                    event_time_max = evt_max,
                    size_bytes     = int(getattr(task.file, "file_size_in_bytes", 0) or 0)))
                break
    return out


def _packed_watermark(files: list[FileToMigrate], cutoff: dt.datetime
                      ) -> tuple[list[FileToMigrate], dt.datetime, list[str]]:
    """Split the expiring files at the first day that is NOT well packed.

    Promotion is one-way and `add_files` is the only mutation of the archive, so whatever size a file
    has when it crosses into the vault is its size for the next WORM_RETAIN_DAYS — there is no later
    pass that can bin-pack it, and with object lock working there could not be one. The module
    docstring ASSERTED the files are "already 128 MB optimal at promotion time"; nothing checked it,
    and one case breaks it wholesale: a customer BACKFILL. Backfilled events carry old `time`, so
    every one of their partitions is already older than compaction's `--max-age-days` the moment it
    lands — never compacted, and promoted on the very next nightly run.

    Why a WATERMARK and not a filter: `_drop_from_hot` can only express a time predicate, so hot and
    vault stay consistent only if promotion advances a single boundary. Cherry-picking the packed days
    and leaving an unpacked one behind would put the promoted days in BOTH tables, and
    `soc.events_all` is a UNION — every hunt over that window would count those events twice. So the
    boundary stops at the first unpacked day and the rest waits for compaction.

    Deferring cannot be unbounded. Two partitions would otherwise sit in hot forever: one with fewer
    files than compaction's `--min-input-files` (it will never be rewritten), and a low-volume
    tenant's day that simply has less data than the target size. Past WORM_DEFER_MAX_DAYS a day is
    promoted as-is, loudly — hot is a 7-day tier and pinning data there indefinitely breaks a
    stronger promise than file size does.
    """
    by_day: dict[dt.date, list[FileToMigrate]] = {}
    for f in files:
        by_day.setdefault(f.event_time_max.date(), []).append(f)

    today = dt.date.today()
    notes: list[str] = []
    first_unpacked: dt.date | None = None
    for day in sorted(by_day):
        group = by_day[day]
        small = [f for f in group if f.size_bytes < WORM_MIN_FILE_BYTES]
        if not small:
            continue
        age = (today - day).days
        if len(group) < COMPACTION_MIN_INPUT_FILES:
            notes.append(f"{day}: {len(group)} file(s), under compaction's min-input-files "
                         f"({COMPACTION_MIN_INPUT_FILES}) — it will never be rewritten; promoting")
            continue
        if age > WORM_DEFER_MAX_DAYS:
            notes.append(f"{day}: still unpacked after {age}d (>{WORM_DEFER_MAX_DAYS}d) — promoting "
                         f"{len(small)}/{len(group)} undersized file(s) ANYWAY; they are immutable at "
                         f"this size for {WORM_RETAIN_DAYS}d. Compaction is not reaching this day")
            continue
        first_unpacked = day
        notes.append(f"{day}: {len(small)}/{len(group)} file(s) under "
                     f"{WORM_MIN_FILE_BYTES // 1048576} MB — DEFERRING this day and everything after "
                     f"it until compaction packs them")
        break

    if first_unpacked is None:
        return files, cutoff, notes
    boundary = dt.datetime.combine(first_unpacked, dt.time.min)
    return [f for f in files if f.event_time_max < boundary], boundary, notes


def _file_time_upper(data_file, fallback: dt.datetime) -> dt.datetime:
    """Best-effort decode of Iceberg DataFile upper_bounds[4] = `time`.
    Falls back to the cutoff if column stats are missing or unparseable."""
    try:
        bounds = getattr(data_file, "upper_bounds", None) or {}
        raw = bounds.get(4)
        if raw is None:
            return fallback
        import struct
        micros = struct.unpack("<q", raw[:8])[0] if isinstance(raw, (bytes, bytearray)) else int(raw)
        return dt.datetime.utcfromtimestamp(micros / 1_000_000)
    except Exception:
        return fallback


def _copy_to_vault(s3, files: list[FileToMigrate]) -> int:
    """S3 server-side copy staging → vault. Idempotent. Returns # newly copied."""
    copied = 0
    for f in files:
        try:
            s3.head_object(Bucket=VAULT_BUCKET, Key=f.vault_key)
            log.debug("[skip] already in vault: %s", f.vault_key)
            continue
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") not in ("404", "NoSuchKey", "NotFound"):
                raise
        s3.copy_object(
            Bucket=VAULT_BUCKET, Key=f.vault_key,
            CopySource={"Bucket": STAGING_BUCKET, "Key": f.staging_key},
            MetadataDirective="COPY")
        copied += 1
        if copied % 50 == 0:
            log.info("[copy] progress: %d/%d", copied, len(files))
    log.info("[copy] DONE — copied=%d skipped=%d total=%d",
             copied, len(files) - copied, len(files))
    return copied


def _apply_worm_lock(s3, files: list[FileToMigrate]) -> int:
    """Apply COMPLIANCE retention to every vault object — idempotent,
    with PER-FILE RetainUntilDate (S4.6).

    Retention semantics: "WORM_RETAIN_DAYS from EVENT time, not
    promotion time". For each file we use:
        retain_until = max(event_time_max + WORM_RETAIN_DAYS, now + 1d)
    The `now + 1d` floor guarantees a freshly written object is locked
    for at least 24h even if event time happens to be old (e.g. a
    historical S3 backfill of 2-year-old logs would otherwise unlock
    instantly).
    """
    floor = dt.datetime.utcnow() + dt.timedelta(days=1)
    locked = 0
    failed = 0
    for f in files:
        retain_until = max(f.event_time_max + dt.timedelta(days=WORM_RETAIN_DAYS),
                           floor)
        try:
            existing = s3.get_object_retention(Bucket=VAULT_BUCKET, Key=f.vault_key)
            if (existing.get("Retention") or {}).get("Mode") == "COMPLIANCE":
                ex_until = existing["Retention"].get("RetainUntilDate")
                if ex_until and ex_until >= retain_until:
                    continue
        except ClientError:
            pass
        try:
            s3.put_object_retention(
                Bucket=VAULT_BUCKET, Key=f.vault_key,
                Retention={"Mode": "COMPLIANCE", "RetainUntilDate": retain_until})
            locked += 1
        except ClientError as e:
            failed += 1
            log.warning("[worm] put_object_retention failed key=%s err=%r",
                        f.vault_key, e)
    if failed and not locked:
        log.error("[worm] NO OBJECT WAS LOCKED — all %d put_object_retention call(s) were refused. "
                  "The vault bucket is almost certainly not object-lock-enabled (bucket-init warns "
                  "about this); the archive is NOT immutable and only IAM is keeping writers out.",
                  failed)
    elif failed:
        log.warning("[worm] locked %d object(s) but %d were REFUSED — partial immutability is not "
                    "immutability; check the vault bucket's object-lock configuration.",
                    locked, failed)
    else:
        log.info("[worm] applied COMPLIANCE event-time-based on %d objects "
                 "(%sd from event_time_max, floor=now+1d)",
                 locked, WORM_RETAIN_DAYS)
    return locked


def _commit_archive(cat, files: list[FileToMigrate]) -> int:
    """Register vault files with the archive table via add_files."""
    archive = cat.load_table(ARCHIVE_TABLE)
    paths = [f.vault_uri for f in files]
    try:
        archive.add_files(file_paths=paths)
        log.info("[archive] add_files committed: %d files → %s",
                 len(paths), ARCHIVE_TABLE)
        return len(paths)
    except ValueError as e:
        if "already" in str(e).lower():
            log.info("[archive] all files already registered — skipping")
            return 0
        raise


def _drop_from_hot(cat, cutoff: dt.datetime) -> None:
    """Remove old partitions from the hot table.
    Creates a delete-snapshot; the bytes stay until an orphan sweep."""
    hot = cat.load_table(HOT_TABLE)
    with hot.transaction() as tx:
        tx.delete(delete_filter=LessThan("time", cutoff))
    log.info("[hot] delete commit applied for time < %s", cutoff.isoformat())


def _expire_hot(hot: Table) -> None:
    """The sink commits once a minute, so the HOT table gains 1,440 snapshots a day in the metadata.json every
    catalog load reads whole. pyiceberg 0.11's builder removes them from the metadata only."""
    cutoff = dt.datetime.utcnow() - dt.timedelta(days=1)
    before = len(hot.metadata.snapshots)
    hot.maintenance.expire_snapshots().older_than(cutoff).commit()
    log.info("[hot] expired %d snapshot(s) older than %s; %d left",
             before - len(hot.metadata.snapshots), cutoff.isoformat(), len(hot.metadata.snapshots))


CHECKPOINT_BUCKET = os.getenv("CHECKPOINT_BUCKET", "soc-checkpoints")
FLINK_REST = os.getenv("FLINK_REST", "http://flink-jobmanager:8081")
SAVEPOINTS_TSV = os.getenv("SAVEPOINTS_TSV", "/jobs/savepoints.tsv")
CHECKPOINT_SWEEP = os.getenv("JANITOR_CHECKPOINT_SWEEP", "report")
CHECKPOINT_MIN_AGE = dt.timedelta(days=int(os.getenv("CHECKPOINT_MIN_AGE_DAYS", "3")))
_ENDED = {"FINISHED", "CANCELED", "FAILED"}
_JOB_DIR = re.compile(r"^(cluster/([0-9a-f]{32}))/")
_HA_BLOB = re.compile(r"^(ha/[^/]+/blob/job_([0-9a-f]{32}))/")
_SAVEPOINT = re.compile(r"(savepoints/savepoint-[^/]+)")


def _live_jobs() -> set | None:
    """The jobs the JobManager has not ended, or None when it cannot be asked: a job it cannot see is not a dead one."""
    try:
        with urllib.request.urlopen(FLINK_REST + "/jobs/overview", timeout=15) as r:
            jobs = json.load(r).get("jobs")
    except (OSError, ValueError) as e:
        log.warning("[checkpoints] %s unreadable (%s) — nothing swept", FLINK_REST, e)
        return None
    if not isinstance(jobs, list):
        log.warning("[checkpoints] %s answered no job list — nothing swept", FLINK_REST)
        return None
    return {j["jid"] for j in jobs if isinstance(j, dict) and j.get("jid") and j.get("state") not in _ENDED}


def _kept_savepoints() -> set | None:
    """The savepoint directories the submitter still means to resume from, or None (keep every savepoint)."""
    try:
        with open(SAVEPOINTS_TSV, encoding="utf-8") as f:
            return {m.group(1) for line in f for m in [_SAVEPOINT.search(line)] if m}
    except OSError as e:
        log.warning("[checkpoints] %s unreadable (%s) — every savepoint kept", SAVEPOINTS_TSV, e)
        return None


def _sweep_checkpoints(s3) -> None:
    if CHECKPOINT_SWEEP not in ("report", "apply"):
        return
    live = _live_jobs()
    if live is None:
        return
    kept = _kept_savepoints()
    now = dt.datetime.now(dt.timezone.utc)
    units: dict = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=CHECKPOINT_BUCKET):
        for o in page.get("Contents") or []:
            key, unit, why = o["Key"], None, ""
            m = _JOB_DIR.match(key) or _HA_BLOB.match(key)
            if m and m.group(2) not in live:
                unit, why = m.group(1), "a job no longer running"
            elif key.startswith("savepoints/") and kept is not None:
                sp = _SAVEPOINT.match(key)
                if sp and sp.group(1) not in kept:
                    unit, why = sp.group(1), "a savepoint no job waits to resume from"
            if unit:
                u = units.setdefault(unit, {"why": why, "keys": [], "bytes": 0, "newest": o["LastModified"]})
                u["keys"].append(key)
                u["bytes"] += int(o.get("Size") or 0)
                u["newest"] = max(u["newest"], o["LastModified"])
    stale = {k: u for k, u in units.items() if now - u["newest"] >= CHECKPOINT_MIN_AGE}
    log.info("[checkpoints] %d running job(s); %d unit(s), %.2f GiB no running job reads, untouched %dd+ — %s",
             len(live), len(stale), sum(u["bytes"] for u in stale.values()) / 2**30, CHECKPOINT_MIN_AGE.days,
             "DELETING" if CHECKPOINT_SWEEP == "apply" else "report only (JANITOR_CHECKPOINT_SWEEP=apply deletes)")
    for k, u in sorted(stale.items()):
        log.info("[checkpoints]   %-64s %10.1f MiB  %s", k, u["bytes"] / 2**20, u["why"])
    if CHECKPOINT_SWEEP != "apply":
        return
    deleted = 0
    for u in stale.values():
        for i in range(0, len(u["keys"]), 1000):
            batch = u["keys"][i:i + 1000]
            r = s3.delete_objects(Bucket=CHECKPOINT_BUCKET,
                                  Delete={"Objects": [{"Key": k} for k in batch], "Quiet": True})
            errors = r.get("Errors") or []
            deleted += len(batch) - len(errors)
            for e in errors[:5]:
                log.warning("[checkpoints] %s not deleted: %s", e.get("Key"), e.get("Message"))
    log.info("[checkpoints] deleted %d object(s)", deleted)


def main() -> int:
    cutoff = dt.datetime.combine(
        dt.date.today() - dt.timedelta(days=RETENTION_DAYS),
        dt.time.min)
    log.info("[janitor] start retention=%sd cutoff=%s hot=%s archive=%s",
             RETENTION_DAYS, cutoff.isoformat(), HOT_TABLE, ARCHIVE_TABLE)

    s3  = _s3()
    try:
        _sweep_checkpoints(s3)
    except Exception as e:                      # noqa: BLE001 — the sweep never stops the promotion below
        log.warning("[checkpoints] sweep failed (%s: %s) — nothing more swept this run", type(e).__name__, e)
    cat = _catalog()
    hot = cat.load_table(HOT_TABLE)
    _expire_hot(hot)

    files = _list_expired_files(hot, cutoff)
    if not files:
        log.info("[janitor] no partitions older than cutoff — exit clean")
        return 0
    log.info("[janitor] %d data files expired", len(files))

    files, drop_cutoff, notes = _packed_watermark(files, cutoff)
    for note in notes:
        log.warning("[pack] %s", note)
    if not files:
        log.warning("[janitor] nothing promotable this run — the oldest expiring day is not packed "
                    "yet. Nothing was dropped from hot, so no data is at risk; if this repeats, "
                    "compaction is not reaching that day (check its --max-age-days against "
                    "RETENTION_DAYS=%s).", RETENTION_DAYS)
        return 0

    copied = _copy_to_vault(s3, files)
    _apply_worm_lock(s3, files)
    committed = _commit_archive(cat, files)
    _drop_from_hot(cat, drop_cutoff)

    log.info("[janitor] DONE — %d file(s) promoted (copied=%d committed=%d), hot dropped below %s.",
             len(files), copied, committed, drop_cutoff.isoformat())
    return 0


if __name__ == "__main__":
    sys.exit(main())
