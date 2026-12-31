"""What the collector remembers, in one SQLite file on its volume: every object it has listed, per source, with
how far it was read, and each source's own counters. This is what a restart resumes from and what
`make s3-source-status` prints.

AN OBJECT IS ONE ROW PER VERSION: (tenant, source, key, etag). `listed` until every event of it was acknowledged by
the intake, then `read` and never fetched again. An object that changed under its key has another etag, so another
row, and is read whole again. `events_done` is how many places of the object (events, and lines refused for their
length) the intake has acknowledged: a stopped read resumes after them.

AN ATTEMPT IS COUNTED BEFORE THE FETCH, and committed, so a read that kills the process counts as well. Read to its
end, the object's attempts go back to 0. `failed` is an object with `FAILED_AFTER` attempts started and not finished:
it is tried after the others, and not before `retry_at`, which doubles with each further attempt from
`RETRY_AFTER_S` up to `RETRY_MAX_S`. `retry` (make s3-source-retry) puts failed objects back to `listed` at once.

A VERSION IS RETIRED (`gone`) ONLY BY A LISTING: a complete listing of its source that no longer shows it. A store's
404 or 412 on the fetch alone retires nothing; it asks for the next listing. A `gone` version that a later listing
shows again is `listed` again.
"""
from __future__ import annotations

import sqlite3
import time

LISTED, READ, FAILED, GONE = "listed", "read", "failed", "gone"
FAILED_AFTER = 3
RETRY_AFTER_S = 60
RETRY_MAX_S = 86400

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS objects (
         tenant TEXT NOT NULL, source TEXT NOT NULL, key TEXT NOT NULL, etag TEXT NOT NULL,
         last_modified REAL NOT NULL, size INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'listed',
         events_done INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '',
         listed_at REAL NOT NULL, seen_at REAL, last_attempt_at REAL, retry_at REAL, done_at REAL,
         PRIMARY KEY (tenant, source, key, etag))""",
    "CREATE INDEX IF NOT EXISTS objects_next ON objects (tenant, source, state, last_modified, key)",
    """CREATE TABLE IF NOT EXISTS sources (
         tenant TEXT NOT NULL, source TEXT NOT NULL, lists INTEGER NOT NULL DEFAULT 0,
         list_failures INTEGER NOT NULL DEFAULT 0, last_list_at REAL, last_list_ok_at REAL,
         refused INTEGER NOT NULL DEFAULT 0, last_refused_at REAL, note TEXT NOT NULL DEFAULT '',
         note_at REAL, PRIMARY KEY (tenant, source))""",
    """CREATE TABLE IF NOT EXISTS refused_lines (
         tenant TEXT NOT NULL, source TEXT NOT NULL, key TEXT NOT NULL, etag TEXT NOT NULL,
         position INTEGER NOT NULL, line INTEGER NOT NULL, size INTEGER NOT NULL, at REAL NOT NULL,
         PRIMARY KEY (tenant, source, key, etag, position))""",
)
_ROW = "tenant = ? AND source = ? AND key = ? AND etag = ?"


def backoff(attempts: int) -> float:
    """Seconds before the next attempt at an object with `attempts` started; 0 below FAILED_AFTER."""
    if attempts < FAILED_AFTER:
        return 0.0
    return float(min(RETRY_AFTER_S * 2 ** min(attempts - FAILED_AFTER, 32), RETRY_MAX_S))


def _id(obj: dict) -> tuple:
    return obj["tenant"], obj["source"], obj["key"], obj["etag"]


class State:
    def __init__(self, path: str):
        self.path = path
        self.db = sqlite3.connect(path, timeout=30, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        for stmt in _SCHEMA:
            self.db.execute(stmt)
        self.db.commit()

    def _source(self, tenant: str, source: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO sources (tenant, source) VALUES (?, ?)", (tenant, source))

    def empty(self) -> bool:
        """Whether this state has never recorded a source or an object."""
        return self.db.execute("SELECT NOT EXISTS (SELECT 1 FROM objects) AND NOT EXISTS (SELECT 1 FROM sources)"
                               ).fetchone()[0] == 1

    def listed(self, tenant: str, source: str, objects, now: float = None) -> tuple:
        """Record one page of a listing made at `now`. Returns (how many versions were new, the `gone` versions it
        shows again as [(key, etag, why they were retired)]), which are `listed` again."""
        now = time.time() if now is None else now
        self._source(tenant, source)
        new, back = 0, []
        for key, etag, last_modified, size in objects:
            row = self.db.execute(f"SELECT state, error FROM objects WHERE {_ROW}", (tenant, source, key, etag)).fetchone()
            if row is None:
                self.db.execute(
                    """INSERT INTO objects (tenant, source, key, etag, last_modified, size, listed_at, seen_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (tenant, source, key, etag, float(last_modified), int(size), now, now))
                new += 1
                continue
            if row["state"] == GONE:
                back.append((key, etag, row["error"]))
                self.db.execute(f"""UPDATE objects SET state = ?, attempts = 0, retry_at = NULL, error = '',
                                    seen_at = ? WHERE {_ROW}""", (LISTED, now, tenant, source, key, etag))
            else:
                self.db.execute(f"UPDATE objects SET seen_at = ? WHERE {_ROW}", (now, tenant, source, key, etag))
        self.db.commit()
        return new, back

    def retire(self, tenant: str, source: str, listing_at: float) -> list:
        """After a COMPLETE listing made at `listing_at`: the unread versions it did not show are `gone`.
        Returns them as [(key, etag, why)]."""
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(listing_at))
        out = []
        for r in self.db.execute(
                """SELECT key, etag, error FROM objects WHERE tenant = ? AND source = ? AND state IN (?, ?)
                   AND (seen_at IS NULL OR seen_at < ?) ORDER BY last_modified, key""",
                (tenant, source, LISTED, FAILED, listing_at)).fetchall():
            why = f"the listing of {stamp} no longer shows it" + (f" (last error: {r['error']})" if r["error"] else "")
            self.db.execute(f"UPDATE objects SET state = ?, retry_at = NULL, error = ? WHERE {_ROW}",
                            (GONE, why, tenant, source, r["key"], r["etag"]))
            out.append((r["key"], r["etag"], why))
        self.db.commit()
        return out

    def list_due(self, tenant: str, source: str) -> None:
        """The next turn lists this source, whatever its listing interval."""
        self.db.execute("UPDATE sources SET last_list_at = NULL WHERE tenant = ? AND source = ?", (tenant, source))
        self.db.commit()

    def list_done(self, tenant: str, source: str, error: str = "", now: float = None) -> None:
        now = time.time() if now is None else now
        self._source(tenant, source)
        if error:
            self.db.execute("""UPDATE sources SET lists = lists + 1, list_failures = list_failures + 1,
                               last_list_at = ?, note = ?, note_at = ? WHERE tenant = ? AND source = ?""",
                            (now, error, now, tenant, source))
        else:
            self.db.execute("""UPDATE sources SET lists = lists + 1, last_list_at = ?, last_list_ok_at = ?
                               WHERE tenant = ? AND source = ?""", (now, now, tenant, source))
        self.db.commit()

    def note(self, tenant: str, source: str, text: str, refused: bool = False, now: float = None) -> None:
        """Why a source is not being read right now, in words; `refused` counts a batch the intake answered 401."""
        now = time.time() if now is None else now
        self._source(tenant, source)
        self.db.execute("""UPDATE sources SET note = ?, note_at = ?, refused = refused + ?,
                           last_refused_at = CASE WHEN ? THEN ? ELSE last_refused_at END
                           WHERE tenant = ? AND source = ?""",
                        (text, now, 1 if refused else 0, 1 if refused else 0, now, tenant, source))
        self.db.commit()

    def next_objects(self, tenant: str, source: str, limit: int, now: float = None) -> list:
        """The object versions to read now, oldest LastModified first; the failed ones after the others, and only
        once their `retry_at` has come."""
        now = time.time() if now is None else now
        return [dict(r) for r in self.db.execute(
            """SELECT * FROM objects WHERE tenant = ? AND source = ?
                 AND (state = ? OR (state = ? AND coalesce(retry_at, 0) <= ?))
               ORDER BY state = ? ASC, last_modified ASC, key ASC LIMIT ?""",
            (tenant, source, LISTED, FAILED, now, FAILED, int(limit)))]

    def attempt(self, obj: dict, now: float = None) -> int:
        """One more attempt at an object, committed before it is fetched. Returns the attempts started."""
        now = time.time() if now is None else now
        n = int(self.db.execute(f"SELECT attempts FROM objects WHERE {_ROW}", _id(obj)).fetchone()[0]) + 1
        failed = n >= FAILED_AFTER
        self.db.execute(f"""UPDATE objects SET attempts = ?, last_attempt_at = ?, retry_at = ?,
                            state = CASE WHEN ? THEN ? ELSE state END WHERE {_ROW}""",
                        (n, now, now + backoff(n) if failed else None, 1 if failed else 0, FAILED, *_id(obj)))
        self.db.commit()
        return n

    def release(self, obj: dict) -> None:
        """Take back the attempt in flight: the read stopped for a reason that is not the object's (the intake
        refused the source, or could not be reached)."""
        n = max(int(self.db.execute(f"SELECT attempts FROM objects WHERE {_ROW}", _id(obj)).fetchone()[0]) - 1, 0)
        self.db.execute(f"""UPDATE objects SET attempts = ?,
                            state = CASE WHEN ? THEN ? ELSE state END,
                            retry_at = CASE WHEN ? THEN NULL ELSE retry_at END WHERE {_ROW}""",
                        (n, 1 if n < FAILED_AFTER else 0, LISTED, 1 if n < FAILED_AFTER else 0, *_id(obj)))
        self.db.commit()

    def progress(self, obj: dict, events_done: int) -> None:
        """The intake acknowledged the object's places up to `events_done`: a stopped read resumes there."""
        self.db.execute(f"UPDATE objects SET events_done = ? WHERE {_ROW}", (int(events_done), *_id(obj)))
        self.db.commit()

    def done(self, obj: dict, events_done: int, now: float = None) -> None:
        self.db.execute(f"""UPDATE objects SET state = ?, events_done = ?, attempts = 0, error = '', retry_at = NULL,
                            done_at = ? WHERE {_ROW}""",
                        (READ, int(events_done), time.time() if now is None else now, *_id(obj)))
        self.db.commit()

    def failed(self, obj: dict, error: str) -> None:
        """Why the attempt in flight did not read the object to its end (the attempt itself is already counted)."""
        self.db.execute(f"UPDATE objects SET error = ? WHERE {_ROW}", (error, *_id(obj)))
        self.db.commit()

    def line_refused(self, obj: dict, position: int, line: int, size: int, now: float = None) -> None:
        self.db.execute("""INSERT OR IGNORE INTO refused_lines (tenant, source, key, etag, position, line, size, at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                        (*_id(obj), int(position), int(line), int(size), time.time() if now is None else now))
        self.db.commit()

    def retry(self, tenant: str, source: str, key: str = None) -> int:
        """Put a source's failed object versions (or those under one key) back to `listed`, attempts at 0, so the
        collector's next turn reads them. Returns how many."""
        cur = self.db.execute(
            """UPDATE objects SET state = ?, attempts = 0, retry_at = NULL
               WHERE tenant = ? AND source = ? AND state = ? AND (? IS NULL OR key = ?)""",
            (LISTED, tenant, source, FAILED, key, key))
        self.db.commit()
        return cur.rowcount

    def known(self, tenant: str, source: str) -> bool:
        return self.db.execute("SELECT 1 FROM sources WHERE tenant = ? AND source = ?",
                               (tenant, source)).fetchone() is not None

    def summary(self) -> list:
        """One row per source the collector has ever listed: its counters, as the status command prints them."""
        out = []
        for s in self.db.execute("SELECT * FROM sources ORDER BY tenant, source"):
            o = self.db.execute(
                """SELECT count(*) AS listed,
                          coalesce(sum(state = 'read'), 0) AS read, coalesce(sum(state = 'failed'), 0) AS failed,
                          coalesce(sum(state = 'gone'), 0) AS gone,
                          coalesce(sum(state = 'listed'), 0) AS waiting, coalesce(sum(events_done), 0) AS places,
                          max(CASE WHEN state = 'read' THEN last_modified END) AS last_read_object,
                          min(CASE WHEN state IN ('listed', 'failed') THEN last_modified END) AS oldest_unread_object,
                          max(done_at) AS last_read_at
                   FROM objects WHERE tenant = ? AND source = ?""", (s["tenant"], s["source"])).fetchone()
            refused_lines = self.db.execute(
                """SELECT count(*) AS n, coalesce(sum(r.position <= o.events_done), 0) AS acked
                   FROM refused_lines r JOIN objects o ON o.tenant = r.tenant AND o.source = r.source
                        AND o.key = r.key AND o.etag = r.etag
                   WHERE r.tenant = ? AND r.source = ?""", (s["tenant"], s["source"])).fetchone()
            errors = [dict(r) for r in self.db.execute(
                """SELECT key, attempts, error, retry_at FROM objects WHERE tenant = ? AND source = ? AND state = 'failed'
                   ORDER BY last_modified, key LIMIT 5""", (s["tenant"], s["source"]))]
            lines = [dict(r) for r in self.db.execute(
                """SELECT key, line, size FROM refused_lines WHERE tenant = ? AND source = ?
                   ORDER BY at DESC LIMIT 5""", (s["tenant"], s["source"]))]
            row = {**dict(s), **dict(o)}
            row["events"] = int(row.pop("places")) - int(refused_lines["acked"])
            out.append({**row, "lines_refused": int(refused_lines["n"]), "failed_objects": errors,
                        "refused_lines": lines})
        return out

    def close(self) -> None:
        self.db.close()
