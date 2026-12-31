"""`make s3-source-status`: what each S3 source did, from the collector's own state (run in the collector's pod).
`retry <tenant> <source> [--key KEY]` (make s3-source-retry) puts its failed objects back to be read on the next turn.

Per source: object versions listed, read, failed, gone and still waiting, events the intake acknowledged, the
LastModified of the newest object read and of the oldest not read, how often the bucket was listed and how often
that failed, batches the intake refused, and why the source is not being read when it is not. Events that reached
the normalizer and matched no parser are not here: they are in `soc-unparsed` under the source's id, and the
Makefile target counts them from that topic.

exit 0 a completed read or retry · 2 a refused retry (no such source) · 3 the state could not be read
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import urllib.request

from s3_collector import collector
from s3_collector.state import State

HEALTH = "http://127.0.0.1:8080/health"


def _at(epoch) -> str:
    return "never" if epoch is None else dt.datetime.fromtimestamp(float(epoch), dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def lines(rows: list, registry: dict) -> list:
    out = []
    if not registry:
        out.append("registry: UNMEASURED, the collector's /health did not answer")
    elif not registry.get("loaded"):
        out.append("registry: NOT LOADED, the collector holds no heartbeat of soc-tenant-registry and pulls nothing")
    else:
        out.append(f"registry: loaded, heartbeat {registry.get('age_s'):.0f}s old"
                   + (" (STALE: no refresh has reached the collector)" if registry.get("stale") else ""))
    out.append(f"sources: {len(rows)}")
    for r in rows:
        out.append(f"  {r['tenant']}/{r['source']}: listed {r['listed']} object version(s) | read {r['read']} | "
                   f"failed {r['failed']} | gone {r['gone']} | waiting {r['waiting']} | events acknowledged "
                   f"{r['events']} | newest object read {_at(r['last_read_object'])} | oldest object not read "
                   f"{_at(r['oldest_unread_object'])}")
        out.append(f"      bucket listed {r['lists']} time(s), {r['list_failures']} failed, last complete "
                   f"{_at(r['last_list_ok_at'])} | batches the intake refused {r['refused']}, last "
                   f"{_at(r['last_refused_at'])} | last object read at {_at(r['last_read_at'])} | lines refused "
                   f"for their length {r['lines_refused']}")
        if r["note"]:
            out.append(f"      note ({_at(r['note_at'])}): {r['note']}")
        for o in r["failed_objects"]:
            out.append(f"      failed: {o['key']} after {o['attempts']} attempt(s), next attempt not before "
                       f"{_at(o['retry_at'])}: {o['error']}")
        if r["failed_objects"]:
            out.append(f"      to try the failed objects now: make s3-source-retry TENANT={r['tenant']} "
                       f"SOURCE={r['source']}")
        for o in r["refused_lines"]:
            out.append(f"      line refused: {o['key']} line {o['line']}, {o['size']} bytes (longer than "
                       f"{collector.MAX_LINE_BYTES})")
    return out


def retry(state: State, tenant: str, source: str, key: str = None) -> tuple:
    """(exit code, the line said) for putting a source's failed objects back to be read."""
    if not state.known(tenant, source):
        return 2, f"refused: the collector's state holds no source {tenant}/{source}"
    n = state.retry(tenant, source, key)
    what = f"under {key} " if key else ""
    if not n:
        return 0, f"retry: {tenant}/{source} has no failed object version {what}to try again"
    return 0, (f"retry: {n} failed object version(s) of {tenant}/{source} {what}are listed again, attempts at 0; "
               f"the collector's next turn reads them")


def main(argv: list = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "retry":
        p = argparse.ArgumentParser(prog="s3_collector.status retry")
        p.add_argument("tenant")
        p.add_argument("source")
        p.add_argument("--key")
        a = p.parse_args(argv[1:])
        try:
            rc, said = retry(State(collector.STATE_PATH), a.tenant, a.source, a.key)
        except Exception as e:                                   # noqa: BLE001 - named, never a traceback
            print(f"[s3-collector] FAULT, the state at {collector.STATE_PATH} could not be changed: {e!r}")
            return 3
        print(said)
        return rc
    try:
        rows = State(collector.STATE_PATH).summary()
    except Exception as e:                                       # noqa: BLE001 - named, never a traceback
        print(f"[s3-collector] FAULT, the state at {collector.STATE_PATH} could not be read: {e!r}")
        return 3
    try:
        with urllib.request.urlopen(HEALTH, timeout=3) as r:
            registry = json.loads(r.read().decode()).get("registry") or {"loaded": False}
    except (OSError, ValueError):
        registry = {}
    print("\n".join(lines(rows, registry)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
