"""`make kb-reindex`: write the Qdrant index from the knowledge store. Runs in feedback-collector.

The records whose current revision the index does not hold, or with ALL=1 every record of an indexed kind (a wiped
Qdrant volume, another embedding model). TENANT=<t> takes one tenant, DRY=1 only counts. Free when nothing lags.

Exit 0 with the counts; STRICT=1 returns 1 when a record failed. 2: the store could not be read, or a refusal.
"""
import os
import sys

from _common import knowledge, tenants
from feedback_collector import qdrant_writer


def main() -> int:
    only, everything, dry = os.getenv("KB_TENANT", ""), bool(os.getenv("KB_ALL")), bool(os.getenv("KB_DRY"))
    try:
        names = [tenants.checked(only)] if only else knowledge.tenants_known()
        results = [qdrant_writer.reindex(t, everything=everything, dry=dry) for t in names]
    except tenants.NotATenant as e:
        print(f"  ✗ TENANT: {e}")
        return 2
    except knowledge.KnowledgeError as e:
        print(f"  ✗ the knowledge store could not be read, so nothing was indexed: {e}")
        return 2
    verb = "would index" if dry else "indexed"
    for r in results:
        print(f"  {r['tenant']}: {verb} {r['indexed']} · {'would remove' if dry else 'removed'} {r['removed']} · "
              f"no key to embed {r['no_key']} · unreadable {r['unreadable']} · failed {r['failed']}"
              + (" · STOPPED: too many failures in a row, the index or the embedder is down" if r["stopped"] else ""))
    if not results:
        print("  no tenant holds a record: nothing to index")
    failed = sum(r["failed"] for r in results)
    print(f"  VERDICT: {'FAILED ' + str(failed) if failed else 'OK'}" + (" (dry run, nothing was written)" if dry else ""))
    return 1 if failed and os.getenv("STRICT") else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:                                      # noqa: BLE001 — named, never a traceback
        print(f"  ✗ kb-reindex could not finish: {e!r}")
        sys.exit(2)
