"""The rows behind a check answer a run cites instead of asking again (`checks.reusable`).

A unit the store answered before — on this case, a member of its umbrella, or another case on its host — is cited,
not run: that is what keeps the case's cap for the checks nobody answered.

The rows are on the answering case's Evidences tab: each `[TORA] [checks <playbook>]` task's NDJSON file holds every
row each unit returned, beside the unit that asked it (`tora_agent._record_batch`), its sha256 in its name
(`iris_enrich.store_evidence_file`). This reads them back, checks the digest, and hands them to the run as the
unit's rows. Only the units a round is about to cite are read (`checks.dispatch`), within `BUDGET_S` of the run's
wall and at most `FILES_PER_CASE` files of a case's playbook. A cited answer whose rows the matrix reads (rows, of a
check with a bearing) and whose rows cannot be read back whole, or that the wall left unread, is cited as before,
with the store's facts and without rows, and says why: asking it again would spend the cap the reuse protects, and a
cap already spent would leave the unit not run, its facts lost. Any other answer is cited as before.

The IRIS reads are the caller's (`reader`): Kira's listener serves them, and this module, imported by every role
that imports `checks`, calls none."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time

from agents import task_kind

log = logging.getLogger("aletheia.reused_rows")

_FILE = re.compile(r"^(?P<playbook>[a-z_]+)-playbook-checks-(?P<rows>\d+)rows(?:-part(?P<part>\d+)of(?P<parts>\d+))?"
                   r"-(?P<digest>[0-9a-f]{12})\.ndjson$")
BUDGET_S = 30.0
FILES_PER_CASE = 4
LATE = "the time for reading cited rows back was spent before they were read"


def bears(check: dict) -> bool:
    """Whether a check's rows can fill a cell: it declares a reading."""
    from agents import evidence_matrix
    return any(d.get("reading") for d in evidence_matrix.declarations(check or {}))


def wanted(reuse: dict, known: dict, idents=None) -> dict:
    """{identity: answer} of the cited answers among `idents` (all when None) whose rows the matrix reads and that
    do not carry them: an answer with rows, of a check with a bearing, not yet tried. A tested negative has no row
    to carry; a unit whose attempts are spent is not an answer."""
    pick = set(reuse or {}) if idents is None else set(idents)
    return {i: a for i, a in (reuse or {}).items()
            if i in pick and isinstance(a, dict) and not a.get(task_kind.SPENT_OUT) and not a.get("rows_unread")
            and int(a.get("rows") or 0) > 0 and not isinstance((a.get("check_rows") or {}).get("columns"), list)
            and bears(known.get(task_kind.unit_check(i)) or {})}


def reader(list_files, read_rows):
    """The `restore` `checks.dispatch` takes: `from_evidence` over the caller's IRIS reads
    (`iris_enrich.list_evidence_files`, `iris_enrich.read_evidence_rows`)."""
    return lambda want, clock=None: from_evidence(want, list_files, read_rows, clock)


def _clock(clock, until: float):
    """Seconds left: the run's (`clock`) or the read-back's own budget (`until`), whichever ends first."""
    def left() -> float:
        own = until - time.monotonic()
        try:
            return min(own, float(clock())) if clock is not None else own
        except (TypeError, ValueError):
            return own
    return left


def carry(reuse: dict, known: dict, idents, restore, clock=None, spent_s: float = 0.0) -> dict:
    """`{s, unread}` of the cited answers among `idents` whose rows the matrix reads (`wanted`), `reuse` changed in
    place: each read back carries its rows (`check_rows`, and `rows_from`, the file they came from); each not read
    back whole, or left unread by the time, stays cited as before, its facts and no rows (`unread`, its why under
    `rows_unread`), so the matrix leaves its cell undecided, never "no rows".
    `restore(want, clock)` is `(got, why)`; `clock` the run's seconds left, `spent_s` what earlier rounds took of
    `BUDGET_S`. No `restore`: every answer is cited as before."""
    out: dict = {"s": 0.0, "unread": []}
    want = wanted(reuse, known, idents) if restore is not None else {}
    if not want:
        return out
    t0 = time.monotonic()
    try:
        got, why = restore(want, _clock(clock, t0 + max(0.0, BUDGET_S - float(spent_s or 0))))
    except Exception as e:                                        # noqa: BLE001 — unread rows: cited without them
        got, why = {}, dict.fromkeys(want, f"reading its rows back failed ({e!r})")
    out["s"] = round(time.monotonic() - t0, 3)
    for ident, a in want.items():
        rows = (got or {}).get(ident)
        said = str((why or {}).get(ident) or "its rows were not read back")
        if isinstance(rows, dict) and isinstance((rows.get("check_rows") or {}).get("columns"), list):
            reuse[ident] = dict(a, check_rows=rows["check_rows"], rows_from=rows.get("rows_from") or {})
        else:
            reuse[ident] = dict(a, rows_unread=said)
            out["unread"].append({"identity": ident, "case_id": a.get("case_id"), "why": said})
    if out["unread"]:
        log.info("[checks] %d cited answer(s) cited without their rows, not read back: %s", len(out["unread"]),
                 "; ".join(f"{r['identity']} (case #{r['case_id']}): {r['why']}" for r in out["unread"]))
    return out


def from_evidence(want: dict, list_files, read_rows, clock=None) -> tuple:
    """({identity: {check_rows, rows_from}}, {identity: why not}) for `want`, read from the Evidences tab of each
    answering case: its playbook's checks files, newest first, each read whole and taken only when its content hashes
    to the digest in its name. `list_files(case_id)` and `read_rows(file_id, case_id, limit)` are the IRIS reads;
    `clock()` the seconds left, past which nothing more is read (`LATE`). A case that cannot be read costs only its
    own answers."""
    by: dict = {}
    got, why = {}, {}
    for ident, a in want.items():
        if not str(a.get("case_id") or "").isdigit():
            why[ident] = "the answer names no case its rows are on"
            continue
        by.setdefault((int(a["case_id"]), task_kind.unit_domain(ident)), []).append(ident)
    listed: dict = {}
    for (cid, playbook), idents in by.items():
        if _late(clock):
            why.update(dict.fromkeys(idents, LATE))
            continue
        if cid not in listed:
            listed[cid] = _listing(list_files, cid)
        try:
            found, missing = _of_case(cid, playbook, idents, listed[cid], read_rows, clock)
        except Exception as e:                                    # noqa: BLE001 — this case's answers alone
            found, missing = {}, dict.fromkeys(idents, f"reading case #{cid}'s checks files failed ({e!r})")
        got.update(found)
        why.update(missing)
    return got, why


def _late(clock) -> bool:
    try:
        return clock is not None and float(clock()) <= 0
    except (TypeError, ValueError):
        return False


def _listing(list_files, cid: int):
    try:
        return list_files(cid)
    except Exception as e:                                        # noqa: BLE001 — this case's answers alone
        return {"error": repr(e)}


def _read(read_rows, fid, cid: int, rows: int):
    try:
        return read_rows(fid, cid, rows)
    except Exception as e:                                        # noqa: BLE001 — a file not read is not taken
        log.warning("[checks] evidence file %s of case #%s not read back: %r", fid, cid, e)
        return None


def _of_case(cid: int, playbook: str, idents: list, listing, read_rows, clock=None) -> tuple:
    """The rows of `idents` in case `cid`'s files of `playbook` (`listing`, its Evidences tab), and why for each not
    found. A tab not listed whole is not read, and no file older than one that could not be read whole is: a newer
    answer may be in the file left out, and an older one is never taken over it."""
    files = listing.get("files") if isinstance(listing, dict) else None
    if not isinstance(files, list) or listing.get("incomplete"):
        err = (listing.get("incomplete") or listing.get("error")) if isinstance(listing, dict) else listing
        return {}, dict.fromkeys(idents, f"the Evidences tab of case #{cid} could not be read whole ({err!r})")
    mine = [(f, _FILE.match(str(f.get("name") or ""))) for f in files if isinstance(f, dict) and f.get("id")]
    mine = sorted(((f, m) for f, m in mine if m and m["playbook"] == playbook), key=_newest)
    left, got, bad, why, cut = set(idents), {}, [], {}, False
    for f, m in mine[:FILES_PER_CASE]:
        if not left:
            break
        if _late(clock):
            cut = True
            break
        lines = _read(read_rows, f["id"], cid, int(m["rows"]))
        if not intact(lines, m["digest"]):
            bad.append(str(f["name"]))
            break
        for ident, rows in units(lines, left).items():
            left.discard(ident)
            if _split(rows, m, len(lines)):
                why[ident] = f"its rows in `{f['name']}` may go on in the next part of that file"
                continue
            got[ident] = {"check_rows": {"columns": rows["columns"], "rows": rows["rows"]},
                          "rows_from": {"case_id": cid, "file": str(f["name"]), "sha256": m["digest"]}}
    if left and cut:
        return got, {**dict.fromkeys(left, LATE), **why}
    said = (f"`{bad[0]}` of case #{cid} did not hash to the digest in its name or could not be read, and no older "
            f"file is taken over it" if bad else
            f"no `{playbook}` checks file of case #{cid} holds its rows"
            + (f" among its newest {FILES_PER_CASE}" if len(mine) > FILES_PER_CASE else ""))
    return got, {**dict.fromkeys(left, said), **why}


def _split(rows: dict, m, lines: int) -> bool:
    """Whether a unit's rows in one part of a file split between parts may go on in the part before or after: a
    unit's rows are one run of lines (`_record_batch`), so they are whole unless they touch a cut."""
    part, parts = int(m["part"] or 1), int(m["parts"] or 1)
    return (part > 1 and rows["first"] == 0) or (part < parts and rows["last"] == lines - 1)


def _newest(item) -> tuple:
    fid = str(item[0].get("id"))
    return (0, -int(fid)) if fid.isdigit() else (1, fid)


def intact(lines, digest: str) -> bool:
    """Whether the rows read back are the whole file its name's digest was taken of: each line as
    `store_evidence_file` wrote it, joined, hashed."""
    if not isinstance(lines, list) or not lines or not digest:
        return False
    body = b"\n".join(json.dumps(r, default=str, ensure_ascii=False).encode("utf-8") for r in lines)
    return hashlib.sha256(body).hexdigest()[:len(digest)] == digest


def units(lines: list, idents) -> dict:
    """{identity: {columns, rows, first, last}} of the file lines (`{"unit", "row"}`) whose unit is one of `idents`,
    each row whole, the columns every key the unit's rows carry, in the order first seen, and the first and last line
    its rows are on."""
    want = set(idents)
    out: dict = {}
    for n, ln in enumerate(lines):
        u = str(ln.get("unit") or "") if isinstance(ln, dict) else ""
        ident = u if u.startswith("check:") else f"check:{u}"
        row = ln.get("row") if isinstance(ln, dict) else None
        if ident not in want or not isinstance(row, dict):
            continue
        got = out.setdefault(ident, {"columns": [], "rows": [], "first": n})
        got["columns"] += [str(k) for k in row if str(k) not in got["columns"]]
        got["rows"].append(row)
        got["last"] = n
    return out
