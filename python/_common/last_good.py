"""The version of a file in force is the first that exists of:

  1. the live file, when it is sound                                          state SOUND
  2. the last sound version of it this process read                           state KEPT
  3. the copy the validating writer stored beside it, `<name>.good`, when sound  state TWIN
  4. nothing declared                                                         state NOTHING

and a file that does not exist declares nothing (state ABSENT). Whenever the answer is not 1 or ABSENT the file is
REFUSED. `Reader.read(name)` returns `Reading(value, state, why)`; `value` is None for ABSENT and NOTHING, so a caller
reads `value or <empty>` and handles no third answer.

At the first call, and whenever the directory's last scan is older than SCAN_S, the reader stats every file of the
directory and reparses the changed ones, so 2 covers every tenant from the first call on; between scans it stats the
file asked for. A refusal is logged at WARNING when it starts and every RELOG_S while it stands, with everything wrong
and the version in force, and counted. A key the reader does not ask for is reported the same way at each scan. A
read fault (open or read raising) is no refusal of content: it is not cached, the next call reads again, and it is
logged at most once per FAULT_LOG_S. No thread: the work runs inside the call that asks.

Inside `undeclared()` every reader on that thread reads every file as ABSENT and touches no directory: what a check
of code and content alone runs under (`agents.content.validate`), so its answer is the same in every pod.
"""
from __future__ import annotations

import contextlib
import contextvars
import logging
import os
import threading
import time
from collections import namedtuple

from _common.metrics import counter

log = logging.getLogger("aletheia.declarations")

SOUND, ABSENT, KEPT, TWIN, NOTHING = "sound", "absent", "kept", "twin", "nothing"
REFUSED_STATES = (KEPT, TWIN, NOTHING)
Reading = namedtuple("Reading", "value state why")
TWIN_SUFFIX = ".good"
SCAN_S, RELOG_S, FAULT_LOG_S = 10.0, 600.0, 60.0
_IN_FORCE = {KEPT: "the last sound version this process read", TWIN: "the copy the writer validated (`{twin}`)",
             NOTHING: "nothing: the tenant reads as declaring nothing here"}
_SERVING = {KEPT: "last_sound", TWIN: "twin", NOTHING: "nothing"}

_REFUSED = counter("aletheia_declaration_refused_total",
                   "Declaration files a reader refused, by store and by what it serves in their place",
                   ["store", "serving"])
_READERS: list = []
_TALLY: dict = {}


_UNDECLARED: contextvars.ContextVar = contextvars.ContextVar("declarations_undeclared", default=False)


@contextlib.contextmanager
def undeclared():
    """Within the block, on this thread, every file reads as ABSENT and no directory is touched."""
    token = _UNDECLARED.set(True)
    try:
        yield
    finally:
        _UNDECLARED.reset(token)


def _stamp(path: str):
    """The file's stat stamp; None when it does not exist. Raises OSError on a fault."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


class _Fault(Exception):
    pass


class Reader:
    """One store's directory. `directory()` names it at each call; `name_problem(name)` is "" for a file the reader
    reads and why not otherwise; `parse(path, text)` returns (value, problems), any problem refusing the file."""

    def __init__(self, store: str, directory, name_problem, parse):
        self.store, self._dir, self._name_problem, self._parse = store, directory, name_problem, parse
        self._lock = threading.Lock()
        self._seen: dict = {}
        self._good: dict = {}
        self._logged: dict = {}
        self._faulted: dict = {}
        self._unasked: dict = {}
        self._scanned: dict = {}
        _READERS.append(self)

    def read(self, name: str) -> Reading:
        if _UNDECLARED.get():
            return Reading(None, ABSENT, "")
        d = str(self._dir())
        with self._lock:
            now = time.monotonic()
            if now - self._scanned.get(d, float("-inf")) >= SCAN_S:
                self._scan(d, now)
            return self._look(os.path.join(d, name), now)

    def _scan(self, d: str, now: float) -> None:
        self._scanned[d] = now
        try:
            names = sorted(n for n in os.listdir(d) if not n.startswith("."))
        except OSError:
            names = []
        asked = {n for n in names if not self._name_problem(n)}
        unasked = {}
        for n in names:
            if n in asked or (n.endswith(TWIN_SUFFIX) and n[:-len(TWIN_SUFFIX)] in asked):
                continue
            unasked[os.path.join(d, n)] = (f"its live file `{n[:-len(TWIN_SUFFIX)]}` does not exist"
                                           if n.endswith(TWIN_SUFFIX) and not self._name_problem(n[:-len(TWIN_SUFFIX)])
                                           else self._name_problem(n))
        for p in [p for p in self._unasked if os.path.dirname(p) == d and p not in unasked]:
            del self._unasked[p]
        for p, why in unasked.items():
            last = self._unasked.get(p, ("", float("-inf")))[1]
            if now - last >= RELOG_S:
                log.warning("[declarations] %s: %s is read by no reader, so what it holds is in force nowhere: %s",
                            self.store, p, why)
                last = now
            self._unasked[p] = (why, last)
        known = {p for p in self._seen if os.path.dirname(p) == d}
        for p in sorted(known | {os.path.join(d, n) for n in asked}):
            self._look(p, now)

    def _look(self, path: str, now: float) -> Reading:
        try:
            stamp = _stamp(path)
            was = self._seen.get(path)
            if was is not None and was[0] == stamp:
                got = was[1]
            elif stamp is None:
                got = self._gone(path)
                self._seen[path] = (stamp, got)
            else:
                got = self._take(path, now)
                self._seen[path] = (stamp, got)
        except _Fault as e:
            return self._fault(path, str(e), now)
        except OSError as e:
            return self._fault(path, f"the file cannot be stat'ed: {e!r}", now)
        if got.state in REFUSED_STATES and now - self._logged.get(path, float("-inf")) >= RELOG_S:
            self._logged[path] = now
            self._say(path, got)
        return got

    def _gone(self, path: str) -> Reading:
        self._logged.pop(path, None)
        if self._good.pop(path, None) is not None:
            log.warning("[declarations] %s: %s is gone, so what it declared is no longer in force", self.store, path)
        return Reading(None, ABSENT, "")

    def _text(self, path: str) -> str:
        """The file's text; raises _Fault when it cannot be read, UnicodeDecodeError on bytes that are no text."""
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as e:
            raise _Fault(f"the file cannot be read: {e!r}") from e
        return raw.decode("utf-8")

    def _take(self, path: str, now: float) -> Reading:
        try:
            value, bad = self._parse(path, self._text(path))
        except UnicodeDecodeError as e:
            value, bad = None, [f"the file is not UTF-8 text: {e}"]
        if not bad:
            self._good[path] = value
            self._logged.pop(path, None)
            return Reading(value, SOUND, "")
        got = self._instead(path, "; ".join(str(b) for b in bad))
        _REFUSED.labels(store=self.store, serving=_SERVING[got.state]).inc()
        _TALLY[(self.store, _SERVING[got.state])] = _TALLY.get((self.store, _SERVING[got.state]), 0) + 1
        self._logged[path] = now
        self._say(path, got)
        return got

    def _instead(self, path: str, why: str) -> Reading:
        """What is in force while the live file is refused or cannot be read: 2, then 3, then 4."""
        if path in self._good:
            return Reading(self._good[path], KEPT, why)
        twin = path + TWIN_SUFFIX
        try:
            if _stamp(twin) is not None:
                value, bad = self._parse(twin, self._text(twin))
                if not bad:
                    return Reading(value, TWIN, why)
                why += f"; and `{os.path.basename(twin)}` is refused too: {'; '.join(str(b) for b in bad)}"
        except (OSError, _Fault, UnicodeDecodeError) as e:
            why += f"; and `{os.path.basename(twin)}` cannot be read: {e}"
        return Reading(None, NOTHING, why)

    def _fault(self, path: str, why: str, now: float) -> Reading:
        got = self._instead(path, why)
        if now - self._faulted.get(path, float("-inf")) >= FAULT_LOG_S:
            self._faulted[path] = now
            _TALLY[(self.store, "fault")] = _TALLY.get((self.store, "fault"), 0) + 1
            log.warning("[declarations] %s: %s cannot be read now (read again at the next call); in force: %s: %s",
                        self.store, path, self._in_force(path, got), why)
        return got

    def _in_force(self, path: str, got: Reading) -> str:
        return _IN_FORCE[got.state].format(twin=os.path.basename(path) + TWIN_SUFFIX)

    def _say(self, path: str, got: Reading) -> None:
        log.warning("[declarations] %s: %s REFUSED; in force: %s: %s", self.store, path, self._in_force(path, got),
                    got.why)

    def standing(self) -> dict:
        """{path: {state, why}} of every file refused now, and {path: why} of every key no reader asks for."""
        with self._lock:
            return {"refused": {p: {"state": r.state, "why": r.why} for p, (_s, r) in sorted(self._seen.items())
                                if r.state in REFUSED_STATES},
                    "unasked": {p: why for p, (why, _t) in sorted(self._unasked.items())}}


def refused() -> dict:
    """{store: {"refused": {path: {state, why}}, "unasked": {path: why}}} where either is not empty, {} when none."""
    out = {r.store: r.standing() for r in _READERS}
    return {k: v for k, v in out.items() if v["refused"] or v["unasked"]}


def status() -> dict:
    """For a /health: every file refused now, every key no reader asks for, and the refusals counted since start."""
    return {"refused": refused(), "refusals": {f"{s}:{v}": n for (s, v), n in sorted(_TALLY.items())}}
