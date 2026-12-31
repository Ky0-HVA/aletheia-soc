"""The credential TORA signs its triage verdict with: TORA signs, the feedback collector verifies (`POST /tora-verdict`).

A verdict that is not ESCALATE opens no case, so the FP ledger's row for it (`case_outcomes.gate_write`) is written from
this report alone, and a forged one would make a rule read as noisy. So it is signed, with TORA's own credential: not the
knowledge read credential, which Kira holds too, and not IRIS_WEBHOOK_SECRET, which no agent pod holds. Signed the way a
detection proposal is (`_common.detection_proposal`), one owner for both ends.
"""
from __future__ import annotations

from _common import detection_proposal
from _common.metrics import counter

SECRET_ENV, HEADER = "TORA_VERDICT_SECRET", "X-Verdict-Signature"

RESULTS = ("ok", "unsigned", "refused")
TALLY = dict.fromkeys(RESULTS, 0)
_REPORTS = counter("tora_verdict_reports_total", "TORA verdict reports to the feedback collector, by result", ["result"])
for _r in RESULTS:
    _REPORTS.labels(_r).inc(0)


def tally(result: str) -> None:
    TALLY[result] += 1
    _REPORTS.labels(result).inc()


def signature(body: bytes) -> str:
    return detection_proposal.signature(body, SECRET_ENV)


def verified(body: bytes, sig) -> bool:
    return detection_proposal.verified(body, sig, SECRET_ENV)
