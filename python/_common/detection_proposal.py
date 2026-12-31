"""The credential a detection proposal is signed with: VERA signs, the feedback collector verifies.

ONE owner for both ends, so the signer and the verifier cannot disagree about what was signed. It is not
IRIS_WEBHOOK_SECRET: that one signs the review that makes a proposal live, and no agent pod holds it, so whoever
can propose cannot approve.
"""
from __future__ import annotations

import hashlib
import hmac

from _common import secret_env

SECRET_ENV, HEADER = "DETECTION_PROPOSAL_SECRET", "X-Proposal-Signature"


def signature(body: bytes, env: str = SECRET_ENV) -> str:
    """The HMAC of one body as sent, "" when this pod holds no credential. `env` names another agent call's own
    credential signed the same way (`_common.tora_verdict`)."""
    secret = secret_env.declared(env)
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest() if secret else ""


def verified(body: bytes, sig, env: str = SECRET_ENV) -> bool:
    """Whether `sig` is this body signed with the credential. False when either is absent."""
    want = signature(body, env)
    return bool(want and sig) and hmac.compare_digest(want.encode(), str(sig).encode("utf-8", "replace"))


def skipped(r) -> str:
    """The collector's named reason when it answers 503 (no rule-lifecycle store until OSR-1,
    `feedback_collector.rule_proposals`), else "". A skip to record once, never an error to retry."""
    if getattr(r, "status_code", None) != 503:
        return ""
    try:
        return str((r.json() or {}).get("detail") or r.text)
    except ValueError:
        return r.text
