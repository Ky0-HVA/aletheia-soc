"""Who may read the knowledge store, and for which tenant (step 6). A read that crosses tenants is a leak, so
"a proposal is inert" says nothing about it. Both gates run before any store is asked, on every `/kb/*` read route.

THE CREDENTIAL (`knowledge-read-credentials`) is the agent tier's and nobody else's: the collector verifies it, Kira and
TORA sign with it. It is not IRIS_WEBHOOK_SECRET, which signs what raises or ends trust.

THE TENANT COMES FROM THE CASE, NOT FROM THE CALLER. A read naming a case takes the tenant the case state store bound when
the platform opened it (`iris_enrich.case_tenant`), and a caller naming another is refused. A case that cannot be read is a
named refusal: the caller's word is never what it falls back to. Triage has no case yet, so it names its alert's tenant, and
that is checked against the registry of tenants (`aletheia-tenant-iris-customers`, `iris_enrich.tenant_registered`). This path
proves less than the other, so it is named on the answer and counted: a holder of the credential can name any registered
tenant here.

`counts()` is what `/health` shows: refusals by reason, reads by the path they took.
"""
from __future__ import annotations

import hmac
import logging

from _common import knowledge, secret_env, tenants

log = logging.getLogger("aletheia.feedback.kb_access")

CASE_RECORD, TENANT_REGISTRY = "case_record", "tenant_registry"
PATHS = (CASE_RECORD, TENANT_REGISTRY)
PATH_KEY = "tenant_path"
TRIAGE = "tora"
REFUSALS = {"credential_undeclared": 503, "no_credential": 401, "bad_credential": 401, "not_a_tenant": 422,
            "bad_case_id": 422, "case_required": 422, "tenant_mismatch": 403, "case_absent": 404, "case_unreadable": 503,
            "tenant_not_registered": 403, "registry_unreadable": 503}

_COUNTS = {"refused": {r: 0 for r in REFUSALS}, "read": {p: 0 for p in PATHS}}


class Refused(Exception):
    """A read this gate stopped: `reason` from `REFUSALS`, `status` its HTTP status, `detail` what to tell the caller."""

    def __init__(self, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.reason, self.status, self.detail = reason, REFUSALS[reason], detail


def _refuse(reason: str, detail: str) -> None:
    _COUNTS["refused"][reason] += 1
    log.log(logging.ERROR if reason == "tenant_mismatch" else logging.WARNING, "[kb-read] refused, %s: %s", reason, detail)
    raise Refused(reason, detail)


def counts() -> dict:
    return {k: dict(v) for k, v in _COUNTS.items()}


def credential(method: str, target: str, body: bytes, signature) -> None:
    """Whether this request carries the read credential: returns, or raises `Refused`. `target` is its path and query."""
    secret = secret_env.declared(knowledge.READ_SECRET_ENV)
    if not secret:
        _refuse("credential_undeclared", f"this collector holds no {knowledge.READ_SECRET_ENV}: declare "
                                         f"knowledge-read-credentials.secret (make secrets-fill secrets)")
    if not signature:
        _refuse("no_credential", f"a read of the knowledge store carries {knowledge.READ_HEADER}")
    want = knowledge.read_signature(secret, method, target, body).encode()
    if not hmac.compare_digest(want, str(signature).encode("utf-8", "replace")):
        _refuse("bad_credential", f"{knowledge.READ_HEADER} is not this request signed with the read credential")


def _case_tenant(case_id: int) -> str:
    """The tenant the case's own record holds, or `Refused`, whatever way the read failed."""
    from agents import iris_enrich
    try:
        got = iris_enrich.case_tenant(case_id)
    except Exception as e:                                        # noqa: BLE001 — unread is a refusal, whatever raised
        _refuse("case_unreadable", f"the record of case #{case_id} could not be read: {e!r}")
    if not isinstance(got, dict) or got.get("error"):
        why = got.get("error") if isinstance(got, dict) else repr(got)
        _refuse("case_absent" if isinstance(got, dict) and got.get("absent") else "case_unreadable",
                f"the record of case #{case_id} could not be read: {why}")
    if not tenants.valid(got.get("tenant_id")):
        _refuse("case_unreadable", f"the record of case #{case_id} names no tenant")
    return got["tenant_id"]


def _registered(tenant: str) -> None:
    from agents import iris_enrich
    try:
        got = iris_enrich.tenant_registered(tenant)
    except Exception as e:                                        # noqa: BLE001 — unread is a refusal, whatever raised
        _refuse("registry_unreadable", f"the tenant registry could not be read: {e!r}")
    if not isinstance(got, dict) or got.get("error") or not isinstance(got.get("registered"), bool):
        _refuse("registry_unreadable", f"the tenant registry could not be read: {got!r}")
    if not got["registered"]:
        _refuse("tenant_not_registered", f"tenant {tenant!r} is not in the registry (aletheia-tenant-iris-customers)")


def tenant_for(named, case_id=None, *, caseless: bool = True) -> tuple:
    """`(tenant, path)` of a read naming tenant `named`, or `Refused`: no store has been asked either way. `caseless` says
    this read may name no case; it then goes by the registry."""
    if not tenants.valid(named):
        _refuse("not_a_tenant", f"{named!r} is not a tenant")
    if case_id in (None, ""):
        if not caseless:
            _refuse("case_required", "a retrieval for a case names the case: only triage has none")
        _registered(named)
        _COUNTS["read"][TENANT_REGISTRY] += 1
        return named, TENANT_REGISTRY
    if isinstance(case_id, bool) or not str(case_id).isdigit():
        _refuse("bad_case_id", f"{case_id!r} is not a case id")
    held = _case_tenant(int(case_id))
    if held != named:
        log.error("[kb-read] case #%s belongs to tenant %s; the caller named %s", case_id, held, named)
        _refuse("tenant_mismatch", f"case #{case_id} is not a case of tenant {named!r}")
    _COUNTS["read"][CASE_RECORD] += 1
    return held, CASE_RECORD
