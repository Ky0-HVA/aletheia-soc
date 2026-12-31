"""The per-tenant knowledge store: the canonical record of what the platform may remember.
Qdrant is an index rebuilt from it. This module is the only code that speaks to `knowledge-postgres`.

A RECORD IS A POINTER, A REVISION IS A FACT. `kb_records` names a thing and points at its current revision;
`kb_revisions` holds every version, immutable: the application role has no UPDATE or DELETE on it, and a trigger
refuses both for any role. A state change is a new revision and an audit row, never an edit.

THE ATTESTATION SCALE, shared with the known-environment catalogue and the matrix: `claimed` (a person said it) →
`observed` (an agent saw it in a log) → `verified` (an analyst checked it, or a confirm check passed) →
`adjudicated` (an analyst's verdict); `superseded`, `revoked` and `expired` end a revision's use. Nothing reaches
`verified` without a named reviewer or a passed confirm check, nothing reaches `adjudicated` without a named
reviewer, and an agent's login is not a reviewer (`_check`). The table's CHECK constraints repeat the rule.

Knowledge is never evidence in a matrix cell: it suggests hypotheses and checks, and only a result on the current
case's own logs is evidence.

A CONCLUDED INCIDENT LEAVES ONE RECORD (loop B, `agents.precedents`): a `precedent` under `CASE_PRECEDENT` in its body, found by
the detection and playbook shapes it arose on (`with_shapes`), reviewed by case tag (`review_by_tag`). It seeds later plans'
hypotheses and is never evidence.

A FOLD MOVES A CASE, IT DOES NOT ERASE WHAT THE LAKE HELD. `kb_case_containers` names the incident container each case
belongs to, whichever record is written when, so ten cases folded from one incident are one source (`containers`). What
a case CONCLUDED ends with the move (`supersede_for_case`); what an agent saw in the logs stays a fact, under its container.

THE TENANT IS ENFORCED TWICE. Every call takes it as its first argument and refuses a value outside the grammar
before a connection opens; `_Tx.q` refuses a statement that does not bind it. Below that, row-level security keeps
the application role to the tenant `_tx` set for the transaction, so a query that forgot its predicate still reads
only that tenant, and a transaction that set none reads nothing. `kb_tenants()` names the tenants and nothing else.

Bodies are JSON in `text`, not `jsonb`: jsonb refuses `\\u0000`, which a log value can carry, and a record that could
not be stored would hold its close unfinished for good. A log value is kept whole or pointed at, never cut.

`psycopg` is imported when a connection is made: the deploy gates import this module where it is not installed.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import re
import sys
import time

from _common import secret_env, tenants
from _common.metrics import counter

log = logging.getLogger("aletheia.knowledge")

NotATenant = tenants.NotATenant

PRECEDENT, TENANT_CONTEXT, LESSON, CLAIM = "precedent", "tenant_context", "lesson", "claim"
KINDS = (PRECEDENT, TENANT_CONTEXT, LESSON, CLAIM)
INDEXED_KINDS = (PRECEDENT, LESSON)

CLAIMED, OBSERVED, VERIFIED, ADJUDICATED = "claimed", "observed", "verified", "adjudicated"
SUPERSEDED, REVOKED, EXPIRED = "superseded", "revoked", "expired"
ATTESTATIONS = (CLAIMED, OBSERVED, VERIFIED, ADJUDICATED, SUPERSEDED, REVOKED, EXPIRED)
ENDED = (SUPERSEDED, REVOKED, EXPIRED)
TRANSITIONS = {None: (CLAIMED, OBSERVED, VERIFIED, ADJUDICATED),
               CLAIMED: (CLAIMED, OBSERVED, VERIFIED, ADJUDICATED, SUPERSEDED, REVOKED, EXPIRED),
               OBSERVED: (OBSERVED, VERIFIED, ADJUDICATED, SUPERSEDED, REVOKED, EXPIRED),
               VERIFIED: (OBSERVED, VERIFIED, ADJUDICATED, SUPERSEDED, REVOKED, EXPIRED),
               ADJUDICATED: (OBSERVED, ADJUDICATED, SUPERSEDED, REVOKED, EXPIRED),
               EXPIRED: (OBSERVED, VERIFIED, ADJUDICATED, SUPERSEDED, REVOKED),
               SUPERSEDED: (),
               REVOKED: ()}
MACHINE_LOGINS = ("kira", "tora", "vera", "aletheia")
SHARED_LOGINS = ("administrator",)
CONFIRM_PASSED = "pass"

BASIS, ADJUDICATED_ON = "basis", "adjudicated_on"
REF_PREFIX, REF_CHARS = "KB-", 12
_REF = re.compile(rf"\b{REF_PREFIX}[0-9a-f]{{{REF_CHARS}}}\b")
CONTAINER_HOPS = 8
READ_SECRET_ENV, READ_HEADER = "KNOWLEDGE_READ_SECRET", "X-Knowledge-Signature"

CASE_PRECEDENT = "case_precedent"
TAG_REVIEW = "an IRIS case tag, whose author IRIS does not record"
APPROVE_TAG, REJECT_TAG = "kb:approve", "kb:reject"
REVIEW_ON_CASE = "its case's verdict changes, or the case is folded or split"
REVIEW_UNNAMED = "the analyst's verdict was read and IRIS names no reviewer: approve it under a named one"
PAGE = 200

HOST = os.getenv("KNOWLEDGE_PG_HOST", "knowledge-postgres.aletheia.svc.cluster.local")
PORT = int(os.getenv("KNOWLEDGE_PG_PORT", "5432"))
DBNAME = os.getenv("KNOWLEDGE_PG_DB", "knowledge")
APP_ROLE = "knowledge_app"
UNCONFIGURED = ("KNOWLEDGE_PG_PASSWORD is unset or a template placeholder, so the knowledge store cannot be reached "
                "— declare knowledge-pg-credentials.app-password (make secrets-fill)")

_WRITES = counter("knowledge_writes_total", "Knowledge store writes", ["action", "result"])
_INDEX = counter("knowledge_index_writes_total", "Index writes of the knowledge store's records", ["result"])
for _r in ("ok", "failed"):
    _INDEX.labels(_r).inc(0)


class KnowledgeError(Exception):
    """A store operation that did not happen."""


class Refused(KnowledgeError):
    """The state machine or the input refused it. No retry changes that."""


class NotFound(Refused):
    """This tenant holds no such record. A record of another tenant reads as this."""


class Unavailable(KnowledgeError):
    """The store could not be asked: no credential, no connection, an older schema. Retried."""


def configured() -> bool:
    return bool(secret_env.declared("KNOWLEDGE_PG_PASSWORD"))



_RLS_TABLES_1 = ("kb_records", "kb_revisions", "kb_case_links", "kb_audit", "kb_index_state")
_RLS_TABLES = (*_RLS_TABLES_1, "kb_case_containers", "kb_record_shapes", "kb_change_records")
_IMMUTABLE_TABLES = ("kb_revisions", "kb_audit", "kb_case_links")

MIGRATIONS = (
    (1, "records, revisions, case links, audit, index state", (
        """CREATE TABLE kb_records (
             tenant_id        text NOT NULL,
             record_id        text NOT NULL,
             kind             text NOT NULL CHECK (kind IN ('precedent', 'tenant_context', 'lesson', 'claim')),
             natural_key      text NOT NULL,
             current_revision integer NOT NULL DEFAULT 0,
             created_at       timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             updated_at       timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             PRIMARY KEY (tenant_id, record_id),
             UNIQUE (tenant_id, kind, natural_key))""",
        """CREATE TABLE kb_revisions (
             tenant_id         text NOT NULL,
             record_id         text NOT NULL,
             revision          integer NOT NULL,
             attestation       text NOT NULL CHECK (attestation IN ('claimed', 'observed', 'verified', 'adjudicated',
                                                                    'superseded', 'revoked', 'expired')),
             body              text NOT NULL,
             content_sha       text NOT NULL,
             valid_until       timestamptz,
             review_condition  text,
             source_refs       text NOT NULL,
             author            text NOT NULL,
             reviewer          text,
             reviewer_verified boolean NOT NULL DEFAULT false,
             confirm_check     text,
             basis_case_id     bigint,
             basis_iris_epoch  text NOT NULL DEFAULT '',
             superseded_by     text,
             action            text NOT NULL,
             reason            text NOT NULL DEFAULT '',
             created_at        timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             PRIMARY KEY (tenant_id, record_id, revision),
             FOREIGN KEY (tenant_id, record_id) REFERENCES kb_records (tenant_id, record_id),
             CONSTRAINT kb_revision_reviewed CHECK (attestation <> 'verified' OR reviewer IS NOT NULL
                                                    OR confirm_check IS NOT NULL),
             CONSTRAINT kb_revision_adjudicated CHECK (attestation <> 'adjudicated' OR reviewer IS NOT NULL),
             CONSTRAINT kb_revision_validity CHECK (valid_until IS NOT NULL OR review_condition IS NOT NULL))""",
        """CREATE TABLE kb_case_links (
             tenant_id    text NOT NULL,
             record_id    text NOT NULL,
             revision     integer NOT NULL,
             iris_case_id bigint NOT NULL,
             iris_epoch   text NOT NULL DEFAULT '',
             relation     text NOT NULL,
             PRIMARY KEY (tenant_id, record_id, revision, iris_case_id, iris_epoch, relation),
             FOREIGN KEY (tenant_id, record_id, revision) REFERENCES kb_revisions (tenant_id, record_id, revision))""",
        """CREATE TABLE kb_audit (
             audit_id          BIGSERIAL PRIMARY KEY,
             tenant_id         text NOT NULL,
             record_id         text NOT NULL,
             revision          integer NOT NULL,
             action            text NOT NULL,
             from_attestation  text,
             to_attestation    text NOT NULL,
             actor             text NOT NULL,
             reviewer          text,
             reviewer_verified boolean NOT NULL DEFAULT false,
             reason            text NOT NULL DEFAULT '',
             at                timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)""",
        """CREATE TABLE kb_index_state (
             tenant_id        text NOT NULL,
             record_id        text NOT NULL,
             indexed_revision integer,
             failures         integer NOT NULL DEFAULT 0,
             last_error       text,
             updated_at       timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             PRIMARY KEY (tenant_id, record_id),
             FOREIGN KEY (tenant_id, record_id) REFERENCES kb_records (tenant_id, record_id))""",
        "CREATE INDEX kb_revisions_basis ON kb_revisions (tenant_id, basis_case_id, basis_iris_epoch)",
        "CREATE INDEX kb_case_links_case ON kb_case_links (tenant_id, iris_case_id, iris_epoch)",
        "CREATE INDEX kb_audit_record ON kb_audit (tenant_id, record_id, revision)",
    ), (
        r"ALTER TABLE kb_records ADD CONSTRAINT kb_records_tenant CHECK (tenant_id ~ '^[a-z0-9_-]{1,32}$')",
        """ALTER TABLE kb_records ADD CONSTRAINT kb_records_current
             FOREIGN KEY (tenant_id, record_id, current_revision)
             REFERENCES kb_revisions (tenant_id, record_id, revision) DEFERRABLE INITIALLY DEFERRED""",
        """CREATE FUNCTION kb_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$""",
        *(f"""CREATE TRIGGER {t}_append_only BEFORE UPDATE OR DELETE ON {t}
              FOR EACH ROW EXECUTE FUNCTION kb_refuse_change()""" for t in _IMMUTABLE_TABLES),
        *(s for t in _RLS_TABLES_1 for s in (
            f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY",
            f"""CREATE POLICY {t}_tenant ON {t}
                USING (tenant_id = current_setting('aletheia.tenant', true))
                WITH CHECK (tenant_id = current_setting('aletheia.tenant', true))""")),
        """CREATE FUNCTION kb_tenants() RETURNS TABLE (tenant_id text) LANGUAGE sql SECURITY DEFINER
           SET search_path = public AS $$ SELECT DISTINCT r.tenant_id FROM kb_records r $$""",
    )),
    (2, "the incident container each case belongs to", (
        """CREATE TABLE kb_case_containers (
             tenant_id         text NOT NULL,
             iris_case_id      bigint NOT NULL,
             iris_epoch        text NOT NULL DEFAULT '',
             container_case_id bigint NOT NULL,
             reason            text NOT NULL DEFAULT '',
             updated_at        timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             PRIMARY KEY (tenant_id, iris_case_id))""",
    ), (
        r"ALTER TABLE kb_case_containers ADD CONSTRAINT kb_case_containers_tenant CHECK (tenant_id ~ '^[a-z0-9_-]{1,32}$')",
        "ALTER TABLE kb_case_containers ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE kb_case_containers FORCE ROW LEVEL SECURITY",
        """CREATE POLICY kb_case_containers_tenant ON kb_case_containers
           USING (tenant_id = current_setting('aletheia.tenant', true))
           WITH CHECK (tenant_id = current_setting('aletheia.tenant', true))""",
    )),
    (3, "the detection and playbook shapes an incident's record arose on", (
        """CREATE TABLE kb_record_shapes (
             tenant_id text NOT NULL,
             record_id text NOT NULL,
             shape     text NOT NULL,
             PRIMARY KEY (tenant_id, record_id, shape),
             FOREIGN KEY (tenant_id, record_id) REFERENCES kb_records (tenant_id, record_id))""",
        "CREATE INDEX kb_record_shapes_shape ON kb_record_shapes (tenant_id, shape)",
    ), (
        "ALTER TABLE kb_record_shapes ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE kb_record_shapes FORCE ROW LEVEL SECURITY",
        """CREATE POLICY kb_record_shapes_tenant ON kb_record_shapes
           USING (tenant_id = current_setting('aletheia.tenant', true))
           WITH CHECK (tenant_id = current_setting('aletheia.tenant', true))""",
    )),
    (4, "the change records a tenant announced its work with", (
        """CREATE TABLE kb_change_records (
             tenant_id   text NOT NULL,
             change_id   text NOT NULL,
             person      text NOT NULL,
             accounts    text NOT NULL,
             hosts       text NOT NULL,
             namespaces  text NOT NULL,
             workloads   text NOT NULL,
             actions     text NOT NULL,
             starts_at   timestamptz NOT NULL,
             ends_at     timestamptz NOT NULL,
             reason      text NOT NULL DEFAULT '',
             declared_by text NOT NULL,
             approved_by text NOT NULL,
             attestation text NOT NULL DEFAULT 'claimed' CHECK (attestation = 'claimed'),
             created_at  timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             closed_at   timestamptz,
             closed_by   text,
             PRIMARY KEY (tenant_id, change_id),
             CONSTRAINT kb_change_window CHECK (ends_at > starts_at),
             CONSTRAINT kb_change_second_person CHECK (lower(trim(approved_by)) <> lower(trim(person))))""",
    ), (
        r"ALTER TABLE kb_change_records ADD CONSTRAINT kb_change_records_tenant CHECK (tenant_id ~ '^[a-z0-9_-]{1,32}$')",
        "ALTER TABLE kb_change_records ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE kb_change_records FORCE ROW LEVEL SECURITY",
        """CREATE POLICY kb_change_records_tenant ON kb_change_records
           USING (tenant_id = current_setting('aletheia.tenant', true))
           WITH CHECK (tenant_id = current_setting('aletheia.tenant', true))""",
    )),
    (5, "the steps of announced work, and who confirmed which case's run of it", tuple(
        f"ALTER TABLE kb_change_records ADD COLUMN {column}" for column in (
            "steps text NOT NULL DEFAULT '[]'", "confirmed_case text NOT NULL DEFAULT ''",
            "confirmed_by text NOT NULL DEFAULT ''", "confirmed_others text NOT NULL DEFAULT '[]'",
            "confirmed_at timestamptz")), (
        """ALTER TABLE kb_change_records ADD CONSTRAINT kb_change_confirmed_by_another
             CHECK (lower(trim(confirmed_by)) <> lower(trim(person)))""",
    )),
)
SCHEMA_VERSION = MIGRATIONS[-1][0]


def _migration_sha(m) -> str:
    return hashlib.sha256("\n".join((*m[2], *m[3])).encode()).hexdigest()


def _reconcile_role(cur, password: str) -> None:
    cur.execute(f"SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}'")
    if not cur.fetchone():
        cur.execute(f"CREATE ROLE {APP_ROLE} LOGIN")
    cur.execute(f"ALTER ROLE {APP_ROLE} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
    cur.execute(f"SELECT format('ALTER ROLE {APP_ROLE} PASSWORD %%L', %s::text)", (password,))
    cur.execute(cur.fetchone()[0])
    cur.execute(f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}")
    cur.execute(f"GRANT SELECT, INSERT, UPDATE ON kb_records, kb_index_state, kb_case_containers TO {APP_ROLE}")
    cur.execute(f"GRANT SELECT, INSERT ON kb_record_shapes TO {APP_ROLE}")
    cur.execute(f"GRANT SELECT, INSERT, UPDATE ({', '.join((*_CLOSED, *_CONFIRMED))}) ON kb_change_records TO {APP_ROLE}")
    cur.execute(f"GRANT SELECT, INSERT ON {', '.join(_IMMUTABLE_TABLES)} TO {APP_ROLE}")
    cur.execute(f"GRANT SELECT ON kb_schema_migrations TO {APP_ROLE}")
    cur.execute(f"GRANT USAGE ON SEQUENCE kb_audit_audit_id_seq TO {APP_ROLE}")
    cur.execute("REVOKE ALL ON FUNCTION kb_tenants() FROM PUBLIC")
    cur.execute(f"GRANT EXECUTE ON FUNCTION kb_tenants() TO {APP_ROLE}")


def migrate(wait_s: int = 120) -> dict:
    """Apply what is missing, then reconcile the application role. Runs as the database's admin account in the
    `knowledge-migrate` Job: that credential is in no long-running pod. `Refused` when an applied migration differs
    from this code's, `Unavailable` when the store does not answer within `wait_s`."""
    import psycopg
    admin = secret_env.declared("KNOWLEDGE_PG_ADMIN_PASSWORD")
    app = secret_env.declared("KNOWLEDGE_PG_PASSWORD")
    if not admin or not app:
        raise Refused("KNOWLEDGE_PG_ADMIN_PASSWORD and KNOWLEDGE_PG_PASSWORD are both needed — declare "
                      "knowledge-pg-credentials (make secrets-fill)")
    deadline = time.time() + wait_s
    while True:
        try:
            conn = psycopg.connect(host=HOST, port=PORT, dbname=DBNAME, connect_timeout=5, password=admin,
                                   user=os.getenv("KNOWLEDGE_PG_ADMIN_USER", "knowledge"))
            break
        except psycopg.OperationalError as e:
            if time.time() >= deadline:
                raise Unavailable(f"{HOST}:{PORT} did not answer within {wait_s}s: {e}") from None
            time.sleep(2)
    applied = []
    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext('kb_schema_migrations'))")
            cur.execute("""CREATE TABLE IF NOT EXISTS kb_schema_migrations (
                             version integer PRIMARY KEY, name text NOT NULL, sha text NOT NULL,
                             applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
            cur.execute("SELECT version, sha FROM kb_schema_migrations")
            done = dict(cur.fetchall())
            for m in MIGRATIONS:
                sha = _migration_sha(m)
                if m[0] in done:
                    if done[m[0]] != sha:
                        raise Refused(f"migration {m[0]} ({m[1]}) was applied with different statements: add a new "
                                      f"migration instead of editing one")
                    continue
                for stmt in (*m[2], *m[3]):
                    cur.execute(stmt)
                cur.execute("INSERT INTO kb_schema_migrations (version, name, sha) VALUES (%s, %s, %s)",
                            (m[0], m[1], sha))
                applied.append(m[0])
            _reconcile_role(cur, app)
    conn.close()
    return {"applied": applied, "schema_version": SCHEMA_VERSION}



def _connect():
    """A new connection as the application role. Replaced in a scratch run with a stand-in database."""
    password = secret_env.declared("KNOWLEDGE_PG_PASSWORD")
    if not password:
        raise Unavailable(UNCONFIGURED)
    try:
        import psycopg
    except ImportError:
        raise Unavailable("this image has no psycopg: rebuild it (make build)") from None
    try:
        return psycopg.connect(host=HOST, port=PORT, dbname=DBNAME, user=APP_ROLE, password=password,
                               connect_timeout=int(os.getenv("KNOWLEDGE_PG_CONNECT_TIMEOUT_S", "5")))
    except psycopg.Error as e:
        raise Unavailable(f"{HOST}:{PORT} could not be reached: {e}") from None


_SCHEMA_SEEN = {"version": 0}


def _rows(cur) -> list:
    if not cur.description:
        return []
    names = [d[0] for d in cur.description]
    return [dict(zip(names, r)) for r in cur.fetchall()]


class _Tx:
    """One transaction under one tenant. `q` is the only way a statement reaches the store: every statement binds
    the tenant, as `%(t)s`, or it does not run."""

    def __init__(self, conn, tenant: str):
        self.conn, self.tenant = conn, tenant

    def q(self, sql: str, **params) -> list:
        if "%(t)s" not in sql:
            raise Refused(f"a statement that does not bind the tenant was not run: {sql!r}")
        cur = self.conn.cursor()
        try:
            cur.execute(sql, {"t": self.tenant, **params})
            return _rows(cur)
        finally:
            cur.close()

    def require_schema(self) -> None:
        """Once per process: code ahead of the database is named, never read as a missing record."""
        if _SCHEMA_SEEN["version"] >= SCHEMA_VERSION:
            return
        cur = self.conn.cursor()
        try:
            cur.execute("SELECT max(version) FROM kb_schema_migrations")
            _SCHEMA_SEEN["version"] = int((cur.fetchone() or [0])[0] or 0)
        finally:
            cur.close()
        if _SCHEMA_SEEN["version"] < SCHEMA_VERSION:
            raise Unavailable(f"the store's schema is at {_SCHEMA_SEEN['version']} and this code needs "
                              f"{SCHEMA_VERSION}: make kb-migrate")


@contextlib.contextmanager
def _tx(tenant):
    """A transaction for `tenant`: refused before any connection for a value outside the grammar, then the tenant is
    set for this transaction alone, which is what row-level security reads."""
    tenant = tenants.checked(tenant)
    conn = _connect()
    try:
        tx = _Tx(conn, tenant)
        try:
            tx.q("SELECT set_config('aletheia.tenant', %(t)s, true)")
            tx.require_schema()
            yield tx
            conn.commit()
        except KnowledgeError:
            conn.rollback()
            raise
        except Exception as e:                                   # noqa: BLE001 — a driver error, named
            conn.rollback()
            raise Unavailable(f"the knowledge store refused or lost the transaction: {e!r}") from None
    finally:
        conn.close()



def _name(value) -> str:
    return str(value or "").strip()


def is_person(login) -> bool:
    """A login that may review: named, and not one of the platform's own accounts."""
    name = _name(login)
    return bool(name) and name.casefold() not in MACHINE_LOGINS


def personal_login(login) -> bool:
    """Whether a login IRIS itself recorded identifies one person. The shared administrator does not, nor does the mark a
    review by case tag stands under."""
    return is_person(login) and _name(login).casefold() not in SHARED_LOGINS and _name(login) != TAG_REVIEW


def _confirm_passed(confirm) -> bool:
    return isinstance(confirm, dict) and confirm.get("result") == CONFIRM_PASSED and bool(_name(confirm.get("check")))


def _check(frm, to: str, reviewer=None, confirm=None) -> None:
    """Raise `Refused` for a step the scale does not allow. The one rule: every revision goes through it."""
    if to not in ATTESTATIONS:
        raise Refused(f"`{to}` is not an attestation: {', '.join(ATTESTATIONS)}")
    if to not in TRANSITIONS.get(frm, ()):
        raise Refused(f"a record at `{frm}` cannot become `{to}`")
    if to == ADJUDICATED and not is_person(reviewer):
        raise Refused(f"`adjudicated` needs a named reviewer, and {reviewer!r} is not one: an agent or a blank does "
                      f"not adjudicate")
    if to == VERIFIED and not (is_person(reviewer) or _confirm_passed(confirm)):
        raise Refused(f"`verified` needs a named reviewer or a passed confirm check; got reviewer {reviewer!r} and "
                      f"confirm {confirm!r}")


def ref(rid, revision=None) -> str:
    """The short id an item of the knowledge store goes by in a prompt or a note: `KB-<record>@<revision>`."""
    return f"{REF_PREFIX}{str(rid)[:REF_CHARS]}" + (f"@{int(revision)}" if str(revision or "").isdigit() else "")


def names_an_item(text) -> bool:
    """Whether `text` names an item of the knowledge store. Knowledge is never evidence, so a cell, a verdict or a
    dismissal that names one rests on nothing of this case."""
    return bool(_REF.search(str(text or "")))


def read_signature(secret: str, method: str, target: str, body: bytes = b"") -> str:
    """What a read carries: an HMAC over its method, its path and query as sent, and its body. The secret stays off the
    wire, and a signature read off it reads nothing but that same request."""
    return hmac.new(secret.encode(), b"\n".join((method.upper().encode(), target.encode(), body)), hashlib.sha256).hexdigest()


def record_id(tenant, kind: str, natural_key: str) -> str:
    """Stable for one thing in one tenant, so a re-sweep or a re-import finds the record it wrote."""
    tenants.checked(tenant)
    return hashlib.sha256("\x1f".join((tenant, str(kind), str(natural_key))).encode()).hexdigest()[:32]


def _dumps(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _loads(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _clean(value, what: str) -> str:
    """A name or a reason the store keeps in a text column, where PostgreSQL refuses a NUL."""
    text = _name(value)
    if "\x00" in text:
        raise Refused(f"{what} holds a NUL")
    return text


_CURRENT = """SELECT r.record_id, r.kind, r.natural_key, r.current_revision, r.created_at, r.updated_at,
                     v.revision, v.attestation, v.body, v.content_sha, v.valid_until, v.review_condition,
                     v.source_refs, v.author, v.reviewer, v.reviewer_verified, v.confirm_check, v.basis_case_id,
                     v.basis_iris_epoch, v.superseded_by, v.action, v.reason, v.created_at AS revised_at"""
_JOIN = """FROM kb_records r LEFT JOIN kb_revisions v ON v.tenant_id = r.tenant_id AND v.record_id = r.record_id
           AND v.revision = r.current_revision"""


def _iso(value):
    return value.isoformat() if isinstance(value, (dt.datetime, dt.date)) else value


def _shape(row: dict, tenant: str) -> dict:
    out = {**row, "tenant_id": tenant}
    for k in ("body", "source_refs", "confirm_check"):
        if k in out:
            out[k] = _loads(out[k])
    for k in ("valid_until", "created_at", "updated_at", "revised_at", "at"):
        if k in out:
            out[k] = _iso(out[k])
    if "reviewer_verified" in out:
        out["reviewer_verified"] = bool(out["reviewer_verified"])
    return out


def _locked(tx: _Tx, rid: str):
    got = tx.q(f"{_CURRENT} {_JOIN} WHERE r.tenant_id = %(t)s AND r.record_id = %(rid)s FOR UPDATE OF r", rid=rid)
    return got[0] if got else None


def _ensure_record(tx: _Tx, kind: str, natural_key: str) -> dict:
    if kind not in KINDS:
        raise Refused(f"`{kind}` is not a kind: {', '.join(KINDS)}")
    key = _clean(natural_key, "natural_key")
    if not key:
        raise Refused("a record needs a natural key: without one a re-sweep writes it again")
    rid = record_id(tx.tenant, kind, key)
    tx.q("""INSERT INTO kb_records (tenant_id, record_id, kind, natural_key)
            VALUES (%(t)s, %(rid)s, %(kind)s, %(key)s) ON CONFLICT (tenant_id, record_id) DO NOTHING""",
         rid=rid, kind=kind, key=key)
    return _locked(tx, rid)


def _write(tx: _Tx, cur: dict, to: str, *, action: str, actor: str, body=None, reviewer=None,
           reviewer_verified=False, confirm=None, reason="", valid_until=None, review_condition=None, source_refs=None,
           case_id=None, iris_epoch=None, superseded_by=None, links=()) -> dict:
    """The only writer of a revision. What the step does not name it keeps from the current revision."""
    frm = cur.get("attestation")
    _check(frm, to, reviewer, confirm)
    named, verified = _name(reviewer), bool(reviewer_verified) and is_person(reviewer) and _name(reviewer) != TAG_REVIEW
    if not named and (to == frm or to in ENDED):
        named, verified = _name(cur.get("reviewer")), bool(cur.get("reviewer_verified"))
    body_text = _dumps(body) if body is not None else cur.get("body")
    if body_text is None:
        raise Refused("a new record needs a body")
    until = (valid_until if valid_until is not None else cur.get("valid_until")) or None
    condition = review_condition if review_condition is not None else cur.get("review_condition")
    if not until and not _name(condition):
        raise Refused("a record needs `valid_until` or a review condition: nothing says when it stops being true")
    refs = _dumps(list(source_refs)) if source_refs is not None else (cur.get("source_refs") or "[]")
    if not _clean(actor, "actor"):
        raise Refused("a revision needs an actor")
    author = _clean(cur.get("author") or actor, "author")
    cid = int(case_id) if str(case_id if case_id is not None else "").isdigit() else cur.get("basis_case_id")
    epoch = _clean(iris_epoch, "iris_epoch") if iris_epoch else (cur.get("basis_iris_epoch") or "")
    revision = int(cur.get("current_revision") or 0) + 1
    tx.q("""INSERT INTO kb_revisions (tenant_id, record_id, revision, attestation, body, content_sha, valid_until,
                                      review_condition, source_refs, author, reviewer, reviewer_verified,
                                      confirm_check, basis_case_id, basis_iris_epoch, superseded_by, action, reason)
            VALUES (%(t)s, %(rid)s, %(rev)s, %(to)s, %(body)s, %(sha)s, CAST(%(until)s AS timestamptz), %(cond)s, %(refs)s,
                    %(author)s, %(reviewer)s, %(verified)s, %(confirm)s, %(cid)s, %(epoch)s, %(by)s, %(action)s,
                    %(reason)s)""",
         rid=cur["record_id"], rev=revision, to=to, body=body_text, sha=_sha(body_text), until=_iso(until),
         cond=condition, refs=refs, author=author, reviewer=named or None, verified=verified,
         confirm=_dumps(confirm) if confirm is not None else cur.get("confirm_check"), cid=cid, epoch=epoch,
         by=superseded_by or cur.get("superseded_by"), action=action, reason=_clean(reason, "reason"))
    tx.q("""UPDATE kb_records SET current_revision = %(rev)s, updated_at = CURRENT_TIMESTAMP
            WHERE tenant_id = %(t)s AND record_id = %(rid)s""", rid=cur["record_id"], rev=revision)
    for link_case, link_epoch, relation in ([(cid, epoch, BASIS)] if cid is not None else []) + list(links):
        tx.q("""INSERT INTO kb_case_links (tenant_id, record_id, revision, iris_case_id, iris_epoch, relation)
                VALUES (%(t)s, %(rid)s, %(rev)s, %(cid)s, %(epoch)s, %(rel)s)
                ON CONFLICT (tenant_id, record_id, revision, iris_case_id, iris_epoch, relation) DO NOTHING""",
             rid=cur["record_id"], rev=revision, cid=int(link_case), epoch=link_epoch or "", rel=relation)
    tx.q("""INSERT INTO kb_audit (tenant_id, record_id, revision, action, from_attestation, to_attestation, actor,
                                  reviewer, reviewer_verified, reason)
            VALUES (%(t)s, %(rid)s, %(rev)s, %(action)s, %(frm)s, %(to)s, %(actor)s, %(reviewer)s, %(verified)s,
                    %(reason)s)""",
         rid=cur["record_id"], rev=revision, action=action, frm=frm, to=to, actor=_clean(actor, "actor"),
         reviewer=named or None, verified=verified, reason=_clean(reason, "reason"))
    _WRITES.labels(action, "ok").inc()
    return {"record_id": cur["record_id"], "revision": revision, "attestation": to, "changed": True,
            "created": revision == 1, "reviewer": named or None, "reviewer_verified": verified}


def _check_body(kind: str, body) -> None:
    """A record of an indexed kind holds all a rebuild needs: without it the index is not rebuildable from the store."""
    if kind in INDEXED_KINDS and not (isinstance(body, dict) and isinstance(body.get("point"), dict)
                                      and isinstance(body.get("point_id"), int)):
        raise Refused(f"a `{kind}` record's body carries `point_id` and `point`: `make kb-reindex` writes the index "
                      f"from them")


def _unchanged(cur: dict, **more) -> dict:
    return {"record_id": cur["record_id"], "revision": cur.get("current_revision"),
            "attestation": cur.get("attestation"), "changed": False, "created": False, **more}


def _mark_indexed(tx: _Tx, rid: str, revision: int) -> None:
    tx.q("""INSERT INTO kb_index_state (tenant_id, record_id, indexed_revision, failures)
            VALUES (%(t)s, %(rid)s, %(rev)s, 0)
            ON CONFLICT (tenant_id, record_id) DO UPDATE SET indexed_revision = %(rev)s, failures = 0, last_error = NULL,
                updated_at = CURRENT_TIMESTAMP""", rid=rid, rev=int(revision))



def propose(tenant, kind: str, natural_key: str, body, *, author: str, attestation: str = CLAIMED, valid_until=None,
            review_condition=None, source_refs=(), case_id=None, iris_epoch=None, indexed_by_writer: bool = False,
            carry=(), shapes=()) -> dict:
    """A new record, or a new revision of one nobody has reviewed. Free when nothing changed. What this writes is
    inert: `claimed` or `observed`, never more. A reviewed record is not overwritten by a proposal, and a revoked or
    superseded one does not come back by being proposed again (`held`).

    `carry` names keys of `body["point"]` the current revision's value survives in when this body has none: TORA
    rewrites an entry knowing nothing of the analyst's verdict set on it since. `indexed_by_writer` says the caller
    writes the index point itself. `shapes` are the detection and playbook shapes the record arose on (`with_shapes`)."""
    if attestation not in (CLAIMED, OBSERVED):
        raise Refused(f"a proposal is `{CLAIMED}` or `{OBSERVED}`; `{attestation}` is reached by review")
    _check_body(kind, body)
    with _tx(tenant) as tx:
        cur = _ensure_record(tx, kind, natural_key)
        frm = cur.get("attestation")
        if frm is not None and attestation not in TRANSITIONS[frm]:
            return _unchanged(cur, held=frm)
        if carry and frm is not None and isinstance(body, dict) and isinstance(body.get("point"), dict):
            was = (_loads(cur.get("body")) or {}).get("point") or {}
            body = {**body, "point": {**{k: was[k] for k in carry if k in was}, **body["point"]}}
        if frm is not None and cur.get("content_sha") == _sha(_dumps(body)):
            out = _unchanged(cur)
        else:
            out = _write(tx, cur, attestation, action="propose", actor=author, body=body, valid_until=valid_until,
                         review_condition=review_condition, source_refs=source_refs, case_id=case_id,
                         iris_epoch=iris_epoch)
        if indexed_by_writer:
            _mark_indexed(tx, out["record_id"], out["revision"])
        for shape in dict.fromkeys(_clean(x, "shape") for x in shapes or ()):
            tx.q("""INSERT INTO kb_record_shapes (tenant_id, record_id, shape) VALUES (%(t)s, %(rid)s, %(shape)s)
                    ON CONFLICT (tenant_id, record_id, shape) DO NOTHING""", rid=out["record_id"], shape=shape)
        return out


def record_adjudicated(tenant, kind: str, natural_key: str, body, *, reviewer, reviewer_verified: bool, author: str,
                       source_refs=(), case_id=None, iris_epoch=None) -> dict:
    """An analyst's verdict read from IRIS, one call however often it is read. With no reviewer to name, the record
    holds the verdict at `observed` and says so (`REVIEW_UNNAMED`), never `adjudicated`. A changed verdict is a new
    revision, and the old one stays in the history."""
    _check_body(kind, body)
    with _tx(tenant) as tx:
        cur = _ensure_record(tx, kind, natural_key)
        frm = cur.get("attestation")
        if frm in (SUPERSEDED, REVOKED):
            return _unchanged(cur, held=frm)
        to = ADJUDICATED if is_person(reviewer) else OBSERVED
        sha = _sha(_dumps(body))
        if frm is not None and cur.get("content_sha") == sha and (frm == to or frm == ADJUDICATED):
            return _unchanged(cur)
        return _write(tx, cur, to, action="adjudicate" if to == ADJUDICATED else "verdict-unnamed", actor=author, body=body,
                      reviewer=reviewer if to == ADJUDICATED else None, reviewer_verified=reviewer_verified,
                      review_condition=REVIEW_ON_CASE if to == ADJUDICATED else REVIEW_UNNAMED, source_refs=source_refs,
                      case_id=case_id, iris_epoch=iris_epoch,
                      links=[(case_id, iris_epoch, ADJUDICATED_ON)] if str(case_id or "").isdigit() else ())


def stamp_observed(tenant, case_id, verdict: str, at=None, *, actor: str = "feedback-collector") -> list:
    """Set the analyst's verdict on the `observed` records of a case; their attestation stays `observed`. Returns
    `[(record_id, revision)]` of those it changed, which the index then needs."""
    if not str(case_id if case_id is not None else "").isdigit():
        return []
    out = []
    with _tx(tenant) as tx:
        found = tx.q(f"""{_CURRENT} {_JOIN} WHERE r.tenant_id = %(t)s AND v.basis_case_id = %(cid)s
                         AND v.attestation = %(att)s FOR UPDATE OF r""", cid=int(case_id), att=OBSERVED)
        for cur in found:
            body = _loads(cur["body"])
            point = body.get("point") if isinstance(body, dict) else None
            if not isinstance(point, dict) or point.get("kind") != OBSERVED or point.get("analyst_verdict") == verdict:
                continue
            stamped = {**point, "analyst_verdict": verdict, **({"adjudicated_at": at} if at else {})}
            done = _write(tx, cur, OBSERVED, action="stamp", actor=actor, body={**body, "point": stamped})
            out.append((done["record_id"], done["revision"]))
    return out


def _step(tenant, rid: str, to: str, *, action: str, actor: str, **fields) -> dict:
    with _tx(tenant) as tx:
        cur = _locked(tx, str(rid))
        if cur is None or cur.get("attestation") is None:
            raise NotFound(f"tenant {tenant} holds no record {rid}")
        return _write(tx, cur, to, action=action, actor=actor, **fields)


def observe(tenant, rid: str, *, actor: str, source_refs) -> dict:
    """`claimed` → `observed`: an agent saw it in a log, and the pointer to that log line comes with it."""
    if not source_refs:
        raise Refused("`observed` needs a pointer to what was seen")
    return _step(tenant, rid, OBSERVED, action="observe", actor=actor, source_refs=source_refs)


def verify(tenant, rid: str, *, actor: str, reviewer=None, reviewer_verified: bool = False, confirm=None,
           reason: str = "", valid_until=None) -> dict:
    """→ `verified`: a named reviewer checked it, or a confirm check on the logs passed."""
    return _step(tenant, rid, VERIFIED, action="verify", actor=actor, reviewer=reviewer,
                 reviewer_verified=reviewer_verified, confirm=confirm, reason=reason, valid_until=valid_until)


def approve(tenant, rid: str, *, actor: str, reviewer, reviewer_verified: bool = False, reason: str = "",
            valid_until=None) -> dict:
    """→ `adjudicated`: an analyst's judgement, under a name. `reviewer_verified` is True only when the name was read
    from a record IRIS wrote, never from a request's own claim."""
    return _step(tenant, rid, ADJUDICATED, action="approve", actor=actor, reviewer=reviewer,
                 reviewer_verified=reviewer_verified, reason=reason, valid_until=valid_until)


def review_by_tag(tenant, rid: str, to: str, *, actor: str, reason: str) -> dict:
    """→ `verified` or `adjudicated` on a case tag. It takes no name: IRIS records none for a tag, so the revision stands under
    `TAG_REVIEW`, unverified, and `reason` says what IRIS does show."""
    if to not in (VERIFIED, ADJUDICATED):
        raise Refused(f"a review by case tag reaches `{VERIFIED}` or `{ADJUDICATED}`, not `{to}`")
    return _step(tenant, rid, to, action="review-by-tag", actor=actor, reviewer=TAG_REVIEW, reviewer_verified=False,
                 reason=reason)


def revoke(tenant, rid: str, *, actor: str, reason: str) -> dict:
    """→ `revoked`, for good. The reason is required: an unexplained revocation cannot be judged later."""
    if not _name(reason):
        raise Refused("a revocation needs a reason")
    return _step(tenant, rid, REVOKED, action="revoke", actor=actor, reason=reason)


def supersede(tenant, rid: str, *, actor: str, reason: str, by_record_id=None) -> dict:
    """→ `superseded`: another record, or a changed case, replaces it. The record stays readable with its history."""
    if not _name(reason):
        raise Refused("superseding a record needs a reason")
    return _step(tenant, rid, SUPERSEDED, action="supersede", actor=actor, reason=reason, superseded_by=by_record_id)


def _concludes(cur: dict) -> bool:
    """Whether a record states what its case CONCLUDED: a review, an analyst's verdict set on it, or a concluded incident's
    own record. A query lesson describes the stores and an agent's observation what the lake held; a move ends neither."""
    if cur.get("kind") == LESSON:
        return False
    if cur.get("attestation") in (VERIFIED, ADJUDICATED) or cur.get("review_condition") == REVIEW_UNNAMED:
        return True
    body = _loads(cur.get("body"))
    return bool(isinstance(body, dict) and body.get(CASE_PRECEDENT)) or bool(_verdict_on(cur))


def _verdict_on(cur: dict) -> str:
    """The analyst's verdict a record's point carries, "" when it carries none."""
    body = _loads(cur.get("body"))
    point = body.get("point") if isinstance(body, dict) else None
    return str(point.get("analyst_verdict") or "") if isinstance(point, dict) else ""


def supersede_for_case(tenant, case_id, iris_epoch: str = "", *, actor: str, reason: str, by_record_id=None,
                       container_case_id=None, unless_verdict: str = "") -> list:
    """Mark what this case concluded as superseded, once the case has changed: `_concludes` says which of its records
    that is. `container_case_id` is the incident the case now belongs to: a fold or a split's `kb_case_containers` row,
    written even when nothing was superseded, because the records a case holds, and those a late task writes, follow it
    (`containers`). `unless_verdict`, for a changed verdict: only the records still carrying another one.

    An empty `iris_epoch` matches every incarnation of the case id; a record written with no epoch matches any. Free
    when nothing is left to do. Returns the records it changed."""
    if not str(case_id if case_id is not None else "").isdigit():
        raise Refused(f"`{case_id}` is not a case id")
    if container_case_id is not None and not str(container_case_id).isdigit():
        raise Refused(f"`{container_case_id}` is not a case id")
    if not _name(reason):
        raise Refused("superseding a record needs a reason")
    out = []
    epoch = iris_epoch or ""
    with _tx(tenant) as tx:
        if container_case_id is not None:
            tx.q("""INSERT INTO kb_case_containers (tenant_id, iris_case_id, iris_epoch, container_case_id, reason)
                    VALUES (%(t)s, %(cid)s, %(epoch)s, %(into)s, %(why)s)
                    ON CONFLICT (tenant_id, iris_case_id) DO UPDATE SET iris_epoch = %(epoch)s,
                        container_case_id = %(into)s, reason = %(why)s, updated_at = CURRENT_TIMESTAMP""",
                 cid=int(case_id), epoch=epoch, into=int(container_case_id), why=_clean(reason, "reason"))
        for cur in tx.q(f"""{_CURRENT} {_JOIN} WHERE r.tenant_id = %(t)s AND v.basis_case_id = %(cid)s
                            AND (CAST(%(epoch)s AS text) = '' OR v.basis_iris_epoch = %(epoch)s OR v.basis_iris_epoch = '')
                            FOR UPDATE OF r""", cid=int(case_id), epoch=epoch):
            if SUPERSEDED not in TRANSITIONS.get(cur["attestation"], ()) or not _concludes(cur):
                continue
            if unless_verdict and _verdict_on(cur) in ("", unless_verdict):
                continue
            out.append(_write(tx, cur, SUPERSEDED, action="supersede-case", actor=actor, reason=reason,
                              superseded_by=by_record_id))
    return out


def expire_due(tenant, now=None, *, actor: str = "feedback-collector") -> list:
    """Move every current record past its `valid_until` to `expired`. Returns the records it changed."""
    moment = (now or dt.datetime.now(dt.timezone.utc)).isoformat()
    out = []
    with _tx(tenant) as tx:
        for cur in tx.q(f"""{_CURRENT} {_JOIN} WHERE r.tenant_id = %(t)s AND v.valid_until IS NOT NULL
                            AND v.valid_until < CAST(%(now)s AS timestamptz)
                            AND v.attestation NOT IN ('superseded', 'revoked', 'expired') FOR UPDATE OF r""",
                        now=moment):
            out.append(_write(tx, cur, EXPIRED, action="expire", actor=actor, reason=f"past valid_until at {moment}"))
    return out



def read(tenant, rid: str, revision=None) -> dict:
    """One record of this tenant, at its current revision or a named one. `NotFound` for a record this tenant does
    not hold, whoever else holds it."""
    with _tx(tenant) as tx:
        if revision is None:
            got = tx.q(f"{_CURRENT} {_JOIN} WHERE r.tenant_id = %(t)s AND r.record_id = %(rid)s", rid=str(rid))
        else:
            got = tx.q("""SELECT r.record_id, r.kind, r.natural_key, r.current_revision, v.revision, v.attestation, v.body,
                                 v.content_sha, v.valid_until, v.review_condition, v.source_refs, v.author, v.reviewer,
                                 v.reviewer_verified, v.confirm_check, v.basis_case_id, v.basis_iris_epoch,
                                 v.superseded_by, v.action, v.reason, v.created_at AS revised_at
                          FROM kb_records r JOIN kb_revisions v ON v.tenant_id = r.tenant_id AND v.record_id = r.record_id
                          WHERE r.tenant_id = %(t)s AND r.record_id = %(rid)s AND v.revision = %(rev)s""",
                       rid=str(rid), rev=int(revision))
    if not got or got[0].get("attestation") is None:
        raise NotFound(f"tenant {tenant} holds no record {rid}" + (f" at revision {revision}" if revision else ""))
    return _shape(got[0], tenants.checked(tenant))


def find(tenant, kind: str, natural_key: str) -> dict:
    """The record of a natural key: what a writer holding the key, and no id, reads."""
    return read(tenant, record_id(tenant, kind, natural_key))


def read_many(tenant, record_ids) -> dict:
    """`{record_id: record}` of those this tenant holds, at their current revision, in one transaction. An id it does not
    hold is absent, whoever else holds it. `stored_tenant` is the tenant the row itself names, for the retrieval's check."""
    ids = [str(r) for r in dict.fromkeys(record_ids or ())]
    out: dict = {}
    if not ids:
        return out
    with _tx(tenant) as tx:
        for at in range(0, len(ids), PAGE):
            page = ids[at:at + PAGE]
            named = {f"r{i}": v for i, v in enumerate(page)}
            marks = ", ".join(f"%({k})s" for k in named)
            for row in tx.q(f"""{_CURRENT}, r.tenant_id AS stored_tenant {_JOIN}
                                WHERE r.tenant_id = %(t)s AND r.record_id IN ({marks})
                                AND v.revision IS NOT NULL""", **named):
                out[row["record_id"]] = _shape(row, tx.tenant)
    return out


def containers(tenant, case_ids) -> dict:
    """`{case id: {"container": case id, "iris_epoch": epoch}}`: the incident each case belongs to, followed through a
    fold of a fold. A case no fold moved is its own. Read per case, not per record, so a record written after the
    move is under the container too. A split writes its group's row again, so the relation follows it."""
    wanted = [int(c) for c in dict.fromkeys(case_ids or ()) if str(c if c is not None else "").isdigit()]
    out = {c: {"container": c, "iris_epoch": ""} for c in wanted}
    if not wanted:
        return out
    with _tx(tenant) as tx:
        step = {}
        frontier = list(wanted)
        for _hop in range(CONTAINER_HOPS):
            if not frontier:
                break
            named = {f"c{i}": v for i, v in enumerate(frontier)}
            marks = ", ".join(f"%({k})s" for k in named)
            got = tx.q(f"""SELECT iris_case_id, iris_epoch, container_case_id FROM kb_case_containers
                           WHERE tenant_id = %(t)s AND iris_case_id IN ({marks})""", **named)
            for row in got:
                step[int(row["iris_case_id"])] = (int(row["container_case_id"]), str(row["iris_epoch"] or ""))
            frontier = [int(r["container_case_id"]) for r in got
                        if int(r["container_case_id"]) not in step and int(r["container_case_id"]) != int(r["iris_case_id"])]
    for c in wanted:
        at, seen, epoch = c, {c}, ""
        while at in step and step[at][0] not in seen:
            at, hop_epoch = step[at]
            seen.add(at)
            epoch = epoch or hop_epoch
        out[c] = {"container": at, "iris_epoch": epoch}
    return out


def with_shapes(tenant, shapes, limit: int = PAGE) -> list:
    """This tenant's records in force that arose on any of these shapes, newest first, each once with `shapes`, the shapes it
    names of those asked: what a plan's seeds are read from."""
    wanted = [str(x) for x in dict.fromkeys(shapes or ())]
    if not wanted:
        return []
    named = {f"s{i}": v for i, v in enumerate(wanted)}
    marks = ", ".join(f"%({k})s" for k in named)
    with _tx(tenant) as tx:
        hits = tx.q(f"""SELECT s.record_id, s.shape FROM kb_record_shapes s WHERE s.tenant_id = %(t)s AND s.shape IN ({marks})""",
                    **named)
        by: dict = {}
        for h in hits:
            by.setdefault(h["record_id"], []).append(h["shape"])
        out = []
        for at in range(0, len(by), PAGE):
            page = {f"r{i}": v for i, v in enumerate(list(by)[at:at + PAGE])}
            ids = ", ".join(f"%({k})s" for k in page)
            out += tx.q(f"""{_CURRENT} {_JOIN} WHERE r.tenant_id = %(t)s AND r.record_id IN ({ids})
                            AND v.attestation NOT IN ('superseded', 'revoked', 'expired')
                            AND (v.valid_until IS NULL OR v.valid_until >= CAST(%(now)s AS timestamptz))""",
                        now=dt.datetime.now(dt.timezone.utc).isoformat(), **page)
    out = [dict(_shape(r, tx.tenant), shapes=sorted(by[r["record_id"]])) for r in out]
    out.sort(key=lambda r: (str(r.get("revised_at") or ""), r["record_id"]), reverse=True)
    return out[:max(1, int(limit))]


def case_precedents(tenant, after: str = "", limit: int = PAGE) -> list:
    """This tenant's incident records whatever their attestation, a page at a time in `record_id` order, with what the store says of
    them now: what the memory-loop measurement (kb-effect) reads."""
    with _tx(tenant) as tx:
        got = tx.q(f"""{_CURRENT} {_JOIN} WHERE r.tenant_id = %(t)s AND r.record_id > %(after)s AND v.revision IS NOT NULL
                       AND EXISTS (SELECT 1 FROM kb_record_shapes s WHERE s.tenant_id = r.tenant_id AND s.record_id = r.record_id)
                       ORDER BY r.record_id LIMIT %(limit)s""", after=str(after or ""), limit=max(1, min(int(limit), PAGE)))
    return [_shape(r, tx.tenant) for r in got]


def list_records(tenant, *, kind=None, attestation=None, case_id=None, in_force: bool = False, after: str = "",
                 limit: int = PAGE) -> list:
    """This tenant's records at their current revision, a page at a time in `record_id` order: pass the last id as
    `after`. `in_force` leaves out what has ended, and what is past its `valid_until` before the expiry pass reached
    it: what a reader that acts on a record asks for."""
    sql = [f"{_CURRENT} {_JOIN} WHERE r.tenant_id = %(t)s AND r.record_id > %(after)s AND v.revision IS NOT NULL"]
    args = {"after": str(after or ""), "limit": max(1, min(int(limit), PAGE))}
    if kind is not None:
        sql.append("AND r.kind = %(kind)s")
        args["kind"] = str(kind)
    if attestation is not None:
        sql.append("AND v.attestation = %(att)s")
        args["att"] = str(attestation)
    if case_id is not None:
        sql.append("AND v.basis_case_id = %(cid)s")
        args["cid"] = int(case_id)
    if in_force:
        sql.append("""AND v.attestation NOT IN ('superseded', 'revoked', 'expired')
                      AND (v.valid_until IS NULL OR v.valid_until >= CAST(%(now)s AS timestamptz))""")
        args["now"] = dt.datetime.now(dt.timezone.utc).isoformat()
    sql.append("ORDER BY r.record_id LIMIT %(limit)s")
    with _tx(tenant) as tx:
        got = tx.q(" ".join(sql), **args)
    return [_shape(r, tx.tenant) for r in got]


def history(tenant, rid: str) -> dict:
    """Every revision of one record, oldest first, its case links and its audit trail."""
    with _tx(tenant) as tx:
        revisions = tx.q("""SELECT revision, attestation, body, content_sha, valid_until, review_condition, source_refs,
                                   author, reviewer, reviewer_verified, confirm_check, basis_case_id, basis_iris_epoch,
                                   superseded_by, action, reason, created_at
                            FROM kb_revisions WHERE tenant_id = %(t)s AND record_id = %(rid)s ORDER BY revision""",
                         rid=str(rid))
        links = tx.q("""SELECT revision, iris_case_id, iris_epoch, relation FROM kb_case_links
                        WHERE tenant_id = %(t)s AND record_id = %(rid)s ORDER BY revision, iris_case_id""", rid=str(rid))
        audit = tx.q("""SELECT revision, action, from_attestation, to_attestation, actor, reviewer, reviewer_verified,
                               reason, at FROM kb_audit WHERE tenant_id = %(t)s AND record_id = %(rid)s
                        ORDER BY audit_id""", rid=str(rid))
    if not revisions:
        raise NotFound(f"tenant {tenant} holds no record {rid}")
    return {"record_id": str(rid), "revisions": [_shape(r, tx.tenant) for r in revisions], "case_links": links,
            "audit": [_shape(a, tx.tenant) for a in audit]}


def status(tenant) -> dict:
    """The store's own state for one tenant, for `make kb-status`."""
    with _tx(tenant) as tx:
        by = tx.q(f"""SELECT r.kind, v.attestation, count(*) AS n {_JOIN} WHERE r.tenant_id = %(t)s
                      AND v.revision IS NOT NULL GROUP BY r.kind, v.attestation""")
        lag = tx.q(f"""SELECT count(*) AS n, COALESCE(sum(i.failures), 0) AS failures
                       FROM kb_records r LEFT JOIN kb_index_state i ON i.tenant_id = r.tenant_id AND i.record_id = r.record_id
                       WHERE r.tenant_id = %(t)s AND r.current_revision > 0 AND r.kind IN ('precedent', 'lesson')
                       AND (i.indexed_revision IS NULL OR i.indexed_revision <> r.current_revision)""")
        failed = tx.q("""SELECT COALESCE(sum(failures), 0) AS n FROM kb_index_state WHERE tenant_id = %(t)s""")
        unnamed = tx.q(f"""SELECT count(*) AS n {_JOIN} WHERE r.tenant_id = %(t)s AND v.review_condition = %(c)s""",
                       c=REVIEW_UNNAMED)
        verified = tx.q(f"""SELECT count(*) AS n {_JOIN} WHERE r.tenant_id = %(t)s AND v.attestation = 'adjudicated'
                            AND v.reviewer_verified""")
        moved = tx.q("""SELECT count(*) AS n FROM kb_case_containers WHERE tenant_id = %(t)s
                        AND container_case_id <> iris_case_id""")
        by_tag = tx.q(f"""SELECT count(*) AS n {_JOIN} WHERE r.tenant_id = %(t)s AND v.reviewer = %(m)s
                          AND v.attestation IN ('verified', 'adjudicated')""", m=TAG_REVIEW)
        drafts = tx.q(f"""SELECT count(*) AS n {_JOIN} WHERE r.tenant_id = %(t)s AND v.attestation = 'observed' AND EXISTS
                          (SELECT 1 FROM kb_record_shapes s WHERE s.tenant_id = r.tenant_id AND s.record_id = r.record_id)""")
    counts: dict = {}
    for row in by:
        counts.setdefault(row["kind"], {})[row["attestation"]] = int(row["n"])
    return {"records": counts, "index_lag": int(lag[0]["n"]), "index_failures": int(failed[0]["n"]),
            "verdicts_without_a_named_reviewer": int(unnamed[0]["n"]),
            "adjudicated_reviewer_verified": int(verified[0]["n"]), "cases_moved": int(moved[0]["n"]),
            "reviewed_by_tag_unattributed": int(by_tag[0]["n"]), "incident_drafts": int(drafts[0]["n"])}


def tenants_known() -> list:
    """The tenants holding a record, read through `kb_tenants()`: the one read that crosses tenants, and it returns
    their names only. No tenant is set for it, so row-level security would answer nothing to a direct read."""
    conn = _connect()
    try:
        cur = conn.cursor()
        try:
            cur.execute("SELECT tenant_id FROM kb_tenants() ORDER BY 1")
            return [str(r[0]) for r in cur.fetchall()]
        finally:
            cur.close()
            conn.rollback()
    except KnowledgeError:
        raise
    except Exception as e:                                       # noqa: BLE001 — named
        raise Unavailable(f"the store's tenants could not be read: {e!r}") from None
    finally:
        conn.close()


def isolation_probe() -> dict:
    """Prove, on the running database, that this role cannot read across tenants: not a superuser, no BYPASSRLS,
    every tenant table under FORCE ROW LEVEL SECURITY, and a transaction naming no tenant, or a tenant with no
    records, sees none. `{"holds": bool, "failed": [why], …}`; a read that fails raises `Unavailable`."""
    conn = _connect()
    failed: list = []
    try:
        cur = conn.cursor()
        try:
            cur.execute("SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            who, superuser, bypass = cur.fetchone()
            if superuser or bypass:
                failed.append(f"{who} is {'a superuser' if superuser else 'BYPASSRLS'}: row-level security does not apply")
            cur.execute("SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(%s)",
                        (list(_RLS_TABLES),))
            seen = {r[0]: r for r in cur.fetchall()}
            for t in _RLS_TABLES:
                if t not in seen or not (seen[t][1] and seen[t][2]):
                    failed.append(f"{t} is not under FORCE ROW LEVEL SECURITY")
            cur.execute("SELECT count(*) FROM kb_records")
            none_set = int(cur.fetchone()[0])
            if none_set:
                failed.append(f"a transaction naming no tenant read {none_set} record(s)")
            cur.execute("SELECT set_config('aletheia.tenant', %s, true)", ("kb-isolation-probe",))
            cur.execute("SELECT count(*) FROM kb_records")
            other = int(cur.fetchone()[0])
            if other:
                failed.append(f"a tenant holding no record read {other} record(s)")
            cur.execute("SELECT count(*) FROM kb_tenants()")
            return {"holds": not failed, "failed": failed, "role": who, "tenants": int(cur.fetchone()[0])}
        finally:
            cur.close()
            conn.rollback()
    except KnowledgeError:
        raise
    except Exception as e:                                       # noqa: BLE001 — named
        raise Unavailable(f"the isolation probe could not run: {e!r}") from None
    finally:
        conn.close()



CHANGE = "change:"
_CHANGE_COLUMNS = ("change_id", "person", "accounts", "hosts", "namespaces", "workloads", "actions", "steps", "starts_at",
                   "ends_at", "reason", "declared_by", "approved_by")
_CLOSED, _CONFIRMED = ("closed_at", "closed_by"), ("confirmed_case", "confirmed_by", "confirmed_others", "confirmed_at")
_CHANGE_LISTS = ("accounts", "hosts", "namespaces", "workloads", "actions", "steps", "confirmed_others")


def add_change(tenant, change: dict) -> dict:
    """Store one record `agents.change_records.ChangeRecord` validated: its columns, the lists as JSON. `Refused` when the
    tenant holds that id already, open or closed: a record is written once."""
    row = {k: _dumps(change[k]) if k in _CHANGE_LISTS else change[k] for k in _CHANGE_COLUMNS}
    with _tx(tenant) as tx:
        done = tx.q(f"""INSERT INTO kb_change_records (tenant_id, {', '.join(_CHANGE_COLUMNS)})
                        VALUES (%(t)s, {', '.join(f'%({k})s' for k in _CHANGE_COLUMNS)})
                        ON CONFLICT (tenant_id, change_id) DO NOTHING RETURNING change_id, created_at""", **row)
        if not done:
            raise Refused(f"tenant {tenant} already holds change record {change['change_id']}: a record is written once, "
                          f"so close it and add another id")
    _WRITES.labels("change_add", "ok").inc()
    return done[0]


def changes(tenant, since=None, until=None) -> list:
    """The tenant's change records, newest window first; with both `since` and `until` (datetimes), those whose window
    touches that span."""
    span = "AND starts_at <= %(until)s AND ends_at >= %(since)s" if since and until else ""
    with _tx(tenant) as tx:
        rows = tx.q(f"""SELECT {', '.join((*_CHANGE_COLUMNS, *_CLOSED, *_CONFIRMED))}, attestation, created_at
                        FROM kb_change_records WHERE tenant_id = %(t)s {span} ORDER BY starts_at DESC, change_id""",
                    **({"since": since, "until": until} if span else {}))
    return [{k: _loads(v) if k in _CHANGE_LISTS else _iso(v) for k, v in r.items()} for r in rows]


def close_change(tenant, change_id: str, by: str) -> dict:
    """End a record now: its window stops at this moment, whatever it declared."""
    with _tx(tenant) as tx:
        done = tx.q("""UPDATE kb_change_records SET closed_at = CURRENT_TIMESTAMP, closed_by = %(by)s
                       WHERE tenant_id = %(t)s AND change_id = %(cid)s AND closed_at IS NULL
                       RETURNING change_id, closed_at""", cid=_name(change_id), by=_clean(by, "closed_by"))
        if not done:
            raise NotFound(f"tenant {tenant} holds no open change record {change_id}")
    _WRITES.labels("change_close", "ok").inc()
    return done[0]


def confirm_change(tenant, change: dict) -> dict:
    """Keep who confirmed which case's run of a record's steps, at this moment by the store's clock: the `confirmed_*`
    fields of a record `ChangeRecord` validated. One run at a time, so a later word takes the place of the earlier one. A
    closed record is confirmed too: the run is past."""
    said = {k: _dumps(change[k]) if k in _CHANGE_LISTS else change[k] for k in _CONFIRMED if k != "confirmed_at"}
    with _tx(tenant) as tx:
        done = tx.q(f"""UPDATE kb_change_records SET {', '.join(f'{k} = %({k})s' for k in said)}, confirmed_at = CURRENT_TIMESTAMP
                       WHERE tenant_id = %(t)s AND change_id = %(change_id)s RETURNING change_id, confirmed_at""",
                    change_id=change["change_id"], **said)
        if not done:
            raise NotFound(f"tenant {tenant} holds no change record {change['change_id']}")
    _WRITES.labels("change_confirm", "ok").inc()
    return done[0]



def index_pending(tenant, *, everything: bool = False, after: str = "", limit: int = PAGE) -> list:
    """Records whose current revision the index does not hold, in `record_id` order. `everything` asks for every
    indexed kind's record, for a wiped or re-modelled index."""
    with _tx(tenant) as tx:
        got = tx.q(f"""{_CURRENT}, i.indexed_revision {_JOIN}
                       LEFT JOIN kb_index_state i ON i.tenant_id = r.tenant_id AND i.record_id = r.record_id
                       WHERE r.tenant_id = %(t)s AND r.record_id > %(after)s AND r.current_revision > 0
                       AND r.kind IN ('precedent', 'lesson')
                       AND (%(all)s OR i.indexed_revision IS NULL OR i.indexed_revision <> r.current_revision)
                       ORDER BY r.record_id LIMIT %(limit)s""",
                   after=str(after or ""), all=bool(everything), limit=max(1, min(int(limit), PAGE)))
    return [_shape(r, tx.tenant) for r in got]


def index_done(tenant, rid: str, revision: int) -> None:
    with _tx(tenant) as tx:
        _mark_indexed(tx, str(rid), revision)
    _INDEX.labels("ok").inc()


def index_failed(tenant, rid: str, why: str) -> None:
    """The record stands and the index does not hold it. Counted here, read by `make kb-status`, and caught up by
    the next sweep or `make kb-reindex`."""
    _INDEX.labels("failed").inc()
    with _tx(tenant) as tx:
        tx.q("""INSERT INTO kb_index_state (tenant_id, record_id, failures, last_error)
                VALUES (%(t)s, %(rid)s, 1, %(why)s)
                ON CONFLICT (tenant_id, record_id) DO UPDATE SET failures = kb_index_state.failures + 1,
                    last_error = %(why)s, updated_at = CURRENT_TIMESTAMP""",
             rid=str(rid), why=str(why).replace("\x00", ""))


def main(argv: list) -> int:
    if argv[1:] == ["migrate"]:
        try:
            got = migrate(int(os.getenv("KNOWLEDGE_MIGRATE_WAIT_S", "120")))
        except KnowledgeError as e:
            print(f"[knowledge] {e}")
            return 2
        print(f"[knowledge] schema at {got['schema_version']}; applied {got['applied'] or 'nothing'}; "
              f"role {APP_ROLE} reconciled")
        return 0
    print("usage: python -m _common.knowledge migrate")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
