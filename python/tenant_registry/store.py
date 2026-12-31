"""The tenant registry: which customer a tenant belongs to, which sources it sends
from, which networks each source declared and which credentials it holds. This module is the only code that
speaks to schema `tenant_registry` of `knowledge-postgres`.

THE REGISTRY IS THE ORIGIN, THE TOPIC IS A COPY. A change, its `changes` row and its `outbox` rows are one
transaction; the publisher (`publish_pass`) renders the CURRENT state of each key an outbox row names and marks
the row only after the broker acknowledged it. A row is a reason to publish, not a stored message, so a key
published twice or late still carries the newest state.

A CREDENTIAL IS NEVER STORED: `credentials.lookup_key` is its SHA-256, shown-once is the only copy of the
value. Revoking keeps the row and publishes it as `revoked`, which overwrites the entry the intake holds;
`credential_purge` later publishes the tombstone that lets the topic compact.

EVERY CHANGE NAMES AN AUTHOR AND AN APPROVER WHO IS NOT THE AUTHOR. Without single sign-on both are declared
names: `changes` is a record of who said they did and approved it, not a control that stops one person. One
exception, until the SOC Portal: `bootstrap_declared` adds or binds the tenants the deployer's
secrets.yaml declares, recorded as BOOTSTRAP_AUTHOR and BOOTSTRAP_APPROVER, texts no other change may name.

ITS OWN ROLE. `tenant_registry_app` is granted this schema's tables and nothing else in the instance; the
knowledge store's role is granted nothing here. `isolation` reads that back from the catalog.

A push source declares at least one network, and a range so wide it declares nothing, or one that overlaps an
address no customer sends from (`NO_SENDER`, the platform's own networks included), is refused, here and by the table's own CHECKs; one exception, `HOST_PEER` for a source of `HOST_TENANT`. `psycopg` is imported when a connection is made: the deploy gates import this module
where it is not installed.

AN `s3-pull` SOURCE (HT-2s) declares a bucket, its region and endpoint, a key prefix and, as its
networks, where that endpoint answers from: the same rule, so a customer's bucket is never an address of the
platform's own. The customer's read-only key is in no table: `source_s3.credential_ref` names the entries of
Secret `s3-source-credentials` that hold it. The credential row of such a source is the collector's derived token.

A PUSHED CREDENTIAL IS ACTIVATED ONCE: issued with a deadline 30 days on,
activated by the first valid use the intake reports (`activate`), revoked as `activation_expired` when no use came
in time (`expire_unactivated`); activated, it has no expiry. An `s3-pull` token has no deadline and is never either.

THE TENANT MAPS PODS MOUNT ARE RENDERED HERE (HT-2): `projections` gives each bound tenant's IRIS
customer and its customer's time zone, `projection_maps` the two maps `make tenant-projections` applies. A
tenant names its IRIS customer once (`iris_bind`, or `tenant_add`), no other tenant may name it, and a tenant with
none is in neither map, so its alerts are held as an undeclared tenant's are. Contacts never leave the registry.
"""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import sys
import time
import unicodedata

from _common import secret_env, tenants
from tenant_registry import record

log = logging.getLogger("aletheia.tenant_registry")

HOST = os.getenv("KNOWLEDGE_PG_HOST", "knowledge-postgres.aletheia.svc.cluster.local")
PORT = int(os.getenv("KNOWLEDGE_PG_PORT", "5432"))
DBNAME = os.getenv("KNOWLEDGE_PG_DB", "knowledge")
SCHEMA = "tenant_registry"
APP_ROLE = "tenant_registry_app"
PASSWORD_ENV = "TENANT_REGISTRY_PG_PASSWORD"
UNCONFIGURED = (f"{PASSWORD_ENV} is unset or a template placeholder, so the tenant registry cannot be reached: "
                f"declare tenant-registry-credentials.pg-password (make secrets-fill)")

RESERVED_TENANTS = ("_dlq", "_unparsed", "default", "sys")
SLUG = re.compile(r"^[a-z0-9_-]{1,64}$")
LOG_TYPE = re.compile(r"^[a-z0-9_]{1,48}$")
AUTO = "auto"
NAME = re.compile(r"^[^\x00-\x1f\x7f-\x9f]{1,64}$")
PLATFORM_IRIS_CUSTOMERS = {"sys": "sys"}
BOOTSTRAP_AUTHOR = "make up: declared in secrets.yaml"
BOOTSTRAP_APPROVER = "none: bootstrap before the Portal"
DECLARED_SECRET = "aletheia-tenant-customers"
CUSTOMERS_MAP, TIMEZONES_MAP = "aletheia-tenant-iris-customers", "aletheia-tenant-timezones"
CUSTOMERS_DIR, TIMEZONES_DIR = "/etc/aletheia-tenant-customers", "/etc/aletheia-tenant-timezones"
ZONES_FILE, DIGEST_KEY = "zones.txt", "registry.digest"
ONBOARDING = ("onboarding", "live", "offboarded")
MIN_PREFIX = {4: 8, 6: 32}
PLATFORM_NETWORKS = ("10.42.0.0/16", "10.43.0.0/16", "10.10.99.0/24",
                     "172.17.0.0/16", "172.18.0.0/16", "172.19.0.0/16", "172.20.0.0/16")
NO_SENDER = ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
             "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "fe80::/10", "ff00::/8") + PLATFORM_NETWORKS
HOST_TENANT = "lab"
HOST_PEER = f"{ipaddress.ip_network(record.COLLECTOR_NETWORKS[0])[1]}/32"
PURGE_AFTER_S = 24 * 3600
PUBLISH, TOMBSTONE = "publish", "tombstone"
BATCH = 500
TENANT_STEPS = {(record.ACTIVE, record.SUSPENDED), (record.SUSPENDED, record.ACTIVE),
                (record.ACTIVE, record.DELETED), (record.SUSPENDED, record.DELETED)}
SOURCE_STEPS = TENANT_STEPS
BUCKET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,62}$")
REGION = re.compile(r"^[a-z0-9-]{1,32}$")
ENDPOINT = re.compile(r"^(https?)://([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::([0-9]{1,5}))?$")
PREFIX = re.compile(r"^[^\x00-\x1f\x7f]{0,1024}$")
CREDENTIAL_REF = re.compile(r"^s3c_[0-9a-f]{16}$")
EGRESS_POLICY = "s3-collector-egress-sources"
COLLECTOR_APP = "s3-collector"
NAMESPACE = "aletheia"
_STEP_NAME = {record.SUSPENDED: "suspend", record.ACTIVE: "resume", record.DELETED: "delete"}


class RegistryError(Exception):
    """A registry operation that did not happen."""


class Refused(RegistryError):
    """The input or the registry's state refused it. No retry changes that."""


class Unavailable(RegistryError):
    """The registry could not be asked: no credential, no connection, an older schema. Retried."""


class NotDelivered(RegistryError):
    """The broker did not acknowledge a record, so no outbox row was marked."""



MIGRATIONS = (
    (1, "customers, tenants, sources, networks, credentials, changes, outbox", (
        """CREATE TABLE customers (
             customer_id      text PRIMARY KEY,
             legal_name       text NOT NULL,
             service_tier     text,
             sla              text,
             contacts         text NOT NULL DEFAULT '{}',
             timezone         text,
             retention_days   integer CHECK (retention_days > 0),
             onboarding_state text NOT NULL DEFAULT 'onboarding'
                              CHECK (onboarding_state IN ('onboarding', 'live', 'offboarded')),
             created_at       timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             updated_at       timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)""",
        """CREATE TABLE tenants (
             tenant_id         text PRIMARY KEY CHECK (tenant_id NOT IN (""" + ", ".join(f"'{t}'" for t in RESERVED_TENANTS) + """)),
             customer_id       text NOT NULL REFERENCES customers (customer_id),
             state             text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'deleted')),
             eps_limit         integer CHECK (eps_limit > 0),
             daily_event_limit bigint CHECK (daily_event_limit > 0),
             created_at        timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             updated_at        timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)""",
        """CREATE TABLE sources (
             tenant_id  text NOT NULL REFERENCES tenants (tenant_id),
             source_id  text NOT NULL,
             channel    text NOT NULL CHECK (channel IN ('webhook', 'syslog', 'syslog-mtls')),
             log_type   text NOT NULL DEFAULT 'auto',
             state      text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended')),
             created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             updated_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             PRIMARY KEY (tenant_id, source_id))""",
        """CREATE TABLE source_networks (
             tenant_id text NOT NULL,
             source_id text NOT NULL,
             network   cidr NOT NULL,
             PRIMARY KEY (tenant_id, source_id, network),
             FOREIGN KEY (tenant_id, source_id) REFERENCES sources (tenant_id, source_id))""",
        """CREATE TABLE credentials (
             credential_id text PRIMARY KEY,
             tenant_id     text NOT NULL,
             source_id     text NOT NULL,
             kind          text NOT NULL CHECK (kind IN ('token', 'syslog-key', 'cert')),
             lookup_key    text NOT NULL UNIQUE CHECK (length(lookup_key) = 64),
             not_after     timestamptz,
             created_at    timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             revoked_at    timestamptz,
             tombstoned_at timestamptz,
             FOREIGN KEY (tenant_id, source_id) REFERENCES sources (tenant_id, source_id),
             CONSTRAINT credentials_purged_after_revoked CHECK (tombstoned_at IS NULL OR revoked_at IS NOT NULL))""",
        """CREATE TABLE changes (
             change_id BIGSERIAL PRIMARY KEY,
             at        timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             author    text NOT NULL CHECK (length(trim(author)) > 0),
             approver  text NOT NULL CHECK (length(trim(approver)) > 0),
             action    text NOT NULL,
             entity    text NOT NULL,
             entity_id text NOT NULL,
             tenant_id text,
             before    text,
             after     text,
             reason    text NOT NULL DEFAULT '',
             CONSTRAINT changes_second_person CHECK (lower(trim(approver)) <> lower(trim(author))))""",
        """CREATE TABLE outbox (
             outbox_id    BIGSERIAL PRIMARY KEY,
             change_id    bigint NOT NULL REFERENCES changes (change_id),
             lookup_key   text NOT NULL,
             op           text NOT NULL CHECK (op IN ('publish', 'tombstone')),
             created_at   timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
             published_at timestamptz)""",
        "CREATE INDEX outbox_pending ON outbox (outbox_id) WHERE published_at IS NULL",
        "CREATE INDEX credentials_source ON credentials (tenant_id, source_id)",
        "CREATE INDEX changes_tenant ON changes (tenant_id, change_id)",
    ), (
        r"ALTER TABLE tenants ADD CONSTRAINT tenants_grammar CHECK (tenant_id ~ '^[a-z0-9_-]{1,32}$')",
        r"ALTER TABLE credentials ADD CONSTRAINT credentials_lookup_key CHECK (lookup_key ~ '^[0-9a-f]{64}$')",
        """ALTER TABLE source_networks ADD CONSTRAINT source_networks_declares_something
             CHECK (masklen(network) >= CASE family(network) WHEN 4 THEN 8 ELSE 32 END)""",
        """ALTER TABLE source_networks ADD CONSTRAINT source_networks_names_a_sender
             CHECK (NOT (network && ANY (ARRAY['""" + "', '".join(NO_SENDER) + """']::cidr[])))""",
        """CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$""",
        """CREATE TRIGGER changes_append_only BEFORE UPDATE OR DELETE ON changes
           FOR EACH ROW EXECUTE FUNCTION refuse_change()""",
    )),
    (2, "s3-pull sources, and a source can be deleted", (
        """CREATE TABLE source_s3 (
             tenant_id      text NOT NULL,
             source_id      text NOT NULL,
             bucket         text NOT NULL CHECK (length(bucket) > 0),
             region         text NOT NULL CHECK (length(region) > 0),
             endpoint       text NOT NULL CHECK (length(endpoint) > 0),
             prefix         text NOT NULL DEFAULT '',
             credential_ref text NOT NULL UNIQUE,
             PRIMARY KEY (tenant_id, source_id),
             FOREIGN KEY (tenant_id, source_id) REFERENCES sources (tenant_id, source_id))""",
    ), (
        "ALTER TABLE sources DROP CONSTRAINT IF EXISTS sources_channel_check",
        "ALTER TABLE sources ADD CONSTRAINT sources_channel_check "
        "CHECK (channel IN ('webhook', 'syslog', 'syslog-mtls', 's3-pull'))",
        "ALTER TABLE sources DROP CONSTRAINT IF EXISTS sources_state_check",
        "ALTER TABLE sources ADD CONSTRAINT sources_state_check CHECK (state IN ('active', 'suspended', 'deleted'))",
        r"ALTER TABLE source_s3 ADD CONSTRAINT source_s3_credential_ref CHECK (credential_ref ~ '^s3c_[0-9a-f]{16}$')",
    )),
    (3, "a pushed credential is activated by its first valid use within 30 days, and not_after is gone", (
        "ALTER TABLE credentials ADD COLUMN activation_deadline timestamptz",
        "ALTER TABLE credentials ADD COLUMN activated_at timestamptz",
        "ALTER TABLE credentials ADD COLUMN revoked_reason text",
    ), (
        """INSERT INTO changes (author, approver, action, entity, entity_id, tenant_id, before, after, reason)
           SELECT 'migration-3', 'tenant-registry', 'credential-revoke', 'credential', credential_id, tenant_id,
                  NULL, NULL, 'not_after passed before not_after was removed'
           FROM credentials WHERE revoked_at IS NULL AND not_after IS NOT NULL AND not_after <= CURRENT_TIMESTAMP""",
        """UPDATE credentials SET revoked_at = CURRENT_TIMESTAMP, revoked_reason = 'credential_expired'
           WHERE revoked_at IS NULL AND not_after IS NOT NULL AND not_after <= CURRENT_TIMESTAMP""",
        """UPDATE credentials c SET activation_deadline = CURRENT_TIMESTAMP + interval '30 days'
           FROM sources s WHERE s.tenant_id = c.tenant_id AND s.source_id = c.source_id
             AND s.channel <> 's3-pull' AND c.revoked_at IS NULL""",
        "ALTER TABLE credentials DROP COLUMN not_after",
        """ALTER TABLE credentials ADD CONSTRAINT credentials_revoked_reason
             CHECK (revoked_reason IS NULL OR revoked_at IS NOT NULL)""",
    )),
    (4, "a tenant names its own IRIS customer", (
        "ALTER TABLE tenants ADD COLUMN iris_customer text",
        "CREATE UNIQUE INDEX tenants_iris_customer ON tenants (lower(iris_customer)) WHERE iris_customer IS NOT NULL",
    ), (
        r"""ALTER TABLE tenants ADD CONSTRAINT tenants_iris_customer_name
             CHECK (iris_customer IS NULL OR (iris_customer ~ '^[^[:cntrl:]]{1,64}$'
                    AND iris_customer = btrim(iris_customer) AND lower(iris_customer) NOT IN ("""
        + ", ".join(f"'{n.lower()}'" for n in PLATFORM_IRIS_CUSTOMERS.values()) + """)))""",
    )),
    (5, "a source of tenant lab may declare the node's cni0 address, the host lane's shippers", (), (
        "ALTER TABLE source_networks DROP CONSTRAINT source_networks_names_a_sender",
        """ALTER TABLE source_networks ADD CONSTRAINT source_networks_names_a_sender
             CHECK (NOT (network && ANY (ARRAY['""" + "', '".join(NO_SENDER) + """']::cidr[]))
                    OR (tenant_id = '""" + HOST_TENANT + "' AND network = '" + HOST_PEER + """'::cidr))""",
    )),
)
SCHEMA_VERSION = MIGRATIONS[-1][0]

ROLE_GRANTS = (
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {APP_ROLE}",
    f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.customers, {SCHEMA}.tenants, {SCHEMA}.sources, "
    f"{SCHEMA}.credentials, {SCHEMA}.outbox TO {APP_ROLE}",
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.source_networks TO {APP_ROLE}",
    f"GRANT SELECT, INSERT ON {SCHEMA}.source_s3 TO {APP_ROLE}",
    f"GRANT SELECT, INSERT ON {SCHEMA}.changes TO {APP_ROLE}",
    f"GRANT SELECT ON {SCHEMA}.schema_migrations TO {APP_ROLE}",
    f"GRANT USAGE ON SEQUENCE {SCHEMA}.changes_change_id_seq, {SCHEMA}.outbox_outbox_id_seq TO {APP_ROLE}",
)


def _migration_sha(m) -> str:
    return hashlib.sha256("\n".join((*m[2], *m[3])).encode()).hexdigest()


def _reconcile_role(cur, password: str) -> None:
    cur.execute(f"SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}'")
    if not cur.fetchone():
        cur.execute(f"CREATE ROLE {APP_ROLE} LOGIN")
    cur.execute(f"ALTER ROLE {APP_ROLE} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
    cur.execute(f"SELECT format('ALTER ROLE {APP_ROLE} PASSWORD %%L', %s::text)", (password,))
    cur.execute(cur.fetchone()[0])
    for stmt in ROLE_GRANTS:
        cur.execute(stmt)


def migrate(wait_s: int = 120) -> dict:
    """Create the schema, apply what is missing, then reconcile the application role. Runs as the database's
    admin account in the `knowledge-migrate` Job, after the knowledge store's own migration. `Refused` when an
    applied migration differs from this code's, `Unavailable` when the instance does not answer within `wait_s`."""
    import psycopg
    admin = secret_env.declared("KNOWLEDGE_PG_ADMIN_PASSWORD")
    app = secret_env.declared(PASSWORD_ENV)
    if not admin or not app:
        raise Refused(f"KNOWLEDGE_PG_ADMIN_PASSWORD and {PASSWORD_ENV} are both needed: declare "
                      f"knowledge-pg-credentials and tenant-registry-credentials (make secrets-fill)")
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
            cur.execute(f"SELECT pg_advisory_xact_lock(hashtext('{SCHEMA}.schema_migrations'))")
            cur.execute(f"CREATE SCHEMA IF NOT EXISTS {SCHEMA}")
            cur.execute(f"SET LOCAL search_path = {SCHEMA}")
            cur.execute("""CREATE TABLE IF NOT EXISTS schema_migrations (
                             version integer PRIMARY KEY, name text NOT NULL, sha text NOT NULL,
                             applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
            cur.execute("SELECT version, sha FROM schema_migrations")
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
                cur.execute("INSERT INTO schema_migrations (version, name, sha) VALUES (%s, %s, %s)",
                            (m[0], m[1], sha))
                applied.append(m[0])
            _reconcile_role(cur, app)
    conn.close()
    return {"applied": applied, "schema_version": SCHEMA_VERSION}



def _connect():
    """A new connection as the application role, on this schema alone. Replaced in a scratch run with a stand-in."""
    password = secret_env.declared(PASSWORD_ENV)
    if not password:
        raise Unavailable(UNCONFIGURED)
    try:
        import psycopg
    except ImportError:
        raise Unavailable("this image has no psycopg: rebuild it (make build-agents)") from None
    try:
        return psycopg.connect(host=HOST, port=PORT, dbname=DBNAME, user=APP_ROLE, password=password,
                               options=f"-c search_path={SCHEMA}",
                               connect_timeout=int(os.getenv("KNOWLEDGE_PG_CONNECT_TIMEOUT_S", "5")))
    except psycopg.Error as e:
        raise Unavailable(f"{HOST}:{PORT} could not be reached: {e}") from None


class _Tx:
    """One transaction. `q` is the only way a statement reaches the registry."""

    def __init__(self, conn):
        self.conn = conn

    def q(self, sql: str, **params) -> list:
        cur = self.conn.cursor()
        try:
            cur.execute(sql, params or None)
            if not cur.description:
                return []
            names = [d[0] for d in cur.description]
            return [dict(zip(names, r)) for r in cur.fetchall()]
        finally:
            cur.close()

    def one(self, sql: str, **params):
        rows = self.q(sql, **params)
        return rows[0] if rows else None


@contextlib.contextmanager
def _tx(write: bool = False):
    """A transaction on the registry. Writers take one lock, so a change reads the state it replaces."""
    conn = _connect()
    try:
        tx = _Tx(conn)
        try:
            try:
                at = int((tx.one("SELECT max(version) AS v FROM schema_migrations") or {}).get("v") or 0)
            except Exception as e:                               # noqa: BLE001 - no schema yet, or no grant
                raise Unavailable(f"schema {SCHEMA} could not be read ({e!r}): make kb-migrate") from None
            if at < SCHEMA_VERSION:
                raise Unavailable(f"the registry's schema is at {at} and this code needs {SCHEMA_VERSION}: "
                                  f"make kb-migrate")
            if write:
                tx.q("SELECT pg_advisory_xact_lock(hashtext('tenant_registry.write'))")
            yield tx
            conn.commit()
        except RegistryError:
            conn.rollback()
            raise
        except record.NotSigned as e:
            conn.rollback()
            raise Unavailable(str(e)) from None
        except Exception as e:                                   # noqa: BLE001 - a driver error, named
            conn.rollback()
            raise Unavailable(f"the tenant registry refused or lost the transaction: {e!r}") from None
    finally:
        conn.close()



class Who:
    """The declared author and approver of one change, and why. Declared: nothing here proves either name."""

    def __init__(self, author, approver, reason=""):
        self.author, self.approver = str(author or "").strip(), str(approver or "").strip()
        self.reason = str(reason or "").strip()
        for what, v in (("AUTHOR", self.author), ("APPROVER", self.approver)):
            if not NAME.fullmatch(v):
                raise Refused(f"{what} must name a person in 1 to 64 characters; got {v!r}")
        if self.author.lower() == self.approver.lower():
            raise Refused(f"the approver must be a second person: AUTHOR and APPROVER are both {self.author!r}")
        if {self.author.lower(), self.approver.lower()} & {BOOTSTRAP_AUTHOR.lower(), BOOTSTRAP_APPROVER.lower()}:
            raise Refused("AUTHOR and APPROVER name people: the texts of the bootstrap before the Portal are written "
                          "only by make tenant-bootstrap")


class _Bootstrap(Who):
    """The record of `bootstrap_declared`, the one change without a second person. It does not
    call Who's own check, which refuses these texts to every other change."""

    def __init__(self, reason: str):
        self.author, self.approver, self.reason = BOOTSTRAP_AUTHOR, BOOTSTRAP_APPROVER, reason


def tenant_id(value) -> str:
    try:
        tenant = tenants.checked(value)
    except tenants.NotATenant as e:
        raise Refused(str(e)) from None
    if tenant in RESERVED_TENANTS:
        raise Refused(f"tenant {tenant!r} is the platform's own name and is never a customer's")
    return tenant


def slug(value, what: str) -> str:
    if not isinstance(value, str) or not SLUG.fullmatch(value):
        raise Refused(f"{what} {value!r} is not an id (want /{SLUG.pattern}/)")
    return value


def log_type(value) -> str:
    if not isinstance(value, str) or not LOG_TYPE.fullmatch(value):
        raise Refused(f"log type {value!r} is not `{AUTO}` or a vendor name (want /{LOG_TYPE.pattern}/)")
    return value


def s3_source(*, bucket=None, region=None, endpoint=None, prefix=None) -> dict:
    """What an `s3-pull` source declares about its bucket, checked. The endpoint defaults to AWS S3's for the region;
    another S3-compatible store names its own (scheme, host and port, nothing else)."""
    bucket, region = str(bucket or "").strip(), str(region or "").strip()
    endpoint, prefix = str(endpoint or "").strip(), str(prefix or "")
    if not BUCKET.fullmatch(bucket):
        raise Refused(f"BUCKET {bucket!r} is not a bucket name (want /{BUCKET.pattern}/)")
    if not REGION.fullmatch(region):
        raise Refused(f"REGION {region!r} is not a region name (want /{REGION.pattern}/): the request signature "
                      f"names it, so it is never guessed")
    endpoint = endpoint or f"https://s3.{region}.amazonaws.com"
    m = ENDPOINT.fullmatch(endpoint)
    if not m or (m.group(3) and not 0 < int(m.group(3)) < 65536):
        raise Refused(f"S3_ENDPOINT {endpoint!r} is not scheme://host[:port] (http or https, no path, query or user)")
    if not PREFIX.fullmatch(prefix):
        raise Refused("PREFIX holds a control character or is longer than 1024 characters")
    return {"bucket": bucket, "region": region, "endpoint": endpoint, "prefix": prefix}


def endpoint_port(endpoint: str) -> int:
    """The TCP port an endpoint is reached on: its own, or its scheme's."""
    m = ENDPOINT.fullmatch(str(endpoint or ""))
    if not m:
        raise Refused(f"endpoint {endpoint!r} is not scheme://host[:port]")
    return int(m.group(3)) if m.group(3) else (443 if m.group(1) == "https" else 80)


def networks(values, tenant=None) -> list:
    """The declared source networks, canonical and sorted. At least one, each a network address that names
    senders: a host address with a prefix, a range wider than `MIN_PREFIX`, and a range overlapping any of
    `NO_SENDER` are refused, but `HOST_PEER` for a source of `HOST_TENANT`. For an `s3-pull` source they are where
    its endpoint answers from."""
    out = set()
    for raw in values or ():
        text = str(raw).strip()
        if "/" not in text:
            raise Refused(f"network {text!r} has no prefix length: write a single address as {text}/32 "
                          f"(or /128 for IPv6)")
        try:
            net = ipaddress.ip_network(text, strict=True)
        except ValueError as e:
            raise Refused(f"network {text!r} is not a CIDR range: {e}") from None
        if net.prefixlen < MIN_PREFIX[net.version]:
            raise Refused(f"network {net} is wider than a /{MIN_PREFIX[net.version]}: a range that wide declares "
                          f"no sender")
        hit = [n for n in map(ipaddress.ip_network, NO_SENDER) if n.version == net.version and net.overlaps(n)]
        if hit and not (tenant == HOST_TENANT and str(net) == HOST_PEER):
            what = ("the platform's own pod, service, node or Docker network: a sender there is a pod or a process "
                    "on the SOC host" if str(hit[0]) in PLATFORM_NETWORKS else
                    "loopback, unspecified, reserved, IPv4-mapped, NAT64, link-local or multicast")
            raise Refused(f"network {net} overlaps {hit[0]} ({what}): it names no customer's sender")
        out.add(str(net))
    if not out:
        raise Refused("a source declares at least one network (NETWORKS=cidr[,cidr]): where a push source sends "
                      "from, where an s3-pull source's endpoint answers from")
    return sorted(out)


def positive(value, what: str):
    text = str(value if value is not None else "").strip()
    if not text:
        return None
    if not text.isdigit() or int(text) <= 0:
        raise Refused(f"{what} must be a whole number above 0; got {text!r}")
    return int(text)


def contacts(value) -> dict:
    """`severity=contact,severity=contact` as a mapping. A contact is kept whole."""
    out = {}
    for part in [p for p in str(value or "").split(",") if p.strip()]:
        level, sep, who = part.partition("=")
        if not sep or not SLUG.fullmatch(level.strip()) or not who.strip():
            raise Refused(f"CONTACTS entry {part!r} is not severity=contact")
        out[level.strip()] = who.strip()
    return out


def _zones() -> frozenset:
    import zoneinfo
    return frozenset(zoneinfo.available_timezones())


def iana_zone(value) -> str:
    """A zone name of the IANA database this image holds. `Unavailable` when the image holds none."""
    zone, known = str(value or "").strip(), _zones()
    if not known:
        raise Unavailable("this image has no time zone database (tzdata), so no zone can be checked")
    if zone not in known:
        raise Refused(f"TIMEZONE {zone!r} is not an IANA zone name (want e.g. Asia/Ho_Chi_Minh or UTC)")
    return zone


def iris_customer(value) -> str:
    """The name of the IRIS customer a tenant's cases and IRIS Alerts are filed under, checked."""
    name = str(value or "").strip()
    if not NAME.fullmatch(name) or any(unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in name):
        raise Refused(f"IRIS_CUSTOMER must name an IRIS customer in 1 to 64 characters, no control, format, line or "
                      f"paragraph separator character; got {name!r}")
    if name.lower() in {n.lower() for n in PLATFORM_IRIS_CUSTOMERS.values()}:
        raise Refused(f"IRIS customer {name!r} is the platform's own (tenant "
                      f"{', '.join(PLATFORM_IRIS_CUSTOMERS)}): no customer's tenant is filed under it")
    return name


def _bound_elsewhere(tx, name: str, tenant: str) -> None:
    other = tx.one("SELECT tenant_id FROM tenants WHERE lower(iris_customer) = lower(%(n)s) AND tenant_id <> %(t)s",
                   n=name, t=tenant)
    if other:
        raise Refused(f"IRIS customer {name!r} is already the one of tenant {other['tenant_id']!r}: two tenants under "
                      f"one IRIS customer would be told apart by nothing (a deleted tenant keeps its own)")


def customer_fields(*, legal_name=None, service_tier=None, sla=None, contact_list=None, timezone=None,
                    retention_days=None, onboarding_state=None) -> dict:
    """The customer columns a command named, checked. A column not named is not in the answer."""
    out = {}
    for col, v in (("legal_name", legal_name), ("service_tier", service_tier), ("sla", sla)):
        if str(v or "").strip():
            out[col] = str(v).strip()
    if str(contact_list or "").strip():
        out["contacts"] = json.dumps(contacts(contact_list), sort_keys=True, ensure_ascii=False)
    if str(timezone or "").strip():
        out["timezone"] = iana_zone(timezone)
    if positive(retention_days, "RETENTION_DAYS") is not None:
        out["retention_days"] = positive(retention_days, "RETENTION_DAYS")
    if str(onboarding_state or "").strip():
        if onboarding_state not in ONBOARDING:
            raise Refused(f"ONBOARDING {onboarding_state!r} is not one of {', '.join(ONBOARDING)}")
        out["onboarding_state"] = onboarding_state
    return out



def _plain(row) -> dict:
    """A row as JSON can hold it: times as ISO text."""
    return {k: (v.isoformat() if isinstance(v, (dt.datetime, dt.date)) else v) for k, v in (row or {}).items()}


def _change(tx: _Tx, who: Who, action: str, entity: str, entity_id: str, tenant, before, after, keys=(),
            op: str = PUBLISH) -> int:
    """The one statement that writes a change, and the outbox rows for every key it touches."""
    cid = tx.one("""INSERT INTO changes (author, approver, action, entity, entity_id, tenant_id, before, after, reason)
                    VALUES (%(author)s, %(approver)s, %(action)s, %(entity)s, %(eid)s, %(tenant)s, %(before)s,
                            %(after)s, %(reason)s) RETURNING change_id""",
                 author=who.author, approver=who.approver, action=action, entity=entity, eid=entity_id, tenant=tenant,
                 before=None if before is None else json.dumps(_plain(before), sort_keys=True, ensure_ascii=False),
                 after=None if after is None else json.dumps(_plain(after), sort_keys=True, ensure_ascii=False),
                 reason=who.reason)["change_id"]
    for key in keys:
        tx.q("INSERT INTO outbox (change_id, lookup_key, op) VALUES (%(cid)s, %(key)s, %(op)s)",
             cid=cid, key=key, op=op)
    return cid


def _keys(tx: _Tx, tenant: str, source=None) -> list:
    """The published keys of a tenant, or of one of its sources: every credential not yet purged."""
    rows = tx.q("""SELECT lookup_key FROM credentials WHERE tenant_id = %(t)s AND tombstoned_at IS NULL
                   AND (CAST(%(s)s AS text) IS NULL OR source_id = %(s)s) ORDER BY lookup_key""", t=tenant, s=source)
    return [r["lookup_key"] for r in rows]


def _tenant(tx: _Tx, tenant: str) -> dict:
    row = tx.one("SELECT * FROM tenants WHERE tenant_id = %(t)s", t=tenant)
    if not row:
        raise Refused(f"no tenant {tenant!r} in the registry (make tenant-list)")
    return row


def _open_to_logs(tx: _Tx, tenant: str, what: str) -> dict:
    """The tenant, when it may take `what`: not deleted, and filed under an IRIS customer, since an alert of a tenant
    that names none is held as unmapped for good."""
    row = _tenant(tx, tenant)
    if row["state"] == record.DELETED:
        raise Refused(f"tenant {tenant!r} is deleted: it takes no new {what}")
    if not row["iris_customer"]:
        raise Refused(f"tenant {tenant!r} files under no IRIS customer, so every alert of its logs would be held as "
                      f"unmapped: it takes no {what} until it names one. Run first: make tenant-iris-bind "
                      f"TENANT={tenant} IRIS_CUSTOMER=\"...\" AUTHOR=... APPROVER=...")
    return row


def _source(tx: _Tx, tenant: str, source: str) -> dict:
    row = tx.one("SELECT * FROM sources WHERE tenant_id = %(t)s AND source_id = %(s)s", t=tenant, s=source)
    if not row:
        raise Refused(f"tenant {tenant!r} has no source {source!r} (make tenant-list TENANT={tenant})")
    return row


def _networks(tx: _Tx, tenant: str, source: str) -> list:
    return [r["network"] for r in tx.q("""SELECT CAST(network AS text) AS network FROM source_networks
                                          WHERE tenant_id = %(t)s AND source_id = %(s)s ORDER BY 1""",
                                       t=tenant, s=source)]


def tenant_add(who: Who, customer, tenant, *, eps_limit=None, daily_event_limit=None, iris_name=None,
               **customer_columns) -> dict:
    """A tenant under `customer`, which is created when the registry does not hold it yet, and with `iris_name` the
    IRIS customer its cases are filed under, in the same change."""
    customer, tenant = slug(customer, "CUSTOMER"), tenant_id(tenant)
    eps, daily = positive(eps_limit, "EPS"), positive(daily_event_limit, "DAILY")
    name = iris_customer(iris_name) if str(iris_name or "").strip() else None
    fields = customer_fields(**customer_columns)
    with _tx(write=True) as tx:
        if tx.one("SELECT 1 AS x FROM tenants WHERE tenant_id = %(t)s", t=tenant):
            raise Refused(f"tenant {tenant!r} is already in the registry")
        if name:
            _bound_elsewhere(tx, name, tenant)
        created = not tx.one("SELECT 1 AS x FROM customers WHERE customer_id = %(c)s", c=customer)
        if created:
            if "legal_name" not in fields:
                raise Refused(f"customer {customer!r} is new: name it (LEGAL_NAME=...)")
            cols = {"customer_id": customer, **fields}
            tx.q(f"INSERT INTO customers ({', '.join(cols)}) VALUES ({', '.join(f'%({c})s' for c in cols)})", **cols)
            _change(tx, who, "customer-add", "customer", customer, None, None,
                    tx.one("SELECT * FROM customers WHERE customer_id = %(c)s", c=customer))
        elif fields:
            raise Refused(f"customer {customer!r} is already in the registry: change it with make "
                          f"tenant-customer-set, then add the tenant without customer fields")
        tx.q("""INSERT INTO tenants (tenant_id, customer_id, eps_limit, daily_event_limit, iris_customer)
                VALUES (%(t)s, %(c)s, %(eps)s, %(daily)s, %(n)s)""", t=tenant, c=customer, eps=eps, daily=daily, n=name)
        _change(tx, who, "tenant-add", "tenant", tenant, tenant, None, _tenant(tx, tenant))
    return {"tenant_id": tenant, "customer_id": customer, "customer_created": created, "iris_customer": name}


def iris_bind(who: Who, tenant, name) -> dict:
    """Name the IRIS customer a tenant's cases and IRIS Alerts are filed under. Set once: the same name again
    changes nothing, another is refused, because the cases already filed under the first would lose their tenant."""
    tenant, name = tenant_id(tenant), iris_customer(name)
    with _tx(write=True) as tx:
        before = _tenant(tx, tenant)
        if before["state"] == record.DELETED:
            raise Refused(f"tenant {tenant!r} is deleted: its IRIS customer stays as it was, for its cases")
        if before["iris_customer"] == name:
            return {"tenant_id": tenant, "iris_customer": name, "changed": False}
        if before["iris_customer"]:
            raise Refused(f"tenant {tenant!r} is filed under IRIS customer {before['iris_customer']!r}: that is set "
                          f"once, because the cases already filed under it would lose their tenant")
        _bound_elsewhere(tx, name, tenant)
        tx.q("UPDATE tenants SET iris_customer = %(n)s, updated_at = CURRENT_TIMESTAMP WHERE tenant_id = %(t)s",
             n=name, t=tenant)
        _change(tx, who, "tenant-iris-bind", "tenant", tenant, tenant, before, _tenant(tx, tenant))
    return {"tenant_id": tenant, "iris_customer": name, "changed": True}


def declared_problems(declared) -> list:
    """[ONE-OFF] What the registry's own rules refuse in a declaration bootstrap_declared would be given, read with no
    registry: a tenant id or an IRIS customer name refused, two tenants under one IRIS customer (in any case), the
    platform's own tenant under another name. One line per problem, naming the tenant. DELETE with
    bootstrap_declared."""
    if not isinstance(declared, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                  for k, v in declared.items()):
        return [f"the {DECLARED_SECRET} document of secrets.yaml is not one IRIS customer name per tenant"]
    bad, under = [], {}
    for t, raw in sorted(declared.items()):
        name = raw.strip()
        if t in PLATFORM_IRIS_CUSTOMERS:
            if name != PLATFORM_IRIS_CUSTOMERS[t]:
                bad.append(f"{t}: the platform's own tenant is filed under IRIS customer "
                           f"{PLATFORM_IRIS_CUSTOMERS[t]!r} and never under another; the declaration names {name!r}")
            continue
        try:
            tenant_id(t)
            iris_customer(name)
        except Refused as e:
            bad.append(f"{t}: {e}")
            continue
        under.setdefault(name.lower(), []).append(t)
    bad += [f"{', '.join(ts)}: declared under one IRIS customer {declared[ts[0]].strip()!r}; no two tenants share one"
            for ts in under.values() if len(ts) > 1]
    return bad


def bootstrap_declared(declared) -> dict:
    """[ONE-OFF] Each tenant the deployer's secrets.yaml declares in its document DECLARED_SECRET ({tenant: IRIS
    customer}), registered as declared, with no second person (no SOC Portal yet). Only two
    changes: a tenant the registry does not hold is added, under the customer of its own id (created with the IRIS
    customer's name as its legal name when new, since the file declares no other), filed under the declared IRIS
    customer; a tenant held unbound is bound to it. A tenant bound already to that name is left alone; one bound to
    another, deleted, or whose name the registry's rules refuse is not changed, and `refused` says why. The platform's
    tenant is never a registry tenant and is filed under PLATFORM_IRIS_CUSTOMERS alone: declared under that name it
    is left alone, under another it is in `refused`. DELETE with BOOTSTRAP_AUTHOR."""
    if not isinstance(declared, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                  for k, v in declared.items()):
        raise Refused(f"the {DECLARED_SECRET} document of secrets.yaml is not one IRIS customer name per tenant")
    with _tx() as tx:
        held = {r["tenant_id"]: r for r in tx.q("SELECT tenant_id, state, iris_customer FROM tenants")}
        known = {r["customer_id"] for r in tx.q("SELECT customer_id FROM customers")}
    out = {"added": [], "bound": [], "already": [], "refused": {}, "platform": []}
    add = _Bootstrap(f"declared in secrets.yaml ({DECLARED_SECRET}) before the Portal; no legal name was declared")
    bind = _Bootstrap(f"declared in secrets.yaml ({DECLARED_SECRET}) before the Portal")
    for t, raw in sorted(declared.items()):
        name, row = raw.strip(), held.get(t)
        if t in PLATFORM_IRIS_CUSTOMERS:
            if name == PLATFORM_IRIS_CUSTOMERS[t]:
                out["platform"].append(t)
            else:
                out["refused"][t] = (f"the platform's own tenant is filed under IRIS customer "
                                     f"{PLATFORM_IRIS_CUSTOMERS[t]!r} and never under another; the declaration names "
                                     f"{name!r}")
            continue
        try:
            tenant_id(t)
            if row is None:
                new = t not in known
                tenant_add(add, t, t, iris_name=name, **({"legal_name": name} if new else {}))
                out["added"].append((t, name, new))
            elif row["state"] == record.DELETED:
                raise Refused(f"tenant {t!r} is deleted: its IRIS customer stays as it was, for its cases")
            elif row["iris_customer"] == name:
                out["already"].append((t, name))
            elif row["iris_customer"]:
                raise Refused(f"tenant {t!r} is filed under IRIS customer {row['iris_customer']!r} and the declaration "
                              f"names {name!r}: that is set once, because the cases already filed under it would "
                              f"lose their tenant")
            else:
                iris_bind(bind, t, name)
                out["bound"].append((t, name))
        except Refused as e:
            out["refused"][t] = str(e)
    return out


def customer_set(who: Who, customer, **customer_columns) -> dict:
    customer, fields = slug(customer, "CUSTOMER"), customer_fields(**customer_columns)
    if not fields:
        raise Refused("nothing to change: name at least one customer field")
    with _tx(write=True) as tx:
        before = tx.one("SELECT * FROM customers WHERE customer_id = %(c)s", c=customer)
        if not before:
            raise Refused(f"no customer {customer!r} in the registry")
        tx.q(f"UPDATE customers SET {', '.join(f'{c} = %({c})s' for c in fields)}, updated_at = CURRENT_TIMESTAMP "
             f"WHERE customer_id = %(customer_id)s", customer_id=customer, **fields)
        _change(tx, who, "customer-set", "customer", customer, None, before,
                tx.one("SELECT * FROM customers WHERE customer_id = %(c)s", c=customer))
    return {"customer_id": customer, "changed": sorted(fields)}


def tenant_set(who: Who, tenant, *, eps_limit=None, daily_event_limit=None) -> dict:
    """New limits for a tenant. A limit not named keeps its value."""
    tenant = tenant_id(tenant)
    fields = {c: v for c, v in (("eps_limit", positive(eps_limit, "EPS")),
                                ("daily_event_limit", positive(daily_event_limit, "DAILY"))) if v is not None}
    if not fields:
        raise Refused("nothing to change: name EPS= or DAILY=")
    with _tx(write=True) as tx:
        before = _tenant(tx, tenant)
        tx.q(f"UPDATE tenants SET {', '.join(f'{c} = %({c})s' for c in fields)}, updated_at = CURRENT_TIMESTAMP "
             f"WHERE tenant_id = %(t)s", t=tenant, **fields)
        keys = _keys(tx, tenant)
        _change(tx, who, "tenant-set", "tenant", tenant, tenant, before, _tenant(tx, tenant), keys)
    return {"tenant_id": tenant, "changed": sorted(fields), "republished": len(keys)}


def tenant_state(who: Who, tenant, to: str) -> dict:
    """Suspend, resume or delete a tenant. Deleting revokes every credential it holds and keeps the row."""
    tenant = tenant_id(tenant)
    with _tx(write=True) as tx:
        before = _tenant(tx, tenant)
        if (before["state"], to) not in TENANT_STEPS:
            raise Refused(f"tenant {tenant!r} is {before['state']}: it cannot become {to}")
        tx.q("UPDATE tenants SET state = %(to)s, updated_at = CURRENT_TIMESTAMP WHERE tenant_id = %(t)s",
             to=to, t=tenant)
        if to == record.DELETED:
            tx.q("""UPDATE credentials SET revoked_at = CURRENT_TIMESTAMP
                    WHERE tenant_id = %(t)s AND revoked_at IS NULL""", t=tenant)
        keys = _keys(tx, tenant)
        _change(tx, who, f"tenant-{_STEP_NAME[to]}", "tenant", tenant, tenant, before, _tenant(tx, tenant), keys)
    return {"tenant_id": tenant, "state": to, "republished": len(keys)}


def _s3(tx: _Tx, tenant: str, source: str):
    return tx.one("""SELECT bucket, region, endpoint, prefix, credential_ref FROM source_s3
                     WHERE tenant_id = %(t)s AND source_id = %(s)s""", t=tenant, s=source)


def _collector_credential(tx: _Tx, tenant: str, source: str) -> tuple:
    """(credential id, lookup key) of a new collector credential for an `s3-pull` source. Its token is derived, so
    no value exists to show or store."""
    cid = "cred_" + secrets.token_hex(8)
    key = record.lookup_key(record.collector_secret(cid, tenant, source))
    tx.q("""INSERT INTO credentials (credential_id, tenant_id, source_id, kind, lookup_key)
            VALUES (%(c)s, %(t)s, %(s)s, %(k)s, %(key)s)""", c=cid, t=tenant, s=source, k=record.TOKEN, key=key)
    return cid, key


def source_add(who: Who, tenant, source, channel: str, declared, kind_of_log: str = AUTO, *, bucket=None,
               region=None, endpoint=None, prefix=None) -> dict:
    """A source of a tenant. An `s3-pull` source also names its bucket, and is given its collector credential in
    the same change, so one command makes a source the collector can serve."""
    tenant, source, kind_of_log = tenant_id(tenant), slug(source, "SOURCE"), log_type(kind_of_log or AUTO)
    if channel not in record.CHANNEL_KIND:
        raise Refused(f"CHANNEL {channel!r} is not one of {', '.join(record.CHANNEL_KIND)}")
    pulled = channel == record.S3_PULL
    named = [n for n, v in (("BUCKET", bucket), ("REGION", region), ("S3_ENDPOINT", endpoint), ("PREFIX", prefix))
             if str(v or "").strip()]
    if named and not pulled:
        raise Refused(f"{', '.join(named)} belong to an {record.S3_PULL} source, not to a {channel} one")
    s3 = s3_source(bucket=bucket, region=region, endpoint=endpoint, prefix=prefix) if pulled else None
    nets = networks(declared, tenant)
    with _tx(write=True) as tx:
        _open_to_logs(tx, tenant, "source")
        if tx.one("SELECT 1 AS x FROM sources WHERE tenant_id = %(t)s AND source_id = %(s)s", t=tenant, s=source):
            raise Refused(f"tenant {tenant!r} already has a source {source!r} (a deleted source keeps its id)")
        tx.q("""INSERT INTO sources (tenant_id, source_id, channel, log_type)
                VALUES (%(t)s, %(s)s, %(c)s, %(l)s)""", t=tenant, s=source, c=channel, l=kind_of_log)
        for net in nets:
            tx.q("INSERT INTO source_networks (tenant_id, source_id, network) VALUES (%(t)s, %(s)s, %(n)s)",
                 t=tenant, s=source, n=net)
        after, keys = {**_source(tx, tenant, source), "networks": nets}, []
        if pulled:
            s3["credential_ref"] = "s3c_" + secrets.token_hex(8)
            tx.q("""INSERT INTO source_s3 (tenant_id, source_id, bucket, region, endpoint, prefix, credential_ref)
                    VALUES (%(t)s, %(s)s, %(bucket)s, %(region)s, %(endpoint)s, %(prefix)s, %(credential_ref)s)""",
                 t=tenant, s=source, **s3)
            cid, key = _collector_credential(tx, tenant, source)
            after, keys = {**after, "s3": s3, "credential_id": cid}, [key]
        _change(tx, who, "source-add", "source", f"{tenant}/{source}", tenant, None, after, keys)
    return {"tenant_id": tenant, "source_id": source, "channel": channel, "log_type": kind_of_log, "networks": nets,
            "s3": s3}


def source_set(who: Who, tenant, source, *, declared=None, kind_of_log=None) -> dict:
    """Replace a source's declared networks, its log type, or both. The whole network list is replaced."""
    tenant, source = tenant_id(tenant), slug(source, "SOURCE")
    nets = networks(declared, tenant) if declared else None
    kind_of_log = log_type(kind_of_log) if str(kind_of_log or "").strip() else None
    if nets is None and kind_of_log is None:
        raise Refused("nothing to change: name NETWORKS= or LOG_TYPE=")
    with _tx(write=True) as tx:
        before = {**_source(tx, tenant, source), "networks": _networks(tx, tenant, source)}
        if before["state"] == record.DELETED:
            raise Refused(f"source {tenant}/{source} is deleted: nothing about it changes")
        if nets is not None:
            tx.q("DELETE FROM source_networks WHERE tenant_id = %(t)s AND source_id = %(s)s", t=tenant, s=source)
            for net in nets:
                tx.q("INSERT INTO source_networks (tenant_id, source_id, network) VALUES (%(t)s, %(s)s, %(n)s)",
                     t=tenant, s=source, n=net)
        if kind_of_log is not None:
            tx.q("""UPDATE sources SET log_type = %(l)s WHERE tenant_id = %(t)s AND source_id = %(s)s""",
                 l=kind_of_log, t=tenant, s=source)
        tx.q("UPDATE sources SET updated_at = CURRENT_TIMESTAMP WHERE tenant_id = %(t)s AND source_id = %(s)s",
             t=tenant, s=source)
        after = {**_source(tx, tenant, source), "networks": _networks(tx, tenant, source)}
        keys = _keys(tx, tenant, source)
        _change(tx, who, "source-set", "source", f"{tenant}/{source}", tenant, before, after, keys)
    return {"tenant_id": tenant, "source_id": source, "networks": after["networks"], "log_type": after["log_type"],
            "republished": len(keys)}


def source_state(who: Who, tenant, source, to: str) -> dict:
    """Suspend, resume or delete a source. Deleting revokes every credential it holds and keeps the rows."""
    tenant, source = tenant_id(tenant), slug(source, "SOURCE")
    with _tx(write=True) as tx:
        before = _source(tx, tenant, source)
        if (before["state"], to) not in SOURCE_STEPS:
            raise Refused(f"source {tenant}/{source} is {before['state']}: it cannot become {to}")
        tx.q("""UPDATE sources SET state = %(to)s, updated_at = CURRENT_TIMESTAMP
                WHERE tenant_id = %(t)s AND source_id = %(s)s""", to=to, t=tenant, s=source)
        if to == record.DELETED:
            tx.q("""UPDATE credentials SET revoked_at = CURRENT_TIMESTAMP
                    WHERE tenant_id = %(t)s AND source_id = %(s)s AND revoked_at IS NULL""", t=tenant, s=source)
        keys = _keys(tx, tenant, source)
        ref = (_s3(tx, tenant, source) or {}).get("credential_ref") if before["channel"] == record.S3_PULL else None
        _change(tx, who, f"source-{_STEP_NAME[to]}", "source", f"{tenant}/{source}", tenant, before,
                _source(tx, tenant, source), keys)
    return {"tenant_id": tenant, "source_id": source, "state": to, "republished": len(keys), "credential_ref": ref}


def _credential(tx: _Tx, credential: str) -> dict:
    row = tx.one("SELECT * FROM credentials WHERE credential_id = %(c)s", c=credential)
    if not row:
        raise Refused(f"no credential {credential!r} in the registry (make tenant-list)")
    return row


def credential_issue(who: Who, tenant, source, kind: str, now: float = None) -> dict:
    """A new credential for a source. The answer's `secret` is the only copy there will ever be. A pushed credential
    must be activated by a first valid use before its deadline, `record.ACTIVATION_WINDOW_S` from now on the
    registry's clock; an `s3-pull` source's derived token has no deadline."""
    tenant, source = tenant_id(tenant), slug(source, "SOURCE")
    now = time.time() if now is None else now
    if kind not in record.KINDS:
        raise Refused(f"KIND {kind!r} is not one of {', '.join(record.KINDS)}")
    if kind == record.CERT:
        raise Refused("a `cert` credential is issued with the mTLS listener, which is not built: the registry "
                      "holds the row shape and nothing issues one yet")
    with _tx(write=True) as tx:
        _open_to_logs(tx, tenant, "credential")
        src = _source(tx, tenant, source)
        if src["state"] == record.DELETED:
            raise Refused(f"source {tenant}/{source} is deleted: it takes no new credential")
        if record.CHANNEL_KIND[src["channel"]] != kind:
            raise Refused(f"source {tenant}/{source} is a {src['channel']} source: it takes a "
                          f"`{record.CHANNEL_KIND[src['channel']]}`, not a `{kind}`")
        if not _networks(tx, tenant, source):
            raise Refused(f"source {tenant}/{source} declares no network: declare one first (make tenant-source-set)")
        deadline = None
        if src["channel"] == record.S3_PULL:
            secret = None
            cid, key = _collector_credential(tx, tenant, source)
        else:
            secret = record.new_secret(kind)
            cid, key = "cred_" + secrets.token_hex(8), record.lookup_key(secret)
            deadline = _at(now + record.ACTIVATION_WINDOW_S)
            tx.q("""INSERT INTO credentials (credential_id, tenant_id, source_id, kind, lookup_key, activation_deadline)
                    VALUES (%(c)s, %(t)s, %(s)s, %(k)s, %(key)s, %(d)s)""",
                 c=cid, t=tenant, s=source, k=kind, key=key, d=deadline)
        _change(tx, who, "credential-issue", "credential", cid, tenant, None, _credential(tx, cid), [key])
    return {"credential_id": cid, "tenant_id": tenant, "source_id": source, "kind": kind, "lookup_key": key,
            "activation_deadline": deadline.isoformat() if deadline else None, "secret": secret}


def credential_revoke(who: Who, credential) -> dict:
    """Mark a credential revoked and publish it as revoked: the record overwrites the one the intake holds."""
    credential = slug(credential, "CREDENTIAL")
    with _tx(write=True) as tx:
        before = _credential(tx, credential)
        if before["revoked_at"] is not None:
            raise Refused(f"credential {credential!r} is already revoked")
        tx.q("""UPDATE credentials SET revoked_at = CURRENT_TIMESTAMP, revoked_reason = 'credential_revoked'
                WHERE credential_id = %(c)s""", c=credential)
        _change(tx, who, "credential-revoke", "credential", credential, before["tenant_id"], before,
                _credential(tx, credential), [before["lookup_key"]])
    return {"credential_id": credential, "tenant_id": before["tenant_id"], "source_id": before["source_id"]}



ACTIVATION_WHO = ("vector-intake", "tenant-registry-publisher")
DEADLINE_WHO = ("tenant-registry-publisher", "activation-deadline")


def _at(epoch: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc)


def _ts(value):
    """A stored time as epoch seconds, None for none."""
    return None if value is None else value.timestamp()


def activate(credential, used_at: float, now: float = None) -> str:
    """Record a credential's first valid use, reported by the intake at `used_at` (its clock). The outcome, one of:
    `activated`, `already` (an earlier use was recorded), `late` (the use came after the deadline, so it activates
    nothing), `revoked`, `not_applicable` (no deadline: an `s3-pull` source's token), `unknown`. Idempotent: a use
    reported twice changes nothing the second time."""
    if not isinstance(credential, str) or not re.fullmatch(r"cred_[0-9a-f]{16}", credential):
        return "unknown"
    now = time.time() if now is None else now
    used = min(float(used_at), now)
    earliest = used - record.MAX_AHEAD_S
    with _tx(write=True) as tx:
        before = tx.one("SELECT * FROM credentials WHERE credential_id = %(c)s", c=credential)
        if not before:
            return "unknown"
        if before["activated_at"] is not None:
            return "already"
        if before["activation_deadline"] is None:
            return "not_applicable"
        if before["revoked_at"] is not None:
            late_report = before.get("revoked_reason") == record.NOT_ACTIVATED \
                and earliest <= _ts(before["activation_deadline"])
            return "reported_after_revocation" if late_report else "revoked"
        if earliest > _ts(before["activation_deadline"]):
            return "late"
        tx.q("""UPDATE credentials SET activated_at = %(u)s
                WHERE credential_id = %(c)s AND activated_at IS NULL AND revoked_at IS NULL""",
             u=_at(used), c=credential)
        _change(tx, Who(*ACTIVATION_WHO, "first valid use reported by the intake"), "credential-activate",
                "credential", credential, before["tenant_id"], before, _credential(tx, credential),
                [before["lookup_key"]])
    return "activated"


def expire_unactivated(read_through: float, now: float = None) -> list:
    """Revoke, with reason `record.NOT_ACTIVATED`, every pushed credential still unactivated whose deadline plus
    `record.ACTIVATION_SIGNAL_WAIT_S` is not after `read_through`: the time up to which the caller has read every
    activation signal. A caller that has read nothing passes None and nothing is revoked. Returns the ids revoked."""
    if read_through is None:
        return []
    now = time.time() if now is None else now
    cutoff = min(float(read_through), now) - record.ACTIVATION_SIGNAL_WAIT_S
    with _tx(write=True) as tx:
        due_rows = [r for r in tx.q("""SELECT * FROM credentials WHERE activated_at IS NULL AND revoked_at IS NULL
                                       AND activation_deadline IS NOT NULL AND tombstoned_at IS NULL
                                       ORDER BY credential_id""")
                    if _ts(r["activation_deadline"]) <= cutoff]
        for before in due_rows:
            tx.q(f"""UPDATE credentials SET revoked_at = CURRENT_TIMESTAMP, revoked_reason = '{record.NOT_ACTIVATED}'
                     WHERE credential_id = %(c)s AND activated_at IS NULL AND revoked_at IS NULL""",
                 c=before["credential_id"])
            _change(tx, Who(*DEADLINE_WHO, "no valid use before the activation deadline"), "credential-revoke",
                    "credential", before["credential_id"], before["tenant_id"], before,
                    _credential(tx, before["credential_id"]), [before["lookup_key"]])
    return [r["credential_id"] for r in due_rows]


def credential_purge(who: Who, credential, now: float = None) -> dict:
    """Publish the tombstone of a credential revoked more than `PURGE_AFTER_S` ago, so the topic can drop it. Its
    row stays, for the record."""
    credential = slug(credential, "CREDENTIAL")
    now = time.time() if now is None else now
    with _tx(write=True) as tx:
        before = _credential(tx, credential)
        if before["revoked_at"] is None:
            raise Refused(f"credential {credential!r} is not revoked: revoke it first, purge it later")
        revoked_s = now - before["revoked_at"].timestamp()
        if revoked_s < PURGE_AFTER_S:
            raise Refused(f"credential {credential!r} was revoked {int(revoked_s)}s ago: its tombstone waits "
                          f"{PURGE_AFTER_S}s, until no signed active record of it can still be fresh")
        if before["tombstoned_at"] is not None:
            raise Refused(f"credential {credential!r} is already purged")
        tx.q("UPDATE credentials SET tombstoned_at = CURRENT_TIMESTAMP WHERE credential_id = %(c)s", c=credential)
        _change(tx, who, "credential-purge", "credential", credential, before["tenant_id"], before,
                _credential(tx, credential), [before["lookup_key"]], op=TOMBSTONE)
    return {"credential_id": credential, "tenant_id": before["tenant_id"], "source_id": before["source_id"]}


def republish(who: Who) -> dict:
    """Queue every key the registry publishes: how the topic is rebuilt from the registry."""
    with _tx(write=True) as tx:
        keys = [r["lookup_key"] for r in tx.q("""SELECT lookup_key FROM credentials WHERE tombstoned_at IS NULL
                                                 ORDER BY lookup_key""")]
        _change(tx, who, "republish", "registry", "all", None, None, {"keys": len(keys)}, keys)
    return {"queued": len(keys)}



_OF_TENANT = "(CAST(%(t)s AS text) IS NULL OR tenant_id = %(t)s)"


DUE_WITHIN_S = 7 * 86400


def listing(tenant=None, now: float = None) -> dict:
    """Customers, tenants, sources with their networks, and credentials (never a credential's value), and the
    credentials still unactivated whose deadline falls within `DUE_WITHIN_S`, soonest first."""
    tenant = tenant_id(tenant) if str(tenant or "").strip() else None
    now = time.time() if now is None else now
    with _tx() as tx:
        ts = tx.q(f"SELECT * FROM tenants WHERE {_OF_TENANT} ORDER BY tenant_id", t=tenant)
        if tenant and not ts:
            raise Refused(f"no tenant {tenant!r} in the registry")
        nets = {}
        for r in tx.q(f"""SELECT tenant_id, source_id, CAST(network AS text) AS network FROM source_networks
                          WHERE {_OF_TENANT} ORDER BY 1, 2, 3""", t=tenant):
            nets.setdefault((r["tenant_id"], r["source_id"]), []).append(r["network"])
        owners = {r["customer_id"] for r in ts}
        sources = tx.q(f"SELECT * FROM sources WHERE {_OF_TENANT} ORDER BY tenant_id, source_id", t=tenant)
        s3 = {(r["tenant_id"], r["source_id"]): {k: r[k] for k in ("bucket", "region", "endpoint", "prefix",
                                                                    "credential_ref")}
              for r in tx.q(f"SELECT * FROM source_s3 WHERE {_OF_TENANT}", t=tenant)}
        creds = tx.q(f"SELECT * FROM credentials WHERE {_OF_TENANT} ORDER BY tenant_id, source_id, created_at",
                     t=tenant)
        due_rows = sorted((r for r in creds if r["activated_at"] is None and r["revoked_at"] is None
                           and r["activation_deadline"] is not None
                           and _ts(r["activation_deadline"]) <= now + DUE_WITHIN_S),
                          key=lambda r: _ts(r["activation_deadline"]))
        return {"due": [_plain(r) for r in due_rows],
                "customers": [_plain(r) for r in tx.q("SELECT * FROM customers ORDER BY customer_id")
                              if not tenant or r["customer_id"] in owners],
                "tenants": [_plain(r) for r in ts],
                "sources": [{**_plain(r), "networks": nets.get((r["tenant_id"], r["source_id"]), []),
                             "s3": s3.get((r["tenant_id"], r["source_id"]))} for r in sources],
                "credentials": [_plain(r) for r in creds]}


def history(tenant=None, limit: int = 50) -> list:
    """The newest changes first. With a tenant, that tenant's own; customer-level changes carry none."""
    tenant = tenant_id(tenant) if str(tenant or "").strip() else None
    with _tx() as tx:
        return [_plain(r) for r in tx.q(f"SELECT * FROM changes WHERE {_OF_TENANT} ORDER BY change_id DESC LIMIT %(n)s",
                                        t=tenant, n=int(limit))]


def _lag(tx: _Tx, now: float) -> dict:
    rows = tx.q("SELECT outbox_id, created_at FROM outbox WHERE published_at IS NULL ORDER BY outbox_id")
    oldest = rows[0]["created_at"].timestamp() if rows else None
    return {"pending": len(rows), "oldest_pending_s": 0.0 if oldest is None else max(0.0, now - oldest)}


def lag(now: float = None) -> dict:
    """What the publisher has not published yet: outbox rows, and the age of the oldest."""
    with _tx() as tx:
        return _lag(tx, time.time() if now is None else now)


def isolation() -> dict:
    """What the application role holds outside its schema, read from the catalog as that role. Empty is the claim."""
    with _tx() as tx:
        tables = tx.q("""SELECT n.nspname || '.' || c.relname AS name FROM pg_class c
                         JOIN pg_namespace n ON n.oid = c.relnamespace
                         WHERE c.relkind IN ('r', 'p', 'v', 'm') AND n.nspname <> %(s)s
                           AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%%'
                           AND (has_table_privilege(c.oid, 'SELECT') OR has_table_privilege(c.oid, 'INSERT')
                                OR has_table_privilege(c.oid, 'UPDATE') OR has_table_privilege(c.oid, 'DELETE'))
                         ORDER BY 1""", s=SCHEMA)
        definer = tx.q("""SELECT n.nspname || '.' || p.proname AS name FROM pg_proc p
                          JOIN pg_namespace n ON n.oid = p.pronamespace
                          WHERE p.prosecdef AND n.nspname <> %(s)s AND n.nspname <> 'information_schema'
                            AND n.nspname NOT LIKE 'pg\\_%%' AND has_function_privilege(p.oid, 'EXECUTE')
                          ORDER BY 1""", s=SCHEMA)
        role = tx.one("""SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles
                         WHERE rolname = current_user""")
        return {"role": tx.one("SELECT current_user AS u")["u"], "foreign_tables": [r["name"] for r in tables],
                "foreign_definer_functions": [r["name"] for r in definer],
                "attributes": sorted(k for k, v in (role or {}).items() if v)}


def egress() -> dict:
    """Where the collector may go: every active `s3-pull` source of an active tenant with its endpoint's port and
    declared networks, and the registry's version."""
    with _tx() as tx:
        version = int(tx.one("SELECT coalesce(max(change_id), 0) AS v FROM changes")["v"])
        rows = tx.q("""SELECT s.tenant_id, s.source_id, p.endpoint FROM sources s
                       JOIN tenants t ON t.tenant_id = s.tenant_id
                       JOIN source_s3 p ON p.tenant_id = s.tenant_id AND p.source_id = s.source_id
                       WHERE s.channel = %(c)s AND s.state = %(a)s AND t.state = %(a)s
                       ORDER BY s.tenant_id, s.source_id""", c=record.S3_PULL, a=record.ACTIVE)
        return {"version": version,
                "sources": [{"tenant_id": r["tenant_id"], "source_id": r["source_id"], "endpoint": r["endpoint"],
                             "port": endpoint_port(r["endpoint"]),
                             "networks": _networks(tx, r["tenant_id"], r["source_id"])} for r in rows]}


def egress_policy(got: dict) -> dict:
    """The NetworkPolicy that is the collector's whole way out of the cluster: one rule per endpoint port, to the
    networks the sources on that port declared and nowhere else. No active source, no rule."""
    by_port = {}
    for src in got["sources"]:
        by_port.setdefault(int(src["port"]), set()).update(networks(src["networks"], src["tenant_id"]))
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": EGRESS_POLICY, "namespace": NAMESPACE,
                         "annotations": {"aletheia.io/rendered-from": "tenant-registry",
                                         "aletheia.io/registry-version": str(got["version"]),
                                         "aletheia.io/sources": ",".join(sorted(
                                             f"{s['tenant_id']}/{s['source_id']}" for s in got["sources"]))}},
            "spec": {"podSelector": {"matchLabels": {"app": COLLECTOR_APP}}, "policyTypes": ["Egress"],
                     "egress": [{"to": [{"ipBlock": {"cidr": n}} for n in sorted(nets)],
                                 "ports": [{"protocol": "TCP", "port": port}]}
                                for port, nets in sorted(by_port.items())]}}


def projections() -> dict:
    """What the tenant maps hold: `customers` {tenant: IRIS customer} for every tenant not deleted that names one, plus
    the platform's own; `zones` {tenant: zone} of its customer; `unbound`, the tenants not deleted that name none, and
    `unbound_in_force` those of them holding a source not deleted or a credential not revoked (only a build before
    `_open_to_logs` made one); `bad_zones`, a stored zone the image's database does not hold, and `unchecked_zones`,
    every stored zone when the image holds no database: both left out. A deleted tenant is in neither map."""
    with _tx() as tx:
        version = int(tx.one("SELECT coalesce(max(change_id), 0) AS v FROM changes")["v"])
        rows = tx.q("""SELECT t.tenant_id, t.state, t.iris_customer, c.timezone FROM tenants t
                       JOIN customers c ON c.customer_id = t.customer_id ORDER BY t.tenant_id""")
        live = {r["tenant_id"] for r in tx.q("""SELECT tenant_id FROM sources WHERE state <> %(d)s
                                                UNION SELECT tenant_id FROM credentials WHERE revoked_at IS NULL""",
                                             d=record.DELETED)}
    customers, zones, unbound, bad, unchecked = dict(PLATFORM_IRIS_CUSTOMERS), {}, [], [], []
    for r in rows:
        if r["state"] == record.DELETED:
            continue
        if r["iris_customer"]:
            customers[r["tenant_id"]] = r["iris_customer"]
        else:
            unbound.append(r["tenant_id"])
        if r["timezone"]:
            try:
                zones[r["tenant_id"]] = iana_zone(r["timezone"])
            except Refused:
                bad.append(f"{r['tenant_id']}={r['timezone']}")
            except Unavailable:
                unchecked.append(f"{r['tenant_id']}={r['timezone']}")
    return {"version": version, "customers": customers, "zones": zones, "unbound": unbound,
            "unbound_in_force": [t for t in unbound if t in live], "bad_zones": bad, "unchecked_zones": unchecked}


def _digest(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]


def projection_maps(got: dict) -> dict:
    """The customers map as a Secret (its `data` base64, as the cluster holds it) and the zones as a ConfigMap, in one
    List. Each carries `DIGEST_KEY`, the digest of what else it holds, so a reader's view can be compared with this
    render; the registry version and the tenants left out are annotations."""
    zones = "".join(f"{t} : {z}\n" for t, z in sorted(got["zones"].items()))
    out = []
    for name, data in ((CUSTOMERS_MAP, dict(sorted(got["customers"].items()))),
                       (TIMEZONES_MAP, {ZONES_FILE: "# Rendered from the tenant registry: make tenant-projections\n"
                                        + zones})):
        data = {**data, DIGEST_KEY: _digest(data)}
        secret = name == CUSTOMERS_MAP
        out.append({"apiVersion": "v1", "kind": "Secret" if secret else "ConfigMap",
                    **({"type": "Opaque"} if secret else {}),
                    "metadata": {"name": name, "namespace": NAMESPACE,
                                 "annotations": {"aletheia.io/rendered-from": "tenant-registry",
                                                 "aletheia.io/registry-version": str(got["version"]),
                                                 "aletheia.io/unbound": ",".join(got["unbound"]),
                                                 "aletheia.io/unbound-in-force": ",".join(got["unbound_in_force"]),
                                                 "aletheia.io/bad-zones": ",".join(got["bad_zones"]),
                                                 "aletheia.io/zones-unchecked": ",".join(got["unchecked_zones"])}},
                    "data": {k: base64.b64encode(v.encode()).decode() for k, v in data.items()} if secret else data})
    return {"apiVersion": "v1", "kind": "List", "items": out}



def _snapshot(tx: _Tx, version: int) -> dict:
    """The registry as published: every credential not yet purged with its source's networks, at `version`."""
    nets = {}
    for r in tx.q("SELECT tenant_id, source_id, CAST(network AS text) AS network FROM source_networks"):
        nets.setdefault((r["tenant_id"], r["source_id"]), []).append(r["network"])
    rows = tx.q("""SELECT c.credential_id, c.kind, c.lookup_key, c.revoked_at, c.revoked_reason,
                          c.activation_deadline, c.activated_at,
                          s.tenant_id, s.source_id, s.channel, s.log_type, s.state AS source_state,
                          s.created_at AS source_created_at,
                          t.state AS tenant_state, t.customer_id, t.eps_limit, t.daily_event_limit,
                          p.bucket, p.region, p.endpoint, p.prefix, p.credential_ref
                   FROM credentials c
                   JOIN sources s ON s.tenant_id = c.tenant_id AND s.source_id = c.source_id
                   JOIN tenants t ON t.tenant_id = c.tenant_id
                   LEFT JOIN source_s3 p ON p.tenant_id = c.tenant_id AND p.source_id = c.source_id
                   WHERE c.tombstoned_at IS NULL""")
    return {"version": version, "rows": [(r, nets.get((r["tenant_id"], r["source_id"]), [])) for r in rows]}


def render(snapshot: dict, now: float) -> dict:
    """{lookup_key: record} signed at `now`. Nothing turns inactive by the clock here: an unactivated credential
    is revoked by `expire_unactivated`, a change of the registry, so a refresh from a snapshot revokes nothing."""
    return {row["lookup_key"]: record.credential_record(row, nets, snapshot["version"], int(now))
            for row, nets in snapshot["rows"]}


def _refresh(snapshot: dict, now: float) -> list:
    """The whole registry followed by its heartbeat, every record signed at `now`."""
    live = render(snapshot, now)
    return ([(key, record.envelope(rec)) for key, rec in sorted(live.items())]
            + [(record.HEARTBEAT_KEY, record.envelope(record.heartbeat_record(snapshot["version"], int(now),
                                                                              len(live))))])


def publish_snapshot(send, snapshot: dict, now: float) -> dict:
    """A full refresh from the last snapshot the registry gave, while the registry cannot be read. No change can
    have committed meanwhile (the command line needs the same database), so the state is the one published."""
    messages = _refresh(snapshot, now)
    send(messages)
    return {"held": True, "rows": 0, "sent": len(messages), "records": len(snapshot["rows"]),
            "version": snapshot["version"], "refreshed": True, "snapshot": snapshot}


def publish_pass(send, *, refresh: bool, now: float = None, rendered=None) -> dict:
    """One pass of the publisher: every pending outbox row, oldest first, and with `refresh` the whole registry
    followed by the heartbeat. `send` takes [(key, value or None)] in order and raises `NotDelivered` unless the
    broker acknowledged all of it; only then are the rows marked. One publisher at a time holds the pass.
    `rendered(snapshot)` receives the registry as soon as it is read, before anything is sent, so the caller always
    holds the newest state any record was rendered from."""
    now = time.time() if now is None else now
    with _tx() as tx:
        if not tx.one("SELECT pg_try_advisory_xact_lock(hashtext('tenant_registry.publisher')) AS held")["held"]:
            return {"held": False}
        rows = tx.q("""SELECT outbox_id, lookup_key, op FROM outbox WHERE published_at IS NULL
                       ORDER BY outbox_id LIMIT %(n)s""", n=BATCH)
        version = int(tx.one("SELECT coalesce(max(change_id), 0) AS v FROM changes")["v"])
        snapshot = _snapshot(tx, version)
        if rendered:
            rendered(snapshot)
        live = render(snapshot, now)
        ops = {}
        for r in rows:
            ops.pop(r["lookup_key"], None)
            ops[r["lookup_key"]] = r["op"]
        messages = []
        for key, op in ops.items():
            if op == TOMBSTONE:
                messages.append((key, None))
            elif key in live:
                messages.append((key, record.envelope(live[key])))
        if refresh:
            messages += _refresh(snapshot, now)
        if messages:
            send(messages)
        if rows:
            ids = {f"i{n}": r["outbox_id"] for n, r in enumerate(rows)}
            tx.q(f"UPDATE outbox SET published_at = CURRENT_TIMESTAMP "
                 f"WHERE outbox_id IN ({', '.join(f'%({k})s' for k in ids)})", **ids)
        return {"held": True, "rows": len(rows), "sent": len(messages), "records": len(live), "version": version,
                "refreshed": bool(refresh), "snapshot": snapshot}


def main(argv: list) -> int:
    if argv[1:] == ["migrate"]:
        try:
            got = migrate(int(os.getenv("KNOWLEDGE_MIGRATE_WAIT_S", "120")))
        except RegistryError as e:
            print(f"[tenant-registry] {e}")
            return 2
        print(f"[tenant-registry] schema {SCHEMA} at {got['schema_version']}; applied {got['applied'] or 'nothing'}; "
              f"role {APP_ROLE} reconciled")
        return 0
    print("usage: python -m tenant_registry.store migrate")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
