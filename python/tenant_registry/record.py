"""What `soc-tenant-registry` carries, and its signature.

ONE owner for the format and for both ends of the signature, so the signer and a verifier cannot disagree about
what was signed: the publisher calls `envelope`, a Python reader `verified`, and the intake runs `VRL_VERIFY`.

THE SIGNED THING IS A STRING, NOT AN OBJECT. A message value is `{"payload": "<JSON text>", "sig": "<hex>"}` and
the signature is HMAC-SHA256 over the payload's bytes exactly as they travel, so no reader has to rebuild a
canonical form before it can check one. The record is read from the payload only after the signature holds.

ONE KEY SCHEME. A credential record's key is the SHA-256 of the credential, 64 lowercase hex characters, the same
string as the Kafka message key and as the entry key of the intake's `memory` table. A credential is never in a
record, a message key or a log: only this digest is.

A record is whole: tenant, source, declared networks, limits and every state the intake decides on, so one
lookup answers an event. A tombstone (no value) carries no signature and grants nothing.

A READER ACCEPTS A RECORD ONLY WHEN IT IS FRESH. The publisher signs every record again at each refresh, so a
record it still stands behind is never older than `MAX_AGE_S`; a replayed or historical one always becomes so.
The version comparison only orders records that are both fresh; it is not a replay defence on its own.

TWO KEYS VERIFY, ONE SIGNS. A reader holds `signing-key` and `signing-key-next` and accepts either; the publisher
signs with `signing-key`. Rotation: readers get the new next key, the publisher switches, the old key leaves.

AN `s3-pull` SOURCE IS A RECORD LIKE ANY OTHER (HT-2s). The platform's collector fetches the
customer's objects and presents them at the intake's own listener for that channel with the source's token, which
is derived (`collector_secret`) and stored nowhere. The record names the bucket and a reference to the customer's
read-only key, never the key; its `source_networks` are the collector's, its `s3.networks` the endpoint's.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import string

from _common import secret_env

TOPIC = "soc-tenant-registry"
FORMAT = 1
SECRET_ENV = "TENANT_REGISTRY_SIGNING_KEY"
NEXT_SECRET_ENV = "TENANT_REGISTRY_SIGNING_KEY_NEXT"
MAX_AGE_S = 300
MAX_AHEAD_S = 60
MAX_REFRESH_S = MAX_AGE_S // 3
STALE_AFTER_S = 2 * MAX_REFRESH_S

CREDENTIAL, HEARTBEAT = "credential", "heartbeat"
HEARTBEAT_KEY = "registry-heartbeat"
LOOKUP_KEY = re.compile(r"^[0-9a-f]{64}$")

TOKEN, SYSLOG_KEY, CERT = "token", "syslog-key", "cert"
KINDS = (TOKEN, SYSLOG_KEY, CERT)
WEBHOOK, SYSLOG, SYSLOG_MTLS, S3_PULL = "webhook", "syslog", "syslog-mtls", "s3-pull"
CHANNEL_KIND = {WEBHOOK: TOKEN, SYSLOG: SYSLOG_KEY, SYSLOG_MTLS: CERT, S3_PULL: TOKEN}
PUSH_CHANNELS = (WEBHOOK, SYSLOG, SYSLOG_MTLS)
COLLECTOR_ENV = "TENANT_REGISTRY_COLLECTOR_KEY"
COLLECTOR_NETWORKS = ("10.42.0.0/16",)
COLLECTOR_PORT = 8444
COLLECTOR_PATH = "/s3-pull"
TABLE_TTL_S = 43200
ACTIVATION_WINDOW_S = 30 * 86400
ACTIVATION_SIGNAL_WAIT_S = 3600
ACTIVATIONS_TOPIC = "soc-intake-activations"
ACTIVATIONS_GROUP = "tenant-registry-activations"
ACTIVATED, NOT_ACTIVATED = "credential_activated", "activation_expired"
REPORTING = "activation_reporting"
REPORTING_EVERY_S = 60
PEER_SLOTS = 1024
PEER_SLOTS_NO_CREDENTIAL = 32
COUNT_MAX_EVENTS = 1000
COUNT_PERIOD_S = 5

ACTIVE, SUSPENDED, DELETED, REVOKED = "active", "suspended", "deleted", "revoked"

_SECRET_ALPHABET = string.ascii_letters + string.digits
SECRET_PREFIX = {TOKEN: "altk_", SYSLOG_KEY: "alsk_"}
SECRET_CHARS = 40
SECRET_GRAMMAR = re.compile(r"al[ts]k_[A-Za-z0-9]{40}")

VRL_VERIFY = f"""\
msg = parse_json!(string!(.message))
payload = string!(msg.payload)
sig = string!(msg.sig)
key = get_env_var!("{SECRET_ENV}")
next_key = get_env_var!("{NEXT_SECRET_ENV}")
if sig != encode_base16(hmac(payload, key, algorithm: "SHA-256")) && sig != encode_base16(hmac(payload, next_key, algorithm: "SHA-256")) {{ abort }}
rec = object!(parse_json!(payload))
if rec.v != 1 || rec.lookup_key != .message_key {{ abort }}
age = to_unix_timestamp(now()) - to_int!(rec.published_at)
if age > {MAX_AGE_S} || age < -{MAX_AHEAD_S} {{ abort }}
"""
VRL_LOAD = VRL_VERIFY + """\
old, err = get_enrichment_table_record("tenant_registry", {"key": rec.lookup_key})
if err == null && to_int!(old.value.version) > to_int!(rec.version) && to_int!(old.value.published_at) > to_int!(rec.published_at) { abort }
. = set!({}, [string!(rec.lookup_key)], rec)
"""
VRL_LOOKUP_KEY = 'sha2(secret, variant: "SHA-256")'
SYSLOG_KEY_HEAD = 1024
_G = SECRET_GRAMMAR.pattern
VRL_SYSLOG_KEY = """\
msg = string(.message) ?? ""
head = msg
if length(msg) > HEAD { head = slice!(msg, 0, HEAD) }
found = parse_regex(head, r'(?P<k>GRAMMAR)') ?? {}
first = string(found.k) ?? ""
secret = ""
line = msg
reason = "credential_missing"
if first != "" {
  reason = "credential_misplaced"
  if starts_with(msg, first + " ") {
    secret = first
    line = slice!(msg, length(first) + 1)
  } else {
    sd = parse_regex(head, r'^(?P<pre><\\d{1,3}>\\d{1,3} \\S+ \\S+ \\S+ \\S+ \\S+ )(?P<sdb>(?:\\[(?:[^\\]"\\\\]|\\\\.|"(?:[^"\\\\]|\\\\.)*")*\\])*?)(?P<el>\\[[^\\s=\\]"]{1,32} [^\\s=\\]"]{1,32}="(?P<k>GRAMMAR)"\\])') ?? {}
    pre = string(sd.pre) ?? ""
    sdb = string(sd.sdb) ?? ""
    el = string(sd.el) ?? ""
    if (string(sd.k) ?? "") == first && !match(pre + sdb, r'GRAMMAR') {
      secret = first
      rest = slice!(msg, length(pre) + length(sdb) + length(el))
      if sdb == "" && (rest == "" || starts_with(rest, " ")) {
        line = pre + "-" + rest
      } else {
        line = pre + sdb + rest
      }
    }
  }
}
if contains(line, "lsk_") || contains(line, "ltk_") {
  line = replace(line, r'GRAMMAR', "al_k_REDACTED")
}
""".replace("GRAMMAR", _G).replace("HEAD", str(SYSLOG_KEY_HEAD))
VRL_SYSLOG_TRANSPORT = """\
transport = ""
port = null
if exists(._port_tls) { transport = "tls"; port = del(._port_tls) }
if exists(._port_tcp) { transport = "tcp"; port = del(._port_tcp) }
if exists(._port_udp) { transport = "udp"; port = del(._port_udp) }
if port != null { .port = port }
"""
SYSLOG_TRANSPORTS = {"tls": "_port_tls", "tcp": "_port_tcp", "udp": "_port_udp"}
WEBHOOK_TRANSPORT = "https"
VRL_WEBHOOK_KEY = """\
auth = string(%http_server.headers.Authorization) ?? ""
del(%http_server.headers.Authorization)
tok = parse_regex(auth, r'^(?i:bearer) (?P<k>GRAMMAR)$') ?? {}
secret = string(tok.k) ?? ""
reason = "credential_missing"
""".replace("GRAMMAR", _G)
VRL_DOOR_KEY = """\
auth = string(.headers.authorization) ?? ""
tok = parse_regex(auth, r'^(?i:bearer) (?P<k>GRAMMAR)$') ?? {}
secret = string(tok.k) ?? ""
reason = "credential_missing"
peer = string(.address) ?? ""
""".replace("GRAMMAR", _G)
VRL_WEBHOOK_REDACT = """\
body = encode_json(.)
if contains(body, "lsk_") || contains(body, "ltk_") {
  redact_o = object(get(., []) ?? {}) ?? {"message": body}
  redact_o = map_values(redact_o, recursive: true) -> |v| { replace(v, r'GRAMMAR', "al_k_REDACTED") ?? v }
  . = map_keys(redact_o, recursive: true) -> |k| { replace(k, r'GRAMMAR', "al_k_REDACTED") }
}
""".replace("GRAMMAR", _G)
VRL_DECIDE = f"""\
rec = {{}}
registry_age = null
registry_stale = false
activating = false
if secret != "" {{
  hb, berr = get_enrichment_table_record("tenant_registry", {{"key": "{HEARTBEAT_KEY}"}})
  row, err = get_enrichment_table_record("tenant_registry", {{"key": {VRL_LOOKUP_KEY}}})
  if berr != null {{
    reason = "registry_not_loaded"
  }} else {{
    registry_age = to_unix_timestamp(now()) - (to_int(hb.value.published_at) ?? 0)
    registry_stale = registry_age > {STALE_AFTER_S}
    if err != null {{
      reason = "unknown_credential"
    }} else {{
      rec = object(row.value) ?? {{}}
      nets = array(rec.source_networks) ?? []
      inside, nerr = ip_cidr_contains(nets, peer)
      if rec.type != "{CREDENTIAL}" || rec.channel != listener {{
        reason = "wrong_channel"
      }} else if rec.state != "{ACTIVE}" {{
        reason = string(rec.reason) ?? ""
        if reason == "" {{ reason = "credential_inactive" }}
      }} else if length(nets) == 0 || nerr != null || inside != true {{
        reason = "source_ip_not_declared"
      }} else {{
        reason = "accept"
        activating = rec.activated_at == null && rec.activation_deadline != null
      }}
    }}
  }}
}}
"""
VRL_DOOR = VRL_DOOR_KEY + f'listener = "{S3_PULL}"\n' + VRL_DECIDE + 'reason == "accept"\n'
VRL_WRITE = """\
claimed = {}
if exists(.tenant_id) { claimed.tenant_id = del(.tenant_id) }
if exists(.org_id) { claimed.org_id = del(.org_id) }
if exists(.source_id) { claimed.source_id = del(.source_id) }
if exists(.source_type) { claimed.source_type = del(.source_type) }
if exists(.aletheia) { claimed.aletheia = del(.aletheia) }
intake = {"decision": reason, "listener": listener, "transport": transport, "peer": peer}
if length(claimed) > 0 { intake.claimed = claimed }
if registry_age != null { intake.registry_age_s = registry_age }
if registry_stale { intake.registry_stale = true }
if activating { intake.activating = true }
if secret != "" && length(rec) == 0 { %intake_key_fp = slice!(sha2(secret, variant: "SHA-256"), 0, 16) }
if length(rec) > 0 {
  intake.tenant_id = rec.tenant_id
  intake.source_id = rec.source_id
  intake.credential_id = rec.credential_id
  intake.log_type = rec.log_type
}
if reason == "accept" {
  .tenant_id = rec.tenant_id
  .org_id = rec.tenant_id
  .source_id = rec.source_id
}
.source_type = source_type
.aletheia = {"intake": intake}
"""
VRL_ACTIVATION_SIGNAL = """\
ik = object(.aletheia.intake) ?? {}
cred = string(ik.credential_id) ?? ""
what = "INFO vector-intake accepted a use of credential " + cred + " that its record holds as not activated: tenant " +
       (string(ik.tenant_id) ?? "none") + ", source " + (string(ik.source_id) ?? "none") + ", peer " + (string(ik.peer) ?? "")
. = {"tenant_id": "sys", "org_id": "sys", "namespace": "aletheia", "container": "vector-intake",
     "hostname": get_hostname() ?? "vector-intake", "timestamp": now(), "message": what,
     "aletheia": {"vendor": "k8s_pod", "intake": {"decision": "signal", "tenant_id": "sys", "source_id": "vector-intake",
                  "signal": {"reason": "credential_activated", "credential_id": cred,
                             "tenant": string(ik.tenant_id) ?? "", "source": string(ik.source_id) ?? "",
                             "peer": string(ik.peer) ?? "", "listener": string(ik.listener) ?? "",
                             "used_at": to_unix_timestamp(now())}}}}
"""
VRL_REPORTING_SIGNAL = """\
pod = get_hostname() ?? "vector-intake"
. = {"tenant_id": "sys", "org_id": "sys", "namespace": "aletheia", "container": "vector-intake",
     "hostname": pod, "timestamp": now(),
     "message": "INFO vector-intake " + pod + " reports activations: its signals reach the tenant registry",
     "aletheia": {"vendor": "k8s_pod", "intake": {"decision": "signal", "tenant_id": "sys", "source_id": "vector-intake",
                  "signal": {"reason": "activation_reporting", "pod": pod, "sent_at": to_unix_timestamp(now())}}}}
"""
VRL_COUNT_KEY = """\
ik = object(.aletheia.intake) ?? {}
peer = string(ik.peer) ?? ""
cred = string(ik.credential_id) ?? ""
fp = string(%intake_key_fp) ?? ""
h = seahash(peer)
slot = abs(mod(h, FEW_SLOTS))
if cred != "" && ik.decision == "source_ip_not_declared" { slot = abs(mod(h, ALL_SLOTS)) }
fps = []
if fp != "" { fps = [fp] }
at = to_unix_timestamp(now())
. = {"reason": string(ik.decision) ?? "none", "listener": string(ik.listener) ?? "",
     "transport": string(ik.transport) ?? "", "credential_id": cred,
     "tenant": string(ik.tenant_id) ?? "", "source": string(ik.source_id) ?? "",
     "slot": slot, "peer": peer, "peer_lo": h, "peer_hi": h, "n": 1,
     "key_fps": fps, "first_at": at, "last_at": at}
""".replace("ALL_SLOTS", str(PEER_SLOTS)).replace("FEW_SLOTS", str(PEER_SLOTS_NO_CREDENTIAL))
COUNT_GROUP_BY = ["reason", "listener", "transport", "credential_id", "tenant", "source", "slot"]
COUNT_MERGE = {"n": "sum", "peer": "discard", "peer_lo": "min", "peer_hi": "max", "key_fps": "flat_unique",
               "first_at": "min", "last_at": "max"}
VRL_COUNT_SIGNAL = """\
n = to_int(.n) ?? 0
one = (to_int(.peer_lo) ?? 0) == (to_int(.peer_hi) ?? 1)
peer = string(.peer) ?? ""
why = string(.reason) ?? "none"
cred = string(.credential_id) ?? ""
keys = length(array(.key_fps) ?? [])
origin = peer
if !one { origin = "several addresses, the first " + peer }
named = cred
if named == "" { named = "none" }
what = "WARN vector-intake refused " + to_string(n) + " event(s): reason " + why + ", listener " +
       (string(.listener) ?? "") + ", transport " + (string(.transport) ?? "") + ", peer " + origin + ", credential " +
       named + ", tenant " + (string(.tenant) ?? "") + ", source " +
       (string(.source) ?? "") + ", distinct unknown keys " + to_string(keys)
. = {"tenant_id": "sys", "org_id": "sys", "namespace": "aletheia", "container": "vector-intake",
     "hostname": get_hostname() ?? "vector-intake", "timestamp": now(), "message": what,
     "aletheia": {"vendor": "k8s_pod", "intake": {"decision": "signal", "tenant_id": "sys", "source_id": "vector-intake",
                  "signal": {"reason": why, "kind": "refusal_count", "count": n, "peer": peer, "single_peer": one,
                             "listener": string(.listener) ?? "", "transport": string(.transport) ?? "",
                             "credential_id": cred, "tenant": string(.tenant) ?? "", "source": string(.source) ?? "",
                             "distinct_keys": keys, "first_at": to_int(.first_at) ?? 0,
                             "last_at": to_int(.last_at) ?? 0}}}}
"""
VRL_S3_VENDOR_CLAIM = """\
vendor_claim = {}
if exists(."X-Aletheia-Vendor") { vendor_claim."X-Aletheia-Vendor" = del(."X-Aletheia-Vendor") }
if exists(.vendor) { vendor_claim.vendor = del(.vendor) }
"""
VRL_S3_LOG_TYPE = """\
if length(vendor_claim) > 0 { .aletheia.intake.claimed = merge(object(.aletheia.intake.claimed) ?? {}, vendor_claim) }
log_type = string(rec.log_type) ?? ""
if reason == "accept" && log_type != "" && log_type != "auto" { ."X-Aletheia-Vendor" = log_type }
"""
VRL_SEAL = """\
seal_ik = object(%aletheia_intake) ?? {}
if length(seal_ik) > 0 {
  seal_t = string(seal_ik.tenant_id) ?? ""
  seal_d = string(seal_ik.decision) ?? ""
  if seal_t != "" && (seal_d == "accept" || seal_d == "signal") {
    .tenant_id = seal_t
    .org_id = seal_t
    .source_id = string(seal_ik.source_id) ?? null
  } else {
    .tenant_id = "_dlq"
    del(.org_id)
    del(.source_id)
  }
  .aletheia.intake = seal_ik
}
"""


class NotSigned(Exception):
    """This process holds no signing credential, so nothing may be published."""


class NoCollectorKey(NotSigned):
    """This process does not hold the key the collector's tokens are derived from."""


def new_secret(kind: str) -> str:
    """A new credential of `kind`, to be shown once and never stored."""
    return SECRET_PREFIX[kind] + "".join(secrets.choice(_SECRET_ALPHABET) for _ in range(SECRET_CHARS))


def lookup_key(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def collector_secret(credential_id: str, tenant: str, source: str) -> str:
    """The token the collector presents for one `s3-pull` credential: derived from the collector key and the
    credential's own id, tenant and source, so it is stored nowhere and a reissued credential has another."""
    key = secret_env.declared(COLLECTOR_ENV)
    if not key:
        raise NoCollectorKey(f"{COLLECTOR_ENV} is unset or a template placeholder: declare "
                             f"tenant-registry-credentials.collector-key (make secrets-fill)")
    mac = hmac.new(key.encode(), f"{credential_id}|{tenant}|{source}".encode("utf-8"), hashlib.sha256).hexdigest()
    return SECRET_PREFIX[TOKEN] + mac[:SECRET_CHARS]


def payload(rec: dict) -> str:
    """The record as the text that is signed and sent. ASCII, keys sorted: the same record is the same text."""
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def signature(text: str, env: str = SECRET_ENV) -> str:
    """The HMAC of one payload as sent under the key in `env`, "" when this process does not hold that key."""
    key = secret_env.declared(env)
    return hmac.new(key.encode(), text.encode("utf-8"), hashlib.sha256).hexdigest() if key else ""


def envelope(rec: dict) -> bytes:
    """The message value for `rec`. `NotSigned` when this process cannot sign: an unsigned record is not sent."""
    text = payload(rec)
    sig = signature(text)
    if not sig:
        raise NotSigned(f"{SECRET_ENV} is unset or a template placeholder: declare "
                        f"tenant-registry-credentials.signing-key (make secrets-fill)")
    return json.dumps({"payload": text, "sig": sig}, separators=(",", ":")).encode("utf-8")


def verified(value, key=None):
    """The record a message value carries, or None: no value, not an envelope, a signature that does not hold, an
    unknown format, or (when `key` is given) a record filed under another key."""
    try:
        env = json.loads(value)
        text, sig = env["payload"], env["sig"]
    except (TypeError, ValueError, KeyError):
        return None
    wants = [w for w in (signature(text, env) for env in (SECRET_ENV, NEXT_SECRET_ENV)) if w] \
        if isinstance(text, str) else []
    if not isinstance(sig, str) or not any(hmac.compare_digest(w.encode(), sig.encode("utf-8", "replace"))
                                           for w in wants):
        return None
    try:
        rec = json.loads(text)
    except ValueError:
        return None
    if not isinstance(rec, dict) or rec.get("v") != FORMAT or (key is not None and rec.get("lookup_key") != key):
        return None
    return rec


def fresh(rec: dict, now: float) -> bool:
    """Whether a reader at `now` may load `rec`: published within the last `MAX_AGE_S`, at most `MAX_AHEAD_S` ahead."""
    try:
        age = int(now) - int(rec["published_at"])
    except (KeyError, TypeError, ValueError):
        return False
    return -MAX_AHEAD_S <= age <= MAX_AGE_S


def loaded(table: dict, key: str, value, now: float) -> bool:
    """A Python reader's whole loader, the same rule as VRL_LOAD: `table` takes the record `value` carries under
    `key` when it is signed, filed under that key, fresh, and not older in both than the one held. A tombstone
    loads nothing and removes nothing, as in the intake's table."""
    rec = verified(value, key)
    if rec is None or not fresh(rec, now):
        return False
    held = table.get(key)
    if held is not None and supersedes(held, rec):
        return False
    table[key] = rec
    return True


def supersedes(held: dict, rec: dict) -> bool:
    """Whether a reader holding `held` must drop `rec`: only when `rec` is older in BOTH version and published_at.
    A replay is older in both; after a restore of the registry the publisher's version is lower and its time newer."""
    return int(held["version"]) > int(rec["version"]) and int(held["published_at"]) > int(rec["published_at"])


def effective(tenant_state: str, source_state: str, revoked: bool, why: str = "") -> tuple:
    """(state, reason): `active` only when the credential, its source and its tenant all are. A revoked credential
    carries the reason it was revoked with (`why`), the operator's `credential_revoked` when none was stored."""
    if tenant_state == DELETED:
        return REVOKED, "tenant_deleted"
    if source_state == DELETED:
        return REVOKED, "source_deleted"
    if revoked:
        return REVOKED, why or "credential_revoked"
    if tenant_state != ACTIVE:
        return SUSPENDED, "tenant_suspended"
    if source_state != ACTIVE:
        return SUSPENDED, "source_suspended"
    return ACTIVE, ""


def _epoch(value):
    return None if value is None else int(value.timestamp())


def credential_record(row: dict, networks: list, version: int, published_at: int) -> dict:
    """One credential's whole answer, from its row joined to its source and tenant. `activation_deadline` is null
    for a credential that needs no activation (an `s3-pull` source's derived token); `activated_at` is null until
    the registry recorded a first valid use."""
    state, reason = effective(row["tenant_state"], row["source_state"], row["revoked_at"] is not None,
                              row.get("revoked_reason") or "")
    pulled = row["channel"] == S3_PULL
    made = row.get("source_created_at")
    s3 = {"bucket": row.get("bucket"), "region": row.get("region"), "endpoint": row.get("endpoint"),
          "prefix": row.get("prefix") or "", "credential_ref": row.get("credential_ref"),
          "networks": sorted(networks), "created_at": int(made.timestamp()) if made is not None else None} \
        if pulled else None
    return {
        "v": FORMAT, "type": CREDENTIAL, "lookup_key": row["lookup_key"],
        "version": int(version), "published_at": int(published_at),
        "state": state, "reason": reason,
        "tenant_id": row["tenant_id"], "tenant_state": row["tenant_state"], "customer_id": row["customer_id"],
        "source_id": row["source_id"], "source_state": row["source_state"],
        "channel": row["channel"], "log_type": row["log_type"],
        "credential_id": row["credential_id"], "credential_kind": row["kind"],
        "credential_state": REVOKED if row["revoked_at"] is not None else ACTIVE,
        "activation_deadline": None if pulled else _epoch(row.get("activation_deadline")),
        "activated_at": None if pulled else _epoch(row.get("activated_at")),
        "source_networks": list(COLLECTOR_NETWORKS) if pulled else sorted(networks),
        "eps_limit": row["eps_limit"], "daily_event_limit": row["daily_event_limit"],
        "s3": s3,
    }


def heartbeat_record(version: int, published_at: int, records: int) -> dict:
    return {"v": FORMAT, "type": HEARTBEAT, "lookup_key": HEARTBEAT_KEY, "version": int(version),
            "published_at": int(published_at), "records": int(records)}
