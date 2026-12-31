"""The tenant registry's command line, the first client there is (`make tenant-*`, run in the publisher's pod).

Every change names AUTHOR and APPROVER, two different people, and is kept in `changes` with what was there before
and after. These are declared names: there is no sign-on behind them, so the history is a record and not a control.
One command takes neither: `bootstrap-declared` ([ONE-OFF]) only adds or binds the tenants the
deployer's secrets.yaml declares, recorded as store.BOOTSTRAP_AUTHOR with no approver; no other command may name its
texts.

A credential's value is printed once, by `credential-issue`, to this terminal alone. It is in no table, no log and
no topic; lost, it is revoked and a new one issued. An `s3-pull` source's credential has no value to print: the
collector derives its token. The customer's S3 key never passes through here (make tenant-s3-credential-set).

exit 0 done, or a completed read with its verdict · 2 refused, nothing changed · 3 the registry could not be asked
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.request

from tenant_registry import record, store

REFUSED, FAULT = 2, 3
LAG_ATTENTION_S = 60.0
ACTIVATION_ATTENTION_S = 600.0
REPORTING_RECENT_S = 300.0
PUBLISHER_HEALTH = "http://127.0.0.1:8080/health"


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        print(f"[tenant-registry] refused: {message}")
        raise SystemExit(REFUSED)


def _who(a) -> store.Who:
    return store.Who(a.author, a.approver, a.reason)


def _split(value) -> list:
    return [p.strip() for p in str(value or "").split(",") if p.strip()]


def _customer_columns(a) -> dict:
    return {"legal_name": a.legal_name, "service_tier": a.tier, "sla": a.sla, "contact_list": a.contacts,
            "timezone": a.tz, "retention_days": a.retention_days, "onboarding_state": a.onboarding}


def tenant_add(a) -> int:
    got = store.tenant_add(_who(a), a.customer, a.tenant, eps_limit=a.eps, daily_event_limit=a.daily,
                           iris_name=a.iris_customer, **_customer_columns(a))
    made = "created" if got["customer_created"] else "already there"
    print(f"tenant {got['tenant_id']} added under customer {got['customer_id']} ({made}). It has no source yet: "
          f"make tenant-source-add TENANT={got['tenant_id']} ...")
    if not got["iris_customer"]:
        print(f"It names no IRIS customer, so it takes no source and no credential until make tenant-iris-bind "
              f"TENANT={got['tenant_id']} IRIS_CUSTOMER=...")
    return 0


def iris_bind(a) -> int:
    got = store.iris_bind(_who(a), a.tenant, a.iris_customer)
    said = "files its cases and IRIS Alerts under" if got["changed"] else "already files under"
    print(f"tenant {got['tenant_id']} {said} IRIS customer {got['iris_customer']}"
          f"{'' if got['changed'] else '; nothing changed'}")
    return 0


def bootstrap_declared(_a) -> int:
    """[ONE-OFF] The tenants the deployer's secrets.yaml declares, as {tenant: IRIS customer} JSON on stdin, registered
    with no second person (store.bootstrap_declared). Prints tenant and IRIS customer names only. DELETE with it."""
    tag = "  [tenant-bootstrap]"
    try:
        declared = json.loads(sys.stdin.read())
    except ValueError:
        raise store.Refused(f"what reached the registry is not the {store.DECLARED_SECRET} document of secrets.yaml "
                            f"as JSON") from None
    got = store.bootstrap_declared(declared)
    for t, name, new in got["added"]:
        print(f"{tag} {t}: added, filed under IRIS customer {name}, under "
              + (f"a new customer {t} whose legal name is that IRIS customer's (none was declared)" if new
                 else f"the customer {t} the registry already held"))
    for t, name in got["bound"]:
        print(f"{tag} {t}: bound to IRIS customer {name}")
    for t, why in sorted(got["refused"].items()):
        print(f"{tag} {t}: NOT changed: {why}")
    def names(rows):
        return f" ({', '.join(r[0] for r in rows)})" if rows else ""
    kept = f", the platform's own {', '.join(got['platform'])} kept" if got["platform"] else ""
    print(f"{tag} secrets.yaml ({store.DECLARED_SECRET}) declares {len(declared)} tenant(s): added {len(got['added'])}"
          f"{names(got['added'])}, bound {len(got['bound'])}{names(got['bound'])}, already bound "
          f"{len(got['already'])}, not changed {len(got['refused'])}"
          f"{' (' + ', '.join(sorted(got['refused'])) + ')' if got['refused'] else ''}{kept}; recorded by "
          f"{store.BOOTSTRAP_AUTHOR!r}, approved by {store.BOOTSTRAP_APPROVER!r}")
    return 0


def declared_check(_a) -> int:
    """[ONE-OFF] The deploy's preflight, on the host and with no registry: what the registry's own rules refuse in the
    declaration on stdin ({tenant: IRIS customer} JSON). Exit 2 naming each problem. DELETE with bootstrap-declared."""
    try:
        declared = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        raise store.Refused(f"what reached the check is not the {store.DECLARED_SECRET} document of secrets.yaml "
                            f"as JSON") from None
    bad = store.declared_problems(declared)
    for p in bad:
        print(f"  ✗ {p}")
    if bad:
        return REFUSED
    print(f"  {len(declared)} tenant(s), each name one the registry accepts: "
          + ", ".join(f"{t}={n.strip()}" for t, n in sorted(declared.items())))
    return 0


def customer_set(a) -> int:
    got = store.customer_set(_who(a), a.customer, **_customer_columns(a))
    print(f"customer {got['customer_id']}: changed {', '.join(got['changed'])}")
    return 0


def tenant_set(a) -> int:
    got = store.tenant_set(_who(a), a.tenant, eps_limit=a.eps, daily_event_limit=a.daily)
    print(f"tenant {got['tenant_id']}: changed {', '.join(got['changed'])}; {got['republished']} record(s) queued")
    return 0


def _state(a, to: str) -> int:
    if str(a.source or "").strip():
        got = store.source_state(_who(a), a.tenant, a.source, to)
        what = f"source {got['tenant_id']}/{got['source_id']}"
    else:
        got = store.tenant_state(_who(a), a.tenant, to)
        what = f"tenant {got['tenant_id']}"
    print(f"{what} is now {got['state']}; {got['republished']} record(s) queued for the intake")
    return 0


def tenant_delete(a) -> int:
    got = store.tenant_state(_who(a), a.tenant, record.DELETED)
    print(f"tenant {got['tenant_id']} is deleted: every credential it held is revoked, {got['republished']} "
          f"record(s) queued as revoked; its rows stay in the registry")
    return 0


def source_add(a) -> int:
    got = store.source_add(_who(a), a.tenant, a.source, a.channel, _split(a.networks), a.log_type or store.AUTO,
                           bucket=a.bucket, region=a.region, endpoint=a.endpoint, prefix=a.prefix)
    if got["s3"]:
        s3 = got["s3"]
        print(f"source {got['tenant_id']}/{got['source_id']} added: {got['channel']}, log type {got['log_type']}, "
              f"bucket {s3['bucket']} at {s3['endpoint']} (region {s3['region']}, prefix {s3['prefix'] or '(none)'}), "
              f"endpoint networks {', '.join(got['networks'])}.")
        print(f"credential reference: {s3['credential_ref']}")
        print("The collector reads nothing from it until the customer's read-only key is stored under that "
              f"reference: make tenant-s3-credential-set TENANT={got['tenant_id']} SOURCE={got['source_id']}")
        return 0
    print(f"source {got['tenant_id']}/{got['source_id']} added: {got['channel']}, log type {got['log_type']}, "
          f"from {', '.join(got['networks'])}. It has no credential yet: make tenant-credential-issue "
          f"TENANT={got['tenant_id']} SOURCE={got['source_id']} KIND={record.CHANNEL_KIND[got['channel']]} ...")
    return 0


def source_delete(a) -> int:
    got = store.source_state(_who(a), a.tenant, a.source, record.DELETED)
    print(f"source {got['tenant_id']}/{got['source_id']} is deleted: every credential it held is revoked, "
          f"{got['republished']} record(s) queued as revoked; its rows stay in the registry")
    if got["credential_ref"]:
        print(f"credential reference: {got['credential_ref']}")
    return 0


def s3_reference(a) -> int:
    """One line, the credential reference of an s3-pull source: what the Makefile files the customer's key under."""
    for src in store.listing(a.tenant)["sources"]:
        if src["source_id"] == a.source and src["s3"]:
            print(src["s3"]["credential_ref"])
            return 0
    raise store.Refused(f"tenant {a.tenant!r} has no {record.S3_PULL} source {a.source!r} (make tenant-list)")


def s3_egress(_a) -> int:
    """The collector's egress NetworkPolicy, rendered from the registry, as one JSON document on stdout."""
    print(json.dumps(store.egress_policy(store.egress()), sort_keys=True))
    return 0


def projections(_a) -> int:
    """The two tenant maps pods mount, rendered from the registry, as one JSON List on stdout."""
    print(json.dumps(store.projection_maps(store.projections()), sort_keys=True))
    return 0


def source_set(a) -> int:
    got = store.source_set(_who(a), a.tenant, a.source, declared=_split(a.networks), kind_of_log=a.log_type)
    print(f"source {got['tenant_id']}/{got['source_id']}: log type {got['log_type']}, from "
          f"{', '.join(got['networks'])}; {got['republished']} record(s) queued")
    return 0


def credential_issue(a) -> int:
    got = store.credential_issue(_who(a), a.tenant, a.source, a.kind)
    if got["secret"] is None:
        print(f"credential {got['credential_id']} issued for {got['tenant_id']}/{got['source_id']} ({got['kind']}), "
              f"the collector's own: no activation, no expiry")
        print("It has no value to hand over: the collector derives its token from the credential's id.")
        return 0
    print(f"credential {got['credential_id']} issued for {got['tenant_id']}/{got['source_id']} ({got['kind']}): "
          f"its first valid use before {got['activation_deadline']} activates it for good; unused by then, it is "
          f"revoked")
    print("THE VALUE BELOW IS SHOWN ONCE AND STORED NOWHERE. Hand it to the customer now; lost, it is revoked and "
          "reissued.")
    print(f"    {got['secret']}")
    return 0


def credential_revoke(a) -> int:
    got = store.credential_revoke(_who(a), a.credential)
    print(f"credential {got['credential_id']} of {got['tenant_id']}/{got['source_id']} is revoked; its record is "
          f"queued as revoked")
    return 0


def credential_purge(a) -> int:
    got = store.credential_purge(_who(a), a.credential)
    print(f"credential {got['credential_id']} of {got['tenant_id']}/{got['source_id']}: tombstone queued; the row "
          f"stays in the registry")
    return 0


def republish(a) -> int:
    got = store.republish(_who(a))
    print(f"{got['queued']} record(s) queued: the publisher rewrites the topic from the registry")
    return 0


def listing(a) -> int:
    got = store.listing(a.tenant)
    if getattr(a, "json", False):
        print(json.dumps(got, default=str))
        return 0
    print(f"customers: {len(got['customers'])}")
    for c in got["customers"]:
        print(f"  {c['customer_id']}: {c['legal_name']} | tier {c['service_tier']} | sla {c['sla']} | "
              f"tz {c['timezone']} | retention days {c['retention_days']} | {c['onboarding_state']} | "
              f"contacts {c['contacts']}")
    print(f"tenants: {len(got['tenants'])}")
    owner = {c["customer_id"]: c for c in got["customers"]}
    for t in got["tenants"]:
        c = owner.get(t["customer_id"]) or {}
        iris = t.get("iris_customer") or "NOT BOUND (its alerts are held as unmapped: make tenant-iris-bind)"
        print(f"  {t['tenant_id']}: customer {t['customer_id']} ({c.get('onboarding_state')}) | {t['state']} | "
              f"iris customer {iris} | tz {c.get('timezone')} | eps limit {t['eps_limit']} | "
              f"daily limit {t['daily_event_limit']}")
    print(f"sources: {len(got['sources'])}")
    for s in got["sources"]:
        s3 = s["s3"]
        where = (f"bucket {s3['bucket']} at {s3['endpoint']} | region {s3['region']} | prefix "
                 f"{s3['prefix'] or '(none)'} | key under {s3['credential_ref']} | endpoint networks "
                 f"{', '.join(s['networks']) or 'NO NETWORK'}") if s3 else \
            f"from {', '.join(s['networks']) or 'NO NETWORK'}"
        print(f"  {s['tenant_id']}/{s['source_id']}: {s['channel']} | log type {s['log_type']} | {s['state']} | {where}")
    print(f"credentials: {len(got['credentials'])}")
    for c in got["credentials"]:
        state = "purged" if c["tombstoned_at"] else "revoked" if c["revoked_at"] else "active"
        life = ("no activation (collector's own)" if not c["activation_deadline"]
                else f"activated {c['activated_at']}" if c["activated_at"]
                else f"NOT ACTIVATED, deadline {c['activation_deadline']}")
        gone = f" | revoked {c['revoked_at']} ({c['revoked_reason'] or 'credential_revoked'})" if c["revoked_at"] else ""
        print(f"  {c['credential_id']}: {c['tenant_id']}/{c['source_id']} | {c['kind']} | {state} | "
              f"issued {c['created_at']} | {life}{gone} | key {c['lookup_key'][:12]}...")
    due = got["due"]
    rep = _reporting(_publisher(), time.time())
    days = store.DUE_WITHIN_S // 86400
    head = (f"revoked within {days} days unless used: {len(due)}" if rep["current"] else
            f"due within {days} days unless used: {len(due)}, revoked late: {rep['why']}" if rep.get("late") else
            f"due within {days} days unless used: {len(due)}, revocation unknown: {rep['why']}" if rep.get("unknown")
            else f"due within {days} days unless used: {len(due)}, NOT revoked at their deadline now: {rep['why']}")
    print(head
          + "".join(f"\n  {c['credential_id']}: {c['tenant_id']}/{c['source_id']} | deadline "
                    f"{c['activation_deadline']}" for c in due))
    return 0


def history(a) -> int:
    rows = store.history(a.tenant, store.positive(a.limit, "LIMIT") or 50)
    print(f"changes: {len(rows)} (newest first; AUTHOR and APPROVER are declared names)")
    for r in rows:
        print(f"  #{r['change_id']} {r['at']} {r['action']} {r['entity']} {r['entity_id']} | by {r['author']} | "
              f"approved by {r['approver']} | reason {r['reason'] or '(none)'}")
        print(f"      before: {r['before']}")
        print(f"      after:  {r['after']}")
    return 0


def _publisher() -> dict:
    try:
        with urllib.request.urlopen(PUBLISHER_HEALTH, timeout=3) as r:
            return json.loads(r.read().decode())
    except (OSError, ValueError) as e:
        return {"serving": f"unknown: {PUBLISHER_HEALTH} did not answer ({e})",
                "error": f"the publisher did not answer at {PUBLISHER_HEALTH} ({e})"}


def _reporting(pub: dict, now: float) -> dict:
    """Whether the deadline revokes now: the newest intake reporting signal the publisher read, its age, the pods
    heard from within REPORTING_RECENT_S, and, when it does not, why in words an operator can act on."""
    if "activations" not in pub:
        said = pub.get("error") or f"the publisher reports no activations (serving {pub.get('serving')})"
        return {"current": False, "line": f"unknown: {pub.get('serving')}", "unknown": True,
                "why": f"{said}, so whether the deadline revokes is unknown"}
    act = pub["activations"] or {}
    through = act.get("read_through")
    age = None if through is None else max(0.0, now - float(through))
    pods = sum(1 for t in (act.get("reporters") or {}).values() if now - float(t) <= REPORTING_RECENT_S)
    if age is None:
        said = "none read"
    else:
        said = f"newest sent {age:.0f}s ago, from {pods} pod(s) in the last {REPORTING_RECENT_S / 60:.0f} min"
    current = age is not None and age <= ACTIVATION_ATTENTION_S
    check = (f"that vector-intake and vector-gateway run this build (make deploy-pipeline), then read the publisher "
             f"log for [activations]; last error {act.get('last_error') or 'none'}")
    upto = "" if age is None else dt.datetime.fromtimestamp(
        min(float(through), now) - record.ACTIVATION_SIGNAL_WAIT_S, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    why = "" if current else (
        f"the intake does not report activations ({said}), so no credential is revoked at its deadline: check {check}"
        if age is None else
        f"the intake's reports are late ({said}), so deadlines are enforced only up to {upto}, {age:.0f}s behind: "
        f"check the normalizer's backlog, the intake pods' clocks and {check}")
    return {"current": current, "line": said, "why": why, "late": age is not None and not current}


def status(_a) -> int:
    pub = _publisher()
    print(f"publisher: serving {pub.get('serving')}; registry version {pub.get('version')}; "
          f"{pub.get('snapshot_refreshes', 0)} refresh(es) from the last rendered state; "
          f"last error: {pub.get('last_error') or 'none'}")
    lag = store.lag()
    print(f"outbox: {lag['pending']} row(s) not yet published, the oldest waiting {lag['oldest_pending_s']:.0f}s")
    act = pub.get("activations") or {}
    rep = _reporting(pub, time.time())
    late = (act.get("outcomes") or {}).get("reported_after_revocation", 0)
    print(f"activations: {act.get('read', 'unknown')} signal(s) read, outcomes {act.get('outcomes') or 'none'}; "
          f"intake reports on {record.ACTIVATIONS_TOPIC}: {rep['line']}; "
          f"{act.get('expired', 0)} revoked as {record.NOT_ACTIVATED} since start; last error "
          f"{act.get('last_error') or act.get('last_expire_error') or 'none'}")
    if rep["why"]:
        print(f"ATTENTION: {rep['why']}")
    iso = store.isolation()
    print(f"role {iso['role']}: privileges outside schema {store.SCHEMA}: tables {iso['foreign_tables'] or 'none'}, "
          f"definer functions {iso['foreign_definer_functions'] or 'none'}, attributes {iso['attributes'] or 'none'}")
    leaks = iso["foreign_tables"] or iso["foreign_definer_functions"] or iso["attributes"]
    slow = lag["pending"] and lag["oldest_pending_s"] > LAG_ATTENTION_S
    blind = pub.get("serving") != "registry"
    deaf = not rep["current"]
    verdict = "FAIL" if leaks else "ATTENTION" if slow or blind or deaf or late else "OK"
    why = ("the registry's role reaches outside its schema" if leaks
           else "the publisher is behind: read deploy/tenant-registry-publisher's log" if slow
           else "the publisher is not publishing from the registry" if blind
           else rep["why"] if deaf
           else f"{late} in-time use(s) were reported after the deadline revoked the credential: issue a new one"
           if late else "")
    print(f"verdict: {verdict}{' - ' + why if why else ''}")
    return (1 if verdict != "OK" else 0) if os.getenv("STRICT") == "1" else 0


def _args(argv: list):
    p = _Parser(prog="tenant-registry", description="The tenant registry's commands.")
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)

    def cmd(name, fn, *flags, change=True):
        c = sub.add_parser(name)
        c.set_defaults(fn=fn)
        for flag in flags:
            c.add_argument(f"--{flag}", default="")
        if change:
            for flag in ("author", "approver", "reason"):
                c.add_argument(f"--{flag}", default="")

    customer = ("legal-name", "tier", "sla", "contacts", "tz", "retention-days", "onboarding")
    cmd("tenant-add", tenant_add, "customer", "tenant", "eps", "daily", "iris-customer", *customer)
    cmd("customer-set", customer_set, "customer", *customer)
    cmd("iris-bind", iris_bind, "tenant", "iris-customer")
    cmd("tenant-set", tenant_set, "tenant", "eps", "daily")
    cmd("suspend", lambda a: _state(a, record.SUSPENDED), "tenant", "source")
    cmd("resume", lambda a: _state(a, record.ACTIVE), "tenant", "source")
    cmd("tenant-delete", tenant_delete, "tenant")
    cmd("source-add", source_add, "tenant", "source", "channel", "networks", "log-type", "bucket", "region",
        "endpoint", "prefix")
    cmd("source-delete", source_delete, "tenant", "source")
    cmd("s3-reference", s3_reference, "tenant", "source", change=False)
    cmd("s3-egress", s3_egress, change=False)
    cmd("projections", projections, change=False)
    cmd("bootstrap-declared", bootstrap_declared, change=False)
    cmd("declared-check", declared_check, change=False)
    cmd("source-set", source_set, "tenant", "source", "networks", "log-type")
    cmd("credential-issue", credential_issue, "tenant", "source", "kind")
    cmd("credential-revoke", credential_revoke, "credential")
    cmd("credential-purge", credential_purge, "credential")
    cmd("republish", republish)
    cmd("list", listing, "tenant", change=False)
    sub._name_parser_map["list"].add_argument("--json", action="store_true")
    cmd("history", history, "tenant", "limit", change=False)
    cmd("status", status, change=False)
    return p.parse_args(argv)


def main(argv: list) -> int:
    a = _args(argv)
    try:
        return int(a.fn(a))
    except store.Refused as e:
        print(f"[tenant-registry] refused: {e}")
        return REFUSED
    except store.RegistryError as e:
        print(f"[tenant-registry] FAULT, nothing changed: {e}")
        return FAULT


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
