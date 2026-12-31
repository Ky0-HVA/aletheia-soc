#!/usr/bin/env python3
"""Basic Atomic Red Team-style smoke test for Aletheia SOC (`make smoke-test`).

A few benign, vendor-shaped log events (scripts/smoke-atomic-tests.yaml: nothing runs on any host) go through the
path a customer's logs take, and each hop is read back, one line per stage:

  S1 config      TENANT, the token file (outside the repository), the intake CA (`make -s intake-ca-cert` unless
                 CA_FILE), INTAKE_URL (default https://<first INTAKE_TLS_NAMES of the site file>:30443/ingest)
  S2 no token    one event sent with no Authorization header must be refused (credential_missing) and land nowhere
  S3 push        every event sent with the tenant's token over TLS, as a customer's webhook source sends
  S4 intake      accepted; else the intake's refusal reason (as make intake-status reads it)
  S5 recent     each test's canary in soc.events_recent (what vector-sink wrote), by ClickHouse's own client
  S6 lake        each canary in soc.agent_events_all, read as agent_reader_<tenant> (SKIP_LAKE=1 skips it)
  S7 alerts      the alert topics read from their high watermarks taken before S3: per test ✓ / ✗ / NOT_EXPECTED /
                 UNMEASURED; only a detection the catalog proves (expected_detection) can fail the run
  S8 case        asynchronous (the AI tier decides): not checked unless CASES=1, which reads the bridge's alert table

VIA=gateway sends to the gateway's /historical instead (port-forward, no token): it does NOT test the intake's
authentication, and S2 and S4 are skipped. Smoke events land in the tenant's real tables and lake and may reach the
AI tier and open a case: their hostname is atomic-smoke-<run_id>. Nothing excludes them from detection.

SETUP=1, on the platform's own host: adds what is absent of tenant lab, its source smoke-host and a token file of
its own, through the make tenant-* targets, then runs as that tenant. Nothing already there is changed, and the
token is never printed. A host process reaches the intake from the node's pod-network address, which the registry
accepts for tenant lab alone, so any other tenant is tested from an address in its source's NETWORKS.

  --check   offline: the catalog through the real gateway VRL (class, hostname, canary in raw) and every expected
            Sigma detection by the Flink matcher's own rule evaluation; exit 0 ok, 1 a gap, 2 UNMEASURED (no vector)
  --list    the catalog          --dry-run   the rendered events, nothing sent

Exit: 0 when the run completed, whatever its verdict (PASS, FAIL, UNMEASURED); STRICT=1 returns 1 for FAIL and 2 for
UNMEASURED. 2 for a refused configuration, nothing sent.
"""
from __future__ import annotations

import argparse
import copy
import getpass
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_reader as R  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
CATALOG_PATH = REPO / "scripts" / "smoke-atomic-tests.yaml"
SCHEMA = "atomic-smoke-basic/v2"
NO_READER = "no lake reader for tenant"
TENANT_RE = re.compile(r"^[a-z0-9_][a-z0-9_-]{0,62}$")
MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
PILLARS = ("none", "sigma")
ALERT_TOPICS = ("soc-cep-alerts", "soc-sigma-alerts", "soc-anomaly-alerts", "soc-ti-alerts", "soc-hunt-alerts")
INTAKE_PORT = 30443
OK, FAIL, UNM, SKIP, NOTX = "✓", "✗", "UNMEASURED", "SKIPPED", "NOT_EXPECTED"


class Refused(Exception):
    """A configuration the run cannot start with: exit 2, nothing sent."""


def load_catalog(path: Path = CATALOG_PATH) -> list[dict]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise ValueError(f"{path}: not schema {SCHEMA}")
    tests = doc.get("tests") or []
    if not isinstance(tests, list) or not tests:
        raise ValueError(f"{path}: the tests list is empty")
    return tests


def _subst(value, mapping: dict[str, str]):
    if isinstance(value, str):
        for k, v in mapping.items():
            value = value.replace("{{" + k + "}}", v)
        return value
    if isinstance(value, list):
        return [_subst(item, mapping) for item in value]
    if isinstance(value, dict):
        return {k: _subst(v, mapping) for k, v in value.items()}
    return value


def host_of(run_id: str) -> str:
    return f"atomic-smoke-{run_id}"


def render_events(tests: list[dict], run_id: str, tenant: str | None, now: dt.datetime | None = None) -> list[dict]:
    """Each test's event(s) with the run's marks; `tenant` written into the body only for the gateway path, where
    the body names its tenant (on the intake path the token decides it)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    repl = {"RUN_ID": run_id, "TIME_ISO": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "TIME_EPOCH": f"{int(now.timestamp())}.000", "HOST": host_of(run_id)}
    out: list[dict] = []
    for t in tests:
        tech = str(t["id"])
        canary = f"ATOMIC-SMOKE-{run_id}-{tech}"
        for _ in range(max(1, int(t.get("repeat") or 1))):
            ev = _subst(copy.deepcopy(t["event"]), {**repl, "CANARY": canary})
            if tenant:
                ev["tenant_id"] = tenant
            out.append({"test": t, "tech": tech, "vendor": str(t["vendor"]), "canary": canary,
                        "expected_class_uid": int(t["expected_class_uid"]), "event": ev})
    return out


def expected(t: dict) -> dict:
    d = t.get("expected_detection")
    return d if isinstance(d, dict) else {}



def _validate_entries(tests: list[dict], tactics: dict, realtime: dict) -> list[str]:
    bad: list[str] = []
    seen: set[str] = set()
    for t in tests:
        tid = str(t.get("id") or "")
        bad += [f"invalid MITRE id {tid!r}"] if not MITRE_RE.fullmatch(tid) else []
        bad += [f"duplicate technique id {tid}"] if tid in seen else []
        seen.add(tid)
        if tid.split(".", 1)[0] not in tactics:
            bad.append(f"{tid}: its technique is not in _common.attack_tactics.TECHNIQUE_TACTICS")
        d = expected(t)
        if d.get("pillar") not in PILLARS:
            bad.append(f"{tid}: expected_detection.pillar must be one of {', '.join(PILLARS)}")
        elif d["pillar"] == "sigma" and d.get("id") not in realtime:
            bad.append(f"{tid}: expected_detection {d.get('id')!r} is no Sigma rule raised in real time")
        if "local_command" in t or "expected_pillar" in t:
            bad.append(f"{tid}: local_command and expected_pillar are gone (nothing runs on a host; expected_detection)")
    return bad


def _row_problems(item: dict, rows: list[dict], realtime: dict, sigma_predicate) -> list[str]:
    tech, vendor = item["tech"], item["vendor"]
    if len(rows) != 1:
        return [f"{tech} ({vendor}): the gateway emitted {len(rows)} rows (dropped or unparsed)"]
    row = rows[0]
    bad = []
    if str(row.get("class_uid")) != str(item["expected_class_uid"]):
        bad.append(f"{tech} ({vendor}): class_uid {row.get('class_uid')}, expected {item['expected_class_uid']}")
    host = item["event_host"]
    if row.get("hostname") != host:
        bad.append(f"{tech} ({vendor}): hostname {row.get('hostname')!r} after the VRL, expected {host!r}")
    if item["canary"] not in str(row.get("raw") or ""):
        bad.append(f"{tech} ({vendor}): the canary {item['canary']} is not in `raw` after the VRL")
    d = expected(item["test"])
    if d.get("pillar") == "sigma" and not sigma_predicate.matches(realtime[d["id"]], row):
        bad.append(f"{tech} ({vendor}): the Flink matcher's rule {d['id']} does not match the mapped event")
    return bad


def check_catalog() -> int:
    sys.path.insert(0, str(REPO / "python"))
    from _common import attack_tactics
    import gateway_vrl
    import sigma_predicate

    tests = load_catalog()
    realtime = sigma_predicate.realtime_rules()
    bad = _check_intake_decision() + _check_store_stage() + _validate_entries(tests, attack_tactics.TECHNIQUE_TACTICS, realtime)
    if bad:
        for p in bad:
            print(f"  ✗ {p}")
        return 1
    rendered = render_events(tests, "check01", "smoke", gateway_vrl.NOW)
    kind, how = gateway_vrl.runner()
    if kind is None:
        print(f"  ⚠ the atomic smoke catalog check is UNMEASURED (no vector binary and no docker): {how}")
        return 2
    tr = gateway_vrl.gateway_transforms()
    for item in rendered:
        item["event_host"] = host_of("check01")
        res = gateway_vrl.map_events([item["event"]], item["vendor"], tr)
        bad += [f"{item['tech']} ({item['vendor']}): {res['error']}"] if res.get("error") else \
            _row_problems(item, res.get("rows") or [], realtime, sigma_predicate)
    for p in bad:
        print(f"  ✗ {p}")
    if bad:
        return 1
    proven = sorted(f"{t['id']}→{expected(t)['id']}" for t in tests if expected(t).get("pillar") != "none")
    print(f"  ✓ atomic smoke catalog OK ({len(tests)} techniques, {len(rendered)} events through the gateway VRL via "
          f"{how}; canary in raw and hostname kept; proven detections: {', '.join(proven) or 'none'})")
    return 0



def site_value(key: str) -> str:
    path = Path(os.getenv("SITE_ENV") or REPO / "k8s" / "00-base" / "site.env")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    for ln in lines:
        if ln.startswith(f"{key}="):
            return ln.split("=", 1)[1].strip().strip("'\"")
    return ""


def default_intake_url() -> str:
    names = [n.strip() for n in site_value("INTAKE_TLS_NAMES").split(",") if n.strip()]
    if not names:
        raise Refused("INTAKE_URL is not set and the site file declares no INTAKE_TLS_NAMES: set INTAKE_URL="
                      f"https://<a name the intake's certificate carries>:{INTAKE_PORT}/ingest")
    return f"https://{names[0]}:{INTAKE_PORT}/ingest"


def read_token(path_s: str) -> str:
    if not path_s:
        raise Refused("TOKEN_FILE is not set: the tenant's webhook token, from make tenant-credential-issue "
                      "TENANT=<t> SOURCE=<s> KIND=token AUTHOR=<a> APPROVER=<b> (saved outside the repository)")
    p = Path(path_s).expanduser().resolve()
    if p == REPO or REPO in p.parents:
        raise Refused("TOKEN_FILE must live outside the repository")
    try:
        token = p.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise Refused(f"TOKEN_FILE {p} cannot be read: {type(exc).__name__}") from None
    if not token:
        raise Refused(f"TOKEN_FILE {p} is empty")
    return token


def fetch_ca(tmp: Path) -> str:
    """The intake CA as `make -s intake-ca-cert` prints it, into a temporary file."""
    out = tmp / "intake-ca.crt"
    rc, so, se = R.run(["make", "-s", "--no-print-directory", "-C", str(REPO), "intake-ca-cert"], timeout=60)
    if rc != 0 or "BEGIN CERTIFICATE" not in so:
        raise Refused(f"the intake CA could not be read with make -s intake-ca-cert ({R.first_line(se) or rc}): "
                      f"set CA_FILE=<the CA certificate>")
    out.write_text(so, encoding="ascii")
    return str(out)


def _registry_test_tier(listing_out: str, tenant: str) -> tuple[bool, str]:
    """Parse `tenant_registry.cli list --tenant <t>` output without inventing success on absent/ambiguous rows."""
    cid = ""
    t_pat = re.compile(rf"^\s*{re.escape(tenant)}:\s+customer\s+(\S+)")
    for ln in (listing_out or "").splitlines():
        m = t_pat.match(ln)
        if m:
            cid = m.group(1)
            break
    if not cid:
        return False, f"tenant {tenant!r} not found in tenant registry listing"
    c_pat = re.compile(rf"^\s*{re.escape(cid)}:.*\|\s*tier\s+([^|]+?)\s*\|")
    for ln in (listing_out or "").splitlines():
        m = c_pat.match(ln)
        if not m:
            continue
        tier = m.group(1).strip()
        if tier.casefold() in _TEST_TIERS:
            return True, f"registry customer {cid} tier={tier}"
        return False, f"registry customer {cid} has service_tier={tier!r}, not a test tier"
    return False, f"registry customer {cid} declares no service_tier"


_TEST_TIERS = frozenset({"test", "smoke", "sandbox", "dev", "lab"})


def is_test_tenant(tenant: str) -> tuple[bool, str]:
    """True only when `tenant` is explicitly marked as a test/smoke tenant (env/site list or registry tier)."""
    raw = os.getenv("SMOKE_TEST_TENANTS") or os.getenv("TEST_TENANTS") or site_value("SMOKE_TEST_TENANTS")
    listed = {x.strip() for x in re.split(r"[\s,]+", raw) if x.strip()}
    if tenant in listed:
        return True, "listed in SMOKE_TEST_TENANTS"
    rc, so, se = R.kube(
        ["exec", "deploy/tenant-registry-publisher", "-c", "publisher", "--",
         "python", "-m", "tenant_registry.cli", "list", "--tenant", tenant],
        timeout=15,
    )
    if rc != 0:
        why = R.first_line(se) or R.first_line(so) or f"kubectl exited {rc}"
        return False, f"tenant registry could not verify test tier ({why})"
    return _registry_test_tier(so, tenant)



SETUP_TENANT, SETUP_SOURCE = "lab", "smoke-host"
HOST_PEER = "10.42.0.1/32"
SETUP_TOKEN = Path.home() / ".config" / "aletheia" / f"{SETUP_TENANT}-{SETUP_SOURCE}.token"
TOKEN_RE = re.compile(r"altk_[A-Za-z0-9]+")


def run_make(argv: list[str]) -> str:
    """The output of one `make` command, its goal written out by the caller (the release check reads it there);
    Refused with its own words when it fails, a token in them masked."""
    rc, so, se = R.run([argv[0], "-s", "--no-print-directory", "-C", str(REPO), *argv[1:], "STRICT="], timeout=300)
    if rc != 0:
        raise Refused(f"{argv[0]} {argv[1]} exited {rc}: {TOKEN_RE.sub('<token>', (so + se).strip())[-600:]}")
    return so


def registry_of(tenant: str) -> dict:
    """The registry's records of a tenant; no record when it holds no such tenant."""
    rc, so, se = R.kube(["exec", "deploy/tenant-registry-publisher", "-c", "publisher", "--", "python", "-m",
                         "tenant_registry.cli", "list", "--tenant", tenant, "--json"], timeout=30)
    if rc != 0 and f"no tenant {tenant}" in (so + se).replace("'", ""):
        return {"tenants": [], "sources": [], "credentials": []}
    try:
        return json.loads(so[so.index("{"):])
    except ValueError:
        raise Refused(f"the tenant registry could not be read: {R.first_line(se) or R.first_line(so) or rc}") from None


def setup_tenant(reg: dict, who: list[str]) -> bool:
    """Tenant lab and its source, each added only when the registry holds none. True when one was added."""
    tenant = next((x for x in reg["tenants"] if x["tenant_id"] == SETUP_TENANT), None)
    if tenant and (tenant["state"] != "active" or not tenant.get("iris_customer")):
        raise Refused(f"tenant {SETUP_TENANT} is {tenant['state']}, IRIS customer {tenant.get('iris_customer')}: SETUP "
                      "changes nothing that exists (make tenant-resume, make tenant-iris-bind)")
    if not tenant:
        run_make(["make", "tenant-add", f"CUSTOMER={SETUP_TENANT}", f"TENANT={SETUP_TENANT}", "LEGAL_NAME=Smoke test",
                  f"IRIS_CUSTOMER={SETUP_TENANT}", "TIER=lab"] + who)
        print(f"[setup] tenant {SETUP_TENANT} added, marked as a test tenant (tier lab)")
    source = next((x for x in reg["sources"] if x["source_id"] == SETUP_SOURCE), None)
    if source and source["state"] != "active":
        raise Refused(f"source {SETUP_TENANT}/{SETUP_SOURCE} is {source['state']}: SETUP changes nothing that exists")
    if not source:
        run_make(["make", "tenant-source-add", f"TENANT={SETUP_TENANT}", f"SOURCE={SETUP_SOURCE}", "CHANNEL=webhook",
                  f"NETWORKS={HOST_PEER}", "LOG_TYPE=auto"] + who)
        print(f"[setup] source {SETUP_TENANT}/{SETUP_SOURCE} added, accepted from this host ({HOST_PEER})")
    return not (tenant and source)


def token_is_live(reg: dict) -> bool:
    """Whether the token file holds a live credential of the source."""
    try:
        key = hashlib.sha256(SETUP_TOKEN.read_text(encoding="ascii").strip().encode()).hexdigest()
    except (OSError, UnicodeDecodeError):
        return False
    return any(c["lookup_key"] == key and c["source_id"] == SETUP_SOURCE and not c["revoked_at"]
               and not c["tombstoned_at"] for c in reg["credentials"])


def wait_published() -> None:
    """Until the registry's outbox is empty, then the seconds the intake takes to read the new records."""
    deadline = time.monotonic() + 90
    while "outbox: 0 row(s)" not in run_make(["make", "tenant-registry-status"]):
        if time.monotonic() >= deadline:
            raise Refused("the registry did not publish the new token within 90 s: make tenant-registry-status")
        time.sleep(3)
    time.sleep(10)


def setup(author: str, approver: str) -> str:
    """The token file of tenant lab's source smoke-host, everything it needs added when absent."""
    who = [f"AUTHOR={author}", f"APPROVER={approver}", "REASON=make smoke-test SETUP=1"]
    reg = registry_of(SETUP_TENANT)
    added = setup_tenant(reg, who)
    if not token_is_live(reg):
        issued = TOKEN_RE.search(run_make(["make", "tenant-credential-issue", f"TENANT={SETUP_TENANT}",
                                           f"SOURCE={SETUP_SOURCE}", "KIND=token"] + who))
        if not issued:
            raise Refused(f"no token was issued for {SETUP_TENANT}/{SETUP_SOURCE}: make tenant-list TENANT={SETUP_TENANT}")
        SETUP_TOKEN.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(os.open(SETUP_TOKEN, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="ascii") as f:
            f.write(issued.group(0) + "\n")
        added = True
        print(f"[setup] token issued into {SETUP_TOKEN} (mode 600, not printed)")
    if added:
        print("[setup] waiting for the intake to learn the new records", flush=True)
        wait_published()
    return str(SETUP_TOKEN)


def configure(args, tmp: Path) -> dict:
    if args.setup:
        if args.tenant not in ("", SETUP_TENANT) or args.token_file or args.via == "gateway":
            raise Refused(f"SETUP=1 runs as its own tenant {SETUP_TENANT} with its own token: leave out TENANT, "
                          "TOKEN_FILE and VIA")
        args.tenant = SETUP_TENANT
        args.intake_url = args.intake_url or default_intake_url()
        args.token_file = setup(args.author or getpass.getuser(), args.approver)
    if not args.tenant:
        raise Refused("TENANT is not set: the tenant whose token sends the events (make tenant-list)")
    if not TENANT_RE.fullmatch(args.tenant):
        raise Refused(f"invalid TENANT={args.tenant!r}")
    confirmed = bool(getattr(args, "confirm", False))
    if not confirmed:
        ok_test, guard_note = is_test_tenant(args.tenant)
        if not ok_test:
            raise Refused(
                f"TENANT={args.tenant!r} is not marked as a test tenant ({guard_note}): "
                "smoke events land in real indices/WORM lake and can open a Critical anti-recovery case. "
                "Mark its customer tier as test/smoke, list it in SMOKE_TEST_TENANTS, or pass CONFIRM=1"
            )
    else:
        guard_note = "CONFIRM=1"
    if args.via == "gateway":
        return {"via": "gateway", "guard": guard_note,
                "detail": f"VIA=gateway ({guard_note}): /historical over a port-forward — the intake's "
                          f"authentication is NOT tested"}
    token = read_token(args.token_file)
    ca = args.ca_file or fetch_ca(tmp)
    if not Path(ca).is_file():
        raise Refused(f"CA_FILE {ca} does not exist")
    url = args.intake_url or default_intake_url()
    host = urllib.parse.urlsplit(url).hostname or ""
    try:
        socket.getaddrinfo(host, INTAKE_PORT)
    except OSError as exc:
        raise Refused(f"INTAKE_URL host {host!r} does not resolve here: {exc}. Give INTAKE_URL=https://<another name "
                      f"or address of INTAKE_TLS_NAMES>:{INTAKE_PORT}/ingest") from None
    return {"via": "intake", "guard": guard_note, "token": token, "ca": ca, "url": url,
            "detail": f"intake {url} ({guard_note})"}



def post(url: str, body: bytes, headers: dict, ctx=None, timeout: int = 10) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return int(resp.status), ""
    except urllib.error.HTTPError as exc:
        return int(exc.code), f"HTTP {exc.code}"
    except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
        return 0, f"{type(exc).__name__}: {exc}"


def send_intake(cfg: dict, rendered: list[dict]) -> tuple[str, str]:
    ctx = ssl.create_default_context(cafile=cfg["ca"])
    for item in rendered:
        code, why = post(cfg["url"], (json.dumps(item["event"]) + "\n").encode(),
                         {"Content-Type": "application/x-ndjson", "Authorization": f"Bearer {cfg['token']}",
                          "X-Aletheia-Vendor": item["vendor"]}, ctx)
        if not 200 <= code < 300:
            return FAIL, f"{item['tech']}: {why or f'HTTP {code}'}"
    return OK, f"{len(rendered)} event(s) sent to {cfg['url']} with the tenant's token"


def send_unauthenticated(cfg: dict, run_id: str) -> tuple[str, str]:
    ev = {"timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "host": host_of(run_id),
          "appname": "sshd", "message": f"atomic smoke without a token ATOMIC-SMOKE-{run_id}-NOAUTH"}
    code, why = post(cfg["url"], (json.dumps(ev) + "\n").encode(),
                     {"Content-Type": "application/x-ndjson", "X-Aletheia-Vendor": "os_linux"},
                     ssl.create_default_context(cafile=cfg["ca"]))
    return (OK, f"sent with no Authorization header (HTTP {code})") if code else (FAIL, why)


def send_gateway(rendered: list[dict]) -> tuple[str, str]:
    port = R.free_port()
    proc = subprocess.Popen([*R.KUBE, "-n", R.NS, "port-forward", "deploy/vector-gateway", f"{port}:8088"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for item in rendered:
            code, why = _post_gateway(port, item)
            if not 200 <= code < 300:
                return FAIL, f"{item['tech']}: {why or f'HTTP {code}'}"
        return OK, f"{len(rendered)} event(s) sent to vector-gateway /historical (no intake authentication)"
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def _post_gateway(port: int, item: dict) -> tuple[int, str]:
    """One POST through the port-forward, asked again for up to 8 s while the forward is not up yet."""
    deadline = time.monotonic() + 8
    while True:
        code, why = post(f"http://127.0.0.1:{port}/historical", (json.dumps(item["event"]) + "\n").encode(),
                         {"Content-Type": "application/x-ndjson", "X-Aletheia-Vendor": item["vendor"]})
        if code or time.monotonic() >= deadline:
            return code, why
        time.sleep(0.3)



def topic_watermarks() -> dict | None:
    """{topic: {partition: high watermark}} of the alert topics, or None when one could not be read."""
    marks = {}
    for t in ALERT_TOPICS:
        rc, out, _ = R.kube(["exec", "redpanda-0", "-c", "redpanda", "--", "rpk", "topic", "describe", t, "-p"])
        if rc != 0:
            return None
        marks[t] = {int(c[0]): int(c[-1]) for c in (ln.split() for ln in out.splitlines())
                    if len(c) >= 2 and c[0].isdigit() and c[-1].isdigit()}
    return marks


def new_alerts(before: dict) -> list[str] | None:
    """Every alert written to the alert topics since `before`, as raw text; None when a topic could not be read."""
    after = topic_watermarks()
    if after is None:
        return None
    out: list[str] = []
    for t, parts in after.items():
        for p, hw in parts.items():
            n = hw - before.get(t, {}).get(p, 0)
            if n <= 0:
                continue
            rc, text, _ = R.kube(["exec", "redpanda-0", "-c", "redpanda", "--", "rpk", "topic", "consume", t, "-p",
                                  str(p), "-o", str(before.get(t, {}).get(p, 0)), "-n", str(n), "-f", "%v\\n"],
                                 timeout=30)
            if rc != 0:
                return None
            out += [ln for ln in text.splitlines() if ln.strip()]
    return out


def _q(v: str) -> str:
    return "'" + str(v).replace("\\", "\\\\").replace("'", "\\'") + "'"


def recent_found(tenant: str, host: str, canaries: list[str]) -> dict:
    """Each canary's row count in the recent-events table vector-sink writes, for this tenant and host. While S5 polls,
    a count of 0 means "not landed yet"; a read that failed carries `_error` and NO count, so `_store_stage` reports
    it UNMEASURED and never as a measured 0."""
    cols = ", ".join(f"countIf(position(raw, {_q(c)}) > 0) AS c{i}" for i, c in enumerate(canaries))
    rows, why = R.ch_query(f"SELECT {cols} FROM soc.events_recent WHERE tenant_id = {_q(tenant)} "
                           f"AND hostname = {_q(host)} FORMAT JSONEachRow")
    if rows is None or not rows:
        return {"_error": why or "the recent table answered no row", "_reader": "clickhouse"}
    return {**{c: int(rows[0].get(f"c{i}") or 0) for i, c in enumerate(canaries)}, "_reader": "clickhouse"}


def recent_tenants_of(host: str) -> tuple[list[str] | None, str]:
    """The tenants whose rows hold this run's host (a token issued to another tenant lands them there); None and the
    reason when the table could not be read, which is not "no other tenant"."""
    rows, why = R.ch_query(f"SELECT DISTINCT tenant_id FROM soc.events_recent WHERE hostname = {_q(host)} "
                           f"FORMAT JSONEachRow")
    if rows is None:
        return None, why or "the recent table could not be read"
    return [r.get("tenant_id") for r in rows], ""


def recent_noauth(run_id: str) -> dict:
    """{"count": n} of the no-token event's canary in any tenant's rows, or {"error": why}."""
    rows, why = R.ch_query(f"SELECT count() AS n FROM soc.events_recent "
                           f"WHERE position(raw, {_q('ATOMIC-SMOKE-' + run_id + '-NOAUTH')}) > 0 FORMAT JSONEachRow")
    return {"error": why or "the recent table answered no row"} if not rows else {"count": int(rows[0].get("n") or 0)}


def lake_found(tenant: str, host: str, canaries: list[str], since: dt.datetime) -> dict:
    cols = ", ".join(f"countIf(position(raw, '{c}') > 0) AS c{i}" for i, c in enumerate(canaries))
    sql = (f"SELECT {cols} FROM soc.agent_events_all WHERE hostname = '{host}' "
           f"AND ingest_ts >= toDateTime('{since:%Y-%m-%d %H:%M:%S}') - INTERVAL 5 MINUTE FORMAT JSONEachRow")
    rows, why = R.ch_agent_query(tenant, sql)
    if rows is None or not rows:
        return {"_error": why or "the lake answered no row"}
    return {c: int(rows[0].get(f"c{i}") or 0) for i, c in enumerate(canaries)}


def intake_refusals(since_epoch: int) -> tuple[list[dict] | None, str]:
    """The intake's refusal counts (make intake-status's own query) last seen at or after `since_epoch`."""
    spec = importlib.util.spec_from_file_location("intake_status", REPO / "scripts" / "intake-status.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    rows, why = R.ch_query(mod.sql(1))
    if rows is None:
        return None, why
    return [r for r in rows if int(r.get("last_at") or 0) >= since_epoch], ""


def bridge_alerts(tenant: str, since: dt.datetime) -> tuple[list[dict] | None, str]:
    """S8: what the bridge's alert table holds for this tenant since the run started, read in iris-mcp."""
    code = ("import json, sys, time; from agents import iris_enrich as ie; "
            f"r = ie.alerts_received({tenant!r}, {int(since.timestamp() * 1000)}, int(time.time() * 1000)); "
            "print(json.dumps(r, default=str))")
    rc, out, err = R.kube(["exec", "deploy/iris-mcp", "--", "python", "-c", code], timeout=30)
    if rc != 0:
        return None, R.first_line(err) or f"exit {rc}"
    try:
        doc = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None, f"iris-mcp answered no JSON: {R.first_line(out)}"
    if doc.get("error"):
        return None, str(doc["error"])
    return list(doc.get("rows") or []), ""



def _poll(fn, done, deadline: float, every: float = 5.0):
    while True:
        got = fn()
        if done(got) or time.monotonic() >= deadline:
            return got
        time.sleep(every)


def _store_stage(got: dict, canaries: list[str]) -> tuple[str, str]:
    if any(got.get(c) is None for c in canaries):
        return UNM, f"could not be read: {got.get('_error')}"
    missing = [c for c in canaries if not got.get(c)]
    if missing:
        return FAIL, "not found: " + ", ".join(missing)
    return OK, ", ".join(f"{c}={got[c]}" for c in canaries)


def _lake_stage(got: dict, canaries: list[str], tenant: str) -> tuple[str, str]:
    """S6 as _store_stage reads it, and a tenant with no lake reader account named as the known limitation it is."""
    state, detail = _store_stage(got, canaries)
    if state == UNM and NO_READER in str(got.get("_error") or ""):
        return UNM, (f"no per-tenant lake reader agent_reader_{tenant} (known limitation: add its entries, or run "
                     f"with SKIP_LAKE=1) — not a broken pipeline")
    return state, detail


def alert_rows(tests: list[dict], host: str, run_id: str, alerts: list[str] | None, wait_done: bool) -> list[tuple]:
    """(test, state, detail) per test, from the alerts written since the run began."""
    rows = []
    for t in tests:
        canary = f"ATOMIC-SMOKE-{run_id}-{t['id']}"
        d = expected(t)
        if alerts is None:
            rows.append((t["id"], UNM, "the alert topics could not be read"))
            continue
        mine = [a for a in alerts if canary in a or (host in a and d.get("id") and d["id"] in a)]
        if d.get("pillar") in (None, "none"):
            rows.append((t["id"], NOTX, f"raised {len(mine)} alert(s) anyway" if mine else "no detection is proven"))
        elif mine:
            rows.append((t["id"], OK, f"{d['id']} raised for {host}"))
        else:
            rows.append((t["id"], FAIL if wait_done else UNM, f"no {d['id']} alert for {host}"))
    return rows


def run(args, cfg: dict, tests: list[dict]) -> dict:
    run_id = uuid.uuid4().hex[:12]
    host = host_of(run_id)
    started = dt.datetime.now(dt.timezone.utc)
    rendered = render_events(tests, run_id, args.tenant if cfg["via"] == "gateway" else None)
    canaries = list(dict.fromkeys(i["canary"] for i in rendered))
    st: dict = {"run_id": run_id, "tenant": args.tenant, "host": host,
                "canary_prefix": f"ATOMIC-SMOKE-{run_id}-", "canaries": canaries, "stages": []}
    stream = sys.stderr if getattr(args, "json", False) else sys.stdout
    print(f"[smoke] run_id={run_id} tenant={args.tenant} host={host} canaries={', '.join(canaries)}",
          file=stream, flush=True)

    def stage(name: str, state: str, detail: str) -> None:
        st["stages"] = [s for s in st["stages"] if s["stage"] != name] + [{"stage": name, "state": state,
                                                                           "detail": detail}]

    stage("S1 config", OK, cfg["detail"])
    marks = topic_watermarks()
    if cfg["via"] == "intake":
        cfg["noauth"] = send_unauthenticated(cfg, run_id)
        stage("S2 no token", *cfg["noauth"])
        stage("S3 push", *send_intake(cfg, rendered))
    else:
        stage("S2 no token", SKIP, "VIA=gateway does not test the intake's authentication")
        stage("S3 push", *send_gateway(rendered))
    if st["stages"][-1]["state"] != OK:
        return st
    deadline = time.monotonic() + args.wait
    found = _poll(lambda: recent_found(args.tenant, host, canaries),
                  lambda g: all(g.get(c) for c in canaries), deadline)
    s5 = _store_stage(found, canaries)
    stage("S5 recent", s5[0], f"as {found.get('_reader')}: {s5[1]}")
    if args.skip_lake:
        stage("S6 lake", SKIP, "SKIP_LAKE=1")
    else:
        lake = _poll(lambda: lake_found(args.tenant, host, canaries, started),
                     lambda g: all(g.get(c) for c in canaries) or NO_READER in str(g.get("_error") or ""), deadline)
        stage("S6 lake", *_lake_stage(lake, canaries, args.tenant))
    _intake_stages(stage, cfg, s5, run_id, host, args.tenant, started, deadline)
    want = [t for t in tests if expected(t).get("pillar") not in (None, "none")]
    alerts = None if marks is None else _poll(
        lambda: new_alerts(marks), lambda a: a is None or all(r[1] == OK for r in alert_rows(want, host, run_id, a, False)),
        deadline)
    st["alerts"] = alert_rows(tests, host, run_id, alerts, True)
    a_states = {r[1] for r in st["alerts"]}
    stage("S7 alerts", FAIL if FAIL in a_states else UNM if UNM in a_states else OK,
          f"{len(alerts) if alerts is not None else 'UNMEASURED'} new alert(s) on the alert topics")
    _case_stage(stage, args, host, started)
    return st


def _intake_stages(stage, cfg: dict, s5: tuple, run_id: str, host: str, tenant: str, started: dt.datetime,
                   deadline: float) -> None:
    if cfg["via"] != "intake":
        stage("S4 intake", SKIP, "VIA=gateway")
        return
    since = int(started.timestamp())
    refused, why = _poll(lambda: intake_refusals(since),
                         lambda g: g[0] is None or any(r.get("reason") == "credential_missing" for r in g[0]),
                         deadline)
    noauth = recent_noauth(run_id)
    if cfg["noauth"][0] != OK:
        pass
    elif noauth.get("count"):
        stage("S2 no token", FAIL, "the event sent with no token LANDED in the recent table: the intake did not refuse it")
    elif "error" in noauth:
        stage("S2 no token", UNM, f"whether it landed could not be read: {noauth['error']}")
    elif refused is not None and any(r.get("reason") == "credential_missing" for r in refused):
        stage("S2 no token", OK, "refused as credential_missing, and in no tenant's rows")
    else:
        stage("S2 no token", UNM, f"no credential_missing refusal counted yet{': ' + why if why else ''}")
    held, unread = ([], "") if s5[0] == OK else recent_tenants_of(host)
    if held is None:
        why = f"{why + '; ' if why else ''}which tenants hold this host could not be read: {unread}"
    others = [t for t in held or [] if t != tenant]
    stage("S4 intake", *intake_decision(s5[0], others, refused, tenant, why))


def intake_decision(s5_state: str, others: list[str], refused: list[dict] | None, tenant: str,
                    why: str) -> tuple[str, str]:
    """S4 from what landed and what the intake refused since the run began. S2's own no-token push is refused as
    credential_missing with no tenant and no credential, so such a row is no evidence about the tenant's push; and a
    refusal never fails S4 while whether the push landed (S5) could not be read."""
    if s5_state == OK:
        return OK, "accepted"
    if others:
        return FAIL, f"accepted, and filed under tenant {', '.join(others)}: the token is not {tenant}'s"
    mine = [r for r in refused or [] if r.get("reason") != "credential_missing" or r.get("tenant") == tenant
            or r.get("credential_id")]
    said = "; ".join(f"{r.get('reason')} from {r.get('peer')} ({r.get('tenant')}/{r.get('source')})" for r in mine)
    if mine and s5_state == FAIL:
        return FAIL, "refused: " + said
    if mine:
        return UNM, f"refusals counted for this push ({said}), but whether it landed could not be read (S5)"
    return UNM, f"no refusal of this push counted{': ' + why if why else ''}; accepted or not could not be told"


def _check_intake_decision() -> list[str]:
    """Offline cases of intake_decision: S2's own refusal is never S4's evidence."""
    s2_row = {"reason": "credential_missing", "peer": "198.51.100.7", "tenant": "", "source": "", "credential_id": ""}
    bad_token = {"reason": "credential_unknown", "peer": "198.51.100.7", "tenant": "", "source": "",
                 "credential_id": "c-1"}
    cases = [((OK, [], [s2_row]), OK), ((FAIL, [], [s2_row]), UNM), ((UNM, [], [s2_row]), UNM),
             ((FAIL, [], [s2_row, bad_token]), FAIL), ((UNM, [], [bad_token]), UNM), ((FAIL, ["other"], []), FAIL),
             ((FAIL, [], None), UNM)]
    out = []
    for (s5, others, refused), want in cases:
        got = intake_decision(s5, others, refused, "t1", "")[0]
        out += [] if got == want else [f"intake_decision(S5={s5}, refused={refused}) = {got}, expected {want}"]
    return out


def _check_store_stage() -> list[str]:
    """Offline cases of S5: a table that could not be read is UNMEASURED, never a measured 0."""
    saved = R.ch_query
    try:
        R.ch_query = lambda sql, timeout=20: (None, "clickhouse-client exited 1")
        unread = recent_found("t1", "h1", ["c-a"])
        R.ch_query = lambda sql, timeout=20: ([{"c0": "0"}], "")
        zero = recent_found("t1", "h1", ["c-a"])
    finally:
        R.ch_query = saved
    cases = [(unread, UNM), (zero, FAIL), ({"c-a": 2}, OK)]
    return [f"_store_stage({got}) = {_store_stage(got, ['c-a'])[0]}, expected {want}"
            for got, want in cases if _store_stage(got, ["c-a"])[0] != want]


def _case_stage(stage, args, host: str, started: dt.datetime) -> None:
    if not args.cases:
        stage("S8 case", SKIP, "asynchronous (the AI tier decides); not checked — CASES=1 reads the bridge's table")
        return
    rows, why = bridge_alerts(args.tenant, started)
    if rows is None:
        stage("S8 case", UNM, why)
        return
    mine = [r for r in rows if host in json.dumps(r, default=str)]
    stage("S8 case", OK if mine else FAIL,
          ", ".join(f"{r.get('outcome')} case {r.get('case_id')}" for r in mine) or "no alert of this run reached the bridge")


def verdict(st: dict) -> str:
    states = {s["state"] for s in st["stages"]}
    return "FAIL" if FAIL in states else "UNMEASURED" if UNM in states else "PASS"


def print_report(st: dict, v: str) -> None:
    print(f"═══ ATOMIC SMOKE · run={st['run_id']} tenant={st['tenant']} host={st['host']} ═══")
    if st.get("canaries"):
        print(f"  canaries:     {', '.join(st['canaries'])}")
    print(f"  accounting:   soc.events_recent (tenant {st['tenant']}) · Lake soc.agent_events_all "
          f"(host={st['host']}, run={st['run_id']})")
    seen = {s["stage"]: s for s in sorted(st["stages"], key=lambda s: s["stage"])}
    for s in seen.values():
        print(f"  {s['stage']:<14s} {s['state']:<12s} {s['detail']}")
    for tid, state, detail in st.get("alerts") or []:
        print(f"      {tid:<11s} {state:<12s} {detail}")
    print(f"\nVerdict: {v}")
    print(f"Look:  make debug-dataflow TENANT={st['tenant']} PATTERN=ATOMIC-SMOKE-{st['run_id']}   (each hop)")
    print(f"       make port-forward, then DFIR-IRIS: a case on host {st['host']}, some minutes later (the AI tier decides)")
    if v != "PASS":
        names = {s["stage"] for s in seen.values() if s["state"] in (FAIL, UNM)}
        names -= {"S4 intake"} if seen.get("S4 intake", {}).get("state") == UNM else set()
        hint = ("make intake-status" if names & {"S2 no token", "S3 push", "S4 intake"}
                else f"make debug-dataflow TENANT={st['tenant']} PATTERN=ATOMIC-SMOKE-{st['run_id']}")
        print(f"Next: {hint}, then make debug-all > debug.txt")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Basic Atomic Red Team-style smoke test for Aletheia SOC")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--tenant", default=os.getenv("TENANT", "").strip())
    ap.add_argument("--tech", default=os.getenv("TECH", "").strip())
    ap.add_argument("--via", choices=("intake", "gateway"), default=os.getenv("VIA", "").strip() or "intake")
    ap.add_argument("--setup", action="store_true")
    ap.add_argument("--author", default=os.getenv("AUTHOR", "").strip())
    ap.add_argument("--approver", default=os.getenv("APPROVER", "").strip() or "none: smoke test")
    ap.add_argument("--wait", type=int, default=int(os.getenv("WAIT") or "120"))
    ap.add_argument("--skip-lake", action="store_true")
    ap.add_argument("--cases", action="store_true")
    ap.add_argument("--token-file", default=os.getenv("TOKEN_FILE", "").strip())
    ap.add_argument("--intake-url", default=os.getenv("INTAKE_URL", "").strip())
    ap.add_argument("--ca-file", default=os.getenv("CA_FILE", "").strip())
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--confirm", action="store_true", default=os.getenv("CONFIRM", "").strip() == "1")
    args = ap.parse_args(argv)
    if args.check:
        return check_catalog()
    tests = load_catalog()
    if args.tech:
        wanted = {x.strip().upper() for x in args.tech.split(",") if x.strip()}
        tests = [t for t in tests if str(t["id"]).upper() in wanted]
        if not tests:
            print(f"  ✗ no smoke test matches TECH={args.tech!r}", file=sys.stderr)
            return 2
    if args.list:
        print(f"{'Technique':<11s} {'Vendor':<12s} {'OCSF':<6s} {'Name':<50s} Expected detection")
        for t in tests:
            d = expected(t)
            print(f"{t['id']:<11s} {t['vendor']:<12s} {t['expected_class_uid']!s:<6s} {t['name']:<50s} "
                  f"{d.get('pillar')}{' ' + d['id'] if d.get('id') else ''}")
        return 0
    if args.dry_run:
        run_id = uuid.uuid4().hex[:12]
        for item in render_events(tests, run_id, None):
            print(f"  {item['tech']} [{item['vendor']}] {json.dumps(item['event'], ensure_ascii=False)}")
        return 0
    if not 10 <= args.wait <= 3600:
        print(f"  ✗ WAIT={args.wait} must be between 10 and 3600 seconds", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="aletheia-smoke-") as tmp:
        try:
            cfg = configure(args, Path(tmp))
        except Refused as exc:
            print(f"  ✗ S1 config: {exc}", file=sys.stderr)
            return 2
        st = run(args, cfg, tests)
    v = verdict(st)
    if args.json:
        print(json.dumps({"verdict": v, **st}, indent=2, ensure_ascii=False))
    else:
        print_report(st, v)
    if not args.strict:
        return 0
    return {"PASS": 0, "FAIL": 1}.get(v, 2)


if __name__ == "__main__":
    sys.exit(main())
