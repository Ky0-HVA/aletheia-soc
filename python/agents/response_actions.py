"""Concrete response actions proposed on a case's [Response] tasks and final report.

A response task that says "Containment" tells an analyst nothing they did not already
know. What is missing at 03:00 is the exact command against the exact device with the
exact value from this alert — so each task carries one, per vendor, ready to paste.

THREE RULES, and each matters more than the catalogue itself:

  1. NOTHING HERE IS EXECUTED. The platform proposes; a human decides and runs it.
     There is no credential, no egress, and no code path from here to a device. An
     agent that can isolate a host on its own reasoning is a different product with a
     different risk profile.

  2. AN ACTION IS ONLY EMITTED WHEN ITS PARAMETER EXISTS. No `src_ip` on the alert
     means no "block the IP" line. Emitting a template with `<ip>` unfilled trains the
     reader to skim past the whole block, which is how a real instruction gets missed —
     the same failure as a detection that matches nothing, pointed the other way.

  3. A LOG VALUE ENTERS A COMMAND ONLY AS ITS KIND, QUOTED FOR ITS SHELL. The log is written by
     whoever the alert is about: an sshd "Invalid user x; curl …|sh" is an account name here, one
     paste from a root shell. A value that is not what its field claims is withheld, and the case
     says which field and why without printing it.

Commands are templates for the ORG's own endpoint and credentials: `<F5-HOST>`,
`<PANOS-KEY>`, `<CS-TOKEN>` are placeholders by design. They encode the shape of the
call — the endpoint, the verb, the field the value goes in — which is the part that
takes an analyst time to look up under pressure.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shlex
from xml.sax.saxutils import quoteattr

from . import infrastructure, source_systems
from .tools.deobfuscate import is_public_address

_PHASE_WORD = {
    "preserve": "preserve", "preservation": "preserve",
    "containment": "containment", "contain": "containment",
    "eradication": "eradication", "eradicate": "eradication",
    "verify": "verify", "verification": "verify",
    "recovery": "recovery", "recover": "recovery",
    "notify": "notify", "notification": "notify",
    "lessons": "lessons",
}


def phase_of(task_title: str) -> str:
    """The phase a response-task title declares by its first word; '' when it declares none."""
    m = re.match(r"\s*([A-Za-z]+)", task_title or "")
    return _PHASE_WORD.get(m.group(1).lower(), "") if m else ""


_HASH_RE = re.compile(r"\b([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_X509_SHA256_RE = re.compile(r"X509SHA256\s*=\s*[\\'\"]*([0-9a-fA-F]{64})\b", re.IGNORECASE)
_X509_SHA256_STRIP_RE = re.compile(
    r"(?<![A-Za-z0-9])X509SHA256\s*=\s*[\\'\"]*(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b[\\'\"]*",
    re.IGNORECASE,
)
_NON_FILE_DIGEST_STRIP_RE = re.compile(
    r"@sha256:[\\'\"]*[a-fA-F0-9]{64}\b"
    r"|(?:containerd|docker|cri-o)://[a-fA-F0-9]{32,64}\b"
    r"|[\\'\"]+(?:auditID|container_id|container\.id|containerID|image_id|imageID)[\\'\"]+\s*:\s*[\\'\"]+(?:sha256:)?[a-fA-F0-9]{32,64}[\\'\"]+",
    re.IGNORECASE,
)
_K8S_AUDIT_RULE_RE = re.compile(
    r"^(?:kube_|k8s_|(?:create|update|patch|delete|get|list|watch):"
    r"(?:pods?|deployments?|daemonsets?|statefulsets?|replicasets?|jobs?|cronjobs?|"
    r"roles?|rolebindings?|clusterroles?|clusterrolebindings?|secrets?|configmaps?|"
    r"serviceaccounts?|validatingwebhookconfigurations?|mutatingwebhookconfigurations?|"
    r"networkpolic(?:y|ies))(?:$|[:/]))",
    re.IGNORECASE,
)

_LABEL = r"[A-Za-z0-9_][A-Za-z0-9_-]{0,62}"
_KINDS = {
    "address": (None, "an IP address"),
    "host":    (re.compile(rf"{_LABEL}(?:\.{_LABEL})*"),
                "a host name (letters, digits, `_` and `-` in dot-separated labels) or an IP address"),
    "account": (re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*\\)?[A-Za-z0-9_][A-Za-z0-9_.@-]*\$?"),
                "an account name (letters, digits, `.`, `_`, `-`, `@`, an optional `DOMAIN\\` and a "
                "final `$`)"),
    "k8s_user": (re.compile(r"[A-Za-z0-9_.:@/=+,-]+"),
                 "a Kubernetes certificate user key (letters, digits, and `_.:@/=+,-`)"),
    "process": (re.compile(r"[A-Za-z0-9_./][A-Za-z0-9_.+/-]*"),
                "a process name (letters, digits, `.`, `_`, `+`, `-`, `/`)"),
    "pid":     (re.compile(r"[0-9]+"), "a process id (digits)"),
    "path":    (re.compile(r"[A-Za-z0-9_./\\:~][A-Za-z0-9_./\\:~ +@%=,-]*"),
                "a file path (letters, digits, spaces and `_./\\:~+@%=,-`)"),
}
_KIND_OF = {"src_ip": "address", "dst_ip": "address", "hostname": "host", "sensor": "host",
            "user": "account", "k8s_user_key": "k8s_user", "process": "process", "pid": "pid"}
_MAX_VALUE = 255


def _admit(kind: str, value) -> str:
    """`value` as a command may carry it, or "" when it is not a `kind`. An address is carried in its
    canonical form; an IPv6 zone (`%eth0`) is refused, because Python accepts any text there."""
    v = str(value)
    if kind in ("address", "host"):
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            ip = None
        if ip is not None and not getattr(ip, "scope_id", None):
            return str(ip)
    rx = _KINDS[kind][0]
    return v if rx and len(v) <= _MAX_VALUE and rx.fullmatch(v) else ""


def _sh(v: str) -> str:
    return shlex.quote(v)


def _ps(v: str) -> str:
    """A PowerShell single-quoted string; PowerShell reads the typographic quotes as `'` too."""
    return "'" + re.sub("['\u2018\u2019\u201a\u201b]", lambda m: m.group(0) * 2, v) + "'"


def _json_sh(body: dict) -> str:
    """A JSON request body as one shell word."""
    return shlex.quote(json.dumps(body, separators=(",", ":")))


def _raw_as_str(raw) -> str:
    if not raw:
        return ""
    return raw if isinstance(raw, str) else json.dumps(raw, default=str)


def _has_file_or_process_indicator(rec: dict) -> bool:
    return any(
        str(rec.get(k) or "").strip() not in ("", "-")
        for k in ("file_path", "file_name", "target_file", "process_path", "process_name", "file_hash", "process_hash")
    )


def _is_k8s_audit(rec: dict) -> bool:
    if not isinstance(rec, dict):
        return False
    if source_systems._own_vendor(rec) == "k8s_audit":
        return True
    if str(rec.get("source") or "").strip().lower() == "k8s_audit":
        return True
    for k in ("rule_id", "alert_type", "hunt_name"):
        v = str(rec.get(k) or "").strip()
        if v and _K8S_AUDIT_RULE_RE.match(v):
            return True
    if "@x509:" in str(rec.get("user_key") or "").lower():
        return True
    al = rec.get("aletheia") if isinstance(rec.get("aletheia"), dict) else {}
    if al.get("k8s_x509_sha256"):
        return True
    raw = rec.get("raw")
    if isinstance(raw, dict):
        return "audit.k8s.io/" in str(raw.get("apiVersion") or "")
    return isinstance(raw, str) and "audit.k8s.io/" in raw


def _is_control_plane_no_file(rec: dict, parent_is_k8s: bool = False) -> bool:
    has_hash = any(str(rec.get(k) or "").strip() not in ("", "-") for k in ("file_hash", "process_hash"))
    if has_hash:
        return False
    if parent_is_k8s or _is_k8s_audit(rec):
        return True
    if _has_file_or_process_indicator(rec):
        return False
    return str(rec.get("class_uid") or "").strip() == "6003"


def _extract_raw_file_hash(rec: dict, parent_is_k8s: bool = False) -> str:
    if _is_control_plane_no_file(rec, parent_is_k8s):
        return ""
    raw_text = _raw_as_str(rec.get("raw"))
    if not raw_text:
        return ""
    cleaned = _NON_FILE_DIGEST_STRIP_RE.sub(" ", _X509_SHA256_STRIP_RE.sub(" ", raw_text))
    m = _HASH_RE.search(cleaned)
    return m.group(1) if m else ""


def _extract_k8s_cert_sha256(rec: dict) -> str:
    if not isinstance(rec, dict):
        return ""
    al = rec.get("aletheia") if isinstance(rec.get("aletheia"), dict) else {}
    direct = str(al.get("k8s_x509_sha256") or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{64}", direct):
        return direct
    for rk in ("raw", "_raw", "hunt_match"):
        txt = _raw_as_str(rec.get(rk))
        if not txt:
            continue
        m = _X509_SHA256_RE.search(txt)
        if m:
            return m.group(1).lower()
    return ""


def _extract_k8s_user_key(rec: dict) -> str:
    if not isinstance(rec, dict):
        return ""
    uk = str(rec.get("user_key") or "").strip()
    if not uk and str(rec.get("entity_kind") or "").strip().lower() == "user":
        uk = str(rec.get("entity_value") or "").strip()
    return uk if "@x509:" in uk.lower() else ""


def _harvest_member(ents: dict, put, src: dict, parent_is_k8s: bool) -> None:
    for key, field in (("src_ip", "src_ip"), ("dst_ip", "dst_ip"),
                       ("user", "user_name"), ("process", "process_name")):
        put(key, src.get(field), f"a member's `{field}`")
    if not ents.get("k8s_cert_sha256"):
        cert_sha = _extract_k8s_cert_sha256(src)
        if cert_sha:
            ents["k8s_cert_sha256"] = cert_sha
    if not ents.get("k8s_user_key"):
        k8s_uk = _extract_k8s_user_key(src)
        if k8s_uk:
            put("k8s_user_key", k8s_uk, "a member's `user_key`")
    if not ents.get("file_hash"):
        fh = _extract_raw_file_hash(src, parent_is_k8s=parent_is_k8s)
        if fh:
            ents["file_hash"] = fh


def _entities(alert: dict) -> dict:
    """Only what this alert actually carries, and only values that are what their field claims. A
    missing key means the actions that need it are not proposed. `withheld` maps a key to why the
    values offered for it were refused: the field, how many, and the rule — never the value."""
    ents: dict = {}
    refused: dict = {}

    def put(key: str, value, field: str) -> None:
        if ents.get(key) or value in (None, "", "-"):
            return
        kind = _KIND_OF.get(key)
        ok = _admit(kind, value) if kind else str(value)
        if ok:
            ents[key] = ok
        else:
            refused.setdefault(key, {})
            refused[key][field] = refused[key].get(field, 0) + 1

    asset = source_systems.affected_asset(alert)
    for key, value, field in (("src_ip", alert.get("src_ip"), "`src_ip`"),
                              ("dst_ip", alert.get("dst_ip"), "`dst_ip`"),
                              ("hostname", asset.get("host"), "the affected host's name"),
                              ("sensor", asset.get("sensor"), "the reporting appliance's name"),
                              ("user", alert.get("user_name"), "`user_name`"),
                              ("process", alert.get("process_name"), "`process_name`"),
                              ("pid", alert.get("process_pid"), "`process_pid`"),
                              ("tenant", alert.get("tenant_id"), "`tenant_id`")):
        put(key, value, field)
    key = {"src_ip": "src_ip", "dst_ip": "dst_ip", "host": "hostname", "user": "user"}.get(
        str(alert.get("entity_kind") or "").strip().lower())
    if key and alert.get("entity_value"):
        put(key, alert["entity_value"], "`entity_value`")
    cert_sha = _extract_k8s_cert_sha256(alert)
    if cert_sha:
        ents["k8s_cert_sha256"] = cert_sha
    k8s_uk = _extract_k8s_user_key(alert)
    if k8s_uk:
        put("k8s_user_key", k8s_uk, "`user_key`")
    alert_is_k8s = _is_k8s_audit(alert)
    fh = _extract_raw_file_hash(alert)
    if fh:
        ents["file_hash"] = fh
    for src in (list(alert.get("campaign_member_alerts") or [])
                + list(alert.get("contributing_events") or [])[:25]):
        if isinstance(src, dict):
            _harvest_member(ents, put, src, alert_is_k8s)
    out = {k: v for k, v in ents.items() if v}
    if refused:
        out["withheld"] = {k: [f"{field}{f' ({n} values)' if n > 1 else ''}: not "
                               f"{_KINDS[_KIND_OF[k]][1]}. No command here carries it; the alert keeps "
                               f"the value." for field, n in fields.items()]
                           for k, fields in refused.items()}
    return out


class _Asked(dict):
    """The entities, noting each one a command asks for, so a withheld value is reported where a
    command would have carried it and nowhere else."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.asked: set = set()

    def get(self, key, default=None):
        self.asked.add(key)
        return super().get(key, default)


def _infra_ip_role(ip: str, tenant: str = "") -> str:
    """Declared infrastructure or platform control-plane network role for `ip`, else ''."""
    if not ip:
        return ""
    return infrastructure.role_of(ip, tenant) or infrastructure.platform_network_role(ip)


def _veto_infra_block_note(ip: str, role: str, where: str = "") -> str:
    ctx = f" on {where}" if where else ""
    return (
        f"# MANUAL REVIEW ONLY — {ip} is {role} and must not be perimeter-blocklisted automatically{ctx}.\n"
        f"# Audit upstream caller, proxy headers, or control-plane authentication instead of blocking {ip}."
    )


def _block_ip(e: dict) -> list[tuple[str, str]]:
    ip = e.get("src_ip") or e.get("dst_ip")
    if not ip:
        return []
    role = _infra_ip_role(ip, e.get("tenant", ""))
    if role:
        return [("Perimeter block — manual review (V4)", _veto_infra_block_note(ip, role))]
    uid = (f"cmd=<uid-message><type>update</type><payload><register><entry ip={quoteattr(ip)}><tag>"
           f"<member>soc-quarantine</member></tag></entry></register></payload></uid-message>")
    return [
        ("F5 BIG-IP", f"tmsh modify security firewall address-list /Common/soc_blocklist "
                      f"addresses add {{ {_sh(ip)} }} && tmsh save sys config"),
        ("PaloAlto PAN-OS", f"curl -k -X POST 'https://<PANOS-HOST>/api/?type=user-id&key=<PANOS-KEY>' "
                            f"--data-urlencode {_sh(uid)}   # DAG tag, no commit needed"),
        ("pfSense", f"pfctl -t soc_blocklist -T add {_sh(ip)}   # table must be referenced by a floating block rule"),
    ]


def _isolate_host(e: dict) -> list[tuple[str, str]]:
    h = e.get("hostname")
    if not h:
        return []
    src_ip = e.get("src_ip")
    role = _infra_ip_role(src_ip, e.get("tenant", "")) if src_ip else ""
    wazuh = (
        ("Wazuh — manual review (V4)", _veto_infra_block_note(src_ip, role, h))
        if role else
        ("Wazuh", f"curl -sX PUT '<WAZUH-API>/active-response?agents_list=<AGENT-ID>' "
                  f"-H 'Authorization: Bearer <WAZUH-TOKEN>' -H 'Content-Type: application/json' "
                  f"-d {_json_sh({'command': '!firewall-drop', 'arguments': [src_ip or '<ip>']})}")
    )
    return [
        ("CrowdStrike Falcon", f"# resolve the device id for {h}, then contain it\n"
                               f"curl -sX POST 'https://api.crowdstrike.com/devices/entities/devices-actions/v2"
                               f"?action_name=contain' -H 'Authorization: Bearer <CS-TOKEN>' "
                               f"-H 'Content-Type: application/json' -d '{{\"ids\":[\"<DEVICE-ID>\"]}}'"),
        wazuh,
    ]


def _disable_account(e: dict) -> list[tuple[str, str]]:
    u = e.get("user")
    if not u:
        return []
    return [
        ("Active Directory", f"Disable-ADAccount -Identity {_ps(u)}; "
                             f"Get-ADUser {_ps(u)} | Set-ADUser -Replace @{{pwdLastSet=0}}"),
        ("Linux (via Wazuh AR)", f"usermod -L {_sh(u)} && pkill -KILL -u {_sh(u)}"),
    ]


def _kill_process(e: dict) -> list[tuple[str, str]]:
    p = e.get("process")
    if not p:
        return []
    pid = e.get("pid")
    rtr = {"base_command": "kill", "command_string": f"kill {pid or p}", "session_id": "<RTR-SESSION>"}
    return [
        ("CrowdStrike RTR", f"curl -sX POST 'https://api.crowdstrike.com/real-time-response/entities/"
                            f"active-responder-command/v1' -H 'Authorization: Bearer <CS-TOKEN>' "
                            f"-d {_json_sh(rtr)}"),
        ("Wazuh", f"# on {e.get('hostname', '<host>')}\npkill -f {_sh(p)}"
                  + (f"   # or: kill -9 {_sh(pid)}" if pid else "")),
    ]


def _delete_file(e: dict) -> list[tuple[str, str]]:
    h = e.get("file_hash")
    if not h:
        return []
    return [
        ("Wazuh (remote)", f"# locate then remove on {e.get('hostname', '<host>')}\n"
                           f"curl -sX PUT '<WAZUH-API>/active-response?agents_list=<AGENT-ID>' "
                           f"-H 'Authorization: Bearer <WAZUH-TOKEN>' -H 'Content-Type: application/json' "
                           f"-d {_json_sh({'command': '!remove-threat', 'arguments': [h]})}"),
        ("CrowdStrike RTR", f"base_command=rm, command_string=\"rm <PATH>\"   # hash {h}"),
    ]


def _revoke_k8s_cert_session(e: dict) -> list[tuple[str, str]]:
    """Propose emergency kubeconfig client-certificate rotation, API admission audit, and RBAC review."""
    sha = str(e.get("k8s_cert_sha256") or "").strip().lower()
    uk = str(e.get("k8s_user_key") or "").strip()
    if not sha and "@x509:" not in uk.lower():
        return []
    principal = uk.split("@x509:", 1)[0] if "@x509:" in uk.lower() else ""
    lines = [
        "# Kubernetes X.509 client-certificate credential review — manual operator action required",
        "# K8s client certificates remain valid until expiry or CA rollover; perform emergency kubeconfig client-certificate rotation if compromised.",
    ]
    if sha:
        lines.append(f"# Full certificate fingerprint: X509SHA256={sha}")
        lines.append(f"# API server admission audit: grep kube-apiserver audit logs for X509SHA256={sha}")
    if uk:
        lines.append(f"# Bound identity user_key: {uk}")
    lines.append("kubectl get csr -o wide   # review CSRs; deny unauthorized requests with: kubectl certificate deny <CSR-NAME>")
    lines.append("kubectl get clusterrolebindings,rolebindings -A -o wide   # RBAC binding review")
    if principal:
        lines.append(f"kubectl auth can-i --list --as={_sh(principal)}   # audit effective RBAC permissions")
    return [("Kubernetes Control Plane (X.509 Cert / RBAC)", "\n".join(lines))]


def _unisolate(e: dict) -> list[tuple[str, str]]:
    h = e.get("hostname")
    if not h:
        return []
    src_ip = e.get("src_ip")
    role = _infra_ip_role(src_ip, e.get("tenant", "")) if src_ip else ""
    ip = _sh(src_ip) if src_ip else "<ip>"
    fw = (
        ("F5 / pfSense — manual review (V4)", _veto_infra_block_note(src_ip, role, h))
        if role else
        ("F5 / pfSense", f"tmsh modify security firewall address-list /Common/soc_blocklist "
                         f"addresses delete {{ {ip} }}   ·   "
                         f"pfctl -t soc_blocklist -T delete {ip}")
    )
    return [
        ("CrowdStrike Falcon", f"# release {h} once eradication is verified\n"
                               f"curl -sX POST 'https://api.crowdstrike.com/devices/entities/devices-actions/v2"
                               f"?action_name=lift_containment' -H 'Authorization: Bearer <CS-TOKEN>' "
                               f"-d '{{\"ids\":[\"<DEVICE-ID>\"]}}'"),
        fw,
    ]


def _feed_back_ioc(e: dict) -> list[tuple[str, str]]:
    """Close the loop: a CONFIRMED indicator becomes a detection for the next case.

    Both words are checked, because the list is one file every tenant's live matching reads.
    Confirmed means the case verdict is TP: a REVIEW case has not decided that anything it names is
    hostile. An indicator means an address that is not the estate's own — a private address is the
    victim or its peer (and the same address in every other tenant's RFC1918 space), a declared
    infrastructure address is where traffic converges. Measured: case #79 proposed its own victim
    `10.0.50.4` on a REVIEW case, which would make every later event from that host a TI hit."""
    if e.get("verdict") != "TP":
        return []
    iocs = [v for v in (e.get("src_ip"), e.get("dst_ip"))
            if v and is_public_address(v) and not infrastructure.role_of(v, e.get("tenant", ""))]
    if e.get("file_hash"):
        iocs.append(e["file_hash"])
    if not iocs:
        return []
    listed = ", ".join(f"`{i}`" for i in iocs)
    return [
        ("Aletheia — TI enrichment", f"# promote {listed} into the offline IOC list: Flink's TI channel "
                                     f"matches its IPs on src_ip/dst_ip and ThreatScore on "
                                     f"src_ip; both re-read the list, no resync needed\n"
                                     f"kubectl -n aletheia edit cm offline-ioc-list   # add the indicator"),
    ]


def _tune_sys(e: dict) -> list[tuple[str, str]]:
    """Only for the platform's own telemetry — tuning a customer tenant on one case is
    how a real detection gets silenced."""
    if e.get("tenant") != "sys":
        return []
    return [
        ("Aletheia — self-monitoring", "# this case came from the platform watching itself. If it is a\n"
                                       "# false positive, raise the bar rather than muting the rule:\n"
                                       "kubectl -n aletheia edit cm threat-score-weights   # lower the contributor weight\n"
                                       "# or extend the attack-signal gate in cep_iris_bridge/score_evidence.py\n"
                                       "# (SELF_MONITOR_TENANTS — a sys crossing only opens a case on an attack shape)"),
    ]


_PHASE_CAPABILITIES = {
    "containment": (_block_ip, _isolate_host, _disable_account, _revoke_k8s_cert_session),
    "eradication": (_kill_process, _delete_file, _revoke_k8s_cert_session),
    "recovery":    (_unisolate,),
    "lessons":     (_feed_back_ioc, _tune_sys),
}


def _suggest(alert: dict, phase: str, verdict: str = "") -> tuple[list, list]:
    """(vendor, command) pairs, and why each value this phase's commands asked for was withheld."""
    ents = _entities(alert)
    withheld = ents.pop("withheld", {})
    e = _Asked(ents, verdict=str(verdict or "").strip().upper())
    out: list[tuple[str, str]] = []
    for fn in _PHASE_CAPABILITIES.get(phase, ()):
        out.extend(fn(e))
    return out, [w for k, ws in withheld.items() if k in e.asked for w in ws]


def suggest(alert: dict, phase: str, verdict: str = "") -> list[tuple[str, str]]:
    """(vendor, command) pairs proposed for this alert in this phase. [] when the alert
    carries none of the entities the phase's actions need.

    `verdict` is the CASE's verdict — the final report's `proposed_verdict`, TP | FP | REVIEW. The
    alert does not carry it, so a caller that has none (a task seeded when the case opens) passes
    nothing, and an action that needs a confirmed incident is not proposed."""
    return _suggest(alert, phase, verdict)[0]


_HEAD = ("**Suggested actions** — proposals for an analyst to review and run. "
         "The platform executes none of them.")


def _md(head: str, acts: list, withheld: list) -> str:
    """Commands in fences, then each withheld value's reason in prose: "" when there is neither. A
    phase whose only value was withheld still says so — an empty task reads as nothing to do."""
    if not (acts or withheld):
        return ""
    held = "".join(f"\n- {w}" for w in withheld)
    if not acts:
        return ("**Suggested actions** — none: a value from this alert that a command needs was "
                f"withheld.{held}")
    body = "\n".join(f"\n**{vendor}**\n```bash\n{cmd}\n```" for vendor, cmd in acts)
    return f"{head}\n{body}" + (f"\n\n**Withheld from the commands**{held}" if held else "")


def suggest_md(alert: dict, phase: str, verdict: str = "") -> str:
    """The same, rendered for an IRIS task description or report section."""
    return _md(_HEAD, *_suggest(alert, phase, verdict))


def hitl_md(task: dict) -> str:
    """What approving a structured response task (`playbooks.response_task`) risks, for the analyst who
    decides it; "" for a task that declares nothing."""
    if not task.get("id"):
        return ""
    roles = " or ".join(f"`{r}`" for r in task.get("approver_role") or []) or "an analyst"
    lines = [f"**Analyst decision (HITL)** — action `{task['id']}`. The platform executes nothing.",
             f"- Approval: {'required, by ' + roles if task.get('requires_approval') else 'not required'}"
             + ("; may be approved with the case's direction" if task.get("auto_execute") else ""),
             f"- Blast radius: {task.get('blast_radius') or 'undeclared'} · reversible: "
             f"{'yes' if task.get('reversible') else 'NO'}"]
    if task.get("service_impact"):
        lines.append(f"- Service impact: {task['service_impact']}")
    lines += [f"- Precaution: {p}" for p in task.get("precautions") or []]
    if task.get("notify_legal_if_pii"):
        lines.append("- Notify legal if the data includes personal data")
    if task.get("notify_dlp"):
        lines.append("- Notify the DLP owner")
    return "\n".join(lines)


def asks_beyond(task: dict, text: str) -> str:
    """What a task two playbooks declare asks (`incident_report.response_specs`), as text to add below a board task that
    already says `text`; "" when one playbook declares it or `text` holds every line of it. The impact line is the one of
    the playbook that opened first, so it alone is no reason to write again."""
    declared = task.get("declared_by") or []
    lines = hitl_md(task).splitlines() if len(declared) > 1 else []
    if all(x in text for x in lines if not x.startswith("- Service impact")):
        return ""
    return f"**Asked by {' and '.join(sorted(declared))} together:**\n\n" + "\n".join(lines)


def _remove_path(e: dict) -> list[tuple[str, str]]:
    p = e.get("path")
    if not p:
        return []
    where = f"# capture it first, on {e.get('hostname', '<host>')}\n"
    windows = "\\" in p or re.match(r"[A-Za-z]:", p)
    return [("Windows", f"{where}Remove-Item -LiteralPath {_ps(p)}")] if windows else [("Linux", f"{where}rm -- {_sh(p)}")]


_ITEM_COMMANDS = {"account": ("user", _disable_account), "process": ("process", _kill_process), "path": ("path", _remove_path)}


def item_md(item: dict) -> str:
    """The commands for one item of the eradication list, from its own value and host, not the alert's first entities:
    "" for an item no command is written for, and why the value was withheld for one it does not fit. Rule 3 holds."""
    kind = str(item.get("command") or "")
    if kind not in _ITEM_COMMANDS:
        return ""
    key, fn = _ITEM_COMMANDS[kind]
    value = _admit(kind, item.get("value"))
    if not value:
        return (f"_No command: the value is not {_KINDS[kind][1]}, so none carries it; the item above holds it "
                f"whole._")
    host = _admit("host", item.get("host"))
    return _md("**Commands** — for an analyst to review and run.", fn({key: value, **({"hostname": host} if host else {})}), [])


_ACTION_ID = re.compile(r"action `([a-z0-9-]+)`")


def action_ids(description) -> list:
    """The response actions a task's description names (`hitl_md`): what makes two playbooks' task one task."""
    return _ACTION_ID.findall(str(description or ""))


def suggest_for_task(alert: dict, task_title: str) -> str:
    """Entry point for a `[Response] <title>` task — resolves the phase from the title."""
    ph = phase_of(task_title)
    return suggest_md(alert, ph) if ph else ""


def action_summary(alert: dict) -> list[str]:
    """Concise, entity-specific response STEPS (not full commands) for the case Summary — the 'what
    to do', derived from the entities actually present (incl. campaign members / contributing
    events). The ready-to-run per-vendor commands live in the Final Report's §13 (`suggest_md`)."""
    e = _entities(alert)
    out: list[str] = []
    ip = e.get("src_ip") or e.get("dst_ip")
    if ip:
        role = _infra_ip_role(ip, e.get("tenant", ""))
        if role:
            out.append(f"Do not block `{ip}` ({role}) at the perimeter firewall — audit the upstream caller / session instead.")
        else:
            out.append(f"Block `{ip}` at the perimeter / edge firewall and add it to the blocklist.")
    if e.get("hostname"):
        out.append(f"Isolate host `{e['hostname']}` (EDR network-contain) and triage it for persistence.")
    elif e.get("sensor"):
        out.append(f"Identify the affected host before containing anything — `{e['sensor']}` is the "
                   f"reporting appliance, not a victim. Pivot on the destination address in the "
                   f"session, or onboard on-host telemetry for it.")
    if e.get("user"):
        out.append(f"Disable + force-reset `{e['user']}` and revoke its active sessions / tokens.")
    if e.get("k8s_cert_sha256") or e.get("k8s_user_key"):
        cert_ref = f" `X509SHA256={e['k8s_cert_sha256']}`" if e.get("k8s_cert_sha256") else ""
        uk_ref = f" (`{e['k8s_user_key']}`)" if e.get("k8s_user_key") else ""
        out.append(f"Rotate kubeconfig client certificate{cert_ref}{uk_ref}, audit API server admission logs, and review RBAC bindings.")
    if e.get("process"):
        out.append(f"Kill process `{e['process']}` and remove any autostart it created.")
    if e.get("file_hash"):
        out.append(f"Remove the dropped file and block hash `{e['file_hash']}` across the estate.")
    out += [f"Withheld {w}" for ws in e.get("withheld", {}).values() for w in ws]
    return out


def _suggest_many(alerts: list, phase: str) -> tuple[list, list]:
    """The union over several alerts, deduplicated, order preserved.

    A campaign spans entities by definition: three members can mean three hosts, three source
    IPs and three processes. Collapsing them into one alert keeps whichever value happened to
    be read first, so the analyst is told to isolate one host and never hears about the other
    two — the remediation looks complete while covering a third of the incident."""
    acts: list[tuple[str, str]] = []
    held: dict = {}
    for a in alerts:
        if not isinstance(a, dict):
            continue
        got, why = _suggest(a, phase)
        acts += [p for p in dict.fromkeys(got) if p not in acts]
        for w in dict.fromkeys(why):
            held[w] = held.get(w, 0) + 1
    return acts, [w + (f" Seen on {n} of these alerts." if n > 1 else "") for w, n in held.items()]


def suggest_for_task_many(alerts: list, task_title: str) -> str:
    """`suggest_for_task` over every alert in an incident — the campaign entry point."""
    ph = phase_of(task_title)
    if not ph:
        return ""
    return _md(_HEAD + " Covers every entity seen across the campaign's member cases.",
               *_suggest_many(alerts, ph))
