"""Closed attack-mechanism vocabulary, proof roles, and observer vantage tags (SC-1).

Every staged check in `agents/playbooks/checks/*.yaml` declares:
  * `mechanism`: one identifier from `MECHANISMS` (`<family>.<name>`), grouping checks that test the
    same underlying technical action rather than the broad ATT&CK tactic stage;
  * `proof_role`: `precondition` (what must happen for the mechanism to execute), `effect` (what the
    mechanism leaves behind once it succeeds), or `anchor` (benign baseline / historical precedent).

Every unstaged check (context, profiling, pair joins, backward retention hunt) declares
`scope_exempt: true` so nothing sits silently outside the blast-radius scope map.

Every source class in `checks.SOURCES` maps to an observer vantage in `SOURCE_VANTAGES`:
  * `self`: recorded on or by the suspected host, pod, or origin service itself (silenced if owned);
  * `peer`: recorded by the peer target machine an action reached;
  * `infrastructure`: recorded by network, directory, identity, or control-plane infrastructure outside
    the suspected machine's control.
Any unmapped source defaults conservatively to `self`.
"""
from __future__ import annotations

VANTAGES = ("self", "peer", "infrastructure")
PROOF_ROLES = ("precondition", "effect", "anchor")

SOURCE_VANTAGES: dict[str, str] = {
    "on_host": "self",
    "file_reads": "self",
    "image_loads": "self",
    "app_log": "self",
    "pod_log": "self",
    "web": "self",
    "runtime": "self",
    "targets": "peer",
    "network": "infrastructure",
    "domain_controller": "infrastructure",
    "idp": "infrastructure",
    "vpn": "infrastructure",
    "cloud_audit": "infrastructure",
    "saas_audit": "infrastructure",
    "m365": "infrastructure",
    "mail_flow": "infrastructure",
    "agent_ledger": "infrastructure",
}

SELF_SOURCES = frozenset(src for src, vantage in SOURCE_VANTAGES.items() if vantage == "self")

STARTER_MECHANISMS = (
    "lateral.ssh",
    "credential.kerberoast",
    "execution.webshell_spawn",
    "identity.oauth_grant",
)

MECHANISMS: dict[str, dict[str, str]] = {
    "recon.web_scanner": {
        "stage": "TA0043",
        "label": "Web scanner or scripted enumeration",
    },
    "initial_access.web_exploit": {
        "stage": "TA0001",
        "label": "Public-facing web request exploitation",
    },
    "initial_access.appliance_admin": {
        "stage": "TA0001",
        "label": "Edge appliance management-plane abuse",
    },
    "initial_access.phishing_delivery": {
        "stage": "TA0001",
        "label": "Phishing delivery and link visit",
    },
    "initial_access.cloud_console_signin": {
        "stage": "TA0001",
        "label": "Cloud console or federated role sign-in",
    },
    "execution.webshell_spawn": {
        "stage": "TA0002",
        "label": "Web shell or exploited web worker spawning processes",
    },
    "execution.pod_exec": {
        "stage": "TA0002",
        "label": "Interactive container exec, attach, or runtime shell",
    },
    "execution.workload_deploy": {
        "stage": "TA0002",
        "label": "Cluster workload deployment or context drift",
    },
    "execution.host_process_spawn": {
        "stage": "TA0002",
        "label": "Host process launch or novel parent-child chain",
    },
    "execution.suspicious_command": {
        "stage": "TA0002",
        "label": "Obfuscated, staged, or socket-bound command execution",
    },
    "execution.mail_attachment": {
        "stage": "TA0002",
        "label": "Program or script launched from mail client",
    },
    "execution.database_command": {
        "stage": "TA0002",
        "label": "Database service command execution",
    },
    "persistence.cloud_credential": {
        "stage": "TA0003",
        "label": "Cloud access key, login profile, or service account creation",
    },
    "persistence.workload_spec": {
        "stage": "TA0003",
        "label": "Unpinned image or CronJob workload persistence",
    },
    "persistence.host_artefact": {
        "stage": "TA0003",
        "label": "Host service, scheduled task, autostart key, or module persistence",
    },
    "persistence.account_lifecycle": {
        "stage": "TA0003",
        "label": "Directory or local account creation and re-enablement",
    },
    "persistence.mfa_tamper": {
        "stage": "TA0003",
        "label": "MFA factor reset, removal, or rogue enrollment",
    },
    "persistence.service_lifecycle": {
        "stage": "TA0003",
        "label": "Service restart or CI/CD runner lifecycle trigger",
    },
    "persistence.webshell_write": {
        "stage": "TA0003",
        "label": "Web-root script write or resident web module install",
    },
    "privesc.cloud_iam_grant": {
        "stage": "TA0004",
        "label": "Cloud IAM policy, role, or cluster RBAC binding grant",
    },
    "privesc.container_host_spec": {
        "stage": "TA0004",
        "label": "Privileged container or host-namespace workload spec",
    },
    "privesc.federation_trust": {
        "stage": "TA0004",
        "label": "Identity-provider or domain federation trust modification",
    },
    "privesc.privileged_group": {
        "stage": "TA0004",
        "label": "Privileged directory or local administrator group grant",
    },
    "privesc.cicd_post_restart": {
        "stage": "TA0004",
        "label": "Post-restart shell or child under CI/CD runner",
    },
    "privesc.service_to_system": {
        "stage": "TA0004",
        "label": "Service account escalation to SYSTEM or root",
    },
    "evasion.k8s_policy_tamper": {
        "stage": "TA0005",
        "label": "Kubernetes NetworkPolicy or admission webhook tamper",
    },
    "evasion.swarm_cover": {
        "stage": "TA0005",
        "label": "Sensitive cluster action accepted under refusal swarm cover",
    },
    "evasion.log_or_sensor_tamper": {
        "stage": "TA0005",
        "label": "Host audit log clearing, sensor tamper, or recovery deletion",
    },
    "evasion.masquerading": {
        "stage": "TA0005",
        "label": "Program under a system process or kernel-thread name from another path",
    },
    "credential.kerberoast": {
        "stage": "TA0006",
        "label": "Kerberoasting RC4 service-ticket harvesting",
    },
    "identity.oauth_grant": {
        "stage": "TA0006",
        "label": "High-privilege OAuth consent or delegated token grant",
    },
    "credential.imds_harvest": {
        "stage": "TA0006",
        "label": "Workload cloud instance-metadata credential request",
    },
    "credential.k8s_secret_harvest": {
        "stage": "TA0006",
        "label": "Interactive pod exec or cross-namespace secret harvest",
    },
    "credential.store_or_memory_dump": {
        "stage": "TA0006",
        "label": "Host credential store, LSASS, hive, or application secret read",
    },
    "credential.password_reset": {
        "stage": "TA0006",
        "label": "Administrative or social-engineered password reset",
    },
    "credential.packet_capture": {
        "stage": "TA0006",
        "label": "Host packet capture, sniffing, or name-resolution poisoning",
    },
    "credential.password_guessing": {
        "stage": "TA0006",
        "label": "Password spray, brute-force sign-in, or MFA push fatigue",
    },
    "credential.dcsync": {
        "stage": "TA0006",
        "label": "Directory replication rights abuse (DCSync)",
    },
    "discovery.network_scan": {
        "stage": "TA0007",
        "label": "Internal host and service port scanning",
    },
    "discovery.host_and_directory_recon": {
        "stage": "TA0007",
        "label": "Host and Active Directory reconnaissance burst",
    },
    "lateral.ssh": {
        "stage": "TA0008",
        "label": "SSH lateral movement to internal peers",
    },
    "lateral.remote_service_exec": {
        "stage": "TA0008",
        "label": "Remote service, WMI, WinRM, or scheduled-task execution",
    },
    "lateral.admin_session": {
        "stage": "TA0008",
        "label": "Internal administrative protocol session",
    },
    "lateral.smb_admin_share": {
        "stage": "TA0008",
        "label": "SMB administrative share sweep",
    },
    "lateral.database_service": {
        "stage": "TA0008",
        "label": "Internal database service hop",
    },
    "lateral.internal_exploit": {
        "stage": "TA0008",
        "label": "Internal network service exploitation",
    },
    "collection.cloud_bulk_read": {
        "stage": "TA0009",
        "label": "Bulk cloud object, snapshot, or secret access",
    },
    "collection.mailbox_abuse": {
        "stage": "TA0009",
        "label": "Mailbox forwarding rule or bulk mailbox access",
    },
    "collection.host_staging": {
        "stage": "TA0009",
        "label": "Host archive staging or database export",
    },
    "c2.remote_access_overlay": {
        "stage": "TA0011",
        "label": "Remote-access tool or overlay tunnel channel",
    },
    "c2.external_channel": {
        "stage": "TA0011",
        "label": "Outbound command-and-control destination or payload fetch",
    },
    "impact.hypervisor_control": {
        "stage": "TA0040",
        "label": "Hypervisor control-plane tamper or guest power-off",
    },
    "impact.ransomware_encryption": {
        "stage": "TA0040",
        "label": "Ransomware file or guest encryption for impact",
    },
    "impact.cryptomining": {
        "stage": "TA0040",
        "label": "Workload cryptocurrency mining",
    },
}


def source_vantage(source: object) -> str:
    """Return the observer vantage (`self`, `peer`, `infrastructure`) of a source class; unknown -> `self`."""
    return SOURCE_VANTAGES.get(str(source or "").strip(), "self")


def check_vantages(check: dict | None) -> frozenset[str]:
    """Candidate observer vantages of `check`'s `needs` (`{"self"}` when `needs` is empty)."""
    needs = [str(n).strip() for n in ((check or {}).get("needs") or ()) if str(n).strip()]
    if not needs:
        return frozenset({"self"})
    return frozenset(source_vantage(n) for n in needs)


def check_vantage(check: dict | None) -> str:
    """Conservative single observer vantage of `check`: `self` whenever any `self` source could answer it."""
    vs = check_vantages(check)
    if "self" in vs:
        return "self"
    if vs == {"peer"}:
        return "peer"
    if vs == {"infrastructure"}:
        return "infrastructure"
    return "peer"


def vantages_corroborate(v1: frozenset[str], v2: frozenset[str]) -> bool:
    """True iff two checks' candidate vantage sets guarantee >= 2 distinct observer vantages and >= 1 non-`self`."""
    return bool(v1 and v2 and v1.isdisjoint(v2) and bool((v1 | v2) - {"self"}))


def has_corroborating_vantages(vantage_sets: list[frozenset[str]]) -> bool:
    """True iff any pair in `vantage_sets` guarantees >= 2 distinct observer vantages with >= 1 non-`self`."""
    for idx, v1 in enumerate(vantage_sets):
        if any(vantages_corroborate(v1, v2) for v2 in vantage_sets[idx + 1:]):
            return True
    return False


def check_problems(cid: str, check: dict) -> list[str]:
    """Validate SC-1 `mechanism`, `proof_role`, and `scope_exempt` declarations on a single check."""
    where = f"check `{cid}`"
    stage = check.get("stage")
    mech = check.get("mechanism")
    role = check.get("proof_role")
    exempt = check.get("scope_exempt")
    if not stage:
        bad = [] if exempt is True else [f"{where} has no `stage` and lacks `scope_exempt: true`"]
        if mech is not None:
            bad.append(f"{where} declares `mechanism` {mech!r} without a `stage`")
        if role is not None:
            bad.append(f"{where} declares `proof_role` {role!r} without a `stage`")
        return bad
    bad = []
    if exempt is not None:
        bad.append(f"{where} has `stage` {stage!r} and cannot declare `scope_exempt`")
    if not isinstance(mech, str) or mech not in MECHANISMS:
        bad.append(f"{where} lacks a closed `mechanism` from `agents.mechanisms.MECHANISMS` (got {mech!r})")
    elif MECHANISMS[mech]["stage"] != str(stage):
        bad.append(f"{where} `mechanism` `{mech}` belongs to stage {MECHANISMS[mech]['stage']}, not {stage!r}")
    if not isinstance(role, str) or role not in PROOF_ROLES:
        bad.append(f"{where} `proof_role` {role!r} is not one of {', '.join(PROOF_ROLES)}")
    return bad


def _starter_problems(mech: str, by_role: dict[str, list[dict]]) -> list[str]:
    where = f"starter mechanism `{mech}`"
    bad: list[str] = []
    pre = by_role.get("precondition") or []
    vsets = [check_vantages(c) for c in pre]
    if len(pre) < 2 or not has_corroborating_vantages(vsets):
        bad.append(f"{where} requires >= 2 `precondition` checks across >= 2 observer vantages with >= 1 non-`self`")
    if not by_role.get("effect"):
        bad.append(f"{where} requires >= 1 `effect` check")
    if not by_role.get("anchor"):
        bad.append(f"{where} requires >= 1 `anchor` check")
    return bad


def catalogue_problems(loaded: dict, sources: dict) -> list[str]:
    """Validate SC-1 source vantages, unstaged exemptions across pair/backward files, and starter mechanisms."""
    bad = [f"source `{s}` lacks an observer vantage in `mechanisms.SOURCE_VANTAGES`"
           for s in sources if SOURCE_VANTAGES.get(s) not in VANTAGES]
    bad += [f"unknown source `{s}` in `mechanisms.SOURCE_VANTAGES`" for s in SOURCE_VANTAGES if s not in sources]
    for group in ("pairs", "backward"):
        for cid, check in (loaded.get(group) or {}).items():
            if check.get("scope_exempt") is not True:
                bad.append(f"{group[:-1]} check `{cid}` has no `stage` and lacks `scope_exempt: true`")
    grouped: dict[str, dict[str, list[dict]]] = {}
    for check in (loaded.get("checks") or {}).values():
        m, r = str(check.get("mechanism") or ""), str(check.get("proof_role") or "")
        if m and r:
            grouped.setdefault(m, {}).setdefault(r, []).append(check)
    for starter in STARTER_MECHANISMS:
        bad += _starter_problems(starter, grouped.get(starter) or {})
    return bad
