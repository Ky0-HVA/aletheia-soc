"""Do a set of cases form a known attack chain, and if so which step is missing?

Campaign correlation asks "do these cases share an entity". That folds a burst of the same thing
into one case, which is the right answer for a burst and the wrong one for an intrusion: a
privileged login, a new admin account and a lateral SMB session share a user and are not three of
anything — they are one attack, three steps in. Under a same-entity threshold of 3 they stayed
separate cases, each investigated on its own, and the shape that makes them serious was never
assembled anywhere.

Stages are MITRE tactics, and every detection in this platform already declares its own, so a chain
is defined once over tactics and automatically covers every present and future detection.

THE MISSING STAGE IS THE POINT. Credential access and persistence with no initial access does not
mean there was none — it means it was not detected, and finding it is the investigation. Reporting
only what matched would confirm what an analyst already has; `missing` is what sends them looking.
"""
from __future__ import annotations

import json
import logging
import re

from _common import attack_tactics
from agents import recorded
from agents.entity_scope import member_label, parse_ts, triggering_events
from agents.playbooks import alert_tactics, alert_techniques, stage_playbooks

log = logging.getLogger("aletheia.chains")

TACTIC_NAMES = {
    "TA0001": "Initial Access", "TA0002": "Execution", "TA0003": "Persistence",
    "TA0004": "Privilege Escalation", "TA0005": "Defense Evasion", "TA0006": "Credential Access",
    "TA0007": "Discovery", "TA0008": "Lateral Movement", "TA0009": "Collection",
    "TA0010": "Exfiltration", "TA0011": "Command & Control", "TA0040": "Impact",
    "TA0042": "Resource Development", "TA0043": "Reconnaissance",
}

DETECTION_TACTICS = {
    'AGENT_COVERS_TRACKS': ['TA0040'],
    'AGENT_MASS_READ': ['TA0009'],
    'ai_agent_anomalous_volume': ['TA0009'],
    'ai_agent_injection_reached_tools': ['TA0009'],
    'ai_agent_fallback_lane_load': ['TA0005'],
    'ai_agent_verdict_rate_shift': ['TA0005'],
    'ransomware_anti_recovery': ['TA0040'],
    'SIGMA_REALTIME_ANTI_RECOVERY': ['TA0040'],
    'SIGMA_REALTIME_CONTAINER_NSENTER_ESCAPE': ['TA0004'],
    'SIGMA_REALTIME_CONTAINER_CRYPTO_MINER': ['TA0040'],
    'SIGMA_REALTIME_CONTAINER_BIN_DROP': ['TA0003', 'TA0011'],
    'SIGMA_REALTIME_DATABASE_SPAWNS_SHELL_WINDOWS': ['TA0002', 'TA0003'],
    'SIGMA_REALTIME_DATABASE_SPAWNS_SHELL_LINUX': ['TA0002', 'TA0003'],
    'SIGMA_REALTIME_OFFICE_SPAWNS_SHELL': ['TA0002'],
    'archive_with_password': ['TA0009'],
    'node_login_after_container_alert': ['TA0004'],
    'rmm_multiple_tools': ['TA0011'],

    'o365_mail_exfil_setup': ['TA0003', 'TA0009'],
    'vsphere_control_plane_tamper': ['TA0005', 'TA0003', 'TA0004'],

    'idp_mfa_factor_tamper': ['TA0005', 'TA0006'],
    'idp_canary_username_probe': ['TA0006', 'TA0043'],
    'storage_write_then_delete': ['TA0009'],
    'web_write_error_then_retry': ['TA0043'],
    'idp_oauth_high_privilege_grant': ['TA0003', 'TA0006'],
    'idp_privilege_or_federation_change': ['TA0003', 'TA0004'],

    'anomalous_parent_child': ['TA0002'],
    'credential_theft_then_logon': ['TA0008'],
    'explicit_credential_fanout': ['TA0008'],
    'lsass_handle_access': ['TA0006'],
    'rdp_loopback_logon': ['TA0008', 'TA0011'],
    'remote_access_port_on_loopback': ['TA0011'],
    'rmm_single_tool': ['TA0011'],
    'secret_reader_starts_pod': ['TA0006', 'TA0002'],
    'system_binary_masquerade': ['TA0005'],
    'ad_asrep_roasting': ['TA0006'],
    'ad_dcsync': ['TA0006'],
    'ad_kerberoasting': ['TA0006'],
    'ad_kerberoasting_velocity': ['TA0006'],
    'ad_new_account_to_priv_group': ['TA0003', 'TA0004'],
    'ad_priv_group_addition': ['TA0003', 'TA0004'],
    'AGENT_SHELL_THEN_RECON': ['TA0002', 'TA0007'],
    'CLOUDTRAIL_ROOT_API_KEY': ['TA0004'],
    'CLOUD_CALLS_REFUSED_BURST': ['TA0007'],
    'CLOUD_REMOTE_COMMAND_BURST': ['TA0002'],
    'CLOUD_VAULTS_REFUSED_SWEEP': ['TA0006'],
    'K8S_PRIVESC_CHAIN': ['TA0004'],
    'LATERAL_SMB': ['TA0008'],
    'MFA_FATIGUE': ['TA0006'],
    'RAPID_HIGH_SEV_BURST': ['TA0002'],
    'RAPID_PROCESS_SPAWN_BURST': ['TA0002'],
    'SSH_BRUTE_FORCE_SUCCESS': ['TA0006'],
    'SUSPICIOUS_PROCESS_CHAIN': ['TA0002'],
    'THREAT_SCORE_CROSSED': ['TA0004', 'TA0006'],
    'UEBA_ANOMALY': ['TA0006'],
    'UNMANAGED_DEVICE_ACCESS': ['TA0001'],
    'VPN_IMPOSSIBLE_TRAVEL': ['TA0001', 'TA0006'],
    'SERVICE_SPAWNS_SHELL': ['TA0001', 'TA0002', 'TA0003'],
    'CREDENTIAL_ACCESS_THEN_LATERAL': ['TA0006', 'TA0008'],
    'CREDENTIAL_HOST_SWEEP_THEN_SUCCESS': ['TA0001', 'TA0006', 'TA0008'],
    'DEFENSE_EVASION_THEN_EXECUTION': ['TA0005', 'TA0002'],
    'DISTRIBUTED_BRUTE_FORCE_SUCCESS': ['TA0001', 'TA0006'],
    'INDIRECT_SERVICE_OR_TASK_EXECUTION': ['TA0002', 'TA0003'],
    'LATERAL_SERVER_TO_SERVER_HOP': ['TA0008'],
    'MFA_FATIGUE_THEN_SUCCESS': ['TA0001', 'TA0006'],
    'c2_beacon_periodic': ['TA0011'],
    'cloud_bulk_export': ['TA0009', 'TA0010'],
    'cloud_identity_reach': ['TA0006'],
    'cloud_refused_call_spread': ['TA0007'],
    'cloud_root_activity': ['TA0004'],
    'discovery_from_user_folder': ['TA0007', 'TA0002'],
    'dns_exfil_lowdrip': ['TA0011', 'TA0010'],
    'dormant_account_burst': ['TA0001', 'TA0004'],
    'edge_appliance_exploitation': ['TA0001', 'TA0003', 'TA0004'],
    'clickfix_runmru_cradle': ['TA0002'],
    'encoded_powershell': ['TA0002'],
    'external_fanout': ['TA0010', 'TA0011'],
    'internal_network_scan': ['TA0007'],
    'fail_then_create_user': ['TA0003'],
    'iam_privilege_escalation': ['TA0003', 'TA0004'],
    'impossible_travel': ['TA0001'],
    'kube_admission_webhook_tamper': ['TA0003', 'TA0005'],
    'kube_cronjob_persistence': ['TA0002', 'TA0003'],
    'kube_exec_into_host_workload': ['TA0002', 'TA0004'],
    'kube_networkpolicy_tamper': ['TA0005'],
    'kube_pod_burst': ['TA0002', 'TA0005', 'TA0040'],
    'kube_privileged_workload': ['TA0002', 'TA0004', 'TA0005'],
    'kube_rbac_drift': ['TA0004'],
    'kube_sa_token_mint': ['TA0006'],
    'kube_secret_enumeration': ['TA0006', 'TA0007'],
    'kube_untrusted_registry_deploy': ['TA0001', 'TA0002'],
    'lateral_movement_multihost': ['TA0008'],
    'log_clearing': ['TA0005'],
    'linux_reverse_shell': ['TA0002', 'TA0011'],
    'lotl_volt_typhoon': ['TA0002', 'TA0006', 'TA0007'],
    'mfa_prompts_refused': ['TA0006'],
    'new_service_persistence': ['TA0003'],
    'off_hours_priv_use': ['TA0004'],
    'os_credential_dumping': ['TA0006'],
    'office_spawns_shell': ['TA0002'],
    'password_spray': ['TA0006'],
    'pod_cloud_metadata_access': ['TA0006', 'TA0007'],
    'pod_mining_pool': ['TA0040'],
    'scheduled_task_persistence': ['TA0003'],
    'smb_admin_share_lateral': ['TA0008'],
    'security_tool_tamper': ['TA0005'],
    'webserver_exploited_to_shell': ['TA0001', 'TA0002', 'TA0003'],
    'svc_account_misuse': ['TA0001'],
    'temp_dir_execution': ['TA0002'],
    'offensive_tool_fetch': ['TA0011'],
    'package_install_hook_egress': ['TA0002'],
    'tunnel_tool_use': ['TA0011'],
    'unknown_accounts_one_source': ['TA0006', 'TA0043'],
    'webapp_injection_attempts': ['TA0001'],
    'web_app_map_read': ['TA0043'],
    'web_automated_recon': ['TA0043'],
    'web_agent_rotation_sweep': ['TA0043'],
    'web_server_error_burst': ['TA0001'],
    'web_error_then_worker_activity': ['TA0001', 'TA0002'],
    'registry_autostart_persistence': ['TA0003', 'TA0005'],
    'wmi_event_subscription': ['TA0003', 'TA0005'],
    'dll_load_from_user_writable_path': ['TA0003', 'TA0005'],
    'webshell_or_startup_file_write': ['TA0003'],
    'first_seen_binary_on_host': ['TA0002'],
    'internal_recon_burst': ['TA0007'],
    'ad_graph_collection': ['TA0007'],
    'waf_coraza_crowdsec_block_burst': ['TA0001', 'TA0043'],
    'containment_apparmor_denial': ['TA0004'],
}

COMPOSITE_DETECTIONS = frozenset({'THREAT_SCORE_CROSSED'})

CHAINS: dict[str, dict] = {
    "ad_domain_compromise": {
        "label": "Active Directory domain compromise",
        "stages": ["TA0006", "TA0004", "TA0003", "TA0008", "TA0040"],
        "min_stages": 2,
        "requires": ["ad_asrep_roasting", "ad_dcsync", "ad_graph_collection", "ad_kerberoasting",
                     "ad_new_account_to_priv_group", "ad_priv_group_addition"],
        "why": "Credential theft followed by privilege or persistence changes in the directory. "
               "Containment scope is the domain, not the host: every ticket and every account the "
               "directory issued is suspect until the authentication material is rotated.",
        "playbook": [
            "Establish the FIRST authentication of this account from this source — the alert is "
            "rarely the first event.",
            "Enumerate every privileged-group change and account creation since that time, not "
            "only the one that alerted.",
            "Identify which hosts accepted this credential afterwards; each is in scope.",
            "Determine whether the authentication material itself (krbtgt, service accounts, "
            "local admin) must be rotated — if a forged ticket is possible, rotation is the only "
            "containment that holds.",
        ],
    },
    "ransomware": {
        "label": "Ransomware / destructive intrusion",
        "stages": ["TA0001", "TA0002", "TA0005", "TA0007", "TA0008", "TA0040"],
        "min_stages": 2,
        "why": "Execution with defence tampering or discovery preceding lateral spread. The window "
               "between staging and encryption is short and is the only window that matters.",
        "playbook": [
            "Confirm whether backup and recovery infrastructure has been touched — it decides "
            "whether recovery is an option before anything else does.",
            "Map which hosts the account or source has reached; spread is the containment scope.",
            "Look for security-tool tampering and log clearing as the immediate precursor.",
            "Preserve volatile evidence before isolating, if isolation is not already urgent.",
        ],
    },
    "data_exfiltration": {
        "label": "Data collection and exfiltration",
        "stages": ["TA0006", "TA0009", "TA0011", "TA0010"],
        "min_stages": 2,
        "why": "Access followed by bulk collection or outbound transfer. Scope is defined by what "
               "was readable to the identity, not by what the alert names.",
        "playbook": [
            "Quantify what left: volume, destination, and over what period.",
            "Establish what the identity could read, which bounds the notification scope.",
            "Distinguish an approved bulk job from an intrusion before escalating externally.",
            "Check whether the destination is known infrastructure or first-seen.",
        ],
    },
    "web_to_host": {
        "label": "Web application compromise to host foothold",
        "stages": ["TA0001", "TA0002", "TA0003", "TA0008"],
        "min_stages": 2,
        "requires": [
            "SERVICE_SPAWNS_SHELL",
            "SIGMA_REALTIME_DATABASE_SPAWNS_SHELL_WINDOWS",
            "SIGMA_REALTIME_DATABASE_SPAWNS_SHELL_LINUX",
            "webserver_exploited_to_shell",
            "web_error_then_worker_activity",
            "webapp_injection_attempts",
            "web_server_error_burst",
            "webshell_or_startup_file_write",
        ],
        "why": "An exposed application reached execution on the host behind it. The perimeter alert "
               "alone is noise; with host execution it is an intrusion.",
        "playbook": [
            "Tie the server-side execution back to the specific request that caused it.",
            "Check for a web shell or scheduled task left behind.",
            "Establish what the application's service account can reach.",
        ],
    },
    "cloud_account_takeover": {
        "label": "Cloud identity takeover",
        "stages": ["TA0001", "TA0006", "TA0004", "TA0003", "TA0010"],
        "min_stages": 2,
        "requires": ["CLOUDTRAIL_ROOT_API_KEY", "MFA_FATIGUE",
                     "cloud_bulk_export", "cloud_root_activity", "idp_mfa_factor_tamper",
                     "idp_oauth_high_privilege_grant", "idp_privilege_or_federation_change",
                     "o365_mail_exfil_setup"],
        "why": "Control-plane actions after suspicious authentication. Cloud persistence outlives "
               "any single credential, so revoking the session is not containment.",
        "playbook": [
            "Enumerate IAM changes, new keys and new trust relationships since first access.",
            "Revoke sessions AND rotate keys — a revoked session with a surviving access key is "
            "not contained.",
            "Check for cross-account roles or federation changes.",
        ],
    },
    "cloud_credential_abuse": {
        "label": "Cloud credential abused through the control plane",
        "stages": ["TA0007", "TA0004", "TA0002", "TA0010"],
        "min_stages": 2,
        "requires": ["CLOUD_CALLS_REFUSED_BURST", "CLOUD_REMOTE_COMMAND_BURST"],
        "min_required": 2,
        "why": "A credential tried against what it may do, then used: more rights, commands on machines "
               "through the provider's agent, data out. No logon on the machine shows it.",
        "playbook": [
            "List every call of each principal and address involved, accepted ones first.",
            "Disable the key or revoke the role's sessions; find where the credential was taken from.",
            "On each machine a command was sent to, read what ran: CloudTrail usually hides the command text.",
        ],
    },
    "kubernetes_cluster_compromise": {
        "label": "Kubernetes cluster compromise",
        "stages": ["TA0001", "TA0004", "TA0003", "TA0002", "TA0005", "TA0006", "TA0007", "TA0009"],
        "min_stages": 2,
        "requires": [
            "K8S_PRIVESC_CHAIN",
            "kube_rbac_drift",
            "kube_secret_enumeration",
            "pod_cloud_metadata_access",
            "kube_networkpolicy_tamper",
        ],
        "why": "A principal granted itself or another a role on the cluster API, weakened cluster isolation or webhooks, "
               "enumerated secrets or cloud metadata, or used the role across workloads. Containment scope is the cluster — "
               "its bindings, policies, service-account tokens and the workloads they reach — and a node a privileged pod "
               "reached is in scope with the cloud credentials that node holds.",
        "playbook": [
            "Establish the service-account token or kubeconfig this principal used and the first "
            "call it made with it — the alert is rarely the first call.",
            "Enumerate every RoleBinding, ClusterRoleBinding, NetworkPolicy, ServiceAccount and token created or "
            "changed since then, not only the one that alerted.",
            "List the pods it exec'd into or started, privileged or hostPath ones first: each is a "
            "path to the node.",
            "Remove the bindings, restore deleted NetworkPolicies, AND rotate the tokens — a deleted pod with a surviving "
            "binding or weakened network policy is not contained.",
        ],
    },
    "kubernetes_workload_breakout": {
        "label": "Kubernetes workload compromise & node breakout",
        "stages": ["TA0002", "TA0003", "TA0004", "TA0005", "TA0040"],
        "min_stages": 2,
        "requires": [
            "kube_privileged_workload",
            "kube_exec_into_host_workload",
            "kube_pod_burst",
            "kube_cronjob_persistence",
            "pod_mining_pool",
            "node_login_after_container_alert",
            "SIGMA_REALTIME_CONTAINER_NSENTER_ESCAPE",
            "SIGMA_REALTIME_CONTAINER_CRYPTO_MINER",
            "SIGMA_REALTIME_CONTAINER_BIN_DROP",
        ],
        "why": "A container workload requested host privileges, dropped tools or CronJob persistence, broke out to the "
               "underlying node, or launched unauthorised compute (cryptominer burst). Containment spans both the workload "
               "pods and the host node they scheduled onto.",
        "playbook": [
            "Inspect the pod or controller spec for privileged, hostPID, hostIPC, hostNetwork, or hostPath '/' mounts.",
            "Identify node-level processes, nsenter calls, binary drops under writable or bin paths, or post-container "
            "auth.log sessions on the scheduled node.",
            "Capture pod logs and CoreDNS queries, isolate/delete the malicious workload and CronJobs, and rotate node/IAM credentials.",
        ],
    },
    "kubernetes_supply_chain_compromise": {
        "label": "Kubernetes supply-chain or CI/CD pipeline compromise",
        "stages": ["TA0001", "TA0002", "TA0003", "TA0005", "TA0006"],
        "min_stages": 2,
        "requires": [
            "kube_untrusted_registry_deploy",
            "kube_cronjob_persistence",
            "kube_sa_token_mint",
            "kube_admission_webhook_tamper",
        ],
        "why": "Workloads from an untrusted or unpinned registry image, unauthorized CronJobs, minted ServiceAccount tokens, "
               "or altered cluster admission webhooks indicate compromise of the build, registry, or deployment pipeline. "
               "Every workload sharing that CI runner, registry, or webhook scope is affected.",
        "playbook": [
            "Audit every ServiceAccount token minted via TokenRequest (`create:serviceaccounts/token`) and rotate affected "
            "CI/CD and deploy credentials immediately.",
            "Inspect and remove unauthorized MutatingWebhookConfiguration or ValidatingWebhookConfiguration objects that "
            "could bypass policy enforcement or exfiltrate admission specs.",
            "Pin all container workloads to verified `@sha256:` digests from trusted signed registries instead of `:latest` "
            "or unauthenticated internal registries.",
            "Enumerate and remove unauthorized CronJobs or scheduled tasks created by the CI/deploy identity.",
        ],
    },
    "insider_privilege_abuse": {
        "label": "Insider / service-account privilege abuse",
        "stages": ["TA0006", "TA0004", "TA0009", "TA0010"],
        "min_stages": 2,
        "requires": ["UEBA_ANOMALY", "dormant_account_burst",
                     "off_hours_priv_use", "svc_account_misuse"],
        "why": "Legitimate credentials used outside their normal pattern. Identity-based detection "
               "cannot settle this — the anomaly is velocity, breadth and sequence, not the "
               "authorisation.",
        "playbook": [
            "Compare against this identity's own baseline, not against a global one.",
            "Establish whether a change ticket or maintenance window explains it.",
            "Separate a compromised account from a misused one — they need opposite responses.",
        ],
    },
    "supply_chain": {
        "label": "Supply-chain / trojanized-software activation",
        "stages": ["TA0002", "TA0011", "TA0007", "TA0008", "TA0010"],
        "min_stages": 2,
        "requires": ["anomalous_parent_child", "package_install_hook_egress"],
        "why": "A trusted, installed process began executing new code and beaconing out. The "
               "compromise is in the software itself, so the blast radius is NOT this host — it is "
               "every host running the same product and version. Signature and reputation are clean "
               "by construction; the behaviour is the only tell, and the response is scoped to the "
               "software, not the machine.",
        "playbook": [
            "Identify the software the executing process belongs to — its product and vendor, not "
            "just the process name.",
            "Enumerate every OTHER host running that same product/version — that is the blast "
            "radius. The asset inventory (soc.assets / the case topology's per-host products) "
            "already carries it. Check each for the same beacon and the same first-ever child.",
            "Question the software's integrity: a signed binary is not a trusted binary here — "
            "compare the hash/version against the vendor's known-good and any advisory.",
            "Establish what the process could reach — its service account and network egress; "
            "supply-chain implants dwell before acting, so the entry is older than the alert.",
        ],
    },
}


def _detection(alert: dict) -> str:
    """The detection behind an alert as `DETECTION_TACTICS` names it, "" when none is known.
    `alert_type` carries the CEP/UEBA/vendor rule NAME and `rule_id` the hunt/sigma id, so both are
    consulted."""
    if not isinstance(alert, dict):
        return ""
    for key in ("alert_type", "rule_id", "rule_name"):
        v = str(alert.get(key) or "").strip()
        if v and v in DETECTION_TACTICS:
            return v
    return ""


def tactics_of(alert: dict) -> list:
    """Tactics the detection behind an alert evidences — none for a composite, whose registry
    tactics are a coverage label rather than a stage (see `COMPOSITE_DETECTIONS`)."""
    det = _detection(alert)
    if not det or det in COMPOSITE_DETECTIONS:
        return []
    return list(DETECTION_TACTICS[det])


def stages_of(alert: dict) -> list:
    """The ATT&CK stages a detection record is at, as TA codes in `TACTIC_ORDER`: the tactics its detection
    evidences (`tactics_of`), else the ones the record itself names (`playbooks.alert_tactics`). [] when it
    declares none: its stage is unknown then, which is never "the same stage" as another record's."""
    codes = set(tactics_of(alert)) or {tactic_code(t) for t in alert_tactics(alert)}
    return [c for c in TACTIC_ORDER if c in codes]


def _distinct_stages(evidence: dict) -> int:
    """How many of these stages can each be credited to a DIFFERENT detection: a maximum matching of
    stage to detection over `{tactic: {detection, …}}`. Counting stages alone lets one multi-tactic
    detection supply all of them; counting detections alone lets three detections that all saw the
    same stage vouch for two stages only one of them declared."""
    holder: dict = {}

    def credit(stage, tried: set) -> bool:
        for det in evidence.get(stage) or ():
            if det in tried:
                continue
            tried.add(det)
            if det not in holder or credit(holder[det], tried):
                holder[det] = stage
                return True
        return False

    return sum(1 for stage in evidence if credit(stage, set()))


TACTIC_ORDER = ["TA0043", "TA0042", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005",
                "TA0006", "TA0007", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040"]

KILL_CHAIN = {
    "Reconnaissance": ("TA0043",), "Weaponization": ("TA0042",), "Delivery": ("TA0001",),
    "Exploitation": ("TA0002", "TA0004"), "Installation": ("TA0003", "TA0005"), "Command & Control": ("TA0011",),
    "Actions on Objectives": ("TA0006", "TA0007", "TA0008", "TA0009", "TA0010", "TA0040"),
}

USUAL_NEXT = {
    "TA0043": ("TA0001",),
    "TA0001": ("TA0002", "TA0003", "TA0006"),
    "TA0002": ("TA0003", "TA0004", "TA0006", "TA0007", "TA0008", "TA0011"),
    "TA0003": ("TA0004", "TA0006", "TA0011"),
    "TA0004": ("TA0005", "TA0006", "TA0007"),
    "TA0005": ("TA0006", "TA0040"),
    "TA0006": ("TA0004", "TA0008", "TA0009"),
    "TA0007": ("TA0006", "TA0008", "TA0009"),
    "TA0008": ("TA0002", "TA0003", "TA0006", "TA0009", "TA0040"),
    "TA0009": ("TA0011", "TA0010"),
    "TA0011": ("TA0006", "TA0007", "TA0008", "TA0010"),
    "TA0010": ("TA0040",),
}


def phase_of(tactic) -> str:
    """The kill-chain phase of a tactic named by code or by name (`tactic_code`), "" for what is not one."""
    return next((phase for phase, codes in KILL_CHAIN.items() if tactic_code(tactic) in codes), "")


def usual_next(stages) -> tuple:
    """What usually follows the furthest of these stages (`attack_tactics.furthest`), () when none is known."""
    return USUAL_NEXT.get(attack_tactics.furthest(stages), ())


def stage_coverage(alert: dict) -> dict:
    """Which ATT&CK tactics this INCIDENT has reached, and what evidences each one.

    The campaign is the case that needs this. Correlation folds N detections into one umbrella, the
    bridge unions their TECHNIQUES onto it and none of their tactics — so a tactic-keyed view of the
    umbrella alone is empty exactly on the cases with the most to show. Case #89 rendered a
    seven-row Cyber Kill Chain with every row `—` while the Attack Chain matrix two sections above
    showed ticks under Credential Access and Privilege Escalation.

    Tactics come from each detection's OWN declaration (`DETECTION_TACTICS`), never from its
    techniques, and a composite score reaches none (`tactics_of`). The registry declares tactics and
    techniques as two independent lists per detection, so pairing them is a cross product: T1059
    would resolve to six tactics including Initial Access and Credential Access. A confidently wrong
    stage on a kill chain is worse than a blank one — it is read as "the attacker got there".

    Returns `{tactic: [{cid, label, detection, time}, …]}` in attack order, evidence oldest first.
    `label` names the detection for a report row — the entity it happened to, not the case id, since
    a member's case is closed once the campaign absorbed its work."""
    try:
        if not isinstance(alert, dict):
            return {}
        records = [alert] + [m for m in (alert.get("campaign_member_alerts") or [])
                             if isinstance(m, dict)]
        shared = str(alert.get("entity_value") or "")
        hits: dict[str, list] = {}
        for a in records:
            det = str(a.get("alert_type") or a.get("rule_id") or "—")
            for t in tactics_of(a):
                row = {"cid": a.get("cid"), "label": member_label(a, shared), "detection": det,
                       "time": a.get("time") or a.get("timestamp")}
                seen = hits.setdefault(t, [])
                if not any(r["cid"] == row["cid"] and r["detection"] == row["detection"]
                           for r in seen):
                    seen.append(row)
        for rows in hits.values():
            rows.sort(key=lambda r: str(r.get("time") or ""))
        return {t: hits[t] for t in TACTIC_ORDER if t in hits}
    except Exception as e:                                        # noqa: BLE001
        log.info("[chains] stage_coverage failed (%r)", e)
        return {}


def match(alerts: list) -> dict:
    """The best-fitting chain across these alerts, what it covers and what it does not. Two chains
    fitting equally well name none (`tied`): the evidence does not say which intrusion it is."""
    try:
        seen: dict[str, list] = {}
        by: dict[str, set] = {}
        for a in (alerts or []):
            if not isinstance(a, dict):
                continue
            cid = a.get("cid")
            for t in tactics_of(a):
                seen.setdefault(t, [])
                by.setdefault(t, set()).add(_detection(a))
                if cid is not None and cid not in seen[t]:
                    seen[t].append(cid)
        if not seen:
            return {"matched": False, "reason": "no alert maps to a known detection that declares a "
                                                "stage", "covered": {}}

        present = set()
        for a in (alerts or []):
            for key in ("alert_type", "rule_id", "rule_name"):
                v = str((a or {}).get(key) or "").strip()
                if v:
                    present.add(v)

        fits = []
        for name, spec in CHAINS.items():
            req = spec.get("requires")
            if req and len(set(req) & present) < spec.get("min_required", 1):
                continue
            covered = [t for t in spec["stages"] if t in seen]
            if _distinct_stages({t: by[t] for t in covered}) < spec["min_stages"]:
                continue
            fits.append(((len(covered), -len(spec["stages"])), name, covered))
        if not fits:
            return {"matched": False, "reason": "no chain reaches its minimum stage count, each "
                                                "stage from a different detection",
                    "covered": {t: seen[t] for t in seen}}
        top = max(f[0] for f in fits)
        best = [f for f in fits if f[0] == top]
        if len(best) > 1:
            tied = [n for _, n, _ in best]
            return {"matched": False, "tied": tied,
                    "reason": "the evidence fits " + " and ".join(CHAINS[n]["label"] for n in tied)
                              + " equally",
                    "covered": {t: seen[t] for t in seen}}
        _, name, covered = best[0]
        spec = CHAINS[name]
        idx = {t: i for i, t in enumerate(spec["stages"])}
        first, last = min(idx[t] for t in covered), max(idx[t] for t in covered)
        missing = [t for t in spec["stages"] if t not in seen]
        return {"matched": True, "chain": name, "label": spec["label"], "why": spec["why"],
                "playbook": list(spec["playbook"]),
                "covered": {t: seen[t] for t in covered},
                "missing": missing,
                "missing_before": [t for t in missing if idx[t] < first],
                "missing_within": [t for t in missing if first < idx[t] < last],
                "missing_after": [t for t in missing if idx[t] > last],
                "stages": list(spec["stages"]),
                "unexplained": [t for t in seen if t not in spec["stages"]]}
    except Exception as e:                                        # noqa: BLE001
        log.info("[chains] match failed (%r)", e)
        return {"matched": False, "reason": "matching failed", "covered": {}}


def matrix_md(alerts: list, m: dict | None = None, shared: str = "") -> str:
    """Member detections down, chain stages across — the shape of the incident on one screen.

    Rows are named by entity, not by case id: the member cases are closed and their work has moved
    onto the campaign, so a case number here is a pointer the reader cannot follow. `shared` is the
    value the campaign correlated on, skipped when labelling because every member carries it."""
    m = m or match(alerts)
    if not m.get("matched"):
        head = "No attack chain is named" if m.get("tied") else "No known attack chain matched"
        return f"_{head} — {m.get('reason', 'n/a')}._"
    stages = m["stages"]
    head = "| Entity | Detection | " + " | ".join(TACTIC_NAMES.get(t, t) for t in stages) + " |"
    sep = "|---|---|" + "---|" * len(stages)
    rows = [head, sep]
    for a in (alerts or []):
        if not isinstance(a, dict):
            continue
        ts = tactics_of(a)
        det = a.get("alert_type") or a.get("rule_id") or "—"
        cells = " | ".join("●" if t in ts else "" for t in stages)
        rows.append(f"| {member_label(a, shared)} | `{det}` | {cells} |")
    out = ["\n".join(rows), f"**Chain:** {m['label']} — {m['why']}"]
    gap = (m.get("missing_before") or []) + (m.get("missing_within") or [])
    if gap:
        out.append("**Already happened and was NOT detected — hunt for it:** "
                   + " · ".join(f"**{TACTIC_NAMES.get(t, t)}**" for t in gap)
                   + ". The chain could not have reached the stages above without these, so this is "
                     "a visibility gap, not an absence of activity. Establishing them gives the "
                     "entry path and the dwell time.")
    if m.get("missing_after"):
        out.append("**Has not been seen yet — get ahead of it:** "
                   + " · ".join(f"**{TACTIC_NAMES.get(t, t)}**" for t in m["missing_after"])
                   + ". These may still be in the attacker's future; containment is judged on "
                     "whether it prevents them.")
    if m.get("unexplained"):
        out.append("_Also present and outside this chain: "
                   + " · ".join(TACTIC_NAMES.get(t, t) for t in m["unexplained"]) + "._")
    return "\n\n".join(out)


def for_kira(alerts: list) -> dict:
    m = match(alerts)
    if not m.get("matched"):
        out = {"matched": False, "reason": m.get("reason")}
        if m.get("tied"):
            out["tied"] = [CHAINS[n]["label"] for n in m["tied"]]
        return out
    return {"matched": True, "chain": m["chain"], "label": m["label"], "why": m["why"],
            "stages_seen": [TACTIC_NAMES.get(t, t) for t in m["covered"]],
            "stages_not_seen": [TACTIC_NAMES.get(t, t) for t in m["missing"]],
            "stage_playbooks": {TACTIC_NAMES.get(t, t): stage_playbooks(t) for t in m["missing"]},
            "investigate": m["playbook"]}


_RX = re.I
OBSERVED_TECHNIQUES = (
    ("T1059.001", "PowerShell", re.compile(
        r"\b(?:powershell|pwsh)(?:\.exe)?\b.{0,200}?\s-e(?:nc(?:odedcommand)?|c)?\s+"
        r"[A-Za-z0-9+/=]{8,48}", _RX)),
    ("T1490", "Inhibit System Recovery", re.compile(
        r"\bvssadmin(?:\.exe)?\s+delete\s+shadows|\bwmic(?:\.exe)?\s+shadowcopy\s+delete"
        r"|\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)"
        r"|\bbcdedit(?:\.exe)?\s+/set\s+\S+\s+recoveryenabled\s+no"
        r"|\bwin32_shadowcopy\b.{0,200}?\bremove-ciminstance", _RX)),
    ("T1562.001", "Disable or Modify Tools", re.compile(
        r"\bset-mppreference\b.{0,200}?\s-disable\w+\s+(?:\$true|1)\b"
        r"|\badd-mppreference\b.{0,200}?\s-exclusion\w+"
        r"|\b(?:sc|net1?)(?:\.exe)?\s+(?:stop|config)\s+\"?"
        r"(?:windefend|sense|wdnissvc|msmpsvc|sysmon\w*|csfalconservice)\b", _RX)),
    ("T1489", "Service Stop", re.compile(
        r"\b(?:net1?|sc)(?:\.exe)?\s+stop\s+\S|\bstop-service\b", _RX)),
    ("T1053.005", "Scheduled Task", re.compile(
        r"\bschtasks(?:\.exe)?\s+/create\b|\bregister-scheduledtask\b", _RX)),
    ("T1105", "Ingress Tool Transfer", re.compile(
        r"\bcertutil\b.{0,200}?\s-urlcache\b|\.download(?:string|file)\s*\(|\binvoke-webrequest\b"
        r"|\bstart-bitstransfer\b|\bbitsadmin(?:\.exe)?\s+/transfer\b"
        r"|\bcurl(?:\.exe)?\b.{0,200}?\s-o\s+(?!/dev/null\b)\S|\bwget\s+https?://", _RX)),
    ("T1190", "Exploit Public-Facing Application", re.compile(
        r"\bunion\s+(?:all\s+)?select\b|'\s*or\s+'?1'?\s*=\s*'?1|\bsqlmap\b", _RX)),
    ("T1003.001", "LSASS Memory", re.compile(
        r"\bprocdump(?:64)?(?:\.exe)?\b.{0,200}?\blsass|\bcomsvcs(?:\.dll)?\b.{0,200}?\bminidump"
        r"|\bsekurlsa::", _RX)),
    ("T1505.003", "Web Shell", re.compile(
        r"(?:wwwroot|inetpub|htdocs|_layouts/\d+|webroot)[\\/]\S{1,120}\.(?:aspx|ashx|jsp|jspx|php\d?)\b"
        r"|/_layouts/15/(?:ToolPane|spinstall0)\.aspx\b", _RX)),
    ("T1218.011", "Rundll32", re.compile(
        r"\brundll32(?:\.exe)?\b.{0,160}?(?:\.dll\s*,\s*\w+|javascript:|comsvcs)", _RX)),
    ("T1560.001", "Archive via Utility", re.compile(
        r"\b(?:7za?|rar|winrar)(?:\.exe)?\b.{0,160}?\s-p\S+", _RX)),
    ("T1003.006", "DCSync", re.compile(
        r"\b1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2\b"
        r"|\bntdsutil(?:\.exe)?\b.{0,120}?\bifm\b", _RX)),
    ("T1219", "Remote Access Software", re.compile(
        r"(?:\\(?:downloads|temp|appdata|programdata)\\[^\n]{0,80}?"
        r"(?:anydesk|teamviewer(?:_service)?|screenconnect(?:\.clientservice|\.clientsetup|\.windowsclient)?|"
        r"ateraagent|splashtop|rustdesk)"
        r"|\b(?:anydesk|screenconnect)(?:\.exe)?\b.{0,80}?(?:--install\b|clientsetup)"
        r"|\bateraagent\.msi\b)", _RX)),
    ("T1543.003", "Windows Service", re.compile(
        r"\bsc(?:\.exe)?\s+create\s+\S{1,64}.{0,160}?\bbinpath="
        r"|\bnew-service\b.{0,160}?\s-binarypathname\b", _RX)),
    ("T1114.003", "Email Forwarding Rule", re.compile(
        r"\b(?:new|set)-inboxrule\b.{0,160}?(?:forwardto|forwardingsmtpaddress|redirectto)\b"
        r"|\"Forward(?:ingSmtpAddress|To)\"\s*:\s*\"\S+@", _RX)),
    ("T1098.003", "Additional Cloud Credentials", re.compile(
        r"\badd\s+service\s+principal\s+credentials\b|\badd-azadappcredential\b"
        r"|\bgws-admin-grant_admin_privilege\b", _RX)),
    ("T1621", "Multi-Factor Authentication Request Generation", re.compile(
        r"\bmfa-push-denied\b|\bokta_verify\.deny_push\b", _RX)),
)
OBSERVED_LINE_MAX = 200
_TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")

WINDOWS_ONLY_TECHNIQUES = frozenset({
    "T1059.001", "T1490", "T1543.003", "T1003.001", "T1003.002", "T1003.003", "T1003.006",
    "T1218.005", "T1218.010", "T1218.011", "T1574.001", "T1574.002",
    "T1558", "T1558.003", "T1558.004", "T1553", "T1553.002",
    "T1053.005", "T1547.001", "T1547.004", "T1547.005",
    "T1546.003", "T1546.010", "T1546.012", "T1047", "T1112",
    "T1021.002", "T1550.003", "T1136.002", "T1204.004",
})

CONTAINER_K8S_TECHNIQUES = frozenset({
    "T1610", "T1611", "T1613", "T1609", "T1552.007", "T1078.004",
})
_PURE_K8S_TECHNIQUES = CONTAINER_K8S_TECHNIQUES - frozenset({"T1078.004"})
_NON_WINDOWS_PLATFORMS = frozenset({"k8s", "kubernetes", "container", "linux"})

_K8S_SOURCES = frozenset({"k8s_audit", "k8s_pod", "kubernetes", "kube_audit", "tetragon"})
_WINDOWS_SOURCES = frozenset({
    "os_windows", "windows", "sysmon", "microsoft", "defender", "sentinel",
    "iis", "sharepoint_uls", "winlogbeat", "wineventlog", "eventchannel",
})
_LINUX_SOURCES = frozenset({"os_linux", "linux", "auditd", "syslog_linux", "journald"})
_CLOUD_SOURCES = frozenset({"cloudtrail", "aws", "azure", "o365", "gworkspace", "idp", "okta", "entra", "vsphere"})
_NETWORK_SOURCES = frozenset({
    "suricata", "oisf", "paloalto", "fortinet", "checkpoint", "junos", "cisco",
    "squid", "f5", "cloudflare", "coraza", "crowdsec", "edge_vpn", "vpn",
    "cef",
})

_K8S_RULE_PREFIXES = ("kube_", "pod_", "k8s_", "sigma_realtime_container_")
_K8S_RULE_VERBS = (
    "create:pods", "create:clusterrole", "patch:role", "create:serviceaccounts/token",
    "get:secrets", "replace:deployments", "patch:configmaps", "create:deployments", "create:daemonsets",
)
_WINDOWS_RULES = frozenset({
    "encoded_powershell", "clickfix_runmru_cradle", "ransomware_anti_recovery",
    "registry_autostart_persistence", "wmi_event_subscription", "dll_load_from_user_writable_path",
    "smb_admin_share_lateral", "lateral_smb", "os_credential_dumping", "office_spawns_shell",
    "scheduled_task_persistence", "new_service_persistence", "webshell_or_startup_file_write",
    "lotl_volt_typhoon", "sigma_realtime_anti_recovery",
    "sigma_realtime_database_spawns_shell_windows", "sigma_realtime_office_spawns_shell",
})
_LINUX_RULES = frozenset({
    "ssh_brute_force_success", "auth-fail-ssh", "auth-success-ssh",
    "containment_apparmor_denial", "node_login_after_container_alert",
})
_CLOUD_RULES = frozenset({
    "iam_privilege_escalation", "svc_account_misuse", "mfa_fatigue", "mfa_fatigue_then_success",
    "impossible_travel", "vpn_impossible_travel", "unmanaged_device_access",
})
_NETWORK_RULES = frozenset({
    "ti_ioc_match", "c2_beacon_periodic", "dns_exfil_lowdrip", "internal_network_scan",
    "external_fanout", "tunnel_tool_use", "edge_appliance_exploitation", "web_automated_recon",
})

_PRIORITY_TEXT_KEYS = (
    "cmd_line", "command", "parent_cmd_line", "rule_description",
    "process_path", "file_path", "url_path", "url_query", "reg_key", "reg_value", "wmi_target",
)


def _is_windows_only_technique(tech: str) -> bool:
    t = str(tech or "").strip().upper()
    return t in WINDOWS_ONLY_TECHNIQUES or t.split(".", 1)[0] in WINDOWS_ONLY_TECHNIQUES


def is_technique_compatible(tech: str, platform: str) -> bool:
    """True when `tech` is valid for `platform` (blocks Windows-only techniques on pure K8s/Linux)."""
    p = str(platform or "").strip().lower()
    if p in _NON_WINDOWS_PLATFORMS:
        return not _is_windows_only_technique(tech)
    return True


def _parse_json_dict(text: str) -> dict | None:
    if not isinstance(text, str) or not text.lstrip().startswith("{"):
        return None
    try:
        got = json.loads(text)
    except (ValueError, TypeError):
        return None
    return got if isinstance(got, dict) else None


def _extract_source_tokens(rec: dict) -> set[str]:
    tokens: set[str] = set()
    for k in ("source_type", "log_source", "vendor", "X-Aletheia-Vendor", "device_vendor", "device_product"):
        v = str(rec.get(k) or "").strip().lower()
        if v and v != "unknown":
            tokens.add(v)
    al = rec.get("aletheia") if isinstance(rec.get("aletheia"), dict) else {}
    for k in ("vendor", "product", "source_type"):
        v = str(al.get(k) or "").strip().lower()
        if v and v != "unknown":
            tokens.add(v)
    return tokens


def _falco_platform(rec: dict) -> str:
    raw_doc = _parse_json_dict(rec.get("raw")) if isinstance(rec.get("raw"), str) else rec.get("raw")
    candidates = [rec, raw_doc if isinstance(raw_doc, dict) else {}]
    for doc in candidates:
        out_f = doc.get("output_fields") if isinstance(doc.get("output_fields"), dict) else {}
        if str(out_f.get("container.id") or "").strip().lower() == "host":
            if not (out_f.get("k8s.pod.name") or rec.get("workload")):
                return "linux"
    return "k8s"


def _wazuh_platform(rec: dict) -> str:
    rid = str(rec.get("rule_id") or "").strip().lower()
    if rid.startswith("win_eid_"):
        return "windows"
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    if isinstance(data.get("win"), dict) or rec.get("Computer") or rec.get("ComputerName"):
        return "windows"
    if isinstance(data.get("audit"), dict):
        return "linux"
    proc = str(rec.get("process_name") or "").strip().lower()
    if proc.endswith((".exe", ".ps1", ".bat", ".dll")):
        return "windows"
    return ""


def _platform_from_sources(tokens: set[str], rec: dict) -> str:
    if tokens & _K8S_SOURCES:
        return "k8s"
    if "falco" in tokens:
        return _falco_platform(rec)
    if tokens & _WINDOWS_SOURCES:
        return "windows"
    if tokens & _LINUX_SOURCES:
        return "linux"
    if "wazuh" in tokens:
        return _wazuh_platform(rec)
    if tokens & _CLOUD_SOURCES:
        return "cloud"
    if tokens & _NETWORK_SOURCES:
        return "network"
    return ""


def _platform_from_rule(rec: dict) -> str:
    names = [str(rec.get(k) or "").strip().lower() for k in ("rule_id", "hunt_name", "alert_type") if rec.get(k)]
    for name in names:
        if name.startswith(_K8S_RULE_PREFIXES) or name.startswith(_K8S_RULE_VERBS):
            return "k8s"
        if name.startswith(("win_eid_", "ad_")) or name in _WINDOWS_RULES:
            return "windows"
        if name.startswith("linux_") or name in _LINUX_RULES:
            return "linux"
        if name.startswith(("cloud_", "cloudtrail_", "idp_", "o365_", "vsphere_")) or name in _CLOUD_RULES:
            return "cloud"
        if name.startswith("ioc-match:") or name in _NETWORK_RULES:
            return "network"
    return ""


def _platform_from_entities_and_payload(rec: dict) -> str:
    if rec.get("workload") or rec.get("workloads") or rec.get("pod_name") or rec.get("pod_images") or rec.get("template_images"):
        return "k8s"
    if str(rec.get("entity_kind") or "").strip().lower() == "workload":
        return "k8s"
    raw_txt = str(rec.get("raw") or "")
    if "audit.k8s.io/v1" in raw_txt:
        return "k8s"
    techs = {t.upper() for t in alert_techniques(rec)}
    if techs & _PURE_K8S_TECHNIQUES:
        return "k8s"
    if rec.get("Computer") or rec.get("ComputerName") or rec.get("reg_key") or rec.get("wmi_target"):
        return "windows"
    proc = str(rec.get("process_name") or rec.get("process_path") or "").strip().lower()
    if proc.endswith((".exe", ".ps1", ".bat", ".dll")):
        return "windows"
    if any(_is_windows_only_technique(t) for t in techs):
        return "windows"
    return ""


def _single_record_platform(rec: dict) -> str:
    if not isinstance(rec, dict):
        return ""
    tokens = _extract_source_tokens(rec)
    return _platform_from_sources(tokens, rec) or _platform_from_rule(rec) or _platform_from_entities_and_payload(rec)


def infer_alert_platform(alert: dict) -> str:
    """Infer platform (`'k8s'`, `'linux'`, `'windows'`, `'cloud'`, `'network'`, or `''`) from alert metadata."""
    if not isinstance(alert, dict):
        return ""
    records = [alert] + [m for m in (alert.get("campaign_member_alerts") or ()) if isinstance(m, dict)]
    platforms = {_single_record_platform(r) for r in records} - {""}
    if not platforms:
        return ""
    if "windows" in platforms:
        return "windows" if platforms == {"windows"} else ""
    if "k8s" in platforms and platforms <= {"k8s", "linux", "network"}:
        return "k8s"
    if "linux" in platforms and platforms <= {"linux", "network"}:
        return "linux"
    return next(iter(platforms)) if len(platforms) == 1 else ""


def _has_windows_alert(alert: dict) -> bool:
    records = ([alert] + [m for m in (alert.get("campaign_member_alerts") or ()) if isinstance(m, dict)]
               if isinstance(alert, dict) else [])
    return any(_single_record_platform(r) == "windows" for r in records)


def _row_allowed(row: dict, platform: str) -> bool:
    return not (platform in _NON_WINDOWS_PLATFORMS and _single_record_platform(row) == "windows")


def _texts_from_item(v: object, platform: str) -> list[str]:
    if isinstance(v, dict):
        if not _row_allowed(v, platform):
            return []
        priority = [str(v[k]) for k in _PRIORITY_TEXT_KEYS if isinstance(v.get(k), str) and v[k].strip()]
        return list(dict.fromkeys(priority + recorded.observed_values(v)))
    s = str(v if v is not None else "")
    if not s.strip():
        return []
    parsed = _parse_json_dict(s)
    if parsed is not None:
        if not _row_allowed(parsed, platform):
            return []
        return list(dict.fromkeys([s] + recorded.observed_values(parsed)))
    return [s]


def _scan_text_for_techniques(s: str, platform: str, found: dict) -> None:
    if not s.strip():
        return
    here: set = set()
    for tech, label, rx in OBSERVED_TECHNIQUES:
        if not is_technique_compatible(tech, platform):
            continue
        m = rx.search(s)
        if not m or (tech == "T1489" and "T1562.001" in here):
            continue
        here.add(tech)
        if tech not in found:
            found[tech] = {"technique": tech, "what": label,
                           "line": s if len(s) <= OBSERVED_LINE_MAX else m.group(0)}


def observed_techniques(values, *, platform_hint: str = "") -> list:
    """`[{technique, what, line}]`, one per technique a recorded value shows — `line` is the value
    itself when short, else the span that matched.

    When `platform_hint` is purely `'k8s'` or `'linux'`, `WINDOWS_ONLY_TECHNIQUES` are excluded, and so
    is a row of a Windows source. Whose a row is, is settled before it reaches here (`case_rows`).
    """
    platform = str(platform_hint or "").strip().lower()
    found: dict = {}
    for v in values or ():
        for text in _texts_from_item(v, platform):
            _scan_text_for_techniques(text, platform, found)
    return list(found.values())


def ground_techniques(claimed, alert: dict, values, *, platform_hint: str = "") -> dict:
    """Split the techniques a report claims by whether this case evidences them.

    The basis is what the detections on the case declare (the alert and each campaign member) plus
    what `observed_techniques` reads off the recorded values. A claim is `grounded` when it is a
    basis id or the PARENT of one — a coarser claim the evidence entails. A finer claim, or a
    sibling, is not entailed by a coarser declaration and goes to `unverified`, as does an entry
    naming no technique id at all. Nothing is dropped: an unverified claim is shown as one.
    """
    alerts = ([alert] + [m for m in (alert.get("campaign_member_alerts") or []) if isinstance(m, dict)]
              if isinstance(alert, dict) else [])
    has_win = _has_windows_alert(alert)
    raw_platform = str(platform_hint or infer_alert_platform(alert)).strip().lower()
    effective_platform = "" if has_win else raw_platform
    observed = observed_techniques(values, platform_hint=effective_platform)
    basis: list = []
    for a in alerts:
        for t in alert_techniques(a):
            basis += [i for i in _TECHNIQUE_ID.findall(str(t).upper())
                      if i not in basis and is_technique_compatible(i, effective_platform)]
    basis += [o["technique"] for o in observed if o["technique"] not in basis]
    items = list(claimed) if isinstance(claimed, (list, tuple)) else ([claimed] if claimed else [])
    grounded: list = []
    unverified: list = []
    for t in items:
        ids = _TECHNIQUE_ID.findall(str(t).upper())
        if not ids:
            text = str(t).strip()
            if text and text not in unverified:
                unverified.append(text)
            continue
        for i in ids:
            into = grounded if (
                is_technique_compatible(i, effective_platform)
                and any(b == i or b.startswith(i + ".") for b in basis)
            ) else unverified
            if i not in into:
                into.append(i)
    return {"grounded": grounded, "unverified": unverified, "observed": observed}


def tactic_code(t) -> str:
    """A tactic as its TA code — a name or Sigma tag is read back to its code, else kept as written."""
    raw = " ".join(str(t or "").split())
    if raw.upper() in TACTIC_NAMES:
        return raw.upper()
    norm = raw.lower()
    if norm.startswith("attack."):
        norm = norm[7:]
    norm = " ".join(norm.replace("_", " ").replace("-", " ").replace(" & ", " and ").split())
    for code, name in TACTIC_NAMES.items():
        if name.lower().replace(" & ", " and ") == norm:
            return code
    return raw


def _event_identity(e: dict) -> tuple:
    eid = str(e.get("event_id") or "").strip()
    if eid:
        return ("eid", eid)
    when = str(e.get("time") or e.get("event_time") or e.get("ts") or e.get("@timestamp") or "").strip()
    host = str(e.get("hostname") or "").strip().lower()
    cmd = str(e.get("cmd_line") or "").strip()
    rule = str(e.get("rule_id") or "").strip()
    if when and (host or cmd or rule):
        return ("fields", when, host, cmd, rule)
    return ("obj", id(e))


def chain_of_reason(alert: dict, report: dict | None = None) -> dict:
    """The stages of the attack this case's own records show, each with the log lines that cite it:

        {"stages": [{tactic, name, detections, events, observed, lines, cited}],
         "claimed": [{tactic, name}], "not_seen": [{tactic, name, when}], "chain": label}

    A stage is a tactic a detection on the case declares (`tactics_of`, the reading `stage_coverage`
    makes), cited by the events that detection fired on (`entity_scope.triggering_events`), else its
    evidence lookback: collected lines on the case — or a tactic a technique read off
    a recorded line serves (the report's
    `observed_techniques`, `_common.attack_tactics`), cited by that line. A tactic the report names that
    neither gives is `claimed`: asserted, no line shows it, not a stage of the chain. `not_seen` is the
    matched chain's stages no detection evidenced (`match`, the reading `checks.chain_stage_openings`
    opens playbooks by), in attack order."""
    from _common.attack_tactics import tactics_of as technique_tactics
    a = alert if isinstance(alert, dict) else {}
    rep = report if isinstance(report, dict) else {}
    records = [a] + [m for m in (a.get("campaign_member_alerts") or []) if isinstance(m, dict)]
    by: dict = {}

    def stage(t: str) -> dict:
        return by.setdefault(t, {"tactic": t, "name": TACTIC_NAMES.get(t, t), "detections": [],
                                 "events": [], "observed": []})

    for rec in records:
        tacs = tactics_of(rec)
        if not tacs:
            continue
        det = _detection(rec)
        events = [e for e in triggering_events(rec) if e is not rec]
        if not events:
            events = [e for e in (rec.get("contributing_events") or []) if isinstance(e, dict)]
        if not events:
            events = [x for x in (rec.get("raw"),) if isinstance(x, dict) and x][:1]
        own, when = str(rec.get("event_id") or ""), parse_ts(rec.get("time"))
        events.sort(key=lambda e: not ((own and str(e.get("event_id") or "") == own)
                                       or (when is not None and parse_ts(e.get("time")) == when)))
        for t in tacs:
            s = stage(t)
            if det and det not in s["detections"]:
                s["detections"].append(det)
            for e in events:
                if not any(e is x or (e.get("event_id") and e.get("event_id") == x.get("event_id"))
                           for x in s["events"]):
                    s["events"].append(e)
    for o in rep.get("observed_techniques") or []:
        if isinstance(o, dict) and o.get("technique"):
            for t in technique_tactics(str(o["technique"])):
                if not any(x.get("technique") == o["technique"] for x in stage(t)["observed"]):
                    stage(t)["observed"].append(o)
    for s in by.values():
        s["lines"] = len(s["events"]) + len(s["observed"])
        s["cited"] = s["lines"] > 0
    mitre = rep.get("mitre") if isinstance(rep.get("mitre"), dict) else {}
    claimed: list = []
    for t in mitre.get("tactics") or []:
        code = tactic_code(t)
        if code and code not in by and all(c["tactic"] != code for c in claimed):
            claimed.append({"tactic": code, "name": TACTIC_NAMES.get(code, code)})
    m = match(records[1:] or records)
    not_seen = []
    if m.get("matched"):
        for when, tacs in (("happened and no detection on the case evidenced it",
                            list(m.get("missing_before") or []) + list(m.get("missing_within") or [])),
                           ("may still be coming", list(m.get("missing_after") or []))):
            not_seen += [{"tactic": t, "name": TACTIC_NAMES.get(t, t), "when": when} for t in tacs if t not in by]
    order = {t: i for i, t in enumerate(TACTIC_ORDER)}
    stages = sorted(by.values(), key=lambda s: order.get(s["tactic"], len(order)))
    cited = [_event_identity(e) for s in stages for e in (s.get("events") or []) if isinstance(e, dict)]
    has_unkeyed = any(k[0] != "eid" for k in cited)
    obs_ids = {
        (("eid", str(o["event_id"]).strip()) if o.get("event_id") else ("task", str(o["task_id"]).strip()))
        for s in stages for o in (s.get("observed") or [])
        if isinstance(o, dict) and (o.get("task_id") or (o.get("event_id") and not has_unkeyed))
    }
    distinct_ids = set(cited) | obs_ids
    single_event_multi_stage = bool(len(stages) >= 2 and cited and len(distinct_ids) <= 1)
    return {"stages": stages, "claimed": claimed, "not_seen": not_seen,
            "chain": m.get("label") if m.get("matched") else "",
            "single_event_multi_stage": single_event_multi_stage}
