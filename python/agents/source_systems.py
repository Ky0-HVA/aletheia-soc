"""Which security control raised this alert, and what that means for triage.

The first question of any triage playbook is not *what fired* but *what was watching*. A WAF
block and an EDR process-injection alert can name the same host and the same IP and still sit at
opposite ends of the kill chain: one is someone knocking on the perimeter, the other is code
already executing inside. Priority, plausibility and the next investigative step all follow from
the vantage point, so it belongs in the case Summary as an input to Kira and to the human
reviewer — not as something each of them re-derives from a rule name.

The vocabulary is exactly what the gateway assigns to `.aletheia.vendor` (see the envelope
transform in `vector-gateway-configmap.yaml`), so this maps what the platform actually carries.
Two consequences are deliberate:

  * A vendor the gateway can emit but that is not mapped here resolves to UNKNOWN and says so.
  * Controls the platform has no source for are absent, not stubbed. There is no email-security
    ingest today, so an alert can never be attributed to one; claiming otherwise would put a
    confident wrong vantage point in front of the analyst.

Resolution order matters and is reported with the answer: an alert may carry the vendor itself,
or carry it only on the events that contributed to it (composite scores and CEP matches are
synthesised and own no vendor). Knowing which of those produced the answer is the difference
between "an EDR said so" and "we inferred EDR from the logs underneath". A threat hunt owns no vendor
either, and is no unknown source: it resolves to the hunt engine (`HUNT_ENGINE`).

Each control also DECLARES the playbook its own verdicts are planned on (`playbook`, and `by_class`
where one vendor emits event classes that need different investigations). "" declares none: the
alert is planned on `generic` and the case is flagged, rather than handed a guess.
"""
from __future__ import annotations

import json
import logging
import re

from _common import event_outcome
from agents.case_literals import key_of

log = logging.getLogger("aletheia.source")

UNKNOWN = {
    "system": "UNKNOWN",
    "vantage": "unattributed",
    "phase": "—",
    "fidelity": "Cannot be placed on the kill chain: the alert carries no source vendor and "
                "neither do its contributing events. Treat the vantage point as unestablished "
                "and confirm from the raw log before prioritising.",
}

_SYSTEMS: dict[str, dict] = {
    "f5": {"system": "WAF / ADC", "vantage": "perimeter — inbound HTTP, before the app",
           "phase": "Reconnaissance · Initial Access",
           "fidelity": "Pre-compromise by construction: the request was seen, often blocked. High "
                       "volume, low specificity alone — it becomes an incident only if a server-side "
                       "log shows the request succeeded.",
           "playbook": "public_service"},
    "webproxy": {"system": "Reverse proxy / web server",
                 "vantage": "origin — inbound HTTP, on-premises or an Azure App Service site",
                 "phase": "Reconnaissance · Initial Access · Command & Control",
                 "fidelity": "The origin's own view, so unlike an edge log a hit here means the request "
                             "REACHED the application. A 4xx is the server refusing, not a control "
                             "blocking; a 2xx on an attack path is the finding. Carries no identity — "
                             "pivot on src_ip, resolved from the forwarding header at the trust "
                             "boundary, not on the connection peer.",
                 "playbook": "public_service"},
    "iis": {"system": "IIS / SharePoint web server", "vantage": "origin — inbound HTTP, on-premises",
            "phase": "Reconnaissance · Initial Access · Persistence",
            "fidelity": "The request as the application server recorded it, which is the only place "
                        "the ENTRY VECTOR survives: Sysmon shows w3wp spawning a shell afterwards, "
                        "this shows what was asked for. A 200 on an unauthenticated POST to a "
                        "/_layouts/ endpoint is the finding — the ToolShell chain (CVE-2025-53770) is "
                        "identified by the URI plus a /_layouts/SignOut.aspx Referer, and by nothing "
                        "downstream of it. Carries no identity unless the app authenticated the "
                        "caller (cs-username), which on an exploit path it did not; pivot on src_ip "
                        "and url_path. W3C is positional, so a row marked `iis_layout_unknown` had a "
                        "column list this gateway does not know — read `raw`, not the fields.",
            "playbook": "public_service"},
    "sharepoint_uls": {"system": "SharePoint diagnostic log (ULS)",
                       "vantage": "on-host — the web application's own trace, on the server",
                       "phase": "Initial Access · Execution",
                       "fidelity": "The application's own account of what failed while it served a request: "
                                   "an Unexpected or Critical line in w3wp is a request that reached code "
                                   "and broke there — a deserialisation, view-state or type-loading "
                                   "exception during an attack is the exploit arriving, which the access log "
                                   "only shows as a 500. Every line of one request carries its "
                                   "`correlation_uid`, the id the error page shows. A farm logs Unexpected "
                                   "entries every day: read a message against the server's other days. Not a "
                                   "security control — a level is verbosity, not a verdict.",
                       "playbook": "public_service"},
    "cloudflare": {"system": "CDN / WAF", "vantage": "edge — inbound HTTP, off-premises",
                   "phase": "Reconnaissance · Initial Access",
                   "fidelity": "Pre-compromise, edge-blocked traffic. Corroborate against origin "
                               "server logs; an edge block with no origin hit is not an intrusion.",
                   "playbook": "public_service"},
    "coraza": {"system": "OWASP Coraza WAF",
               "vantage": "perimeter — inbound HTTP WAF inspection",
               "phase": "Reconnaissance · Initial Access",
               "fidelity": "Web application firewall verdicts (blocked/warning). "
                           "Pre-compromise alone — correlate allowed misses, blocked evasion"
                           ", or origin worker errors.",
               "playbook": "public_service"},
    "crowdsec": {"system": "CrowdSec IPS / behavior bouncer",
                 "vantage": "perimeter — behavioral ban and scenario decisions",
                 "phase": "Reconnaissance · Initial Access",
                 "fidelity": "Automated IP-level ban/captcha decisions triggered by log "
                             "scenarios (`crowdsecurity/*`). Correlate follow-on probes or "
                             "deception engagement after bouncer decisions.",
                 "playbook": "public_service"},
    "paloalto": {"system": "Firewall / NGFW", "vantage": "network boundary — session level",
                 "phase": "Delivery · Command & Control · Exfiltration",
                 "fidelity": "Direction decides the reading: inbound is attempted access, outbound "
                             "from an internal host is post-compromise and outranks it.",
                 "playbook": "", "by_class": {4001: "network", 3002: "identity"}},
    "fortinet": {"system": "Firewall / NGFW", "vantage": "network boundary — session level",
                 "phase": "Delivery · Command & Control · Exfiltration",
                 "fidelity": "Direction decides the reading: inbound is attempted access, outbound "
                             "from an internal host is post-compromise and outranks it.",
                 "playbook": "network"},
    "checkpoint": {"system": "Firewall / NGFW", "vantage": "network boundary — session level",
                   "phase": "Delivery · Command & Control · Exfiltration",
                   "fidelity": "Direction decides the reading: inbound is attempted access, outbound "
                               "from an internal host is post-compromise and outranks it.",
                   "playbook": "", "by_class": {4001: "network", 3002: "identity", 6003: "identity"}},
    "junos": {"system": "Network device (Juniper switch / router / SRX)",
              "vantage": "network fabric — the device's own management plane and, on SRX, session level",
              "phase": "Initial Access · Persistence · Lateral Movement",
              "fidelity": "The device's own record: who logged in and which command or commit they ran, "
                          "and on an SRX each session it opened, closed or denied. A service account "
                          "running NETCONF commands all day is normal; a new account, a commit, or a "
                          "login from outside the management subnet is the signal.",
              "playbook": "", "by_class": {4001: "network", 3002: "identity", 6003: "identity"}},
    "cisco": {"system": "Network device (Cisco IOS / NX-OS / ASA)",
              "vantage": "network fabric — the device's own management plane and, on ASA, session level",
              "phase": "Initial Access · Persistence · Lateral Movement",
              "fidelity": "The device's own record: logins, configuration changes and logged commands, "
                          "link and MAC events, and on an ASA each connection built or denied. Link "
                          "flaps are operations, not intrusions; a config change outside a change "
                          "window or a login from outside the management subnet is the signal.",
              "playbook": "", "by_class": {4001: "network", 3002: "identity", 6003: "identity"}},
    "squid": {"system": "Forward web proxy (Squid)", "vantage": "egress — outbound HTTP from inside the estate",
              "phase": "Command & Control · Exfiltration · Delivery",
              "fidelity": "The proxy's record of a request it carried or refused: which inside client asked "
                          "for which site, as which proxy user. A denial is policy, not an intrusion; the "
                          "signal is a client reaching a site a detection names, or a pattern across "
                          "requests (beaconing, volume out).",
              "playbook": "network"},
    "cef": {"system": "CEF source (the product is the event's `device_vendor` / `device_product`)",
            "vantage": "whatever the named product watches — a DLP, a mail gateway, an IDS, a WAF",
            "phase": "—",
            "fidelity": "A product this platform maps only by the Common Event Format's standard keys. "
                        "Read `device_vendor` and `device_product` before weighing it; its own severity "
                        "is carried at most at 3, so a case comes from a detection on it, not from it.",
            "playbook": ""},
    "suricata": {"system": "IDS / IPS", "vantage": "network inspection — payload signatures",
                 "phase": "Delivery · Command & Control · Lateral Movement",
                 "fidelity": "Signature match on wire data. Says traffic matched a pattern, not that "
                             "a host is compromised; pair with host telemetry before escalating.",
                 "playbook": "network"},
    "crowdstrike": {"system": "EDR / XDR", "vantage": "on-host — process, memory, module",
                    "phase": "Execution · Persistence · Privilege Escalation · Defense Evasion",
                    "fidelity": "Post-execution and high fidelity: code already ran on the endpoint. "
                                "Among the strongest single-source grounds to escalate.",
                    "playbook": "endpoint"},
    "defender": {"system": "EDR / XDR (Microsoft Defender XDR)", "vantage": "on-host — process, memory, file, network",
                 "phase": "Execution · Persistence · Privilege Escalation · Defense Evasion",
                 "fidelity": "Post-execution endpoint telemetry, one advanced-hunting row per event: what ran, "
                             "what it touched, and the process that initiated it.",
                 "playbook": "endpoint"},
    "sentinel": {"system": "Cloud SIEM (Microsoft Sentinel)",
                 "vantage": "aggregated — whatever the analytics rule that fired reads",
                 "phase": "— (set by the analytics rule)",
                 "fidelity": "A SIEM alert, not a sensor: what it means is its analytics rule's "
                             "(AlertName), and CompromisedEntity names whichever host, account or "
                             "address that rule flagged. Read the rule before weighing the alert.",
                 "playbook": ""},
    "falco": {"system": "Runtime security (container/kernel)",
              "vantage": "on-host — syscalls, container runtime",
              "phase": "Execution · Privilege Escalation · Defense Evasion",
              "fidelity": "Post-execution, kernel-level. Strong on containers; tune-sensitive, so "
                          "check whether the rule is noisy in this environment.",
              "playbook": "endpoint", "in_container": "container"},
    "tetragon": {"system": "Runtime security (eBPF)",
                 "vantage": "on-host — eBPF syscall and process tracing",
                 "phase": "Execution · Privilege Escalation · Defense Evasion",
                 "fidelity": "Post-execution, kernel-level observation of what a process actually "
                             "did. Strong on containers; verify the rule's tuning in this estate.",
                 "playbook": "endpoint"},
    "wazuh": {"system": "HIDS / server agent", "vantage": "on-host — logs, FIM, rootcheck",
              "phase": "Execution · Persistence · Credential Access",
              "fidelity": "Agent on the server itself. Fidelity follows the underlying rule — a FIM "
                          "change and an auth failure are not comparable evidence.",
              "playbook": "endpoint", "by_class": {3002: "identity"}},
    "auditd": {"system": "Server OS audit", "vantage": "on-host — Linux syscall audit",
               "phase": "Execution · Persistence · Credential Access",
               "fidelity": "Raw OS telemetry, no vendor verdict attached: the interpretation is the "
                           "detection's, so weigh the rule rather than the source.",
               "playbook": "endpoint", "by_class": {3002: "identity"}},
    "os_linux": {"system": "Server / endpoint OS", "vantage": "on-host — system logs",
                 "phase": "Initial Access · Execution · Persistence",
                 "fidelity": "Raw OS telemetry (sshd, sudo, login). Authoritative about what the OS "
                             "recorded; carries no verdict of its own.",
                 "playbook": "endpoint", "by_class": {3002: "identity"}},
    "os_windows": {"system": "Server / endpoint OS", "vantage": "on-host — Windows event log",
                   "phase": "Initial Access · Execution · Persistence · Credential Access",
                   "fidelity": "Raw OS telemetry. Authoritative about what the OS recorded; carries "
                               "no verdict of its own.",
                   "playbook": "endpoint"},
    "os_macos": {"system": "Endpoint OS", "vantage": "on-host — unified log",
                 "phase": "Execution · Persistence",
                 "fidelity": "Raw OS telemetry; carries no verdict of its own.",
                 "playbook": "endpoint"},
    "idp": {"system": "Identity provider (SSO/MFA)", "vantage": "identity — authentication events",
            "phase": "Initial Access · Credential Access · Persistence",
            "fidelity": "Account-centric, not host-centric. Strong for credential attacks; says "
                        "nothing about what happened on any endpoint afterwards.",
            "playbook": "identity"},
    "vpn": {"system": "Remote access / VPN", "vantage": "identity + network — remote sessions",
            "phase": "Initial Access · Lateral Movement",
            "fidelity": "Establishes who connected from where. Geography and concurrency are the "
                        "signal; a session alone is not malicious.",
            "playbook": "identity"},
    "cloudtrail": {"system": "Cloud control plane (AWS)", "vantage": "cloud API — management plane",
                   "phase": "Persistence · Privilege Escalation · Exfiltration",
                   "fidelity": "Control-plane actions are authoritative and non-repudiable. Identity "
                               "and API call matter more than any host here.",
                   "playbook": "cloud"},
    "azure": {"system": "Cloud control plane (Azure)", "vantage": "cloud API — management plane, and Key Vault access",
              "phase": "Persistence · Privilege Escalation · Exfiltration",
              "fidelity": "Control-plane actions are authoritative; a request is two records of one "
                          "`correlation_uid`, and only the result has an outcome. A Security record is a Defender "
                          "for Cloud alert, a verdict of its own.",
              "playbook": "cloud"},
    "k8s_audit": {"system": "Kubernetes control plane", "vantage": "cluster API server",
                  "phase": "Execution · Privilege Escalation · Persistence",
                  "fidelity": "Authoritative for cluster changes: who called which API on what.",
                  "playbook": "cloud"},
    "k8s_pod": {"system": "Container workload logs", "vantage": "in-cluster — pod stdout",
                "phase": "Execution",
                "fidelity": "Application output, not a security control. Supporting evidence only.",
                "playbook": ""},
    "o365": {"system": "Microsoft 365 (SaaS audit)", "vantage": "cloud identity + data plane",
             "phase": "Persistence · Collection · Exfiltration",
             "fidelity": "Unified Audit Log — authoritative for who did what in the tenant (mail "
                         "rules, sharing, consent, admin ops). Account-centric; a mailbox rule or an "
                         "OAuth consent outlives a password reset.",
             "playbook": "identity"},
    "gworkspace": {"system": "Google Workspace (SaaS audit)", "vantage": "cloud identity + data plane",
                   "phase": "Persistence · Collection · Exfiltration",
                   "fidelity": "Reports API audit — login, admin, Drive and token events. Same "
                               "posture as M365: the grant and the rule persist beyond any session.",
                   "playbook": "identity"},
    "vsphere": {"system": "Virtualization control plane (vCenter/ESXi)",
                "vantage": "hypervisor management — below every guest OS",
                "phase": "Execution · Privilege Escalation · Persistence",
                "fidelity": "Compromise here sits under every VM's own controls, so per-guest "
                            "defences do not apply — a crown-jewel-class source.",
                "playbook": "cloud", "by_class": {3002: "identity"}},
    "edge_vpn": {"system": "Remote-access / edge appliance (SSL-VPN · ADC · gateway)",
                 "vantage": "perimeter — internet-facing, reachable before authentication",
                 "phase": "Initial Access · Persistence · Privilege Escalation",
                 "fidelity": "The box that terminates the tunnel is itself the target — Citrix Bleed, "
                             "Ivanti, Fortinet, PAN-GlobalProtect. Admin/config/account activity here "
                             "from a PUBLIC source is a foothold, not maintenance: legitimate "
                             "management comes from an internal subnet, so an external admin action "
                             "is the initial-access signal, not corroboration of one.",
                 "playbook": "identity"},
    "audit_llm": {"system": "Aletheia agent reasoning ledger",
                 "vantage": "the SOC's own AI — every LLM call and decision",
                 "phase": "— (platform, not customer estate)",
                 "fidelity": "Tenant `sys`. The agents' own trail; an anomaly here is a runaway or "
                             "prompt-injected agent, not customer activity.",
                 "playbook": "ai_agent"},
    "clickhouse_audit": {"system": "Aletheia platform self-telemetry",
                         "vantage": "the SOC watching itself — query audit",
                         "phase": "— (platform, not customer estate)",
                         "fidelity": "Tenant `sys`. Concerns the platform's own agents and operators; "
                                     "do not report it as customer-estate activity.",
                         "playbook": "ai_agent"},
}

BELOW_VERDICT_FLOOR: dict[str, dict] = {
    "idp": {"*": 3}, "vpn": {"*": 3}, "o365": {"*": 2}, "gworkspace": {"*": 2},
    "os_linux": {"*": 3}, "os_macos": {"*": 2}, "auditd": {"*": 2}, "paloalto": {3002: 1}, "junos": {"*": 3}, "cisco": {"*": 3},
    "k8s_pod": {"*": 3}, "audit_llm": {"*": 3}, "clickhouse_audit": {"*": 3}, "sharepoint_uls": {"*": 3},
    "defender": {"*": 3}, "iis": {"*": 3}, "webproxy": {"*": 3}, "cloudflare": {"*": 3},
    "coraza": {"*": 3}, "crowdsec": {"*": 3},
    "squid": {"*": 2}, "cef": {"*": 3}, "cloudtrail": {"*": 3},
}

NOT_INGESTED = ("Email security / anti-phishing gateway", "DLP", "CASB / SaaS security",
                "NDR (full packet capture)", "Physical / OT sensors")

HUNT_SOURCE = "hunt-engine"
HUNT_ENGINE = {
    "system": "Threat hunt (data-lake query)",
    "vantage": "the data lake — every source that shipped to it, over the hunt's lookback",
    "phase": "— (set by the hunt's techniques)",
    "fidelity": "A query over stored logs, not a sensor: the hunt's hypothesis says what the matched "
                "row means, and `hunt_match` carries that row. Each event in the lake names the "
                "control that logged it; pivot on the entity and the window the finding names.",
}


_SENSOR_VENDORS = frozenset({"paloalto", "fortinet", "checkpoint", "suricata", "f5", "cloudflare", "vpn",
                            "squid", "cef",
                            "coraza", "crowdsec"})

_SUBJECT_VENDORS = frozenset({
    "webproxy", "iis", "sharepoint_uls",
    "crowdstrike", "defender", "sentinel", "falco", "tetragon", "wazuh", "auditd",
    "os_linux", "os_windows", "os_macos",
    "idp", "cloudtrail", "azure", "k8s_audit", "k8s_pod", "o365", "gworkspace",
    "vsphere",
    "edge_vpn",
    "junos", "cisco",
    "audit_llm", "clickhouse_audit",
})

NORMALISED_FIELDS = ("hostname", "device_name", "device_ip", "actor_uid", "target_uid", "session_id",
                     "session_issuer", "logon_type", "user_key")
_ITSELF = "the machine wrote its own log: `hostname` names it"
_NO_LOGON_TYPE = "a Windows logon notion this source does not state"
_NO_SESSION = "no session_id to name an issuer for"
_NO_TARGET = "names no account acted on"
_NAMES_ONLY = "names accounts by name only"
_CLOUD_HOST = "a cloud API record has no host; the principal is the entity"
_CLOUD_DEVICE = "no device: the provider's control plane wrote it"
_CALLER = "the only address is the caller's"
_WAZUH_WIN = "data.win.eventdata."
_GROUP_EIDS = "4728|4729|4732|4733|4746|4747|4751|4752|4756|4757|4761|4762"
_UNSET_AUID = "|4294967295|-1|unset"
_APP_SIGNIN = "category=ServicePrincipalSignInLogs|ManagedIdentitySignInLogs"
_ENTRA_APP = (("properties.servicePrincipalId", _APP_SIGNIN),)
_ENTRA_APP_ACTOR = ("properties.initiatedBy.app.servicePrincipalId", "initiatedBy.app.servicePrincipalId")
_AZURE_CLAIMS = ("claims", "identity.claims", "identity.claim")
_CLAIM_UPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
_AZURE_CALLER_ID = (*(f'{c}."http://schemas.microsoft.com/identity/claims/objectidentifier"' for c in _AZURE_CLAIMS),
                    ("caller", "caller~^[0-9a-f-]{36}$"),
                    *((f"{c}.appid", f'{c}.idtyp!=user; {c}."{_CLAIM_UPN}"!~.') for c in _AZURE_CLAIMS))
NORMALISATION: dict[str, dict] = {
    "f5": {"hostname": ("unit_hostname",), "device_name": ("unit_hostname",),
           "device_ip": "`dest_ip` is a virtual server, which an HA pair floats between units",
           "actor_uid": "ASM names the application login by name only", "target_uid": _NO_TARGET,
           "session_id": ("session_id",), "session_issuer": ("@session_id",),
           "logon_type": _NO_LOGON_TYPE, "user_key": ("username",)},
    "webproxy": {"hostname": ("server_name", "host", ("resourceId", "category=AppServiceHTTPLogs")),
                 "device_name": _ITSELF, "device_ip": ("server_addr",),
                 "actor_uid": "`remote_user` is a name, no id", "target_uid": _NO_TARGET,
                 "session_id": "an access log has no session field", "session_issuer": _NO_SESSION,
                 "logon_type": _NO_LOGON_TYPE,
                 "user_key": ("remote_user", ("properties.CsUsername", "category=AppServiceHTTPLogs"))},
    "iis": {"hostname": ("s_computername", "s-computername", "host"), "device_name": _ITSELF,
            "device_ip": ("s_ip", "s-ip", "line: s-ip, third column of the default 15-column line"),
            "actor_uid": "W3C logs the caller by name only (`cs-username`)", "target_uid": _NO_TARGET,
            "session_id": "W3C has no session field", "session_issuer": _NO_SESSION,
            "logon_type": _NO_LOGON_TYPE,
            "user_key": ("cs_username", "cs-username", "line: cs-username, eighth column")},
    "sharepoint_uls": {"hostname": ("Server", "Machine", "MachineName", "uls_server",
                                    "line: the server named in the ULS file name, `<server>-<yyyymmdd>-<hhmm>.log`"),
                       "device_name": _ITSELF,
                       "device_ip": "a ULS line carries no address of the server",
                       "actor_uid": "a ULS line names no account", "target_uid": _NO_TARGET,
                       "session_id": "`Correlation` is one request (`correlation_uid`), not a logon session",
                       "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE,
                       "user_key": "a ULS line names no account"},
    "cloudflare": {"hostname": ("ClientRequestHost",),
                   "device_name": "the edge that logged is Cloudflare's, not a device of the tenant",
                   "device_ip": "`EdgeServerIP` is Cloudflare's shared edge (`via_ip`) and `hostname` the "
                                "tenant's site: binding them gives the site Cloudflare's address",
                   "actor_uid": "an edge HTTP log has no authenticated identity", "target_uid": _NO_TARGET,
                   "session_id": "an edge HTTP log has no session field", "session_issuer": _NO_SESSION,
                   "logon_type": _NO_LOGON_TYPE,
                   "user_key": "an edge HTTP log has no authenticated identity (a User-Agent is not a user)"},
    "coraza": {"hostname": "perimeter WAF inspects HTTP requests rather than a tenant endpoint host",
               "device_name": "perimeter WAF logs client and target vhost without an endpoint device name",
               "device_ip": "perimeter WAF logs client and listening socket IP rather than a tenant endpoint IP",
               "actor_uid": "HTTP WAF inspection has no directory identity UID",
               "target_uid": _NO_TARGET,
               "session_id": "WAF audit records carry transaction correlation_uid, not a logon session",
               "session_issuer": _NO_SESSION,
               "logon_type": _NO_LOGON_TYPE,
               "user_key": "WAF inspection has no authenticated directory user"},
    "crowdsec": {"hostname": "behavioral IPS logs offending source IPs rather than a monitored endpoint hostname",
                 "device_name": "CrowdSec bouncer decision records carry no endpoint device name",
                 "device_ip": "CrowdSec decision records name offending source IPs without a sensor interface IP",
                 "actor_uid": "IP ban decision carries no directory identity UID",
                 "target_uid": _NO_TARGET,
                 "session_id": "CrowdSec decision records carry no logon session",
                 "session_issuer": _NO_SESSION,
                 "logon_type": _NO_LOGON_TYPE,
                 "user_key": "CrowdSec IP ban decision has no authenticated directory user"},
    "paloalto": {"hostname": ("devname", "serial", "line: the device name ahead of the CSV"),
                 "device_name": ("device_name", "devname", "line: DeviceName, CSV c[52] TRAFFIC, c[59] THREAT, "
                                 "c[25] USERID, c[22] SYSTEM"),
                 "device_ip": "PAN-OS names the firewall by name and serial; no log field holds its own "
                              "address, and the syslog sender may be a relay",
                 "actor_uid": "User-ID maps an address to a name, no SID or IdP id", "target_uid": _NAMES_ONLY,
                 "session_id": "`sessionid` is a flow-table entry, not a logon session",
                 "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE,
                 "user_key": ("srcuser", "line: srcuser CSV c[12], USERID user c[9]")},
    "fortinet": {"hostname": ("devname", "line: devname="), "device_name": ("devname", "line: devname="),
                 "device_ip": "FortiGate names the unit (`devname`, `devid`); a traffic or UTM log states "
                              "no address of its own",
                 "actor_uid": _NAMES_ONLY, "target_uid": _NO_TARGET,
                 "session_id": "`sessionid` is a flow-table entry, not a logon session",
                 "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE,
                 "user_key": ("user", "srcuser", "line: user= or srcuser=")},
    "checkpoint": {"hostname": ("line: originsicname= CN on the gateway's own events (System Monitor, Log Update, "
                                "WEB_API), else dst_machine_name= of an Incoming connection, else "
                                "src_machine_name=, else dst_machine_name=",),
                   "device_name": ("line: originsicname= CN, else origin=",),
                   "device_ip": ("line: origin= on the gateway's own events, where `hostname` is the gateway",),
                   "actor_uid": _NAMES_ONLY, "target_uid": _NAMES_ONLY,
                   "session_id": "the exported record carries no logon-session id this mapper reads",
                   "session_issuer": _NO_SESSION,
                   "logon_type": "Identity Awareness states `auth_method`, not a logon type",
                   "user_key": ("line: src_user_name= (the login in parentheses), user=, administrator=",)},
    "junos": {"hostname": ("line: the syslog header's host (empty on RT_FLOW, which names two ends)",),
              "device_name": ("line: the syslog header's host",),
              "device_ip": ("line: the server address of UI_LOGIN_EVENT `ssh-connection`",),
              "actor_uid": _NAMES_ONLY, "target_uid": _NAMES_ONLY,
              "session_id": "a login line names a process id, not a session", "session_issuer": _NO_SESSION,
              "logon_type": _NO_LOGON_TYPE, "user_key": ("line: User 'x', for user 'x', username=",)},
    "cisco": {"hostname": ("line: the device name ahead of %FAC-SEV-MNEMONIC",),
              "device_name": ("line: the device name ahead of %FAC-SEV-MNEMONIC",),
              "device_ip": ("line: the interface address an ASA 605004/605005 login reached",),
              "actor_uid": _NAMES_ONLY, "target_uid": _NAMES_ONLY,
              "session_id": "a device line names a tty or vty, not a session", "session_issuer": _NO_SESSION,
              "logon_type": _NO_LOGON_TYPE, "user_key": ("line: [user: x], User 'x', user = x",)},
    "squid": {"hostname": ("hostname",), "device_name": ("hostname",),
              "device_ip": "the access log names the client and the peer, never the proxy's own address",
              "actor_uid": "the user column is a name, no id", "target_uid": _NO_TARGET,
              "session_id": "an access log has no session field", "session_issuer": _NO_SESSION,
              "logon_type": _NO_LOGON_TYPE, "user_key": ("line: the user column of the native line",)},
    "cef": {"hostname": ("line: dvchost of the CEF extension", "hostname"),
            "device_name": ("line: dvchost of the CEF extension", "hostname"),
            "device_ip": ("line: dvc, only beside dvchost",),
            "actor_uid": ("line: suid",), "target_uid": ("line: duid",),
            "session_id": "CEF has no standard session key", "session_issuer": _NO_SESSION,
            "logon_type": _NO_LOGON_TYPE, "user_key": ("line: suser, else duser",)},
    "suricata": {"hostname": ("host",), "device_name": ("host", "sensor_name"),
                 "device_ip": "EVE names the sensor (`host`) and interface, never the sensor's own address",
                 "actor_uid": "wire data carries no account", "target_uid": "wire data carries no account",
                 "session_id": "`flow_id` is a flow, not a logon session", "session_issuer": _NO_SESSION,
                 "logon_type": _NO_LOGON_TYPE, "user_key": "wire data carries no account"},
    "crowdstrike": {"hostname": ("ComputerName", "aid", "event.Hostname", "event.ComputerName", "event.AgentId",
                                 "event.SensorId"), "device_name": _ITSELF,
                    "device_ip": ("LocalAddressIP4", "LocalAddressIP6", "event.LocalIP", "event.LocalIPv6"),
                    "actor_uid": (("UserSid", "event_simpleName!~^UserLogo(n|ff)"),),
                    "target_uid": (("UserSid", "event_simpleName~^UserLogo(n|ff)"),),
                    "session_id": (("LogonId", "event_simpleName!~^UserLogonFailed"),), "session_issuer": ("@session_id",),
                    "logon_type": (("LogonType", "event_simpleName~^UserLogo(n|ff)"),),
                    "user_key": ("UserName", "UserSid", "event.UserName")},
    "defender": {"hostname": ("properties.DeviceName",), "device_name": _ITSELF,
                 "device_ip": (("properties.LocalIP", "category=AdvancedHunting-DeviceNetworkEvents"),),
                 "actor_uid": ("properties.InitiatingProcessAccountSid",),
                 "target_uid": (("properties.AccountSid", "category=AdvancedHunting-DeviceLogonEvents"),),
                 "session_id": (("properties.LogonId", "category=AdvancedHunting-DeviceLogonEvents"),
                                ("properties.InitiatingProcessLogonId", "category!=AdvancedHunting-DeviceLogonEvents")),
                 "session_issuer": ("@session_id",),
                 "logon_type": (("properties.LogonType", "category=AdvancedHunting-DeviceLogonEvents"),),
                 "user_key": (("properties.AccountName", "category=AdvancedHunting-DeviceLogonEvents"),
                              ("properties.InitiatingProcessAccountName",
                               "category!=AdvancedHunting-DeviceLogonEvents"))},
    "sentinel": {"hostname": (("CompromisedEntity", r"CompromisedEntity!~[@\\]|^\d{1,3}(\.\d{1,3}){3}$"),),
                 "device_name": "a SIEM alert, not a device's own log",
                 "device_ip": "the alert names entities, not a reporting machine's own address",
                 "actor_uid": "SecurityAlert names accounts; an id sits inside the serialised `Entities`, "
                              "which is not parsed",
                 "target_uid": "SecurityAlert names accounts; an id sits inside the serialised `Entities`, "
                               "which is not parsed",
                 "session_id": "an alert has no session", "session_issuer": _NO_SESSION,
                 "logon_type": _NO_LOGON_TYPE,
                 "user_key": ("UserName", ("CompromisedEntity", r"CompromisedEntity~[@\\]"))},
    "falco": {"hostname": ("hostname", 'output_fields."container.id"'), "device_name": _ITSELF,
              "device_ip": (('output_fields."fd.lip"', 'output_fields."container.id"=host'),),
              "actor_uid": ('output_fields."user.uid"',),
              "target_uid": "a runtime rule names the process's user, not an account acted on",
              "session_id": "`proc.sid` is a POSIX process session, not a logon session",
              "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE,
              "user_key": ('output_fields."user.name"',)},
    "tetragon": {"hostname": ("hostname", "node_name"), "device_name": _ITSELF,
                 "device_ip": "a process event holds no socket; a kprobe's socket argument is not parsed",
                 "actor_uid": ("process_exec.process.uid", "process_kprobe.process.uid",
                               "process_tracepoint.process.uid", "process_exit.process.uid"),
                 "target_uid": _NO_TARGET, "session_id": "the export carries no logon session",
                 "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE,
                 "user_key": "the export names the uid (actor_uid), no user name"},
    "wazuh": {"hostname": ("data.win.system.computer",
                           ("data.hostname", "data.rule~.; data.output~.; data.priority~."),
                           ("data.machineName", "data.eventMessage~.; data.processImagePath~."),
                           "predecoder.hostname", "agent.name"),
              "device_name": "the agent's machine wrote the log and `hostname` names it; the manager only relays",
              "device_ip": ("agent.ip",),
              "actor_uid": (_WAZUH_WIN + "subjectUserSid",
                            ("data.audit.auid", "data.audit.type~.; data.audit.auid!=" + _UNSET_AUID),
                            ("data.audit.uid", "data.audit.type~."),
                            ('data.output_fields."user.uid"', "data.rule~.; data.output~.; data.priority~."),
                            ("data.userID", "data.eventMessage~.; data.processImagePath~.")),
              "target_uid": ((_WAZUH_WIN + "memberSid", "data.win.system.eventID=" + _GROUP_EIDS),
                             (_WAZUH_WIN + "targetUserSid", "data.win.system.eventID!=" + _GROUP_EIDS),
                             (_WAZUH_WIN + "targetSid", "data.win.system.eventID!=" + _GROUP_EIDS)),
              "session_id": ((_WAZUH_WIN + "targetLogonId", "data.win.system.eventID=4624|4634|4647"),
                             (_WAZUH_WIN + "logonId", "data.win.system.eventID!=4624|4625|4634|4647"),
                             (_WAZUH_WIN + "subjectLogonId", "data.win.system.eventID!=4624|4625|4634|4647"),
                             ("data.audit.session", "data.audit.type~."), ("data.audit.ses", "data.audit.type~.")),
              "session_issuer": ("@session_id",), "logon_type": (_WAZUH_WIN + "logonType",),
              "user_key": ("data.dstuser", "data.srcuser",
                           (_WAZUH_WIN + "user", "data.win.system.eventID!=4624|4625"),
                           (_WAZUH_WIN + "subjectUserName", "data.win.system.eventID!=4624|4625"),
                           (_WAZUH_WIN + "sourceUser", "data.win.system.eventID=8|10"), _WAZUH_WIN + "targetUserName",
                           ("data.audit.auid", "data.audit.type~.; data.audit.auid!=" + _UNSET_AUID),
                           ("data.audit.uid", "data.audit.type~."), 'data.output_fields."user.name"')},
    "auditd": {"hostname": ("host", "audit.node"), "device_name": _ITSELF,
               "device_ip": "`addr` is the session's remote end; the record never states the host's address",
               "actor_uid": (("audit.auid", "audit.auid!=" + _UNSET_AUID), "audit.uid"),
               "target_uid": "a USER_* record names the account it opened by name (`acct`)",
               "session_id": (("audit.ses", "audit.ses!="), "audit.session"), "session_issuer": ("@session_id",),
               "logon_type": _NO_LOGON_TYPE,
               "user_key": (("audit.auid", "audit.auid!=" + _UNSET_AUID), "audit.uid")},
    "os_linux": {"hostname": ("hostname", "host"), "device_name": _ITSELF,
                 "device_ip": "a syslog line names its host, never its address; sshd's `from` is the client",
                 "actor_uid": (("auid", "exe~.; auid!=" + _UNSET_AUID), ("uid", "exe~.")), "target_uid": _NAMES_ONLY,
                 "session_id": (("ses", "exe~."),), "session_issuer": ("@session_id",),
                 "logon_type": "sshd states the method (`auth_protocol`), not a logon type",
                 "user_key": ("line: sshd `for <user> from`, `user <user>`, sudo `<user> :`",)},
    "os_windows": {"hostname": ("Computer",), "device_name": _ITSELF,
                   "device_ip": (("SourceIp", "EventID=3; Initiated=true"),
                                 ("DestinationIp", "EventID=3; Initiated=false; Protocol=tcp")),
                   "actor_uid": ("SubjectUserSid",),
                   "target_uid": (("MemberSid", "EventID=" + _GROUP_EIDS), ("TargetUserSid", "EventID!=" + _GROUP_EIDS),
                                  ("TargetSid", "EventID!=" + _GROUP_EIDS)),
                   "session_id": (("TargetLogonId", "EventID=4624|4634|4647"),
                                  ("LogonId", "EventID!=4624|4625|4634|4647"),
                                  ("SubjectLogonId", "EventID!=4624|4625|4634|4647")),
                   "session_issuer": ("@session_id",), "logon_type": ("LogonType",),
                   "user_key": (("User", "EventID!=4624|4625"), ("SubjectUserName", "EventID!=4624|4625"),
                                ("SourceUser", "EventID=8|10"), "TargetUserName")},
    "os_macos": {"hostname": ("machineName",), "device_name": _ITSELF,
                 "device_ip": "the unified log carries no address", "actor_uid": ("userID",),
                 "target_uid": _NO_TARGET, "session_id": "the unified log has no logon session",
                 "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE,
                 "user_key": "the unified log names no user; `userID` is a number (actor_uid)"},
    "idp": {"hostname": "an IdP event identifies by account and address; `client.device` is a device class",
            "device_name": "no device: the IdP is a service (`device_product`)",
            "device_ip": _CALLER, "actor_uid": ("actor.id", *_ENTRA_APP, "properties.userId", "userId", "properties.initiatedBy.user.id",
                                               "initiatedBy.user.id", *_ENTRA_APP_ACTOR, "user.key"),
            "target_uid": (("target[].id", "target[].type=User"),
                           ("targetResources[].id", "targetResources[].type=User"),
                           ("actor.id", r"eventType~mfa|verify|session\.start|signin|sign-in; eventType!~\.mfa\.factor\."),
                           ("userId", r"eventType~mfa|verify|session\.start|signin|sign-in"),
                           ("userId", r"operationName~signin|sign-in"),
                           ("userId", r"category~signin|sign-in"), ("userId", "status.errorCode~."),
                           ("properties.targetResources[].id", "properties.targetResources[].type=User"),
                           *_ENTRA_APP, ("properties.userId", "category~signin"),
                           ("user.key", "eventtype=authentication")),
            "session_id": ("authenticationContext.externalSessionId", "properties.sessionId", "sessionId",
                           ("properties.correlationId", "category~signin"),
                           ("correlationId", "category!=auditlogs; activityDateTime!~."), "txid"),
            "session_issuer": ("@session_id",),
            "logon_type": "Okta states the credential type (`auth_protocol`), not a logon type",
            "user_key": ("actor.alternateId", "actor.displayName", *_ENTRA_APP, "properties.userPrincipalName",
                         "userPrincipalName", "properties.initiatedBy.user.userPrincipalName",
                         "initiatedBy.user.userPrincipalName", *_ENTRA_APP_ACTOR, "user.name", "username")},
    "vpn": {"hostname": ("gateway",), "device_name": ("gateway",),
            "device_ip": "the envelope names the concentrator by name; `client_ip` is the remote end",
            "actor_uid": _NAMES_ONLY, "target_uid": _NAMES_ONLY, "session_id": ("session_id",),
            "session_issuer": ("@session_id",), "logon_type": _NO_LOGON_TYPE,
            "user_key": ("user", "user.name", "username")},
    "cloudtrail": {"hostname": _CLOUD_HOST, "device_name": _CLOUD_DEVICE, "device_ip": _CALLER,
                   "actor_uid": ("userIdentity.principalId",),
                   "target_uid": "`requestParameters.userName` is a name; the record holds no id for it",
                   "session_id": "no session id; an STS session's `userIdentity.accessKeyId` is not read",
                   "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE,
                   "user_key": (("userIdentity.type", "userIdentity.type=Root"), "userIdentity.userName",
                                "userIdentity.arn", "userIdentity.principalId", "userIdentity.onBehalfOf.userId",
                                ("userIdentity.accountId", "userIdentity.type=AWSAccount; userIdentity.accountId!=anonymous"))},
    "azure": {"hostname": _CLOUD_HOST, "device_name": _CLOUD_DEVICE, "device_ip": _CALLER,
              "actor_uid": _AZURE_CALLER_ID, "target_uid": ("properties.requestbody", "properties.eventProperties.requestbody"),
              "session_id": "a record names its request (`correlation_uid`) and token (`uti`), not a session",
              "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE,
              "user_key": (("caller", "caller~@"), *(f'{c}."{_CLAIM_UPN}"' for c in _AZURE_CLAIMS),
                           *_AZURE_CALLER_ID, ("properties.userName", "category.value=Security"),
                           ("properties.eventProperties.userName", "properties.eventCategory=Security"))},
    "k8s_audit": {"hostname": "an API-server event has no host; the namespace is a scope",
                  "device_name": "no device: the API server wrote it", "device_ip": _CALLER,
                  "actor_uid": ("user.uid",), "target_uid": "a service account acted on is named only",
                  "session_id": "an audit event has no session id", "session_issuer": _NO_SESSION,
                  "logon_type": _NO_LOGON_TYPE, "user_key": ("user.username",)},
    "k8s_pod": {"hostname": ("hostname",),
                "device_name": "the pod wrote its own output: `hostname` (the pod name the shipper sets) names it",
                "device_ip": "the shipper sends the pod's name, not its address",
                "actor_uid": "application output, not an identity record", "target_uid": _NO_TARGET,
                "session_id": "application output, not an identity record", "session_issuer": _NO_SESSION,
                "logon_type": _NO_LOGON_TYPE, "user_key": "application output, not an identity record"},
    "o365": {"hostname": _CLOUD_HOST, "device_name": _CLOUD_DEVICE, "device_ip": _CALLER,
             "actor_uid": ("UserKey",), "target_uid": "the account an admin operation changed is named (`ObjectId`)",
             "session_id": "no session field is read", "session_issuer": _NO_SESSION,
             "logon_type": _NO_LOGON_TYPE, "user_key": ("UserId",)},
    "gworkspace": {"hostname": _CLOUD_HOST, "device_name": _CLOUD_DEVICE, "device_ip": _CALLER,
                   "actor_uid": ("actor.profileId",),
                   "target_uid": "the account an admin event changed is named (`USER_EMAIL`)",
                   "session_id": "the Reports API record has no session id", "session_issuer": _NO_SESSION,
                   "logon_type": "states `login_type` (`auth_protocol`), not a logon type",
                   "user_key": ("actor.email",)},
    "vsphere": {"hostname": ("host.name", "esxiHost"),
                "device_name": "the event names the ESXi host it concerns, not the vCenter that wrote it",
                "device_ip": "`ipAddress` is the client", "actor_uid": _NAMES_ONLY, "target_uid": _NAMES_ONLY,
                "session_id": "no session field is read", "session_issuer": _NO_SESSION,
                "logon_type": _NO_LOGON_TYPE, "user_key": ("userName",)},
    "edge_vpn": {"hostname": ("device", "appliance"), "device_name": ("device", "appliance"),
                 "device_ip": "the shipper's envelope names the appliance, not its address; `src_ip` is the caller",
                 "actor_uid": _NAMES_ONLY, "target_uid": _NAMES_ONLY,
                 "session_id": "the envelope carries no session id", "session_issuer": _NO_SESSION,
                 "logon_type": _NO_LOGON_TYPE, "user_key": ("user",)},
    "audit_llm": {"hostname": "the platform's agent ledger: an agent, not a host",
                  "device_name": "the platform's agent ledger", "device_ip": "the platform's agent ledger",
                  "actor_uid": "agents are named, not numbered", "target_uid": _NO_TARGET,
                  "session_id": "`case_id` groups a case's calls; it is not a logon session",
                  "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE, "user_key": ("agent",)},
    "clickhouse_audit": {"hostname": ("'clickhouse'",), "device_name": _ITSELF,
                         "device_ip": "`address` is the client's", "actor_uid": "names the ClickHouse user only",
                         "target_uid": _NO_TARGET, "session_id": "`query_id` is a statement, not a session",
                         "session_issuer": _NO_SESSION, "logon_type": _NO_LOGON_TYPE, "user_key": ("user",)},
}

_STORED_AS: dict[str, dict[str, str]] = {
    "microsoft":  {"windows": "os_windows", "sentinel": "sentinel", "defender": "defender"},
    "linux":      {"auditd": "auditd", "*": "os_linux"},
    "aws":        {"cloudtrail": "cloudtrail"},
    "kubernetes": {"k8s_audit": "k8s_audit"},
    "oisf":       {"suricata": "suricata", "fast_alert": "suricata"},
    "apple":      {"macos": "os_macos"},
    "juniper":    {"*": "junos"},
}


def _own_vendor(d: dict) -> str:
    """The control a record names ITSELF, as its `_SYSTEMS` key. Deliberately not `_vendors_from`,
    which falls back to the records underneath — asking that of a campaign returns its EDR children's
    vendor and would label the firewall's own hostname as endpoint telemetry."""
    if not isinstance(d, dict):
        return ""
    al = d.get("aletheia") if isinstance(d.get("aletheia"), dict) else {}
    v = str(al.get("vendor") or d.get("vendor") or d.get("X-Aletheia-Vendor") or "").strip().lower()
    if v in ("", "unknown"):
        return ""
    stored = _STORED_AS.get(v)
    if stored is None:
        return v
    product = str(al.get("product") or "").strip().lower()
    return stored.get(product) or stored.get("*") or v


def declared_playbook(alert: dict) -> tuple[str, str]:
    """(playbook, what declared it) for an alert that IS a control's own verdict; ("", why) when the
    control it names declares none.

    Read from the vendor the alert carries itself, never from the records underneath: a verdict is
    one control's finding, and a playbook borrowed from another control would plan it on questions
    that control never raised."""
    vendor = _own_vendor(alert)
    if not vendor:
        return "", "the alert names no source vendor"
    spec = _SYSTEMS.get(vendor)
    if spec is None:
        return "", f"source `{vendor}` is not a mapped control"
    if spec.get("in_container") and in_container(alert):
        return spec["in_container"], f"source {vendor}, inside a container"
    try:
        cls = int(alert.get("class_uid"))
    except (TypeError, ValueError):
        cls = None
    by_class = spec.get("by_class") or {}
    if cls in by_class:
        pb, basis = by_class[cls], f"source {vendor} class {cls}"
    else:
        pb, basis = spec.get("playbook") or "", f"source {vendor}"
    if pb:
        return pb, basis
    if not by_class:
        return "", f"{basis} declares no playbook"
    if cls is None:
        return "", f"{basis} declares one only per event class, and the alert names no class_uid"
    return "", f"{basis} class {cls} declares no playbook"


def record_docs(rec) -> list:
    """The record and every form of the event it carries: itself, the event it was raised on (`_raw`), and the JSON
    object each one's `raw` holds — where a source's own fields are kept."""
    out: list = []
    for d in (rec, rec.get("_raw") if isinstance(rec, dict) else None):
        if not isinstance(d, dict):
            continue
        out.append(d)
        raw = d.get("raw")
        if isinstance(raw, str) and raw.lstrip().startswith("{"):
            try:
                raw = json.loads(raw)
            except ValueError:
                raw = None
        if isinstance(raw, dict):
            out.append(raw)
    return out


def runtime_fields(rec) -> dict:
    """The fields a Falco rule's output names (`output_fields`, each key one dotted name), {} when it carries none."""
    return next((d["output_fields"] for d in record_docs(rec) if isinstance(d.get("output_fields"), dict)), {})


def in_container(rec) -> bool:
    """Whether a runtime verdict is about a process inside a container. Falco's `container.id` is `host` for a
    process on the node itself; a rule whose output names no id says so by the pod it names."""
    f = runtime_fields(rec)
    cid = str(f.get("container.id") or "").strip()
    return cid != "host" if cid else bool(str(f.get("k8s.pod.name") or "").strip())


_WATCHED = frozenset({"2004", "4001", "4002", "4003"})
_FORTIGATE_TYPE = re.compile(r'\b(?:type|cat)="?([a-z]+)')


def _device(row) -> str:
    """The sensor that wrote a row, when `hostname` is its own name. The gateway fills `device_name` only for a source
    whose log a separate device wrote (NORMALISED_FIELDS), so a row whose `hostname` is another name, or whose
    `device_name` is empty, is about the machine `hostname` names."""
    d = row if isinstance(row, dict) else {}
    host = str(d.get("hostname") or "").strip()
    same = key_of(host) and key_of(host) == key_of(d.get("device_name"))
    return host if same and (_stored_vendor(d) or _own_vendor(d)) in _SENSOR_VENDORS else ""


def on_device(row) -> bool:
    """Whether a sensor's row records what happened ON the device that wrote it: an authentication, an account or a
    configuration change, a message of its own system. Palo Alto's User-ID is not: it is a logon on another machine. A
    row that states no class is read as traffic, what a sensor writes."""
    if not _device(row) or str(row.get("rule_id") or "").startswith("pan-userid-"):
        return False
    kind = _fortigate_type(row) if (_stored_vendor(row) or _own_vendor(row)) == "fortinet" else ""
    cls = row.get("class_uid")
    return kind == "event" if kind else ("" if cls is None else str(cls)) not in _WATCHED | {""}


def _fortigate_type(row: dict) -> str:
    """What a FortiGate line says it is, `traffic`, `utm` or `event`; "" when the row does not hold the line."""
    for d in record_docs(row)[1:]:
        said = _FORTIGATE_TYPE.search(str(d.get("message") or ""))
        if d.get("type") or said:
            return str(d.get("type") or said.group(1))
    return ""


def reporter(row) -> str:
    """The device that only watched what a row records, when `hostname` is its name; "" for a row about the machine
    `hostname` names, a device something happened on among them (`on_device`)."""
    return "" if on_device(row) else _device(row)


def own_log(row) -> bool:
    """Whether a stored row records what happened on the machine `hostname` names: the machine's own log, or a sensor's
    row about itself."""
    return isinstance(row, dict) and (_stored_vendor(row) in _SUBJECT_VENDORS or on_device(row))


def _stored_vendor(row: dict) -> str:
    """The control a stored row names, as `_own_vendor` gives it: the store has no `vendor`, it names its source in
    `device_vendor` and `device_product`."""
    return _own_vendor({"aletheia": {"vendor": row.get("device_vendor"), "product": row.get("device_product")}})


def _host_vendor_pairs(alert: dict) -> list[tuple[str, str]]:
    """(hostname, vendor) for the alert and every record under it — nearest evidence first. A stored row's vendor is
    given where it says its `hostname` is a sensor's (`reporter`) and no other stored row is that machine's own. A
    device something happened on (`on_device`) is a machine of the case, whatever else it reported: no sensor's vendor."""
    out: list[tuple[str, str]] = []
    stored: dict = {}
    acted_on: set = set()

    def add(d) -> None:
        if not isinstance(d, dict):
            return
        h = d.get("hostname") or d.get("ComputerName") or d.get("Computer")
        if h in (None, "", "-"):
            return
        vendor = _own_vendor(d)
        if not vendor and d.get("device_vendor"):
            stored.setdefault(str(h), []).append(_stored_vendor(d) if reporter(d) else "")
        if on_device(d):
            acted_on.add(str(h))
        out.append((str(h), vendor))

    for ev in (alert.get("contributing_events") or [])[:50]:
        add(ev)
    for m in (alert.get("campaign_member_alerts") or []):
        if isinstance(m, dict):
            add(m)
            for ev in (m.get("contributing_events") or [])[:25]:
                add(ev)
    add(alert)
    out += [(h, vendors[0]) for h, vendors in stored.items() if all(vendors)]
    return [(h, "" if h in acted_on and v in _SENSOR_VENDORS else v) for h, v in out]


def affected_asset(alert: dict) -> dict:
    """Which host this incident is ABOUT — not which host reported it.

    `hostname` means two different things depending on the control. On EDR / HIDS / OS telemetry it
    is the machine the activity happened ON. On a firewall, IDS, WAF or CDN log it is the appliance
    that watched the traffic go past. A campaign inherits whichever member came first, so case #89
    named `pa-vm-edge` — a Palo Alto — as its affected asset and proposed `CrowdStrike contain
    pa-vm-edge` and `pkill -f powershell.exe on pa-vm-edge`, while every one of those processes had
    run on `lab-host-32`, which the case never named.

    Returns `{host, sensor, basis, confident}`. `sensor` is set when the alert's own hostname is a
    reporting appliance, so a caller can still name the vantage point without proposing to contain
    it. `confident` is False when only a sensor view exists — the affected host is then genuinely
    unknown and must not be guessed."""
    try:
        if not isinstance(alert, dict):
            return {"host": "", "sensor": "", "basis": "no alert", "confident": False}
        pairs = _host_vendor_pairs(alert)
        on_host = [h for h, v in pairs if v and v not in _SENSOR_VENDORS]
        sensors = [h for h, v in pairs if v in _SENSOR_VENDORS]
        declared = str(alert.get("hostname") or "").strip()
        if not declared and str(alert.get("entity_kind") or "").strip().lower() in ("host", "hostname"):
            declared = str(alert.get("entity_value") or "").strip()
        declared_is_sensor = bool(declared) and declared in sensors and declared not in on_host
        if on_host:
            host = declared if (declared and declared in on_host) else on_host[0]
            return {"host": host, "sensor": declared if declared_is_sensor else "",
                    "confident": True,
                    "basis": ("the alert's own hostname" if host == declared else
                              "on-host telemetry underneath this detection — the alert's `hostname` "
                              "names the reporting appliance")}
        if declared_is_sensor:
            return {"host": "", "sensor": declared, "confident": False,
                    "basis": (f"`{declared}` is the reporting appliance, not the affected host, and "
                              f"no on-host telemetry for this activity reached the platform")}
        return {"host": declared, "sensor": "", "confident": bool(declared),
                "basis": "the alert's own hostname" if declared else "the alert names no host"}
    except Exception as e:                                        # noqa: BLE001
        log.info("[source] affected_asset failed (%r)", e)
        return {"host": str(alert.get("hostname") or "") if isinstance(alert, dict) else "",
                "sensor": "", "basis": "resolution failed", "confident": False}


def _vendors_from(alert: dict) -> tuple[list, str]:
    """(vendors, how it was determined). Order is confidence order."""
    direct = _own_vendor(alert)
    if direct:
        return [direct], "the alert itself"

    rv = _own_vendor(alert.get("raw") or alert.get("_raw"))
    if rv:
        return [rv], "the raw vendor event carried on the alert"

    seen: list[str] = []
    for ev in (alert.get("contributing_events") or []):
        v = _own_vendor(ev)
        if v and v not in seen:
            seen.append(v)
    if seen:
        return seen, "the contributing events (this detection is synthesised and owns no vendor)"

    if str(alert.get("source") or "").strip().lower() == HUNT_SOURCE:
        return [HUNT_SOURCE], "the hunt engine — a query over the data lake, which owns no vendor"

    for m in (alert.get("campaign_member_alerts") or []):
        if isinstance(m, dict):
            vs, _ = _vendors_from(m)
            for v in vs:
                if v not in seen:
                    seen.append(v)
    seen = [v for v in seen if v != HUNT_SOURCE] or seen
    if seen:
        return seen, "the member cases folded into this campaign"
    return [], "no source could be established"


def resolve(alert: dict) -> dict:
    """{vendors, systems, how} — never raises; an unattributable alert says so."""
    try:
        if not isinstance(alert, dict):
            return {"vendors": [], "systems": [dict(UNKNOWN, vendor="—")], "how": "no alert"}
        vendors, how = _vendors_from(alert)
        systems = []
        for v in vendors:
            spec = HUNT_ENGINE if v == HUNT_SOURCE else _SYSTEMS.get(v)
            systems.append(dict(spec, vendor=v) if spec
                           else dict(UNKNOWN, vendor=v,
                                     fidelity=f"`{v}` is emitted by the gateway but is not mapped to a "
                                              f"control class here, so its vantage point is unestablished."))
        if not systems:
            systems = [dict(UNKNOWN, vendor="—")]
        return {"vendors": vendors, "systems": systems, "how": how}
    except Exception as e:                                        # noqa: BLE001
        log.info("[source] resolve failed (%r)", e)
        return {"vendors": [], "systems": [dict(UNKNOWN, vendor="—")], "how": "resolution failed"}


def fired_records(alert: dict) -> list[dict]:
    """What the detector named, including the lake copies of those exact events. A hunt may name
    many ids on one row. Its wider lookback is context only, even when it contains a single control."""
    fired = event_outcome.triggering_events(alert)
    ids = {str(e["event_id"]) for e in fired if e.get("event_id")}
    match = alert.get("hunt_match")
    if isinstance(match, dict) and isinstance(match.get("event_ids"), list):
        ids.update(str(i) for i in match["event_ids"] if i)
    look = [e for e in alert.get("contributing_events") or [] if isinstance(e, dict) and e.get("event_id")
            and str(e["event_id"]) in ids and (not e.get("tenant_id") or e["tenant_id"] == alert.get("tenant_id"))]
    return [x for e in fired + look for x in event_outcome.records(e)]


def names_no_host(rec) -> bool:
    """Whether the record comes from a source that writes no host by its nature — a cloud or IdP control plane, an
    API server: its contract states why `hostname` stays empty (`NORMALISATION`) instead of the field it is read
    from. A synthesised detection owns no source, so it is read off the events it fired on (`fired_records`).
    False where any of them names its machine, and where none says what wrote it."""
    rec = rec if isinstance(rec, dict) else {}
    own = [v for v in (_own_vendor(d) for d in record_docs(rec)) if v]
    wrote = own or [v for v in (_own_vendor(d) for d in fired_records(rec)) if v]
    return bool(wrote) and all(isinstance(NORMALISATION.get(v, {}).get("hostname"), str) for v in wrote)


def detection_sources(alert: dict) -> dict:
    """The controls behind this detection. Unlike `resolve`, which can inventory all controls
    nearby, this is the attribution for the origin, report and member timeline."""
    try:
        if alert.get("campaign") or str(alert.get("alert_type") or "").upper() == "CAMPAIGN":
            by = {s["vendor"]: s for m in alert.get("campaign_member_alerts") or [] if isinstance(m, dict)
                  for s in detection_sources(m)["systems"] if s["vendor"] != "—"}
            if by:
                return {"vendors": list(by), "systems": list(by.values()), "how": "the detections it joins"}
        if _own_vendor(alert) not in ("", HUNT_SOURCE):
            return resolve(alert)
        got = resolve({"contributing_events": fired_records(alert)})
        if got["vendors"]:
            return dict(got, how="the events it fired on")
        look = [e for e in alert.get("contributing_events") or [] if isinstance(e, dict)
                and (not e.get("tenant_id") or e["tenant_id"] == alert.get("tenant_id"))]
        return dict(got, around=resolve({"contributing_events": look})["vendors"])
    except Exception as e:                                        # noqa: BLE001
        log.info("[source] detection attribution failed (%r)", type(e).__name__)
        return dict(resolve({}), how="UNKNOWN (could not read the detection)")


def _vendor_verdict(alert: dict) -> bool:
    """A detector consuming a control's telemetry does not inherit its verdict or fidelity."""
    if alert.get("campaign") or str(alert.get("alert_type") or "").upper() == "CAMPAIGN":
        return False
    pillar = event_outcome.pillar(alert)
    return pillar == "vendor_verdict" or (not pillar and str(alert.get("rule_id") or "").startswith("vendor-verdict:"))


def summary_md(alert: dict) -> str:
    """The Summary section uses the same controls as the opening origin block."""
    r = detection_sources(alert)
    systems = r["systems"]
    lead = " · ".join(f"**{s['system']}**" + (f" (`{s['vendor']}`)" if s.get("vendor") not in ("—", None) else "")
                      for s in systems)
    parts = [f"**Reported by:** {lead}",
             f"_Source determined from {r['how']}._"]
    rows = ["| Control | Vantage point | Kill-chain phase |", "|---|---|---|"]
    for s in systems:
        rows.append(f"| {s['system']} | {s['vantage']} | {s['phase']} |")
    parts.append("\n".join(rows))
    if _vendor_verdict(alert):
        for s in systems:
            if s["system"] != UNKNOWN["system"]:
                parts.append(f"**{s['system']} vendor alert:** {s['fidelity']}")
    elif event_outcome.is_hunt(alert):
        parts.append(HUNT_ENGINE["fidelity"])
    else:
        parts.append("Verify what the detector matched. A control supplying logs may have issued no alert of its own.")
    if len(systems) > 1:
        parts.append("Check that independent records describe the same action before claiming corroboration.")
    return "\n\n".join(parts)


def control_label(alert: dict) -> str:
    """A compact 'which control' label for a table cell — "EDR / XDR (`crowdstrike`)", "+N" when
    more than one, "" when nothing resolves. The full picture is in summary_md; this is for the
    per-member Source column of a campaign timeline."""
    named = [s for s in detection_sources(alert)["systems"] if s.get("system") not in (UNKNOWN["system"], None)]
    if not named:
        return ""
    s = named[0]
    lbl = str(s["system"])
    if s.get("vendor") not in ("—", None, ""):
        lbl += f" (`{s['vendor']}`)"
    return lbl + (f" +{len(named) - 1}" if len(named) > 1 else "")


def for_kira(alert: dict) -> dict:
    """Compact form for the orchestrator's plan input — same facts, no markdown."""
    r = detection_sources(alert)
    return {"vendors": r["vendors"], "determined_from": r["how"],
            "controls": [{"system": s["system"], "vantage": s["vantage"], "phase": s["phase"],
                          "triage_note": s["fidelity"] if _vendor_verdict(alert) else "Verify the detector's match."}
                         for s in r["systems"]],
            "multiple_controls": len(r["systems"]) > 1}
