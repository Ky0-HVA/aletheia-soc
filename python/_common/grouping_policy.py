"""Every bounded number that decides whether alerts become one case or many, read by the bridge, iris-mcp's queue and
Kira's link-group rows, is a field of `GroupingPolicy`; no process reads one from its environment. Every
table of names that decides it by matching (L2) is a field of its `tables`, a pattern only in a closed form compiled
here. Nothing loads a policy from outside yet: `current()` is
`DEFAULT` unless a caller binds another (`bound`, the replay and the tests). `rev` names a policy by its content;
every grouping decision records it (`decision_stamp`, PL-M2).
"""
from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import math
import re
from collections.abc import Mapping
from types import MappingProxyType

ACTOR_KINDS = ("user_key", "user_name", "src_ip", "session_id")
ENTITY_KINDS = ("user_key", "user_name", "session_id", "src_ip", "dst_ip", "hostname")
EFFECTS = ("merge", "miss", "load")


@dataclasses.dataclass(frozen=True)
class Param:
    """One L1 field: its type, default, bounds, unit, what a change of it moves (`effect`), the direction that lets
    fewer alerts end in a case of their own (`loosens`: "up" or "down"), what it replaced and who reads it."""
    name: str
    type: type
    default: object
    min: float
    max: float
    unit: str
    effect: str
    loosens: str
    replaced: str
    read_by: str
    playbook: str
    what: str
    min_exclusive: bool = False
    keys: tuple = ()
    fallback: str = ""


SCHEMA: tuple = (
    Param("case_max_age_days", int, 90, 1, 365, "days", "miss", "down", "env CASE_MAX_AGE_DAYS",
          "bridge, per alert (`_age_over`)", "§3.1 step 1",
          "a non-hunt alert older than this opens no case; at 0 every alert a day old was dropped"),
    Param("dedup_bucket_s", int, 600, 60, 86400, "s", "merge", "up", "env BRIDGE_DEDUP_BUCKET_S (1 of 3 uses)",
          "bridge, per alert (`_dedup_key`, `_fold_duplicate`, `_dedup_link`, `_group_join`, `_companion`, `_fanned`)",
          "§3.3, §3.8",
          "the event-time bucket a duplicate, a shared source's link group and its fan-out are keyed on; a backfill "
          "replayed in seconds still merges nothing far apart in event time"),
    Param("spray_window_s", int, 600, 60, 86400, "s", "merge", "up", "env BRIDGE_DEDUP_BUCKET_S (2 of 3 uses)",
          "bridge, per tried-only alert (`_dedup_tried_key`)", "§3.3 D1",
          "the event-time window a source's tried accounts are counted in for `dedup_spray_min`"),
    Param("worm_p2_window_s", int, 600, 60, 86400, "s", "load", "up", "env BRIDGE_DEDUP_BUCKET_S (3 of 3 uses)",
          "bridge, when a group forms (`_group_seat` stores when it closes; `_group_open`, `_group_settling` read that)",
          "§3.6, §3.8",
          "how long from its first member a link group takes members, a shared source's (§3.8) and a worm's victims' "
          "(§3.6) alike: a worm victim joins only inside it and before its leader's run, and a worm's victims' group "
          "with no P1 member holds its leader's run for all of it; the group's records live `dedup_ttl_s`, at least "
          "this"),
    Param("dedup_ttl_s", int, 3600, 1800, 7 * 86400, "s", "merge", "up", "env BRIDGE_DEDUP_TTL_S",
          "bridge, per alert (TTL of the dedup, spray, link-group and companion records it writes); Flink "
          "ThreatScoreJob, per vendor detection and host (`VendorIocAlerts.Settings.windowSeconds`)", "§3.3",
          "how long a case stays foldable as a duplicate and a group's records live; the gap after which a vendor "
          "detection's next document on a host opens a window of its own; at least two of Flink's refreshes "
          "(`refreshSeconds`), which tell of the repeats it holds"),
    Param("dedup_spray_min", int, 5, 2, 100, "accounts", "merge", "down", "code constant DEDUP_SPRAY_MIN",
          "bridge, per tried-only alert (`_dedup_spray`)", "§3.3 D1",
          "distinct accounts one source must try in its spray window before they are read as one sprayer's guesses"),
    Param("swarm_min_cases", int, 10, 2, 1000, "cases", "merge", "down", "env BRIDGE_SWARM_MIN_CASES",
          "bridge, per refused detection (`_swarm_step`)", "§3.5",
          "open cases of one refused signature in one window that form a swarm incident"),
    Param("swarm_window_s", int, 1800, 60, 86400, "s", "merge", "up", "env BRIDGE_SWARM_WINDOW_S",
          "bridge, per refused detection (`_swarm_key`, `_swarm_step`)", "§3.5", "the event-time window of a swarm"),
    Param("campaign_ttl_s", int, 86400, 3600, 30 * 86400, "s", "merge", "up", "env CAMPAIGN_TTL_S",
          "bridge, per escalated alert and per refused detection (`camp:ent` index, `_swarm_step`, `_form_incident`, "
          "`_retire_markers`)", "§3.2, §3.4, §3.5",
          "how long a value's cases (`camp:ent`), a swarm's members and an incident's marker are remembered: the burst "
          "threshold counts only cases this recent, a swarm forms only of them, and a detection on a marker this old "
          "is still absorbed; at least `swarm_window_s`, or a swarm's window outlives its members' index"),
    Param("campaign_chain_ttl_s", int, 30 * 86400, 3 * 86400, 90 * 86400, "s", "merge", "up",
          "env CAMPAIGN_CHAIN_TTL_S",
          "bridge, per escalated alert, per new case and per sweep (`camp:entL` track index, `camp:host`, "
          "`camp:mach`, `case:*` records)", "§3.4, §3.6, §3.7, §3.8",
          "how long a case's track, host, machine and group records are remembered: the actor track and the "
          "component walk reach only cases this recent, and a host or machine link only cases indexed this recently; "
          "at least incident_keys.WINDOW_S (72 h), the window every fold and link reads, and at least "
          "`campaign_ttl_s`"),
    Param("campaign_threshold", int, 3, 2, 1000, "cases", "merge", "down", "env CAMPAIGN_THRESHOLD",
          "bridge, per escalated alert (`_threshold_for`)", "§3.4",
          "the burst threshold of an actor kind `campaign_threshold_by_kind` does not name"),
    Param("campaign_threshold_by_kind", dict, MappingProxyType({"src_ip": 2, "user_key": 2, "user_name": 2}), 2, 1000,
          "cases", "merge", "down", "env CAMPAIGN_THRESHOLD_BY_KIND", "bridge, per escalated alert (`_threshold_for`)",
          "§3.4", "the burst threshold of each actor kind; a host or a destination only links (§3.7)",
          keys=ACTOR_KINDS, fallback="campaign_threshold"),
    Param("campaign_chain_threshold", int, 2, 2, 100, "cases", "merge", "down", "env CAMPAIGN_CHAIN_THRESHOLD",
          "bridge, per escalated alert (`_maybe_campaign_component`)", "§3.4 C1",
          "live cases an actor track must hold before its shape is read"),
    Param("campaign_same_tactic_min", int, 3, 2, 100, "cases", "merge", "down", "env CAMPAIGN_SAME_TACTIC_MIN",
          "bridge, per component (`_campaign_decision`)", "§3.4 C1",
          "cases in one tactic across a track that make a focused assault"),
    Param("campaign_bucket_by_kind", dict, MappingProxyType({"user_key": 60, "user_name": 60, "session_id": 60,
                                                             "src_ip": 12, "dst_ip": 12, "hostname": 12}),
          2, 1000, "cases", "merge", "up", "env CAMPAIGN_COMPONENT_MAX_BUCKET_BY_KIND",
          "bridge, per escalated alert (`_shared_value`, `_component_ctx`)", "§3.2 G2",
          "the cases a value of each kind may sit on before it is shared, no actor to merge on: a credential is the "
          "actor and fills its own intrusion (campaign_blackcat: 148 of 148 events as one account), an address or a "
          "host is where unrelated traffic converges; at 1 every value two cases share is shared, and nothing "
          "merges on that kind",
          keys=ENTITY_KINDS, fallback="component_max_bucket"),
    Param("component_max_bucket", int, 12, 2, 1000, "cases", "merge", "up", "env CAMPAIGN_COMPONENT_MAX_BUCKET",
          "bridge, per escalated alert (`_shared_value`, `_component_ctx`)", "§3.2 G2",
          "the cap of a kind `campaign_bucket_by_kind` does not name"),
    Param("component_max_hops", int, 4, 1, 10, "hops", "merge", "up", "env CAMPAIGN_COMPONENT_MAX_HOPS",
          "bridge, per escalated alert (`_component_ctx`)", "§3.4", "how far the case-entity walk reaches"),
    Param("component_max_cases", int, 25, 2, 1000, "cases", "merge", "up", "env CAMPAIGN_COMPONENT_MAX_CASES",
          "bridge, per escalated alert (`_window_read`, `_component_ctx`, `_host_judge`, `_host_rival`, "
          "`_outbreak_step`, `_actor_incidents`, `_apart_hold`, `_make_full`)", "§3.2 G4, §3.4, §3.6, §3.7",
          "the cases of one value read in its window, nearest first: a component walk, a host's or a machine's links, a "
          "rival for G4, another hand before a worm; past it, a rival may be unread, so G4 and the worm's test refuse "
          "the merge and the rest is not linked (counted `link_over_cap`); a larger one refuses fewer merges; at or "
          "under `campaign_link_max` a value's nearest links are not all read; at 0 nothing in a window was read"),
    Param("link_all_scan", int, 2000, 3, 100000, "cases", "load", "down", "env CAMPAIGN_LINK_ALL_SCAN",
          "bridge, per sweep (`_link_all_sweep`, `_link_all`)", "§3.7",
          "a machine's newest cases in the window the sweep reads for an incident with impact's links, the consumer "
          "reading `component_max_cases`; a smaller one makes fewer links on a target, so more cases stay in their "
          "link group (`_group_target_held`); at or under `component_max_cases` the consumer's read counts as the "
          "sweep's and the rest is never linked"),
    Param("absorb_index_max", int, 64, 16, 1024, "entities", "merge", "up", "env CAMPAIGN_ABSORB_INDEX_MAX",
          "bridge, per absorbed detection (`_absorb_index_plan`)", "§3.2",
          "entities an incident indexes, its own first, then those of the detections it absorbed; one alert gives at "
          "most 5 (`incident_keys.entities`), an incident founded on three cases up to 15, and at or under what it "
          "holds already it indexes none it absorbed, so a later detection on them is never absorbed"),
    Param("campaign_link_max", int, 5, 1, 50, "incidents", "load", "down",
          "env CAMPAIGN_LINK_MAX (bridge and iris_enrich's GROUP_ROW_INCIDENTS)",
          "bridge, per new case (`_host_step`, `_link_same_host`, `_machine_meet`, `_link_actor`; `_handle` weighs a "
          "group member's row by `group_incidents_chars`); every process that builds a link-group row "
          "(`iris_enrich.case_group`, `group_incidents_chars`)", "§3.7, §3.8",
          "the incidents nearest in event time a case links to per value and a group row lists; a smaller one makes "
          "fewer links on a target and narrower rows, so more cases fit their group's room and are read in its "
          "leader's run; at 0 no weak link was made"),
    Param("link_all_batch", int, 20, 1, 500, "links", "load", "down", "env CAMPAIGN_LINK_ALL_BATCH",
          "bridge, per new case and per sweep (`_host_step`, `_make_full`, `_link_all_sweep`)", "§3.7",
          "links an incident with impact makes on the consumer per alert, the sweep the rest; a link made now is one "
          "a later case's target holds when it asks to join a link group (`_group_target_held`), so a smaller one "
          "leaves more cases in their group until the sweep"),
    Param("link_group_settle_s", int, 90, 1, 3600, "s", "load", "up", "env BRIDGE_LINK_GROUP_SETTLE_S (1 of 2 uses)",
          "bridge, per sweep (`_group_settling`)", "§3.8",
          "quiet a shared source's link group needs before its leader runs"),
    Param("worm_p1_settle_s", int, 90, 1, 3600, "s", "load", "up", "env BRIDGE_LINK_GROUP_SETTLE_S (2 of 2 uses)",
          "bridge, per sweep (`_group_settling`)", "§3.6",
          "quiet a worm's victims' group holding a P1 member needs before its leader runs"),
    Param("age_p3_s", int, 4 * 3600, 60, 7 * 86400, "s", "load", "up", "env PQ_AGE_P3_S",
          "iris-mcp, per queue read (`case_state.age`, `case_state.queue`); the bridge's sweep reads the band "
          "(`_group_settling`, dispatch)", "§5, §3.6",
          "waiting this long in P3 moves a case to P2; a sooner P1 ends a worm's victims' group's wait for its "
          "whole window and runs its leader sooner, so fewer victims are read in that run"),
    Param("age_p2_s", int, 2 * 3600, 60, 7 * 86400, "s", "load", "up", "env PQ_AGE_P2_S",
          "iris-mcp, per queue read (`case_state.age`, `case_state.queue`); the bridge's sweep reads the band "
          "(`_group_settling`, dispatch)", "§5, §3.6",
          "waiting this long more in P2 moves it to P1, with the same effect on a worm's victims' group"),
    Param("swarm_lane_every", int, 5, 2, 100, "slots", "load", "up", "env BRIDGE_SWARM_LANE_EVERY",
          "bridge, per sweep (`priority.swarm_turn`; `_swarm_report`, `/health` say it)", "§3.5",
          "the swarm lane takes one free Kira slot in this many; a larger one holds a refused-only case's run "
          "longer, and a link group it leads takes members until that run (`_group_open`); at 1 the lane takes "
          "every slot"),
    Param("swarm_lane_per_hour", int, 2, 1, 60, "runs", "load", "down", "env BRIDGE_SWARM_LANE_PER_HOUR",
          "bridge, per sweep (`priority.swarm_turn`; `_swarm_report`, `/health` say it)", "§3.5",
          "swarm-lane runs an hour ahead of impact work, at most; a smaller one holds a refused-only case's run "
          "longer, with the same effect; at 0 the lane never ran ahead of impact work"),
)
FIELDS = {p.name: p for p in SCHEMA}

_LETTERS = "abcdefghijklmnopqrstuvwxyz"
_SEPARATORS = "-_."
MAX_ENTRIES, MAX_NAME, MAX_TERMS, MAX_TERM = 256, 64, 32, 32
MIN_TERM = {"contains": 3, "token": 2, "starts": 3, "first": 2, "last": 2}
ORDINARY_HOSTS = ("ws-alice01", "fin-ws07", "acme-ws-085442", "laptop-bob", "pc-0042", "srv01", "app01", "web01",
                  "db-report2", "build-agent-3", "kiosk12", "hr-nb-114", "desktop-7h2k1lq", "win-3ab4c5d6e7f",
                  "laptop-4f2k9", "johns-macbook-pro")
ORDINARY_ACCOUNTS = ("alice", "bob.smith", "j.doe", "mallory", "erin_k", "sofia.v.sokolov", "svc_backup", "ops-team")


@dataclasses.dataclass(frozen=True)
class Table:
    """One L2 table: its kind, default, what a change of it moves (`effects`), the directions of change ("add",
    "remove") that let fewer alerts end in a case of their own (`loosens`) and those in which an entry can make a MERGE
    the table today does not (`merge_if`), each read at the use sites `read_by` names."""
    name: str
    kind: str
    default: tuple
    effects: tuple
    loosens: tuple
    merge_if: tuple
    replaced: str
    read_by: str
    playbook: str
    what: str
    ordered: bool = False


@dataclasses.dataclass(frozen=True)
class HostPattern:
    """A shared-host name pattern, data only: on the lower-cased name, a `contains` term anywhere; a `starts` term after
    a non-letter or at the start; a `token` term between non-letters, digits after it included in the match.
    `search` is the one compiled matcher, built with this object and gone with it."""
    label: str
    contains: tuple = ()
    starts: tuple = ()
    token: tuple = ()

    def __post_init__(self):
        alts = [re.escape(t) for t in self.contains] + [rf"(?<![a-z]){re.escape(t)}" for t in self.starts]
        if self.token:
            alts.append(rf"(?<![a-z])(?:{'|'.join(re.escape(t) for t in self.token)})\d*(?![a-z])")
        object.__setattr__(self, "_rx", re.compile("|".join(alts)))

    def search(self, name: str) -> str:
        """The part of lower-cased `name` this pattern matches first, "" when none."""
        m = self._rx.search(name)
        return m.group(0) if m else ""


@dataclasses.dataclass(frozen=True)
class AccountPattern:
    """An account-name pattern, data only: the bare name, split on `-`, `_` and `.`, begins with a `first` term or ends
    with a `last` term after a separator. `search` is the one compiled matcher, built with this object."""
    label: str
    first: tuple = ()
    last: tuple = ()

    def __post_init__(self):
        sep = re.escape(_SEPARATORS)
        alts = []
        if self.first:
            alts.append(rf"^(?:{'|'.join(re.escape(t) for t in self.first)})(?:$|[{sep}])")
        if self.last:
            alts.append(rf"[{sep}](?:{'|'.join(re.escape(t) for t in self.last)})$")
        object.__setattr__(self, "_rx", re.compile("|".join(alts)))

    def search(self, name: str) -> str:
        m = self._rx.search(name)
        return m.group(0) if m else ""


_PATTERN = {"host_patterns": (HostPattern, ("contains", "starts", "token"), ORDINARY_HOSTS),
            "account_patterns": (AccountPattern, ("first", "last"), ORDINARY_ACCOUNTS)}
_FORM = {"names": re.compile(r"[^\x00-\x1f\x7f]{1,64}"), "detections": re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}"),
         "tactics": re.compile(r"TA\d{4}"), "techniques": re.compile(r"T\d{4}(?:\.\d{3})?"),
         "roles": re.compile(r"[a-z][a-z_]{1,63}"), "host_patterns": re.compile(r"[a-z][a-z0-9-]*[a-z0-9]"),
         "account_patterns": re.compile(r"[a-z][a-z0-9]*")}

TABLES: tuple = (
    Table("no_one", "names", ("-", "admin", "administrator", "anonymous logon", "daemon", "defaultaccount", "ec2-user",
                              "guest", "iusr", "local service", "localsystem", "network service", "nobody",
                              "nt authority\\local service", "nt authority\\network service", "nt authority\\system",
                              "root", "system", "ubuntu", "wdagutilityaccount", "www-data"),
          ("merge", "load"), ("add", "remove"), ("add", "remove"), "incident_keys.NO_ONE",
          "bridge and iris-mcp, per alert (`incident_keys.person`: `entities`, `actors`, the dedup actor set, the "
          "split's actor set); bridge, per worm victim (`_worm_evidence`)", "§3.2 G1, §3.3 D1, §3.6",
          "an account no one person is: never an actor; added, a case's actor set narrows, so two duplicates may fold "
          "(D1); removed, the name is a merge key"),
    Table("service_accounts", "names", ("ansible", "apache", "azureuser", "backup", "backupexec", "deploy", "deployer",
                                        "docker", "elastic", "ftp", "ftpuser", "git", "gitlab-runner", "httpd",
                                        "jenkins", "mssqlsvc", "mysql", "nagios", "nginx", "oracle", "postgres",
                                        "scanner", "sccm", "service", "splunk", "sqlservice", "sqlsvc", "svc",
                                        "svc-backup", "svc_backup", "svc_sccm", "svc_sql", "svc_veeam", "test",
                                        "tomcat", "user", "vagrant", "veeam", "www", "zabbix"),
          ("merge", "load"), ("add", "remove"), ("remove",),
          "incident_keys.SERVICE_ACCOUNTS and env CAMPAIGN_SERVICE_ACCOUNTS",
          "bridge, per actor (`incident_keys.account_weak`), per infection edge (`_infection_edge`, O1), per worm "
          "victim (`_worm_evidence`)", "§3.2 G1, §3.6 O1",
          "a default service account, shared by machines: linked on, never merged on, no worm's proof; added, a "
          "victim's detection naming it joins its worm's group"),
    Table("generic_values", "names", ("0.0.0.0", "1.0.0.1", "1.1.1.1", "127.0.0.1", "149.112.112.112", "8.8.4.4",
                                      "8.8.8.8", "9.9.9.9", "::1", "localhost"),
          ("merge",), ("add", "remove"), ("add", "remove"), "incident_keys.GENERIC (with `case_literals.NOT_A_VALUE`, "
          "which stays code)", "bridge and iris-mcp, per alert (`incident_keys.entities`); bridge, per address "
          "(`_address_binding`, `_reaches_in`)", "§3.2 G1",
          "a value every host shares (loopback, a public resolver): never a value a case is joined on"),
    Table("shared_host_names", "host_patterns", (
        HostPattern("jump host", contains=("jump", "bastion"), starts=("jmp",)),
        HostPattern("mail server", contains=("mail", "exch", "smtp"), token=("owa", "mx")),
        HostPattern("remote desktop or terminal server",
                    contains=("citrix", "xenapp", "xendesktop", "termsrv", "terminal", "storefront", "rdgw", "rdweb"),
                    token=("rds", "rdsh", "ts", "ctx", "vdi", "wvd", "avd")),
        HostPattern("file server", contains=("fileserv",),
                    token=("dfs", "fs", "nas", "file", "filer", "files", "filers")),
        HostPattern("proxy or load balancer", contains=("proxy", "squid", "haproxy"),
                    token=("nginx", "waf", "f5", "lb", "alb", "elb")),
        HostPattern("VPN gateway", contains=("vpn", "fortigate", "globalprotect", "anyconnect"),
                    token=("asa", "gpgw", "gp-gw"))),
          ("merge", "load"), ("add", "remove"), ("remove",), "cep_iris_bridge.app._SHARED_HOST_NAMES",
          "bridge, per host (`_shared_host`: `_source_weak`, `_dedup_shared_source`, the outbreak's O1, `_host_step`)",
          "§3.2 G1, §3.6 O1, §3.8",
          "a host many people's sessions cross, by its name: its address is no actor and no worm's victim; added, its "
          "fan-out forms a link group"),
    Table("shared_roles", "roles", ("domain_controller", "jump_host"), ("merge", "load"), ("add", "remove"),
          ("remove",), "cep_iris_bridge.app._SHARED_ROLES", "bridge, per host (`_shared_host`)", "§3.2 G1, §14.23 D4",
          "a crown-jewel role (`crown_jewels.ROLES`) whose host every session crosses, read as `shared_host_names`"),
    Table("noise_techniques", "techniques", ("T1046",), ("merge",), ("add", "remove"), ("add", "remove"),
          "cep_iris_bridge.app._NOISE_TECHNIQUES", "bridge, per alert and incident (`_outside_noise`, "
          "`_noise_incident`: `_host_step`, `_host_rival`, `_outbreak_step`)", "§3.7, §14.23 K0′",
          "a scan technique: from the internet, noise linked and never folded; an incident of noise is no rival hand "
          "(G4), so adding one can let an outbreak fold"),
    Table("noise_detections", "detections", ("aletheia-ad-src-auth-failures", "password_spray"), ("merge",),
          ("add", "remove"), ("add", "remove"), "cep_iris_bridge.app._NOISE_DETECTIONS",
          "bridge, per alert (`_outside_noise`, `_account_tried`: D1's actor set, G2, a swarm's actors)",
          "§3.3 D1, §3.7", "a detection of guessed accounts: from the internet, noise; its account is the one tried, "
          "so a source's spray folds (D1)"),
    Table("admin_account", "account_patterns", (
        AccountPattern("administrator's account", first=("adm", "admin", "administrator", "root"),
                       last=("adm", "admin")),),
          ("merge",), ("remove",), ("remove",), "cep_iris_bridge.app._ADMIN_ACCOUNT",
          "bridge, per infection edge (`_infection_edge`, O1)", "§3.6 O1",
          "an administrator's account by its name: its remote service is no worm's infection edge"),
    Table("impact_tactics", "tactics", ("TA0040", "TA0006"), ("load",), ("remove",), (),
          "cep_iris_bridge.app._IMPACT_TACTICS", "bridge, per link (`_signs`: `_link_weight`, `_weights`, "
          "`_companion`, `_act_seen`)", "§3.7, §3.8 (decision 15a)",
          "the stages whose sign on a linked case may affect impact, taking a member out of its group; the first named "
          "is the one a link's weight says", ordered=True),
    Table("state_change", "techniques", ("T1489", "T1529", "T1543", "T1569", "T1112", "T1562"), ("load",),
          ("add", "remove"), (), "cep_iris_bridge.app._STATE_CHANGE",
          "bridge, per link (`_signs`, `_group_reweigh`, `_companion`, `_act_seen`)", "§3.7, §3.8 (decision 15b)",
          "techniques that change a machine's state: a sign only with an identity of its own, and a group's companion "
          "pattern when one identity does them on two of its targets; the first one an alert names is the one a "
          "link's weight says", ordered=True),
)
TABLE_FIELDS = {t.name: t for t in TABLES}


@dataclasses.dataclass(frozen=True)
class Tables:
    no_one: frozenset
    service_accounts: frozenset
    generic_values: frozenset
    shared_host_names: tuple
    shared_roles: frozenset
    noise_techniques: frozenset
    noise_detections: frozenset
    admin_account: tuple
    impact_tactics: tuple
    state_change: tuple


def _table_value(t: Table, v):
    """The frozen value of table `t` from a document's entries (validated)."""
    if t.kind in _PATTERN:
        cls, lists, _ordinary = _PATTERN[t.kind]
        return tuple(x if isinstance(x, cls) else cls(label=x["label"], **{k: tuple(x.get(k) or ()) for k in lists})
                     for x in v)
    return tuple(v) if t.ordered else frozenset(v)


def _table_doc(t: Table, v) -> list:
    """Table `t`'s entries as a document holds them: sets sorted, an ordered table and patterns as given."""
    if t.kind in _PATTERN:
        lists = _PATTERN[t.kind][1]
        return [{"label": x.label, **{k: list(getattr(x, k)) for k in lists if getattr(x, k)}} for x in v]
    return list(v) if t.ordered else sorted(v)


def _table_problems(t: Table, v) -> list:
    where = f"tables.{t.name}"
    if not isinstance(v, (list, tuple, set, frozenset)) or isinstance(v, (str, bytes)):
        return [f"{where} is {v!r}: a list of entries wanted"]
    entries = list(v)
    if not entries:
        return [f"{where} is empty: a table is changed entry by entry, never emptied"]
    if len(entries) > MAX_ENTRIES:
        return [f"{where} has {len(entries)} entries, over {MAX_ENTRIES}"]
    bad = []
    if t.kind not in _PATTERN:
        for e in entries:
            if not isinstance(e, str) or not _FORM[t.kind].fullmatch(e):
                bad.append(f"{where} entry {e!r} is no {t.kind[:-1]} ({_FORM[t.kind].pattern})")
            elif t.kind == "names" and (e != e.strip().lower()):
                bad.append(f"{where} entry {e!r} is not lower-case and trimmed: it would never match")
        if len(set(map(str, entries))) != len(entries):
            bad.append(f"{where} names an entry twice")
        return bad
    cls, lists, ordinary = _PATTERN[t.kind]
    labels = []
    for i, x in enumerate(entries):
        at = f"{where}[{i}]"
        if isinstance(x, cls):
            x = {"label": x.label, **{k: list(getattr(x, k)) for k in lists}}
        if not isinstance(x, Mapping):
            bad.append(f"{at} is {x!r}: a pattern is {{label, {', '.join(lists)}}}, never an expression")
            continue
        extra = sorted(set(x) - {"label", *lists}, key=str)
        if extra:
            bad.append(f"{at} has {extra}: a pattern is {{label, {', '.join(lists)}}}, never an expression")
        label = x.get("label")
        if not isinstance(label, str) or not label.strip() or len(label) > MAX_NAME:
            bad.append(f"{at} label {label!r} is not a name of 1 to {MAX_NAME} characters")
        labels.append(label)
        terms = 0
        for k in lists:
            got = x.get(k) or []
            if isinstance(got, str) or not isinstance(got, (list, tuple)):
                bad.append(f"{at}.{k} is {got!r}: a list of terms wanted")
                continue
            terms += len(got)
            for term in got:
                if not isinstance(term, str) or not (MIN_TERM[k] <= len(term) <= MAX_TERM) \
                        or not _FORM[t.kind].fullmatch(term):
                    bad.append(f"{at}.{k} term {term!r} is not {MIN_TERM[k]} to {MAX_TERM} characters of "
                               f"{_FORM[t.kind].pattern}")
            if len(set(map(str, got))) != len(got):
                bad.append(f"{at}.{k} names a term twice")
        if not terms or terms > MAX_TERMS:
            bad.append(f"{at} has {terms} terms: 1 to {MAX_TERMS}")
        if bad:
            continue
        built = cls(label=label, **{k: tuple(x.get(k) or ()) for k in lists})
        hit = [n for n in ordinary if built.search(n)]
        if hit:
            bad.append(f"{at} matches {hit}, names it must not match: it would take ordinary "
                       f"{'machines' if cls is HostPattern else 'people'}")
    if len(set(map(str, labels))) != len(labels):
        bad.append(f"{where} names a label twice")
    return bad


@dataclasses.dataclass(frozen=True)
class GroupingPolicy:
    case_max_age_days: int
    dedup_bucket_s: int
    spray_window_s: int
    worm_p2_window_s: int
    dedup_ttl_s: int
    dedup_spray_min: int
    swarm_min_cases: int
    swarm_window_s: int
    campaign_ttl_s: int
    campaign_chain_ttl_s: int
    campaign_threshold: int
    campaign_threshold_by_kind: MappingProxyType
    campaign_chain_threshold: int
    campaign_same_tactic_min: int
    campaign_bucket_by_kind: MappingProxyType
    component_max_bucket: int
    component_max_hops: int
    component_max_cases: int
    absorb_index_max: int
    campaign_link_max: int
    link_all_batch: int
    link_all_scan: int
    link_group_settle_s: int
    worm_p1_settle_s: int
    age_p3_s: int
    age_p2_s: int
    swarm_lane_every: int
    swarm_lane_per_hour: int
    tables: Tables

    def __post_init__(self):
        for p in SCHEMA:
            if p.type is dict and isinstance(getattr(self, p.name), Mapping):
                object.__setattr__(self, p.name, MappingProxyType(dict(getattr(self, p.name))))
        if not isinstance(self.tables, Tables):
            raise TypeError(f"a policy's tables are a Tables, not {type(self.tables).__name__}")


def from_dict(doc: dict) -> GroupingPolicy:
    """A policy from a document of every field and every table; ValueError naming every problem `validate` finds.
    What is validated is a copy, the one the policy keeps."""
    if isinstance(doc, Mapping):
        doc = {k: dict(v) if isinstance(v, Mapping) else v for k, v in doc.items()}
    problems = validate(doc)
    if problems:
        raise ValueError("; ".join(problems))
    tables = Tables(**{t.name: _table_value(t, doc["tables"][t.name]) for t in TABLES})
    return GroupingPolicy(**{p.name: doc[p.name] for p in SCHEMA}, tables=tables)


def as_dict(policy: GroupingPolicy) -> dict:
    out = {p.name: (dict(v) if isinstance(v := getattr(policy, p.name), MappingProxyType) else v) for p in SCHEMA}
    out["tables"] = {t.name: _table_doc(t, getattr(policy.tables, t.name)) for t in TABLES}
    return out


def replace(policy: GroupingPolicy, **changes) -> GroupingPolicy:
    """`policy` with `changes`, checked whole: ValueError naming every problem."""
    return from_dict(dict(as_dict(policy), **changes))


def _number(p: Param, v, where: str) -> list:
    if isinstance(v, bool) or not isinstance(v, (int, float) if p.type is float else int):
        return [f"{where} is {v!r} ({type(v).__name__}): {p.type.__name__ if p.type is not dict else 'int'} wanted"]
    if isinstance(v, float) and not math.isfinite(v):
        return [f"{where} is {v!r}: a finite number wanted"]
    low = v <= p.min if p.min_exclusive else v < p.min
    if low or v > p.max:
        return [f"{where} is {v!r}, outside {'(' if p.min_exclusive else '['}{p.min}, {p.max}]"]
    return []


def validate(policy) -> list:
    """Every problem of `policy` (a `GroupingPolicy` or a document of its fields), each named; [] when it holds."""
    doc = as_dict(policy) if isinstance(policy, GroupingPolicy) else policy
    if not isinstance(doc, dict):
        return [f"a grouping policy is a mapping of its fields, not {type(doc).__name__}"]
    bad = [f"{k} is no grouping parameter" for k in sorted(set(doc) - set(FIELDS) - {"tables"}, key=str)]
    bad += [f"{k} is missing" for k in [*FIELDS, "tables"] if k not in doc]
    tables = doc.get("tables")
    if "tables" in doc and not isinstance(tables, Mapping):
        bad.append(f"tables is {tables!r}: a mapping of table to entries wanted")
    elif isinstance(tables, Mapping):
        bad += [f"tables.{k} is no grouping table" for k in sorted(set(tables) - set(TABLE_FIELDS), key=str)]
        bad += [f"tables.{k} is missing" for k in TABLE_FIELDS if k not in tables]
        for t in TABLES:
            if t.name in tables:
                bad += _table_problems(t, tables[t.name])
    for p in SCHEMA:
        if p.name not in doc:
            continue
        v = doc[p.name]
        if p.type is not dict:
            bad += _number(p, v, p.name)
        elif not isinstance(v, Mapping):
            bad.append(f"{p.name} is {v!r}: a mapping of kind to count wanted")
        else:
            bad += [f"{p.name} names {k!r}, not one of {list(p.keys)}" for k in v if k not in p.keys]
            for k in sorted((k for k in v if k in p.keys), key=str):
                bad += _number(p, v[k], f"{p.name}[{k}]")
    def num(k):
        v = doc.get(k)
        return v if isinstance(v, int) and not isinstance(v, bool) else None
    ttl = num("dedup_ttl_s")
    for w in ("dedup_bucket_s", "spray_window_s", "worm_p2_window_s"):
        if ttl is not None and num(w) is not None and doc[w] > ttl:
            bad.append(f"{w} {doc[w]} is longer than dedup_ttl_s {ttl}: its records would end inside the window")
    for long, short, strict, why in _ORDERED:
        a, b = num(long), num(short)
        if a is not None and b is not None and (a <= b if strict else a < b):
            bad.append(f"{long} {a} is {'not over' if strict else 'under'} {short} {b}: {why}")
    return bad


_ORDERED = (
    ("campaign_ttl_s", "swarm_window_s", False, "a swarm's window would outlive its members' index"),
    ("campaign_chain_ttl_s", "campaign_ttl_s", False, "a case's track would end before the burst index it feeds"),
    ("component_max_cases", "campaign_link_max", False, "a value's nearest links would not all be read"),
    ("link_all_scan", "component_max_cases", True, "the consumer's read would count as the sweep's, and the rest of "
                                                   "a machine's cases would never be linked"),
)


def _effective(policy: dict, p: Param) -> dict:
    if p.type is not dict:
        return {"": policy[p.name]}
    return {k: policy[p.name].get(k, policy[p.fallback]) for k in p.keys}


def classify(old, new) -> list:
    """One entry per changed field or table: `{"param", "old", "new", "change", "effect", "merge"}`, a table's with
    its `added` and `removed` entries. `change` is "loosens" when it lets fewer alerts end in a case of their own
    (merged, absorbed, kept out, dropped, or read in another case's run) for any kind, "tightens" when it only lets
    more, "neutral" when no kind's value moves (a mapping naming a kind at its fallback's value, a table reordered).
    `merge`: the change can make a MERGE that `old` does not (a table by its `merge_if`).
    Each field is judged alone on `old`; a dict field per kind on the value each kind takes, `old`'s fallback for a
    kind it does not name."""
    a = as_dict(old) if isinstance(old, GroupingPolicy) else dict(old)
    b = as_dict(new) if isinstance(new, GroupingPolicy) else dict(new)
    out = []
    for p in SCHEMA:
        if a.get(p.name) == b.get(p.name):
            continue
        ea, eb = _effective(a, p), _effective(dict(a, **{p.name: b[p.name]}), p)
        moves = {(1 if eb[k] > ea[k] else -1) for k in ea if eb[k] != ea[k]}
        if not moves:
            change = "neutral"
        else:
            loose = 1 if p.loosens == "up" else -1
            change = "loosens" if loose in moves else "tightens"
        out.append({"param": p.name, "old": a.get(p.name), "new": b.get(p.name), "change": change,
                    "effect": p.effect, "merge": p.effect == "merge" and change == "loosens"})
    ta, tb = a.get("tables") or {}, b.get("tables") or {}
    for t in TABLES:
        ea, eb = _entries(t, ta.get(t.name)), _entries(t, tb.get(t.name))
        if ea == eb and _table_doc(t, _table_value(t, ta.get(t.name) or ())) == \
                _table_doc(t, _table_value(t, tb.get(t.name) or ())):
            continue
        added, removed = sorted(eb - ea, key=str), sorted(ea - eb, key=str)
        moved = {d for d, got in (("add", added), ("remove", removed)) if got}
        out.append({"param": f"tables.{t.name}", "old": ta.get(t.name), "new": tb.get(t.name),
                    "change": "loosens" if moved & set(t.loosens) else "tightens" if moved else "neutral",
                    "effect": ", ".join(t.effects), "merge": bool(moved & set(t.merge_if)), "added": added,
                    "removed": removed})
    return out


def _entries(t: Table, v) -> set:
    """Table `t`'s entries as a set to compare: a name or a code, or one term of one pattern `(label, list, term)`."""
    if t.kind not in _PATTERN:
        return set(v or ())
    lists = _PATTERN[t.kind][1]
    return {(x.label, k, term) for x in _table_value(t, v or ()) for k in lists for term in getattr(x, k)}


SCHEMA_ID = "grouping-policy/v3"


def rev(policy: GroupingPolicy) -> str:
    """Content alone decides it, so a policy has one revision in every process
    and two policies never share one; TypeError for anything but a `GroupingPolicy`. Kept on the object it names."""
    if not isinstance(policy, GroupingPolicy):
        raise TypeError(f"a revision is of a GroupingPolicy, not {type(policy).__name__}")
    held = policy.__dict__.get("_rev")
    if held:
        return held
    text = json.dumps({"schema": SCHEMA_ID, "fields": as_dict(policy)}, sort_keys=True, separators=(",", ":"),
                      allow_nan=False)
    got = "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()
    object.__setattr__(policy, "_rev", got)
    return got


DEFAULT = from_dict({**{p.name: p.default for p in SCHEMA},
                     "tables": {t.name: _table_doc(t, _table_value(t, t.default)) for t in TABLES}})
_ACTIVE = DEFAULT


def current() -> GroupingPolicy:
    """The policy in force in this process."""
    return _ACTIVE


@contextlib.contextmanager
def bound(policy: GroupingPolicy):
    """`policy` in force in this process for the block; TypeError for anything but a `GroupingPolicy`, ValueError
    naming every problem when it does not validate."""
    global _ACTIVE
    if not isinstance(policy, GroupingPolicy):
        raise TypeError(f"a grouping policy is bound as a GroupingPolicy, not {type(policy).__name__}")
    problems = validate(policy)
    if problems:
        raise ValueError("; ".join(problems))
    prev, _ACTIVE = _ACTIVE, policy
    try:
        yield policy
    finally:
        _ACTIVE = prev




@dataclasses.dataclass(frozen=True)
class L0Invariant:
    """One L0 code-only grouping invariant: visible on the Portal policy surface as read-only (`readonly_reason`)."""
    path: str
    playbook_ref: str
    effects: tuple
    readonly_reason: str
    what: str


@dataclasses.dataclass(frozen=True)
class L3FactKind:
    """One L3 tenant fact kind: per-tenant structured context (`scripts/tenant-facts.py`), never a global threshold."""
    path: str
    kind: str
    store: str
    playbook_ref: str
    effects: tuple
    what: str


L0_INVARIANTS: tuple = (
    L0Invariant("l0.tenant_boundary", "§1, §3.2 G0", ("merge", "load"),
                "code invariant: alerts never merge, link or share state across tenant_id; requires PR + deploy gate",
                "tenant isolation precedes every dedup, fold, link and state query"),
    L0Invariant("l0.hunt_alert_separation", "§2.2", ("merge",),
                "code invariant: scheduled hunt cases (kind=hunt) and real-time detection cases never merge",
                "scheduled batch findings and streaming detections stay on distinct lifecycles"),
    L0Invariant("l0.host_or_dst_never_actor", "§3.2 G1", ("merge",),
                "code invariant: hostname and dst_ip are targets where sessions converge — they link, never merge",
                "a shared target never folds unrelated actors into one case"),
    L0Invariant("l0.actor_continuity", "§3.2 G3", ("merge",),
                "code invariant: an incident absorbs or folds a case only when an actor key connects them",
                "every automatic merge rests on shared actor identity"),
    L0Invariant("l0.rival_hand_veto", "§3.2 G4", ("merge",),
                "code invariant: a rival actor on the same target in the window vetoes merge and links instead",
                "concurrent distinct hands on one host stay separate incidents"),
    L0Invariant("l0.fold_order_and_apart", "§3.1, §4.2", ("merge",),
                "code invariant: dedup -> absorb -> outbreak -> swarm -> campaign -> link; keep_apart vetoes every fold",
                "deterministic evaluation order and permanent human keep-apart override"),
    L0Invariant("l0.evidence_gated_split", "§4.1", ("merge",),
                "code invariant: Kira splits a case only on cited distinct actors in stored evidence",
                "no split without stored row citations"),
    L0Invariant("l0.containment_human_only", "§1, §6", ("load",),
                "code invariant: grouping, priority and agents never isolate hosts or disable accounts",
                "containment stays human-owned [Response] tasks"),
    L0Invariant("l0.no_silent_drop", "§3.1", ("miss",),
                "code invariant: every received alert leaves a durable case_alert state and decision_stamp",
                "no alert vanishes without a recorded state"),
    L0Invariant("l0.closed_pattern_forms", "§14.31 A", ("merge",),
                "code invariant: L2 host and account matchers accept only bounded closed-form term lists, never regex",
                "prevents runaway patterns from matching ordinary hosts or people"),
    L0Invariant("l0.dual_use_lifecycle_floor", "§3.1, §14.3", ("miss", "merge"),
                "code invariant: service restarts, process kills and CI/CD runner lifecycle triggers keep a case (P3 floor) and never drop to P4 or auto-FP, unless a known-environment entry declares that activity and a check confirmed it apart from the alert",
                "retains dual-use operational triggers so downstream CI/CD or persistence chains link back to their trigger"),
)

L3_FACT_KINDS: tuple = (
    L3FactKind("l3.crown_jewel_host", "crown_jewel_host", "crown_jewels", "§3.2 G1, §14.23 D4", ("merge", "load"),
               "tenant crown-jewel host role declaration (domain controller, jump host, database, PKI)"),
    L3FactKind("l3.crown_jewel_account", "crown_jewel_account", "crown_jewels", "§3.2 G1", ("merge", "load"),
               "tenant privileged or tier-0 account declaration"),
    L3FactKind("l3.crown_jewel_subnet", "crown_jewel_subnet", "crown_jewels", "§3.2 G1", ("load",),
               "tenant critical network segment declaration"),
    L3FactKind("l3.known_scanner", "known_scanner", "known_environment", "§14.3, §3.1", ("miss", "merge"),
               "authorized vulnerability or asset scanner verified by confirm checks"),
    L3FactKind("l3.scheduled_job", "scheduled_job", "known_environment", "§14.3", ("miss",),
               "known recurring administration or backup task verified on stored rows"),
    L3FactKind("l3.admin_jump_path", "admin_jump_path", "known_environment", "§14.3, §3.2 G1", ("merge", "load"),
               "declared bastion or administrative jump path for a tenant"),
    L3FactKind("l3.shared_nat_egress", "shared_nat_egress", "known_environment", "§3.2 G1", ("merge",),
               "shared NAT or egress address that represents a site rather than one person"),
    L3FactKind("l3.partner_cidr", "partner_cidr", "known_environment", "§14.3", ("miss", "merge"),
               "declared partner or vendor address range"),
    L3FactKind("l3.maintenance_window", "maintenance_window", "known_environment", "§14.3", ("miss",),
               "declared bounded change window for a tenant"),
    L3FactKind("l3.service_account", "service_account", "known_environment", "§3.2 G1, §3.6 O1", ("merge", "load"),
               "tenant-specific non-human service account linked rather than merged as a person"),
    L3FactKind("l3.log_source_inventory", "log_source_inventory", "log_sources", "§14.8, §14.24", ("load",),
               "per-tenant collected telemetry sources deciding BLIND vs NO_LOGS vs TESTED_NEGATIVE"),
)


def portal_fields() -> list[dict]:
    """Every SOP field across layers L0..L3 as `PolicyFieldMeta` dictionaries for the SOC Portal UI form."""
    default_doc = as_dict(DEFAULT)
    out: list[dict] = []
    for inv in L0_INVARIANTS:
        out.append({
            "path": inv.path, "layer": "L0", "kind": "invariant", "unit": "invariant",
            "bounds": None, "effects": list(inv.effects), "loosens": [],
            "tenant": False, "playbook_ref": inv.playbook_ref,
            "readonly_reason": inv.readonly_reason, "what": inv.what,
        })
    for p in SCHEMA:
        bounds: dict = {"min": p.min, "max": p.max}
        if p.min_exclusive:
            bounds["min_exclusive"] = True
        if p.keys:
            bounds["keys"] = list(p.keys)
            bounds["fallback"] = p.fallback
        kind = "dict[int]" if p.type is dict else ("float" if p.type is float else "int")
        out.append({
            "path": p.name, "layer": "L1", "kind": kind, "unit": p.unit,
            "bounds": bounds, "effects": [p.effect], "loosens": [p.loosens],
            "tenant": False, "playbook_ref": p.playbook,
            "default": default_doc[p.name], "read_by": p.read_by, "what": p.what,
        })
    for t in TABLES:
        t_bounds: dict = {"min": 1, "max": MAX_ENTRIES}
        if t.ordered:
            t_bounds["ordered"] = True
        out.append({
            "path": f"tables.{t.name}", "layer": "L2", "kind": t.kind, "unit": "entries",
            "bounds": t_bounds, "effects": list(t.effects), "loosens": list(t.loosens),
            "merge_if": list(t.merge_if), "tenant": False, "playbook_ref": t.playbook,
            "default": default_doc["tables"][t.name], "read_by": t.read_by, "what": t.what,
        })
    for fk in L3_FACT_KINDS:
        out.append({
            "path": fk.path, "layer": "L3", "kind": fk.kind, "unit": "tenant_fact",
            "bounds": None, "effects": list(fk.effects), "loosens": [],
            "tenant": True, "store": fk.store, "playbook_ref": fk.playbook_ref, "what": fk.what,
        })
    return out


def portal_schema() -> dict:
    """Single-source JSON contract of the Alert Grouping & Triage SOP (`grouping-policy/v3`) for Portal UI & gates."""
    from _common import sop_dag

    return {
        "domain": "sop",
        "schema_id": SCHEMA_ID,
        "default_rev": rev(DEFAULT),
        "default_policy": as_dict(DEFAULT),
        "pattern_forms": {
            "raw_regex_allowed": False,
            "max_entries": MAX_ENTRIES,
            "max_name_len": MAX_NAME,
            "max_terms_per_pattern": MAX_TERMS,
            "max_term_len": MAX_TERM,
            "min_term_len": dict(MIN_TERM),
            "host_patterns": {"keys": ["contains", "starts", "token"], "ordinary_guards": list(ORDINARY_HOSTS)},
            "account_patterns": {"keys": ["first", "last"], "ordinary_guards": list(ORDINARY_ACCOUNTS)},
        },
        "fields": portal_fields(),
        "decision_dag": sop_dag.portal_dag(),
    }
