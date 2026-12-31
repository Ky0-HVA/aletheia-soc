# Changelog

## v0.1 — 2026-10-13

First public release of Aletheia SOC, a single-node, self-hosted AI SOC platform: log intake and OCSF
normalization, Sigma, CEP, threat-score, UEBA and threat-intel detection in Flink plus scheduled
hunts, campaign correlation into DFIR-IRIS cases, and three cooperating AI agents running on a local GPU.

### Ingestion and normalization
- OCSF mappers for Windows/Sysmon and Linux auditd/Falco (via Wazuh), Suricata, Check Point and
  PAN-OS, IIS/SharePoint W3C, Microsoft 365, Google Workspace, vCenter/ESXi, CloudTrail and Okta.
- Three intake paths: an HTTPS push API, syslog (over TLS, or in clear for a device that has none) and S3 pull.
- Wrapped and nested records are unwrapped before mapping; large records are kept whole; an
  unparseable line is counted, never dropped silently.
- Severity comes from the vendor's own severity field. Ingest time and event time are kept apart,
  so backfilled history can be hunted without opening stale live cases.
- Every event belongs to an explicit tenant; untagged sources land in a visible default tenant.

### Detection
- Sigma rules matched in Flink on the normalised OCSF event, Flink CEP, a composite threat score, UEBA,
  a security product's own verdicts and offline threat intelligence, plus scheduled hunts over the lake.
- CEP enforces every rule condition, matches a burst once and resumes from committed offsets.
- Hunts deduplicate on event time, ship with a benign near-miss they must not fire on, and ignore
  the platform's own agent queries.
- UEBA baselines each identity's normal logon behaviour.
- Threat intelligence works offline from bundled lists and never sends internal addresses out.
- The composite threat score names every contributor; severity follows the asset (crown jewels).
- The platform watches itself: the ClickHouse query log (every read of the recent-events table and the
  lake), runtime security, Kubernetes audit and the AI reasoning ledger each feed hunts.

### Cases and correlation
- One incident, one case: duplicates fold before a case opens; campaign umbrellas follow an
  intrusion across hosts and never merge on ubiquitous values (shared accounts, resolvers, sensors).
- Folding moves members' tasks, evidence and notes to the umbrella with a full trail.
- Every case opens workable without the agents: behaviour-based title, the raw triggering log, the
  detection with ATT&CK and kill-chain stage, pivot queries and an IR checklist.
- Case state lives in the platform's own store and survives restarts; the investigation queue is
  ordered by priority band, then by age.

### AI agents
- Kira plans, TORA runs exactly the queries it is given, VERA investigates. A plan may only name
  entities in the case's own entity table.
- Playbooks are code-run checks (network, endpoint, web, identity, email, cloud); every detection
  declares its playbook, and no check on a concluded case is left without a status.
- Every leading hypothesis is given a test that could refute it; a conclusion must cite the log
  lines it rests on; "checked, found nothing" is kept apart from "never checked".
- A refused query is handed back with its reason and revised once.
- A prompt-injection guard scans log-derived text at the prompt boundary without altering evidence.
- Prompts are never cut: what does not fit is left out whole and named.
- The LLM router keeps per-lane circuit breakers and refuses a model running without GPU memory;
  when no lane can serve, Kira pauses intake instead of failing cases.
- Analysts can reopen a task or ask the agents a question; automation never re-closes a case a
  human reopened. A false-positive ledger produces tuning proposals for review.
- Encoded commands are deobfuscated from the logs (base64, compression and other layers).

### IRIS case management
- DFIR-IRIS 2.4.29: cases, notes, tasks, assets, IOCs and timeline.
- Each agent writes under its own IRIS identity with a per-role tool allowlist.
- Retrieved log rows are attached as evidence files; the Final Incident Report carries the attack
  timeline, ATT&CK map, kill chain and remediation steps.

### Recent events and data lake
- The Vector sink writes every event to the ClickHouse table `soc.events_recent`, kept 7 days by arrival.
- Flink writes every event to Apache Iceberg on S3-compatible storage; ClickHouse reads it through
  the REST catalog. ClickHouse initialization is safe to rerun.
- Compaction, snapshot expiry and per-tenant partitioning; nightly backups fail loudly.

### Tenancy and security
- Agents read the recent-events table and the lake through per-tenant accounts; the server pins the tenant.
- No credential travels on a command line; the operator's secrets file is the only owner of
  credentials.
- Default-deny network policy; agents cannot reach external AI services.

### Operations, verification and troubleshooting
- `make up` installs or updates; `make teardown-all && make up` wipes and reinstalls (the wipe lists what it
  deletes and asks first).
- `make smoke-test` sends a few benign Atomic-style log events through the intake with a tenant's token and reads
  each hop back: the refusal of a push with no token, the intake's decision, the recent-events table, the lake and the alerts
  the catalog proves. Whether a case opens is asynchronous and not checked by default.
- `make intake-status` names what the intake refused; `make debug-dataflow` finds the first broken hop from the
  intake to the bridge; `make debug-all` is the full read-only dump.
- `make help` lists every target, and `make gates` runs the offline content and configuration checks.

### Known limitations
- Single node; one GPU serves every model.
- The Vector VRL transforms keep their comments in this release.
- The per-tenant reader accounts (ClickHouse `agent_reader_<tenant>`) are declared by name in
  `k8s/00-base/secrets.yaml.example`, `k8s/04b-clickhouse` and `k8s/06-ai/mcp-servers.yaml` for
  `sys` and `lab` only. A tenant of your own needs its entries added there before its agents read through
  an account pinned to it.
