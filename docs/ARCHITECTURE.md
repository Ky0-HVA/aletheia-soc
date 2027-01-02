# Architecture

Everything runs on one k3s node in the namespace `aletheia`. The deploy applies the layers below in
this order, because each depends on the ones before it.

| Layer | Directory | Components |
|---|---|---|
| P0 base | `k8s/00-base` | Secrets, default-deny NetworkPolicies, NVIDIA runtime class and device plugin, Falco, threat-intel lists |
| P1 storage | `k8s/01-storage` | Ceph RGW (S3, through Rook), Iceberg REST catalog and its PostgreSQL, evidence vault with Object Lock |
| P2 streaming | `k8s/02-streaming` | Redpanda (Kafka API, SCRAM + TLS) |
| P3 pipeline | `k8s/03-pipeline` | Vector intake (TLS, per-source credentials, refusals counted), Vector gateway (OCSF), sink to the ClickHouse recent-events table, node collector. The platform runs no Wazuh manager: a Wazuh, Suricata or syslog source is onboarded through the intake |
| P4 search | `k8s/04b-clickhouse` | ClickHouse: the recent-events table `soc.events_recent` (every event, 7 days by arrival) and the Iceberg lake |
| P5 stream processing | `k8s/05-flink` | Flink: lake sink, Sigma, CEP, threat score, UEBA, vendor verdicts and IOC matches |
| P6 AI | `k8s/06-ai` | DFIR-IRIS, PostgreSQL, Qdrant, Redis, Ollama (and Basalt in the `dual-basalt` layout), agents, MCP tool servers |
| P7–P9 | `k8s/07-feedback`, `k8s/08-hunt-engine`, `k8s/09-cronjobs` | analyst feedback, the tenant registry and the S3 collector, the optional Telegram bot, scheduled hunts, maintenance and backups |

## Data path

1. **Intake.** An HTTPS push API and syslog reach the Vector intake on the host's ports, over the TLS of the
   intake's own CA; port 30514 takes syslog in clear when `INTAKE_PLAIN_SYSLOG=1` opens it, for a device that has no TLS. The intake authenticates each record by its source's credential (a token or a syslog key) and
   the networks the source declared, and the credential, not the record, names the tenant. A refused record is
   counted by reason (`make intake-status`) and goes no further. S3 sources are pulled by the S3 collector. Wazuh
   agents report to your Wazuh manager, whose shipper posts to the intake like any other sender ([WAZUH.md](WAZUH.md)).
2. **Normalisation.** The Vector gateway unwraps each accepted record, maps it to OCSF 1.9 by its vendor and
   publishes it to `soc-events`; a record no mapper understands goes to `soc-unparsed`, a rejected one to
   `soc-dlq`.
3. **Detection.**
   - Flink matches the Sigma rules (`sigma/rules` and the vetted SigmaHQ rules in `sigma/community`, compiled to the OCSF field names) on every normalised event: platform-owned critical rules approved in `detections/registry.yaml` raise alerts immediately, and every matched rule contributes to the entity's threat score.
   - Flink runs CEP rules, a composite threat score and UEBA baselines.
   - Flink raises a security product's own high-severity verdict, and an event whose source or destination
     address is on the bundled offline IOC list, as alerts of their own.
   - The hunt engine runs SQL hunts (`hunts/`) over the lake in ClickHouse.
4. **Recent events and lake.** The Vector sink writes every event to the ClickHouse table `soc.events_recent`,
   which drops a row 7 days after it arrived. Flink writes every event to Apache Iceberg on Ceph RGW; ClickHouse
   reads it through the REST catalog. Agents read both through per-tenant accounts whose tenant is pinned by the
   server.
5. **Cases.** The correlation bridge deduplicates alerts and folds related ones into one campaign
   case, then opens a DFIR-IRIS case that an analyst can work without the agents: raw log, detection,
   ATT&CK mapping, pivot queries and an IR checklist.

## Agents

| Agent | Role | Model |
|---|---|---|
| Kira | plans the investigation from the case and its playbook; only entities in the case's table may be named | qwen3:14b; Qwen4-35B-A3B on Basalt in `dual-basalt` |
| TORA | runs exactly the queries it is given and reports what matched and what was not checked | qwen2.5:7b-instruct |
| VERA | investigates in depth, tests the leading hypothesis against a benign one, writes the report | the same as Kira |

- **Playbooks** (`python/agents/playbooks`) are code-run checks; every check on a concluded case has a
  status.
- **LLM router.** Every model call goes through `python/agents/llm_router.py`. It fits the prompt to
  the model window without cutting values, scans log-derived text for prompt injection, and keeps a
  circuit breaker per lane. It refuses a model that the GPU is not serving.
- **Case state.** The queue (by priority band, then age), folds and conclusions live in ClickHouse
  (`soc_state`).
- **Identities.** Each agent writes to IRIS under its own identity.

## Tenancy

Every event carries `tenant_id`; `sys` holds the platform's own logs. A tenant, its sources and their credentials
are registered with `make tenant-add`, `make tenant-source-add` and `make tenant-credential-issue`; the registry
lives in PostgreSQL and the intake reads it.

Known limitation: the accounts the agents read through (ClickHouse `agent_reader_<tenant>`) are declared by name in the
manifests, for `sys` (the platform's own logs) and `lab` (the test tenant). A tenant of your own ingests and
raises cases without one, but its agents cannot read its logs until you add it:
[A tenant of your own](OPERATIONS.md#a-tenant-of-your-own).

Not in this release: a search UI. The recent-events table and the lake are read through ClickHouse
(`make port-forward`, port 8123) and DFIR-IRIS.
