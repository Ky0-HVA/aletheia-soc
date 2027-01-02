<div align="center">

# Aletheia SOC

### Unmasking the Threat. Proving the Truth.

<sub><i>Aletheia</i> (ἀλήθεια) is the Greek word for truth: that which is no longer hidden.</sub>

**A self-hosted security operations platform for enterprises, with AI investigators.** It joins a modern streaming data
stack (**Redpanda + Flink CEP + ClickHouse**) with the structured method of intelligence analysis (**an ACH hypothesis
matrix + Forward Prediction**). Three AI agents investigate each case on your own GPU. People decide the response.

[![License: BSL 1.1](https://img.shields.io/badge/license-BSL%201.1-0ea5e9?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/version-v0.1-f59e0b?style=flat-square)](CHANGELOG.md)

[Requirements](docs/REQUIREMENTS.md) · [Architecture](docs/ARCHITECTURE.md) · [Operations](docs/OPERATIONS.md) · [Connect Wazuh](docs/WAZUH.md)

</div>

---

## What it does

Logs arrive from Wazuh, HTTPS, syslog or S3 and are normalised to OCSF. Sigma rules, event correlation, behaviour
baselines, threat intelligence and scheduled hunts look for attacks in them. Related alerts are folded into one case in
DFIR-IRIS, and the agents test an attack hypothesis against a harmless one, quoting the log lines each answer rests on.

### A streaming stack and an analyst's method, in one platform

| | What it is | What it gives an investigation |
|---|---|---|
| **Redpanda** | one replayable stream of every event | detection, search and archive all read the same events |
| **Flink CEP** | event correlation with memory, by the time the event happened | a chain of small steps across minutes or hours becomes one alert |
| **ClickHouse** | the last 7 days, and the whole Iceberg lake behind it | the agents and the hunts query the raw log lines themselves |
| **ACH hypothesis matrix** | analysis of competing hypotheses: two to four explanations of the case, at least one of them harmless, each with what would refute it | code adds up what the collected log lines say for and against every explanation and sets the verdict: true positive, false positive or "needs review". The model's word alone never rules an attack out |
| **Forward Prediction** | from the furthest ATT&CK stage the case reached, the stages that usually come next | they steer the in-depth investigation and rank the tests still open, and the report says which were seen, not seen or not answered. In an undecided case, the log line an attack would leave next is looked for again for about six hours, and one that arrives late reopens the investigation |

History can speak for the harmless explanation ("this was seen here before"); it can never rule the attack out. Forward
Prediction asks the next question: it is a table of usual sequences, never evidence and never an automatic action.

### Who it is for

An enterprise that runs its own security team and has to keep its logs, and the AI that reads them, on its own
hardware: because it is regulated, or because it will not send telemetry to a cloud model. An analyst opens a case that
is already investigated, with the log lines its findings rest on, and can read back every step the agents took.

### What you can rely on

- **Your data stays on your host.** The models run locally. Nothing leaves for AI processing unless you set a backup
  model server, and online threat-intelligence lookups are off until you add their keys.
- **It recommends, you act.** It never isolates a machine, blocks an address or kills a process.
- **It says what it could not read.** A missing log source is reported as unknown, never as clean.

## Quick start

You need one Linux host: Ubuntu 24.04 or Arch Linux, 12 CPU threads, 64 GB of RAM, a 1 TB SSD, and an NVIDIA card with
32 GB (or a 16 GB and an 8 GB card). A host of 40 GB of RAM and a 500 GB disk with one 32 GB card runs the `small` size: set
`HOST_SIZE=small` and `CEPH_OSD_SIZE=50G` in step 2. `make scan` checks yours and only reads. Run everything as your own user, on that host.

```bash
# 1. Get the code; install Docker, the NVIDIA driver and Helm. Exit code 3: reboot, then run it again.
#    When it is done, log out and in once.
git clone <this repository's URL> aletheia-soc && cd aletheia-soc
sudo infrastructure/scripts/host-prereqs.sh

# 2. Set INTAKE_TLS_NAMES (this host's name or address, as log senders reach it) and AI_LAYOUT.
#    With two cards, also set the two *_GPU keys from `nvidia-smi -L`.
cp k8s/00-base/site.env.example k8s/00-base/site.env
nano k8s/00-base/site.env

# 3. Compare the host with what the layout needs. Expect "Selected layout: ... FITS".
make scan

# 4. Install; the first run downloads about 27 GB. Expect "Aletheia UP".
#    If it stops, fix what it names and run it again.
make up
```

`make up` generated every password into `k8s/00-base/secrets.yaml`, and nothing can recreate them. **Back that file up
outside this directory.**

### Prove that it works

```bash
export KUBECONFIG=$HOME/.kube/config
make smoke-test SETUP=1
```

It sends a few harmless events through the real intake and reads them back at every stage, down to the alerts. Expect
`Verdict: PASS`. Some minutes later the first case appears, on the host `atomic-smoke-<run>`.

Then let it work an incident:

```bash
make incident-test
```

It sends the log events of two attacks and of one harmless piece of administrator's work, waits up to an hour, and reports
for each the alert, the case, what the agents concluded and how long it took. The attacks must end as true positives and
the harmless work must not. Nothing runs on any host: only log lines are sent.

### Open it

```bash
# The password of the DFIR-IRIS user "admin", then the addresses of the web interfaces.
kubectl -n aletheia get secret aletheia-credentials -o jsonpath='{.data.iris-admin-password}' | base64 -d; echo
make port-forward
```

`make port-forward` listens on the host's Tailscale address, or on 127.0.0.1 when there is none. In the second case, run
`ssh -L 8443:127.0.0.1:8443 <host>` on your workstation first. Open the `dfir-iris` address it prints and accept its
self-signed certificate.

### Review Cases in the optional SOC Portal

Build the [read-only SOC Portal](soc-portal/README.md) separately for a dashboard, Case and alert review,
evidence and the access log. It requires an eligible SOC user and a private listener. The default installation
leaves the Portal disabled. Use DFIR-IRIS for changes to Cases.

## Connect real data

| Source | Guide |
|---|---|
| Wazuh, as a log source or as the platform's EDR | [docs/WAZUH.md](docs/WAZUH.md) |
| Your own tenant, and anything that posts JSON lines over HTTPS | [A tenant of your own](docs/OPERATIONS.md#a-tenant-of-your-own) |
| Syslog, an S3 bucket, another Kubernetes cluster | [Log sources](docs/OPERATIONS.md#log-sources) |

**Before you expose it:** the intake's ports answer on every address of the host, and this release sets up no firewall.
Allow only your log senders to reach 30443 (HTTPS) and 30614 (syslog over TLS). Port 30514, syslog **without
encryption**, is closed; open it with `INTAKE_PLAIN_SYSLOG=1` only for a device that cannot do TLS, over a network you
trust.

## How it works

```mermaid
flowchart LR
  S[Wazuh · HTTPS · syslog · S3] --> I[Intake] --> N[Normaliser<br/>OCSF] --> B[(Redpanda)]
  B --> D[Flink<br/>Sigma · correlation · UEBA · threat intel]
  B --> E[(ClickHouse<br/>last 7 days)]
  D --> L[(Iceberg lake)]
  E --> H[Scheduled hunts]
  L --> H
  D --> C[Case bridge]
  H --> C
  C --> R[DFIR-IRIS case]
  R --> A[AI agents<br/>Kira · TORA · VERA]
  A --> R
```

| Agent | What it does |
|---|---|
| **Kira** | plans the investigation from the case and its playbook |
| **TORA** | runs the queries it is given and reports what matched and what was not checked |
| **VERA** | investigates in depth, weighs the hypotheses and writes the report |

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) follows a log line through every part.

## AI models and where they run

Every model runs on your own GPU, in one of two inference engines:

- [**Ollama**](https://github.com/ollama/ollama) serves every model of the `single` and `dual` layouts, and the small
  models of `dual-basalt`.
- [**Basalt**](https://github.com/jesdga95/basalt) serves the reasoning model of `dual-basalt`. It keeps part of a 32 GB
  mixture-of-experts model in the host's memory, so the model runs on a 16 GB card.

| `AI_LAYOUT` | Cards | Kira and VERA: planning, reasoning, reports | TORA: triage | Embeddings |
|---|---|---|---|---|
| `single` (default) | one of 32 GB | qwen3:14b on Ollama | qwen2.5:7b-instruct on Ollama | bge-m3 on Ollama |
| `dual` | 16 GB and 8 GB | qwen3:14b on Ollama | qwen2.5:7b-instruct on Ollama | bge-m3 on Ollama |
| `dual-basalt` | a 16 GB RTX 50-series card and 8 GB | Qwen4-35B-A3B on Basalt | qwen2.5:7b-instruct on Ollama | bge-m3 on Ollama |

Versions, sizes and licenses are in [Requirements](docs/REQUIREMENTS.md#ai-layouts-and-models).

## Measured capacity

| | RTX 5070 Ti (16 GB) + RTX 3060 Ti (8 GB) | RTX 5090 (32 GB) |
|---|---|---|
| Layout | `dual-basalt`: Qwen4-35B-A3B on Basalt | `single`: qwen3:14b on Ollama |
| Cases investigated an hour | **17.2** | not measured yet |
| Minutes an investigation takes | 5.8 median; nine in ten within 6.9 | not measured yet |
| Reasoning model, tokens a second per call | 168 | not measured yet |
| Tokens a case, read and written | 179,857 and 49,407 | not measured yet |
| Events a second it keeps up with | not measured yet | not measured yet |

The first column is 140 cases in 8.1 hours of work on 1 and 2 January 2027, simulated attacks and the host's own alerts,
1.8 in work at once on average, on a 16-core Ryzen 9 5950X with 64 GB of RAM. Three runs in December 2026, of 122 to 233 cases
on the same cards, gave 15.4 to 18.1 cases an hour over the whole run. The two columns run different models on different
engines, so they compare two ways to run the platform, not two cards.

Measure your own host with the same ruler:

```bash
# Cases an hour, minutes a case, tokens: reads the last 24 hours and writes nothing.
# On a new host, SEND=10 first sends ten rounds of the incident test and waits for them.
make benchmark-cases

# The event rate it keeps up with: 5 minutes at each rate until something falls behind.
# It stores up to 2.25 million harmless test events, which the vault keeps for a year.
make benchmark-eps
```

A rate counts only when the intake took it, the recent-events table and the lake hold every event of it, neither the
table's writer nor any Flink job was falling behind, and it raised no alert. A trial of 750 events goes first.

## Run it and fix it

| To | Run |
|---|---|
| See whether everything is up | `make status`, `make verify-deploy` |
| Find where logs stop | `make debug-dataflow` |
| Collect everything for a deeper look (read-only) | `make debug-all > debug.txt` |
| Bring back one service, after an edit or a fault | `make rebuild APP=<name>` |
| Rebuild and restart all of the platform's own services | `make refresh-images` |
| Test how it works an incident | `make incident-test` |
| Measure what this hardware gives | `make benchmark-cases`, `make benchmark-eps` |
| Re-apply one layer, keeping its data | `make deploy-streaming`, `deploy-pipeline`, `deploy-flink-jobs`, `ai-apply` |
| Check an edited rule or configuration, offline | `make gates` |
| Stop, keeping the data | `make teardown`, then `make up` |

When something does not give its result, see [When something is wrong](docs/OPERATIONS.md#when-something-is-wrong).
`make help` lists every command.

## What it is not

- **Not highly available.** One node runs everything, and the lake has one copy.
- **Not for managed Kubernetes yet.** `make up` sets up K3s on the host it runs on. Amazon EKS is not supported in this
  release.
- **Not an automatic responder.** Containment stays with your team and your tools.
- **Event search.** Use ClickHouse for raw events. Portal filters apply to the loaded records.

## License

Aletheia SOC is licensed under the [Business Source License 1.1](LICENSE): production use is allowed for your own
organization; offering it to third parties as a hosted or managed security service is not. Each version converts to the
Apache License 2.0 four years after its release. Third-party components and data keep their own licenses, listed in
[NOTICE](NOTICE).
