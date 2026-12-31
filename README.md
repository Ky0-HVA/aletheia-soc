<div align="center">

# Aletheia SOC

### Unmasking the Threat. Proving the Truth.

<sub><i>Aletheia</i> (ἀλήθεια) is the Greek word for truth: that which is no longer hidden.</sub>

**A self-hosted security operations platform with AI investigators.** It takes in your logs, detects and correlates
attacks, opens cases, and has three AI agents investigate each case on your own GPU. People decide the response.

[![License: BSL 1.1](https://img.shields.io/badge/license-BSL%201.1-0ea5e9?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/version-v0.1-f59e0b?style=flat-square)](CHANGELOG.md)

[Requirements](docs/REQUIREMENTS.md) · [Architecture](docs/ARCHITECTURE.md) · [Operations](docs/OPERATIONS.md) · [Connect Wazuh](docs/WAZUH.md)

</div>

---

## What it does

Logs arrive from Wazuh, HTTPS, syslog or S3 and are normalised to OCSF. Sigma rules, event correlation, behaviour
baselines, threat intelligence and scheduled hunts look for attacks in them. Related alerts are folded into one case in
DFIR-IRIS, and the agents test an attack hypothesis against a harmless one, quoting the log lines each answer rests on.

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

## AI layouts

| `AI_LAYOUT` | Cards | Models |
|---|---|---|
| `single` (default) | one of 32 GB | qwen3:14b, qwen2.5:7b-instruct, bge-m3 |
| `dual` | 16 GB and 8 GB | the same three |
| `dual-basalt` | a 16 GB RTX 50-series card and 8 GB | Qwen4-35B-A3B for reasoning, the two small models beside it |

## Run it and fix it

| To | Run |
|---|---|
| See whether everything is up | `make status`, `make verify-deploy` |
| Find where logs stop | `make debug-dataflow` |
| Collect everything for a deeper look (read-only) | `make debug-all > debug.txt` |
| Bring back one service, after an edit or a fault | `make rebuild APP=<name>` |
| Rebuild and restart all of the platform's own services | `make refresh-images` |
| Test how it works an incident | `make incident-test` |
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
