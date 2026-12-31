# Requirements and components

`make scan` compares your host with these figures; it only reads. The tables are generated from the manifests of this
release.

## A smaller host

`HOST_SIZE=small` in `k8s/00-base/site.env`, with `CEPH_OSD_SIZE=50G`, needs 37.6 GiB of RAM and 446.5 GiB of disk with the
`single` layout, in place of the figures below. It runs two Flink TaskManagers in place of three, reserves 2 GiB for
ClickHouse in place of 4, and keeps 5 GiB for the host in place of 10. Detections, playbooks and models are the same; it takes
fewer events a second. Declare it before the first `make up`: volumes keep the size they were made with. These figures are
computed from the manifests and have not been measured under load. `config/host-sizes.yaml` holds the size.

## Host requirements

<!-- host-requirements:begin -->
<!-- generated from the manifests by the source repository's host-requirements writer, whose gate fails when it is stale: not edited by hand -->
One node runs the whole platform: the same manifests and budgets on every host, the vault kept COMPLIANCE 365 days. Figures from the manifests are requests and limits as declared; a figure marked *allowance* is not measured.

| | Minimum | Recommended | From |
|---|---|---|---|
| CPU | 12 threads | 20 threads | CPU requests 8.8 cores (single layout) / 9.8 (dual), plus 1.6 while `deploy-all` restarts the locally built images (`scripts/cpu-fit.py`, which `make up` runs before it builds). Recommended: half again, an *allowance* for bursts; no full-platform CPU peak has been measured |
| RAM, single layout | 64 GB | 128 GB | requests 38.9 GiB (the object store's 3.1 GiB among them, `config/object-store-budget.yaml`) + 10.0 GiB host, Kubernetes and recovery reserves (`config/lab-capacity.yaml`) = 48.9 GiB. Recommended: every steady limit at once, 91.3 + 10.0 = 101.3 GiB, so no pod meets the kernel's OOM killer before its own limit |
| RAM, dual layout | 64 GB | 128 GB | requests 42.9 GiB (the object store's 3.1 GiB among them, `config/object-store-budget.yaml`) + 10.0 GiB host, Kubernetes and recovery reserves (`config/lab-capacity.yaml`) = 52.9 GiB. Recommended: every steady limit at once, 93.3 + 10.0 = 103.3 GiB, so no pod meets the kernel's OOM killer before its own limit |
| GPU, single layout | one 32 GB card | one 32 GB card | the lane's declared VRAM budget is 30,000 MB (`layouts/single/agent-llm-lanes-cm.yaml`), which the router admits loads against; not yet measured on such a card |
| GPU, dual layout | 16 GB + 8 GB | 16 GB + 12 GB | budgets 15,000 + 7,000 MB (`layouts/dual/`); measured 13,688 of 16,303 MiB (qwen3:14b at 4 parallel slots) and 5,849 of ~7,700 MiB (qwen2.5:7b-instruct 4696 + bge-m3 1153). Recommended: room for a second small model beside TORA's |
| Disk | 1 TB SSD | 1 TB SSD | the sum below on one filesystem: 563.5 GiB with the OSD at its default; recommended 669.9 GiB, room for the OSD at twice its default. An OSD sized for the measured rate adds to both |

Disk, one filesystem (`/` on the host):

| Term | Size | From |
|---|---|---|
| Volumes other than the object store's | 261.0 GiB | the PVC claims under `k8s/` and Redpanda's volume; local-path allocates them as they fill, so these are what each is planned to hold |
| of which the knowledge store | 5.0 GiB | its own Postgres, `knowledge_postgres` in `config/lab-capacity.yaml`: requests 128Mi / 100m, limits 512Mi / 500m, counted in the rows above |
| The object store (lake, vault, backups, Flink checkpoints): one OSD file, allocated in full | `CEPH_OSD_SIZE`, 100.0 GiB by default | `site.env.example`. At the default it holds a 365-day vault while the lake grows by at most 227 MiB a day, all tenants |
| Kubelet floor and one clean-up | 70.0 GiB | `KUBELET_DISK_FREE_MIN` + `KUBELET_DISK_RECLAIM` |
| The OS and packages | 30 GB *allowance* | not measured |
| Container images, Docker's and k3s's copies | 60 GB *allowance* | not measured |
| The three models' weights: qwen3:14b 9.3, qwen2.5:7b-instruct 4.7, bge-m3 1.2 GB | 16 GB *allowance* | the tags' sizes, not a measured store |
| Free for Ceph's monitor | 6% of the filesystem | `mon_data_avail_warn` in `ceph/cluster.yaml` |

Size the OSD from the bytes a day the vault and the hot tier grow by, all tenants (`make debug-all`, section 5b, reports what the OSD holds):

    CEPH_OSD_SIZE ≥ (358 × B_vault + 7 × B_hot + backups + checkpoints) × 1.05 / 0.85

0.85 is Ceph's nearfull ratio, above which it warns, and 1.05 an *allowance* for BlueStore and the RGW index. One OSD, one copy: no redundancy, and a host's root can still remove the file. COMPLIANCE keeps each archive day 365 days from its event time; nothing deletes a day once its lock has lapsed, so after the first year the vault keeps growing by B_vault a day. Growing the OSD later means a second OSD file.
<!-- host-requirements:end -->

The platform was developed on a host with two cards (16 GB and 8 GB). The single-card layout has not been measured on
a 32 GB card: in `make ollama-status`, a model whose PROCESSOR reads `CPU` is not on the GPU.

## AI layouts and models

`AI_LAYOUT` in `k8s/00-base/site.env` chooses one. The models named are the ones the project tested. The project has
not tested any other.

| Layout | Cards | Models |
|---|---|---|
| `single` (default) | one of 32 GB | qwen3:14b (Kira and VERA), qwen2.5:7b-instruct (TORA), bge-m3 (embeddings) |
| `dual` | 16 GB and 8 GB | the same three, reasoning on the larger card |
| `dual-basalt` | a 16 GB RTX 50-series card and 8 GB | Qwen4-35B-A3B-NVFP4 on Basalt for reasoning, the two small models on the other card; downloads a 34.4 GB model pack |

## Components

Every pod the platform runs, the image it runs and the version that image is pinned at.

<!-- components:begin -->
<!-- generated from the manifests by the source repository's components writer, whose gate fails when it is stale: not edited by hand -->
90 containers in 57 workloads, 24 distinct images. `aletheia-soc/*` is built on the host (`make build-agents`); every other image is pulled at the tag shown. k3s itself is not pinned: `make setup-host` installs the stable channel's current release.

| Layer | Pod (workload/container) | Kind | Image | Version | License | Note |
|---|---|---|---|---|---|---|
| base | `falco/falco` | DaemonSet | `falcosecurity/falco` | `0.45.2` | Apache-2.0 |  |
| base | `nvidia-device-plugin/plugin` | DaemonSet | `nvcr.io/nvidia/k8s-device-plugin` | `v0.20.2` | Apache-2.0 |  |
| base | `tls-internal-cert-generator/gen` | Job | `aletheia-soc/tls-toolbox` | `1.34.13` | Apache-2.0 |  |
| base | `vector-intake-tls-issue/issue` | Job | `aletheia-soc/tls-toolbox` | `1.34.13` | Apache-2.0 |  |
| storage | `ceph-bucket-init/init` | Job | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| storage | `iceberg-init/ddl` | Job | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| storage | `iceberg-init/wait-catalog` | Job (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| storage | `iceberg-init/wait-s3` | Job (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| storage | `iceberg-pg/postgres` | StatefulSet | `postgres` | `17.12-alpine` | PostgreSQL |  |
| storage | `iceberg-rest-catalog/auth` | Deployment | `nginx` | `1.30.7-alpine` | BSD-2-Clause |  |
| storage | `iceberg-rest-catalog/catalog` | Deployment | `aletheia-soc/iceberg-rest-catalog` | `1.10.1` | Apache-2.0 |  |
| storage | `iceberg-rest-catalog/wait-pg` | Deployment (init) | `postgres` | `17.12-alpine` | PostgreSQL |  |
| storage | `rook-ceph` | CephCluster (mon, mgr, OSD, RGW) | `quay.io/ceph/ceph` | `v20.2.5` | LGPL-2.1-only OR LGPL-3.0-only |  |
| storage | `rook-ceph-operator` | Deployment (Helm chart rook-release/rook-ceph 1.21.2) | `docker.io/rook/ceph` | `v1.21.2` | Apache-2.0 |  |
| streaming | `redpanda-topic-init/rpk` | Job | `docker.redpanda.com/redpandadata/redpanda` | `v26.2.7` | BUSL-1.1 |  |
| streaming | `redpanda/redpanda` | StatefulSet (Helm chart redpanda/redpanda 26.2.6) | `docker.redpanda.com/redpandadata/redpanda` | `v26.2.7` | BUSL-1.1 |  |
| pipeline | `vector-agent/vector` | DaemonSet | `timberio/vector` | `0.58.0-debian` | MPL-2.0 |  |
| pipeline | `vector-gateway/vector` | Deployment | `timberio/vector` | `0.58.0-distroless-libc` | MPL-2.0 |  |
| pipeline | `vector-gateway/wait-redpanda` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| pipeline | `vector-intake/vector` | Deployment | `timberio/vector` | `0.58.0-distroless-libc` | MPL-2.0 |  |
| pipeline | `vector-sink/vector` | Deployment | `timberio/vector` | `0.58.0-distroless-libc` | MPL-2.0 |  |
| pipeline | `vector-sink/wait-deps` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| ClickHouse | `clickhouse/clickhouse` | Deployment | `clickhouse/clickhouse-server` | `26.8.40.7` | Apache-2.0 |  |
| Flink | `flink-job-submitter/submit` | Job | `flink` | `2.2.1-java17` | Apache-2.0 |  |
| Flink | `flink-job-submitter/wait-jm` | Job (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| Flink | `flink-jobmanager/jobmanager` | StatefulSet | `flink` | `2.2.1-java17` | Apache-2.0 |  |
| Flink | `flink-taskmanager/taskmanager` | StatefulSet | `flink` | `2.2.1-java17` | Apache-2.0 |  |
| Flink | `flink-taskmanager/wait-jm` | StatefulSet (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| AI | `dfir-iris/gen-tls` | Deployment (init) | `aletheia-soc/tls-toolbox` | `1.34.13` | Apache-2.0 |  |
| AI | `dfir-iris/iris` | Deployment | `aletheia-soc/dfir-iris` | `v2.4.29` | LGPL-3.0-only |  |
| AI | `dfir-iris/nginx` | Deployment | `nginx` | `1.30.7-alpine` | BSD-2-Clause |  |
| AI | `dfir-iris/wait-pg` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| AI | `dns-sinkhole/dnsmasq` | Deployment | `docker.io/4km3/dnsmasq` | `2.90-r3` | GPL-2.0-only OR GPL-3.0-only |  |
| AI | `iris-mcp/server` | Deployment | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| AI | `iris-postgres/postgres` | StatefulSet | `postgres` | `17.12-alpine` | PostgreSQL |  |
| AI | `kira-agent/kira` | Deployment | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| AI | `kira-agent/wait-deps` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| AI | `ollama-heavy/basalt` | Deployment | `aletheia-soc/basalt` | `v0.7.1` | MIT | `dual-basalt` layout |
| AI | `ollama-heavy/ollama` | Deployment | `ollama/ollama` | `0.40.16` | MIT | `dual` layout |
| AI | `ollama-heavy/ollama` | Deployment | `ollama/ollama` | `0.40.16` | MIT | `single` layout |
| AI | `ollama-heavy/pull-model` | Deployment (init) | `ollama/ollama` | `0.40.16` | MIT | `dual` layout |
| AI | `ollama-heavy/pull-model` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only | `dual-basalt` layout |
| AI | `ollama-heavy/pull-model` | Deployment (init) | `ollama/ollama` | `0.40.16` | MIT | `single` layout |
| AI | `ollama-local/ollama` | Deployment | `ollama/ollama` | `0.40.16` | MIT | `dual` layout |
| AI | `ollama-local/ollama` | Deployment | `ollama/ollama` | `0.40.16` | MIT | `dual-basalt` layout |
| AI | `ollama-local/pull-model` | Deployment (init) | `ollama/ollama` | `0.40.16` | MIT | `dual` layout |
| AI | `ollama-local/pull-model` | Deployment (init) | `ollama/ollama` | `0.40.16` | MIT | `dual-basalt` layout |
| AI | `phishing-mcp/server` | Deployment | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| AI | `qdrant/qdrant` | StatefulSet | `qdrant/qdrant` | `v1.19.2` | Apache-2.0 |  |
| AI | `redis/redis` | Deployment | `redis` | `7.4.12-alpine` | LicenseRef-RSALv2 OR SSPL-1.0 |  |
| AI | `soc-data-mcp/server` | Deployment | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| AI | `ti-enrich-mcp/server` | Deployment | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| AI | `tora-agent/tora` | Deployment | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| AI | `tora-agent/wait-deps` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| AI | `vera-agent/vera` | Deployment | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| AI | `vera-agent/wait-deps` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| feedback | `chatops/app` | Deployment | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| feedback | `feedback-collector/app` | Deployment | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| feedback | `knowledge-migrate/migrate` | Job | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| feedback | `knowledge-postgres/postgres` | StatefulSet | `postgres` | `17.12-alpine` | PostgreSQL |  |
| feedback | `s3-collector/collector` | Deployment | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| feedback | `tenant-registry-publisher/publisher` | Deployment | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| hunt engine | `cep-iris-bridge/bridge` | Deployment | `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 |  |
| hunt engine | `cep-iris-bridge/wait-deps` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| hunt engine | `hunt-engine/scheduler` | Deployment | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| hunt engine | `hunt-engine/wait-deps` | Deployment (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| scheduled jobs | `airgap-attestation/probe` | CronJob | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| scheduled jobs | `backup-clickhouse/chdump` | CronJob (init) | `curlimages/curl` | `8.23.0` | curl |  |
| scheduled jobs | `backup-clickhouse/upload` | CronJob | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| scheduled jobs | `backup-iceberg-pg/pgdump` | CronJob (init) | `postgres` | `17.12-alpine` | PostgreSQL |  |
| scheduled jobs | `backup-iceberg-pg/upload` | CronJob | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| scheduled jobs | `backup-iris-files/archive` | CronJob (init) | `curlimages/curl` | `8.23.0` | curl |  |
| scheduled jobs | `backup-iris-files/upload` | CronJob | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| scheduled jobs | `backup-iris-pg/pgdump` | CronJob (init) | `postgres` | `17.12-alpine` | PostgreSQL |  |
| scheduled jobs | `backup-iris-pg/upload` | CronJob | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| scheduled jobs | `backup-knowledge-pg/pgdump` | CronJob (init) | `postgres` | `17.12-alpine` | PostgreSQL |  |
| scheduled jobs | `backup-knowledge-pg/upload` | CronJob | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| scheduled jobs | `backup-qdrant/snap` | CronJob (init) | `curlimages/curl` | `8.23.0` | curl |  |
| scheduled jobs | `backup-qdrant/upload` | CronJob | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| scheduled jobs | `backup-restore-check/fetch` | CronJob (init) | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| scheduled jobs | `backup-restore-check/restore` | CronJob | `postgres` | `17.12-alpine` | PostgreSQL |  |
| scheduled jobs | `ch-querylog-shipper/shipper` | CronJob | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| scheduled jobs | `clickhouse-restore-check/fetch` | CronJob (init) | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |
| scheduled jobs | `clickhouse-restore-check/restore` | CronJob | `clickhouse/clickhouse-server` | `26.8.40.7` | Apache-2.0 |  |
| scheduled jobs | `entity-graph-refresh/refresh` | CronJob | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| scheduled jobs | `iceberg-compaction/submit` | CronJob | `flink` | `2.2.1-java17` | Apache-2.0 |  |
| scheduled jobs | `iceberg-compaction/wait-jm` | CronJob (init) | `busybox` | `1.37` | GPL-2.0-only |  |
| scheduled jobs | `iceberg-janitor/janitor` | CronJob | `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 |  |
| scheduled jobs | `intake-tls-check/check` | CronJob | `aletheia-soc/tls-toolbox` | `1.34.13` | Apache-2.0 |  |
| scheduled jobs | `soc-backups-init/init` | Job | `amazon/aws-cli` | `2.41.1` | Apache-2.0 |  |

Images, each once, with the license each is released under and where its publisher states it (the platform pulls these at deploy time; it does not redistribute them):

| Image | Version | License | Source | Used by |
|---|---|---|---|---|
| `aletheia-soc/agents` | `v0.1.0` | BUSL-1.1 | this project (LICENSE); built by `make build-agents` FROM python:3.11.18-slim (PSF-2.0) | 9 containers |
| `aletheia-soc/basalt` | `v0.7.1` | MIT | Basalt, https://github.com/jesdga95/basalt — docker/basalt builds v0.7.1 FROM nvidia/cuda:13.0.2-runtime-ubuntu24.04 | 1 container |
| `aletheia-soc/dfir-iris` | `v2.4.29` | LGPL-3.0-only | DFIR-IRIS, https://github.com/dfir-iris/iris-web — docker/dfir-iris patches ghcr.io/dfir-iris/iriswebapp_app | 1 container |
| `aletheia-soc/iceberg-rest-catalog` | `1.10.1` | Apache-2.0 | Apache Iceberg, https://github.com/apache/iceberg — docker/iceberg-rest-catalog FROM apache/iceberg-rest-fixture | 1 container |
| `aletheia-soc/python-tools` | `v0.1.0` | BUSL-1.1 | this project (LICENSE); built by `make build-agents` FROM python:3.11.18-slim (PSF-2.0) | 10 containers |
| `aletheia-soc/tls-toolbox` | `1.34.13` | Apache-2.0 | alpine/k8s (kubectl, openssl tools), https://github.com/alpine-docker/k8s — docker/tls-toolbox FROM alpine/k8s | 4 containers |
| `amazon/aws-cli` | `2.41.1` | Apache-2.0 | https://github.com/aws/aws-cli | 10 containers |
| `busybox` | `1.37` | GPL-2.0-only | https://busybox.net | 14 containers |
| `clickhouse/clickhouse-server` | `26.8.40.7` | Apache-2.0 | https://github.com/ClickHouse/ClickHouse | 2 containers |
| `curlimages/curl` | `8.23.0` | curl | https://curl.se/docs/copyright.html | 3 containers |
| `docker.io/4km3/dnsmasq` | `2.90-r3` | GPL-2.0-only OR GPL-3.0-only | dnsmasq, https://thekelleys.org.uk/dnsmasq/doc.html | 1 container |
| `docker.io/rook/ceph` | `v1.21.2` | Apache-2.0 | Rook, https://github.com/rook/rook | 1 container |
| `docker.redpanda.com/redpandadata/redpanda` | `v26.2.7` | BUSL-1.1 | https://github.com/redpanda-data/redpanda — Redpanda Community Edition; enterprise features under the Redpanda Community License | 2 containers |
| `falcosecurity/falco` | `0.45.2` | Apache-2.0 | https://github.com/falcosecurity/falco | 1 container |
| `flink` | `2.2.1-java17` | Apache-2.0 | Apache Flink, https://flink.apache.org | 4 containers |
| `nginx` | `1.30.7-alpine` | BSD-2-Clause | https://nginx.org/LICENSE | 2 containers |
| `nvcr.io/nvidia/k8s-device-plugin` | `v0.20.2` | Apache-2.0 | https://github.com/NVIDIA/k8s-device-plugin | 1 container |
| `ollama/ollama` | `0.40.16` | MIT | https://github.com/ollama/ollama | 8 containers |
| `postgres` | `17.12-alpine` | PostgreSQL | https://www.postgresql.org/about/licence/ | 8 containers |
| `qdrant/qdrant` | `v1.19.2` | Apache-2.0 | https://github.com/qdrant/qdrant | 1 container |
| `quay.io/ceph/ceph` | `v20.2.5` | LGPL-2.1-only OR LGPL-3.0-only | https://github.com/ceph/ceph (COPYING; some parts other licenses) | 1 container |
| `redis` | `7.4.12-alpine` | LicenseRef-RSALv2 OR SSPL-1.0 | https://redis.io/legal/licenses/ — Redis 7.4 and later; 7.2 and earlier were BSD-3-Clause | 1 container |
| `timberio/vector` | `0.58.0-debian` | MPL-2.0 | https://github.com/vectordotdev/vector | 1 container |
| `timberio/vector` | `0.58.0-distroless-libc` | MPL-2.0 | https://github.com/vectordotdev/vector | 3 containers |
<!-- components:end -->
