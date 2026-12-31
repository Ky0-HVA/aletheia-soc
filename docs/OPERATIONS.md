# Operations

Run every command from the repository's directory on the platform's host. `make help` lists all targets with their
parameters. Commands that only read say so in their help.

The `make` targets find the cluster by themselves. For `kubectl` in your own shell, first run
`export KUBECONFIG=$HOME/.kube/config`. The platform runs in the namespace `aletheia`.

## Everyday commands

| Task | Command | Expect |
|---|---|---|
| Is everything up? | `make status` | nothing under "not Running/Completed" |
| Check every workload | `make verify-deploy` | `all rollouts OK` |
| Do logs flow? | `make debug-dataflow` | `Verdict: HEALTHY` |
| What did the intake refuse? | `make intake-status` | no refusals, or senders you know |
| Open the web interfaces | `make port-forward` | a list of addresses; Ctrl-C closes them |
| Follow an AI agent | `make logs-kira`, `make logs-tora`, `make logs-vera` | log lines |

`make port-forward` binds to the host's Tailscale address, or to 127.0.0.1 when there is none. In the second case
reach it from your workstation with `ssh -L 8443:127.0.0.1:8443 <host>`. Some of the interfaces have no login: do not
bind them to a public address.

## Start, stop, update, wipe

| Task | Command | Notes |
|---|---|---|
| Start, or apply a change to the configuration | `make up` | safe to repeat; it never replaces a credential you have |
| Stop, keeping all data | `make teardown` | shows what it stops and asks first; start again with `make up` |
| After a reboot | `make status`, then `make flink-jobs` | the platform starts by itself; four Flink jobs must be running. If not: `make deploy-flink-jobs` |
| Update | `git pull && make up` | back up `k8s/00-base/secrets.yaml` first |
| Is my build the one running? | `make verify-running-code` | names each pod that runs other code |
| Bring back one service | `make rebuild APP=<name>` | builds its image when it is one of ours, applies its layer, restarts it and waits. When it does not come up, it prints the events and last log lines. `iris-mcp` and `cep-iris-bridge` must run one build, so they restart together, and also after a new image for an AI agent; the command names what else it restarted. Without `APP` it lists the names |
| Wipe the platform **and all its data** | `make teardown-all` | lists what it deletes and asks. Images, models and the host setup stay |
| Also undo the host setup | `make teardown-host-full` | removes models and Ceph's disk file too; asks for the host's name |

## Credentials

| Task | Command |
|---|---|
| The file that owns every credential | `k8s/00-base/secrets.yaml`. Keep it private and keep a copy off this host |
| Fill in what is missing, changing nothing else | `make secrets-fill`, then `make secrets` |
| Read the DFIR-IRIS password of user `admin` | `kubectl -n aletheia get secret aletheia-credentials -o jsonpath='{.data.iris-admin-password}' \| base64 -d` |
| Replace the ClickHouse passwords | `make rotate-clickhouse-secrets FORCE=1` |
| Replace a leaked source token | `make tenant-list TENANT=<t>`, `make tenant-credential-revoke CREDENTIAL=<cred_...> AUTHOR=<a> APPROVER=<b>`, then issue a new one |
| Check the intake's certificate | `make intake-tls-check` |

Log senders trust the intake's own certificate authority. `make up` creates it once and never replaces it. If
`secrets.yaml` lost it, `make intake-ca-restore` copies it back from the cluster. The server certificate has its
own expiry date: `make intake-tls-check` shows the days left, and `make up` renews it in its last 30 days.

Backups of the databases run on a schedule into the platform's own object store, on the same disk. They do not
survive the loss of the host. To prove that one restores: `make db-restore-check DB=iris APPLY=1` (also `iceberg`,
`knowledge`, `clickhouse`). It never touches the live database.

## A tenant of your own

Every log belongs to a tenant. `make smoke-test SETUP=1` creates the test tenant `lab`. For real use add your own; the
id must be lowercase letters and digits. `AUTHOR` and `APPROVER` must be two different names.

**1. Register it.** Expect `tenant acme added`.

```bash
make tenant-add CUSTOMER=acme TENANT=acme LEGAL_NAME='Acme Ltd' IRIS_CUSTOMER='Acme' AUTHOR=alice APPROVER=bob
```

**2. Give its AI agents a reader account.** Without it, logs are stored and detections still open cases, but the agents
cannot read that tenant's logs. Add one line to each of three files, next to the lines for `lab`:

In `k8s/00-base/secrets.yaml.example`, in `clickhouse-agent-reader-credentials`:

```yaml
  acme-password: UkVQTEFDRV9NRQ==
```

In `k8s/04b-clickhouse/clickhouse-deployment.yaml`:

```yaml
        - { name: CH_AGENT_READER_PASSWORD_ACME, valueFrom: { secretKeyRef: { name: clickhouse-agent-reader-credentials, key: acme-password } } }
```

In `k8s/06-ai/mcp-servers.yaml`:

```yaml
        - { name: CLICKHOUSE_PASSWORD_ACME, valueFrom: { secretKeyRef: { name: clickhouse-agent-reader-credentials, key: acme-password } } }
```

The value in the first file is a placeholder; `make secrets-fill` puts a random password in your `secrets.yaml`. Then
apply it:

```bash
make secrets-fill && make secrets && make deploy-search && make ai-apply
make clickhouse-resync-agent-reader
```

Expect a line `[agent-reader] acme:` whose two row counts are equal. Commit the three edits in your clone, so that
`git pull` can merge them with later releases.

**3. Add a source and its token.**

```bash
make tenant-source-add TENANT=acme SOURCE=web CHANNEL=webhook NETWORKS=198.51.100.0/24 LOG_TYPE=auto AUTHOR=alice APPROVER=bob
make tenant-credential-issue TENANT=acme SOURCE=web KIND=token AUTHOR=alice APPROVER=bob
make -s intake-ca-cert > aletheia-intake-ca.crt
```

Expect a token starting with `altk_`, shown once. Save it outside the repository, readable by you only. `NETWORKS`
must list every address that sends; the intake refuses all others. A token not used within 30 days is revoked.

**4. Send one line** from a machine inside `NETWORKS`:

```bash
curl --cacert aletheia-intake-ca.crt https://soc.example.com:30443/ingest \
  -H "Authorization: Bearer $(cat ~/acme-web.token)" -H 'Content-Type: application/x-ndjson' \
  -H 'X-Aletheia-Vendor: os_linux' \
  --data-binary '{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","host":"web01","appname":"sshd","message":"Accepted publickey for alice from 198.51.100.7 port 50022 ssh2"}'
```

Then `make debug-dataflow TENANT=acme HOST=web01`. Expect the event in the recent-events table.

## Log sources

| Source | How | Check |
|---|---|---|
| Wazuh | [WAZUH.md](WAZUH.md) | `make wazuh-verify-collection HOST=<endpoint>` |
| Anything that can post JSON lines over HTTPS | the four steps above | `make intake-status` |
| Syslog files, sent in clear to port 30514 | `INTAKE_PLAIN_SYSLOG=1` in `site.env` and `make deploy-pipeline`, a source with `CHANNEL=syslog`, a credential with `KIND=syslog-key`, then `make push-raw-logs DIR=<dir> TENANT=<t> KEY_FILE=<file> HOST=<this host>` | `make intake-status` |
| An S3 bucket | `make tenant-source-add ... CHANNEL=s3-pull BUCKET=<b> REGION=<r> NETWORKS=<the endpoint's networks>`, then `make tenant-s3-credential-set TENANT=<t> SOURCE=<s>` | `make s3-source-status` |
| Another Kubernetes cluster | `./infrastructure/endpoint/kubernetes/setup-k8s-logging.sh --intake-host <host> --token-file <file> --ca-file <ca.crt>` | the same script with `--verify` |

A format the platform cannot parse is not lost: it is kept for 30 days as unparsed, and `make intake-status` counts it.

## When something is wrong

Start with `make status`, then follow the table that fits.

### `make up` stopped

It stops before building and names each thing to fix. Fix it and run `make up` again; it continues.

| It says | Do |
|---|---|
| the cards cannot hold the AI layout | choose another `AI_LAYOUT` in `site.env`. `make scan` lists the layouts that fit |
| reboot for the new NVIDIA driver | reboot, check that `nvidia-smi` lists the card, run it again. With Secure Boot on, enrol the key at that boot |
| the docker daemon does not answer this user | log out and in once, so that your `docker` group applies |
| images or models are absent after the download | the network failed; run it again |
| `INTAKE_TLS_NAMES` is empty | set it in `k8s/00-base/site.env` |

### A log does not arrive

```bash
make intake-status                    # 1. refused at the door? By reason, address and source
make debug-dataflow TENANT=<t>        # 2. otherwise: the first hop that is broken, and what to run next
make debug-all > debug.txt            # 3. for a deeper look: everything, read-only
```

`make debug-dataflow` follows a log through six hops:

| Hop | Broken means | Look at |
|---|---|---|
| 1 intake | nothing received, or everything refused | the sender, its token and `NETWORKS` |
| 2 normaliser | events are unparsed or rejected | `make logs-unparsed`, `make logs-dlq`; the source's `LOG_TYPE` |
| 3 bus | a consumer is not reading | the pod it names; its log |
| 4 stores | the event table or the lake gets nothing | `make logs-vector-sink`, `make flink-jobs` |
| 5 detection | a Flink job or the hunt engine is down | `make logs-flink`, `make deploy-flink-jobs` |
| 6 case bridge | alerts wait and open no case | `make bridge-resync` |

`UNMEASURED` means that the check could not read a value. It does not mean healthy.

### Usual failures

| Symptom | Usual cause | Fix |
|---|---|---|
| Pods are `Running`, but consumers read nothing | the bus holds an older password than `secrets.yaml` | `make deploy-streaming`, then restart the consumer it names |
| Cases stay without an investigation | a model is not on the GPU | `make ollama-status`: a model on `CPU` means the card was lost. Check `nvidia-smi`; reboot if it does not answer |
| AI agents are Ready, yet many cases wait | a queue, not a fault: a case takes minutes | `make agent-stats`; worry only if finished cases stop growing |
| Agents report ClickHouse error 516 | a tenant's reader account is missing | `make clickhouse-resync-agent-reader`; for a new tenant, step 2 above |
| Alerts are paused, or `make up` names `make bridge-resync` | two services run different builds | `make bridge-resync` |
| A Flink pod was killed for memory | someone ran the `flink` command inside it | never do that; use `make flink-jobs` and `make flink-cancel JID=<id>`. Then `make deploy-flink-jobs` |
| Falco does not start | its driver is missing for this kernel | `sudo make falco-driver` |
| Pods are evicted, images disappear | the disk is nearly full | free space on `/`; the floor is `KUBELET_DISK_FREE_MIN` in `site.env` |
| Pods lost the network after a network card or address change | stale rules on the host | `make fix-host-net` |
| "Connection refused" between two pods | a NetworkPolicy blocks it; blocked traffic looks refused | `kubectl -n aletheia get networkpolicy` |

Other checks:

| Question | Command |
|---|---|
| Does each source fill the fields that detections need? | `make normalisation-health` |
| What did the agents do on one case? | `make case-summary CASE=<id>`, `make case-replay CASE=<id>` |
| How many alerts per tenant? | `make alert-stats TENANT=<t>` |
| Do the hunts still run on the lake? | `make hunt-sql-check`; one by hand: `make trigger-hunt HUNT=<name>` |
| Does the archive refuse deletion? | `make check-worm-enforced` |
| Did my edit break a rule or the configuration? | `make gates` (offline; needs `vector` or Docker) |

## Smoke test

```bash
make smoke-test SETUP=1                                              # on this host, as test tenant lab
make smoke-test TENANT=acme TOKEN_FILE=~/acme-web.token CONFIRM=1    # as your tenant, from an address in its NETWORKS
```

Expect `Verdict: PASS`. It sends a few harmless log events and reads them back at each stage: S1 configuration, S2 a
message without a token must be refused, S3 sending, S4 intake, S5 event table, S6 lake, S7 alerts. The events are
real data for the platform: they are stored, and one of them normally opens a case. `make smoke-test LIST=1` shows
what is sent. Add `SKIP_LAKE=1` for a tenant without a reader account.

## Incident test

```bash
make incident-test              # on this host, as test tenant lab; at most an hour
make incident-test LIST=1       # what it sends
```

| Scenario | Must end as |
|---|---|
| `ransomware-prep`: a document opens a shell, credentials are dumped, the shadow copies are deleted | a case concluded as a true positive |
| `database-shell`: a database server runs a shell and fetches a program | a case concluded as a true positive |
| `backup-check`: an administrator reads the state of the backups | no case, or one not concluded as a true positive |

`FAIL` on an attack with "no case" is a detection or pipeline fault: `make debug-dataflow TENANT=lab`. `FAIL` with a case is
a wrong conclusion, or none: `REVIEW` means that the agents could not decide. `make case-replay CASE=<id>` shows every step the agents took. `UNMEASURED` means that the agents were
not done in time or a store could not be read: run it with `WAIT=7200`, and look at `make agent-status`. The first run is the
slowest, since the models are loaded for it. One run tells whether the chain works, not how often it is right.

## Work a case

1. Open the case in DFIR-IRIS. Read the summary, then the `[Investigate]` tasks. "0 rows" means that the source was
   searched and nothing matched. `BLIND` or `UNMEASURED` means that it could not be searched: do not close a case as
   harmless on that basis.
2. Ask the agents, by creating a task in the case:

   | Task title | Effect |
   |---|---|
   | `@kira <question>` | Kira answers it as part of the investigation |
   | `@kira replan` | Kira plans again with what you found |
   | `@tora redo <task id>`, `@vera redo <task id>` | runs that task again |

   The case tag `merge:#<other case id>` merges two cases of one tenant. It cannot be undone.
3. Respond through the `[Response]` tasks: preserve evidence, contain, then eradicate and recover. The platform only
   suggests commands. You run them, in your own tools; for endpoints see
   [Wazuh as the platform's EDR](WAZUH.md#6-wazuh-as-the-platforms-edr).
4. Close the case with one verdict tag: `TP_CONFIRMED`, `TP_LATER`, `FP_DISMISSED`, `NEEDS_HUNT` or `BENIGN_ENV`. Add
   `kb:approve` if the agents may learn from it, `kb:reject` if not. They pick it up within 15 minutes.

## Telegram notifications (optional)

A bot can report new high-priority cases, finished reports and platform faults, and answer `/status`, `/queue` and
`/case <id>`. Messages carry case numbers, detection names and counts, never host names, accounts, addresses or log
lines.

1. Create a bot with @BotFather and keep its token.
2. In `k8s/00-base/secrets.yaml`, document `telegram-chatops`, set two base64 values: `bot-token`, and `chats`, which is
   `{"<chat id>": {"tenants": ["<tenant>", "sys"], "users": [<Telegram user id>]}}`. `sys` adds platform faults.
3. Run `make secrets`, then `kubectl -n aletheia rollout restart deploy/chatops`. Expect a first message in the chat.
