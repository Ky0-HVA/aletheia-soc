# Connect Wazuh

Wazuh agents collect telemetry on your machines and send it to a Wazuh manager. A small shipper on the manager's host
forwards what the manager writes to the platform. The platform runs no Wazuh manager of its own.

```
endpoint: Sysmon, auditd, Falco ─► Wazuh agent ─1514─► Wazuh manager ─► archives.json ─► shipper ─30443 HTTPS─► platform
```

The shipper's configuration was checked with Vector 0.58.0. It has not yet run beside a live manager, so do step 5
before you rely on it.

| You have | Do |
|---|---|
| A Wazuh 4.x manager | steps 1, 3, 4, 5 |
| No manager yet | steps 1, 2, 3, 4, 5 |

Wazuh 5 is not supported: it no longer writes `archives.json`.

The commands use these names. Replace them with yours:

| Name | Meaning |
|---|---|
| `lab` | the tenant that owns the logs |
| `192.0.2.20` | the Wazuh manager's address |
| `soc.example.com` | a name or address listed in `INTAKE_TLS_NAMES` of the platform's `k8s/00-base/site.env` |

## 1. Tenant, source and token (platform host)

**Choose the tenant.** For a first trial use `lab`, which `make smoke-test SETUP=1` created and the AI agents can
already read. For real use, create your own first:
[A tenant of your own](OPERATIONS.md#a-tenant-of-your-own). One shipper feeds one tenant, so each tenant needs its own
manager.

**Add the source.** `AUTHOR` and `APPROVER` must be two different names; the platform records them.

```bash
make tenant-source-add TENANT=lab SOURCE=wazuh CHANNEL=webhook NETWORKS=192.0.2.20/32 LOG_TYPE=wazuh AUTHOR=alice APPROVER=bob
```

Expect `source lab/wazuh added`. `NETWORKS` is the address the manager's connection comes from. Everything else is
refused.

**Issue the token.**

```bash
make tenant-credential-issue TENANT=lab SOURCE=wazuh KIND=token AUTHOR=alice APPROVER=bob
```

Expect one line starting with `altk_`. It is shown once: keep it for step 3. Use it within 30 days or it is revoked.

**Save the certificate the shipper must trust.**

```bash
make -s intake-ca-cert > aletheia-intake-ca.crt
```

Expect a file that starts with `-----BEGIN CERTIFICATE-----`. It is public.

## 2. Install a Wazuh manager, if you have none

| Where | Works with |
|---|---|
| A separate Ubuntu or Debian machine or VM (recommended) | any tenant |
| The platform's own host, if it runs Ubuntu | tenant `lab` only, with `NETWORKS=10.42.0.1/32` in step 1 |

The platform sees a process on its own host as `10.42.0.1`, and accepts that address for the test tenant alone.
Wazuh publishes no package for Arch Linux, so with an Arch platform host use a separate machine.

These commands install the manager without a web interface. For Wazuh's dashboard as well, follow Wazuh's own
installation guide for version 4.14 on a separate machine, then continue at "Require a password".

```bash
sudo apt-get install -y curl gpg openssl
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo apt-get install -y 'wazuh-manager=4.14.*'
sudo apt-mark hold wazuh-manager
```

Expect `wazuh-manager set on hold`. The hold keeps an ordinary system update from changing the version.

**Require a password to enrol agents.** The endpoint scripts of step 4 need one.

```bash
sudo sed -i 's#<use_password>no</use_password>#<use_password>yes</use_password>#' /var/ossec/etc/ossec.conf
openssl rand -hex 16 | sudo tee /var/ossec/etc/authd.pass > /dev/null
sudo chown root:wazuh /var/ossec/etc/authd.pass && sudo chmod 640 /var/ossec/etc/authd.pass
sudo systemctl daemon-reload && sudo systemctl enable wazuh-manager && sudo systemctl restart wazuh-manager
sudo ss -ltn | grep -E ':(1514|1515) '
```

Expect two listening ports: 1514 for events, 1515 for enrolment. Let your endpoints reach both. Close 1515 when you
are not enrolling.

## 3. Connect the manager (manager host)

Copy the directory `infrastructure/host-apps/wazuh/` of this repository to the manager's host, and put
`aletheia-intake-ca.crt` in it. Run the commands of this step inside that directory.

**Choose what to send.**

| File | Contains | Choose it when |
|---|---|---|
| `/var/ossec/logs/archives/archives.json` (recommended) | every event the agents collect, alerts included | you want the platform's own rules, hunts and investigations to work on endpoint data |
| `/var/ossec/logs/alerts/alerts.json` | only what Wazuh's rules raised | volume matters more. The platform cannot see anything Wazuh did not alert on |

For `archives.json`, turn it on:

```bash
sudo sed -i 's#<logall_json>no</logall_json>#<logall_json>yes</logall_json>#' /var/ossec/etc/ossec.conf
sudo grep -c '<logall_json>yes</logall_json>' /var/ossec/etc/ossec.conf
```

Expect `1`. Wazuh never deletes these archives: plan disk space and your own clean-up of
`/var/ossec/logs/archives/`.

**Create the agent group.** It tells agents what to collect. Without it an agent connects, looks healthy and sends
almost nothing.

```bash
sudo /var/ossec/bin/agent_groups -a -g lab -q
sed 's/REPLACE_TENANT/lab/' agent.conf | sudo tee /var/ossec/etc/shared/lab/agent.conf > /dev/null
sudo chown wazuh:wazuh /var/ossec/etc/shared/lab/agent.conf && sudo chmod 660 /var/ossec/etc/shared/lab/agent.conf
sudo /var/ossec/bin/verify-agent-conf
```

Expect `verify-agent-conf: OK` for the group. If the group already has an `agent.conf` of yours, merge the two by hand
instead.

**Optional: Falco alerts inside Wazuh.** You need this only to see Falco in Wazuh itself, or if you send
`alerts.json`. It uses rule ids 100300 to 100302; change them if yours collide.

```bash
sudo install -o wazuh -g wazuh -m 0660 local_rules.xml /var/ossec/etc/rules/aletheia_falco_rules.xml
```

**Restart the manager** after checking its configuration.

```bash
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
sudo tail -n 1 /var/ossec/logs/archives/archives.json | cut -c1-200
```

Expect one line of JSON. On a new manager, wait a minute for the first event.

**Install Vector 0.58.0.** The first line is for Ubuntu and Debian. On Red Hat systems install
`https://packages.timber.io/vector/0.58.0/vector-0.58.0-1.x86_64.rpm` instead.

```bash
curl -fsSLO https://packages.timber.io/vector/0.58.0/vector_0.58.0-1_amd64.deb && sudo dpkg -i vector_0.58.0-1_amd64.deb
sudo systemctl disable --now vector
vector --version
```

Expect `vector 0.58.0`. The package's own service stays off; the shipper has its own.

**Install the shipper.**

```bash
sudo install -D -m 0644 archive-shipper.yaml /etc/aletheia/wazuh/archive-shipper.yaml
sudo install -m 0644 aletheia-wazuh-archive-shipper.service /etc/systemd/system/
sudo install -m 0644 aletheia-intake-ca.crt /etc/aletheia/ca.crt
sudo install -m 0600 /dev/null /etc/aletheia/wazuh-shipper.env
sudo nano /etc/aletheia/wazuh-shipper.env
```

Put these three lines in the file, with your own name and token:

```
ALETHEIA_INTAKE_URL=https://soc.example.com:30443/ingest
ALETHEIA_WAZUH_TOKEN=altk_...
WAZUH_JSON=/var/ossec/logs/archives/archives.json
```

**Start it.**

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now aletheia-wazuh-archive-shipper
sudo journalctl -u aletheia-wazuh-archive-shipper -n 20 --no-pager
```

Expect `Vector has started` and no `ERROR` line.

## 4. Agents and baselines (endpoints)

By default an operating system records too little to investigate an attack. The scripts below turn on the right
logging, then install and enrol a Wazuh agent.

| System | What the script sets up |
|---|---|
| Windows | Sysmon, the audit policy, command lines in event 4688, PowerShell script blocks (4104), the agent |
| Linux | auditd rules, persistent journald, Falco, the agent |
| macOS 12 or later | unified log collection, the agent |

Before you start:

- Copy this repository to the endpoint. The scripts use the files next to them.
- Put the enrolment password in a file named `reg.pass`. On the manager, `sudo cat /var/ossec/etc/authd.pass` shows
  it. Delete `reg.pass` afterwards.
- The scripts install agent 4.14.7. The manager must be the same version or newer.
- The scripts use Wazuh's own ports, 1514 (events) and 1515 (enrolment). For others pass `--event-port` and
  `--authd-port` (Windows: `-EventPort`, `-AuthdPort`).
- Run each script with `--dry-run` (Windows: `-DryRun`) first to see what it would change.

**Linux**

```bash
sudo ./infrastructure/endpoint/linux/setup-linux-logging.sh --manager 192.0.2.20 --group lab --password-file ./reg.pass
sudo ./infrastructure/endpoint/linux/setup-linux-logging.sh --verify
```

Expect `[OK] Linux telemetry baseline verification passed.` Do not run it on the platform's own host, which already
runs Falco.

**Windows**, in PowerShell as Administrator

```powershell
.\infrastructure\endpoint\windows\setup-windows-logging.ps1 -Manager 192.0.2.20 -Group lab -RegistrationPasswordFile .\reg.pass
.\infrastructure\endpoint\windows\setup-windows-logging.ps1 -VerifyOnly
```

Expect `[OK] Windows automated logging verification passed.`

**macOS**

```bash
sudo ./infrastructure/endpoint/macos/setup-macos-logging.sh --manager 192.0.2.20 --group lab --password-file ./reg.pass
sudo ./infrastructure/endpoint/macos/setup-macos-logging.sh --verify
```

Expect `[OK] macOS automated logging verification passed.`

**A machine that already has a Wazuh agent.** Put it in the group on the manager, using its id from the first command.
On the endpoint, run the script without `--manager` (Windows: without `-Manager`): it then sets up only the logging.

```bash
sudo /var/ossec/bin/agent_control -l
sudo /var/ossec/bin/agent_groups -a -i 001 -g lab -q
```

**Older logs.** An agent sends only what happens after it is installed. To replay history, run
`scripts/endpoint-history-export.sh` (Windows: `scripts/endpoint-history-export.ps1`) on the endpoint. Without
`--feed` (`-Feed`) it only prints its plan. Replayed logs raise no live alerts; search them with `make hunt-retro` on
the platform.

## 5. Prove that events arrive

Work down the list. The first check that fails is where the problem is.

| # | Where | Command | Expect |
|---|---|---|---|
| 1 | manager | `sudo /var/ossec/bin/agent_control -l` | the endpoint is `Active` |
| 2 | manager | `sudo grep -c '<endpoint>' /var/ossec/logs/archives/archives.json` | a number above 0 that grows |
| 3 | manager | `systemctl is-active aletheia-wazuh-archive-shipper` | `active` |
| 4 | platform | `make intake-status HOURS=1` | nothing refused from the manager's address |
| 5 | platform | `make debug-dataflow TENANT=lab HOST=<endpoint>` | `Verdict: HEALTHY` |
| 6 | platform | `make wazuh-verify-collection HOST=<endpoint> SINCE=15m EXPECT_TENANT=lab` | `tenant : lab` and a row count above 0 |

`<endpoint>` is the machine's host name. Check 6 reads the long-term lake, which is some minutes behind. It also lists Windows event channels. For a Linux or macOS machine,
ignore its lines about channels that produced nothing.

**Prove a detection.** From another machine, fail ten SSH logins on a Linux endpoint:

```bash
for i in $(seq 1 10); do ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new nosuchuser@<endpoint> true; done
```

Expect Wazuh to raise its brute-force rule (level 10). The platform turns a Wazuh alert of level 10 or higher into an
alert of its own, listed by `make alert-stats TENANT=lab`, and after triage it can become a case in DFIR-IRIS.

## 6. Wazuh as the platform's EDR

**What Wazuh gives the platform**

| From the endpoint | Used for |
|---|---|
| Processes, command lines, network connections, DNS (Sysmon, auditd) | Sigma rules, hunts, the timeline of a case |
| Logons and account changes | brute force, lateral movement, unusual behaviour |
| PowerShell script blocks | what a hidden command really ran |
| Falco events on Linux | shells started by services, reverse shells, credential file reads |
| Changes to watched files | persistence |
| Wazuh's own alerts | level 10 to 12 becomes High, 13 and above Critical. Lower levels are stored and searchable |

**What the platform does not do.** It recommends; a person acts. A case's `[Response]` tasks can carry commands filled
in with the case's host, address or account, but the platform never runs them. It has no Wazuh credential and no code
that calls the Wazuh API. It isolates nothing, blocks nothing and kills nothing.

**How an analyst responds**

1. Read the case in DFIR-IRIS: the summary, the evidence and the `[Response]` tasks.
2. Decide, and get the approval the task asks for.
3. Act from Wazuh, on the agent the case names.
4. Record what you did in the case, then close it with a verdict tag
   ([Work a case](OPERATIONS.md#work-a-case)).

Acting from Wazuh uses its Active Response. For example, to block an attacker's address on Linux agent `001`, on the
manager's host (`wazuh` is the API user; `curl` asks for its password):

```bash
TOKEN=$(curl -sk -u wazuh -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true')
curl -sk -X PUT 'https://127.0.0.1:55000/active-response?agents_list=001' \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"command":"!firewall-drop","alert":{"data":{"srcip":"203.0.113.50"}}}'
```

Expect `"total_affected_items": 1`. Then confirm the block on the endpoint itself (`sudo iptables -L INPUT -n`): the
API reports only that the command was sent. A block sent this way does not expire; remove it on the endpoint.

Wazuh's stock scripts block an address, disable an account or restart the agent. They do not isolate a whole machine
or kill a process. For that, use your firewall or hypervisor, log in to the machine, or install a script of your own
in the agent's `active-response/bin` directory.

## 7. Common failures

| What you see | Cause | Fix |
|---|---|---|
| `make intake-status` shows `source_ip_not_declared` | The manager connects from an address the source does not list | Take the address it prints: `make tenant-source-set TENANT=lab SOURCE=wazuh NETWORKS=<address>/32 AUTHOR=alice APPROVER=bob` |
| `make intake-status` shows another credential reason | Wrong, revoked or expired token | Find it with `make tenant-list TENANT=lab`, revoke it with `make tenant-credential-revoke CREDENTIAL=<cred_...> AUTHOR=alice APPROVER=bob`, issue a new one |
| The shipper logs a certificate error | The URL's name is not in `INTAKE_TLS_NAMES`, or `/etc/aletheia/ca.crt` is from another installation | Use a listed name, or save the certificate again (step 1) |
| The shipper logs `Permission denied` | It cannot read Wazuh's log directory | The service runs as user `wazuh`; check that this user owns `/var/ossec/logs` |
| The shipper runs, nothing is sent | `archives.json` is empty | Check `<logall_json>yes</logall_json>` and restart the manager |
| Agent `Active`, but only a few events a day | The agent is in no group, or the group has no `agent.conf` | Step 3, then `sudo /var/ossec/bin/agent_groups -a -i <id> -g lab -q` |
| Enrolment refused: duplicate name | The machine was enrolled before | Remove the old agent with `sudo /var/ossec/bin/manage_agents`, or pass `--agent-name` (`-AgentName`) |
| Enrolment refused: invalid group | The group does not exist on the manager | Create it first (step 3) |
| The agent cannot reach the manager | A firewall blocks 1514 and 1515, or the manager listens on other ports | Open them, or pass the ports as in step 4 |
| Sysmon or PowerShell events are missing | They are not recorded on the endpoint | Run the Windows script; check with `-VerifyOnly` |
| Windows events arrive twice | The agent's own `ossec.conf` also lists Application, Security and System | Remove those `<localfile>` blocks on the endpoint |
| Logs arrive, but AI agents report they could not read them | The tenant has no reader account | [A tenant of your own](OPERATIONS.md#a-tenant-of-your-own) |
