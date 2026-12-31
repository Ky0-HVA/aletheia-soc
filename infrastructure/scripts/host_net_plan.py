#!/usr/bin/env python3
"""Address-plan overlap check for the SOC host. Read-only.

The plan is the `define ALETHEIA_*` lines of infrastructure/network/nftables.conf, the ranges the
firewall already trusts by role. What is in use comes from three sources, each optional: interface
addresses (`ip -j -4 addr`), Docker networks, and libvirt networks INCLUDING inactive ones, since a
defined network that refuses to start over a Docker route is the failure this exists for.

  python3 host_net_plan.py [path/to/nftables.conf]

The k3s-mgmt address the file leaves open (`__K3S_MGMT_ADDR__`) is the site file's K3S_MGMT_ADDR.

Exit 0: measured, no overlap. 1: an overlap, each line naming both sides. 2: the plan could not be
parsed or no source could be read. A source that could not be read prints `UNKNOWN:` and is never
counted as clean: the exit code is then that of what was measured, and the last line says `PARTIAL:`
instead of `OK:`.
"""
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEFINE_RE = re.compile(r"^define\s+(ALETHEIA_\w+)\s*=\s*([^#\n]*?)\s*(?:#.*)?$", re.M)
K3S_MGMT_PREFIX = 24
REPO = Path(__file__).resolve().parents[2]
DOCKER = "docker"
VIRSH = ["virsh", "-r", "-c", "qemu:///system"]
ROLES = {
    "ALETHEIA_K3S_MGMT": ("k3s node/API", ["k3s-mgmt"]),
    "ALETHEIA_CLUSTER": ("k3s pods/services", ["cni0", "flannel.1", "kube-ipvs0"]),
    "ALETHEIA_DOCK_NET": ("firewall-trusted Docker", [DOCKER]),
    "ALETHEIA_TS_NET": ("Tailscale", ["tailscale0"]),
}


def mgmt_addr(shipped=False):
    """K3S_MGMT_ADDR of the site file; with `shipped`, of site.env.example: a gate reads the tree, not a host."""
    site = [f"SITE_ENV={REPO / 'k8s/00-base/site.env.example'}"] if shipped else []
    return run(["env", *site, "bash", str(REPO / "scripts/site-env.sh"), "--k3s-mgmt-addr"]).strip()


def filled(text, addr):
    """A template of infrastructure/ with the k3s-mgmt address and its network in place, as setup-host-net.sh fills it."""
    net = ipaddress.ip_interface(f"{addr}/{K3S_MGMT_PREFIX}").network
    return text.replace("__K3S_MGMT_ADDR__", addr).replace("__K3S_MGMT_NET__", str(net))


def filled_tree(tree):
    """{path: text} of the repository with infrastructure/ as a host gets it, at the address the tree ships."""
    addr = mgmt_addr(shipped=True)
    return {p: filled(t, addr) if p.startswith("infrastructure/") else t for p, t in tree.items()}


def read_defines(text):
    """{name: value} of the `define ALETHEIA_*` lines, quotes stripped; sets keep their braces."""
    return {k: v.strip('"') for k, v in DEFINE_RE.findall(text)}


def cidrs(value):
    """The members of a define value: one CIDR/address or `{ a, b }`."""
    if value.count("{") != value.count("}"):
        raise ValueError(f"set not closed on its own line: {value!r}")
    return [c.strip() for c in value.strip("{} ").split(",") if c.strip()]


def parse_plan(defines):
    """[(role, network, owners)]; ValueError names the define that is missing or malformed."""
    plan = []
    for name, (role, owners) in ROLES.items():
        missing = [n for n in [name] + [o[1:] for o in owners if o.startswith("$")] if n not in defines]
        if missing:
            raise ValueError(f"{', '.join(missing)} not defined")
        owners = [defines[o[1:]] if o.startswith("$") else o for o in owners]
        suffix = f"/{K3S_MGMT_PREFIX}" if name == "ALETHEIA_K3S_MGMT" else ""
        nets = [ipaddress.ip_interface(c + suffix).network for c in cidrs(defines[name])]
        plan += [(role, net, owners) for net in nets if net.version == 4]
    return plan


def owner_of(iface, kind, bridges):
    """Docker for a Docker network or docker0; without Docker's own list, also for the `br-` names it gives."""
    guessed = iface == "docker0" or (not bridges and iface.startswith("br-"))
    return DOCKER if kind == "docker" or guessed else iface


def find_overlaps(plan, in_use):
    """Pure. in_use is [(who, network, interface, kind)], kind addr|docker|libvirt -> (problems, infos).
    For a Docker or libvirt network, `interface` is its bridge."""
    problems = [f"OVERLAP: the {a} range {x} sits on the {b} range {y}" for i, (a, x, _) in enumerate(plan)
                for b, y, _ in plan[i + 1:] if a != b and x.overlaps(y)]
    infos = []
    bridges = {e[2] for e in in_use if e[3] == "docker"}
    in_use = [e for e in in_use if not (e[3] == "addr" and e[2] in bridges)]
    for who, net, iface, kind in in_use:
        owner = owner_of(iface, kind, bridges)
        for role, pnet, owners in plan:
            if net.overlaps(pnet) and owner not in owners:
                problems.append(f"OVERLAP: {who} {net} (owner {owner}) sits on the {role} range {pnet}"
                                f" (owner {'/'.join(owners)})")
    docker = [e for e in in_use if e[3] == "docker"]
    for v_who, v_net, v_bridge, _ in [e for e in in_use if e[3] == "libvirt"]:
        problems += [f"OVERLAP: {who} {net} overlaps {v_who} {v_net} — libvirt cannot start a network whose"
                     f" range another interface holds" for who, net, iface, kind in in_use
                     if kind != "libvirt" and iface != v_bridge and net.overlaps(v_net)]
    trusted = [pnet for _, pnet, owners in plan if DOCKER in owners]
    infos += [f"INFO: {who} {net} is outside the firewall's Docker set ({', '.join(map(str, trusted))}):"
              f" its ingest/Wazuh ports stay closed to it" for who, net, _, _ in docker
              if not any(net.subnet_of(t) for t in trusted)]
    return problems, infos


def run(cmd):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
                          check=True, start_new_session=True).stdout


def read_addrs():
    out = []
    for link in json.loads(run(["ip", "-j", "-4", "addr"])):
        name = link["ifname"]
        out += [(f"interface {name}", ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network,
                 name, "addr") for a in link.get("addr_info", []) if a.get("family", "inet") == "inet"]
    return out


def docker_pools(config=Path("/etc/docker/daemon.json")):
    """Include locally configured pools before Docker allocates the first bridge."""
    try:
        pools = json.loads(config.read_text(encoding="utf-8")).get("default-address-pools", [])
    except FileNotFoundError:
        return []
    networks = [ipaddress.ip_network(pool["base"], strict=False) for pool in pools]
    return [("Docker address pool", net, "", "docker") for net in networks if net.version == 4]


def read_docker():
    ids = run(["docker", "network", "ls", "-q"]).split()
    if not ids:
        return []
    out = []
    for n in json.loads(run(["docker", "network", "inspect", *ids])):
        subnets = [c.get("Subnet") for c in (n.get("IPAM") or {}).get("Config") or [] if c.get("Subnet")]
        nets = [ipaddress.ip_network(s, strict=False) for s in subnets]
        bridge = (n.get("Options") or {}).get("com.docker.network.bridge.name") or f"br-{n.get('Id', '')[:12]}"
        out += [(f"Docker network {n['Name']}", net, bridge, "docker") for net in nets if net.version == 4]
    return out


def read_libvirt():
    active = set(n.strip() for n in run(VIRSH + ["net-list", "--name"]).splitlines())
    out = []
    for name in [n.strip() for n in run(VIRSH + ["net-list", "--all", "--name"]).splitlines() if n.strip()]:
        root = ET.fromstring(run(VIRSH + ["net-dumpxml", name]))
        bridge = root.find("bridge")
        br = bridge.get("name", "?") if bridge is not None else "?"
        state = "active" if name in active else "inactive"
        ips = [ip for ip in root.findall("ip") if ip.get("family", "ipv4") == "ipv4"]
        out += [(f"libvirt network {name} (bridge {br}, {state})",
                 ipaddress.ip_interface(f"{ip.get('address')}/{ip.get('prefix') or ip.get('netmask')}").network,
                 br, "libvirt") for ip in ips]
    return out


def reason(err):
    if isinstance(err, FileNotFoundError):
        return f"{err.filename} not installed"
    if isinstance(err, subprocess.CalledProcessError):
        lines = (err.stderr or "").strip().splitlines()
        return lines[-1] if lines else f"exit {err.returncode}"
    if isinstance(err, subprocess.TimeoutExpired):
        return "timed out"
    return f"{type(err).__name__}: {err}"


SOURCES = [("interface addresses", read_addrs, None), ("Docker networks", read_docker, "docker"),
           ("Docker address pools", docker_pools, None),
           ("libvirt networks", read_libvirt, "virsh")]
ERRORS = (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError, ET.ParseError)


def main(argv):
    conf = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent / "network" / "nftables.conf"
    try:
        plan = parse_plan(read_defines(filled(conf.read_text(encoding="utf-8"), mgmt_addr())))
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        print(f"UNKNOWN: address plan not readable from {conf} ({type(e).__name__}: {e})")
        return 2
    in_use, measured, absent, unread = [], [], [], []
    for label, reader, tool in SOURCES:
        if tool and shutil.which(tool) is None:
            absent.append(f"{tool} not installed")
            continue
        try:
            readings = reader()
            in_use += readings
            if reader is not docker_pools or readings:
                measured.append(label)
        except ERRORS as e:
            unread.append(label)
            print(f"UNKNOWN: {label} not readable ({reason(e)})")
    if not measured:
        print("UNKNOWN: no source could be read, nothing was measured")
        return 2
    problems, infos = find_overlaps(plan, in_use)
    for line in problems + infos:
        print(line)
    if problems:
        return 1
    scope = f"{', '.join(measured)} measured{'; ' + ', '.join(absent) if absent else ''}"
    if unread:
        print(f"PARTIAL: no overlap in what was read ({scope}); NOT read: {', '.join(unread)}")
    else:
        print(f"OK: no range overlaps the address plan ({scope})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
