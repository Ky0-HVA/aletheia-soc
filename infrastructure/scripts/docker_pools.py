#!/usr/bin/env python3
"""Pin Docker's automatic address pools to the firewall's Docker set (ALETHEIA_DOCK_NET in
infrastructure/network/nftables.conf). Without it Docker allocates from its built-in pools, which
reach past that set (up to 172.31.0.0/16 and all of 192.168.0.0/16, the KVM zones included).

Pools govern only the subnets Docker picks itself: `docker network create --subnet` still takes any
range, and host_net_plan.py is what reports that case. `bip` is not set: Docker's documentation does not
say how docker0 is addressed when pools are set and `bip` is not, and host_net_plan.py reports docker0 if
it lands outside the set. This never restarts Docker.

  python3 docker_pools.py [daemon.json] [nftables.conf]

Exit 0: the pools are in place (written now or already there). 1: left alone, with the reason.
2: the plan could not be read.
"""
import ipaddress
import json
import shutil
import sys
import time
from pathlib import Path

from host_net_plan import cidrs, read_defines

POOL_SIZE = 24
KEY = "default-address-pools"


def merge(current, pools):
    """Pure: (new config or None, message). An existing different value is never overwritten."""
    have = current.get(KEY)
    if have == pools:
        return None, f"{KEY} already matches ALETHEIA_DOCK_NET"
    if have is not None:
        return None, f"{KEY} is {json.dumps(have)}, not {json.dumps(pools)} (ALETHEIA_DOCK_NET) — left as is"
    return {**current, KEY: pools}, f"{KEY} set to {json.dumps(pools)}"


def write(path, new):
    """Back up, then replace through a temp file; an existing file keeps its mode and a symlink its target."""
    mode = 0o644
    if path.exists():
        path = path.resolve()
        mode = path.stat().st_mode & 0o777
        backup = path.with_name(f"{path.name}.bak-{time.strftime('%Y%m%d%H%M%S')}")
        shutil.copy2(path, backup)
        print(f"backed up {path} to {backup}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8")
    tmp.chmod(mode)
    tmp.replace(path)


def main(argv):
    path = Path(argv[1]) if len(argv) > 1 else Path("/etc/docker/daemon.json")
    conf = Path(argv[2]) if len(argv) > 2 else Path(__file__).resolve().parent.parent / "network" / "nftables.conf"
    try:
        dock = read_defines(conf.read_text(encoding="utf-8"))["ALETHEIA_DOCK_NET"]
        pools = [{"base": str(ipaddress.ip_network(c)), "size": POOL_SIZE} for c in cidrs(dock)]
    except (OSError, KeyError, ValueError) as e:
        print(f"Docker address pools: plan not readable from {conf} ({type(e).__name__}: {e})")
        return 2
    try:
        current = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, ValueError) as e:
        print(f"{path} could not be read as JSON ({e}) — left as is; add {KEY} by hand")
        return 1
    if not isinstance(current, dict):
        print(f"{path} is not a JSON object — left as is; add {KEY} by hand")
        return 1
    new, msg = merge(current, pools)
    if new is None:
        print(f"{path}: {msg}")
        return 0 if current.get(KEY) == pools else 1
    try:
        write(path, new)
    except OSError as e:
        print(f"{path} could not be written ({e}) — add {KEY} by hand")
        return 1
    print(f"{path}: {msg}")
    print("Docker reads it only at start: run `sudo systemctl restart docker` when a restart suits you;"
          " the pools apply to networks Docker allocates after that")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
