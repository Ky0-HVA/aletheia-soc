#!/usr/bin/env python3
"""Can the node schedule the platform's CPU requests? `make up` asks in scripts/preflight-host.sh, before it builds.

    python3 scripts/cpu-fit.py <AI_LAYOUT>

Adds the CPU requests of every Deployment, StatefulSet and DaemonSet in k8s/ (the base plus the layout's own
directory under k8s/06-ai/layouts/), the Redpanda broker from its chart values, and the extra pod each locally
built Deployment surges while `deploy-all` restarts them all at once. It
adds each Ceph daemon Rook has not made yet, from k8s/01-storage/ceph/; once its pods exist they are counted with
the other namespaces. A node short of that leaves pods Pending on "Insufficient cpu" while the deploy waits for
them. Exit 0 fits, 1 short, 2 could not read the node, k8s/ or the site file.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent / "k8s"
NS = os.environ.get("NS", "aletheia")
CEPH = ROOT / "01-storage" / "ceph"


def milli(q) -> int:
    q = str(q)
    return int(Decimal(q[:-1])) if q.endswith("m") else int(Decimal(q) * 1000)


def pod_cpu(spec: dict) -> int:
    def req(c):
        r = c.get("resources") or {}
        return milli((r.get("requests") or {}).get("cpu") or (r.get("limits") or {}).get("cpu") or 0)
    return max(sum(map(req, spec.get("containers", []))), max(map(req, spec.get("initContainers", [])), default=0))


def surge(d: dict, n: int) -> int:
    st = d["spec"].get("strategy") or {}
    images = " ".join(c["image"] for c in d["spec"]["template"]["spec"]["containers"])
    if d["kind"] != "Deployment" or st.get("type") == "Recreate" or not n or "aletheia-soc/" not in images:
        return 0
    v = str((st.get("rollingUpdate") or {}).get("maxSurge", "25%"))
    return -(-n * int(v[:-1]) // 100) if v.endswith("%") else int(v)


def ceph_rows(pods: list) -> list:
    """Each Ceph daemon whose pods Rook has not made yet. They come from CRs, not from a workload in k8s/."""
    made = {(p["metadata"].get("labels") or {}).get("app") for p in pods if p["metadata"]["namespace"] == "rook-ceph"}
    crs = {d["kind"]: d["spec"] for f in ("cluster.yaml", "object-store.yaml")
           for d in yaml.safe_load_all((CEPH / f).read_text()) if d}
    cluster, gw = crs["CephCluster"], crs["CephObjectStore"]["gateway"]
    cpu = lambda r: pod_cpu({"containers": [{"resources": r or {}}]})
    res = cluster.get("resources") or {}
    osds = sum(int((d.get("config") or {}).get("osdsPerDevice", 1)) for d in cluster["storage"].get("devices", []))
    rows = [(cpu(yaml.safe_load((CEPH / "rook-values.yaml").read_text()).get("resources")), "rook-ceph-operator"),
            (cpu(res.get("mon")) * int(cluster["mon"].get("count", 3)), "rook-ceph-mon"),
            (cpu(res.get("mgr")) * int((cluster.get("mgr") or {}).get("count", 1)), "rook-ceph-mgr"),
            (cpu(res.get("osd")) * osds, "rook-ceph-osd"),
            (cpu(gw.get("resources")) * int(gw.get("instances", 1)), "rook-ceph-rgw")]
    return [(r, app) for r, app in rows if app not in made]


def main(layout: str) -> int:
    layouts = ROOT / "06-ai" / "layouts"
    if not (layouts / layout).is_dir():
        print(f"  ✗ AI_LAYOUT={layout!r} has no directory under {layouts}")
        return 2
    kube = lambda *a: json.loads(subprocess.check_output(
        [*shlex.split(os.environ.get("KUBECTL", "kubectl")), *a, "-o", "json"]))
    alloc = sum(milli(n["status"]["allocatable"]["cpu"]) for n in kube("get", "nodes")["items"])
    pods = [p for p in kube("get", "pods", "-A")["items"] if p["status"].get("phase") not in ("Succeeded", "Failed")]
    other = sum(pod_cpu(p["spec"]) for p in pods if p["metadata"]["namespace"] != NS)
    rows, roll = ceph_rows(pods), 0
    ceph = sum(r for r, _ in rows)
    for f in sorted(ROOT.rglob("*.yaml")):
        if layouts in f.parents and (layouts / layout) not in f.parents:
            continue
        for d in yaml.safe_load_all(f.read_text()):
            if isinstance(d, dict) and d.get("kind") in ("Deployment", "StatefulSet", "DaemonSet") \
                    and d["metadata"].get("namespace", NS) == NS:
                n = 1 if d["kind"] == "DaemonSet" else int(d["spec"].get("replicas", 1))
                pod = pod_cpu(d["spec"]["template"]["spec"])
                rows.append((pod * n, d["metadata"]["name"]))
                roll += pod * surge(d, n)
    rp = yaml.safe_load((ROOT / "02-streaming/redpanda/values.yaml").read_text())
    rows.append((milli(rp["resources"]["cpu"]["cores"]) * int(rp["statefulset"]["replicas"]), "redpanda"))
    need, free = sum(r for r, _ in rows) + roll, alloc - other
    print(f"  {'✓' if need <= free else '✗'} CPU requests {need / 1000:g} cores ({roll / 1000:g} of them during the "
          f"image rollout); the node schedules {free / 1000:g} ({alloc / 1000:g} allocatable, {other / 1000:g} held "
          f"by other namespaces)")
    if ceph:
        print(f"      {ceph / 1000:g} of the requests are Ceph daemons whose pods Rook has not made yet")
    if need > free:
        for r, name in sorted(rows, reverse=True)[:6]:
            print(f"      {r / 1000:>5g}  {name}")
    return int(need > free)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        sys.exit(main(sys.argv[1]))
    except (OSError, subprocess.CalledProcessError, KeyError, ValueError, yaml.YAMLError) as e:
        print(f"  ✗ CPU fit could not be read: {e}")
        sys.exit(2)
