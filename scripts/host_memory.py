"""Memory inventory for the shared KVM/k3s host. Planning only; never changes a cluster."""
from __future__ import annotations

import math
import re
from decimal import Decimal
from pathlib import Path

import yaml

_UNITS = {"": 1, "m": Decimal(".001"), "k": 1000, "K": 1000,
          "M": 1000**2, "G": 1000**3, "T": 1000**4, "P": 1000**5, "E": 1000**6,
          **{s + "i": 1024**n for n, s in enumerate("KMGTPE", 1)}}


def quantity(value) -> int:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([a-zA-Z]*)", str(value))
    if not match or match[2] not in _UNITS:
        raise ValueError(f"invalid memory quantity: {value!r}")
    return math.ceil(Decimal(match[1]) * _UNITS[match[2]])


def pod_memory(spec: dict) -> dict:
    """Effective scheduling request/limit, including sequential init and restartable sidecars."""
    request = limit = side_request = side_limit = init_request = init_limit = 0
    unbounded = []
    containers = [(True, c) for c in spec.get("initContainers", [])]
    containers += [(False, c) for c in spec.get("containers", [])]
    for is_init, container in containers:
        resources = container.get("resources") or {}
        cap = (resources.get("limits") or {}).get("memory")
        req = (resources.get("requests") or {}).get("memory", cap)
        r, lim = quantity(req or 0), quantity(cap or 0)
        if cap is None or lim == 0:
            unbounded.append(container["name"])
        if not is_init:
            request += r
            limit += lim
        elif container.get("restartPolicy") == "Always":
            side_request += r
            side_limit += lim
        else:
            init_request = max(init_request, side_request + r)
            init_limit = max(init_limit, side_limit + lim)
    overhead = quantity((spec.get("overhead") or {}).get("memory", 0))
    return {"request": max(request + side_request, init_request) + overhead,
            "limit_floor": max(limit + side_limit, init_limit) + overhead,
            "unbounded": unbounded}


def _surge(spec: dict, replicas: int, kind: str) -> int:
    if not replicas or kind not in ("Deployment", "DaemonSet"):
        return 0
    strategy = spec.get("strategy", spec.get("updateStrategy", {}))
    if strategy.get("type") in ("Recreate", "OnDelete"):
        return 0
    value = (strategy.get("rollingUpdate") or {}).get("maxSurge", "25%" if kind == "Deployment" else 0)
    if isinstance(value, str) and value.endswith("%"):
        return math.ceil(replicas * float(value[:-1]) / 100)
    return int(value)


def inventory(root: Path, nodes: int = 1, layout: str | None = None) -> list[dict]:
    """Every workload of namespace aletheia; with a layout, only that AI layout's directory under 06-ai/layouts/."""
    rows = []
    layouts = root / "06-ai" / "layouts"
    for path in sorted(root.rglob("*.yaml")):
        if layout and layouts in path.parents and (layouts / layout) not in path.parents:
            continue
        for doc in yaml.safe_load_all(path.read_text()):
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind")
            if kind not in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"):
                continue
            if doc.get("metadata", {}).get("namespace") not in (None, "aletheia"):
                continue
            spec = doc.get("spec") or {}
            if kind == "CronJob":
                spec = (spec.get("jobTemplate") or {}).get("spec") or {}
            pod = spec if kind == "Pod" else (spec.get("template") or {}).get("spec") or {}
            if not pod.get("containers"):
                raise ValueError(f"{path}: workload has no containers")
            count = nodes if kind == "DaemonSet" else int(spec.get("replicas", spec.get("parallelism", 1)))
            row = pod_memory(pod)
            row.update(name=doc["metadata"]["name"], kind=kind, replicas=count,
                       surge=_surge(spec, count, kind), source=str(path),
                       transient=kind in ("Job", "CronJob"))
            rows.append(row)
    path = root / "02-streaming/redpanda/values.yaml"
    if path.exists():
        values = yaml.safe_load(path.read_text())
        memory = values["resources"]["memory"]["container"]
        count = int(values["statefulset"]["replicas"])
        rows.append({"name": "redpanda (Helm broker)", "kind": "StatefulSet", "replicas": count,
                     "request": quantity(memory.get("min", memory["max"])),
                     "limit_floor": quantity(memory["max"]), "surge": 0, "unbounded": [],
                     "transient": False, "source": str(path)})
    return rows


def store_rows(budget: Path, store: str) -> list[dict]:
    """One row per component of an object store's declared budget (config/object-store-budget.yaml): the Ceph
    daemons are custom resources and Helm values, not workloads of namespace aletheia."""
    doc = yaml.safe_load(budget.read_text())
    return [{"name": f"{store} {name}", "kind": "budget", "replicas": 1,
             "request": quantity(c["requests"]["memory"]), "limit_floor": quantity(c["limits"]["memory"]),
             "surge": 0, "unbounded": [], "transient": False, "source": c["at"]}
            for name, c in doc["stores"][store].items()]


def calculate(rows: list[dict], budget: dict) -> dict:
    host = quantity(budget["host_memory"])
    reserved = sum(quantity(budget[key]) for key in
                   ("vm_guest_memory", "host_reserve", "kubernetes_reserve", "recovery_reserve"))
    if reserved >= host:
        raise ValueError("VM/host/recovery reserves leave no memory for SOC pods")
    steady = [row for row in rows if not row["transient"]]
    request = sum(row["request"] * row["replicas"] for row in steady)
    limits = sum(row["limit_floor"] * row["replicas"] for row in steady)
    surge = sum(row["request"] * row["surge"] for row in steady)
    transient = sum(row["request"] * row["replicas"] for row in rows if row["transient"])
    unbounded = [f"{row['name']}/{name}" for row in rows for name in row["unbounded"]]
    return {"host": host, "reserved": reserved, "pod_budget": host - reserved,
            "declared_requests": request, "finite_limits_floor": limits,
            "concurrent_rollout_extra": surge, "all_job_requests": transient,
            "minimum_deficit": max(0, request - (host - reserved)), "unbounded": unbounded,
            "status": "DOES_NOT_FIT" if request > host - reserved else "UNVERIFIED"}


def report(root: Path, config: Path, layout: str | None = None) -> int:
    budget = yaml.safe_load(config.read_text())
    rows = inventory(root, int(budget.get("nodes", 1)), layout)
    rows += store_rows(root.parent / "config" / "object-store-budget.yaml", "ceph")
    result = calculate(rows, budget)
    gib = lambda value: f"{value / 2**30:.2f} GiB"
    print(f"SHARED HOST MEMORY — declared requests/limits, not measured peaks (AI layout {layout or 'all'}, "
          "object store Ceph RGW)")
    for key in ("host_memory", "vm_guest_memory", "host_reserve", "kubernetes_reserve", "recovery_reserve"):
        print(f"  {key:28s} {gib(quantity(budget[key]))}")
    print(f"  {'SOC pod budget':28s} {gib(result['pod_budget'])}\n")
    for row in sorted(rows, key=lambda item: item["request"] * item["replicas"], reverse=True):
        if row["transient"]:
            continue
        print(f"  {row['name']:26s} x{row['replicas']:<2d} "
              f"request {gib(row['request'] * row['replicas']):>11s} · "
              f"limit floor {gib(row['limit_floor'] * row['replicas']):>11s}")
    print(f"\n  declared steady requests: {gib(result['declared_requests'])}")
    print(f"  finite steady limit floor: {gib(result['finite_limits_floor'])}")
    print(f"  extra requests if all Deployment rollouts overlap: {gib(result['concurrent_rollout_extra'])}")
    print(f"  requests if all declared Jobs/CronJobs overlap: {gib(result['all_job_requests'])}")
    print(f"  missing memory limits: {len(result['unbounded'])} container(s), including init containers")
    print("  Redpanda broker is counted from pinned chart values; Helm sidecars/hooks and admission defaults")
    print("  are NOT rendered. Other namespaces use the Kubernetes reserve, not this workload inventory.")
    print("  These totals are lower bounds. Validate against live pod specs and measured cold/recovery peaks.")
    print(f"  {result['status']}: declared requests alone exceed the pod budget by "
          f"{gib(result['minimum_deficit'])}." if result["minimum_deficit"] else
          "  UNVERIFIED: requests fit, but limits/Helm/bursts are not a proven fit.")
    return 1 if result["minimum_deficit"] else 0
