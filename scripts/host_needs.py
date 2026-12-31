"""What one node needs to run the platform, per AI layout, computed from the manifests and the two budgets under
config/. One computation for two readers: the generator of the host-requirements table and the host scan that
`make scan` and `make up` run before anything is installed. Reads files only."""
from __future__ import annotations

import importlib.util
import math
from pathlib import Path

import yaml

import host_size
from host_memory import inventory, quantity

REPO = Path(__file__).resolve().parent.parent
K8S = REPO / "k8s"
LAYOUTS = K8S / "06-ai" / "layouts"
BUDGET = REPO / "config" / "object-store-budget.yaml"
GIB = 2 ** 30
ALLOWANCE = {"os": (30, "the OS and packages"), "images": (60, "container images, Docker's and k3s's copies"),
             "models": (16, "the three models' weights: qwen3:14b 9.3, qwen2.5:7b-instruct 4.7, bge-m3 1.2 GB")}
MON_SHARE = 0.94
SHARES = ("knowledge_postgres", "clickhouse")

_spec = importlib.util.spec_from_file_location("cpu_fit", REPO / "scripts" / "cpu-fit.py")
cpu_fit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cpu_fit)


def layouts() -> list[str]:
    return sorted(p.name for p in LAYOUTS.iterdir() if p.is_dir())


def site_default(key: str) -> str:
    for line in (REPO / "k8s" / "00-base" / "site.env.example").read_text().splitlines():
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1].strip()
    raise KeyError(f"site.env.example declares no {key}")


def lab_capacity() -> dict:
    return yaml.safe_load((REPO / "config" / "lab-capacity.yaml").read_text())


def reserves(cap: dict) -> int:
    """The host, Kubernetes and recovery reserves, bytes."""
    return sum(quantity(cap[k]) for k in ("host_reserve", "kubernetes_reserve", "recovery_reserve"))


def osd_bytes(size: str) -> int:
    """CEPH_OSD_SIZE as the OSD volume script reads it (binary units, `100G` = 100 GiB)."""
    return quantity(size.replace("G", "Gi").replace("T", "Ti"))


def at_size(rows: list[dict], size: dict) -> list[dict]:
    """The inventory's rows at a host size: the replicas and the memory request the size gives a workload."""
    want = size.get("workloads") or {}
    return [dict(r, replicas=want.get(r["name"], {}).get("replicas", r["replicas"]),
                 request=quantity(want.get(r["name"], {}).get("memory_request", r["request"]))) for r in rows]


def layout_totals(layout: str, size: dict | None = None) -> dict:
    """Steady requests and limits of the platform under one AI layout, the object store's budget included: Rook
    makes Ceph's pods, so they are in no manifest the inventory reads."""
    size = size or {}
    rows = at_size([r for r in inventory(K8S, 1, layout) if not r["transient"]], size)
    st = store_totals()["ceph"]
    mem_req = sum(r["request"] * r["replicas"] for r in rows)
    mem_lim = sum(r["limit_floor"] * r["replicas"] for r in rows)
    cpu_req = roll = 0
    for f in sorted(K8S.rglob("*.yaml")):
        if LAYOUTS in f.parents and (LAYOUTS / layout) not in f.parents:
            continue
        for d in yaml.safe_load_all(f.read_text()):
            if isinstance(d, dict) and d.get("kind") in ("Deployment", "StatefulSet", "DaemonSet") \
                    and d["metadata"].get("namespace", "aletheia") == "aletheia":
                d = host_size.resize(d, size)
                n = 1 if d["kind"] == "DaemonSet" else int(d["spec"].get("replicas", 1))
                pod = cpu_fit.pod_cpu(d["spec"]["template"]["spec"])
                cpu_req += pod * n
                roll += pod * cpu_fit.surge(d, n)
    rp = yaml.safe_load((K8S / "02-streaming" / "redpanda" / "values.yaml").read_text())
    cpu_req += cpu_fit.milli(rp["resources"]["cpu"]["cores"]) * int(rp["statefulset"]["replicas"])
    return {"mem_req": mem_req + st["mem_req"], "mem_lim": mem_lim + st["mem_lim"],
            "cpu_req": cpu_req / 1000 + st["cpu_req"], "roll": roll / 1000}


def store_totals() -> dict:
    doc = yaml.safe_load(BUDGET.read_text())
    out = {}
    for store, comps in doc["stores"].items():
        out[store] = {"mem_req": sum(quantity(c["requests"]["memory"]) for c in comps.values()),
                      "mem_lim": sum(quantity(c["limits"]["memory"]) for c in comps.values()),
                      "cpu_req": sum(cpu_fit.milli(c["requests"]["cpu"]) for c in comps.values()) / 1000,
                      "cpu_lim": sum(cpu_fit.milli(c["limits"]["cpu"]) for c in comps.values()) / 1000}
    out["bar"] = quantity(doc["bar"]["memory"])
    return out


def pvc_claims(size: dict | None = None) -> int:
    """The PVC claims, bytes, with a share's `fills_to` counted in place of its claim (a bound local-path claim
    cannot grow, and local-path enforces no size). The object store has none: its OSD is a file setup-host
    allocates."""
    other = 0
    for f in sorted(K8S.rglob("*.yaml")):
        if "/06-ai/layouts/" in str(f) and "/layouts/single/" not in str(f):
            continue
        other += sum(quantity(c) for d in yaml.safe_load_all(f.read_text()) for c in _claims(d))
    rp = yaml.safe_load((K8S / "02-streaming" / "redpanda" / "values.yaml").read_text())
    cap = lab_capacity()
    fills = {k: (size or {}).get(f"{k}_fills_to") or cap[k].get("fills_to") for k in SHARES}
    beyond = sum(quantity(v) - quantity(cap[k]["storage"]) for k, v in fills.items() if v)
    return other + beyond + quantity(rp["storage"]["persistentVolume"]["size"])


def _claims(d) -> list[str]:
    """The storage requests one document of namespace aletheia claims: a PVC's, or a StatefulSet's templates'."""
    if not isinstance(d, dict) or d.get("metadata", {}).get("namespace", "aletheia") != "aletheia":
        return []
    if d.get("kind") == "PersistentVolumeClaim":
        return [d["spec"]["resources"]["requests"]["storage"]]
    if d.get("kind") == "StatefulSet":
        return [t["spec"]["resources"]["requests"]["storage"] for t in d["spec"].get("volumeClaimTemplates") or []]
    return []


def vram_budget(layout: str) -> dict:
    """The VRAM budget each GPU lane of the layout declares, MB as its ConfigMap states it."""
    lanes = {}
    for d in yaml.safe_load_all((LAYOUTS / layout / "agent-llm-lanes-cm.yaml").read_text()):
        if d and d["metadata"]["name"] == "agent-llm-heavy":
            lanes["heavy"] = int(d["data"]["vram-budget-mb"])
        elif d and d["metadata"]["name"] == "agent-llm-lanes" and "ollama-local" in d["data"]["LOCAL_OLLAMA_URL"]:
            lanes["local"] = int(d["data"]["LOCAL_VRAM_BUDGET_MB"])
    return lanes


def heavy_backend(layout: str) -> str:
    """The server the layout's heavy lane runs: `HEAVY_LANE_BACKEND` of its lane ConfigMap, Ollama when unset."""
    for d in yaml.safe_load_all((LAYOUTS / layout / "agent-llm-lanes-cm.yaml").read_text()):
        if d and d["metadata"]["name"] == "agent-llm-lanes":
            return d["data"].get("HEAVY_LANE_BACKEND", "ollama")
    return "ollama"


def disk_terms(osd: int, size: dict | None = None) -> dict:
    """What one filesystem holds, bytes, before Ceph's monitor share: the volumes, the kubelet's floor and one
    clean-up, the allowances, and the OSD file of `osd` bytes."""
    floor = quantity(site_default("KUBELET_DISK_FREE_MIN")) + quantity(site_default("KUBELET_DISK_RECLAIM"))
    terms = {"volumes": pvc_claims(size), "floor": floor, "osd": osd}
    terms.update({k: gb * 10 ** 9 for k, (gb, _) in ALLOWANCE.items()})
    return terms


def needs(layout: str, totals: dict | None = None, size: dict | None = None) -> dict:
    """The CPU threads, RAM bytes and per-lane VRAM (MB) the layout needs at the table's minimum: every steady
    request scheduled, the rollout's surge, and the reserves."""
    t = totals or layout_totals(layout, size)
    reserve = quantity(size["reserve"]) if size else reserves(lab_capacity())
    return {"cpu": math.ceil(t["cpu_req"] + t["roll"]), "ram": t["mem_req"] + reserve,
            "vram": vram_budget(layout), "backend": heavy_backend(layout)}
