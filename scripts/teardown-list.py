#!/usr/bin/env python3
"""Every component `make teardown-all` and `make ceph-reset` delete, read from what they delete. So nothing here is a
list of names kept by hand: PVCs and sizes from the manifests and the Redpanda chart's values, Ceph's objects
from their manifests, the GPU plugin's objects from the file the recipe deletes, and the host parts
from the variables `teardown-host-net.sh` removes them by. What is typed is what a store holds, in words.
`make` prints the live PVCs and pods beside this. A gate fails when a recipe deletes something this does not name.

    python3 scripts/teardown-list.py [--ns aletheia] [--rook-ns rook-ceph]
                                     [--ollama-store /var/lib/aletheia] [--section all|ceph] [--json]

Reads files only. Exit 0 with the list; 2 when a manifest cannot be read, naming it, after printing what it could.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
K8S = REPO / "k8s"
HOST_SCRIPT = REPO / "infrastructure" / "scripts" / "teardown-host-net.sh"
OSD_SCRIPT = REPO / "infrastructure" / "scripts" / "ceph-osd-volume.sh"
CEPH = K8S / "01-storage" / "ceph"
REDPANDA_VALUES = K8S / "02-streaming" / "redpanda" / "values.yaml"
GPU_PLUGIN = K8S / "00-base" / "nvidia-device-plugin.yaml"
LOCAL_PATH_STORAGE = "/var/lib/rancher/k3s/storage"

HOLDS = {
    "iceberg-pg": "the Iceberg catalog database",
    "clickhouse-data": "the FP ledger, rollups and the hunt store", "redpanda": "the Kafka topics",
    "qdrant": "agent memory", "iris-postgres": "IRIS's database: every CASE", "iris-server-data": "IRIS's evidence files",
    "knowledge-postgres": "knowledge-postgres, the knowledge store's records",
    "flink-jobmanager": "Flink's job state",
    "flink-taskmanager": "Flink's task state", "flink-jobs-pvc": "the submitted Flink jars",
    "s3-collector-state": "the S3 collector's record of the objects it has read",
}


def _docs(path: Path) -> list:
    return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict) and d.get("kind")]


def manifests() -> tuple:
    """([parsed documents, each with `_file`], [what could not be read]) for every manifest under k8s/ but the secrets."""
    docs, unread = [], []
    for f in sorted(K8S.rglob("*.y*ml")):
        if f.name == "secrets.yaml":
            continue
        try:
            docs += [dict(d, _file=str(f.relative_to(REPO))) for d in _docs(f)]
        except (OSError, yaml.YAMLError) as e:
            unread.append(f"{f.relative_to(REPO)}: {type(e).__name__}")
    return docs, unread


def _storage(spec: dict) -> str:
    return str(((spec.get("resources") or {}).get("requests") or {}).get("storage") or "?")


def declared_pvcs(docs: list, ns: str) -> list:
    """[{name, size, holds, file}] of every PVC the namespace's manifests and the Redpanda chart create."""
    out = []
    for d in docs:
        meta = d.get("metadata") or {}
        if meta.get("namespace", ns) != ns:
            continue
        if d["kind"] == "PersistentVolumeClaim":
            out.append({"name": meta["name"], "size": _storage(d.get("spec") or {}), "holds": HOLDS.get(meta["name"], ""),
                        "file": d["_file"]})
        elif d["kind"] == "StatefulSet":
            spec = d.get("spec") or {}
            for tmpl in spec.get("volumeClaimTemplates") or []:
                for i in range(int(spec.get("replicas") or 1)):
                    out.append({"name": f"{tmpl['metadata']['name']}-{meta['name']}-{i}",
                                "size": _storage(tmpl.get("spec") or {}), "holds": HOLDS.get(meta["name"], ""),
                                "file": d["_file"]})
    if REDPANDA_VALUES.is_file():
        vals = yaml.safe_load(REDPANDA_VALUES.read_text(encoding="utf-8")) or {}
        size = str(((vals.get("storage") or {}).get("persistentVolume") or {}).get("size") or "?")
        for i in range(int((vals.get("statefulset") or {}).get("replicas") or 1)):
            out.append({"name": f"datadir-redpanda-{i}", "size": size, "holds": HOLDS["redpanda"],
                        "file": str(REDPANDA_VALUES.relative_to(REPO))})
    return sorted(out, key=lambda p: p["name"])


def _named(docs: list) -> list:
    return [f"{d['kind']} {(d.get('metadata') or {}).get('name')}" for d in docs]


def host_parts() -> dict:
    """The names `teardown-host-net.sh --ceph-only` removes, by its own variables, and the OSD file as the site file sets it."""
    src = HOST_SCRIPT.read_text(encoding="utf-8") if HOST_SCRIPT.is_file() else ""
    unit = re.search(r"^CEPH_UNIT=(\S+)", src, re.M)
    vg = re.search(r"^CEPH_VG=(\S+)", src, re.M)
    default = re.search(r"CEPH_OSD_FILE=\$\{CEPH_OSD_FILE:-([^}]+)\}", src)
    lv = re.search(r"^LV=(\S+)", OSD_SCRIPT.read_text(encoding="utf-8"), re.M) if OSD_SCRIPT.is_file() else None
    try:
        got = subprocess.run(["bash", str(REPO / "scripts" / "site-env.sh"), "CEPH_OSD_FILE"], capture_output=True,
                             text=True, timeout=10, check=False).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        got = ""
    return {"unit": Path(unit.group(1)).name if unit else "?", "vg": vg.group(1) if vg else "?", "lv": lv.group(1) if lv else "?",
            "osd_file": got or (default.group(1) if default else "?"), "rook_dir": "/var/lib/rook"}


def ceph_lines(rook_ns: str, host: dict) -> list:
    """Ceph, from its manifests and the host script: the namespace's objects, then the host's."""
    objects = _named(sum((_docs(CEPH / f) for f in ("cluster.yaml", "object-store.yaml") if (CEPH / f).is_file()), []))
    return [f"   • Ceph, namespace '{rook_ns}': Helm release rook-ceph (the Rook operator and its CSI operator), then the "
            f"namespace with every object in it:",
            f"       {', '.join(objects) or 'its manifests are not in this tree'}",
            "   • Ceph on this host (sudo), through teardown-host-net.sh --ceph-only:",
            f"       unit {host['unit']}",
            f"       LVM volume group {host['vg']}, LV {host['lv']}, and the loop device under it",
            f"       OSD file {host['osd_file']}: the object store — soc-staging (the lake), soc-vault (the WORM archive), "
            f"soc-backups, Flink's checkpoints",
            f"       {host['rook_dir']}: Ceph's mon store and config"]


COMPLIANCE = ("   • soc-vault's objects under COMPLIANCE are destroyed with the volumes that hold them, before their retain-until: "
              "object lock binds the store's API, not the disk under it. Nothing refuses this, and they do not come back.")


def render(ns: str, rook_ns: str, ollama: str, section: str, docs: list) -> str:
    host, L = host_parts(), []
    if section == "ceph":
        return "\n".join(["⚠️  ceph-reset is IRREVERSIBLE. It will DELETE, keeping k3s and everything else:",
                          *ceph_lines(rook_ns, host), COMPLIANCE])
    pvcs = declared_pvcs(docs, ns)
    width = max((len(p["name"]) for p in pvcs), default=0)
    L += ["⚠️  teardown-all is IRREVERSIBLE. It will DELETE:",
          f"   • namespace '{ns}' and every object in it: workloads, jobs, services, secrets, configmaps, network policies",
          f"   • every PVC in '{ns}', its local-path data erased from {LOCAL_PATH_STORAGE} on this host. Declared by the manifests:"]
    L += [f"       {p['name']:<{width}}  {p['size']:>6}  {p['holds']}".rstrip() for p in pvcs]
    L += [COMPLIANCE,
          f"   • every pod in '{ns}', force-killed with grace 0: no flush, no clean shutdown (their volumes are listed above, "
          f"so a graceful stop would spend up to 340s flushing state this erases)",
          f"   • Helm release redpanda in '{ns}'"]
    if GPU_PLUGIN.is_file():
        L.append(f"   • from kube-system and the cluster, {GPU_PLUGIN.relative_to(REPO)}: {', '.join(_named(_docs(GPU_PLUGIN)))}")
    L += ceph_lines(rook_ns, host)
    L += ["   KEEPS: containerd images, k3s and everything else setup-host configured, the secrets file on disk,",
          f"          and the ollama model store ({ollama}/ollama-*, a hostPath, not a PVC: only teardown-host-full removes it)"]
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ns", default="aletheia")
    ap.add_argument("--rook-ns", default="rook-ceph")
    ap.add_argument("--ollama-store", default="/var/lib/aletheia")
    ap.add_argument("--section", default="all", choices=("all", "ceph"))
    ap.add_argument("--json", action="store_true", help="the list and its parts, as JSON")
    a = ap.parse_args()
    docs, unread = manifests()
    text = render(a.ns, a.rook_ns, a.ollama_store, a.section, docs)
    if a.json:
        print(json.dumps({"text": text, "pvcs": declared_pvcs(docs, a.ns), "unread": unread}))
    else:
        print(text)
    for u in unread:
        print(f"   ⚠ could NOT be read, so this list is INCOMPLETE: {u}")
    return 2 if unread else 0


if __name__ == "__main__":
    sys.exit(main())
