#!/usr/bin/env python3
"""The manifests at the size of the host.

usage: host_size.py SIZE                    say the size, or refuse a name that is none
       host_size.py SIZE FILE|DIRECTORY     print them for `kubectl apply -f -`, with what SIZE changes

`standard` prints them as they stand. Another size must be an entry of config/host-sizes.yaml; what it names and does
not find in the manifest is an error, never a silent standard."""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
SIZES = REPO / "config" / "host-sizes.yaml"
STANDARD = "standard"


def size_of(name: str) -> dict:
    """What the size changes: {} for the standard one."""
    known = yaml.safe_load(SIZES.read_text(encoding="utf-8"))
    if name != STANDARD and name not in known:
        raise SystemExit(f"  ✗ HOST_SIZE={name!r} is no size: {', '.join([STANDARD, *sorted(known)])}")
    return known.get(name) or {}


def _change_env(container: dict, changes: dict) -> set:
    """Replace each old text in the container's environment; the ones found."""
    found = set()
    for var in container.get("env") or []:
        for old, new in changes.items():
            if old in str(var.get("value") or ""):
                var["value"] = var["value"].replace(old, new)
                found.add(old)
    return found


def resize(doc, size: dict):
    """The document at this size: a workload the size names, changed in place; every other as it is."""
    want = (size.get("workloads") or {}).get(((doc or {}).get("metadata") or {}).get("name"))
    if not want or doc.get("kind") not in ("Deployment", "StatefulSet"):
        return doc
    main = doc["spec"]["template"]["spec"]["containers"][0]
    if "replicas" in want:
        doc["spec"]["replicas"] = want["replicas"]
    if "memory_request" in want:
        main["resources"]["requests"]["memory"] = want["memory_request"]
    missing = set(want.get("env") or {}) - _change_env(main, want.get("env") or {})
    if missing:
        raise SystemExit(f"  ✗ {doc['metadata']['name']}: its environment holds no {sorted(missing)}")
    return doc


def render(path: Path, size: dict) -> str:
    files = sorted(path.glob("*.yaml")) if path.is_dir() else [path]
    texts = [f.read_text(encoding="utf-8") for f in files]
    if not size:
        return "\n---\n".join(texts)
    docs = [resize(d, size) for t in texts for d in yaml.safe_load_all(t) if d]
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True, width=10 ** 6)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    chosen = size_of(sys.argv[1])
    if len(sys.argv) == 3:
        sys.stdout.write(render(Path(sys.argv[2]), chosen))
    else:
        print(f"{sys.argv[1]}: changes {', '.join(chosen['workloads'])}" if chosen else f"{STANDARD}: the manifests as they are")
