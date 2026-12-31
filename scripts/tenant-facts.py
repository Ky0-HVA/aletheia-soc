#!/usr/bin/env python3
"""The one writer of the tenants' declared facts (PL-M0b.d).

Three ConfigMaps hold what a tenant declared about its own estate, and the cluster owns them (`aletheia.io/owner:
runtime`): a deploy creates each from the repository's seed when it is absent and never changes it afterwards.

    known-env        aletheia-known-env        <tenant>.yaml   agents/known_env.py
    infrastructure   aletheia-infrastructure   <tenant>.txt, _shared.txt   agents/infrastructure.py
    crown-jewels     aletheia-crown-jewels     <tenant>.txt    agents/crown_jewels.py

    tenant-facts.py status [--check]            what the cluster holds, read only: keys, problems, who wrote it
    tenant-facts.py get <store> <dir>           the cluster's files, written into an empty <dir> to edit
    tenant-facts.py set <store> <dir> [--remove KEY[,KEY]] [--dry-run]
                                                validate every file of <dir>, then replace the object whole
    tenant-facts.py adopt                       on a cluster that holds none of the three: create each from its
                                                seed as `set` writes it; on one that holds any: nothing

Beside each file `<name>` the writer stores `<name>.good`, exactly the bytes it validated: a reader serves it when the
live file is refused and the reader holds no sound version of its own (`_common/last_good.py`). Only this tool writes
a `.good` key; `get` does not export them and `set` writes each file and its copy together.

`set` validates with the function the readers use. One problem in one file refuses the whole write and the object on
the cluster stays as it was. `get` records in <dir> (`FETCHED`, a dot-file `set` does not read as a file) the digest of
the data it fetched; `set` refuses when the cluster no longer holds that data, so a write never overwrites a change
made after the fetch. A key the cluster holds and <dir> lacks is removed only when `--remove` names exactly those
keys: removing a declaration loosens what is merged, so it is never a side effect of a partial directory.

`status --check` exits 2 when a live file is unsound, a key is read by no reader, or a live file differs from its
validated copy (an edit that did not go through this tool); `make verify-deploy` runs it.

Exit 0: done, or the status was read. Exit 2: refused, named, nothing written. Exit 1: a fault, named. Through make
both 1 and 2 end make with its own status 2: tell them apart by the printed `✗ refused` or `✗ fault` line.
KUBE (default `kubectl`) and NS (default `aletheia`) come from the environment, as the Makefile sets them.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "python"))

OWNER_LABEL = ("aletheia.io/owner", "runtime")
VALIDATED = "aletheia.io/validated-sha256"
MAX_BYTES = 1_000_000
TWIN = ".good"
FETCHED = ".tenant-facts-fetched.json"


class Refused(Exception):
    """A write this tool will not make. Exit 2."""


class Fault(Exception):
    """Something that kept the tool from doing its work. Exit 1."""


def stores() -> dict:
    """{store: (ConfigMap name, problems(key, text), name_problem(key))}, each the reader's own."""
    try:
        from agents import crown_jewels, infrastructure, known_env
    except Exception as e:                                        # noqa: BLE001
        raise Fault(f"the readers' validators cannot be imported from {REPO / 'python'}: {e!r}") from e
    return {"known-env": ("aletheia-known-env", known_env.file_problems, known_env.name_problem),
            "infrastructure": ("aletheia-infrastructure", infrastructure.problems, infrastructure.name_problem),
            "crown-jewels": ("aletheia-crown-jewels", crown_jewels.problems, crown_jewels.name_problem)}


def digest(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def problems_of(data: dict, check) -> list:
    """Everything wrong with the files a write would hold, each line naming its key; their copies count in the size."""
    bad = [f"{k}: {p}" for k in sorted(data) for p in check(k, data[k])]
    size = 2 * sum(len(k.encode("utf-8")) + len(str(v).encode("utf-8")) for k, v in data.items())
    if size > MAX_BYTES:
        bad.append(f"the files hold {size} bytes together; a ConfigMap holds at most {MAX_BYTES}")
    return bad


def kube(args: list, stdin: str | None = None) -> subprocess.CompletedProcess:
    cmd = shlex.split(os.environ.get("KUBE") or "kubectl") + ["-n", os.environ.get("NS") or "aletheia"] + args
    try:
        return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fault(f"`{' '.join(cmd[:4])} ...` did not run: {e!r}") from e


def cluster(name: str) -> dict | None:
    """The ConfigMap as the cluster holds it, None when it does not exist. A failed read is a fault, never absence."""
    got = kube(["get", "configmap", name, "-o", "json"])
    if got.returncode == 0:
        try:
            return json.loads(got.stdout)
        except ValueError as e:
            raise Fault(f"ConfigMap {name} was read and is not JSON: {e}") from e
    if "(NotFound)" in got.stderr:
        return None
    raise Fault(f"ConfigMap {name} could not be read (a failed read is not an absent object): {got.stderr.strip()}")


def files_of(directory: str) -> dict:
    d = Path(directory)
    if not d.is_dir():
        raise Refused(f"{directory} is not a directory")
    out = {}
    for f in sorted(d.iterdir()):
        if f.name.startswith(".") or not f.is_file():
            continue
        try:
            out[f.name] = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise Refused(f"{f} cannot be read as UTF-8 text: {e!r}") from e
    return out


def live_and_twins(data: dict) -> tuple:
    """({key: text} of the live files, {key: text} of the validated copies) of a ConfigMap's data."""
    return ({k: v for k, v in data.items() if not k.endswith(TWIN)},
            {k[:-len(TWIN)]: v for k, v in data.items() if k.endswith(TWIN)})


def findings(data: dict, check, name_problem) -> tuple:
    """([failing problem], [note]) of a ConfigMap's data as the readers see it: a live file unsound, a key no reader
    reads, a live file that differs from its validated copy, a copy that is unsound; a file with no copy is a note."""
    live, twins = live_and_twins(data)
    bad, notes = [], []
    for k in sorted(live):
        why = name_problem(k)
        if why:
            bad.append(f"{k}: read by no reader, so what it holds is in force nowhere: {why}")
            continue
        bad += [f"{k}: {p}" for p in check(k, live[k])]
        if k not in twins:
            notes.append(f"{k}: no validated copy `{k}{TWIN}` yet: written before tenant-facts-set wrote this object, "
                         f"or added another way")
        elif twins[k] != live[k]:
            bad.append(f"{k}: differs from `{k}{TWIN}`, the copy tenant-facts-set validated: edited another way")
    for k in sorted(twins):
        if k not in live or name_problem(k):
            bad.append(f"{k}{TWIN}: read by no reader: its live file `{k}` "
                       f"{'does not exist' if k not in live else 'names no tenant'}")
        else:
            bad += [f"{k}{TWIN}: {p}" for p in check(k, twins[k])]
    return bad, notes


def cmd_status(a) -> int:
    failing = 0
    for store, (name, check, name_problem) in stores().items():
        obj = cluster(name)
        if obj is None:
            print(f"{store}: ConfigMap {name} does not exist; the next deploy creates it from the repository's seed")
            continue
        meta, data = obj.get("metadata") or {}, obj.get("data") or {}
        live, twins = live_and_twins(data)
        owned = (meta.get("labels") or {}).get(OWNER_LABEL[0]) == OWNER_LABEL[1]
        stamp = (meta.get("annotations") or {}).get(VALIDATED)
        wrote = ("written by this tool, unchanged since" if stamp == digest(data) else
                 "CHANGED since this tool wrote it: edited another way" if stamp else
                 "never written by this tool: the seed, or an object from before the cluster owned it")
        print(f"{store}: ConfigMap {name} · {len(live)} file(s): {', '.join(sorted(live)) or 'none'} · "
              f"{len(twins)} validated cop{'y' if len(twins) == 1 else 'ies'} · "
              f"label {'='.join(OWNER_LABEL)} {'present' if owned else 'absent'} · {wrote}")
        bad, notes = findings(data, check, name_problem)
        if len(json.dumps(data, ensure_ascii=False).encode("utf-8")) > MAX_BYTES:
            bad.append(f"the object holds more than {MAX_BYTES} bytes")
        for p in bad:
            print(f"  ✗ {p}")
        for p in notes:
            print(f"  · {p}")
        if not bad:
            print("  ✓ every file is sound, read by a reader, and its validated copy where it has one")
        failing += len(bad)
    if a.check and failing:
        print(f"✗ refused: {failing} problem(s) in the tenants' declared facts above; correct each file with "
              f"`make tenant-facts-get` and `make tenant-facts-set`")
        return 2
    return 0


def cmd_get(a) -> int:
    name, _check, _name_problem = stores()[a.store]
    d = Path(a.dir)
    if d.exists() and (not d.is_dir() or any(d.iterdir())):
        raise Refused(f"{a.dir} exists and is not an empty directory; nothing was written there")
    obj = cluster(name)
    if obj is None:
        raise Refused(f"ConfigMap {name} does not exist; the next deploy creates it from the repository's seed")
    data = obj.get("data") or {}
    live, _twins = live_and_twins(data)
    for key in live:
        if "/" in key or key.startswith("."):
            raise Fault(f"ConfigMap {name} holds a key `{key}` that is no file name")
    d.mkdir(parents=True, exist_ok=True)
    for key, text in live.items():
        (d / key).write_text(str(text), encoding="utf-8")
    (d / FETCHED).write_text(json.dumps({"store": a.store, "configmap": name, "digest": digest(data),
                                         "resourceVersion": (obj.get("metadata") or {}).get("resourceVersion")}),
                             encoding="utf-8")
    print(f"{a.store}: {len(live)} file(s) of ConfigMap {name} written to {a.dir}: {', '.join(sorted(live)) or 'none'}")
    return 0


def fetched(directory: str, store: str) -> dict:
    """What `get` recorded in the directory; refused when it recorded nothing for this store."""
    try:
        got = json.loads(Path(directory, FETCHED).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        got = None
    if not isinstance(got, dict) or got.get("store") != store or not got.get("digest"):
        raise Refused(f"{directory} was not fetched for store {store} by `make tenant-facts-get` (no {FETCHED}); "
                      f"fetch the cluster's files into an empty directory, edit them there, and set from it")
    return got


def cmd_set(a) -> int:
    name, check, _name_problem = stores()[a.store]
    new = files_of(a.dir)
    if not new:
        raise Refused(f"{a.dir} holds no file: that write would remove every tenant's declarations")
    bad = problems_of(new, check)
    if bad:
        raise Refused(f"{len(bad)} problem(s) in {a.dir}; ConfigMap {name} on the cluster is as it was:\n"
                      + "\n".join(f"  ✗ {p}" for p in bad))
    base = fetched(a.dir, a.store)
    obj = cluster(name)
    if obj is None:
        raise Refused(f"ConfigMap {name} does not exist; the next deploy creates it from the repository's seed, then "
                      f"fetch it again")
    meta, held = obj.get("metadata") or {}, obj.get("data") or {}
    if digest(held) != base["digest"]:
        raise Refused(f"ConfigMap {name} changed since {a.dir} was fetched (resourceVersion "
                      f"{base.get('resourceVersion')} then, {meta.get('resourceVersion')} now): fetch again with "
                      f"`make tenant-facts-get` into an empty directory and redo the edit there. Nothing was written.")
    old, _twins = live_and_twins(held)
    added, removed = sorted(set(new) - set(old)), sorted(set(old) - set(new))
    changed = sorted(k for k in set(new) & set(old) if new[k] != old[k])
    named = sorted({k.strip() for k in (a.remove or "").split(",") if k.strip()})
    if named != removed:
        raise Refused(f"ConfigMap {name} holds {removed or 'no key'} that {a.dir} lacks, and --remove names "
                      f"{named or 'none'}. A removed file is a tenant's declarations no longer in force: name exactly "
                      f"the keys to remove. Nothing was written.")
    data = dict(new, **{k + TWIN: v for k, v in new.items()})
    stamped = (meta.get("annotations") or {}).get(VALIDATED) == digest(data)
    labelled = (meta.get("labels") or {}).get(OWNER_LABEL[0]) == OWNER_LABEL[1]
    print(f"{a.store}: ConfigMap {name} · added {added or 'none'} · changed {changed or 'none'} · "
          f"removed {removed or 'none'} · unchanged {len(set(new) & set(old)) - len(changed)}")
    if held == data and stamped and labelled:
        print("  nothing to write: the cluster holds exactly these files and their validated copies")
        return 0
    if a.dry_run:
        print("  dry run: every file is sound, nothing was written")
        return 0
    doc = {"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": name, "namespace": os.environ.get("NS") or "aletheia",
                        "labels": {OWNER_LABEL[0]: OWNER_LABEL[1]}, "annotations": {VALIDATED: digest(data)},
                        "resourceVersion": str(meta.get("resourceVersion") or "")},
           "data": data}
    got = kube(["replace", "-f", "-"], stdin=json.dumps(doc))
    if got.returncode != 0:
        raise Fault(f"ConfigMap {name} was not written and is as it was: {got.stderr.strip()}")
    print(f"  ✓ written, with {len(new)} validated cop{'y' if len(new) == 1 else 'ies'}. The pods that mount it read "
          f"the new files at the kubelet's next sync (Kubernetes' default is about a minute; not measured here) and "
          f"at their next scan; none restarts. Fetch again before the next edit.")
    return 0


def seed(store: str) -> dict:
    """The data of a store's seed in the repository, `k8s/00-base/<store>-cm.yaml`."""
    import yaml
    path = REPO / "k8s" / "00-base" / f"{store}-cm.yaml"
    try:
        return {str(k): str(v) for k, v in (yaml.safe_load(path.read_text(encoding="utf-8"))["data"] or {}).items()}
    except (OSError, yaml.YAMLError, KeyError, TypeError) as e:
        raise Fault(f"the seed {path.relative_to(REPO)} could not be read: {e!r}") from e


def cmd_adopt(_a) -> int:
    """A cluster that holds none of the three objects gets each as `set` writes it, from the repository's seed:
    labelled, stamped, each file with its validated copy. One that holds any keeps all three as they are: what a
    deployer or an earlier deploy put there is never replaced here, and verify-deploy's check still reads it."""
    every = stores()
    held = {store: cluster(name) for store, (name, _c, _n) in every.items()}
    there = sorted(every[s][0] for s, obj in held.items() if obj is not None)
    if there:
        print(f"  [tenant-facts] the cluster holds {', '.join(there)}: kept as they are, nothing adopted or created "
              f"(the seeds of the others come from the deploy's create)")
        return 0
    docs = {}
    for store, (name, check, _name_problem) in every.items():
        new = seed(store)
        bad = problems_of(new, check)
        if bad:
            raise Refused(f"the seed of {name} is unsound, nothing was created:\n" + "\n".join(f"  ✗ {p}" for p in bad))
        data = dict(new, **{k + TWIN: v for k, v in new.items()})
        docs[store] = {"apiVersion": "v1", "kind": "ConfigMap",
                       "metadata": {"name": name, "namespace": os.environ.get("NS") or "aletheia",
                                    "labels": {OWNER_LABEL[0]: OWNER_LABEL[1]}, "annotations": {VALIDATED: digest(data)}},
                       "data": data}
    for store, doc in docs.items():
        got = kube(["create", "-f", "-"], stdin=json.dumps(doc))
        if got.returncode != 0:
            raise Fault(f"ConfigMap {doc['metadata']['name']} was not created: {got.stderr.strip()}")
        n = len(doc["data"]) // 2
        print(f"  [tenant-facts] {store}: ConfigMap {doc['metadata']['name']} created from the repository's seed with "
              f"{n} validated cop{'y' if n == 1 else 'ies'} (adopted: written as tenant-facts-set writes it)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="verb", required=True)
    st = sub.add_parser("status")
    st.add_argument("--check", action="store_true", help="exit 2 when the cluster holds a problem the readers meet")
    st.set_defaults(run=cmd_status)
    names = ("known-env", "infrastructure", "crown-jewels")
    g = sub.add_parser("get")
    g.add_argument("store", choices=names)
    g.add_argument("dir")
    g.set_defaults(run=cmd_get)
    s = sub.add_parser("set")
    s.add_argument("store", choices=names)
    s.add_argument("dir")
    s.add_argument("--remove", default="", help="the keys the cluster holds that this write removes, exactly")
    s.add_argument("--dry-run", action="store_true", help="validate and compare; write nothing")
    s.set_defaults(run=cmd_set)
    sub.add_parser("adopt").set_defaults(run=cmd_adopt)
    a = ap.parse_args()
    try:
        return a.run(a)
    except Refused as e:
        print(f"✗ refused: {e}")
        return 2
    except Fault as e:
        print(f"✗ fault: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
