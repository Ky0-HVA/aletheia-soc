#!/usr/bin/env python3
"""Read-only scan of this host against what the platform needs, run before anything is installed or downloaded.

    python3 scripts/host-scan.py              # make scan
    python3 scripts/host-scan.py --up         # what make up runs first (SKIP_HOST_SCAN=1 skips it)

Reads CPU threads, RAM, the size and free bytes of each filesystem the deploy writes to (k3s's data directory and
its local-path volumes, OLLAMA_STORE, the Ceph OSD file, /), the NVIDIA cards and the OS. Needs no k3s, no root and
no network. Compares them with what each AI layout under k8s/06-ai/layouts/ needs, computed from the manifests by
scripts/host_needs.py: the figures of the host requirements table, at their minimum.

The layout judged is AI_LAYOUT from the environment when set, else the site file's (SITE_ENV, default
k8s/00-base/site.env, read by scripts/site-env.sh, its .example's value when the site file does not set it).
Exit 0: the scan completed and printed its verdict · 1: STRICT=1 and the selected layout is SHORT or a reading it
needs is UNKNOWN; --up and a GPU lane of the selected layout is SHORT (the other lines are printed and stop
nothing: disk is judged at the volumes' planned size, and make up's own preflight reads CPU and disk again) ·
2: refused, the reason named (a missing Python package, an unreadable site file or manifest).
"""
from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
try:
    import yaml
    import host_needs
    from host_memory import quantity
except ImportError as e:
    yaml = host_needs = None
    MISSING = e.name

FITS, SHORT, UNKNOWN = "FITS", "SHORT", "UNKNOWN"
K3S_CONFIG = Path("/etc/rancher/k3s/config.yaml")
K3S_DATA_DIR = "/var/lib/rancher/k3s"
OLLAMA_STORE = "/var/lib/aletheia"
BASALT_CC_MAJOR = 12


class Refusal(Exception):
    """A configuration the scan cannot judge: exit 2 with its reason."""


def run(argv: list[str], timeout: float = 10) -> tuple[int, str, str]:
    """(exit code, stdout, stderr) of a program; -1 when it could not run or timed out. Never raises."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        return -1, "", str(e)
    return r.returncode, r.stdout, r.stderr



def read_cpu_threads() -> int | None:
    return os.cpu_count()


def read_meminfo(path: str = "/proc/meminfo") -> dict | None:
    """MemTotal and MemAvailable, bytes."""
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return None
    kib = {}
    for line in lines:
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            kib[key] = int(parts[0]) * 1024
    if "MemTotal" not in kib:
        return None
    return {"total": kib["MemTotal"], "available": kib.get("MemAvailable")}


def existing(path: str) -> str:
    """The path, or its nearest ancestor that exists: a directory not made yet lands on that filesystem."""
    p = Path(path)
    while not p.exists() and p != p.parent:
        p = p.parent
    return str(p)


def mount_point(path: str) -> str:
    p = Path(path)
    while not os.path.ismount(p) and p != p.parent:
        p = p.parent
    return str(p)


def read_fs(path: str) -> dict | None:
    """The filesystem that holds (or will hold) `path`: its device, mount point, size and the bytes free to an
    unprivileged user."""
    at = existing(path)
    try:
        st, vfs = os.stat(at), os.statvfs(at)
    except OSError:
        return None
    return {"dev": st.st_dev, "at": mount_point(at), "size": vfs.f_blocks * vfs.f_frsize,
            "free": vfs.f_bavail * vfs.f_frsize}


def parse_gpus(text: str) -> list[dict]:
    """Rows of `nvidia-smi --query-gpu=uuid,memory.total,compute_cap,name --format=csv,noheader,nounits`."""
    cards = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split(",", 3)]
        if len(parts) != 4:
            continue
        uuid, mem, cc, name = parts
        cards.append({"uuid": uuid, "mib": int(mem) if mem.isdigit() else None, "cc": cc, "name": name})
    return cards


def read_gpus() -> list[dict] | None:
    """Every NVIDIA card; [] when nvidia-smi is absent (no card known), None when it is there and fails."""
    if not shutil.which("nvidia-smi"):
        return []
    rc, out, _ = run(["nvidia-smi", "--query-gpu=uuid,memory.total,compute_cap,name",
                   "--format=csv,noheader,nounits"])
    return parse_gpus(out) if rc == 0 else None


def read_bus() -> int | None:
    """NVIDIA display controllers on the PCI bus, driver or not; None when lspci cannot say."""
    rc, out, _ = run(["lspci"])
    if rc != 0:
        return None
    return sum(1 for line in out.splitlines() if re.search(r"(vga|3d)[a-z ]*controller.*nvidia", line, re.I))


def read_os(path: str = "/etc/os-release") -> str | None:
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return None
    kv = {k: v.strip().strip('"') for k, v in (line.split("=", 1) for line in lines if "=" in line)}
    return f"{kv.get('ID', '')} {kv.get('VERSION_ID', '')}".strip() or None


def read_k3s_data_dir() -> str:
    """k3s's data-dir when its config names one (setup-host has not written it on a bare host), else the default."""
    try:
        cfg = yaml.safe_load(K3S_CONFIG.read_text()) or {}
    except (OSError, yaml.YAMLError):
        return K3S_DATA_DIR
    return str(cfg.get("data-dir") or K3S_DATA_DIR) if isinstance(cfg, dict) else K3S_DATA_DIR


def site(key: str) -> str:
    """The site file's value for `key` (its .example's when unset), through the one reader of both."""
    rc, out, err = run(["bash", str(REPO / "scripts" / "site-env.sh"), key])
    if rc != 0:
        why = err.strip() or f"scripts/site-env.sh exited {rc}"
        raise Refusal(f"{key} could not be read from the site file: {why}")
    return out.strip()


def read_osd_present(path: str) -> bool | None:
    try:
        os.stat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    return True


def readings(paths: dict) -> dict:
    """Every reading the verdict uses."""
    return {"cpu": read_cpu_threads(), "mem": read_meminfo(), "gpus": read_gpus(),
            "nvidia_smi": bool(shutil.which("nvidia-smi")), "bus": read_bus(),
            "os": read_os(), "kernel": platform.release() or None,
            "fs": {term: read_fs(p) for term, p in paths.items()}, "osd_present": read_osd_present(paths["osd"])}



def compare(have, need) -> str:
    if have is None or need is None:
        return UNKNOWN
    return FITS if have >= need else SHORT


def gib(b) -> str:
    return "?" if b is None else f"{b / 2 ** 30:.1f} GiB"


def verdict_row(resource: str, layout: str, have: str, need: str, status: str, short: str = "",
                required: bool = True) -> dict:
    return {"resource": resource, "layout": layout, "have": have, "need": need, "status": status,
            "short": short if status == SHORT else "", "required": required}


def cpu_rows(r: dict, needs: dict) -> list[dict]:
    have = r["cpu"]
    return [verdict_row("CPU", lay, f"{have} threads" if have else "?", f"{n['cpu']} threads",
                        compare(have, n["cpu"]), f"{n['cpu'] - (have or 0)} threads") for lay, n in needs.items()]


def ram_rows(r: dict, needs: dict) -> list[dict]:
    have = (r["mem"] or {}).get("total")
    return [verdict_row("RAM", lay, gib(have), gib(n["ram"]), compare(have, n["ram"]),
                        gib(n["ram"] - (have or 0))) for lay, n in needs.items()]


def assign(cards: list[dict], lanes: dict) -> dict:
    """Each lane gets a distinct card, the largest lane the largest card. A lane left without one gets None."""
    pool = sorted(cards, key=lambda c: c["mib"] or 0, reverse=True)
    order = sorted(lanes, key=lambda lane: lanes[lane], reverse=True)
    return {lane: (pool[i] if i < len(pool) else None) for i, lane in enumerate(order)}


def lane_row(layout: str, lane: str, mb: int, card: dict | None, basalt: bool = False) -> dict:
    what = f"GPU {lane} lane"
    if card is None:
        return verdict_row(what, layout, "no card left", f"{mb:,} MiB", SHORT, "a whole card")
    have = f"{card['name']} {card['mib']:,} MiB cc {card['cc']}" if card["mib"] else f"{card['name']} ?"
    status = compare(card["mib"], mb)
    if status == FITS and basalt and not card["cc"].startswith(f"{BASALT_CC_MAJOR}."):
        return verdict_row(what, layout, have, f"{mb:,} MiB, cc {BASALT_CC_MAJOR}.x", SHORT,
                           f"compute capability {BASALT_CC_MAJOR}.x")
    return verdict_row(what, layout, have, f"{mb:,} MiB", status, f"{mb - (card['mib'] or 0):,} MiB")


def cards_unread(r: dict) -> str:
    """Why the cards' memory is not known; empty when it is. A card on the bus the driver does not list is not a
    missing card: the driver is not installed yet (setup-host installs it and asks for a reboot) or is coming up."""
    bus, listed = r.get("bus"), len(r["gpus"] or [])
    if bus == 0:
        return ""
    if bus is not None and bus > listed:
        return f"{bus} NVIDIA card(s) on the bus, {listed} listed by the driver"
    if r["nvidia_smi"] and r["gpus"] is None:
        return "nvidia-smi failed"
    return "" if r["nvidia_smi"] else "no nvidia-smi: no card known"


def short_lanes(rows: list[dict], layout: str) -> list[dict]:
    return [x for x in rows if x["layout"] == layout and x["resource"].startswith("GPU") and x["status"] == SHORT]


def gpu_stop(r: dict, rows: list[dict], needs: dict, layout: str) -> list[str]:
    """What the operator of a host without the cards has to know: found, missing, the choices."""
    found = ", ".join(f"{c['name']} {c['mib'] or '?'} MiB" for c in r["gpus"] or []) or "no NVIDIA card"
    fits = [lay for lay in needs if not short_lanes(rows, lay)]
    wants = "; ".join(f"{lay} " + " + ".join(f"{mb:,}" for mb in sorted(n["vram"].values(), reverse=True)) + " MiB"
                      + (f" (the first of compute capability {BASALT_CC_MAJOR}.x)" if n.get("backend") == "basalt" else "")
                      for lay, n in needs.items())
    choose = (f"set AI_LAYOUT={' or '.join(fits)} in k8s/00-base/site.env: these cards hold it" if fits else
              f"add the cards one tested layout needs, one card per figure: {wants}. Then name it as AI_LAYOUT in "
              "k8s/00-base/site.env")
    return ["", f"  ⏹ STOPPED: nothing was installed or downloaded. AI layout {layout} does not fit this host's cards.",
            f"     found:    {found}",
            *(f"     missing:  {x['resource'][4:]} needs {x['need']} on its own card, short by {x['short']}"
              for x in short_lanes(rows, layout)),
            f"     choice 1: {choose}",
            "     choice 2: SKIP_HOST_SCAN=1 make up installs anyway. No such host has been tested: a lane that cannot",
            "               start stops make up at its last check, before the detection jobs are submitted.",
            "     LLM_BACKUP_URL in the same file gives Kira a second model server on another machine. It does not",
            "     replace the cards: TORA, VERA and the embeddings use only the layout's own lanes."]


def gpu_rows(r: dict, needs: dict) -> list[dict]:
    rows = []
    for lay, n in needs.items():
        lanes = sorted(n["vram"].items(), key=lambda kv: kv[1], reverse=True)
        why = cards_unread(r)
        if why:
            rows += [verdict_row(f"GPU {lane} lane", lay, why, f"{mb:,} MiB", UNKNOWN, required=r["nvidia_smi"])
                     for lane, mb in lanes]
            continue
        picked = assign(r["gpus"] or [], n["vram"])
        basalt = n.get("backend") == "basalt"
        rows += [lane_row(lay, lane, mb, picked[lane], basalt and lane == "heavy") for lane, mb in lanes]
    return rows


def disk_groups(r: dict, terms: dict) -> list[dict]:
    """The terms each filesystem holds, grouped by device; a filesystem that could not be read is its own group."""
    groups = {}
    for term, size in terms.items():
        fs = r["fs"].get(term)
        key = fs["dev"] if fs else f"unread:{term}"
        g = groups.setdefault(key, {"fs": fs, "terms": {}})
        g["terms"][term] = size
    return list(groups.values())


def disk_row(g: dict, fresh: bool | None) -> dict:
    """Size against the whole sum (the table's figure); on a fresh host also free bytes against what is still to be
    written, keeping Ceph's monitor share free."""
    fs, terms = g["fs"], g["terms"]
    need = sum(terms.values()) / host_needs.MON_SHARE
    label = f"Disk {fs['at'] if fs else '?'} ({', '.join(terms)})"
    if fs is None:
        return verdict_row(label, "all", "?", gib(need), UNKNOWN)
    have = f"{gib(fs['size'])} size, {gib(fs['free'])} free"
    if fs["size"] < need:
        return verdict_row(label, "all", have, f"{gib(need)} size", SHORT, f"{gib(need - fs['size'])} of size")
    to_write = sum(v for k, v in terms.items() if k != "os")
    room = fs["free"] - (1 - host_needs.MON_SHARE) * fs["size"]
    if fresh and room < to_write:
        return verdict_row(label, "all", have, f"{gib(to_write)} free", SHORT, f"{gib(to_write - room)} free")
    return verdict_row(label, "all", have, f"{gib(need)} size" + (f", {gib(to_write)} free" if fresh else ""), FITS)


def disk_rows(r: dict, terms: dict) -> list[dict]:
    return [disk_row(g, r["osd_present"] is False) for g in disk_groups(r, terms)]


def layout_status(rows: list[dict], layout: str) -> str:
    mine = [x for x in rows if x["layout"] in (layout, "all")]
    if any(x["status"] == SHORT for x in mine):
        return SHORT
    if any(x["status"] == UNKNOWN and x["required"] for x in mine):
        return UNKNOWN
    return FITS



def table(title: str, rows: list[dict]) -> list[str]:
    if not rows:
        return []
    w = [max(len(x[k]) for x in rows) for k in ("layout", "have", "need")]
    out = ["", title]
    for x in rows:
        mark = x["status"] + (f" by {x['short']}" if x["short"] else "") + ("" if x["required"] else " (not judged)")
        out.append(f"  {x['layout']:<{w[0]}}  have {x['have']:<{w[1]}}  needs {x['need']:<{w[2]}}  {mark}")
    return out


def report(r: dict, rows: list[dict], layout: str, source: str, kvm: str | None) -> list[str]:
    head = [f"Host scan (read-only): {r['os'] or 'OS unknown'}, kernel {r['kernel'] or 'unknown'}"]
    mem = r["mem"] or {}
    head.append(f"  RAM available now: {gib(mem.get('available'))}; cards: "
                + (", ".join(f"{c['name']} ({c['uuid']})" for c in r["gpus"] or []) or "none known"))
    out = head
    for resource in ("CPU", "RAM"):
        out += table(resource, [x for x in rows if x["resource"] == resource])
    out += table("GPU (each lane its own card, the largest lane on the largest card)",
                 [dict(x, layout=f"{x['layout']} {x['resource'][4:]}") for x in rows
                  if x["resource"].startswith("GPU")])
    for x in (x for x in rows if x["resource"].startswith("Disk")):
        out += table(f"{x['resource']}, every layout", [x])
    status = layout_status(rows, layout)
    fit = [lay for lay in dict.fromkeys(x["layout"] for x in rows) if lay != "all" and layout_status(rows, lay) == FITS]
    out += ["", f"Selected layout: {layout} ({source}) → {status}",
            f"Layouts that fit: {', '.join(fit) or 'none'}"]
    return out


def paths() -> dict:
    data = read_k3s_data_dir()
    return {"volumes": f"{data}/storage", "images": data, "floor": data, "os": "/",
            "models": os.environ.get("OLLAMA_STORE") or OLLAMA_STORE, "osd": site("CEPH_OSD_FILE")}


def evaluate(r: dict, needs: dict, terms: dict) -> list[dict]:
    """Every verdict row: CPU, RAM and GPU per layout, disk per filesystem (the same for every layout)."""
    return cpu_rows(r, needs) + ram_rows(r, needs) + gpu_rows(r, needs) + disk_rows(r, terms)


def exit_code(rows: list[dict], layout: str, strict: bool) -> int:
    return int(strict and layout_status(rows, layout) != FITS)


def scan() -> int:
    override = os.environ.get("AI_LAYOUT", "").strip()
    layout = override or site("AI_LAYOUT")
    if layout not in host_needs.layouts():
        raise Refusal(f"AI_LAYOUT={layout!r} names no directory of k8s/06-ai/layouts/: "
                      f"{', '.join(host_needs.layouts())}")
    named = os.environ.get("HOST_SIZE", "").strip() or site("HOST_SIZE")
    size = host_needs.host_size.size_of(named)
    needs = {lay: host_needs.needs(lay, size=size) for lay in host_needs.layouts()}
    terms = host_needs.disk_terms(host_needs.osd_bytes(site("CEPH_OSD_SIZE")), size)
    r = readings(paths())
    rows = evaluate(r, needs, terms)
    vm = quantity(host_needs.lab_capacity()["vm_guest_memory"])
    kvm = None
    source = "AI_LAYOUT from the environment" if override else "the site file's AI_LAYOUT"
    print("\n".join(report(r, rows, layout, source, kvm)))
    print(f"Host size: {named} (HOST_SIZE)" + ("" if size else f"; a smaller one: {host_needs.host_size.SIZES.relative_to(REPO)}"))
    if "--up" in sys.argv[1:]:
        short = short_lanes(rows, layout)
        print("\n".join(gpu_stop(r, rows, needs, layout)) if short else "  make up goes on: the cards do not stop it")
        return int(bool(short))
    rc = exit_code(rows, layout, os.environ.get("STRICT") == "1")
    if rc:
        print(f"  ⏹ STOPPED before installing anything: {layout} is {layout_status(rows, layout)} on this host. Free "
              "or add what the SHORT lines name, choose a layout that fits (AI_LAYOUT in the site file), or "
              "SKIP_HOST_SCAN=1 to go on anyway.")
    return rc


def main() -> int:
    if os.environ.get("SKIP_HOST_SCAN") == "1":
        print("  ⏭ host scan skipped (SKIP_HOST_SCAN=1): nothing compared this host with what the platform needs")
        return 0
    if host_needs is None:
        fix = ("install PyYAML (apt install python3-yaml · pacman -S python-yaml · python3 -m pip install pyyaml)"
               if MISSING == "yaml" else "restore it from the repository")
        print(f"  ✗ host scan refused: the Python module {MISSING!r} is missing: {fix}, then run it again.")
        return 2
    try:
        return scan()
    except Refusal as e:
        print(f"  ✗ host scan refused: {e}")
        return 2
    except (OSError, KeyError, ValueError, TypeError, yaml.YAMLError) as e:
        print(f"  ✗ host scan refused: the needs could not be computed from the manifests: {type(e).__name__}: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
