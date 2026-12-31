"""A scenario's events as the lake would hold them, pushed through the REAL gateway VRL.

What a detection reads is what the vendor MAPPER emits, not what the scenario wrote: a column the
mapper never populates looks perfect in review and holds nothing. So each stage — envelope →
ocsf_<vendor> → validate_ocsf — runs as its own `vector vrl` over the program the gateway ConfigMap
ships, because each remap transform compiles independently. Nothing here re-types a mapper.

Offline. `vector vrl` runs from the binary on PATH, else from the gateway Deployment's own image
through docker — the way `make vector-validate` runs it. `runner()` says which, or why neither can.
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import shutil
import subprocess

import yaml

REPO = pathlib.Path(__file__).resolve().parents[1]
DEPLOYMENT = REPO / "k8s/03-pipeline/vector-gateway-deployment.yaml"

NOW = dt.datetime(2026, 8, 3, 12, 0, tzinfo=dt.timezone.utc)

_ENV_REF = re.compile(r"\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?-)([^}]*))?\}|\$([A-Za-z0-9_]+)")


def _interpolate(source: str, env: dict) -> str:
    def one(m) -> str:
        if m.group(0) == "$$":
            return "$"
        if m.group(4) is not None:
            if m.group(4) in env:
                return env[m.group(4)]
            raise RuntimeError(f"${m.group(4)} has no value in {DEPLOYMENT.name} — Vector interpolates a bare "
                               f"`$name` in its config text, so the gateway could not load this config either")
        name, op, default = m.group(1), m.group(2), m.group(3)
        val = env.get(name)
        if val is None or (op == ":-" and val == ""):
            if op is None:
                raise RuntimeError(f"${{{name}}} has no value in {DEPLOYMENT.name} and no default — "
                                   f"the gateway could not load this config either")
            return default
        return val
    return _ENV_REF.sub(one, source)


_SOURCE_METER_ROUTES = {
    "lab_history": '!exists(%aletheia_intake) && .tenant_id == "lab"',
    "lab_suricata": '%aletheia_intake.decision == "accept" && %aletheia_intake.tenant_id == "lab" && %aletheia_intake.source_id == "host-suricata"',
    "lab_other": '%aletheia_intake.decision == "accept" && %aletheia_intake.tenant_id == "lab" && %aletheia_intake.source_id != "host-suricata"',
}


def vendor_mappers(gw, seal, _consumers):
    """Walk every route that selects vendor remaps for the live intake regression."""
    gtr = gw["transforms"]
    if gtr.get("source_meter", {}).get("type") != "route":
        raise ValueError("missing source_meter route")
    mappers = {}

    def sealing(c):
        return (gtr.get(c) or {}).get("type") == "remap" \
            and str(gtr[c].get("source") or "").strip("\n") == seal.strip("\n")
    for rk, rv in gtr.items():
        if (rv or {}).get("type") != "route":
            continue
        exits = [f"{rk}.{n}" for n in (rv.get("route") or {})] + \
            ([f"{rk}._unmatched"] if rv.get("reroute_unmatched", True) is not False else [])
        if rk == "source_meter":
            routes = {k: " ".join(str(v or "").split()) for k, v in (rv.get("route") or {}).items()}
            inputs = gtr.get("envelope", {}).get("inputs", [])
            if (rv.get("inputs") != ["unwrap"] or routes != _SOURCE_METER_ROUTES
                    or not rv.get("reroute_unmatched") or sorted(inputs) != sorted(exits)
                    or [c for c, i in _consumers(gw, "unwrap").items() if "unwrap" in i] != [rk] or _consumers(gw, rk) != {"envelope": inputs}):
                raise ValueError("source_meter must send mutually exclusive intake-proven outputs, including unmatched, only to envelope")
            continue
        if all(_consumers(gw, o) and all(sealing(c) for c in _consumers(gw, o)) for o in exits):
            continue
        for name, cond in (rv.get("route") or {}).items():
            vendors = re.findall(r'\.aletheia\.vendor\s*==\s*"([^"]+)"', str(cond))
            consumers = _consumers(gw, f"{rk}.{name}")
            for c in (k for k in consumers if (gtr.get(k) or {}).get("type") == "remap"):
                mappers.setdefault(c, set()).update(vendors)
    return mappers


def gateway_transforms() -> dict:
    """The gateway's transforms, each `source` interpolated as Vector interpolates its config at load,
    from the env the gateway Deployment declares.

    `vector vrl` runs a program, not a config, so it interpolates nothing: the trust boundary's
    `${GATEWAY_TRUSTED_PROXY_CIDRS:-10.0.0.0/8,…}` reached it as text, split into three "CIDRs" of
    which only 172.16.0.0/12 parsed, and a proxy in 10.0.0.0/8 was untrusted offline while production
    trusts it — `web_proxy_xff` was predicted on the proxy's address instead of the attacker's."""
    cm = yaml.safe_load((REPO / "k8s/03-pipeline/vector-gateway-configmap.yaml").read_text())
    tr = yaml.safe_load(cm["data"]["vector.yaml"])["transforms"]
    env = {str(e["name"]): str(e["value"]) for e in _gateway_container().get("env") or []
           if isinstance(e, dict) and "value" in e}
    env.update(_configmap_env(_gateway_container().get("env") or []))
    for t in tr.values():
        if isinstance(t, dict) and isinstance(t.get("source"), str):
            t["source"] = _interpolate(t["source"], env)
    return tr


def _configmap_env(entries: list) -> dict:
    """The env the gateway takes from a ConfigMap of this repository (`valueFrom.configMapKeyRef`), read
    from the manifest the deploy applies, so the offline run sees the values production does."""
    out = {}
    for e in entries:
        ref = ((e.get("valueFrom") or {}).get("configMapKeyRef") or {}) if isinstance(e, dict) else {}
        if not ref:
            continue
        for f in sorted((REPO / "k8s").rglob("*.yaml")):
            if f.name == "secrets.yaml":
                continue
            for doc in yaml.safe_load_all(f.read_text()):
                if (isinstance(doc, dict) and doc.get("kind") == "ConfigMap"
                        and (doc.get("metadata") or {}).get("name") == ref.get("name")
                        and ref.get("key") in (doc.get("data") or {})):
                    out[str(e["name"])] = str(doc["data"][ref["key"]])
    return out


def _gateway_container() -> dict:
    """The vector container of the gateway Deployment, or {} when it names none."""
    for doc in yaml.safe_load_all(DEPLOYMENT.read_text()):
        spec = (((doc or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
        for c in spec.get("containers") or []:
            if str(c.get("image") or "").startswith("timberio/vector:"):
                return c
    return {}


def gateway_image() -> str:
    """The vector image the gateway Deployment runs, or "" when it names none."""
    return str(_gateway_container().get("image") or "")


def _exec(kind: str, ref: str, program: str, events: list, timeout: int):
    """One `vector vrl` run: `ref` is the binary (native) or the image (docker). The program goes as
    the argument and the events on stdin, so the container needs no mount — a bind mount of a local
    temp dir names the wrong host under a remote docker context and an unreadable one under SELinux."""
    head = ["docker", "run", "--rm", "-i", ref, "vrl"] if kind == "docker" else [ref, "vrl"]
    return subprocess.run(head + ["-z", "UTC", "--", program + "\nencode_json(.)\n"],
                          input="\n".join(json.dumps(e) for e in events) + "\n",
                          capture_output=True, text=True, timeout=timeout)


def _rows(stdout: str) -> list:
    out = []
    for line in stdout.splitlines():
        if line.strip():
            try:
                out.append(json.loads(json.loads(line)))
            except (json.JSONDecodeError, TypeError):
                pass
    return out


_PROBED: dict = {}


def _probe(kind: str, ref: str) -> tuple:
    """(ok, detail): a one-event program through this runner — the version when it works, the
    failure when it does not. A first docker run may pull the image, hence its longer budget."""
    try:
        r = _exec(kind, ref, ".", [{"probe": 1}], timeout=600 if kind == "docker" else 60)
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"{type(e).__name__}: {e}"
    if _rows(r.stdout) != [{"probe": 1}]:
        msg = (r.stderr or r.stdout or "").strip()
        return False, msg.splitlines()[-1] if msg else f"rc {r.returncode}, no output"
    if kind == "docker":
        return True, ""
    try:
        v = subprocess.run([ref, "--version"], capture_output=True, text=True, timeout=30).stdout.split()
    except (OSError, subprocess.SubprocessError):
        v = []
    return True, " ".join(v[:2]) or "version unknown"


def _select() -> tuple:
    """(kind, ref, how) of the first runner that works, or (None, "", why none does). Each one is
    probed once per process, so a stopped daemon is one line for a whole sweep, not one per scenario."""
    image = gateway_image()
    native, docker = shutil.which("vector"), shutil.which("docker")
    tried = [] if native else ["no `vector` on PATH"]
    if not docker:
        tried.append("no `docker` on PATH")
    elif not image:
        tried.append(f"{DEPLOYMENT.name} names no timberio/vector image")
    for kind, ref in (("native", native), ("docker", image if docker else "")):
        if not ref:
            continue
        if (kind, ref) not in _PROBED:
            _PROBED[kind, ref] = _probe(kind, ref)
        ok, detail = _PROBED[kind, ref]
        if ok:
            return kind, ref, (f"`vector` on PATH ({detail}); the gateway runs {image or 'an unnamed image'}"
                               if kind == "native" else f"docker {ref}, the gateway Deployment's own image")
        tried.append(f"{kind} {ref}: {detail}")
    return None, "", "; ".join(tried)


def runner() -> tuple:
    """(`native` | `docker`, what ran), or (None, why neither could run here)."""
    kind, _, how = _select()
    return kind, how


def _vrl(program: str, events: list) -> tuple:
    """One remap stage, run exactly as the pipeline compiles it. Returns (rows, stderr)."""
    if not events:
        return [], ""
    kind, ref, how = _select()
    if kind is None:
        raise RuntimeError(f"the gateway VRL cannot run here: {how}")
    r = _exec(kind, ref, program, events, timeout=300)
    return _rows(r.stdout), r.stderr


def map_events(events: list, default: str, tr: dict) -> dict:
    """`{"rows": [...], "error": None | str}` — the events after the gateway. Each event goes to the mapper the
    ENVELOPE would pick (`.aletheia.vendor ?? .vendor ?? X-Aletheia-Vendor`); `default` is the vendor of an event
    that names none."""
    groups: dict = {}
    for e in events:
        v = str(((e.get("aletheia") or {}) if isinstance(e.get("aletheia"), dict) else {})
                .get("vendor") or e.get("vendor") or default)
        groups.setdefault(v, []).append(dict(e, **{"X-Aletheia-Vendor": v}))

    rows: list = []
    for v, batch in sorted(groups.items()):
        mapper = f"ocsf_{v}"
        if mapper not in tr:
            return {"rows": [], "error": f"no gateway transform {mapper}"}
        cur = batch
        for stage in ("envelope", mapper, "validate_ocsf"):
            cur, err = _vrl(tr[stage]["source"], cur)
            if "error[E" in err:
                return {"rows": [], "error": f"{stage} did not compile for vendor {v}"}
            if not cur:
                break
        rows += cur
    return {"rows": rows, "error": None}
