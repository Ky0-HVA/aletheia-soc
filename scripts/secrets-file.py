#!/usr/bin/env python3
"""The operator's secrets.yaml — the one tool that reads it and the one that writes it. It prints NAMES,
never a value.

  secrets-file.py check  <secrets.yaml> <k8s dir>              refuse a file the deploy cannot run on
  secrets-file.py fill   <secrets.yaml> <k8s dir> [--dry-run]  build it to the template, generating what is unset
  secrets-file.py rotate <secrets.yaml> <k8s dir> <s.key,…>    the same, with new values for these keys
  secrets-file.py set    <secrets.yaml> <k8s dir> <s.key=ENV,…> the same, these keys from these variables
  secrets-file.py set-once <secrets.yaml> <k8s dir> <s.key=ENV,…> `set`, refused when a key already holds a value
  secrets-file.py set-entry  <secrets.yaml> <k8s dir> <secret> <key=ENV,…>  add or replace per-item keys of an open Secret
  secrets-file.py drop-entry <secrets.yaml> <k8s dir> <secret> <key,…>      remove per-item keys of an open Secret
  secrets-file.py key-pairs <secrets.yaml>          refuse a key pair the template declares (an Ed25519 seed and its
                                                    public key) that is unset or does not match
  secrets-file.py declared-tenants <secrets.yaml>   the tenants its aletheia-tenant-customers document declares, as
                                                    {tenant: IRIS customer} JSON (names only); nothing without it

THE FILE IS THE ONE OWNER of every credential in it. Every deploy re-applies it, so anything else that
wrote those Secrets would be reverted by it, or revert it. `fill` is how a missing password comes to
exist, built against the template beside the file (`secrets.yaml.example`):

  * a value you declared is kept exactly, wherever it sat in your file and whatever its form. One `fill`
    cannot read as you meant it (not valid base64 under data:, or what YAML reads as a number or a
    boolean) is refused by name, and nothing is written;
  * a key the template declares and your file leaves unset — absent, empty or a placeholder — gets a
    random value, unless the template marks its Secret `aletheia.io/issued-by: external`: an AWS key
    cannot be invented, so it keeps the placeholder and is listed for you to fill by hand;
  * the result has the template's layout — its documents, order and comments. A key or a Secret your
    file has and the template does not is carried over unchanged, and listed.

A key the template marks `aletheia.io/key-pair: ed25519` is a seed (32 random bytes in hex); one marked
`aletheia.io/public-key-of: <secret>.<key>` is derived from that seed, never generated or typed, and needs the python
package cryptography on this host. A public key your file holds that is not its seed's is refused by name, and nothing
is written; `rotate` of the seed derives it again.

`set` is how an externally issued key gets in without being typed: the value is read from the named
environment variable, never from an argument (`make intake-ca` hands it the CA it made once).

`set-entry` and `drop-entry` are for the one kind of credential the template cannot list: one per item that is
data, not a manifest (an `s3-pull` source's read-only key, filed under the reference the tenant registry gave the
source). The template marks such a Secret `aletheia.io/entries: open`; only there may a key the template does not
declare be written, from an environment variable like `set`, or removed. Every other Secret keeps exactly the keys
the template declares plus what your file already carried.

Before anything is written the result is parsed back, and every key your file had is compared with what
it held: a declared value that differs, or a key that is gone, and nothing is written. The file is
replaced atomically and keeps its mode; a new one is 0600.

ONE GENERATED SHAPE serves every system: 40 characters of [A-Za-z0-9_] holding an upper, a lower, a digit
and `_`. Wazuh refuses a password without all four classes (and caps it at 64), and
`_` is the one symbol Wazuh accepts that needs no escaping in a URL, a shell, SQL, JSON or `user:pass`.

`check` refuses a file that does not parse or repeats a key (a missing `---` merges two Secrets and
PyYAML keeps the second), a document without apiVersion/kind, a Secret declared twice, a key under both
data and stringData, invalid base64, a value YAML does not read as text, and a key a manifest requires (a secretKeyRef without
`optional: true`) that is unset — or absent while the template declares it.

exit 0 ok · 2 refused, nothing written
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import secrets
import string
import sys
import tempfile
from pathlib import Path

try:
    import yaml
except ImportError:
    print("  ✗ this host's python3 has no PyYAML, which reads secrets.yaml: install it (python3 -m pip install pyyaml, "
          "or the distribution's python3-yaml), then run this again. Nothing was read or written.")
    sys.exit(2)

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "python"))
from _common.secret_env import is_unset  # noqa: E402

TEMPLATE = "secrets.yaml.example"
ISSUED_BY = "aletheia.io/issued-by"
ENTRIES = "aletheia.io/entries"
DECLARED_TENANTS = "aletheia-tenant-customers"
KEY_PAIR = "aletheia.io/key-pair"
PUBLIC_OF = "aletheia.io/public-key-of"
OWNER = "aletheia.io/owner"
_ENTRY_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_ALPHABET = string.ascii_letters + string.digits + "_"
_CLASSES = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "_")
_SEPARATOR = re.compile(r"^---[ \t]*(#.*)?$")


class Refused(Exception):
    """Nothing was written. The message names what was wrong, never a value."""


class _Strict(yaml.SafeLoader):
    pass


def _no_duplicates(loader, node, deep=False):
    keys = [loader.construct_object(k, deep=deep) for k, _ in node.value]
    dup = sorted({str(k) for k in keys if keys.count(k) > 1})
    if dup:
        raise yaml.constructor.ConstructorError(None, None, f"repeated key(s) {dup} — a missing `---`?",
                                                node.start_mark)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def _public(seed: bytes):
    """The hex public key of a hex Ed25519 seed, None when `seed` is no seed; Refused when this host's python3 lacks
    the package that derives it."""
    from agents import content
    missing = content.library_problem()
    if missing:
        raise Refused(f"{missing}, then this again — nothing written")
    try:
        raw = bytes.fromhex(seed.decode("ascii").strip())
        return content.public_key(raw).hex().encode("ascii") if len(raw) == content.SEED_BYTES else None
    except (UnicodeDecodeError, ValueError):
        return None


def _no_seed(seed_ref: str, public_ref: str, seed) -> str:
    """Why `seed_ref` gives no public key, and the way out; names only."""
    if seed is None or _unset(seed):
        return (f"{seed_ref}: {'absent' if seed is None else 'unset'} — `make secrets-fill` generates it and derives "
                f"{public_ref}")
    return (f"{seed_ref}: declared and not an Ed25519 seed, which is 64 hexadecimal characters (the seed's 32 bytes in "
            f"hex) — write your seed in that form and remove {public_ref} (`make secrets-fill` derives it from your "
            f"seed), or remove both {seed_ref} and {public_ref} from your file and `make secrets-fill` generates a new "
            f"pair (then `make secrets` and activate the content again)")


def fresh() -> str:
    while True:
        value = "".join(secrets.choice(_ALPHABET) for _ in range(40))
        if all(any(c in cls for c in value) for cls in _CLASSES):
            return value


def _unset(value: bytes) -> bool:
    return is_unset(value.decode("utf-8", "replace"))


def _docs(text: str) -> list:
    try:
        return [d for d in yaml.load_all(text, Loader=_Strict) if d is not None]
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None) or getattr(e, "context_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        raise Refused(f"does not parse{where}: {getattr(e, 'problem', None) or type(e).__name__}") from None


def _name(d, i: int = 0) -> str:
    meta = d.get("metadata") if isinstance(d, dict) else None
    return (meta.get("name") if isinstance(meta, dict) else None) or f"<document {i}>"


def _values(doc: dict, name: str) -> tuple[dict, list]:
    """({key: (bytes, section)}, problems) over a Secret's data and stringData."""
    out, problems = {}, []
    for section in ("data", "stringData"):
        block = doc.get(section)
        if block is None:
            continue
        if not isinstance(block, dict):
            problems.append(f"{name}: {section} is not a mapping")
            continue
        for key, raw in block.items():
            key = str(key)
            if key in out:
                problems.append(f"{name}.{key}: declared under both data and stringData — kubectl keeps one silently")
                continue
            if raw is None:
                value = b""
            elif not isinstance(raw, str):
                problems.append(f"{name}.{key}: under {section}: YAML reads it as {type(raw).__name__}, not text — "
                                f"quote it")
                out[key] = (b"", "refused")
                continue
            elif section == "stringData":
                value = raw.encode()
            else:
                try:
                    value = base64.b64decode(raw, validate=True)
                except (binascii.Error, ValueError):
                    problems.append(f"{name}.{key}: under data: and not valid base64 — plain text belongs under "
                                    f"stringData:, or base64 under data:")
                    out[key] = (b"", "refused")
                    continue
            out[key] = (value, section)
    return out, problems


def _chunks(text: str) -> list:
    """The text cut at its `---` lines: each piece is a separator, what follows it, and one document."""
    out, cur = [], []
    for line in text.splitlines(keepends=True):
        if _SEPARATOR.match(line.rstrip("\r\n")) and cur:
            out.append("".join(cur))
            cur = []
        cur.append(line)
    out.append("".join(cur))
    return out


def _entries(text: str) -> tuple[list, list]:
    """([{name, kind, doc, values, chunk}], problems), one entry per document in file order."""
    _docs(text)
    entries, problems, seen = [], [], set()
    for chunk in _chunks(text):
        docs = _docs(chunk)
        if not docs:
            continue
        n = len(entries) + 1
        if len(docs) > 1:
            problems.append(f"document {n}: {len(docs)} documents with no `---` between them")
            continue
        d = docs[0]
        if not (isinstance(d, dict) and d.get("apiVersion") and d.get("kind")):
            problems.append(f"document {n} has no apiVersion/kind")
            continue
        if not isinstance(d.get("metadata") or {}, dict):
            problems.append(f"document {n}: metadata is not a mapping")
            continue
        name = _name(d, n)
        if (d["kind"], name) in seen:
            problems.append(f"{name}: declared twice — the second silently replaces the first")
        seen.add((d["kind"], name))
        values, bad = _values(d, name) if d["kind"] == "Secret" else ({}, [])
        problems += bad
        entries.append({"name": name, "kind": d["kind"], "doc": d, "values": values, "chunk": chunk})
    return entries, problems


def _template(path: Path) -> tuple[str, list]:
    """(text, [{name, doc, external, keys: {key: (start, end, bytes)}, tail, indent}]) of the template
    beside `path` — each key with the span of its value in the text, `tail` where a key is appended."""
    tpath = path.with_name(TEMPLATE)
    if not tpath.exists():
        raise Refused(f"no {TEMPLATE} beside {path.name} — the template is what the file is built to")
    text = tpath.read_text()
    out = []
    for node, doc in zip(yaml.compose_all(text, Loader=yaml.SafeLoader), yaml.safe_load_all(text)):
        if not (isinstance(doc, dict) and doc.get("kind") == "Secret"):
            continue
        name = _name(doc)
        top = {k.value: v for k, v in node.value}
        if "stringData" in top or not isinstance(top.get("data"), yaml.MappingNode):
            raise Refused(f"{TEMPLATE}: {name} must declare its keys under data:")
        pairs = top["data"].value
        keys = {k.value: (v.start_mark.index, v.end_mark.index, base64.b64decode(str(doc["data"][k.value])))
                for k, v in pairs}
        nl = text.find("\n", pairs[-1][1].end_mark.index)
        annotations = (doc.get("metadata") or {}).get("annotations") or {}
        out.append({"name": name, "doc": doc, "external": annotations.get(ISSUED_BY) == "external",
                    "open": annotations.get(ENTRIES) == "open", "pair": annotations.get(KEY_PAIR) == "ed25519",
                    "public_of": tuple(str(annotations.get(PUBLIC_OF)).split(".", 1)) if annotations.get(PUBLIC_OF) else None,
                    "keys": keys, "tail": nl + 1 if nl >= 0 else len(text),
                    "indent": " " * pairs[0][0].start_mark.column})
    return text, out


def _labels(doc: dict) -> dict:
    labels = (doc.get("metadata") or {}).get("labels") if isinstance(doc.get("metadata") or {}, dict) else None
    return labels if isinstance(labels, dict) else {}


def _refs(k8s: Path) -> dict:
    """{(secret, key): required?} over every secretKeyRef in the manifests."""
    out: dict = {}

    def walk(node):
        if isinstance(node, dict):
            ref = node.get("secretKeyRef")
            if isinstance(ref, dict) and ref.get("name") and ref.get("key"):
                k = (ref["name"], ref["key"])
                out[k] = out.get(k, False) or not ref.get("optional", False)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    for f in sorted(k8s.rglob("*.yaml")):
        if f.name == "secrets.yaml":
            continue
        try:
            for d in yaml.safe_load_all(f.read_text()):
                walk(d)
        except yaml.YAMLError:
            continue
    return out


def check(path: Path, k8s: Path) -> tuple[list, list]:
    try:
        entries, refused = _entries(path.read_text())
    except Refused as e:
        return [f"{path.name} {e}"], []
    try:
        _, tdocs = _template(path)
    except Refused as e:
        return [str(e)], []
    noted, refs = [], _refs(k8s)
    mine = {e["name"]: e["values"] for e in entries if e["kind"] == "Secret"}
    external = {t["name"] for t in tdocs if t["external"]}
    declared = {(n, k) for n, vals in mine.items() for k in vals} | {(t["name"], k) for t in tdocs for k in t["keys"]}
    for name, key in sorted(declared):
        value, section = (mine.get(name) or {}).get(key, (None, None))
        if section == "refused" or (value is not None and not _unset(value)):
            continue
        state = "absent" if value is None else "still empty or a placeholder"
        fix = "issued by an external system — fill it by hand" if name in external else "`make secrets-fill` generates it"
        if refs.get((name, key)):
            refused.append(f"{name}.{key}: required by a manifest and {state} — {fix}")
        elif value is None:
            noted.append(f"{name}.{key}: in the template, not in your file — `make secrets-fill` adds it")
        else:
            noted.append(f"{name}.{key}: placeholder — only optional refs read it, that feature is off")
    for t in tdocs:
        if _labels(t["doc"]).get(OWNER) != "operator":
            continue
        e = next((e for e in entries if e["kind"] == "Secret" and e["name"] == t["name"]), None)
        if e is not None and _labels(e["doc"]).get(OWNER) != "operator":
            refused.append(f"{t['name']}: {TEMPLATE} labels it {OWNER}=operator and your file does not, so `make "
                           f"secrets` and the deploy would send it to the cluster — run `make secrets-fill`, which "
                           f"writes the template's labels; nothing is applied until then")
    try:
        refused += [p for p in key_pairs(tdocs, mine)
                    if any(w in p for w in (" is not the public key of ", "Ed25519 needs", "not an Ed25519 seed"))]
    except Refused as e:
        refused.append(str(e))
    return refused, noted


def key_pairs(tdocs: list, mine: dict) -> list:
    """One problem per key pair the template declares whose seed or public key is unset, or whose public key is not
    the seed's; empty when each is set and matches. Refused when this host cannot derive a public key."""
    bad = []
    if any(t["public_of"] for t in tdocs):
        _public(b"")
    for t in tdocs:
        if not t["public_of"]:
            continue
        seed_ref = ".".join(t["public_of"])
        seed = (mine.get(t["public_of"][0]) or {}).get(t["public_of"][1], (None,))[0]
        for key in t["keys"]:
            have = (mine.get(t["name"]) or {}).get(key, (None,))[0]
            if seed is None or _unset(seed) or _public(seed) is None:
                bad.append(_no_seed(seed_ref, f"{t['name']}.{key}", seed))
            elif have is None or _unset(have):
                bad.append(f"{t['name']}.{key}: absent — `make secrets-fill` derives it from {seed_ref}")
            elif _public(seed) != have.strip():
                bad.append(f"{t['name']}.{key}: is not the public key of {seed_ref} — remove it from your file "
                           f"(`make secrets-fill` derives it) or rotate both, then `make secrets`")
    return bad


def declared_tenants(path: Path) -> dict:
    """{tenant: IRIS customer} of the DECLARED_TENANTS document, {} when the file or the document is absent. Names
    only: these values are names, not credentials."""
    if not path.exists():
        return {}
    try:
        entries, problems = _entries(path.read_text())
    except Refused as e:
        raise Refused(f"{path.name} {e}") from None
    doc = next((e for e in entries if e["kind"] == "Secret" and e["name"] == DECLARED_TENANTS), None)
    if doc is None:
        return {}
    bad = [p for p in problems if p.startswith(f"{DECLARED_TENANTS}.") or p.startswith(f"{DECLARED_TENANTS}:")]
    if bad:
        raise Refused(f"{path.name}: " + "; ".join(bad))
    try:
        return {k: v.decode("utf-8").strip() for k, (v, _) in doc["values"].items()}
    except UnicodeDecodeError:
        raise Refused(f"{path.name}: {DECLARED_TENANTS} holds a value that is not UTF-8 text") from None


def _key(k: str) -> str:
    try:
        if yaml.safe_load(f"{k}: x") == {k: "x"}:
            return k
    except yaml.YAMLError:
        pass
    return json.dumps(k)


def _drift(name: str, mine: dict, tmpl: dict) -> list:
    """What your document says that the template's does not — used from the template, so named."""
    out = [f"{name}: your {f} is not the template's — the template's is used"
           for f in ("apiVersion", "type") if f in mine and mine[f] != tmpl.get(f)]
    tm = tmpl.get("metadata") or {}
    for k, v in ((mine.get("metadata") or {}) if isinstance(mine.get("metadata") or {}, dict) else {}).items():
        if isinstance(v, dict):
            out += [f"{name}: your metadata.{k}.{kk} is not the template's — the template's is used"
                    for kk, vv in v.items() if (tm.get(k) or {}).get(kk) != vv]
        elif tm.get(k) != v:
            out.append(f"{name}: your metadata.{k} is not the template's — the template's is used")
    return out


def _body(chunk: str) -> str:
    lines = chunk.splitlines(keepends=True)
    if lines and _SEPARATOR.match(lines[0].rstrip("\r\n")):
        lines = lines[1:]
    text = "".join(lines)
    return text if text.endswith("\n") else text + "\n"


def _scalar(value: bytes) -> str:
    return base64.b64encode(value).decode() or '""'


def build(path: Path, renew: dict | None = None, entries_set: dict | None = None,
          entries_drop: set | None = None) -> tuple[str, dict]:
    """(the file rebuilt to the template, report). Writes nothing. `renew` maps (secret, key) to the
    value it must hold now, None for a fresh random one. `entries_set` maps (secret, key) to the value of a
    per-item key the template does not declare, `entries_drop` names such keys to remove."""
    renew, entries_set, entries_drop = renew or {}, entries_set or {}, entries_drop or set()
    ttext, tdocs = _template(path)
    mine_text = path.read_text() if path.exists() else ""
    try:
        entries, problems = _entries(mine_text)
    except Refused as e:
        raise Refused(f"{path.name} {e} — fix that line by hand") from None
    if problems:
        raise Refused(f"{path.name}: " + "; ".join(problems) + " — no value you declared is changed, so nothing "
                      f"was written")
    mine = {e["name"]: e for e in entries if e["kind"] == "Secret"}
    report = {"kept": 0, "created": not path.exists(),
              **{k: [] for k in ("generated", "set", "by_hand", "added", "moved", "carried", "notes", "dropped")}}
    edits, planned, derived = [], {}, set()

    def carry(name, key, value):
        planned[(name, key)] = value
        if _unset(value):
            report["by_hand"].append(f"{name}.{key}")
        else:
            report["kept"] += 1

    for t in tdocs:
        e = mine.get(t["name"])
        have = e["values"] if e else {}
        if e is None and not report["created"]:
            report["added"].append(t["name"])
        if e:
            report["notes"] += _drift(t["name"], e["doc"], t["doc"])
        for key, (start, end, template_value) in t["keys"].items():
            ref = f"{t['name']}.{key}"
            value, section = have.get(key, (None, None))
            unset = value is None or _unset(value)
            if renew.get((t["name"], key)) is not None:
                value = renew[(t["name"], key)]
                report["set"].append(ref)
            elif t["public_of"]:
                want = _public(planned.get(t["public_of"], b""))
                if want is None:
                    raise Refused(_no_seed(".".join(t["public_of"]), ref, planned.get(t["public_of"]))
                                  + " — nothing written")
                if unset or value.strip() != want:
                    if not unset and t["public_of"] not in renew:
                        raise Refused(f"{ref} is not the public key of {'.'.join(t['public_of'])}, which your file "
                                      f"declares: remove {ref} from your file (`make secrets-fill` derives it) or "
                                      f"rotate both — nothing written")
                    value = want
                    derived.add((t["name"], key))
                    report["generated"].append(ref + " (derived)")
                else:
                    report["kept"] += 1
            elif (t["name"], key) in renew or (unset and _unset(template_value) and not t["external"]):
                value = (secrets.token_hex(32) if t["pair"] else fresh()).encode()
                report["generated"].append(ref)
            elif not unset:
                report["kept"] += 1
            else:
                value = template_value
                if _unset(value):
                    report["by_hand"].append(ref)
            if e and key not in have:
                report["added"].append(ref)
            if section == "stringData":
                report["moved"].append(ref)
            planned[(t["name"], key)] = value
            edits.append((start, end, _scalar(value)))
        extra = {k: have[k][0] for k in have if k not in t["keys"]}
        for k in sorted(k for n, k in entries_drop if n == t["name"] and k in extra):
            del extra[k]
            report["dropped"].append(f"{t['name']}.{k}")
        placed = {k: v for (n, k), v in entries_set.items() if n == t["name"]}
        for k in extra:
            if k not in placed:
                carry(t["name"], k, extra[k])
                report["carried"].append(f"{t['name']}.{k}")
        for k, v in placed.items():
            extra[k] = v
            planned[(t["name"], k)] = v
            report["set"].append(f"{t['name']}.{k}")
        if extra:
            lead = "" if ttext[:t["tail"]].endswith("\n") else "\n"
            edits.append((t["tail"], t["tail"], lead + "".join(
                f"{t['indent']}{_key(k)}: {_scalar(extra[k])}\n" for k in extra)))

    new = ttext
    for start, end, text in sorted(edits, key=lambda x: (x[0], x[1]), reverse=True):
        new = new[:start] + text + new[end:]
    rebuilt = {t["name"] for t in tdocs}
    for e in entries:
        if e["kind"] == "Secret" and e["name"] in rebuilt:
            continue
        new = new.rstrip("\n") + "\n---\n" + _body(e["chunk"])
        report["carried"].append(e["name"])
        for k, (v, _) in e["values"].items():
            carry(e["name"], k, v)
    _verify(new, entries, planned, set(renew) | set(entries_set) | derived, entries_drop)
    report["changed"] = new != mine_text
    return new, report


def _verify(new: str, entries: list, planned: dict, renewed: set, dropped: set = frozenset()) -> None:
    """Read the rebuilt text back and hold it to what the file had: nothing lost but what was asked to be
    dropped, no declared value changed that was not asked to be, every planned value where it was planned."""
    after, problems = _entries(new)
    if problems:
        raise Refused("the rebuilt file does not read back (" + "; ".join(problems) + ") — nothing written")
    got = {(e["name"], k): v for e in after for k, (v, _) in e["values"].items()}
    docs = {(e["kind"], e["name"]): e["doc"] for e in after}
    lost, changed = [], []
    for e in entries:
        if (e["kind"], e["name"]) not in docs:
            lost.append(e["name"])
        elif e["kind"] != "Secret" and docs[(e["kind"], e["name"])] != e["doc"]:
            changed.append(e["name"])
        for k, (v, _) in e["values"].items():
            if (e["name"], k) in dropped:
                if (e["name"], k) in got:
                    changed.append(f"{e['name']}.{k}")
            elif (e["name"], k) not in got:
                lost.append(f"{e['name']}.{k}")
            elif not _unset(v) and (e["name"], k) not in renewed and got[(e["name"], k)] != v:
                changed.append(f"{e['name']}.{k}")
    changed += [f"{n}.{k}" for (n, k), v in planned.items() if got.get((n, k)) != v]
    if lost or changed:
        raise Refused("the rebuilt file would " + " and ".join(filter(None, [
            f"lose {', '.join(sorted(set(lost)))}" if lost else "",
            f"change {', '.join(sorted(set(changed)))}" if changed else ""])) + " — nothing written")


def _replace(path: Path, text: str) -> None:
    """Write `text` over `path` atomically, keeping its mode (0600 for a new file). The partial file is
    hidden, never ends in .yaml (so no directory apply reads it), and is removed on any failure."""
    mode = path.stat().st_mode & 0o7777 if path.exists() else 0o600
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".partial")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def fill(path: Path, renew: dict | None = None, dry_run: bool = False, entries_set: dict | None = None,
         entries_drop: set | None = None) -> dict:
    new, report = build(path, renew, entries_set, entries_drop)
    if report["changed"] and not dry_run:
        _replace(path, new)
    return report


def _targets(path: Path, targets: list, verb: str) -> dict:
    """{(secret, key): template entry} for `secret.key` names the template declares, or Refused."""
    _, tdocs = _template(path)
    known = {(t["name"], k): t for t in tdocs for k in t["keys"]}
    out, bad = {}, []
    for target in targets:
        pair = tuple(target.split(".", 1))
        if pair not in known:
            bad.append(f"{target} is not a key {TEMPLATE} declares")
        else:
            out[pair] = known[pair]
    if bad or not out:
        raise Refused(f"nothing {verb} — " + ("; ".join(bad) or "no key named"))
    return out


def rotate(path: Path, targets: list) -> dict:
    known = _targets(path, targets, "rotated")
    bad = [f"{n}.{k} is issued by an external system — rotate it there" for (n, k), t in known.items() if t["external"]]
    bad += [f"{n}.{k} has a fixed value in the template" for (n, k), t in known.items()
            if not t["external"] and not _unset(t["keys"][k][2])]
    if bad:
        raise Refused("nothing rotated — " + "; ".join(bad))
    return fill(path, dict.fromkeys(known))


def set_from_env(path: Path, assignments: list) -> dict:
    """`secret.key=VARIABLE` each: the key takes the variable's value, which never passes through argv.
    A variable absent from the environment is refused; an empty one is written empty (a session token
    cleared for a permanent key)."""
    pairs = dict(a.split("=", 1) if "=" in a else (a, "") for a in assignments)
    known = _targets(path, list(pairs), "set")
    missing = [f"{v or '<no variable>'} (for {t})" for t, v in pairs.items() if not v or v not in os.environ]
    if missing:
        raise Refused("nothing set — not in the environment: " + ", ".join(missing))
    return fill(path, {pair: os.environ[pairs[".".join(pair)]].encode() for pair in known})


def set_once_from_env(path: Path, assignments: list) -> dict:
    """`set`, refused when a named key already holds a value: a key issued once (a CA customers pin) is never
    replaced by this tool."""
    entries, problems = _entries(path.read_text()) if path.exists() else ([], [])
    if problems:
        raise Refused(f"{path.name}: " + "; ".join(problems))
    mine = {e["name"]: e["values"] for e in entries if e["kind"] == "Secret"}
    held = []
    for a in assignments:
        name, _, key = a.split("=", 1)[0].partition(".")
        value = (mine.get(name) or {}).get(key, (None,))[0]
        if value is not None and not _unset(value):
            held.append(f"{name}.{key}")
    if held:
        raise Refused("nothing set: already declared, and a value issued once is never replaced here: " + ", ".join(held))
    return set_from_env(path, assignments)


def _open(path: Path, name: str, keys: list, verb: str) -> None:
    """Refused unless the template marks Secret `name` open to per-item keys and each key is one it does not
    itself declare."""
    _, tdocs = _template(path)
    t = next((t for t in tdocs if t["name"] == name), None)
    if t is None or not t["open"]:
        raise Refused(f"nothing {verb}: {name} is not a Secret {TEMPLATE} marks `{ENTRIES}: open`")
    bad = [k for k in keys if not _ENTRY_KEY.fullmatch(k) or k in t["keys"]]
    if bad or not keys:
        raise Refused(f"nothing {verb}: " + (", ".join(f"{name}.{k}" for k in bad) + " is not a per-item key name "
                                               "(or is one the template declares: use `set`)" if bad else "no key named"))


def set_entries_from_env(path: Path, name: str, assignments: list) -> dict:
    """`key=VARIABLE` each, into a Secret the template opens to per-item keys: the key takes the variable's value,
    which never passes through argv. A variable absent from the environment is refused."""
    pairs = dict(a.split("=", 1) if "=" in a else (a, "") for a in assignments)
    _open(path, name, list(pairs), "set")
    missing = [f"{v or '<no variable>'} (for {name}.{k})" for k, v in pairs.items() if not v or v not in os.environ]
    if missing:
        raise Refused("nothing set: not in the environment: " + ", ".join(missing))
    return fill(path, entries_set={(name, k): os.environ[v].encode() for k, v in pairs.items()})


def drop_entries(path: Path, name: str, keys: list) -> dict:
    """Remove per-item keys of a Secret the template opens to them. A key the file does not hold is not an error:
    the report lists what was removed."""
    _open(path, name, keys, "dropped")
    return fill(path, entries_drop={(name, k) for k in keys})


def _report(path: Path, k8s: Path, report: dict, dry_run: bool) -> None:
    refs = _refs(k8s)

    def say(mark, head, items):
        if items:
            print(f"  {mark} {head}: {', '.join(items)}")
    if report["created"]:
        print(f"  + {path.name} created from {TEMPLATE}")
    else:
        print(f"  ✓ {report['kept']} value(s) you declared, kept as they are")
    say("+", "generated (random, not shown)", report["generated"])
    say("+", "set from the environment (not shown)", report["set"])
    say("+", "added from the template", report["added"])
    say("↻", "moved from stringData to data, value unchanged", report["moved"])
    say("⇢", "kept, not in the template", report["carried"])
    say("−", "removed", report["dropped"])
    for note in report["notes"]:
        print(f"  ℹ {note}")
    if report["by_hand"]:
        print("  ✍ fill by hand — issued by an external system, so it cannot be generated:")
        for ref in report["by_hand"]:
            required = refs.get(tuple(ref.split(".", 1)))
            print(f"      {ref:48s} " + ("REQUIRED — the deploy refuses until it is set" if required
                                          else "optional — that feature stays off while it is unset"))
    if dry_run:
        print(f"  · dry run — {path.name} not written")
    elif report["changed"]:
        print(f"  ✓ {path.name} written — read a value from it when you need one; none is printed here")
    else:
        print(f"  ✓ {path.name} unchanged — already built to the template")


def main(argv: list) -> int:
    cmd, rest = (argv[0], argv[1:]) if argv else ("", [])
    try:
        if cmd == "check" and len(rest) == 2:
            path = Path(rest[0])
            refused, noted = check(path, Path(rest[1]))
            for n in noted:
                print(f"  ℹ {n}")
            for r in refused:
                print(f"  ✗ {r}")
            if refused:
                print(f"  ✗ {path.name} refused — fix the lines above (values are never printed)")
                return 2
            print(f"  ✓ {path.name}: structure ok, every required key is set")
            return 0
        if cmd == "fill" and len(rest) in (2, 3) and rest[2:] in ([], ["--dry-run"]):
            dry = rest[2:] == ["--dry-run"]
            _report(Path(rest[0]), Path(rest[1]), fill(Path(rest[0]), dry_run=dry), dry)
            return 0
        if cmd in ("rotate", "set", "set-once") and len(rest) == 3:
            names = [t for t in rest[2].split(",") if t]
            report = {"rotate": rotate, "set": set_from_env, "set-once": set_once_from_env}[cmd](Path(rest[0]), names)
            _report(Path(rest[0]), Path(rest[1]), report, False)
            return 0
        if cmd == "key-pairs" and len(rest) == 1:
            if not Path(rest[0]).is_file():
                raise Refused(f"no {rest[0]} — make secrets-fill builds it from the template")
            entries, problems = _entries(Path(rest[0]).read_text())
            if problems:
                raise Refused(f"{Path(rest[0]).name}: " + "; ".join(problems))
            _, tdocs = _template(Path(rest[0]))
            bad = key_pairs(tdocs, {e["name"]: e["values"] for e in entries if e["kind"] == "Secret"})
            for b in bad:
                print(f"  ✗ {b}")
            if bad:
                return 2
            print("  ✓ " + ", ".join(f"{'.'.join(t['public_of'])} and its public key {t['name']}"
                                    for t in tdocs if t["public_of"]) + ": set, the public key is the seed's")
            return 0
        if cmd == "declared-tenants" and len(rest) == 1:
            got = declared_tenants(Path(rest[0]))
            if got:
                print(json.dumps(got, sort_keys=True, ensure_ascii=False))
            return 0
        if cmd in ("set-entry", "drop-entry") and len(rest) == 4:
            names = [t for t in rest[3].split(",") if t]
            report = {"set-entry": set_entries_from_env, "drop-entry": drop_entries}[cmd](Path(rest[0]), rest[2], names)
            _report(Path(rest[0]), Path(rest[1]), report, False)
            return 0
    except Refused as e:
        print(f"  ✗ {e}")
        return 2
    print(__doc__.strip().split("\n\n")[1])
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
