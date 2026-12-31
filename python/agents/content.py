"""The investigation content as ONE bundle named by the hash of what it holds (CB-1 and CB-4).

What the agents read as content and not as code: the base playbooks, the attack playbooks, the check catalogue with
its lists, and the detection-to-playbook map that scripts/content-bundle.py generates from detections/registry.yaml
and hunts/*.yaml. Their sources are the files under `SOURCE_DIR`; a bundle is that set of files, whole.

Members are `base/*.yaml`, `attack/*.yaml`, `checks/*.yaml` (`.yml` too) and `map/detections.yaml`. A file whose
name starts with a dot is no member; any other file under the directory refuses the build, and so does a directory
that is a symbolic link, a directory that cannot be listed and a member that cannot be read (a symbolic link to
nothing, a file that is no regular file), so nothing is left out in silence. A member is UTF-8 text with LF line
ends: CRLF is read as LF, and a byte-order mark, a lone CR or bytes that are not UTF-8 refuse it. No file time or
owner is read.

The hash (`content_hash`) is SHA-256 over the line `aletheia-content-bundle`, the line `schema <SCHEMA>`, then one
line `<sha256 of the member>  <path>` per member in the byte order of its path, each line ending in LF. On a tree
checked out with LF line ends this is what `shasum -a 256` gives over the same listing.

The artefact `<hash>.bundle` is gzip (one member, no name, time 0) of one JSON document, keys sorted, no spaces:
`{"manifest": {"format", "schema", "hash", "members": {path: {"sha256", "bytes"}}}, "members": {path: text}}`.
`schema` says which code can read it: this module reads the schemas in `READS`. An artefact is at most
MAX_BUNDLE_BYTES and its document at most MAX_CONTENT_BYTES; the builder refuses to write a larger one.

A bundle is used only when all of this holds, and anything else is ONE refusal (`Refused`), never another exception:
  verified   the file is within the two ceilings (checked before it is inflated whole), is exactly the document
             above with no other key, every member is canonical text that matches its manifest entry, and the
             content hashes to the manifest's hash and to the file's name (`verified`)
  shaped     every member parses as plain YAML (no alias, no key twice) into exactly the keys and types the agents'
             readers read (`_specs`, written once here and checked against the readers' own key tables)
  sound      the map's playbooks and every playbook code declares are held, every playbook held is reached from
             one of those, by a branch or by a stage (`_unreachable`), and `checks.problems()` is empty with
             the bundle bound, reading no tenant declaration (`last_good.undeclared`): a function of the content
             and the code alone, the same in every pod (`validate`)

Which bundle is in force is a function of two things only: what the mount holds now, and the bundle this process
has in force (the last one it verified). First that holds:

  1. no pointer `MOUNT_DIR/active`: the cold baseline, the bundle built from `SOURCE_DIR`           state COLD
  2. the pointer is signed, and the bundle it names as `active` is in the mount, signed, verified,
     shaped and sound                                                                               state POINTED
  3. this process has a bundle in force: it STAYS                                                   state KEPT
  4. the bundle the pointer names as `previous` is in the mount, verified, shaped and sound         state PREVIOUS
  5. the cold baseline                                                                              state BASELINE

3, 4 and 5 are a refusal of what the pointer names: logged at WARNING when it starts, when its reason changes and
every RELOG_S while it stands, counted, and shown by `status()`. 4 and 5 are reached only by a process that has
looked at nothing yet, and it is reported as PREVIOUS or BASELINE for as long as that bundle stays. So processes that read one mount end on one hash whenever the pointer verifies or is absent;
while it is refused, each keeps what it had, and one started meanwhile takes `previous` (the same hash, when the
writer names the outgoing bundle there and leaves its file) or else the baseline. A bundle file's verdict is kept
until the file changes. A read fault (the pointer or a bundle cannot be read now) refuses nothing: the bundle in
force stays and the next look reads again.

Signed: every pointer but none at all carries `serial` and `signature`, the Ed25519 signature (the `cryptography` package) of
`pointer_message`, and every bundle it names a file `<hash>.sig` holding the signature of `bundle_message`, both under
the public key `KEY_DIR/KEY_FILE`; the private key never reaches a workload (scripts/content-bundle.py signs). A
pointer whose `serial` is below that of a pointer this process already took is refused: a signed pointer written back
does not move a running process. When a look finds no pointer after the process took one, that floor rises by one, so
the withdrawn pointer written back is refused too. A public key of small order (`degenerate_key`) is no key. A
missing key, signature or `.sig` file is a refusal like any other.

A workload calls `start()` once: the image's own content must be sound or the process exits (a build defect the
image build catches with `python -m agents.content`), the mount is looked at before anything is served, then every
SCAN_S on the `content-watch` thread. Readers (`current()`) take what is in force and never read the mount; a
process that did not `start()` (a script, a gate) looks once, at its first read. `status()` reports what is held
and reads nothing.

Writer interface (`make content-activate`, CB-5): the Secret mounted at MOUNT_DIR holds `<hash>.bundle` and
`<hash>.sig` of the active and of the previous bundle and the pointer `active`, JSON `{"active", "previous", "serial",
"signature"}` (`previous` left out when there is none), in one replace. `python -m agents.content check <hash> <sig>`
validates a bundle on stdin with this code and this pod's key: the activation's question to each running build.
"""
from __future__ import annotations

import contextlib
import contextvars
import functools
import gzip
import hashlib
import io
import json
import logging
import math
import os
import re
import stat
import threading
import time
import zlib

import yaml

from _common import last_good
from _common.decision_stamp import names_content
from _common.last_good import FAULT_LOG_S, RELOG_S, SCAN_S
from _common.metrics import counter

log = logging.getLogger("aletheia.content")

FORMAT = "aletheia-content-bundle"
SCHEMA = 1
READS = (1,)
LAYERS = ("base", "attack", "checks")
MAP = "map/detections.yaml"
SOURCE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "playbooks")
MOUNT_DIR = os.getenv("CONTENT_BUNDLE_DIR", "/etc/aletheia-content")
KEY_DIR = os.getenv("CONTENT_KEY_DIR", "/etc/aletheia-content-key")
KEY_FILE = "ed25519-public"
POINTER = "active"
SUFFIX = ".bundle"
SIG = ".sig"
SIGNED = "ed25519"
_POINTER_KEYS = ("active", "previous", "serial")
MAX_SERIAL = 2 ** 63 - 1
POINTED, KEPT, PREVIOUS, BASELINE, COLD, UNREAD = "pointed", "kept", "previous", "baseline", "cold", "unread"
REFUSED_STATES = (KEPT, PREVIOUS, BASELINE)
MAX_BUNDLE_BYTES = 500 * 1024
MAX_CONTENT_BYTES = 4 * 1024 * 1024
MAX_POINTER_BYTES = 1024
MAX_PROBLEMS = 50
_FILE = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\.ya?ml"
_MEMBER = re.compile(rf"(?:(?:base|attack|checks)/{_FILE}|map/detections\.yaml)")

_REFUSED = counter("aletheia_content_bundle_refused_total",
                   "Content bundles this process refused, by what it serves in their place", ["serving"])


class Refused(Exception):
    """A bundle refused whole; `problems` says everything wrong with it."""

    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__(_listed(self.problems))


class _Fault(Exception):
    pass


def _listed(problems) -> str:
    """The first MAX_PROBLEMS problems and how many more there are."""
    shown = "; ".join(str(p) for p in problems[:MAX_PROBLEMS])
    more = len(problems) - MAX_PROBLEMS
    return shown + (f"; and at least {more} more problem(s)" if more > 0 else "")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def content_hash(members: dict) -> str:
    """The bundle's name: SHA-256 over the schema and each member's SHA-256, in the byte order of its path. It is
    spelled one way wherever it is shown or stored: 64 lower-case hex, no prefix (`decision_stamp.names_content`)."""
    lines = [f"{FORMAT}\n", f"schema {SCHEMA}\n"]
    lines += [f"{_sha(members[p].encode('utf-8'))}  {p}\n" for p in sorted(members, key=lambda p: p.encode("utf-8"))]
    return _sha("".join(lines).encode("utf-8"))


def _text(path: str, raw: bytes) -> tuple:
    """(the member's canonical text, problems)."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        return "", [f"`{path}` is not UTF-8 text: {e}"]
    if text.startswith("﻿"):
        return "", [f"`{path}` starts with a byte-order mark"]
    text = text.replace("\r\n", "\n")
    return text, ([f"`{path}` holds a CR that ends no line"] if "\r" in text else [])


def read_source(source_dir: str = SOURCE_DIR) -> dict:
    """{path: canonical text} of every member under `source_dir`; raises Refused, and nothing else: on a file no
    layer holds, a directory that is a symbolic link, and a directory or a member that cannot be read (a symbolic
    link to nothing, a file that is no regular file, a permission), so nothing is left out in silence."""
    members, bad = {}, []

    def named(path: str) -> str:
        rel = os.path.relpath(path, source_dir).replace(os.sep, "/")
        return "`" + rel.encode("utf-8", "backslashreplace").decode("utf-8") + "`"

    def unlisted(e: OSError) -> None:
        bad.append(f"{named(e.filename or source_dir)} cannot be listed ({type(e).__name__}: {e.strerror}): what it "
                   f"holds would be left out")

    for top, dirs, files in os.walk(source_dir, onerror=unlisted):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for d in dirs:
            if os.path.islink(os.path.join(top, d)):
                bad.append(f"{named(os.path.join(top, d))} is a symbolic link to a directory: what it holds would be "
                           f"left out")
        for fn in sorted(files):
            if fn.startswith("."):
                continue
            path = os.path.join(top, fn)
            rel = os.path.relpath(path, source_dir).replace(os.sep, "/")
            if not _MEMBER.fullmatch(rel):
                bad.append(f"{named(path)} is in no layer ({', '.join(LAYERS)}) and is not `{MAP}`: it would be left "
                           f"out")
                continue
            try:
                if not stat.S_ISREG(os.stat(path).st_mode):
                    bad.append(f"`{rel}` is no regular file: it cannot be read as a member")
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError as e:
                bad.append(f"`{rel}` " + ("is a symbolic link to nothing" if os.path.islink(path) and
                                          isinstance(e, FileNotFoundError) else
                                          f"cannot be read ({type(e).__name__}: {e.strerror})")
                           + ": it would be left out")
                continue
            text, why = _text(rel, raw)
            bad += why
            members[rel] = text
    if bad:
        raise Refused(bad)
    if not members:
        raise Refused([f"`{source_dir}` holds no member"])
    return members


class Bundle:
    """One bundle: its members, its hash, and what the loaders derive from them, parsed once."""

    def __init__(self, members: dict, layers: dict, detection_map: dict, by_kind: dict):
        self.members = members
        self.hash = content_hash(members)
        self._layers = layers
        self.detection_playbook = detection_map
        self.detection_playbook_by_entity_kind = by_kind
        self.derived: dict = {}

    def layer(self, name: str) -> dict:
        """{name: playbook or check file} of one layer, in file-name order."""
        if name not in LAYERS:
            raise ValueError(f"unknown content layer {name!r}: one of {', '.join(LAYERS)}")
        return self._layers[name]


def manifest(members: dict) -> dict:
    """What the artefact says it holds: format, schema, hash, and each member's own hash and size."""
    return {"format": FORMAT, "schema": SCHEMA, "hash": content_hash(members),
            "members": {p: {"sha256": _sha(t.encode("utf-8")), "bytes": len(t.encode("utf-8"))}
                        for p, t in sorted(members.items())}}


class _Map:
    """A mapping with these keys and no other; `required` must be there."""

    def __init__(self, required: dict | None = None, optional: dict | None = None):
        self.required, self.optional = dict(required or {}), dict(optional or {})

    def keys(self) -> set:
        return set(self.required) | set(self.optional)


class _MapOf:
    """A mapping of any text key to `value`."""

    def __init__(self, value):
        self.value = value


class _Int:
    """A whole number from `lo` to `hi`: what a reader counts with or builds a span of time from."""

    def __init__(self, lo: int, hi: int):
        self.lo, self.hi = lo, hi


_NUM, _PATTERN = "a number", "a pattern"
_WORDS = {str: "text", int: "a whole number", bool: "true or false", _NUM: "a number", _PATTERN: "a pattern"}


def _kind(v) -> str:
    if isinstance(v, dict):
        return "a mapping"
    if isinstance(v, list):
        return "a list"
    return {str: "text", bool: "true or false", int: "a whole number", float: "a number",
            type(None): "nothing"}.get(type(v), f"a {type(v).__name__}")


def _shown(v) -> str:
    """A key or a name in a message: whole up to 80 characters, else its start and its length."""
    if type(v) is int and abs(v) >= 2 ** 63:
        return "a whole number past 2^63"
    r = repr(v) if not isinstance(v, str) else "`" + v.encode("utf-8", "backslashreplace").decode("utf-8") + "`"
    return r if len(r) <= 82 else f"{r[:80]}… ({len(r)} characters)"


def _wanted(spec, many: bool = False) -> str:
    if isinstance(spec, tuple):
        return " or ".join(_wanted(s, many) for s in spec)
    if isinstance(spec, list):
        return f"{'lists' if many else 'a list'} of {_wanted(spec[0], True)}"
    if isinstance(spec, (_Map, _MapOf)):
        return "mappings" if many else "a mapping"
    if isinstance(spec, _Int):
        return f"{'whole numbers' if many else 'a whole number'} from {spec.lo} to {spec.hi}"
    return {int: "whole numbers", _NUM: "numbers", _PATTERN: "patterns"}.get(spec, _WORDS[spec]) if many else _WORDS[spec]


def _fits(v, spec) -> bool:
    """Whether a scalar `v` is what `spec` names."""
    if spec is str:
        try:
            return type(v) is str and v.encode("utf-8") is not None
        except UnicodeEncodeError:
            return False
    if spec is bool:
        return type(v) is bool
    if spec is int:
        return type(v) is int and abs(v) < 2 ** 63
    if isinstance(spec, _Int):
        return type(v) is int and spec.lo <= v <= spec.hi
    if spec == _NUM:
        return type(v) in (int, float) and math.isfinite(v) and abs(v) < 2 ** 63
    if spec == _PATTERN:
        try:
            return _fits(v, str) and re.compile(v) is not None
        except (re.error, RecursionError, OverflowError):
            return False
    return False


def _shape(v, spec, where: str, bad: list) -> None:
    """Adds to `bad` everything about `v` that is not `spec`. Walks as deep as the spec, never as deep as `v`."""
    if len(bad) > MAX_PROBLEMS:
        return
    if isinstance(spec, tuple):
        for s in spec:
            if (isinstance(v, dict) and isinstance(s, (_Map, _MapOf))) or (isinstance(v, list) and isinstance(s, list)):
                _shape(v, s, where, bad)
                return
        if not any(_fits(v, s) for s in spec if not isinstance(s, (list, _Map, _MapOf))):
            bad.append(f"{where} is {_kind(v)}, not {_wanted(spec)}")
    elif isinstance(spec, list):
        if not isinstance(v, list):
            bad.append(f"{where} is {_kind(v)}, not {_wanted(spec)}")
            return
        for i, x in enumerate(v):
            _shape(x, spec[0], f"{where}[{i}]", bad)
    elif isinstance(spec, (_Map, _MapOf)):
        if not isinstance(v, dict):
            bad.append(f"{where} is {_kind(v)}, not a mapping")
            return
        for k in v:
            if not _fits(k, str):
                bad.append(f"{where} has the key {_shown(k)}, which is {_kind(k)}, not text")
            elif isinstance(spec, _Map) and k not in spec.required and k not in spec.optional:
                bad.append(f"{where} has the key {_shown(k)}, which no reader reads")
            else:
                _shape(v[k], spec.value if isinstance(spec, _MapOf) else spec.required.get(k, spec.optional.get(k)),
                       f"{where} {_shown(k)}", bad)
        if isinstance(spec, _Map):
            bad += [f"{where} lacks `{k}`" for k in spec.required if k not in v]
    elif not _fits(v, spec):
        bad.append(f"{where} is {_shown(v)}, not {_wanted(spec)}" if isinstance(spec, _Int) and type(v) is int else
                   f"{where} is {_kind(v)}, not {_wanted(spec)}" if _kind(v) != _wanted(spec) else
                   f"{where} is {_kind(v)} no reader can use: not Unicode, not finite, or past 2^63")


_SPECS: dict = {}


def _specs() -> dict:
    """{what: spec} of every member, as the readers read it. The scalar a reader takes of each key is written here,
    once; the keys are the readers' own tables, and `_spec_problems` says where the two differ."""
    if _SPECS:
        return _SPECS
    from agents import checks
    text, flag = [str], bool
    days, count = _Int(1, 3650), _Int(1, 10_000)
    branch = _Map({"when": _Map({"check": str, "fact": str}, {"above": _NUM, "strong": _NUM}), "open": str, "why": str},
                  {"entries": _Map({"fact": str, "kind": str}, {"check": str})})
    response = _Map({"id": str, "action": str, "requires_approval": flag, "reversible": flag, "blast_radius": str},
                    {"approver_role": text, "service_impact": str, "precautions": text, "auto_execute": flag,
                     "notify_legal_if_pii": flag, "notify_dlp": flag})
    phase = _Map(
        {"name": str, "todo": str},
        {"id": int, "checks": text, "evidence": str, "if_found": str, "if_empty": str},
    )
    guidance = {
        "decision_logic": str, "common_mistakes": text, "escalate_if": text,
        "expected_outcomes": _MapOf(text),
        "time_budget": _Map({}, {"total_minutes": _NUM, "per_check": _MapOf(_NUM)}),
    }
    playbook = {"category": str, "description": str, "checks": text, "branches": [branch],
                "response_tasks": [response], "checklist": text, "investigation_phases": [phase], "tora_hints": text}
    attack = dict(playbook, stages=text, surfaces=text,
                  exercises=[_Map({"id": str, "stage": str})], **guidance)
    scalar = (str, int)
    read = _Map({"fact": str, "take": str},
                {"column": (str, text), "where": _MapOf([scalar]), "in": [scalar], "path": text, "since": str,
                 "before": str})
    bears = _Map({"reading": str}, {"tests": str, "fact": str, "above": _NUM, "weight_tier": str, "mechanism": str, "alone": flag})
    join = _Map({"name": str, "cause": str, "effect": str},
                {"means": str, "form": str, "same_host": flag, "ordered": flag, "strong": flag, "external_only": flag,
                 "ignore": text, "ignore_suffix": text, "ignore_list": str})
    check = _Map({"id": str},
                 {"question": str, "applies_to": text, "role": str, "needs": text, "baseline": flag, "sql": str,
                  "reads": [read], "supports": str, "refutes": str, "stage": str,
                  "bears": (bears, [bears]), "mechanism": str, "proof_role": str, "scope_exempt": flag,
                  "joins": [join], "orders": flag})
    domain = _Map({}, {
        "domain": str, "pair": flag, "backward": flag, "context": flag, "checks": [check],
        "baseline_days": _MapOf(days), "behaviour": _MapOf(_NUM),
        "hostname_convention": _Map({}, {"default": _Map({}, {"server": _PATTERN, "endpoint": _PATTERN})}),
        "urgency": _MapOf(_NUM),
        "pad_minutes": _Int(1, 1440), "max_units": count, "lookback_days": days, "rare_hosts": count,
        "created_rules": text})
    item = _Map({"name": str}, dict({k: str for k in checks._ITEM_LABELS if k != "name"},
                                    **{k: [kind] for k, kind in checks.LIST_FIELDS.items()}))
    _SPECS.update(
        base=_Map({}, dict(playbook, scope=_Map({}, {"pivot": str}), **guidance)), attack=_Map({}, attack),
        checks=domain, lists=_Map({"lists": _MapOf([item])}),
        map=_Map({"detection_playbook": _MapOf(str), "detection_playbook_by_entity_kind": _MapOf(_MapOf(str))}),
        _parts={"response": response, "read": read, "bears": bears, "join": join, "check": check, "domain": domain})
    return _SPECS


def _spec_problems() -> list:
    """Where the specs and the readers' own key tables differ: a key one side reads and the other refuses."""
    from agents import causal_edges, checks, evidence_matrix, playbooks
    parts = _specs()["_parts"]
    pairs = (("a response task", parts["response"].keys(), set(playbooks.RESPONSE_TASK_KEYS)),
             ("a check's read", parts["read"].keys(), set(checks._READ_KEYS)),
             ("a check's `bears`", parts["bears"].keys(), set(evidence_matrix._BEARS_KEYS)),
             ("a pair check's join", parts["join"].keys(), set(causal_edges.JOIN_KEYS)),
             ("a check", parts["check"].keys(), set(checks._CHECK_KEYS) | set(causal_edges._CHECK_KEYS)),
             ("an attack playbook", _specs()["attack"].keys(), set(checks._ATTACK_KEYS)))
    bad = [f"the shape rules read {sorted(mine ^ theirs)} of {what} on one side only: agents/content.py `_specs` and "
           f"the reader's key table must name the same keys" for what, mine, theirs in pairs if mine != theirs]
    lacking = sorted(set(causal_edges._DOMAIN_KEYS) - parts["domain"].keys())
    return bad + ([f"the shape rules lack {lacking} of a check file, which causal_edges reads"] if lacking else [])


class _Yaml(yaml.SafeLoader):
    """Plain YAML: every value written where it is read (no alias, no merge), no key twice in a mapping."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.constructor.ConstructorError(None, None, "an alias: a value is written where it is read",
                                                    self.peek_event().start_mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for k, _v in node.value:
            if not isinstance(k, yaml.ScalarNode) or k.tag == "tag:yaml.org,2002:merge":
                raise yaml.constructor.ConstructorError(None, None, "a mapping key that is no plain scalar",
                                                        k.start_mark)
            if (k.tag, k.value) in seen:
                raise yaml.constructor.ConstructorError(None, None, f"the key {_shown(k.value)} twice in one mapping",
                                                        k.start_mark)
            seen.add((k.tag, k.value))
        return super().construct_mapping(node, deep)


def _parse(members: dict) -> tuple:
    """(Bundle or None, problems): every member parses into its shape, one name per layer, a map of base playbooks."""
    bad, layers, specs, m = [], {name: {} for name in LAYERS}, _specs(), {}
    for path in sorted(members):
        layer, fn = path.split("/", 1)
        try:
            doc = yaml.load(members[path], Loader=_Yaml)      # noqa: S506 (a SafeLoader)
        except yaml.YAMLError as e:
            bad.append(f"`{path}` does not parse: {' '.join(str(e).split())}")
            continue
        except Exception as e:                                    # noqa: BLE001 (nesting, a date or number YAML cannot build)
            bad.append(f"`{path}` does not parse: {type(e).__name__}: {' '.join(str(e).split())}")
            continue
        mine: list = []
        spec = specs["map"] if path == MAP else specs["lists"] if layer == "checks" and isinstance(doc, dict) \
            and "lists" in doc else specs[layer]
        _shape(doc, spec, f"`{path}`", mine)
        bad += mine
        if mine:
            continue
        if path == MAP:
            m = doc
            continue
        name = doc.get("category") or os.path.splitext(fn)[0]
        if name in layers[layer]:
            bad.append(f"`{path}` names {_shown(name)}, which another file of `{layer}/` names too")
            continue
        layers[layer][name] = doc
    if MAP not in members:
        bad.append(f"the bundle holds no `{MAP}`: no detection resolves to its playbook")
    if bad:
        return None, bad
    det, kinds, base = m["detection_playbook"], m["detection_playbook_by_entity_kind"], layers["base"]
    bad += [f"`{MAP}` sends {_shown(k)} to playbook {_shown(v)}, which `base/` does not hold"
            for k, v in sorted(det.items()) if v not in base]
    bad += [f"`{MAP}` sends {_shown(k)} entity_kind {_shown(a)} to playbook {_shown(b)}, which `base/` does not hold"
            for k, v in sorted(kinds.items()) for a, b in sorted(v.items()) if b not in base]
    bad += [f"`{MAP}` sends {_shown(k)} by entity_kind and declares no playbook for it" for k in sorted(kinds)
            if k not in det]
    if bad:
        return None, bad
    return Bundle(dict(members), layers, det, kinds), []


_BOUND: contextvars.ContextVar = contextvars.ContextVar("content_bound", default=None)


@contextlib.contextmanager
def bound(bundle: Bundle):
    """Within the block, `current()` on this thread is `bundle`: what a candidate is validated under."""
    token = _BOUND.set(bundle)
    try:
        yield bundle
    finally:
        _BOUND.reset(token)


def pinned(fn):
    """`fn` reads one bundle from its first read to its last: the one in force when it is called."""
    @functools.wraps(fn)
    def run(*args, **kwargs):
        with bound(current()):
            return fn(*args, **kwargs)
    return run


def _unreachable(bundle: Bundle, declared, parked) -> list:
    """The playbooks no alert can reach: neither the map nor code (`declared`) sends an alert to them, and no branch of a
    playbook that is reached opens them. One `parked` with its reason (`playbooks.PARKED_PLAYBOOKS`) is no problem; what
    only a parked one opens is. An attack playbook that declares a stage counts as reached: a campaign's chain or a
    malicious reading opens it by stage (`checks.chain_stage_openings`, `checks.reading_openings`)."""
    attack = bundle.layer("attack")
    held = {**bundle.layer("base"), **attack}
    todo = [*declared, *bundle.detection_playbook.values(), *(p for p, pb in attack.items() if pb.get("stages"))]
    todo += [pb for kinds in bundle.detection_playbook_by_entity_kind.values() for pb in kinds.values()]
    reached: set = set()
    while todo:
        name = todo.pop()
        if name not in reached:
            reached.add(name)
            todo += [b["open"] for b in (held.get(name) or {}).get("branches") or []]
    return [f"playbook `{p}` is unreachable: no detection, producer or control sends an alert to it and no branch of a "
            f"reachable playbook opens it" for p in sorted(set(held) - reached - set(parked))]


def validate(members: dict) -> Bundle:
    """The Bundle of `members` when shaped and sound; raises Refused with everything wrong, and nothing else. Its
    answer is a function of `members` and the code: no tenant declaration and no file is read."""
    try:
        got, bad = _parse(members)
        if got is None:
            raise Refused(bad)
        from agents import checks, playbooks
        base, declared = got.layer("base"), playbooks.code_declared_playbooks()
        bad = _spec_problems()
        bad += [f"code declares playbook `{p}` ({why}) and `base/` does not hold it"
                for p, why in sorted(declared.items()) if p not in base]
        bad += _unreachable(got, declared, playbooks.PARKED_PLAYBOOKS)
        with last_good.undeclared(), bound(got):
            bad += checks.problems()
    except Refused:
        raise
    except Exception as e:                                        # noqa: BLE001 (what the checks cannot read is refused)
        raise Refused([f"the checks could not read this content: {type(e).__name__}: {' '.join(str(e).split())}"]) from e
    if bad:
        raise Refused(bad)
    return got


def build(source_dir: str = SOURCE_DIR) -> Bundle:
    """The validated bundle of the files under `source_dir`; raises Refused."""
    return validate(read_source(source_dir))


def to_bytes(members: dict) -> bytes:
    """The artefact `<hash>.bundle` of `members`: the same bytes for the same content on any machine with this zlib.
    It writes what it is given; the builder writes only a validated bundle's members (`artefact`)."""
    doc = json.dumps({"manifest": manifest(members), "members": members}, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False).encode("utf-8")
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as gz:
        gz.write(doc)
    return out.getvalue()


def artefact(bundle: Bundle) -> bytes:
    """The artefact of a validated bundle, read back through `verified`; raises Refused when the loader would refuse
    the file (past a ceiling), so nothing is written that cannot be put in force."""
    data = to_bytes(bundle.members)
    if verified(data, bundle.hash) != bundle.members:
        raise Refused([f"`{bundle.hash}{SUFFIX}` does not read back as the members it was built from"])
    return data


def _inflate(data: bytes, name: str) -> bytes:
    """The document of the gzip file `data`, read no further than MAX_CONTENT_BYTES; raises Refused."""
    if len(data) > MAX_BUNDLE_BYTES:
        raise Refused([f"`{name}` is {len(data)} bytes, past the {MAX_BUNDLE_BYTES} a bundle file may be"])
    try:
        z = zlib.decompressobj(wbits=31)
        doc = z.decompress(data, MAX_CONTENT_BYTES + 1)
    except zlib.error as e:
        raise Refused([f"`{name}` is no gzip file: {e}"]) from e
    if len(doc) > MAX_CONTENT_BYTES or z.unconsumed_tail:
        raise Refused([f"`{name}` inflates past the {MAX_CONTENT_BYTES} bytes a bundle's document may be"])
    if not z.eof or z.unused_data:
        raise Refused([f"`{name}` is cut short or carries bytes after its one gzip member"])
    return doc


def _pairs(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key twice in one object")
    return out


def _constant(name: str):
    raise ValueError(f"{name} is no JSON number")


def verified(data: bytes, want: str) -> dict:
    """{path: text} of the artefact `data` named `want`; raises Refused, and nothing else, unless the file is
    within the ceilings and is exactly the document this module writes: no other key, every member canonical text
    that matches its manifest entry, a schema this code reads, and content that hashes to its manifest and to `want`."""
    name = f"`{want}{SUFFIX}`"
    try:
        doc = json.loads(_inflate(data, f"{want}{SUFFIX}").decode("utf-8"), object_pairs_hook=_pairs,
                         parse_constant=_constant)
        if type(doc) is not dict or set(doc) != {"manifest", "members"}:
            raise Refused([f"{name} is not the document {{manifest, members}}"])
        man, members = doc["manifest"], doc["members"]
        if type(man) is not dict or set(man) != {"format", "schema", "hash", "members"} or type(members) is not dict \
                or type(man["members"]) is not dict:
            raise Refused([f"{name} is no bundle: its manifest is not {{format, schema, hash, members}} or its "
                           f"members are not a mapping"])
        listed, bad = man["members"], []
        if man["format"] != FORMAT or type(man["schema"]) is not int or man["schema"] not in READS:
            bad.append(f"{name} is format {_shown(man['format'])} schema {_shown(man['schema'])}; this code reads "
                       f"{FORMAT} schema {', '.join(map(str, READS))}")
        if set(members) != set(listed):
            bad.append(f"{name} holds {len(set(members) ^ set(listed))} member(s) on one side of its manifest only: "
                       f"{', '.join(_shown(p) for p in sorted(set(members) ^ set(listed))[:MAX_PROBLEMS])}")
        for p in sorted(set(members) & set(listed)):
            t, entry = members[p], listed[p]
            if not _MEMBER.fullmatch(p):
                bad.append(f"{name} member {_shown(p)} is in no layer ({', '.join(LAYERS)}) and is not `{MAP}`")
            elif not _fits(t, str) or _text(p, t.encode("utf-8")) != (t, []):
                bad.append(f"{name} member `{p}` is not canonical text (UTF-8, LF line ends, no byte-order mark)")
            elif type(entry) is not dict or set(entry) != {"sha256", "bytes"} \
                    or entry["sha256"] != _sha(t.encode("utf-8")) or type(entry["bytes"]) is not int \
                    or entry["bytes"] != len(t.encode("utf-8")):
                bad.append(f"{name} member `{p}` does not match its manifest entry {{sha256, bytes}}")
        if not bad and not (content_hash(members) == man["hash"] == want):
            bad.append(f"{name} content hashes to {content_hash(members)}, its manifest says {_shown(man['hash'])}, "
                       f"its name {want}")
        if bad:
            raise Refused(bad)
        return members
    except Refused:
        raise
    except Exception as e:                                        # noqa: BLE001 (what cannot be read is refused)
        raise Refused([f"{name} is no bundle: {type(e).__name__}: {' '.join(str(e).split())}"]) from e


SEED_BYTES = PUBLIC_BYTES = 32
SIGNATURE_BYTES = 64
PACKAGE = "cryptography==50.0.2"
_INSTALL = (f"the distribution's package (python3-cryptography on Ubuntu, python-cryptography on Arch; sudo "
            f"infrastructure/scripts/host-prereqs.sh installs it), or python3 -m pip install '{PACKAGE}'")


def _ed25519():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519


def library_problem() -> str:
    """Empty when Ed25519 can be used here, else what is missing and the command that installs it."""
    try:
        _ed25519()
    except ImportError as e:
        return (f"Ed25519 needs the python package {PACKAGE.split('==')[0]} ({e}): install {_INSTALL}")
    try:
        _ed25519().Ed25519PublicKey.from_public_bytes(bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")).verify(bytes.fromhex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b4"
                "6bd25bf5f0595bbe24655141438e7a100b"), b"")
    except Exception as e:                                        # noqa: BLE001 (any failure is the one answer)
        return (f"the python package {PACKAGE.split('==')[0]} here cannot verify RFC 8032's Ed25519 test 1 "
                f"({type(e).__name__}: {' '.join(str(e).split()) or 'no message'}): install a release that does, "
                f"{_INSTALL} (pip's wheel carries an OpenSSL with Ed25519; add --force-reinstall over this one)")
    return ""


def public_key(seed: bytes) -> bytes:
    """The 32-byte public key of a 32-byte seed; ValueError for anything else."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    if type(seed) is not bytes or len(seed) != SEED_BYTES:
        raise ValueError(f"an Ed25519 seed is {SEED_BYTES} bytes")
    return _ed25519().Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw,
                                                                                           PublicFormat.Raw)


def sign_message(seed: bytes, message: bytes) -> bytes:
    """The 64-byte signature of `message` under `seed` (RFC 8032: one message, one signature)."""
    if type(seed) is not bytes or len(seed) != SEED_BYTES:
        raise ValueError(f"an Ed25519 seed is {SEED_BYTES} bytes")
    return _ed25519().Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def verify_signature(public: bytes, message: bytes, signature: bytes) -> bool:
    """Whether `signature` is the signature of `message` under `public`; False for a value of the wrong type or
    length. Raises only ImportError, when the package is missing."""
    from cryptography.exceptions import InvalidSignature
    ed = _ed25519()
    if not (type(public) is bytes and type(message) is bytes and type(signature) is bytes) \
            or len(public) != PUBLIC_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        ed.Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def bundle_message(h: str) -> bytes:
    """What `<h>.sig` signs: the bundle's name, which `verified` ties to every byte of its content."""
    return f"{FORMAT} signature\nbundle {h}\n".encode("ascii")


def pointer_message(ptr: dict) -> bytes:
    """What a pointer's `signature` signs: its other keys, canonical JSON."""
    body = json.dumps({k: ptr[k] for k in _POINTER_KEYS if k in ptr}, sort_keys=True, separators=(",", ":"))
    return f"{FORMAT} signature\npointer {body}\n".encode("ascii")


def signed_pointer(seed: bytes, active: str, previous: str, serial: int) -> bytes:
    """The pointer file naming `active` (and `previous` when given), signed with `seed`. The operator's path only."""
    ptr = {"active": active, **({"previous": previous} if previous else {}), "serial": serial}
    ptr["signature"] = sign_message(seed, pointer_message(ptr)).hex()
    return json.dumps(ptr, sort_keys=True, separators=(",", ":")).encode("ascii")


def bundle_signature(seed: bytes, h: str) -> bytes:
    """The file `<h>.sig`. The operator's path only."""
    return sign_message(seed, bundle_message(h)).hex().encode("ascii")


def fingerprint(key: bytes) -> str:
    """How a public key is named in a status line: the start of its SHA-256."""
    return hashlib.sha256(key).hexdigest()[:16]


def _sig(raw) -> bytes:
    try:
        sig = bytes.fromhex(raw.decode("ascii")) if raw is not None and len(raw) == 2 * SIGNATURE_BYTES else b""
    except (UnicodeDecodeError, ValueError):
        sig = b""
    return sig


def signed_bundle(h: str, data: bytes, sig_raw, key: bytes) -> Bundle:
    """The Bundle of the file `data` named `h` when `sig_raw` (the bytes of `<h>.sig`, None when absent) is its
    signature under `key`, and it is verified, shaped and sound; raises Refused, and nothing else."""
    if sig_raw is None:
        raise Refused([f"`{h}{SIG}` is not in `{MOUNT_DIR}`: the bundle is unsigned"])
    if not verify_signature(key, bundle_message(h), _sig(sig_raw)):
        raise Refused([f"`{h}{SIG}` is no signature of {h} under the public key {fingerprint(key)}"])
    return validate(verified(data, h))


_LOOK, _HELD = threading.Lock(), threading.Lock()
_STATE: dict = {}
_SEEN: dict = {}
_PTR: dict = {}
_DEGENERATE: dict = {}
_TALLY: dict = {}


def _forget() -> None:
    """What a process that has looked at nothing holds."""
    _STATE.clear()
    _STATE.update(bundle=None, state="", why="", fault="", pointer={}, baseline=None, looked=None, watching=False,
                  logged=float("-inf"), faulted=float("-inf"), serial=0, took=False, key=None, build=None)
    _SEEN.clear()
    _PTR.clear()


_forget()


def _stamp(path: str):
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise _Fault(f"`{path}` cannot be stat'ed: {e!r}") from e
    return st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _read(path: str, ceiling: int):
    """The file's bytes, at most `ceiling` + 1 of them; None when it is not there. Raises _Fault on a read fault."""
    try:
        with open(path, "rb") as fh:
            return fh.read(ceiling + 1)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise _Fault(f"`{path}` cannot be read: {e!r}") from e


def _key() -> tuple:
    """(the public key, or None with the problem). Raises _Fault on a read fault."""
    path = os.path.join(KEY_DIR, KEY_FILE)
    raw = _read(path, 4 * PUBLIC_BYTES)
    if raw is None:
        return None, (f"there is no public key `{path}`, so no signature can be verified and no pointer is taken "
                      f"(make secrets applies it)")
    try:
        key = bytes.fromhex(raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError):
        key = b""
    if len(key) != PUBLIC_BYTES:
        return None, f"`{path}` holds no Ed25519 public key (64 hexadecimal characters)"
    if degenerate_key(key):
        return None, (f"`{path}` holds a public key of small order ({fingerprint(key)}), under which a signature "
                      f"anyone can make verifies: no pointer is taken under it (make secrets applies the seed's)")
    return key, ""


_SMALL_ORDER_Y = frozenset((0, 1, 2 ** 255 - 20, 2 ** 255 - 19, 2 ** 255 - 18, int.from_bytes(bytes.fromhex(
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little"), int.from_bytes(bytes.fromhex(
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little")))


def degenerate_key(key: bytes) -> bool:
    """Whether `key` is a point of small order, or the fixed forgery (R the identity, S zero, over an empty message)
    verifies under it: no seed is needed to sign under such a key. Checked once per key."""
    if key not in _DEGENERATE:
        _DEGENERATE.clear()
        _DEGENERATE[key] = int.from_bytes(key, "little") & (2 ** 255 - 1) in _SMALL_ORDER_Y \
            or verify_signature(key, b"", bytes([1]) + bytes(SIGNATURE_BYTES - 1))
    return _DEGENERATE[key]


def parsed_pointer(raw: bytes):
    """The pointer file `raw` as the loader reads it: the dict when it is {"active", "previous"?, "serial",
    "signature"} and nothing else, serial 1 to MAX_SERIAL, at most MAX_POINTER_BYTES; else None. No signature is
    checked here."""
    try:
        ptr = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant) \
            if len(raw) <= MAX_POINTER_BYTES else None
    except (ValueError, RecursionError, AttributeError, TypeError):
        ptr = None
    shaped = type(ptr) is dict and {"active", "serial", "signature"} <= set(ptr) <= {*_POINTER_KEYS, "signature"} \
        and names_content(ptr["active"]) and ("previous" not in ptr or names_content(ptr["previous"])) \
        and type(ptr["serial"]) is int and 0 < ptr["serial"] <= MAX_SERIAL and type(ptr["signature"]) is str
    return ptr if shaped else None


def _pointer(key, key_problem: str) -> tuple:
    """(stamp, the pointer, problem): stamp None when there is no pointer, {} with a problem when the file is not a
    pointer signed under `key`. Raises _Fault on a read fault."""
    path = os.path.join(MOUNT_DIR, POINTER)
    stamp = _stamp(path)
    raw = _read(path, MAX_POINTER_BYTES) if stamp is not None else None
    if raw is None:
        return None, {}, ""
    if (stamp, key) in _PTR:
        return (stamp, *_PTR[(stamp, key)])
    ptr = parsed_pointer(raw)
    if ptr is None:
        got =({}, f"the pointer `{path}` ({len(raw)}{'+' if len(raw) > MAX_POINTER_BYTES else ''} bytes) is not "
                   f"{{\"active\": <hash>, \"previous\": <hash>, \"serial\": <n>, \"signature\": <hex>}} and nothing "
                   f"else")
    elif key is None:
        got = ({}, f"the pointer `{path}` cannot be checked: {key_problem}")
    elif not verify_signature(key, pointer_message(ptr), _sig(ptr["signature"].encode("ascii", "replace"))):
        got = ({}, f"the pointer `{path}` is not signed under the public key {fingerprint(key)}")
    else:
        got = (ptr, "")
    _PTR.clear()
    _PTR[(stamp, key)] = got
    return (stamp, *got)


def _named(h: str, key: bytes) -> tuple:
    """(Bundle or None, why) of the bundle `h` as its files in the mount are now. Raises _Fault on a read fault."""
    path, sig = os.path.join(MOUNT_DIR, h + SUFFIX), os.path.join(MOUNT_DIR, h + SIG)
    stamp = (_stamp(path), _stamp(sig))
    was = _SEEN.get(h)
    if stamp[0] is not None and was is not None and was[:2] == (stamp, key):
        return was[2], was[3]
    data = None if stamp[0] is None else b"" if stamp[0][1] > MAX_BUNDLE_BYTES else _read(path, MAX_BUNDLE_BYTES)
    if data is None:
        _SEEN.pop(h, None)
        return None, f"`{h}{SUFFIX}` is not in `{MOUNT_DIR}`"
    try:
        if stamp[0][1] > MAX_BUNDLE_BYTES:
            raise Refused([f"`{h}{SUFFIX}` is {stamp[0][1]} bytes, past the {MAX_BUNDLE_BYTES} a bundle file may be"])
        got = (signed_bundle(h, data, None if stamp[1] is None else _read(sig, 4 * SIGNATURE_BYTES), key), "")
    except Refused as e:
        got = (None, str(e))
    _SEEN[h] = (stamp, key, *got)
    return got


def baseline() -> Bundle:
    """The cold baseline: the bundle built from `SOURCE_DIR`. Raises Refused when the image's own content fails."""
    if _STATE["baseline"] is None:
        _STATE["baseline"] = build(SOURCE_DIR)
    return _STATE["baseline"]


def _choose(ptr: dict, problem: str, pointed: bool, held, kept_as: str, base: Bundle, key) -> tuple:
    """(Bundle, state, why) by the order in the module docstring; `kept_as` is the state a bundle that stays is
    reported in. Raises _Fault on a read fault."""
    named = [ptr[k] for k in ("active", "previous") if k in ptr]
    for h in [h for h in _SEEN if h not in named]:
        del _SEEN[h]
    if not pointed:
        return base, COLD, ""
    why = [problem] if problem else []
    for state, k in ((POINTED, "active"), (PREVIOUS, "previous")):
        if state == PREVIOUS and held is not None:
            return held, kept_as, "; ".join(why)
        if k in ptr:
            b, no = _named(ptr[k], key)
            if b is not None:
                return b, state, "; ".join(why)
            why.append(f"{k} {ptr[k]}: {no}")
    return base, BASELINE, "; ".join(why)


def look() -> None:
    """One look at the mount: what is in force after it is the module docstring's choice. Raises Refused only when
    the image's own content fails."""
    with _LOOK:
        base, now = baseline(), time.monotonic()
        if _STATE["build"] is None:
            from _common.decision_stamp import stamped_build
            _STATE["build"] = stamped_build()
        held = _STATE["bundle"] if _STATE["state"] not in ("", UNREAD) else None
        kept_as = _STATE["state"] if _STATE["state"] in REFUSED_STATES else KEPT
        try:
            for again in (True, False):
                key, key_problem = _key()
                stamp, ptr, problem = _pointer(key, key_problem)
                if ptr and ptr["serial"] < _STATE["serial"]:
                    ptr, problem = {}, (f"the pointer's serial {ptr['serial']} is below {_STATE['serial']}, this "
                                        f"process's floor (the serial of a pointer it took, one more once that "
                                        f"pointer was withdrawn): an older signed pointer written back")
                b, state, why = _choose(ptr, problem, stamp is not None, held, kept_as, base, key)
                if state not in REFUSED_STATES or not again or _stamp(os.path.join(MOUNT_DIR, POINTER)) == stamp:
                    break
        except _Fault as e:
            if now - _STATE["faulted"] >= FAULT_LOG_S:
                _STATE["faulted"] = now
                _TALLY["fault"] = _TALLY.get("fault", 0) + 1
                log.warning("[content] %s; in force: %s (%s), read again at the next look", e,
                            (_STATE["bundle"] or base).hash, _STATE["state"] or UNREAD)
            with _HELD:
                _STATE.update(fault=str(e), **({} if _STATE["bundle"] is not None else {"bundle": base, "state": UNREAD}))
            return
        was = (_STATE["bundle"].hash if _STATE["bundle"] is not None else "", _STATE["state"])
        new = (state, why) != (_STATE["state"], _STATE["why"])
        withdrawn = stamp is None and _STATE["took"]
        with _HELD:
            _STATE.update(bundle=b, state=state, why=why, fault="", pointer=dict(ptr), looked=now, key=key,
                          serial=max(_STATE["serial"], ptr.get("serial", 0)) + (1 if withdrawn else 0),
                          took=bool(ptr) or (_STATE["took"] and stamp is not None))
        if state in REFUSED_STATES and new:
            _REFUSED.labels(serving=state).inc()
            with _HELD:
                _TALLY[state] = _TALLY.get(state, 0) + 1
        if state in REFUSED_STATES and (new or now - _STATE["logged"] >= RELOG_S):
            _STATE["logged"] = now
            log.warning("[content] bundle REFUSED; in force: %s (%s): %s", b.hash, state, why)
        elif (b.hash, state) != was and state not in REFUSED_STATES:
            log.info("[content] in force: %s (%s)", b.hash, state)


def current() -> Bundle:
    """The bundle in force for this call: the one bound on this thread, else the one held. Reads no mount, except
    the one look of a process that did not `start()`."""
    b = _BOUND.get() or _STATE["bundle"]
    if b is None:
        look()
        b = _STATE["bundle"]
    return b


def start() -> threading.Thread:
    """A workload's start, before it serves: the image's own content is sound or the process exits 2, the mount is
    looked at once, then every SCAN_S on the returned thread."""
    missing = library_problem()
    if missing:
        log.critical("[content] this image cannot verify a signature, so it serves nothing; rebuild the image: %s",
                     missing)
        raise SystemExit(2)
    try:
        look()
    except Refused as e:
        log.critical("[content] this image's own content is REFUSED, so it serves nothing; rebuild the image (its "
                     "build runs the same check): %s", e)
        raise SystemExit(2) from e

    def _run():
        while True:
            time.sleep(SCAN_S)
            try:
                look()
            except Exception:                                     # noqa: BLE001 (logged; the bundle in force stays)
                log.exception("[content] the look at the mount failed; in force unchanged")

    t = threading.Thread(target=_run, name="content-watch", daemon=True)
    t.start()
    _STATE["watching"] = True
    return t


def status() -> dict:
    """For a /health: what is held now. Reads nothing and validates nothing. `looked_s` is how long ago the mount was
    last read to the end; `watching` whether `start()` runs the looks; `signed` what this code verifies; `serial` its
    floor: the highest serial of a pointer this process took, one more once that pointer was withdrawn; `key` the
    public key it last read; `build` its image's build."""
    with _HELD:
        held, tally = dict(_STATE), dict(_TALLY)
    b, base, looked = held["bundle"], held["baseline"], held["looked"]
    return {"hash": b.hash if b is not None else "", "state": held["state"], "refused": held["why"],
            "fault": held["fault"], "pointer": dict(held["pointer"]),
            "baseline": base.hash if base is not None else "", "schema": SCHEMA, "watching": held["watching"],
            "looked_s": None if looked is None else round(time.monotonic() - looked, 1),
            "refusals": dict(sorted(tally.items())), "signed": SIGNED, "serial": held["serial"],
            "key": fingerprint(held["key"]) if held["key"] else "", "build": held["build"] or ""}


def check(h: str, sig: str, data: bytes) -> tuple:
    """(exit, line) of `python -m agents.content check`: the bundle `data` named `h` with the signature `sig`, checked
    with this code and this pod's public key, exactly as a look would take it."""
    from _common.decision_stamp import stamped_build
    build_ = stamped_build() or "unstamped"
    try:
        key, why = _key()
        if key is None:
            raise Refused([why])
        if not names_content(h):
            raise Refused([f"{_shown(h)} names no bundle"])
        if len(data) > MAX_BUNDLE_BYTES:
            raise Refused([f"`{h}{SUFFIX}` is {len(data)}+ bytes, past the {MAX_BUNDLE_BYTES} a bundle file may be"])
        signed_bundle(h, data, sig.encode("ascii", "replace"), key)
    except Refused as e:
        return 2, f"REFUSED {h} build {build_} key {fingerprint(key) if key else '-'}: {e}"
    except _Fault as e:
        return 3, f"FAULT {h} build {build_}: {e}"
    return 0, f"VALID {h} build {build_} key {fingerprint(key)}"


def main(argv=()) -> int:
    """`python -m agents.content`: build and validate the cold baseline and its artefact, print its hash; exit 2 when
    it is refused. `python -m agents.content check <hash> <signature>`: `check` on the bundle read from stdin."""
    import sys
    argv = list(argv)
    missing = library_problem()
    if missing:
        print(f"REFUSED: {missing}", file=sys.stderr)
        return 2
    if argv[:1] == ["check"] and len(argv) == 3:
        code, line = check(argv[1], argv[2], sys.stdin.buffer.read(MAX_BUNDLE_BYTES + 1))
        print(line)
        return code
    if argv:
        print("usage: python -m agents.content [check <hash> <signature> < <hash>.bundle]", file=sys.stderr)
        return 2
    try:
        b = build(SOURCE_DIR)
        artefact(b)
    except Refused as e:
        print(f"REFUSED: the content under {SOURCE_DIR} fails {len(e.problems)} check(s):\n  " + "\n  ".join(e.problems),
              file=sys.stderr)
        return 2
    print(b.hash)
    return 0


if __name__ == "__main__":
    import sys as _sys
    from agents import content as _loaded
    raise SystemExit(_loaded.main(_sys.argv[1:]))
