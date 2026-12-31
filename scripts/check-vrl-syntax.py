"""The six VRL invariants the gateway config documents against itself, checked without docker, on both ingest
tiers' configs: the intake's (listeners, the registry's loader, the decisions) and the gateway's (the normalizer).

`make vector-validate` is the real compiler and stays authoritative — but it needs a docker daemon, so on a
machine without one the only alternative was reading the diff. Each has cost a deploy, a validate or a wrong column:
E203 a bare `else` at line start, E651 `??` whose left side cannot fail, E102 `??` compared without parens,
E105 the `clamp()` that does not exist, a `$name` Vector interpolates even inside a VRL comment, and a
`to_string(x) ?? y` whose fallback never runs because to_string(null) is "". The first five were proven
by mutation: introducing one of each is caught, removing them goes clean.
"""
import yaml, re, sys

CONFIGS = (('k8s/03-pipeline/vector-intake-configmap.yaml', 'vector-intake-config'),
           ('k8s/03-pipeline/vector-gateway-configmap.yaml', 'vector-gateway-config'))

def load(path, name):
    for d in yaml.safe_load_all(open(path)):
        if d and d.get('kind') == 'ConfigMap' and d['metadata']['name'] == name:
            return yaml.safe_load(d['data']['vector.yaml'])
    raise SystemExit(f'ConfigMap {name} not found in {path}')

def coalesce_before_comparison(code):
    """True when a `??` reaches a ==/!= at the SAME paren depth, i.e. unparenthesised (E102).
    `(x ?? "") == y` is safe: the group closes and depth drops before the operator."""
    depth = 0
    pending = []
    i = 0
    while i < len(code):
        c = code[i]
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
            pending = [d for d in pending if d <= depth]
        elif code.startswith('??', i):
            pending.append(depth)
            i += 1
        elif code.startswith('==', i) or code.startswith('!=', i):
            if any(d >= depth for d in pending):
                return True
            i += 1
        i += 1
    return False

_VRL_FIELDS = {
    'remap':    ('source',),
    'filter':   ('condition',),
    'route':    ('route',),
    'throttle': ('exclude',),
    'dedupe':   (),
    'reduce':   ('ends_when', 'starts_when'),
    'metric_to_log': (),
}


_ENV_REF = re.compile(r"(?<!\$)\$(?!\$)\{?[A-Za-z_]")
_BARE_REF = re.compile(r"(?<!\$)\$(?!\$)[A-Za-z_]")
_STRINGS = re.compile(r"r'[^']*'|\"(?:\\.|[^\"\\])*\"")


def _fragments(name, t):
    """[(label, code)] — every VRL fragment in one transform. Raises KeyError on an unknown type."""
    out = []
    for f in _VRL_FIELDS[t['type']]:
        v = t.get(f)
        if isinstance(v, str):
            out.append((f"{name}.{f}", v))
        elif isinstance(v, dict):
            for k, vv in v.items():
                if isinstance(vv, str):
                    out.append((f"{name}.{f}.{k}", vv))
    return out


def check(label, cfg):
    """The findings of one config; its coverage line is printed under `label`."""
    bad, checked, unknown = [], 0, []
    frags = []
    for name, t in (cfg.get('transforms') or {}).items():
        try:
            f = _fragments(f"{label}/{name}", t)
        except KeyError:
            unknown.append(f"{label}/{name} (type: {t.get('type')})")
            continue
        if f:
            checked += 1
            frags.extend(f)
    total = len(cfg.get('transforms') or {})
    for name, src in frags:
        for i, line in enumerate(src.splitlines(), 1):
            s = line.strip()
            unquoted = _STRINGS.sub('""', s)
            comment = s[unquoted.index('#'):] if '#' in unquoted else ''
            if _ENV_REF.search(comment) or _BARE_REF.search(s.split('#', 1)[0] if comment else s):
                bad.append(f"{name}:{i} `$` reference inside VRL is interpolated by Vector "
                           f"(write `$$` for a literal): {s[:70]}")
            if s.startswith('#'):
                continue
            code = s.split('#', 1)[0].rstrip()
            if not code:
                continue
            if re.match(r'^else\b', code):
                bad.append(f"{name}:{i} bare `else` at line start (E203)")
            for m in re.finditer(r'\?\?', code):
                lhs = code[:m.start()].rstrip()
                if not (lhs.endswith(')') or lhs.endswith('"') or lhs.endswith("'")):
                    bad.append(f"{name}:{i} `??` LHS not fallible (E651): ...{lhs[-40:]!r}")
            if coalesce_before_comparison(code):
                bad.append(f"{name}:{i} `??` compared without parens (E102): {code[:70]}")
            if 'clamp(' in code:
                bad.append(f"{name}:{i} clamp() does not exist (E105)")
            for m in re.finditer(r'to_string\(([^()]+)\)\s*\?\?\s*(""|\S+)', code):
                arg, fb = m.group(1).strip(), m.group(2)
                if fb != '""' and f'{arg} != null' not in code:
                    bad.append(f"{name}:{i} `to_string({arg}) ?? {fb}`: to_string(null) is \"\", so the fallback "
                               f"never runs for an absent field; test `{arg} != null` first, or coalesce the raw "
                               f"fields with `||`")
        code_only = '\n'.join(_STRINGS.sub('""', l).split('#', 1)[0] for l in src.splitlines())
        if code_only.count('{') != code_only.count('}'):
            bad.append(f"{name}: braces unbalanced {code_only.count('{')} vs {code_only.count('}')}")
    print(f"{label}: transforms with VRL: {checked} of {total} · {len(frags)} VRL fragment(s) parsed")
    for u in unknown:
        bad.append(f"{u} — this script does not know where a transform of that type keeps its VRL, "
                   f"so it was NOT checked. Add the type to _VRL_FIELDS (an empty tuple if it has "
                   f"no VRL surface). A silent skip is how 3 of 33 went unparsed for months.")
    return bad


def main():
    bad = [b for path, name in CONFIGS for b in check(name, load(path, name))]
    for b in bad:
        print("  x", b)
    print(f"OK - all six VRL invariants hold in {len(CONFIGS)} config(s)" if not bad else f"FAIL - {len(bad)} finding(s)")
    return 1 if bad else 0

sys.exit(main())
