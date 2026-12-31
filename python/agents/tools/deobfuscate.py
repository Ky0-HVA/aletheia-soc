"""Deterministic de-obfuscation of a logged command line — no LLM anywhere in it.

An `encoded_powershell` finding tells you a command was hidden, not what it does. Until now nothing
un-hid it: the hunt matched the marker, Kira planned around it, and VERA could only grep the lake for
the base64 blob (observed live: `raw ILIKE '%SQBFAFgA%'`). The analyst then read a case about "an
encoded command" with no statement of what it ran.

Why this is a tool and not a prompt: asking a 14B model to decode base64 in its head produces a
*plausible* plaintext. A hallucinated attacker command in a Final Report is worse than no plaintext at
all, because it reads like evidence. Decoding is mechanical, so it is done mechanically, and when a
layer cannot be decoded this returns `undecodable` with the original text rather than a guess.

Scope: LOG TEXT only. File-sample analysis was removed deliberately (no EDR captures samples here);
this is the log-based side of that decision — the same side the `encoded_powershell` hunt lives on.

Layers, applied until nothing changes (bounded):
  * `-EncodedCommand <b64>` / `-e`/`-enc` → base64 → **UTF-16LE** (what PowerShell actually emits),
    UTF-8 as a fallback
  * `FromBase64String('…')` anywhere in the text
  * gzip / raw-deflate wrapped in base64 (the standard loader shape:
    `FromBase64String` + `GzipStream`/`DeflateStream`)
  * string-assembly obfuscation: `-join`, `+` concatenation, `[char]NN`, backtick escapes,
    `%COMSPEC%`-style caret/backtick noise, `.Replace('x','')` filler
  * hex-escaped runs (`\x63\x6d\x64`)

Output is a structure, not prose, so the caller can put the plaintext in the case and the extracted
indicators through the existing TI path.
"""
from __future__ import annotations

import base64
import binascii
import gzip
import ipaddress
import re
import zlib


MAX_DEPTH = 6
MAX_LEN = 200_000

_B64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_ENC_FLAG = re.compile(r"(?<![\w-])[-/\u2013\u2014\u2015](e(?:c|n[a-z]*)?)(?:\s+['\"]?([^\s'\"]*)['\"]?|$)", re.I)
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_PS = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b", re.I)
_FROMB64 = re.compile(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{24,})['\"]\s*\)", re.I)
_CHAR_ARR = re.compile(r"\[char\]\s*\d{1,3}(?:\s*\+\s*\[char\]\s*\d{1,3})*", re.I)
_HEX_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_REPLACE = re.compile(r"\.Replace\(\s*(['\"])(.*?)\1\s*,\s*(['\"])(.*?)\3\s*\)", re.I | re.S)

_WINPATH = re.compile(r"[A-Za-z]:\\[^\s'\",)\]}<>|]{3,}|\\\\[^\s'\",)\]}<>|]{3,}")

OBS_COLUMNS = ("obs_ip", "obs_hostname", "obs_url", "obs_hash", "obs_email")
_OBS_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_OBS_URL = re.compile(r"https?://[^\s\"'<>\\`]+")
_OBS_URL_TAIL = re.compile(r"[),.;\]]+$")
_OBS_HOST = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
_OBS_HASH = re.compile(r"(?i)\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b")
_X509_CERT_HASH = re.compile(
    r"(?<![A-Za-z0-9])X509SHA256\s*=\s*[\\'\"]*(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b[\\'\"]*",
    re.IGNORECASE,
)
_OBS_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}\b")
_HASH_ALGO = {64: "sha256", 40: "sha1", 32: "md5"}


def _b64_to_text(blob: str) -> str | None:
    """base64 → text, trying UTF-16LE first: that is what PowerShell's -EncodedCommand carries."""
    pad = "=" * (-len(blob) % 4)
    try:
        data = base64.b64decode(blob + pad, validate=False)
    except (binascii.Error, ValueError):
        return None
    if not data or len(data) > MAX_LEN:
        return None
    for enc in ("utf-16-le", "utf-8"):
        try:
            txt = data.decode(enc)
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in txt if c.isprintable() or c in "\r\n\t")
        if txt and printable / len(txt) > 0.85:
            return txt
    return None


def _decompress(blob: str) -> str | None:
    """base64 → gzip / raw-deflate → text. The `FromBase64String` + `GzipStream` loader shape."""
    pad = "=" * (-len(blob) % 4)
    try:
        data = base64.b64decode(blob + pad, validate=False)
    except (binascii.Error, ValueError):
        return None
    for name, fn in (("gzip", lambda d: gzip.decompress(d)),
                     ("deflate", lambda d: zlib.decompress(d, -15)),
                     ("zlib", lambda d: zlib.decompress(d))):
        try:
            out = fn(data)
        except Exception:                                    # noqa: BLE001 — any codec failure
            continue
        if not out or len(out) > MAX_LEN:
            continue
        for enc in ("utf-8", "utf-16-le"):
            try:
                return f"[{name}] " + out.decode(enc)
            except UnicodeDecodeError:
                continue
    return None


def _unescape_strings(text: str) -> str:
    """Undo the assembly tricks that hide a keyword without encoding it."""
    out = text
    out = out.replace("`", "")
    out = re.sub(r"\^(?=[A-Za-z0-9])", "", out)
    out = re.sub(r"['\"]\s*\+\s*['\"]", "", out)
    out = _CHAR_ARR.sub(
        lambda m: "".join(chr(int(n)) for n in re.findall(r"\d{1,3}", m.group(0))), out)
    out = re.sub(r"-join\s*\(([^()]*)\)",
                 lambda m: "".join(re.findall(r"['\"](.*?)['\"]", m.group(1))), out, flags=re.I)
    for m in _REPLACE.finditer(out):
        out = out.replace(m.group(0), "").replace(m.group(2), m.group(4))
    out = _HEX_RUN.sub(lambda m: "".join(chr(int(h, 16)) for h in re.findall(r"\\x([0-9a-fA-F]{2})",
                                                                            m.group(0))), out)
    return out


def _encoded_command(text: str):
    """(match, blob) for PowerShell's -EncodedCommand in any spelling it accepts, else None. The
    blob may be empty or not base64 — a placeholder, a `$variable`, a truncated log."""
    for m in _ENC_FLAG.finditer(text):
        flag, blob = m.group(1).lower(), m.group(2) or ""
        if flag != "ec" and not "encodedcommand".startswith(flag):
            continue
        if _PS.search(text, 0, m.start()) or _B64_RUN.fullmatch(blob):
            return m, blob
    return None


def _decode_once(text: str) -> tuple[str, str | None]:
    """One layer. Returns (text, layer_name) — layer_name is None when nothing applied."""
    enc = _encoded_command(text)
    m = enc[0] if enc else _FROMB64.search(text)
    blob = enc[1] if enc else (m.group(1) if m else "")
    if m and _B64_BLOB.fullmatch(blob):
        for fn, name in ((_decompress, "base64+compressed"), (_b64_to_text, "base64")):
            got = fn(blob)
            if got:
                return text.replace(m.group(0), got), name
    for run in sorted(_B64_RUN.findall(text), key=len, reverse=True)[:3]:
        for fn, name in ((_decompress, "base64+compressed"), (_b64_to_text, "base64")):
            got = fn(run)
            if got and got.strip() != run:
                return text.replace(run, got), name
    unescaped = _unescape_strings(text)
    if unescaped != text:
        return unescaped, "string-assembly"
    return text, None


def _is_ipv4(v: str) -> bool:
    try:
        ipaddress.IPv4Address(v)
    except ValueError:
        return False
    return True


def observables(text: str) -> dict:
    """`{obs_ip, obs_hostname, obs_url, obs_hash, obs_email}`: the typed observables the gateway writes
    for an event whose command line is `text` — the same columns, the same values (`algo:value` for a
    hash), each list in first-seen order. The one Python classifier; nothing else types a value."""
    text = str(text or "")
    ips = [v for v in _OBS_IPV4.findall(text) if _is_ipv4(v)]
    urls = [_OBS_URL_TAIL.sub("", u) for u in _OBS_URL.findall(text)]
    hosts = []
    for u in urls:
        h = re.sub(r"^[^@]*@", "", re.sub(r"[/?#].*$", "", re.sub(r"^https?://", "", u))).lower()
        h = re.sub(r":\d+$", "", h)
        if _is_ipv4(h):
            ips.append(h)
        elif _OBS_HOST.match(h):
            hosts.append(h)
    hash_text = _X509_CERT_HASH.sub(" ", text)
    hashes = [f"{_HASH_ALGO[len(v)]}:{v.lower()}" for v in _OBS_HASH.findall(hash_text)]
    emails = [v.lower() for v in _OBS_EMAIL.findall(text)]
    return {col: list(dict.fromkeys(vals)) for col, vals in
            zip(OBS_COLUMNS, (ips, hosts, urls, hashes, emails))}


def extract_iocs(text: str) -> dict:
    """Indicators worth sending to the TI tier: `observables`, less the estate's own addresses
    (`is_public_address`), plus the Windows paths the text names (`paths`). A bogus indicator is not
    free: it costs an egress lookup and it lands in the case as evidence."""
    out = observables(text)
    out["obs_ip"] = [ip for ip in out["obs_ip"] if is_public_address(ip)]
    out["paths"] = sorted(set(_WINPATH.findall(str(text or ""))))
    return out


_INTERNAL = tuple(ipaddress.ip_network(c) for c in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))


def is_public_address(ip: str) -> bool:
    """Whether an address is worth treating as an indicator — i.e. not one of ours."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.is_loopback or a.is_multicast or a.is_link_local or a.is_unspecified:
        return False
    return not any(a in net for net in _INTERNAL)


def deobfuscate(command: str) -> dict:
    """Peel every layer this module knows, then report what the command actually runs.

    `undecodable` is the honest answer, not a failure to hide: a caller must be able to tell
    "nothing was encoded / I could not decode it" from "here is the plaintext".
    """
    original = str(command or "")
    if not original.strip():
        return {"plaintext": "", "layers": [], "iocs": extract_iocs(""), "undecodable": True,
                "reason": "empty command"}
    text, layers = original, []
    for _ in range(MAX_DEPTH):
        nxt, layer = _decode_once(text)
        if not layer or nxt == text:
            break
        layers.append(layer)
        text = nxt
    looked_encoded = bool(_encoded_command(original) or _FROMB64.search(original)
                          or _B64_RUN.search(original) or _HEX_RUN.search(original))
    return {
        "plaintext": text,
        "layers": layers,
        "iocs": extract_iocs(text),
        "undecodable": bool(looked_encoded and not layers),
        "reason": ("carried an encoding marker but no layer decoded — treat the blob as unanalysed"
                   if looked_encoded and not layers else
                   "already plaintext" if not layers else ""),
        "original": original if layers else "",
    }


_CMD_FIELDS = ("cmd_line", "command_line", "process_cmd_line", "raw", "rule_description")
MAX_SCAN_EVENTS = 20


def _candidates(alert: dict):
    for f in _CMD_FIELDS:
        yield f, alert.get(f)
    hm = alert.get("hunt_match")
    if isinstance(hm, dict):
        for k, v in hm.items():
            yield f"hunt_match.{k}", v
    evs = alert.get("contributing_events")
    if isinstance(evs, list):
        for i, ev in enumerate(evs[:MAX_SCAN_EVENTS]):
            if isinstance(ev, dict):
                for f in _CMD_FIELDS:
                    yield f"contributing_events[{i}].{f}", ev.get(f)


def decode_from_alert(alert: dict) -> dict:
    """The alert's obfuscated command, de-obfuscated — or `{}` when nothing on it was obfuscated.

    Shared by TORA (triage) and Kira (planning) so the list of places a command can hide is stated
    once. `{}` rather than a decode of "" keeps the prompt clean for the overwhelming majority of
    alerts that carry no command at all. The plaintext is whole: the prompt it goes into is fitted at
    the router, which leaves it out whole when it does not fit.
    """
    if not isinstance(alert, dict):
        return {}
    for field, txt in _candidates(alert):
        if not isinstance(txt, str) or len(txt) < 24:
            continue
        d = deobfuscate(txt)
        if d.get("layers") or d.get("undecodable"):
            return {"field": field, "layers": d["layers"],
                    "plaintext": d["plaintext"],
                    "undecodable": d["undecodable"], "iocs": d["iocs"]}
    return {}


def spread_sql(ioc: str, kind: str) -> str:
    """Where else this indicator appears — the 'same thing on other hosts' question.

    Written against `{events}` so the agents' `query_clickhouse` scopes the tenant for us. A hash, a
    URL or a dropped filename is only interesting once you know whether it is on one host or forty."""
    safe = str(ioc or "").replace("'", "")
    col = {"hash": "raw", "url": "raw", "domain": "raw", "ip": "raw", "path": "raw"}.get(kind, "raw")
    return (f"SELECT hostname, user_name, count() AS hits, min(time) AS first_seen, "
            f"max(time) AS last_seen FROM {{events}} WHERE {col} ILIKE '%{safe}%' "
            f"GROUP BY hostname, user_name ORDER BY hits DESC LIMIT 20")
