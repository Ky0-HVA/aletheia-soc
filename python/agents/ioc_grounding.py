"""Deterministic IOC grounding & defanging for domains, URLs, IPv6 addresses, and emails.

Span finding and defanging only: `iris_enrich.withhold_unheld` decides what is ungrounded and marks it.
The noise tables (`_TLD`, `_NOISE_DOMAIN`, `_FIELD_HEAD`/`_FIELD_TAIL`) are copied, not imported, by
`scripts/measure-agent-quality.py` so the grader stays independent; `scripts/tests/test_ioc_grounding.py`
asserts the two copies are equal (the same TLD set and field-path words, the same noise pattern up to
capturing versus non-capturing groups).
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_TLD = frozenset({
    "ae", "ai", "app", "ar", "at", "au", "bd", "be", "bg", "biz", "br", "by", "ca", "cc", "cf",
    "ch", "cl", "cloud", "club", "cn", "co", "com", "cx", "cz", "de", "dev", "dk", "edu", "ee",
    "eg", "es", "eu", "fi", "fr", "ga", "gg", "gov", "gq", "gr", "hk", "hr", "hu", "icu", "id",
    "ie", "il", "im", "in", "info", "int", "io", "ir", "is", "it", "jp", "ke", "kr", "kz", "live",
    "lt", "lv", "ly", "ma", "me", "mil", "ml", "mx", "my", "net", "ng", "nl", "no", "nz", "online",
    "org", "ph", "pk", "pl", "pt", "pw", "ro", "rs", "ru", "sa", "se", "sg", "sh", "shop", "si",
    "site", "sk", "st", "su", "th", "tk", "to", "top", "tr", "tv", "tw", "ua", "uk", "us", "vip",
    "vn", "xyz", "za",
})

_FIELD_HEAD = (
    "proc", "process", "evt", "event", "user", "usr", "file", "net", "dst", "src", "host", "rule",
    "agent", "cmd", "data", "log", "msg", "win", "aws", "k8s", "os", "dns", "http",
)
_FIELD_TAIL = (
    "name", "time", "id", "type", "path", "size", "hash", "ip", "port", "line", "args", "exe",
    "pid", "ppid", "cwd", "uid", "gid", "status", "code", "count", "value", "key", "kind", "level",
    "sev", "severity", "action", "outcome", "result", "reason", "ts", "dir", "mode", "state",
    "title", "desc", "label", "tag", "user", "host",
)

_NOISE_DOMAIN = re.compile(
    r"\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|scr|sys|tmp|log|txt|zip|conf|yaml|yml|json|md|py|sh|service)$"
    r"|^(?:e\.g|i\.e|etc|vs)\.|att&ck"
    r"|(?:^|\.)(?:aletheia|clickhouse|opensearch|virustotal|mitre)(?:\.|$)"
    r"|^api\.crowdstrike\.com$"
    r"|^app\.kubernetes\.io$"
    r"|^(?:[a-z0-9-]+\.)*example\.(?:com|org|net)$"
    r"|\.(?:invalid|test|localhost|example)$",
    re.I,
)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_URL_RE = re.compile(r"https?://[^\s\"'<>\\`]+", re.I)
_URL_TAIL_RE = re.compile(r"[.,;:!?)\]}]+$")
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24})\b(?![.\-][A-Za-z0-9])"
)
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:_.\-])"
    r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?:(?:\d{1,3}\.){3}\d{1,3})?"
    r"(?:/\d{1,3})?"
    r"(?![A-Za-z0-9:_\-]|\.[A-Za-z0-9])"
)
_SCHEME_RE = re.compile(r"^(https?)://", re.I)
_KIND_PRIORITY = {"url": 0, "email": 1, "ipv6": 2, "cidr": 3, "ip": 4, "hash": 5, "domain": 6,
                  "event_id": 7, "account": 8, "host": 9}


_NAME = r"(?:\*\*)?[`'\"]?(?P<name>[A-Za-z0-9][\w.$\\@-]{2,63})"
_THEN = r"(?:\s*=\s*|(?:(?:\*\*)?\s*:(?:\*\*)?)?\s+)" + _NAME
_NAMED = {
    "event_id": re.compile(r"\bevent[_ ]?id\s*(?:[:=]\s*)?" + _NAME, re.I),
    "account": re.compile(r"\b(?:user(?:[_ ]?name)?|account|principal)" + _THEN, re.I),
    "host": re.compile(r"\b(?:host(?:name)?|machine|server|endpoint|node|workstation)" + _THEN, re.I),
}
NAMES = frozenset(_NAMED)
_NAME_FORM = re.compile(r"(?!v?[\d.]+$)(?:.*\d|.*[@\\$]|.*\..*\.)")
_TERM = re.compile(
    r"(?:(?:ip|smb|ntlm|tls|ssl|snmp|imds)v\d|(?:base|amd|arm|aarch|x)\d\d\d?(?:[_-]64)?|(?:sha|aes|rsa|utf)-?\d+|oauth2|http[23]"
    r"|md5|rc4|(?:ubuntu|windows|win)\d+|ec2|s3|k[38]s|log4j|[mo]365|ta?\d{4}|cve-\d+-\d+)(?:\.\d+)*(?![a-z0-9])", re.I)


def _is_name(kind: str, value: str) -> bool:
    """Has `value` the form of a name? A machine's or an account's begins with a letter, as no date or duration does."""
    if kind == "event_id":
        return bool(_NAME_FORM.match(value))
    term = _TERM.match(value)
    return (value[0].isalpha() and value.split(".")[0].lower() not in _FIELD_HEAD
            and bool(_NAME_FORM.match(value[term.end():] if term else value)))


def name_spans(text: str) -> list[tuple[int, int, str, str]]:
    """`(start, end, kind, value)` for each event id, account and machine `text` names as one."""
    out = []
    for kind, rx in _NAMED.items():
        for m in rx.finditer(text):
            value = m.group("name").rstrip(".-\\")
            if _is_name(kind, value):
                out.append((m.start("name"), m.start("name") + len(value), kind, value))
    return out


def holds_name(corpus: str, value: str) -> bool:
    """Is the name in `corpus` (lower case) under any spelling of it: without its realm, or before a machine's domain?"""
    bare = value.lower().split("\\")[-1].split("@")[0].rstrip("$")
    return bool(bare) and re.search(r"(?<![a-z0-9])" + re.escape(bare) + r"(?![a-z0-9])", corpus) is not None


def is_field_path(value: str) -> bool:
    """True when `value` looks like a dotted log/field/config path rather than a DNS name."""
    parts = value.lower().rstrip(".").split(".")
    if len(parts) < 2:
        return False
    if len(parts) == 2 and parts[0] in _FIELD_HEAD and parts[1] in _FIELD_TAIL:
        return True
    return parts[-1] not in _TLD


def is_noise_domain(value: str) -> bool:
    """True for file extensions, K8s/OCSF keys, tool/docs domains, and RFC-reserved examples."""
    v = str(value or "").strip().lower().rstrip(".")
    if not v or _IPV4_RE.fullmatch(v):
        return True
    return bool(_NOISE_DOMAIN.search(v)) or is_field_path(v)


def _is_cut(text: str, end: int) -> bool:
    return text[end:end + 1] == "…"


def _valid_ipv6_token(val: str) -> bool:
    if "/" in val:
        try:
            net = ipaddress.IPv6Network(val, strict=False)
        except ValueError:
            return False
        return not (net.prefixlen <= 16 and not net.is_global)
    try:
        addr = ipaddress.IPv6Address(val)
    except ValueError:
        return False
    return not addr.is_unspecified


def _valid_url_host(host: str) -> bool:
    if not host:
        return False
    if _IPV4_RE.fullmatch(host):
        try:
            ipaddress.IPv4Address(host)
            return True
        except ValueError:
            return False
    try:
        ipaddress.IPv6Address(host.strip("[]"))
        return True
    except ValueError:
        return bool(_DOMAIN_RE.fullmatch(host)) and not is_noise_domain(host)


def _url_spans(text: str) -> list[tuple[int, int, str, str]]:
    out: list[tuple[int, int, str, str]] = []
    for m in _URL_RE.finditer(text):
        raw = _URL_TAIL_RE.sub("", m.group(0))
        end = m.start() + len(raw)
        if not raw or _is_cut(text, end):
            continue
        try:
            named = _valid_url_host((urlsplit(raw).hostname or "").lower())
        except ValueError:
            named = True
        if named:
            out.append((m.start(), end, "url", raw))
    return out


def _email_spans(text: str) -> list[tuple[int, int, str, str]]:
    out: list[tuple[int, int, str, str]] = []
    for m in _EMAIL_RE.finditer(text):
        if _is_cut(text, m.end()) or is_noise_domain(m.group(1)):
            continue
        out.append((m.start(), m.end(), "email", m.group(0)))
    return out


def _ipv6_spans(text: str) -> list[tuple[int, int, str, str]]:
    out: list[tuple[int, int, str, str]] = []
    for m in _IPV6_RE.finditer(text):
        val = m.group(0)
        if _is_cut(text, m.end()) or not _valid_ipv6_token(val):
            continue
        out.append((m.start(), m.end(), "ipv6", val))
    return out


def _domain_spans(text: str) -> list[tuple[int, int, str, str]]:
    out: list[tuple[int, int, str, str]] = []
    for m in _DOMAIN_RE.finditer(text):
        if _is_cut(text, m.end()):
            continue
        if is_noise_domain(m.group(0)):
            continue
        out.append((m.start(), m.end(), "domain", m.group(0)))
    return out


def merge_spans(*span_lists: list[tuple[int, int, str, str]]) -> list[tuple[int, int, str, str]]:
    """Combine indicator span lists, dropping inner overlapping spans cleanly."""
    combined = [span for spans in span_lists for span in spans]
    combined.sort(key=lambda s: (s[0], -(s[1] - s[0]), _KIND_PRIORITY.get(s[2], 99)))
    out: list[tuple[int, int, str, str]] = []
    cursor = 0
    for span in combined:
        if span[0] < cursor:
            continue
        out.append(span)
        cursor = span[1]
    return out


def extra_value_spans(text: str) -> list[tuple[int, int, str, str]]:
    """Sorted non-overlapping `(start, end, kind, value)` for URLs, emails, IPv6s, and domains."""
    src = str(text or "")
    if not src:
        return []
    return merge_spans(
        _url_spans(src),
        _email_spans(src),
        _ipv6_spans(src),
        _domain_spans(src),
    )


def defang_indicator(kind: str, value: str) -> str:
    """Defang an ungrounded indicator in place with no whitespace so `_WITHHELD` captures it whole."""
    val = str(value or "")
    if kind == "hash":
        return "[.]".join(val[i:i + 16] for i in range(0, len(val), 16))
    if kind == "url":
        defanged = _SCHEME_RE.sub(lambda m: "hxxp" + m.group(1)[4:].lower() + "://", val, count=1)
        return defanged.replace(".", "[.]")
    if kind == "email":
        return val.replace("@", "[at]").replace(".", "[.]")
    if kind == "ipv6":
        return val.replace(":", "[:]").replace(".", "[.]")
    return val.replace(".", "[.]")
