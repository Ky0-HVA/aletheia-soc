"""When something happened, read the same way on every machine: an aware UTC datetime.

The platform stores UTC. Each reader handled that its own way; one
cut the string at 32 characters, lost the offset, and labelled +07:00 clock times `Z`. So: one parser,
one clock, one printer. A naive value is UTC by the platform's convention — never the reader's zone.
"""
from __future__ import annotations

import datetime as dt
import re

UTC = dt.timezone.utc

_ISO = re.compile(r"(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?)(?:[.,](\d+))?)?\s*(Z|[+-]\d\d(?::?\d\d)?)?",
                  re.IGNORECASE)
_EPOCH = re.compile(r"\d{9,14}(?:\.\d+)?")


def parse(value) -> dt.datetime | None:
    """Epoch seconds or milliseconds (number or digit string), ISO 8601 / RFC 3339 with `T` or a
    space, any number of fractional digits, `Z` or `±HH[:MM]`, or a bare date → aware UTC; else None."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, dt.datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).astimezone(UTC)
    if isinstance(value, (int, float)) or (isinstance(value, str) and _EPOCH.fullmatch(value.strip())):
        n = float(value)
        try:
            return dt.datetime.fromtimestamp(n / 1000 if n > 1e11 else n, UTC)
        except (ValueError, OverflowError, OSError):
            return None
    m = _ISO.fullmatch(str(value).strip())
    if not m:
        return None
    day, clock, frac, off = m.groups()
    clock = clock or "00:00:00"
    try:
        t = dt.datetime.strptime(f"{day} {clock if clock.count(':') == 2 else clock + ':00'}",
                                 "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    t = t.replace(microsecond=int((frac or "0")[:6].ljust(6, "0")))
    if off and off.upper() != "Z":
        digits = off[1:].replace(":", "")
        delta = dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0))
        return t.replace(tzinfo=dt.timezone(-delta if off[0] == "-" else delta)).astimezone(UTC)
    return t.replace(tzinfo=UTC)


def now() -> dt.datetime:
    return dt.datetime.now(UTC)


def fmt(value, pattern: str = "%Y-%m-%d %H:%M:%SZ") -> str:
    """Any timestamp `parse` reads, printed in UTC — so the `Z` a pattern ends with is true. "" for none."""
    t = parse(value)
    return t.strftime(pattern) if t else ""
