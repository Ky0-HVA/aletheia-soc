"""Pure: no I/O, the key is the caller's.

A section sits between two HTML comments that carry a SEAL — random, drawn when the case's Summary is
made — and `HMAC(key, seal, actor)`, shortened. The seal and not the case id: the whole Summary goes out
in the case's add, before IRIS has given it an id. A case's own seal is the one on the LAST authentic
begin marker: text from a log is rendered only into the opening, which comes before every section, so
a marker pair copied there from another case is another seal and never wins; nothing can make a pair
for this seal without the key; and every line a machine adds has `<!--` neutralised. The only file
that builds or searches the marker.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets

ACTORS = ("platform", "tora", "kira", "vera")
LABELS = {"platform": "Platform", "tora": "TORA", "kira": "Kira", "vera": "VERA"}
_HEX = 16
_MARK = "<!-- aletheia:summary {actor} {edge} {seal}.{tag} -->"
_ACTOR_RE = "(" + "|".join(ACTORS) + ")"
_ANY_BEGIN = re.compile(r"<!-- aletheia:summary %s begin ([0-9a-f]{%d})\.([0-9a-f]{%d}) -->"
                        % (_ACTOR_RE, _HEX, _HEX))
_ANY_SECTION = re.compile(_ANY_BEGIN.pattern + r".*?<!-- aletheia:summary \1 end \2\.\3 -->", re.S)
ANALYST_HEADING = "## Analyst notes"


def new_seal() -> str:
    return secrets.token_hex(_HEX // 2)


def tag(seal: str, actor: str, key: str) -> str:
    msg = f"aletheia-summary-section\x1f{seal}\x1f{actor}".encode()
    return hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()[:_HEX]


def _marks(seal: str, actor: str, key: str) -> tuple:
    t = tag(seal, actor, key)
    return (_MARK.format(actor=actor, edge="begin", seal=seal, tag=t),
            _MARK.format(actor=actor, edge="end", seal=seal, tag=t))


def _authentic(doc: str, key: str) -> list:
    return [m for m in _ANY_BEGIN.finditer(doc or "")
            if hmac.compare_digest(m.group(3), tag(m.group(2), m.group(1), key))]


def seal_of(doc: str, key: str):
    """The case's seal — the one on the last authentic begin marker — or None when it has no section."""
    found = _authentic(doc, key)
    return found[-1].group(2) if found else None


def escape(text: str) -> str:
    """A machine-written value can never open a comment, so it can never carry a marker."""
    return str(text).replace("<!--", "&lt;!--")


def span(doc: str, actor: str, key: str):
    """`(start, end)` of `actor`'s section — its begin marker to the end of its end marker — or None."""
    seal = seal_of(doc, key)
    if not seal:
        return None
    begin, end = _marks(seal, actor, key)
    b = doc.find(begin)
    if b < 0:
        return None
    e = doc.find(end, b + len(begin))
    return None if e < 0 else (b, e + len(end))


def opening_end(doc: str, key: str) -> int:
    """Where the opening stops: the first begin marker carrying the case's seal, or the end of the doc."""
    seal = seal_of(doc, key)
    return next((m.start() for m in _authentic(doc, key) if m.group(2) == seal), len(doc or ""))


def without_sections(doc: str) -> str:
    """`doc` with every actor section taken out, for a reader that holds no key (the quality grader):
    the lines are the machines' own claims, never evidence. A forged pair takes out only its own text."""
    return _ANY_SECTION.sub("", doc)


def body(doc: str, actor: str, key: str):
    """The text inside `actor`'s section, or None when the case has no such section."""
    s = span(doc, actor, key)
    if not s:
        return None
    begin, end = _marks(seal_of(doc, key), actor, key)
    return doc[s[0] + len(begin):s[1] - len(end)]


def lines(doc: str, actor: str, key: str) -> list:
    """The activity lines in `actor`'s section (`- …`), empty when it has none or no section."""
    return [ln for ln in (body(doc, actor, key) or "").splitlines() if ln.startswith("- ")]


def empty_section(seal: str, actor: str, key: str, text: str = "") -> str:
    begin, end = _marks(seal, actor, key)
    return f"{begin}\n## {LABELS[actor]} — activity\n\n{text}{end}\n"


def sections(seal: str, key: str, text: dict | None = None) -> str:
    """Every actor's section in order, each holding its `text`, then the analyst's heading: what follows
    the opening when a case is made."""
    text = text or {}
    return ("\n".join(empty_section(seal, a, key, text.get(a, "")) for a in ACTORS)
            + f"\n{ANALYST_HEADING}\n\n")


def insert(doc: str, actor: str, key: str, text: str) -> tuple:
    """`(new_doc, recreated)`: `text` added at the foot of `actor`'s section. With no section — a case
    opened before sections existed, one an analyst created, or one whose markers were deleted — a new
    section goes at the END of the document, under the case's seal (a new one when it has none). Every
    byte outside the section is kept."""
    s = span(doc, actor, key)
    if s:
        at = s[1] - len(_marks(seal_of(doc, key), actor, key)[1])
        return doc[:at] + text + doc[at:], False
    sep = "" if not doc or doc.endswith("\n\n") else ("\n" if doc.endswith("\n") else "\n\n")
    return doc + sep + empty_section(seal_of(doc, key) or new_seal(), actor, key, text), True
