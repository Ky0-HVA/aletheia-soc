"""Extract a JSON object from model output, and make a failure diagnosable.

Two failures seen in production, both recorded as nothing but `repr(e)`:

    JSONDecodeError('Extra data: line 3 column 1 (char 152)')
    JSONDecodeError('Invalid \\escape: line 1 column 74 (char 73)')

The first one is OURS. The extractor was ``re.compile(r"\\{.*\\}", re.DOTALL)`` — greedy from the
FIRST brace to the LAST — so a model that emits an object, a line of prose, then another object
hands ``json.loads`` two values in one string and it refuses. ``raw_decode()`` reads the first
complete value and stops, which is what was wanted all along.

The second is the model's: a stray backslash inside a string (``\\_``, a Windows path). One repair
pass covers the common case; it only ever escapes a backslash, so it cannot invent content.

The deeper problem was the record, not the parse. A byte offset into a string nobody kept cannot be
acted on: you cannot tell which of the three model lanes produced it, what it actually said, or
whether the prompt or the parser is at fault. `LLMJsonError.detail()` carries the endpoint and the
text around the offset — that is the point of this module.
"""
from __future__ import annotations

import json
import re

_BAD_ESCAPE = re.compile(r'\\(?!["\\/bfnrtu])')

_EXCERPT_RADIUS = 90


class LLMJsonError(ValueError):
    """A model reply that could not be parsed, carrying enough to act on it."""

    def __init__(self, reason: str, *, raw: str, endpoint: str = "", pos: int | None = None,
                 what: str = ""):
        self.reason = reason
        self.raw = raw or ""
        self.endpoint = endpoint or "unknown"
        self.pos = pos
        self.what = what
        super().__init__(f"{what or 'llm-json'}: {reason} (endpoint={self.endpoint})")

    def excerpt(self) -> str:
        """Where the failure is: the characters either side of the offset, NAMED as that span of the
        reply — the whole reply follows it in `detail`."""
        if not self.raw:
            return "(model returned nothing)"
        if self.pos is None:
            return "n/a — no offset; the whole reply is below"
        lo = max(0, self.pos - _EXCERPT_RADIUS)
        hi = min(len(self.raw), self.pos + _EXCERPT_RADIUS)
        return f"chars {lo}..{hi} of {len(self.raw)}: {self.raw[lo:hi]}"

    def detail(self) -> str:
        """Multi-line block for the case note / log — never just the offset, and the reply whole."""
        return (
            f"endpoint : {self.endpoint}\n"
            f"stage    : {self.what or 'n/a'}\n"
            f"reason   : {self.reason}\n"
            f"raw_len  : {len(self.raw)}\n"
            f"offset   : {self.pos if self.pos is not None else 'n/a'}\n"
            f"excerpt  : {self.excerpt()}\n"
            f"reply    : {self.raw}"
        )


def _decode_first(s: str, start: int):
    """First complete JSON value at/after `start`; trailing content is ignored by design."""
    return json.JSONDecoder().raw_decode(s, start)[0]


def extract_json(raw: str, *, endpoint: str = "", what: str = "") -> dict:
    """Parse the first JSON object in `raw`.

    Raises LLMJsonError with an actionable detail() instead of a bare JSONDecodeError.
    """
    s = raw or ""
    start = s.find("{")
    if start < 0:
        raise LLMJsonError("no JSON object in reply", raw=s, endpoint=endpoint, what=what)

    try:
        return _decode_first(s, start)
    except json.JSONDecodeError as e:
        first = e
    try:
        return _decode_first(_BAD_ESCAPE.sub(r"\\\\", s), start)
    except json.JSONDecodeError:
        raise LLMJsonError(str(first), raw=s, endpoint=endpoint, pos=first.pos, what=what) from first


def extract_json_or(raw: str, default: dict, *, endpoint: str = "", what: str = "",
                    log=None) -> tuple[dict, str | None]:
    """Non-raising variant: returns (obj, detail). `detail` is None when parsing succeeded.

    For the call sites that must keep going on bad model output (TORA's safety floor) — they still
    get the diagnostic instead of discarding it.
    """
    try:
        return extract_json(raw, endpoint=endpoint, what=what), None
    except LLMJsonError as e:
        if log is not None:
            log.warning("[llm-json] %s\n%s", e, e.detail())
        return dict(default), e.detail()
