"""A log value is shown whole or left out whole — never cut.

A cut value is a different value: `C:\\Users\\adm.kamal.w.de…` reads as the domain `adm.kamal.w.de`,
and an encoded command cut mid-way decodes to something else. So where space is bounded — a table
cell, a title, a prompt budget, a file size — a value is either whole, or replaced by a marker that
says how much was left out and where the full copy is. Lists drop whole items and say how many.
A document over its size splits into parts at block boundaries; no part ends inside a value.
"""
from __future__ import annotations

import json
import re
from collections import Counter

OMITTED_RE = re.compile(r"⟨[\d,]+ characters?, full copy: [^⟩]*⟩")


def omitted(chars: int, where: str) -> str:
    """`⟨N characters, full copy: where⟩` — what stands in for a value left out whole."""
    return f"⟨{int(chars):,} characters, full copy: {where or 'not kept anywhere'}⟩"


def whole_or_omit(value, room, where: str) -> str:
    """`value` as text, whole when it fits `room` (None = no bound), else the omission marker."""
    text = "" if value is None else str(value)
    if room is None or len(text) <= room:
        return text
    return omitted(len(text), where)


def capped(items, n) -> tuple:
    """`(kept, dropped)`: the first `n` whole items and how many were left out (None = no bound)."""
    items = list(items or [])
    if n is None or len(items) <= n:
        return items, 0
    return items[:max(0, n)], len(items) - max(0, n)


def each_kind_first(items, kind) -> list:
    """`items` with the first of every kind ahead of the second of any, else in order. A list with no room loses its
    end, and 400 alerts of which 389 are one alert repeated would lose the other 11."""
    seen: Counter = Counter()
    ranked = []
    for x in items:
        k = kind(x)
        ranked.append((seen[k], x))
        seen[k] += 1
    return [x for _n, x in sorted(ranked, key=lambda r: r[0])]


def pack(units, cap: int, size=len) -> list:
    """`units` in order, grouped into parts whose sizes sum to at most `cap`. A unit is never
    divided: one larger than `cap` stays whole in the part it falls in, beside what leads up to it."""
    parts, cur, used = [], [], 0
    for u in units:
        n = size(u)
        if cur and used + n > cap and n <= cap:
            parts.append(cur)
            cur, used = [], 0
        cur.append(u)
        used += n
    if cur:
        parts.append(cur)
    return parts


_FENCE = re.compile(r"^\s*(```|~~~)")
_OPEN = re.compile(r"<details\b", re.I)
_CLOSE = re.compile(r"</details\s*>", re.I)


def markdown_units(text: str) -> list:
    """`text` as the blocks a split may fall between: a fenced block, a `<details>` block and a
    table each stay one unit; any other line is a unit of its own. `"\\n".join` restores `text`."""
    units, cur, fence, depth = [], [], None, 0
    for line in str(text or "").split("\n"):
        table = line.lstrip().startswith("|")
        if not cur:
            cur = [line]
        elif fence or depth or (table and cur[-1].lstrip().startswith("|")):
            cur.append(line)
        else:
            units.append("\n".join(cur))
            cur = [line]
        m = _FENCE.match(line)
        if fence:
            if m and m.group(1) == fence:
                fence = None
        elif m:
            fence = m.group(1)
        else:
            depth = max(0, depth + len(_OPEN.findall(line)) - len(_CLOSE.findall(line)))
    if cur:
        units.append("\n".join(cur))
    return units


def markdown_parts(text: str, cap: int) -> list:
    """`text` split into parts of at most `cap` characters between blocks (`markdown_units`), so no
    part ends inside a value, a fence or a table; a block larger than `cap` is a part on its own."""
    text = str(text or "")
    if len(text) <= cap:
        return [text]
    out: list = []
    for p in pack(markdown_units(text), cap, lambda u: len(u) + 1):
        part = "\n".join(p)
        if out and not part.strip():
            out[-1] += "\n" + part
        else:
            out.append(part)
    return out


_OMIT_MIN = 160
NOT_SHOWN = "_not_shown"


class Prompt(dict):
    """A model's user prompt as PARTS in the order the model reads them, fitted to its budget by
    `fit` at the router (`llm_router.route_chat`) and nowhere else.

    `shed` names the parts that may lose content, lowest priority first; by default every part but
    the first, the last part first. The other parts lose values and items only once those are gone.
    A list inside a part named there too (`part.list`) loses its items after the part's other lists.
    `keep` names parts never dropped whole (by default the first). `front` names list parts that
    lose their FIRST items, so a transcript keeps its newest. `text` renders a prose prompt — a
    string part as written, any other part under its key, a list one item per line — instead of one
    JSON object. `where` is where the full copy of what is left out is: one place, or one per part.
    After the call `not_shown` holds what was left out of each part (`keys`: a dict part's keys that
    lost something), `sent_chars` the length sent
    and `over` how far past the budget it still was once nothing more could be left out."""

    def __init__(self, parts=(), *, label: str = "prompt", shed=None, keep=None, front=(),
                 text: bool = False, where="the case"):
        super().__init__(parts)
        self.label, self.text, self.where = label, text, where
        self.shed = None if shed is None else tuple(shed)
        self.keep = None if keep is None else frozenset(keep)
        self.front = frozenset(front)
        self.not_shown: dict = {}
        self.sent_chars = self.over = 0

    @classmethod
    def of(cls, user) -> "Prompt":
        """`user` as a Prompt: itself, a dict's parts, or a string as one prose part."""
        if isinstance(user, cls):
            return user
        if isinstance(user, dict):
            return cls(user)
        return cls({"prompt": "" if user is None else str(user)}, text=True)


def _nested(v, path: str) -> tuple:
    """`(strings, lists)` inside `v`, not `v` itself: `(container, key, text)` per string and
    `(list, path)` per list."""
    strings, lists = [], []
    stack = [(v, path)] if isinstance(v, (dict, list)) else []
    while stack:
        c, p = stack.pop()
        for k, x in (c.items() if isinstance(c, dict) else enumerate(c)):
            q = f"{p}.{k}" if isinstance(c, dict) else f"{p}[{k}]"
            if isinstance(x, str):
                strings.append((c, k, x))
            elif isinstance(x, (dict, list)):
                if isinstance(x, list):
                    lists.append((x, q))
                stack.append((x, q))
    return strings, lists


def _say(rec: dict, lists: list) -> str:
    """One part's omissions as the model reads them."""
    if rec.get("whole"):
        return f"all of it ({rec['chars']:,} characters)"
    bits = [f"{rec['values']} value(s), each marked ⟨…⟩ where it was"] if rec["values"] else []
    if rec["items"]:
        bits.append(f"{rec['items']} item(s): " + ", ".join(f"{q} {d} of {t}" for q, d, t in lists))
    return f"{'; '.join(bits)} ({rec['chars']:,} characters)"


def _blocks(parts: dict) -> list:
    """A prose prompt's parts as its blocks: a string part as written, any other part under its key,
    a list one item per line."""
    out = []
    for k, v in parts.items():
        if isinstance(v, str):
            s = v.strip("\n")
        elif isinstance(v, list):
            s = f"{k}:\n" + ("\n".join(x if isinstance(x, str) else json.dumps(x, default=str)
                                       for x in v) or "(empty)")
        else:
            s = f"{k}:\n{json.dumps(v, default=str)}"
        if s.strip():
            out.append(s)
    return out


def prose(parts: dict) -> str:
    """`parts` as `fit` renders a prose prompt with nothing left out, for a document that shows what
    a model was given in the form it was given it."""
    return "\n\n".join(_blocks(parts))


def _render(p: Prompt, shown: dict, gone: dict, books: dict) -> str:
    said = {k: _say(r, [(b[1], b[2], b[3]) for b in books.values() if b[0] == k])
            for k, r in gone.items()}
    if not p.text:
        return json.dumps({**shown, **({NOT_SHOWN: said} if said else {})}, default=str)
    out = _blocks(shown)
    if said:
        out.insert(max(0, len(out) - 1), "NOT SHOWN — left out whole to fit the prompt budget: "
                   + "; ".join(f"{k}: {s}" for k, s in said.items()))
    return "\n\n".join(out)


def _containers(v) -> set:
    """The ids of `v` and of every dict and list inside it."""
    out, stack = set(), [v]
    while stack:
        c = stack.pop()
        if isinstance(c, (dict, list)):
            out.add(id(c))
            stack.extend(c.values() if isinstance(c, dict) else c)
    return out


def fit(prompt, budget: int) -> str:
    """`prompt` (`Prompt.of`) as the text sent, within `budget` characters by WHOLE values and
    items, never a cut. Each part in `shed` order loses, until the prompt fits: its longest values, each
    replaced by the `omitted` marker; then items from its lists, the largest list first, one `shed` names
    (`part.list`) after them and the part's own list last; then, unless it is kept, the part itself. Values
    go before items in a named list too: a long check question becomes a marker while shorter guidance is
    still listed. The other parts then lose values and items the same way. The last loss can free more than
    was needed: that room goes back, the most important part first; a part's own values stay marked when a
    later, larger item of it freed the room, which goes to less important parts. What went is declared to
    the model (`_not_shown`, or a NOT SHOWN section) and recorded per part on the prompt (`not_shown`): the
    values and items left out — one inside an item left out counts with its item — and the characters of the
    part not sent."""
    p = Prompt.of(prompt)
    full = {k: json.dumps(v, default=str) for k, v in p.items()}
    shown = {k: json.loads(v) for k, v in full.items()}
    keys = list(shown)
    shed = [k for k in dict.fromkeys(keys[:0:-1] if p.shed is None else p.shed) if k in shown]
    order = [*shed, *(k for k in reversed(keys) if k not in shed)]
    keep = set(keys[:1]) if p.keep is None else p.keep
    late = tuple(x for x in p.shed or () if "." in x)
    gone: dict = {}
    books: dict = {}
    marks: dict = {}

    def size() -> int:
        return len(_render(p, shown, gone, books))

    def rec(k) -> dict:
        return gone.setdefault(k, {"values": 0, "items": 0, "chars": 0})

    def values(k) -> bool:
        where = p.where.get(k, "the case") if isinstance(p.where, dict) else p.where
        while (n := size()) > budget:
            todo = sorted((t for t in _nested(shown[k], k)[0]
                           if len(t[2]) >= _OMIT_MIN and not OMITTED_RE.fullmatch(t[2])),
                          key=lambda t: -len(t[2]))
            if not todo:
                return False
            for c, i, s in todo:
                if n <= budget:
                    break
                c[i] = omitted(len(s), where)
                n -= len(json.dumps(s)) - len(json.dumps(c[i]))
                marks.setdefault(k, []).append((c, c[i]))
                r = rec(k)
                r["values"] += 1
                r["chars"] += len(s)
        return True

    def items(k) -> bool:
        while (n := size()) > budget:
            own = shown[k] if isinstance(shown[k], list) else []
            live = [[x, q, len(json.dumps(x, default=str))]
                    for x, q in _nested(shown[k], k)[1] if x]
            if not (live or own):
                return False
            while n > budget and (live or own):
                if live:
                    book = max(live, key=lambda b: (not b[1].startswith(late), b[2]))
                    lst, q, item = book[0], book[1], book[0].pop()
                else:
                    lst, q, item = own, k, own.pop(0 if k in p.front else -1)
                cost = len(item if isinstance(item, str) and p.text and lst is own
                           else json.dumps(item, default=str)) + 2
                if live:
                    book[2] -= cost
                    live = [b for b in live if b[0]]
                n -= cost
                books.setdefault(id(lst), [k, q, 0, len(lst) + 1, lst])[2] += 1
                r = rec(k)
                r["items"] += 1
                r["chars"] += cost
        return True

    def lose(k) -> bool:
        """Whether the prompt fits once `k` has lost what it can, itself last."""
        if values(k) or items(k):
            return True
        if k in shed and k not in keep:
            gone[k] = {"whole": 1, "chars": len(full[k])}
            del shown[k]
        return False

    def run() -> None:
        for k in order:
            if size() <= budget:
                return
            if k in shown:
                lose(k)

    def settle() -> None:
        """The counts exact: what went inside an item left out went with it."""
        for k, r in gone.items():
            if r.get("whole"):
                continue
            live = _containers(shown[k])
            for i, b in list(books.items()):
                if b[0] == k and id(b[4]) not in live:
                    del books[i]
            r["values"] = sum(1 for c, m in marks.get(k, ()) if id(c) in live and any(
                x is m for x in (c.values() if isinstance(c, dict) else c)))
            r["items"] = sum(b[2] for b in books.values() if b[0] == k)
            r["chars"] = max(0, len(full[k]) - len(json.dumps(shown[k], default=str)))
            if isinstance(shown[k], dict):
                part = json.loads(full[k])
                r["keys"] = [x for x, v in shown[k].items() if v != part[x]]

    def give_back() -> None:
        """Every part that lost something but the last was at its floor when the last one lost: each is whole
        again at its place and loses anew, the most important first, so none ends with less than it had."""
        for k in [k for k in order if k in gone][-2::-1]:
            shown[k] = json.loads(full[k])
            for x in [x for x in keys if x in shown]:
                shown[x] = shown.pop(x)
            for i in [i for i, b in books.items() if b[0] == k]:
                del books[i]
            marks.pop(k, None)
            del gone[k]
            while size() > budget and lose(k):
                settle()
            settle()
        for k in [k for k in order if k in gone]:
            gone[k] = gone.pop(k)

    run()
    settle()
    if size() > budget:
        run()
        settle()
    if size() <= budget:
        give_back()
    text = _render(p, shown, gone, books)
    p.not_shown = {k: dict(r) for k, r in gone.items()}
    p.sent_chars, p.over = len(text), max(0, len(text) - budget)
    return text


def omitted_count(not_shown) -> int:
    """How many values, items and whole parts `fit` left out."""
    return sum(int(r.get("whole", 0)) + int(r.get("values", 0)) + int(r.get("items", 0))
               for r in (not_shown or {}).values() if isinstance(r, dict))


def not_shown_line(not_shown) -> str:
    """What `fit` left out, one entry per part, for a case note; "" when nothing was."""
    def one(k, r) -> str:
        what = ("all of it" if r.get("whole") else " and ".join(
            b for b in (f"{r['values']} value(s)" if r.get("values") else "",
                        f"{r['items']} item(s)" if r.get("items") else "") if b))
        return f"`{k}`: {what}, {int(r.get('chars') or 0):,} characters"
    return " · ".join(one(k, r) for k, r in (not_shown or {}).items() if isinstance(r, dict))
