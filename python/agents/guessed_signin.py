"""What the refusals and the sign-ins of one address or one account say together: facts no single column holds.

`never_reached`: the accounts an address was refused as and never got into; those of a sweep, whether it got into them
or not (`_swept`); and those it got into without ever having signed in as them before. A shared address whose people
mistype, or whose directory was down, gets into each of them in the end, but there each one tries again or is let in
before the next, which the refusals themselves show. The history adds to the count and takes no account of a sweep out of
it: a guess that worked yesterday signs in from there like its owner. A run reads the history of `checks.BRANCH_ENTRIES`
accounts: when that many are strangers there and none is at home, they speak for the rest. Else UNKNOWN when the accounts
whose history was not read would make the difference.

`guess_worked`: the addresses that were refused TRIES times or more as one account and got in as it after the last
refusal. An address the account had signed in from before is its owner mistyping, and an account whose earlier sign-ins
were not read leaves the fact UNKNOWN. One read to have none counts: root, or a service account, that never signs in and
does so after a run of refusals is the guess itself.

`guessed`: did an address that was refused then get in as an account it had never signed in as before? Read from two
checks' rows: `identity.accounts_from_source` on the address (whom it tried, whom it reached) and
`identity.signins_by_source` on each account it reached (where that account signed in from before). No query is added:
the playbooks that ask the first on a spray open the second on the accounts it reached (`checks.BRANCH_ENTRIES` of them).
What bears is the refusals followed by the success. The history only ever takes the fact away: a sign-in from the same
address before leaves no guess, and a history that was not read, is cut, or holds no earlier sign-in at all leaves it
UNKNOWN, since a new account and a guessed one look alike there."""
from agents import case_literals, chain_score, checks, entity_scope, entity_table, evidence_matrix
from agents.causal_edges import _limit

SOURCE_CHECK, HISTORY_CHECK = "identity.accounts_from_source", "identity.signins_by_source"
KEY = f"{SOURCE_CHECK}.guessed"
SHUT_KEY = f"{SOURCE_CHECK}.never_reached"
ACCOUNT_CHECK = "identity.failures_then_success"
WORKED_KEY = f"{ACCOUNT_CHECK}.guess_worked"
ACCOUNTS = 5
TRIES = 5
NO_EARLIER = "it has no sign-in on record before the window, from anywhere: a new account looks the same"


def _name(account) -> str:
    """An account as one source's rows and the entity table both name it: without its domain or machine, "" for none."""
    return entity_table._account_parts(entity_table._text(account))[1].lower()


def _at(row: dict, column="first_seen"):
    return entity_scope.parse_ts(row.get(column))


def _by_account(rows: list, outcome: str) -> dict:
    out: dict = {}
    for r in rows:
        name = _name(r.get("account"))
        if name and str(r.get("outcome")) == outcome and _at(r) and _at(r, "last_seen"):
            out.setdefault(name, []).append(r)
    return out


def after_refusals(rows: list, strangers: set) -> list:
    """[{account, at, rows}] for each account the address got into during refusals that make a guess, `rows` its success
    and then the refusals: ACCOUNTS others or more of `strangers` (`_never_reached`), and more of them than it got into
    beside, because people behind one address whose directory was down, or who mistype, get in afterwards. The success is
    one try of that run, no more than `chain_score.GAP` past its last refusal: someone who first signs in from there an
    hour later is another matter."""
    reached, refused = _by_account(rows, "success"), _by_account(rows, "failure")
    if len(strangers) <= len(reached.keys() - strangers):
        return []
    out = []
    for name, win in ((n, min(wins, key=_at)) for n, wins in reached.items()):
        shut = strangers & refused.keys() - {name}
        others = sorted((r for n in shut for r in refused[n]), key=_at)
        if len(shut) >= ACCOUNTS and _at(others[0]) <= _at(win) <= max(_at(r, "last_seen") for r in others) + chain_score.GAP:
            out.append({"account": str(win["account"]), "at": _at(win), "rows": [win, *refused.get(name, []), *others]})
    return out


def _history(guess: dict, source: str, results: list, start) -> str:
    """"known" when the account signed in from `source` before the success, "guessed" when it only did from elsewhere
    before the window, else why its history does not say. Read on the units of accounts of that name whose own rows hold
    a sign-in from `source`: a built-in name is one account on each machine."""
    said = []
    asked = [r for r in results if r.get("check") == HISTORY_CHECK and r.get("status") == "answered"]
    for r in (r for r in asked if _name(r.get("entity")) == _name(guess["account"])):
        rows = [x for x in evidence_matrix._rows(r)[1] if _at(x)]
        here = [_at(x) for x in rows if str(x.get("src_ip")) == source]
        if any(t < guess["at"] for t in here):
            return "known"
        if here:
            said.append(_earlier(r, rows, start))
    return next((s for s in said if s != "guessed"), "guessed" if said else "its earlier sign-ins were not read")


def _earlier(r: dict, rows: list, start) -> str:
    if r.get("blind_facts"):
        return str(r.get("blind_why") or "its baseline is empty")
    if len(rows) >= _limit({"statement": checks.check_named(HISTORY_CHECK).get("sql")}):
        return "its earlier sign-ins are cut at the row limit"
    if start is not None and any(_at(x) < start for x in rows):
        return "guessed"
    return NO_EARLIER


def _rows_missing(rows: list, facts: dict) -> list:
    """The accounts the unit's facts say were reached after refusals enough, with no success row among `rows`: an
    answer cited from the store may keep its facts and only some of its rows."""
    failed, got_in = (facts.get(f"{SOURCE_CHECK}.{k}") or () for k in ("accounts_failed", "accounts_reached"))
    held = _by_account(rows, "success")
    return [a for a in got_in if _name(a) and _name(a) not in held] if len(failed) >= ACCOUNTS else []


def _read(r: dict, strangers: set, results: list, start) -> dict:
    rows, facts = evidence_matrix._rows(r)[1], r.get("facts") or {}
    said = [(g, _history(g, str(r.get("entity")), results, start)) for g in after_refusals(rows, strangers)]
    guessed = [g for g, h in said if h == "guessed"]
    unread = [f"`{g['account']}`: {h}" for g, h in said if h not in ("guessed", "known")]
    unread += [f"`{a}`: the row of its sign-in is not at hand" for a in _rows_missing(rows, facts)]
    if unread and not guessed:
        return _unknown(r, KEY, "whether the address had signed in before as an account it got into after refusals is "
                                "UNKNOWN: " + "; ".join(unread))
    cited = [x for g in guessed for x in g["rows"][:1]] + [x for g in guessed for x in g["rows"][1:]]
    return dict(r, facts={**facts, KEY: [g["account"] for g in guessed]},
                bearing_rows={**(r.get("bearing_rows") or {}), KEY: [x for i, x in enumerate(cited) if x not in cited[:i]]})


def _unknown(r: dict, key: str, why: str) -> dict:
    return dict(r, blind_facts={**(r.get("blind_facts") or {}), key: None},
                blind_why="; ".join(x for x in (r.get("blind_why"), why) if x))


def _tries(rows) -> int:
    return sum(int(r.get("attempts") or 0) for r in rows)


def _swept(rows: list, rounds: bool = False) -> set:
    """The accounts of a sweep, told by the times of the lines alone: ACCOUNTS or more refused within `chain_score.GAP`,
    each once before the address went on to the next, or never let in, with nobody signing in from there in between.
    Behind a shared address the one who mistyped is let in before the next one mistypes, and people whose directory is
    down try again: a sweep has less than half as many of those as accounts it tried once. With `rounds` whoever tried
    again counts too: a sweep in rounds and a directory that was down leave the same rows. None from a page cut at its
    limit: the sign-in in between may be what it lacks."""
    refused, reached = _by_account(rows, "failure"), _by_account(rows, "success")
    if sum(map(len, reached.values())) >= _limit({"statement": checks.check_named(SOURCE_CHECK).get("sql")}):
        return set()
    wins = {n: [_at(r, c) for r in rs for c in ("first_seen", "last_seen")] for n, rs in reached.items()}
    once, again = [], []
    for name, lost in refused.items():
        at, last = min(map(_at, lost)), max(_at(r, "last_seen") for r in lost)
        if name in wins and _tries(lost) > 1 and not rounds:
            again.append((at, last))
        elif name not in wins or _tries(reached[name]) <= 2 or not min(wins[name]) < at < max(wins[name]):
            once.append((at, name))
    out: set = set()
    for at, _first in once:
        end = min([at + chain_score.GAP, *(t for ts in wins.values() for t in ts if t > at)])
        run = {name for t, name in once if at <= t <= end}
        if len(run) >= ACCOUNTS and len(run) > 2 * sum(lo <= end and hi >= at for lo, hi in again):
            out |= run
    return out


def _never_reached(r: dict, results: list, start, swept=frozenset(), maybe=frozenset()) -> dict:
    """The unit with the accounts its address was refused as and is no known place of, or that a sweep went through
    (`swept`), each once whatever domain it is written with, or UNKNOWN when the list of those it did get into is cut,
    their histories would decide it, or they may be of a sweep in rounds (`maybe`)."""
    facts, rows = r.get("facts") or {}, evidence_matrix._rows(r)[1]
    failed, got_in = (facts.get(f"{SOURCE_CHECK}.{k}") or () for k in ("accounts_failed", "accounts_reached"))
    reached, refused = {_name(a) for a in got_in}, {}
    for account in (a for a in failed if _name(a)):
        refused.setdefault(_name(account), str(account))
    page = max(len(got_in), sum(str(x.get("outcome")) == "success" for x in rows))
    if len(refused.keys() - reached) >= ACCOUNTS and page >= _limit({"statement": checks.check_named(SOURCE_CHECK).get("sql")}):
        return _unknown(r, SHUT_KEY, "which of the refused accounts the address got into is UNKNOWN: the accounts it reached "
                                     "are cut at the row limit")
    wins = _by_account(rows, "success")
    said = {n: _history({"account": a, "at": min(map(_at, wins[n]))}, str(r.get("entity")), results, start)
            if n in wins else "the row of its sign-in is not at hand" for n, a in refused.items() if n in reached}
    new = [n for n, why in said.items() if why in ("guessed", NO_EARLIER)]
    speak = len(new) >= checks.BRANCH_ENTRIES and "known" not in said.values()
    tried = {n: a for n, a in refused.items() if speak or n not in said or n in new or n in swept}
    unread = [f"`{refused[n]}`: {why}" for n, why in said.items() if n not in tried and why != "known"]
    unread += [f"`{refused[n]}`: tried again beside the others, by a sweep in rounds or as when a directory is down"
               for n, why in said.items() if n not in tried and why == "known" and n in maybe]
    if len(tried) < ACCOUNTS <= len(tried) + len(unread):
        return _unknown(r, SHUT_KEY, "whether the refused accounts the address then got into are of a sweep is UNKNOWN: "
                                     + "; ".join(unread))
    cited = [x for x in rows if str(x.get("outcome")) == "failure" and _name(x.get("account")) in tried]
    return dict(r, facts={**facts, SHUT_KEY: list(tried.values())},
                bearing_rows={**(r.get("bearing_rows") or {}), SHUT_KEY: cited})


def _by_source(rows: list) -> dict:
    """{address: {outcome: its row}}, an address that names no one machine left out."""
    out: dict = {}
    for x in rows:
        if case_literals.key_of(x.get("src_ip")) and _at(x) and _at(x, "last_seen"):
            out.setdefault(str(x["src_ip"]), {})[str(x.get("outcome"))] = x
    return out


def _followed(said: dict) -> bool:
    """Whether one address's refusals of an account were TRIES or more and its first sign-in came right after them."""
    lost, win = said.get("failure"), said.get("success")
    if not lost or not win or int(lost.get("attempts") or 0) < TRIES:
        return False
    return _at(lost, "last_seen") <= _at(win) <= _at(lost, "last_seen") + chain_score.GAP


def _guess_worked(r: dict, results: list, start) -> dict:
    """The unit with the addresses that guessed their way into its account: TRIES refusals or more, and the first success
    from there no more than `chain_score.GAP` past the last of them. UNKNOWN when the counts leave room for one and the
    rows that would place the success, or the account's earlier sign-ins, are not at hand."""
    facts, rows = r.get("facts") or {}, evidence_matrix._rows(r)[1]
    tried, won = (facts.get(f"{ACCOUNT_CHECK}.{k}") or 0 for k in ("failures", "successes"))
    if tried >= TRIES and won and not rows:
        return _unknown(r, WORKED_KEY, "whether a sign-in followed the refusals is UNKNOWN: their rows are not at hand")
    pairs = {source: (said["success"], said["failure"]) for source, said in _by_source(rows).items() if _followed(said)}
    said = {source: _history({"account": r.get("entity"), "at": _at(win)}, source, results, start)
            for source, (win, _) in pairs.items()}
    cited = {source: pair for source, pair in pairs.items() if said[source] in ("guessed", NO_EARLIER)}
    unread = [f"`{source}`: {why}" for source, why in said.items() if source not in cited and why != "known"]
    if unread and not cited:
        return _unknown(r, WORKED_KEY, "whether the account had signed in before from the address that got in after refusals "
                                       "is UNKNOWN: " + "; ".join(unread))
    if not cited and len(rows) >= _limit({"statement": checks.check_named(ACCOUNT_CHECK).get("sql")}):
        return _unknown(r, WORKED_KEY, "whether a sign-in followed the refusals is UNKNOWN: the addresses that tried the "
                                       "account are cut at the row limit")
    return dict(r, facts={**facts, WORKED_KEY: list(cited)},
                bearing_rows={**(r.get("bearing_rows") or {}), WORKED_KEY: [x for xs in cited.values() for x in xs]})


def _with_facts(r, results: list, start):
    if not isinstance(r, dict) or r.get("status") != "answered":
        return r
    if r.get("check") == SOURCE_CHECK:
        strangers = {_name(a) for a in _never_reached(r, results, start)["facts"].get(SHUT_KEY) or ()}
        rows = evidence_matrix._rows(r)[1]
        return _never_reached(_read(r, strangers, results, start), results, start, _swept(rows), _swept(rows, True))
    return _guess_worked(r, results, start) if r.get("check") == ACCOUNT_CHECK else r


def joined(results: list, window_start) -> list:
    """`results` with the facts above, or their UNKNOWN, on each answered unit of the two checks that carry them."""
    start = entity_scope.parse_ts(window_start)
    units = [r for r in results if isinstance(r, dict)]
    return [_with_facts(r, units, start) for r in results]
