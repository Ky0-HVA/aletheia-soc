"""What VERA says of a refutation test that tested nothing: one that failed, matched 0 rows, whose rows
are only the events that raised the alert, or none of whose rows is this case's.

A zero, or an alert read back, is no judgement of the hypothesis, so no word the model gives for it
stands: the test counts as not run. Pure text, no I/O; `vera_agent` passes in the values."""
from __future__ import annotations


def retry_zero(hid: str) -> str:
    """The second-to-last step's ask when the test of `hid` matched 0 rows."""
    return (f" Your test of {hid} matched 0 rows, which tests nothing: make THIS step a test "
            f"whose rows could show it false")


def last_step(hid: str, ran: str, failed: str, ends: str) -> str:
    """The last step's ask after a test that FAILED (`failed` is its inlined error) or matched 0 rows."""
    if failed:
        return (f". Your test of {hid} was {ran}it FAILED: "
                f"{failed}. A query that failed tested nothing, {ends}")
    return f". Your test of {hid} was {ran}0 rows. A query that matched nothing tested nothing, {ends}"


def whole_window_zero_ask(hid: str, survived: str, refuted: str) -> str:
    """The `done` ask after a test that matched 0 rows over the whole incident window: still no test."""
    return (f"NOT DECIDED — your test of {hid} matched 0 rows over the whole incident window, and a query that "
            f"matched nothing tested nothing. Run one ch_sql whose rows could show {hid} false — "
            f"records of a log source this tenant collects, for the same entities, that reach beyond the events "
            f"that raised the alert — with \"refutes\":\"{hid}\" in that step's JSON, then emit `done` with "
            f"\"refutation_outcome\":\"{survived}\" or \"{refuted}\". Without rows this test decides nothing "
            f"and the case stands as REVIEW.")


def others_ask(hid: str, n: int, survived: str, refuted: str) -> str:
    """The `done` ask after a test none of whose `n` rows is this case's (`case_rows.none_of_the_case`)."""
    return (f"NOT DECIDED — none of the {n} row(s) of your test of {hid} names a host, workload, account or address of "
            f"this case, and what other entities did is context, not a test of this case. Run one ch_sql over this "
            f"case's entities whose rows could show {hid} false, with \"refutes\":\"{hid}\" in that step's JSON, then "
            f"emit `done` with \"refutation_outcome\":\"{survived}\" or \"{refuted}\". Without it this test decides "
            f"nothing and the case stands as REVIEW.")


def none_of_the_case(n: int, claimed: str | None) -> str:
    """Why a test whose `n` rows are all of other entities, or name none, stands as not run."""
    return (f"none of the test's {n} row(s) names a host, workload, account or address of this case: they are context "
            f"on the tenant, not a test of this case"
            + (f"; the report's own `{claimed}` judges no evidence" if claimed else ""))


def why_not_judged(n: int, claimed: str | None, survived: str, refuted: str) -> str:
    """Why a test that ran stands as not run: the report never judged it, or it matched 0 rows, or none
    of its `n` rows is past the events that raised the alert. `claimed` is the report's word, if any."""
    if not claimed:
        return (f"the test ran ({n} row(s)) but the report never judged it — it "
                f"states neither {survived} nor {refuted}")
    return ((f"the test matched 0 rows — a query that matched nothing tested nothing"
             if n == 0 else
             f"none of the test's {n} row(s) is past the events that raised the alert "
             f"— it read the alert back instead of testing it")
            + f"; the report's own `{claimed}` judges no evidence")
