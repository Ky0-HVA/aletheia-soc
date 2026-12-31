"""The copy-paste lake queries printed on a case for the analyst who pivots by hand
(`iris_enrich._manual_investigation_md`). Text only: nothing here runs a query.

Each value is written as a lake string literal by `entity_table.sql_literal`, so a backslash or a quote
in a host, account or rule name cannot end the literal early."""
from __future__ import annotations

from agents.entity_table import sql_literal

SPREAD_DAYS = 7
_COLUMNS = "time, rule_id, hostname, user_name, process_name, cmd_line, src_ip, dst_ip"


def entity_sql(tenant: str, column: str, value, bound: str, tail: str) -> str:
    """Everything one entity did: `bound` is the alert-window clause (or ""), `tail` the ORDER/LIMIT."""
    return (f"SELECT {_COLUMNS}\nFROM soc.events_all\nWHERE tenant_id = '{tenant}' AND "
            f"{column} = {sql_literal(value)}{bound}\n{tail}")


def rule_spread_md(tenant: str, rule, bound: str) -> str:
    """The campaign / spread check for `rule`. With no alert window (`bound` empty) it is bounded to the
    last `SPREAD_DAYS` days and the heading says so; an unbounded count reads every partition."""
    when = bound or f"\n  AND time >= now() - INTERVAL {SPREAD_DAYS} DAY"
    note = "" if bound else f" _(the last {SPREAD_DAYS} days: the alert carries no time)_"
    return (f"**Is `{rule}` firing on other entities (campaign / spread check)?**{note}\n- ClickHouse:\n```sql\n"
            f"SELECT hostname, user_name, count() AS n\nFROM soc.events_all\nWHERE tenant_id = '{tenant}' AND "
            f"rule_id = {sql_literal(rule)}{when}\nGROUP BY hostname, user_name\nORDER BY n DESC\nLIMIT 500\n```")
