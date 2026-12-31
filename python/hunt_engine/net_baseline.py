"""Where does each privileged account actually log in from? Learn it, then let a human confirm it.

An AD admin authenticating from the user-WiFi range is one of the strongest signals in an estate,
and it needs no threat intelligence to see: the account's own history says where it normally works
from. This derives that baseline from the lake and emits it as a ConfigMap for review — the same
two-source discipline as crown jewels, because a learned baseline is evidence and an operator's
confirmation is fact.

    python -m hunt_engine.net_baseline                # report what the logs show
    python -m hunt_engine.net_baseline --configmap    # emit YAML to confirm and apply

THREE WAYS THIS GOES WRONG, ALL GUARDED.

1. Learning the attack as normal. The window must end before the incident, and a subnet needs
   sustained presence — MIN_LOGINS over MIN_ACTIVE_DAYS — before it counts. One burst of logins on
   one day never becomes a baseline, which is exactly the shape an intrusion has.
2. Declaring a baseline from too little history. An account with barely any logins has no normal,
   and saying so is the honest answer; inventing one would make the next legitimate login anomalous.
   Those accounts are reported separately, not silently given an empty allow-list.
3. Missing half the logins. Every source names a successful login `auth-success-<src>` at the
   gateway (its AUTH OUTCOME CONTRACT). The list of vendor ids this module used to keep had drifted
   from what the gateway emits: it never saw Windows or a real Wazuh login, only the simulator's.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys

from hunt_engine import ch

log = logging.getLogger("aletheia.hunt.netbaseline")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")

WINDOW_DAYS = int(os.getenv("NET_BASELINE_WINDOW_DAYS", "30"))
MIN_LOGINS = int(os.getenv("NET_BASELINE_MIN_LOGINS", "20"))
MIN_ACTIVE_DAYS = int(os.getenv("NET_BASELINE_MIN_ACTIVE_DAYS", "5"))
MIN_SHARE = float(os.getenv("NET_BASELINE_MIN_SHARE", "0.05"))

AUTH_SUCCESS_SQL = "rule_id LIKE 'auth-success%'"

_SUBNET24 = ("concat(splitByChar('.', src_ip)[1], '.', splitByChar('.', src_ip)[2], "
             "'.', splitByChar('.', src_ip)[3], '.0/24')")


def _rows(client, sql: str, params: dict):
    try:
        return client.query(sql, parameters=params).result_rows
    except Exception as e:                                        # noqa: BLE001
        log.error("[netbaseline] query failed: %r", e)
        return []


def learn(tenant: str = "", window_days: int = 0) -> dict:
    """{'accounts': [...], 'assets': [...], 'thin': [...]} from observed successful logins."""
    client = ch.client()
    win = window_days or WINDOW_DAYS
    where_tenant = "AND tenant_id = {t:String}" if tenant else ""
    params = {"t": tenant, "w": win}

    per_user = _rows(client, f"""
        SELECT tenant_id, ifNull(nullIf(user_key, ''), user_name) AS principal, {_SUBNET24} AS subnet,
               count() AS logins, uniqExact(toDate(time)) AS active_days,
               toString(min(time)) AS first_seen, toString(max(time)) AS last_seen
        FROM soc.events_all
        WHERE time > now() - INTERVAL {{w:UInt32}} DAY
          AND {AUTH_SUCCESS_SQL}
          AND principal != '' AND isIPv4String(src_ip)
          {where_tenant}
        GROUP BY tenant_id, principal, subnet
        ORDER BY tenant_id, principal, logins DESC
    """, params)

    per_host = _rows(client, f"""
        SELECT tenant_id, hostname, {_SUBNET24} AS subnet,
               count() AS logins, uniqExact(toDate(time)) AS active_days,
               toString(min(time)) AS first_seen, toString(max(time)) AS last_seen
        FROM soc.events_all
        WHERE time > now() - INTERVAL {{w:UInt32}} DAY
          AND {AUTH_SUCCESS_SQL}
          AND hostname != '' AND isIPv4String(src_ip)
          {where_tenant}
        GROUP BY tenant_id, hostname, subnet
        ORDER BY tenant_id, hostname, logins DESC
    """, params)

    def _fold(rows, key_name: str) -> tuple[list, list]:
        by_key: dict = {}
        for tid, key, subnet, logins, days, first, last in rows:
            by_key.setdefault((tid, key), []).append(
                {"subnet": subnet, "logins": int(logins), "active_days": int(days),
                 "first_seen": first, "last_seen": last})
        kept, thin = [], []
        for (tid, key), subs in sorted(by_key.items()):
            total = sum(s["logins"] for s in subs)
            good = [s for s in subs
                    if s["logins"] >= MIN_LOGINS and s["active_days"] >= MIN_ACTIVE_DAYS
                    and s["logins"] / total >= MIN_SHARE]
            entry = {"tenant_id": tid, key_name: key, "total_logins": total,
                     "subnets": good,
                     "rejected": [s for s in subs if s not in good]}
            (kept if good else thin).append(entry)
        return kept, thin

    accounts, thin_a = _fold(per_user, "principal")
    assets, thin_h = _fold(per_host, "hostname")
    return {"window_days": win, "accounts": accounts, "assets": assets,
            "thin": thin_a + thin_h,
            "thresholds": {"min_logins": MIN_LOGINS, "min_active_days": MIN_ACTIVE_DAYS,
                           "min_share": MIN_SHARE}}


def _yaml(result: dict) -> str:
    th = result["thresholds"]
    out = [
        "# Network baselines — where each account and asset normally authenticates from.",
        "#",
        "# GENERATED by `make net-baseline` from observed successful logins over the last "
        f"{result['window_days']} days.",
        f"# A subnet qualified only with >= {th['min_logins']} logins across >= {th['min_active_days']} "
        f"distinct days and >= {th['min_share']:.0%} of that principal's logins.",
        "#",
        "# THIS IS A PROPOSAL, NOT A DECISION. Review every line before applying: the window may",
        "# contain an intrusion, in which case the attacker's subnet is sitting in this file",
        "# looking exactly like a normal one. Confirmed entries become authoritative — a login",
        "# from outside them is reported as a zone anomaly in the case Summary and to Kira.",
        "#",
        "# Format:  <principal> : <subnet>[,<subnet>...]   # evidence",
        "apiVersion: v1",
        "kind: ConfigMap",
        "metadata:",
        "  name: aletheia-network-baselines",
        "  namespace: aletheia",
        "data:",
        "  accounts.txt: |",
    ]
    for a in result["accounts"]:
        nets = ",".join(s["subnet"] for s in a["subnets"])
        ev = " ".join(f"{s['subnet']}={s['logins']}/{s['active_days']}d" for s in a["subnets"])
        out.append(f"    {a['principal']} : {nets}   # {ev}")
    out.append("  assets.txt: |")
    for a in result["assets"]:
        nets = ",".join(s["subnet"] for s in a["subnets"])
        ev = " ".join(f"{s['subnet']}={s['logins']}/{s['active_days']}d" for s in a["subnets"])
        out.append(f"    {a['hostname']} : {nets}   # {ev}")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tenant", default="", help="limit to one tenant")
    ap.add_argument("--days", type=int, default=0, help=f"window (default {WINDOW_DAYS})")
    ap.add_argument("--configmap", action="store_true", help="emit ConfigMap YAML on stdout")
    args = ap.parse_args()

    r = learn(args.tenant, args.days)
    if args.configmap:
        sys.stdout.write(_yaml(r))
        return 0

    print(f"window: {r['window_days']}d   thresholds: {r['thresholds']}")
    print(f"\naccounts with an established baseline: {len(r['accounts'])}")
    for a in r["accounts"][:40]:
        nets = " ".join(f"{s['subnet']}({s['logins']}/{s['active_days']}d)" for s in a["subnets"])
        print(f"  {a['tenant_id']}/{a['principal']:24} {nets}")
    print(f"\nassets with an established baseline: {len(r['assets'])}")
    for a in r["assets"][:40]:
        nets = " ".join(f"{s['subnet']}({s['logins']}/{s['active_days']}d)" for s in a["subnets"])
        print(f"  {a['tenant_id']}/{a['hostname']:24} {nets}")
    if r["thin"]:
        print(f"\ntoo little history to establish a baseline: {len(r['thin'])}")
        print("  (these get NO allow-list — an empty one would make every future login anomalous)")
        for t in r["thin"][:15]:
            who = t.get("principal") or t.get("hostname")
            print(f"  {t['tenant_id']}/{who:24} {t['total_logins']} login(s) total")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
