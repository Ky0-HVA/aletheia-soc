#!/usr/bin/env python3
"""Negative fixtures — a hunt that fires on a single event must not fire on benign activity.

Positive fixtures already exist: every hunt has a scenario proving it FIRES. The missing half is the
negative — proof it does NOT fire on normal activity, which is what catches an over-broad pattern
before it floods the SOC (the matches-everything failure, the mirror of matches-nothing this repo
keeps finding: the literal `NA` regex, a `delete` that also caught `wbadmin get status`).

This models the discriminating patterns of every `HAVING … >= 1` hunt (one match = a case) and runs
them against a benign corpus that deliberately includes the NEAR-MISSES an over-broad pattern would
trip: `vssadmin list shadows` (not delete), a single legitimate RMM tool, an OAuth consent to
`openid profile` (not mail.read), `wbadmin get status`. A hunt that matches any of these fails.

Offline only — it checks the FIELD patterns (process_name / cmd_line / rule_description / eventType /
Operation / raw tokens), which is where breadth bugs live. Baseline / anti-join / multi-event hunts
(HAVING >= 2, or a JOIN) cannot fire on one benign event by construction and are reported as skipped.

The predicate model lives in `hunt_predicate.py`, shared with `measure-hunt-fp` and
`measure-hunt-evasion` so all three agree on what a hunt matches.
"""
from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hunt_predicate as HP        # noqa: E402

REPO = Path(__file__).resolve().parents[1]

def _production_shape(events):
    """`raw` is a String column holding JSON — fixtures written as dicts test a shape the
    gateway never writes, and the hunts that read raw fields then match nothing here."""
    return [dict(e, raw=json.dumps(e["raw"])) if isinstance(e.get("raw"), dict) else e
            for e in events]


BENIGN = [
    {"process_name": "powershell.exe", "cmd_line": "powershell.exe -NoProfile -File C:\\ops\\inventory.ps1"},
    {"process_name": "cmd.exe", "cmd_line": "cmd.exe /c dir C:\\logs"},
    {"process_name": "svchost.exe", "cmd_line": "svchost.exe -k netsvcs -p"},
    {"process_name": "chrome.exe", "cmd_line": "chrome.exe --type=renderer"},
    {"process_name": "explorer.exe", "cmd_line": "explorer.exe"},
    {"process_name": "vssadmin.exe", "cmd_line": "vssadmin.exe list shadows"},
    {"process_name": "wbadmin.exe", "cmd_line": "wbadmin.exe get status"},
    {"process_name": "bcdedit.exe", "cmd_line": "bcdedit.exe /enum"},
    {"process_name": "veeam.exe", "cmd_line": "veeam.exe backup --job nightly"},
    {"process_name": "teamviewer.exe", "cmd_line": "teamviewer.exe"},
    {"rule_id": "auth-success-linux", "rule_description": "Accepted publickey for alice"},
    {"rule_id": "auth-success-idp", "rule_description": "User signed in"},
    {"rule_description": "systemctl status wazuh-agent"},
    {"rule_description": "winword.exe opened report.docx"},
    {"raw": {"eventType": "user.session.start"}},
    {"raw": {"eventType": "app.oauth2.token.grant",
             "debugContext": {"debugData": {"scopes": "openid profile email"}}}},
    {"raw": {"eventType": "user.mfa.factor.verify"}},
    {"raw": {"Operation": "Set-Mailbox", "Parameters": [{"Name": "RetentionPolicy", "Value": "Default"}]}},
    {"raw": {"Operation": "MailItemsAccessed"}},
    {"raw": {"eventTypeId": "UserLoginSessionEvent"}},
    {"raw": {"eventTypeId": "VmPoweredOnEvent"}},
]

def main() -> int:
    fp, skipped, unmodelled = [], [], []
    for f in sorted(glob.glob(str(REPO / "hunts" / "*.yaml"))):
        y = yaml.safe_load(open(f)) or {}
        sql = y.get("sql")
        name = y.get("name")
        if not sql or not name:
            continue
        if HP.is_multi_event(sql):
            skipped.append(name)
            continue
        compiled = HP.compile_hunt(sql)
        if isinstance(compiled, HP.Compiled) and compiled.full_scan:
            unmodelled.append(name)
            continue
        for ev in _production_shape(BENIGN):
            v = compiled.match(ev)
            if v.fires:
                fp.append((name, ev, v.reasons))

    if fp:
        print("✗ FALSE-POSITIVE risk — a single-event hunt matches benign activity:")
        for name, ev, reasons in fp:
            who = ev.get("cmd_line") or ev.get("rule_description") or str(ev.get("raw"))
            print(f"  {name}: benign {who[:60]!r}\n      → {reasons[0]}")
        return 1
    print(f"✓ negative fixtures pass — no single-event hunt matches the {len(BENIGN)}-event benign corpus")
    print(f"  ({len(skipped)} multi-event / anti-join hunt(s) skipped: cannot fire on one benign event)")
    if unmodelled:
        print(f"  ({len(unmodelled)} hunt(s) not modelled — signals are SELECT-list aliases: "
              f"{', '.join(unmodelled)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
