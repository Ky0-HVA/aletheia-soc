"""The one module that calls `/manage/users/*`,
`/manage/groups/*`, `/manage/customers/add`, `cases-access` and `renew-api-key`. It runs only inside iris-mcp, under
the admin key, which is used for nothing but this bootstrap, and keeps its state in this process.

Accounts. A role account is adopted by LOGIN, never by display name (PATTERN-002), when IRIS flags it a
service account or its id is the one recorded for it (`IRIS_ROLE_ADOPT_IDS`: the agent accounts made
before the flag was sent). Any other account holding a role's login is refused — it may be a person. A
missing role account is created as a service account with a random password that is sent once and kept
nowhere.

Keys (G7). Each role — `platform` (the account `aletheia`), kira, tora, vera — acts under its own
account's API key, held in this process's memory only: the key `/manage/users/add` answered for an
account made here, else one `renew-api-key` mints at startup, since no other copy is kept (U2). A key is
ready once a case-free route answers to it (U9). A 401 mints the role a new key once per key generation:
iris-mcp is one pod (`Recreate`), so nothing else holds it, and a restored IRIS database or a key the
admin renewed in the UI is recovered. An account the admin disabled is `disabled_by_admin`: no key is
minted for it, ever, by this process. No key reaches a log.

Groups. An account is put into its group only when the account or the group was created by this
process; after that the membership is the admin's. A role account taken out of its group, or
deactivated, is `disabled_by_admin` — the human off switch — and stays so. One with
server_administrator or a second group is refused. Drift is logged, never reverted.

Case access. IRIS gives a new case to every member of an auto-follow group itself
(`ac_apply_autofollow_groups_access`, v2.4.27), whoever opens it, so kira, `aletheia` and the analysts
follow every case through their own group. The cases already open are granted to them once, per user: a
group's case grant is never recomputed into effective access. tora and vera get a case only when a task
on it is theirs, granted before the assignee is written: IRIS drops an assignee who cannot see the case
(U6).
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time

import httpx

from _common import secret_env
from agents import iris_enrich as _ie

log = logging.getLogger("aletheia.iris_identity")

_PERMISSION = {"standard_user": 0x1, "server_administrator": 0x2, "alerts_read": 0x4,
               "alerts_write": 0x8, "search_across_cases": 0x20, "customers_read": 0x40}
FULL_ACCESS = 0x4

GROUPS = {
    "Aletheia Platform": {"permissions": ("standard_user", "alerts_read", "alerts_write",
                                          "customers_read"), "follow": FULL_ACCESS,
                          "about": "The platform account: opens cases, folds them, files IRIS Alerts."},
    "Aletheia Orchestrator": {"permissions": ("standard_user",), "follow": FULL_ACCESS,
                              "about": "Kira: follows every case, so an analyst can give it work on any."},
    "Aletheia Agents": {"permissions": ("standard_user",), "follow": 0,
                        "about": "TORA and VERA: a case only when a task on it is theirs."},
    "SOC Analysts": {"permissions": ("standard_user", "alerts_read", "alerts_write",
                                     "search_across_cases", "customers_read"), "follow": FULL_ACCESS,
                     "about": "The named analysts the owner declares in secrets.yaml."},
}
ROLES = {"aletheia": ("Aletheia Platform", "Aletheia Platform"),
         "kira": ("Kira Orchestrator", "Aletheia Orchestrator"),
         "tora": ("TORA Triage", "Aletheia Agents"),
         "vera": ("VERA Investigator", "Aletheia Agents")}
ANALYSTS_GROUP = "SOC Analysts"
ANALYSTS_ENV = "IRIS_ANALYST_ACCOUNTS"
SETTLED = ("ready", "refused", "disabled_by_admin")
RECHECK_S = float(os.getenv("IRIS_IDENTITY_RECHECK_S", "600"))
CUSTOMERS_WATCH_S = 10.0

_LOCK = threading.Lock()
_STATE: dict = {}
_GRANTED: set = set()
_BACKFILLED: set = set()
_MADE_GROUPS: set = set()
_MADE_USERS: set = set()
_SAID: set = set()
_LOGINS: dict = {"at": 0.0, "by_uid": {}}
LOGINS_REREAD_S = 60.0

ACCOUNT = {"platform": "aletheia", "kira": "kira", "tora": "tora", "vera": "vera"}
ADMIN_KEY_ENV = "IRIS_ADMIN_API_KEY"
RENEW_ROUTE = os.getenv("IRIS_RENEW_KEY_ROUTE", "/manage/users/renew-api-key/{uid}")
SELF_CHECK_ROUTE = os.getenv("IRIS_SELF_CHECK_ROUTE", "/api/ping")
REMINT_MIN_S = float(os.getenv("IRIS_REMINT_MIN_S", "30"))
_KEYS: dict = {}
_KEY_LOCKS = {r: threading.RLock() for r in ACCOUNT}
_FRESH: dict = {}
_UNAVAILABLE: dict = {}


def _rows(path: str, key: str):
    with _ie.acting_as(_ie.ADMIN):
        return _ie._iris_rows(_ie._get(path), "data", key)


def _write(path: str, body: dict) -> tuple:
    """`(data, why)` of a POST under the admin key: `data` the answer's `data` (a dict) or None, `why` the
    status and the fields IRIS refused. Neither the body nor the answer is logged: one carries a password,
    the other an API key."""
    try:
        with _ie.acting_as(_ie.ADMIN):
            r = _ie._request("POST", path, body=body)
    except httpx.HTTPError as e:
        return None, type(e).__name__
    if r is None:
        return None, f"no admin key ({ADMIN_KEY_ENV} unset)"
    try:
        env = r.json()
    except ValueError:
        env = None
    env = env if isinstance(env, dict) else {}
    data = env.get("data")
    if r.status_code >= 400 or str(env.get("status", "success")).lower() not in ("success", ""):
        fields = (",".join(sorted(str(k).removeprefix("user_") for k in data))
                  if isinstance(data, dict) else "")
        return None, (f"HTTP {r.status_code} {env.get('message') or ''}".strip()
                      + (f" fields={fields}" if fields else ""))
    return (data if isinstance(data, dict) else {}), ""


def _once(key: str, level: int, msg: str, *args) -> None:
    if key not in _SAID:
        _SAID.add(key)
        log.log(level, msg, *args)


def _mask(names) -> int:
    m = 0
    for n in names:
        m |= _PERMISSION[n]
    return m


def _differs(row: dict, spec: dict) -> list:
    want = {"group_permissions": _mask(spec["permissions"]), "group_auto_follow": bool(spec["follow"]),
            "group_auto_follow_access_level": spec["follow"]}
    return sorted(k for k, v in want.items() if row.get(k) != v)


def _group(name: str, by_name: dict):
    """The group's id, creating it on first install. A stored field that differs from the declaration
    is logged and left as it is."""
    spec, row = GROUPS[name], by_name.get(name.lower())
    if row is None:
        row, why = _write("/manage/groups/add", {
            "group_name": name, "group_description": spec["about"],
            "group_permissions": [_PERMISSION[p] for p in spec["permissions"]],
            "group_auto_follow": bool(spec["follow"]), "group_auto_follow_access_level": spec["follow"]})
        if row is None:
            log.warning("IRIS_IDENTITY group=%r state=pending reason=create: %s", name, why)
            return None
        _MADE_GROUPS.add(name)
        log.info("IRIS_IDENTITY group=%r created id=%s", name, row.get("group_id"))
    diff = _differs(row, spec)
    if diff:
        _once(f"group {name} {diff}", logging.WARNING, "IRIS_IDENTITY group=%r drift=%s — %s, left as "
              "it is", name, ",".join(diff), "stored not as sent" if name in _MADE_GROUPS
              else "changed in IRIS")
    gid = row.get("group_id")
    return gid if isinstance(gid, int) else None


def _st(state: str, uid=None, reason: str = "") -> dict:
    return {"state": state, "uid": uid, "reason": reason}


def _account(*, login: str, name: str, email: str, group: str, password: str, service: bool,
             adopt_id, by_login: dict, member_of: dict, gid) -> dict:
    row, made = by_login.get(login.lower()), False
    if row is None:
        body = {"user_login": login, "user_name": name, "user_email": email, "user_password": password}
        if service:
            body["user_is_service_account"] = True
        data, why = _write("/manage/users/add", body)
        if data is None:
            return _st("pending", reason=f"create: {why}")
        fresh = data.pop("user_api_key", None)
        uid = data.get("user_id") or data.get("id")
        if not isinstance(uid, int):
            return _st("pending", reason="create answered no user id")
        if service and isinstance(fresh, str) and fresh:
            with _LOCK:
                _FRESH[login.lower()] = fresh
        made, groups = True, []
        _MADE_USERS.add(uid)
        log.info("IRIS_IDENTITY login=%s created uid=%s service_account=%s", login, uid, service)
    else:
        uid = row.get("user_id") or row.get("id")
        flagged = row.get("user_is_service_account") is True
        if not isinstance(uid, int):
            return _st("pending", reason="the user list row has no id")
        if service and not flagged and uid != adopt_id:
            return _st("refused", uid, "login held by an account that is neither a service account nor "
                                       + (f"the recorded id {adopt_id}" if adopt_id else "recorded"))
        if not service and flagged:
            return _st("refused", uid, "a service account holds this analyst's login")
        if row.get("user_active") is False:
            return _st("disabled_by_admin", uid, "deactivated")
        made, groups = uid in _MADE_USERS, member_of.get(uid, [])
    names = {g.get("group_name") for g in groups}
    if service:
        if any(isinstance(g.get("group_permissions"), int)
               and g["group_permissions"] & _PERMISSION["server_administrator"] for g in groups):
            return _st("refused", uid, "server_administrator")
        other = sorted(str(n) for n in names if n != group)
        if other:
            return _st("refused", uid, f"also in group(s) {other}")
    if group not in names:
        if not (made or group in _MADE_GROUPS):
            return _st("disabled_by_admin", uid, f"not in its group {group!r}")
        if gid is None:
            return _st("pending", uid, f"group {group!r} not ready")
        ids = [g["group_id"] for g in groups if isinstance(g.get("group_id"), int)] + [gid]
        data, why = _write(f"/manage/users/{uid}/groups/update", {"groups_membership": ids})
        if data is None:
            return _st("pending", uid, f"group {group!r}: {why}")
    return _st("ready", uid)


def _set(key: str, st: dict) -> None:
    with _LOCK:
        old = _STATE.get(key)
        _STATE[key] = st
    if old != st:
        log.log(logging.INFO if st["state"] == "ready" else logging.WARNING,
                "IRIS_IDENTITY %s state=%s uid=%s%s%s", key, st["state"], st["uid"],
                f" reason={st['reason']}" if st["reason"] else "",
                f" was={old['state']}" if old and old["state"] != st["state"] else "")


def _adopt_ids() -> dict:
    out = {}
    for part in os.getenv("IRIS_ROLE_ADOPT_IDS", "").split(","):
        role, _, uid = part.strip().partition("=")
        if role in ROLES and uid.strip().isdigit():
            out[role] = int(uid)
        elif part.strip():
            _once(f"adopt {part}", logging.WARNING, "IRIS_IDENTITY IRIS_ROLE_ADOPT_IDS entry %r is not "
                  "<role>=<id> with a known role — ignored", part.strip())
    return out


def declared_analysts() -> tuple:
    """A problem names the login and the field,
    never a value."""
    raw = secret_env.declared(ANALYSTS_ENV)
    if not raw:
        return {}, []
    try:
        decl = json.loads(raw)
    except ValueError:
        return {}, ["the declaration is not JSON"]
    if not isinstance(decl, dict):
        return {}, ["the declaration is not a JSON object of login → account"]
    out, problems = {}, []
    for login, a in decl.items():
        a = a if isinstance(a, dict) else {}
        missing = [k for k in ("name", "email", "password")
                   if not (isinstance(a.get(k), str) and a[k].strip())]
        if not (isinstance(login, str) and 2 <= len(login) <= 64) or login.lower() in ROLES:
            problems.append(f"login {login!r} is not 2–64 characters or is a role's")
        elif missing:
            problems.append(f"{login}: no {', '.join(missing)}")
        else:
            out[login] = a
    return out, problems


def _backfill() -> bool:
    """Grant every ready account that follows every case the cases open before it did. Once per
    process; True when nothing is left to grant."""
    with _LOCK:
        todo = [(k, s["uid"]) for k, s in _STATE.items() if s["state"] == "ready"
                and s["uid"] not in _BACKFILLED
                and (k.startswith("analyst=") or GROUPS[ROLES[k[5:]][1]]["follow"])]
    if not todo:
        return True
    with _ie.acting_as(_ie.ADMIN):
        got = _ie.open_cases_or_error()
    if got.get("error"):
        return False
    ids = sorted({c["case_id"] for c in got["rows"] if isinstance(c.get("case_id"), int)})
    done = True
    for key, uid in todo:
        if ids:
            data, why = _write(f"/manage/users/{uid}/cases-access/update",
                               {"access_level": FULL_ACCESS, "cases_list": ids})
            if data is None:
                log.warning("IRIS_IDENTITY %s backfill failed: %s", key, why)
                done = False
                continue
        with _LOCK:
            _BACKFILLED.add(uid)
        log.info("IRIS_IDENTITY %s backfill cases=%d", key, len(ids))
    return done


def _customers() -> bool:
    """Every customer `aletheia-tenant-iris-customers` names exists in IRIS (A6-07, owner M4): one missing is created
    under the admin key, as an analyst would in the UI, and adopted by NAME after that. True when all exist."""
    declared = sorted(set(_ie._tenant_customers().values()))
    if not declared:
        _once("no tenant customers", logging.WARNING, "IRIS_IDENTITY tenant customers declared=0 — every tenant "
              "is held as unmapped; the tenant map is not rendered or not mounted yet (make tenant-projections)")
        return True
    rows = _rows("/manage/customers/list", "customers")
    if rows is None:
        log.warning("IRIS_IDENTITY state=pending reason=the customer list is unreadable")
        return False
    have = {str(r.get("customer_name") or ""): r.get("customer_id") for r in rows}
    made = 0
    for name in (n for n in declared if n not in have):
        data, why = _write("/manage/customers/add", {
            "customer_name": name, "customer_sla": "",
            "customer_description": "Aletheia tenant — created by iris-mcp from aletheia-tenant-iris-customers"})
        if data is None:
            _once(f"customer {name} {why}", logging.ERROR, "IRIS_IDENTITY customer=%s NOT created: %s", name, why)
            return False
        made += 1
        have[name] = data.get("customer_id")
        log.info("IRIS_IDENTITY customer=%s created id=%s", name, data.get("customer_id"))
    if made:
        _ie._CUSTOMERS["at"] = 0.0
    return _platform_sees({int(have[n]) for n in declared if str(have.get(n) or "").isdigit()})


def _platform_sees(ids: set) -> bool:
    """IRIS lists a customer only to the accounts linked to it, unless the account is a server administrator
    (v2.4.29 `get_client_list`), and the platform account resolves every tenant through that list
    (`customer_for_tenant`). So it is linked to each declared customer. The update REPLACES the account's set
    (`update_user_customers`), so what it already had is sent with them. Only the platform: a link gives full access
    to every case of that customer, and the agents are granted case by case."""
    uid = uid_of("platform")
    if uid is None:
        return False
    linked = _rows(f"/manage/users/{uid}", "user_customers")
    if linked is None:
        log.warning("IRIS_IDENTITY state=pending reason=the platform account's customers are unreadable")
        return False
    held = {int(c["customer_id"]) for c in linked if isinstance(c, dict) and str(c.get("customer_id", "")).isdigit()}
    if ids <= held:
        return True
    data, why = _write(f"/manage/users/{uid}/customers/update", {"customers_membership": sorted(held | ids)})
    if data is None:
        _once(f"platform customers {why}", logging.ERROR, "IRIS_IDENTITY platform NOT linked to customers %s: %s",
              sorted(ids - held), why)
        return False
    log.info("IRIS_IDENTITY platform linked to customers %s", sorted(ids - held))
    _ie._CUSTOMERS["at"] = 0.0
    return True


def provision_once() -> bool:
    """One round. True when every account has settled and every follower's open cases are granted."""
    users, groups = _rows("/manage/users/list", "users"), _rows("/manage/groups/list", "groups")
    if users is None or groups is None:
        log.warning("IRIS_IDENTITY state=pending reason=the user or group list is unreadable")
        return False
    by_login = {str(u["user_login"]).lower(): u for u in users if u.get("user_login")}
    _remember_logins(users)
    member_of: dict = {}
    for g in groups:
        for m in g.get("group_members") if isinstance(g.get("group_members"), list) else []:
            if isinstance(m, dict) and isinstance(m.get("id"), int):
                member_of.setdefault(m["id"], []).append(g)
    by_group = {str(g.get("group_name") or "").lower(): g for g in groups}
    analysts, problems = declared_analysts()
    for p in problems:
        _once(f"decl {p}", logging.WARNING, "IRIS_IDENTITY analyst declaration refused: %s", p)
    if not analysts and not problems:
        _once("no analysts", logging.INFO, "IRIS_IDENTITY analysts declared=0 — none created; the owner "
              "declares them in secrets.yaml (iris-analyst-accounts.accounts)")
    gids = {g: _group(g, by_group) for g in sorted({g for _n, g in ROLES.values()}
                                                   | ({ANALYSTS_GROUP} if analysts else set()))}
    adopt = _adopt_ids()
    for role, (name, group) in ROLES.items():
        _set(f"role={role}", _account(
            login=role, name=name, email=f"{role}@aletheia.local", group=group,
            password=secrets.token_urlsafe(18) + "aA1!", service=True, adopt_id=adopt.get(role),
            by_login=by_login, member_of=member_of, gid=gids[group]))
    for login, a in analysts.items():
        _set(f"analyst={login}", _account(
            login=login, name=a["name"], email=a["email"], group=ANALYSTS_GROUP, password=a["password"],
            service=False, adopt_id=None, by_login=by_login, member_of=member_of,
            gid=gids[ANALYSTS_GROUP]))
    customers = _customers()
    with _LOCK:
        settled = all(s["state"] in SETTLED for s in _STATE.values())
    keyed = _keys_round()
    return _backfill() and settled and keyed and customers


def _remember_logins(users) -> None:
    with _LOCK:
        _LOGINS["by_uid"] = {u.get("user_id") or u.get("id"): str(u["user_login"]) for u in users
                             if isinstance(u, dict) and u.get("user_login") and isinstance(u.get("user_id") or u.get("id"), int)}
        _LOGINS["at"] = time.monotonic()


def agent_uids() -> dict:
    """`{role: uid}` of the agent accounts that are ready — kira, tora and vera; the platform's account is no
    agent. What the bridge reads to tell a request (design G9): a task assigned to Kira, a case whose owner is
    an agent."""
    with _LOCK:
        return {r: s["uid"] for r in ("kira", "tora", "vera")
                for s in [_STATE.get(f"role={r}") or {}] if s.get("state") == "ready" and isinstance(s.get("uid"), int)}


def login_of(uid) -> str:
    """The login of IRIS user `uid`, "" when no user list read names it. The list is read again at most every
    LOGINS_REREAD_S when a uid is not in it."""
    if not isinstance(uid, int) or isinstance(uid, bool):
        return ""
    with _LOCK:
        known, fresh = _LOGINS["by_uid"].get(uid), time.monotonic() - _LOGINS["at"] < LOGINS_REREAD_S
    if known or fresh:
        return known or ""
    users = _rows("/manage/users/list", "users")
    if users is None:
        return ""
    _remember_logins(users)
    with _LOCK:
        return _LOGINS["by_uid"].get(uid) or ""


def assignee(case_id: int, role: str | None = None, uid: int | None = None) -> int | None:
    """The user a task on `case_id` goes to: `role`'s account, or `uid` as given — a fold copying an
    existing assignment. A ready agent account is granted the case first. None when the role's account
    is not ready or the grant failed: the task is then created without an owner."""
    with _LOCK:
        if uid is None:
            s = _STATE.get(f"role={role}") or {}
            uid = s.get("uid") if s.get("state") == "ready" else None
            if uid is None:
                return None
        else:
            role = next((k[5:] for k, s in _STATE.items() if k.startswith("role=")
                         and s.get("state") == "ready" and s.get("uid") == uid), None)
        if role is None or (uid, int(case_id)) in _GRANTED:
            return uid
    data, why = _write(f"/manage/users/{uid}/cases-access/update",
                       {"access_level": FULL_ACCESS, "cases_list": [int(case_id)]})
    if data is None:
        log.warning("IRIS_IDENTITY role=%s grant failed case=%s: %s — the task is left without an "
                    "owner", role, case_id, why)
        return None
    with _LOCK:
        _GRANTED.add((uid, int(case_id)))
    return uid


def key(role) -> str | None:
    """The bearer key of the account `role` acts as — `iris_enrich.ADMIN`'s is the bootstrap's — or None when
    none is held ready. Only `iris_enrich._headers` asks."""
    if role == _ie.ADMIN:
        return os.getenv(ADMIN_KEY_ENV) or None
    with _LOCK:
        k = _KEYS.get(role) or {}
        return k.get("key") if k.get("state") in ("ready", "checking") else None


def generation(role) -> int:
    """How many keys this process has installed for `role`; what a 401 is reported against."""
    with _LOCK:
        return int((_KEYS.get(role) or {}).get("gen") or 0)


def uid_of(role) -> int | None:
    """The IRIS uid of the account `role` acts as, once that account is ready."""
    with _LOCK:
        s = _STATE.get(f"role={ACCOUNT.get(role, '')}") or {}
        return s.get("uid") if s.get("state") == "ready" and isinstance(s.get("uid"), int) else None


def unavailable(role) -> None:
    """A call found no key for `role`: `IRIS_IDENTITY role=… state=unavailable`, once per reason."""
    with _LOCK:
        k = _KEYS.get(role) or {}
        acct = (_STATE.get(f"role={ACCOUNT.get(role, '')}") or {}) if role in ACCOUNT else {}
        why = ("no listener set a role for this call" if role is None
               else f"the account is {acct.get('state') or 'not provisioned'}" if acct.get("state") != "ready"
               else f"its key is {k.get('state') or 'not minted'}" + (f": {k['reason']}" if k.get("reason") else ""))
        if _UNAVAILABLE.get(role) == why:
            return
        _UNAVAILABLE[role] = why
    log.warning("IRIS_IDENTITY role=%s state=unavailable reason=%s — the call was not sent", role, why)


def _key_entry(role: str) -> dict:
    """`role`'s key record, made empty on first use. Caller holds `_LOCK`."""
    return _KEYS.setdefault(role, {"key": None, "gen": 0, "state": "pending", "reason": "", "at": 0.0,
                                   "reminted": set()})


def _key_state(role: str, state: str, reason: str = "", **kw) -> None:
    with _LOCK:
        k = _key_entry(role)
        old = (k["state"], k["reason"])
        k.update(state=state, reason=reason, **kw)
        if state == "ready":
            _UNAVAILABLE.pop(role, None)
        gen = k["gen"]
    if old != (state, reason):
        log.log(logging.INFO if state == "ready" else logging.WARNING,
                "IRIS_IDENTITY role=%s key=%s generation=%d%s", role, state, gen,
                f" reason={reason}" if reason else "")


def _mint(role: str, uid: int) -> bool:
    """Install a new key for `role`: the one the add answered for an account made here, else a renewed one.
    Ready once the case-free route answers to it. Caller holds the role's lock."""
    login = ACCOUNT[role]
    with _LOCK:
        fresh = _FRESH.pop(login, None)
    how = "add"
    if not fresh:
        how = "renew"
        data, why = _write(RENEW_ROUTE.format(uid=uid), {})
        fresh = (data or {}).get("user_api_key") or (data or {}).get("api_key") if data is not None else None
        if data is not None and not fresh:
            with _ie.acting_as(_ie.ADMIN):
                got = _ie._get_or_error(f"/manage/users/{uid}")
            row = ((got.get("payload") or {}).get("data") if isinstance(got.get("payload"), dict) else None) or {}
            fresh = row.get("user_api_key") if isinstance(row, dict) else None
            why = "the renewal answered no key, and the user's record carries none (U2)"
        if not (isinstance(fresh, str) and fresh):
            _key_state(role, "pending", f"renew: {why}")
            return False
    with _LOCK:
        k = _key_entry(role)
        k.update(key=fresh, gen=k["gen"] + 1, at=time.monotonic())
    _key_state(role, "checking", f"via {how}")
    with _ie.acting_as(role):
        got = _ie._get_or_error(SELF_CHECK_ROUTE)
    if got.get("error"):
        _key_state(role, "unavailable", f"{SELF_CHECK_ROUTE} answered {got['error']} (U9)")
        return False
    _key_state(role, "ready")
    return True


def _keys_round() -> bool:
    """Each role's key against its account: minted for a ready account that holds none, dropped for one the
    admin disabled, never minted again for it. True when every role has settled."""
    done = True
    for role, login in ACCOUNT.items():
        with _KEY_LOCKS[role]:
            with _LOCK:
                acct = dict(_STATE.get(f"role={login}") or {})
                k = dict(_KEYS.get(role) or {})
            if acct.get("state") == "disabled_by_admin":
                if k.get("state") != "disabled_by_admin":
                    _key_state(role, "disabled_by_admin", acct.get("reason") or "", key=None)
                continue
            if acct.get("state") != "ready":
                done = done and acct.get("state") in SETTLED
                continue
            if k.get("state") in ("ready", "disabled_by_admin"):
                continue
            done = _mint(role, acct["uid"]) and done
    return done


def unauthorized(role, gen: int) -> bool:
    """IRIS answered 401 to `role`'s key of generation `gen`. True when a newer key is in hand to send the
    call again with: one is minted once per generation, never for an account the admin disabled, never
    while a key is being checked, and never for a key younger than REMINT_MIN_S."""
    if role not in ACCOUNT:
        return False
    with _KEY_LOCKS[role]:
        with _LOCK:
            k = _KEYS.get(role) or {}
            state, now_gen = k.get("state"), int(k.get("gen") or 0)
            young = time.monotonic() - float(k.get("at") or 0.0) < REMINT_MIN_S
            done = gen in (k.get("reminted") or set())
        if now_gen != gen:
            return state == "ready"
        if state in ("checking", "disabled_by_admin") or done or young:
            return False
        with _LOCK:
            k.setdefault("reminted", set()).add(gen)
        users = _rows("/manage/users/list", "users")
        uid = uid_of(role)
        row = next((u for u in users or [] if isinstance(u, dict)
                    and (u.get("user_id") or u.get("id")) == uid), None)
        if row is not None and row.get("user_active") is False:
            _set(f"role={ACCOUNT[role]}", _st("disabled_by_admin", uid, "deactivated"))
            _key_state(role, "disabled_by_admin", "deactivated", key=None)
            return False
        log.warning("IRIS_IDENTITY role=%s generation=%d answered 401 — minting it a new key once", role, gen)
        return bool(uid) and _mint(role, uid)


def identity_state() -> dict:
    """Each role's account and key as this process holds them: `{"roles": {role: {account, state, uid,
    generation, reason}}, "ready", "agents_ready"}`. `state` is the account's until it is ready, then its
    key's: ready, pending, refused, disabled_by_admin or unavailable. What the bridge's dispatch gate and the
    pod's readiness read."""
    out = {}
    with _LOCK:
        for role, login in ACCOUNT.items():
            acct = _STATE.get(f"role={login}") or {}
            k = _KEYS.get(role) or {}
            ready_acct = acct.get("state") == "ready"
            out[role] = {"account": login, "uid": acct.get("uid"), "generation": int(k.get("gen") or 0),
                         "state": (k.get("state") or "pending") if ready_acct else (acct.get("state") or "pending"),
                         "reason": (k.get("reason") if ready_acct else acct.get("reason")) or ""}
    return {"roles": out, "ready": all(v["state"] == "ready" for v in out.values()),
            "agents_ready": all(out[r]["state"] == "ready" for r in ("kira", "tora", "vera"))}


def _wait(wait: float, declared: set) -> None:
    """Sleep `wait`, ending as soon as the tenant map names another set of IRIS customers than `declared`: a tenant
    bound in the registry gets its IRIS customer within `CUSTOMERS_WATCH_S` of its map reaching this pod."""
    end = time.monotonic() + wait
    while time.monotonic() < end:
        time.sleep(max(0.0, min(CUSTOMERS_WATCH_S, end - time.monotonic())))
        if set(_ie._tenant_customers().values()) != declared:
            return


def _run() -> None:
    wait = 5.0
    while True:
        declared = set(_ie._tenant_customers().values())
        try:
            settled = provision_once()
        except Exception as e:                                    # noqa: BLE001 — the loop retries
            log.warning("IRIS_IDENTITY round failed: %r", e)
            settled = False
        wait = RECHECK_S if settled else min(wait * 2, 300.0)
        _wait(wait, declared)


def start() -> threading.Thread:
    t = threading.Thread(target=_run, name="iris-identity", daemon=True)
    t.start()
    return t


def portal_account(uid: int) -> dict:
    """Read current membership afresh. The service account never decides case access."""
    if type(uid) is not int or uid < 1:
        raise ValueError("user_id")
    with _ie.acting_as(_ie.ADMIN):
        response = _ie._request("GET", f"/manage/users/{uid}", timeout=4)
    if response is None or response.status_code != 200:
        raise RuntimeError("IRIS account unavailable")
    envelope = response.json()
    if envelope.get("status") != "success" or not isinstance(envelope.get("data"), dict):
        raise ValueError("IRIS account")
    return envelope["data"]


def link_lab_analyst(uid: int, user_uuid: str, *, apply=False) -> str:
    """One explicit operator action, never called from a web request or the reconciliation loop."""
    row = portal_account(uid)
    login = row["user_login"]
    analysts, errors = declared_analysts()
    if (errors or login not in analysts or row["user_id"] != uid or not user_uuid or row["user_uuid"] != user_uuid
            or login.casefold() in {*ROLES, "admin", "administrator"} or row["user_active"] is not True
            or row["user_is_service_account"] is not False
            or [g["group_name"] for g in row["user_groups"]] != [ANALYSTS_GROUP]):
        raise ValueError("not a declared active SOC analyst")
    names = _ie._tenant_customers()
    customers = _rows("/manage/customers/list", "customers")
    lab = names.get("lab")
    if not lab or list(names.values()).count(lab) != 1 or customers is None:
        raise ValueError("lab mapping unavailable")
    targets = [c["customer_id"] for c in customers if c["customer_name"] == lab]
    if len(targets) != 1 or type(targets[0]) is not int or targets[0] <= 0:
        raise ValueError("lab customer unavailable")
    held = {c["customer_id"] for c in row["user_customers"]}
    if any(type(i) is not int or i <= 0 for i in held):
        raise ValueError("invalid customer membership")
    if targets[0] in held:
        return "already linked"
    if not apply:
        return "pending operator approval"
    if portal_account(uid) != row:
        raise RuntimeError("account changed")
    wanted = held | set(targets)
    result, _ = _write(f"/manage/users/{uid}/customers/update", {"customers_membership": sorted(wanted)})
    if result is None or {c["customer_id"] for c in portal_account(uid)["user_customers"]} != wanted:
        raise RuntimeError("membership unverified")
    return "linked"
