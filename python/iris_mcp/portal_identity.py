"""IRIS session reads for the Portal. Never substitute an agent's identity for the browser's."""
from __future__ import annotations

from contextvars import ContextVar
import os
import re
import time
from urllib.parse import quote, urlsplit
from uuid import UUID

import httpx

from agents import iris_enrich
from feedback_collector import case_sweep
from iris_mcp import identity, portal_directory
from portal_wire import ROLE_GROUPS

_RESERVED_LOGINS = frozenset({*identity.ROLES, "administrator", "admin"})
_LOGIN_TARGETS = frozenset({"/login", "/auth/login", "/mfa", "/login/mfa", "/auth/mfa-verify"})
_IRIS_DEADLINE: ContextVar[float | None] = ContextVar("portal_iris_deadline", default=None)
IRIS_TIMEOUT_S = float(os.getenv("PORTAL_IRIS_TIMEOUT_S", "4.0"))
IRIS_CONNECT_TIMEOUT_S = float(os.getenv("PORTAL_IRIS_CONNECT_TIMEOUT_S", "2.0"))
IRIS_BUDGET_S = float(os.getenv("PORTAL_IRIS_BUDGET_S", "12.0"))


class IrisUnavailable(Exception):
    pass


class AccessDenied(Exception):
    pass


def _uuid(value):
    return str(UUID(value))


def _iris_timeout():
    deadline = _IRIS_DEADLINE.get()
    if deadline is None:
        return httpx.Timeout(IRIS_TIMEOUT_S, connect=min(IRIS_CONNECT_TIMEOUT_S, IRIS_TIMEOUT_S))
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise IrisUnavailable("no_answer")
    return httpx.Timeout(min(IRIS_TIMEOUT_S, rem), connect=min(IRIS_CONNECT_TIMEOUT_S, rem))


def _whoami(who):
    uid, login = who["user_id"], who["user_login"]
    if type(uid) is not int or uid < 1 or not isinstance(login, str) or not login.strip():
        raise ValueError("whoami")
    uid_uuid = _uuid(who["user_uuid"])
    if who.get("user_active") is False or who.get("user_is_service_account") is True:
        raise AccessDenied(403)
    if login.casefold() in _RESERVED_LOGINS:
        raise AccessDenied(403)
    return uid, uid_uuid, login


def _role(account):
    active, service = account["user_active"], account["user_is_service_account"]
    if type(active) is not bool or type(service) is not bool:
        raise ValueError("account_flags")
    if not active or service:
        raise AccessDenied(403)
    login = account["user_login"]
    if not isinstance(login, str) or not login.strip():
        raise ValueError("user_login")
    if login.casefold() in _RESERVED_LOGINS:
        raise AccessDenied(403)
    groups = account["user_groups"]
    if not isinstance(groups, list):
        raise ValueError("user_groups")
    if len(groups) != 1:
        raise AccessDenied(403)
    group = groups[0]
    if not isinstance(group, dict) or not isinstance(group.get("group_name"), str):
        raise ValueError("group_name")
    for role, name in ROLE_GROUPS.items():
        if group["group_name"] == name:
            return role
    raise AccessDenied(403)


def _lab_customer(account):
    mapping = iris_enrich._tenant_customers()
    lab = mapping.get("lab")
    if not lab or list(mapping.values()).count(lab) != 1:
        raise IrisUnavailable("bad_answer")
    customers = account["user_customers"]
    if not isinstance(customers, list):
        raise ValueError("user_customers")
    rows = []
    for item in customers:
        if not isinstance(item, dict) or not isinstance(item.get("customer_name"), str):
            raise ValueError("customer")
        if item["customer_name"] == lab:
            rows.append(item)
    if not rows:
        return None, lab
    if len(rows) != 1 or type(rows[0]["customer_id"]) is not int or rows[0]["customer_id"] < 1:
        raise IrisUnavailable("bad_answer")
    return rows[0]["customer_id"], lab


def _case_title(row):
    has_name, has_case_name = "name" in row, "case_name" in row
    if has_name and has_case_name and row["name"] != row["case_name"]:
        raise ValueError("title_mismatch")
    title = row["name"] if has_name else row["case_name"]
    if not isinstance(title, str):
        raise ValueError("title")
    return title


def _case_tags(row):
    tags = row.get("tags")
    if tags is None:
        return None
    if not isinstance(tags, list):
        raise ValueError("tags")
    parsed = []
    for item in tags:
        title = item.get("tag_title") if isinstance(item, dict) else None
        if not isinstance(title, str):
            raise ValueError("tag_title")
        parsed.append(title)
    return parsed


def _session_get(cookie, path):
    response = httpx.get(iris_enrich.IRIS_URL + path, headers={"Cookie": cookie}, timeout=_iris_timeout(),
                         follow_redirects=False, trust_env=False)
    target = urlsplit(response.headers.get("location", "")).path.rstrip("/") if response.is_redirect else ""
    html = response.headers.get("content-type", "").split(";")[0].strip().lower() == "text/html"
    if response.status_code == 401 or target in _LOGIN_TARGETS or (response.status_code == 200 and html):
        raise AccessDenied(401)
    if response.status_code in (403, 404) and path.startswith("/case/meta?"):
        return None
    if response.status_code != 200:
        raise IrisUnavailable("no_answer")
    envelope = response.json()
    expected = (dict, list) if path.startswith("/case/notes/search?") else dict
    if envelope.get("status") != "success" or not isinstance(envelope.get("data"), expected):
        raise IrisUnavailable("bad_answer")
    return envelope["data"]


class IrisSession:
    """One instance per request, including any repeated case permission checks within a page."""

    def __init__(self, cookie):
        if not re.fullmatch(r"session=[a-zA-Z0-9_.-]{1,8192}", cookie):
            raise AccessDenied(401)
        self._cookie = cookie
        self._cases = {}
        self._deadline = time.monotonic() + IRIS_BUDGET_S
        try:
            who = self._get("/user/whoami")
            uid, who_uuid, who_login = _whoami(who)
            account = portal_directory.read(uid)
            if type(account["user_id"]) is not int:
                raise ValueError("user_id")
            if (account["user_id"], _uuid(account["user_uuid"]), account["user_login"]) != (uid, who_uuid, who_login):
                raise AccessDenied(403)
            role = _role(account)
            self.customer, self._customer_name = _lab_customer(account)
            self.user = {"login": account["user_login"], "name": account["user_name"],
                         "user_uuid": _uuid(account["user_uuid"]), "role": role,
                         "tenants": ["lab"] if self.customer else []}
        except (httpx.HTTPError, RuntimeError) as exc:
            raise IrisUnavailable("no_answer") from exc
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise IrisUnavailable("bad_answer") from exc

    def _get(self, path):
        if self._deadline - time.monotonic() <= 0:
            raise IrisUnavailable("no_answer")
        tok = _IRIS_DEADLINE.set(self._deadline)
        try:
            return _session_get(self._cookie, path)
        finally:
            _IRIS_DEADLINE.reset(tok)

    def _case(self, number):
        row = self._get(f"/case/meta?cid={number}")
        if row is None:
            return None
        cid, client = row["case_id"], row["client"]
        if type(cid) is not int or not isinstance(client, dict) or type(client["customer_id"]) is not int:
            raise ValueError("case_meta")
        cname = client.get("customer_name")
        if cname is not None and not isinstance(cname, str):
            raise ValueError("customer_name")
        if cid != number or client["customer_id"] != self.customer or (cname is not None and cname != self._customer_name):
            return None
        status_id = row.get("status_id")
        if status_id is not None and (type(status_id) is not int or status_id < 0):
            raise ValueError("status_id")
        state = {"status_id": status_id, "case_close_date": iris_enrich.case_dates(row)[1],
                 "case_update_date": row.get("case_update_date") or row.get("update_date")}
        tags = _case_tags(row)
        if tags is not None:
            state["case_tags"] = tags
        return {"iris_epoch": _uuid(row["case_uuid"]), "title": _case_title(row), "iris_state": state}

    def case(self, number):
        if not self.customer or type(number) is not int or number < 1:
            return None
        try:
            if number not in self._cases:
                self._cases[number] = self._case(number)
            return self._cases[number]
        except httpx.HTTPError as exc:
            raise IrisUnavailable("no_answer") from exc
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise IrisUnavailable("bad_answer") from exc

    def _verdict_note(self, number):
        """Read only an unambiguous, complete Analyst Verdict under the caller's own case grant."""
        title = iris_enrich.note_title(case_sweep.VERDICT_NOTE_TITLE)
        found = self._get(f"/case/notes/search?cid={number}&search_input={quote(title)}")
        if found == [] or found == {"notes": []}:
            return ""
        matches = [r["id"] for r in iris_enrich._note_rows(found) if r["title"].strip().casefold() == title.casefold()]
        if len(matches) != 1 or type(matches[0]) is not int or matches[0] < 1:
            return None
        note = self._get(f"/case/notes/{matches[0]}?cid={number}")
        owners = [note[k] for k in ("note_case_id", "case_id") if k in note]
        if (not owners or any(type(owner) is not int or owner != number for owner in owners)
                or type(note.get("note_id")) is not int or note["note_id"] != matches[0]
                or note.get("note_title", "").strip().casefold() != title.casefold()):
            return None
        body = note.get("note_content")
        return body if isinstance(body, str) and not iris_enrich._PART_NEXT_RE.search(body) else None

    def report_case(self, number, detail):
        if case_sweep.verdict_tag(detail["iris_state"]):
            return detail
        try:
            note = self._verdict_note(number)
        except (IrisUnavailable, httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
            note = None
        if note is None:
            return detail
        self._cases.pop(number, None)
        if self.case(number) != detail:
            raise AccessDenied(404)
        return dict(detail, iris_state=dict(detail["iris_state"], verdict_note=note))

    def may_open(self, number):
        return (self.case(number) or {}).get("iris_epoch")


def refresh(uid: int) -> None:
    """Operator command only. Account lookup time counts towards the freshness limit."""
    checked = time.time()
    portal_directory.publish(uid, checked, identity.portal_account(uid))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Refresh one IRIS membership for the read-only Portal.")
    parser.add_argument("--user-id", type=int, required=True)
    try:
        refresh(parser.parse_args().user_id)
    except Exception:
        raise SystemExit("IRIS membership refresh failed") from None
