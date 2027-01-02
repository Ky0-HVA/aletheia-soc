"""IRIS session reads for the Portal. Never substitute an agent's identity for the browser's."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from contextvars import ContextVar
import logging
import math
import os
from pathlib import Path
import re
import signal
import sys
import threading
import time
from urllib.parse import quote, urlsplit
from uuid import UUID

import httpx

from agents import iris_enrich
from feedback_collector import case_sweep
from iris_mcp import identity, portal_directory
from portal_wire import ROLE_GROUPS

log = logging.getLogger("aletheia.portal_identity")
_RESERVED_LOGINS = frozenset({*identity.ROLES, "administrator", "admin"})
_ADMIN_PERM = identity._PERMISSION["server_administrator"]
_LOGIN_TARGETS = frozenset({"/login", "/auth/login", "/mfa", "/login/mfa", "/auth/mfa-verify"})
_UID_TOKEN_RE = re.compile(r"^[1-9][0-9]*$")
_MAX_UID_FILE_BYTES = 65536
_IRIS_DEADLINE: ContextVar[float | None] = ContextVar("portal_iris_deadline", default=None)
IRIS_TIMEOUT_S = float(os.getenv("PORTAL_IRIS_TIMEOUT_S", "4.0"))
IRIS_CONNECT_TIMEOUT_S = float(os.getenv("PORTAL_IRIS_CONNECT_TIMEOUT_S", "2.0"))
IRIS_BUDGET_S = float(os.getenv("PORTAL_IRIS_BUDGET_S", "12.0"))
DEFAULT_SYNC_INTERVAL_S = 20.0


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
    if login.strip().casefold() in _RESERVED_LOGINS:
        raise AccessDenied(403)
    return uid, uid_uuid, login


def _check_permissions(raw: dict) -> None:
    permissions = raw.get("user_permissions")
    if not isinstance(permissions, dict) or not permissions:
        raise AccessDenied(403)
    for key, item in permissions.items():
        if not isinstance(item, dict) or type(item.get("value")) is not int:
            raise AccessDenied(403)
        value = item["value"]
        if str(value) != key or value < 1 or value & _ADMIN_PERM or item.get("name") == "server_administrator":
            raise AccessDenied(403)


def _role(account):
    active, service = account["user_active"], account["user_is_service_account"]
    if type(active) is not bool or type(service) is not bool:
        raise ValueError("account_flags")
    if not active or service:
        raise AccessDenied(403)
    login = account["user_login"]
    if not isinstance(login, str) or not login.strip():
        raise ValueError("user_login")
    if login.strip().casefold() in _RESERVED_LOGINS:
        raise AccessDenied(403)
    groups = account["user_groups"]
    if not isinstance(groups, list):
        raise ValueError("user_groups")
    if len(groups) != 1:
        raise AccessDenied(403)
    group = groups[0]
    if not isinstance(group, dict) or not isinstance(group.get("group_name"), str):
        raise ValueError("group_name")
    mask = group.get("group_permissions", 0)
    if type(mask) is not int or mask & _ADMIN_PERM:
        raise AccessDenied(403)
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


def _scoped_lab_customer(*, required: bool = False) -> str | None:
    mapping = iris_enrich._tenant_customers()
    if not mapping:
        if required or os.environ.get("TENANT_CUSTOMERS_DIR", "").strip():
            raise IrisUnavailable("bad_answer")
        return None
    lab = mapping.get("lab")
    if not lab or list(mapping.values()).count(lab) != 1:
        raise IrisUnavailable("bad_answer")
    return lab


def _filter_customers(customers: object, lab_customer: str | None) -> list[dict[str, object]]:
    if not isinstance(customers, list):
        raise ValueError("user_customers")
    out: list[dict[str, object]] = []
    for item in customers:
        if not isinstance(item, dict):
            raise ValueError("customer")
        cid, cname = item.get("customer_id"), item.get("customer_name")
        if type(cid) is not int or cid < 1 or not isinstance(cname, str) or not cname.strip():
            raise ValueError("customer")
        if lab_customer is None or cname == lab_customer:
            out.append({"customer_id": cid, "customer_name": cname})
    if lab_customer is not None and len(out) > 1:
        raise ValueError("duplicate_lab_customer")
    return out


def _eligible_account(uid: int, raw: object, lab_customer: str | None) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("account")
    if type(raw.get("user_id")) is not int or raw["user_id"] != uid:
        raise ValueError("user_id")
    if not isinstance(raw.get("user_uuid"), str):
        raise ValueError("user_uuid")
    _uuid(raw["user_uuid"])
    if not isinstance(raw.get("user_name"), str) or not raw["user_name"].strip():
        raise ValueError("user_name")
    _check_permissions(raw)
    _role(raw)
    return dict(raw, user_customers=_filter_customers(raw.get("user_customers"), lab_customer))


def _safe_revoke(uid: int) -> None:
    try:
        portal_directory.revoke(uid)
    except (OSError, RuntimeError):
        log.warning("portal membership revoke failed uid=%s", uid)


def _refresh_account(uid: int, *, lab_customer: str | None, ttl: float) -> None:
    if type(uid) is not int or uid < 1:
        raise ValueError("user_id")
    started_wall = time.time()
    started_mono = time.monotonic()
    try:
        raw = identity.portal_account(uid)
        elapsed = max(0.0, time.monotonic() - started_mono)
        now = time.time()
        checked = min(started_wall, now - elapsed)
        if not 0 <= now - checked < ttl:
            raise RuntimeError("membership out of date")
        account = _eligible_account(uid, raw, lab_customer)
        portal_directory.publish(uid, checked, account, ttl=ttl)
    except Exception:
        _safe_revoke(uid)
        raise


def refresh(uid: int, *, ttl: float = portal_directory.MAX_AGE_S, require_tenant_map: bool = False) -> None:
    """Operator command only. Account lookup time counts towards the freshness limit."""
    try:
        lab_customer = _scoped_lab_customer(required=require_tenant_map)
    except Exception:
        _safe_revoke(uid)
        raise
    _refresh_account(uid, lab_customer=lab_customer, ttl=ttl)


def revoke(uid: int) -> bool:
    """Immediately revoke one user's cached Portal membership without calling IRIS."""
    return portal_directory.revoke(uid)


def parse_user_ids(raw: str) -> list[int]:
    """Parse declared IRIS user IDs separated by whitespace or commas; '#' starts a comment."""
    if not isinstance(raw, str):
        raise ValueError("user_ids")
    uids: set[int] = set()
    for line in raw.splitlines():
        body = line.split("#", 1)[0]
        for token in body.replace(",", " ").split():
            if not _UID_TOKEN_RE.fullmatch(token):
                raise ValueError("user_id")
            uids.add(int(token))
    return sorted(uids)


def load_user_ids_file(path: str | os.PathLike[str]) -> list[int]:
    """Read and parse a declared SOC user-ID file (supports K8s ConfigMap symlinks)."""
    target = Path(path)
    data = target.read_bytes()
    if len(data) > _MAX_UID_FILE_BYTES:
        raise ValueError("user_ids_file_too_large")
    return parse_user_ids(data.decode("utf-8"))


def _normalize_uids(user_ids: Iterable[int]) -> list[int]:
    uids: set[int] = set()
    for uid in user_ids:
        if type(uid) is not int or uid < 1:
            raise ValueError("user_id")
        uids.add(uid)
    return sorted(uids)


def _error_code(exc: Exception) -> str:
    if isinstance(exc, RuntimeError) and str(exc) == "membership out of date":
        return "stale_fetch"
    if isinstance(exc, httpx.HTTPError):
        return "iris_unreachable"
    if isinstance(exc, (IrisUnavailable, RuntimeError)):
        return "iris_unavailable"
    if isinstance(exc, OSError):
        return "io_error"
    return "invalid_account"


def _prune_all_safe() -> list[str]:
    try:
        return portal_directory.prune(())
    except (OSError, RuntimeError):
        log.warning("portal membership fail-closed prune failed")
        return []


def sync_once(user_ids: Iterable[int], *, ttl: float = portal_directory.MAX_AGE_S,
              require_tenant_map: bool = False) -> dict:
    """Sync declared SOC user IDs, pruning removed entries first and revoking failures immediately."""
    if type(ttl) not in (int, float) or not math.isfinite(ttl) or not 0 < ttl <= portal_directory.MAX_AGE_S:
        raise ValueError("membership ttl")
    uids = _normalize_uids(user_ids)
    pruned = portal_directory.prune(uids)
    try:
        lab_customer = _scoped_lab_customer(required=require_tenant_map)
    except Exception:
        pruned = sorted(set(pruned) | set(_prune_all_safe()))
        return {"published": [], "revoked": [], "pruned": pruned, "errors": {"tenant_map": "invalid_tenant_map"}}
    published: list[int] = []
    revoked: list[int] = []
    errors: dict[int | str, str] = {}
    for uid in uids:
        try:
            _refresh_account(uid, lab_customer=lab_customer, ttl=ttl)
        except AccessDenied:
            revoked.append(uid)
        except Exception as exc:
            errors[uid] = _error_code(exc)
        else:
            published.append(uid)
    return {"published": published, "revoked": revoked, "pruned": pruned, "errors": errors}


def _run_sync_round(load_uids: Callable[[], Iterable[int]], *, ttl: float, require_tenant_map: bool) -> dict:
    try:
        uids = _normalize_uids(load_uids())
    except Exception:
        pruned = _prune_all_safe()
        return {"published": [], "revoked": [], "pruned": pruned, "errors": {"user_ids": "invalid_declaration"}}
    try:
        return sync_once(uids, ttl=ttl, require_tenant_map=require_tenant_map)
    except Exception as exc:
        return {"published": [], "revoked": [], "pruned": [], "errors": {"sync": _error_code(exc)}}


def sync_forever(
    load_uids: Callable[[], Iterable[int]],
    *,
    interval_s: float = DEFAULT_SYNC_INTERVAL_S,
    ttl: float = portal_directory.MAX_AGE_S,
    require_tenant_map: bool = False,
    stop_event: threading.Event | None = None,
    max_rounds: int | None = None,
    on_round: Callable[[dict], None] | None = None,
) -> int:
    """Periodically sync declared SOC user IDs while maintaining hard expiry under 60s."""
    if type(ttl) not in (int, float) or not math.isfinite(ttl) or not 0 < ttl <= portal_directory.MAX_AGE_S:
        raise ValueError("membership ttl")
    if type(interval_s) not in (int, float) or not math.isfinite(interval_s) or not 0 < interval_s < ttl:
        raise ValueError("membership interval")
    if max_rounds is not None and (type(max_rounds) is not int or max_rounds < 1):
        raise ValueError("max_rounds")
    stop = stop_event or threading.Event()
    rounds = 0
    while not stop.is_set():
        started = time.monotonic()
        summary = _run_sync_round(load_uids, ttl=ttl, require_tenant_map=require_tenant_map)
        rounds += 1
        if on_round is not None:
            on_round(summary)
        if max_rounds is not None and rounds >= max_rounds:
            break
        wait_s = max(0.0, interval_s - max(0.0, time.monotonic() - started))
        if stop.wait(wait_s):
            break
    return rounds


def _positive_int(raw: str) -> int:
    if not _UID_TOKEN_RE.fullmatch(raw):
        raise ValueError("user_id")
    return int(raw)


def _positive_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("number")
    return value


def _build_parser():
    import argparse

    parser = argparse.ArgumentParser(description="Sync declared IRIS SOC memberships for the read-only Portal.")
    parser.add_argument("--user-id", action="append", type=_positive_int, dest="user_ids",
                        help="Approved IRIS user ID (repeatable).")
    parser.add_argument("--user-ids-file", default="", help="File listing approved IRIS user IDs (reloaded each round).")
    parser.add_argument("--watch", action="store_true", help="Run periodically until SIGTERM/SIGINT.")
    parser.add_argument("--interval", default=None,
                        help="Refresh period in seconds for --watch (must be < --ttl).")
    parser.add_argument("--ttl", default=None,
                        help="Hard membership lifetime in seconds (max 60).")
    parser.add_argument("--revoke", action="append", type=_positive_int,
                        help="Immediately remove cached membership for one or more user IDs.")
    parser.add_argument("--revoke-all", action="store_true",
                        help="Immediately remove all cached memberships in PORTAL_MEMBERSHIP_DIR.")
    return parser


def _resolve_timing(args) -> tuple[float, float]:
    raw_ttl = args.ttl if args.ttl is not None else os.getenv("PORTAL_MEMBERSHIP_TTL_S", str(portal_directory.MAX_AGE_S))
    ttl = _positive_float(str(raw_ttl))
    if ttl > portal_directory.MAX_AGE_S:
        raise ValueError("membership ttl")
    raw_interval = (args.interval if args.interval is not None
                    else os.getenv("PORTAL_MEMBERSHIP_INTERVAL_S", str(DEFAULT_SYNC_INTERVAL_S)))
    interval = _positive_float(str(raw_interval)) if args.watch else 0.0
    if args.watch and interval >= ttl:
        raise ValueError("membership interval")
    return interval, ttl


def _resolve_uid_loader(args) -> Callable[[], list[int]]:
    if args.user_ids and args.user_ids_file:
        raise ValueError("combine --user-id and --user-ids-file")
    if args.user_ids:
        fixed = _normalize_uids(args.user_ids)
        return lambda: list(fixed)
    file_path = args.user_ids_file or os.getenv("PORTAL_MEMBERSHIP_USER_IDS_FILE", "").strip()
    if file_path:
        return lambda: load_user_ids_file(file_path)
    raw_env = os.getenv("PORTAL_MEMBERSHIP_USER_IDS")
    if raw_env is not None:
        return lambda: parse_user_ids(raw_env)
    raise ValueError("no declared user IDs")


def _log_round(summary: dict) -> None:
    level = logging.WARNING if summary["errors"] or summary["revoked"] else logging.INFO
    log.log(level, "PORTAL_MEMBERSHIP published=%d revoked=%d pruned=%d errors=%d",
            len(summary["published"]), len(summary["revoked"]), len(summary["pruned"]), len(summary["errors"]))


def _install_stop_signals(stop: threading.Event) -> None:
    def _stop(_signum, _frame):
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _stop)


def _run_revoke(args) -> int:
    if args.user_ids or args.user_ids_file or args.watch:
        print("IRIS membership revoke cannot be combined with sync options", file=sys.stderr)
        return 2
    if args.revoke_all:
        portal_directory.prune(())
        return 0
    for uid in _normalize_uids(args.revoke):
        revoke(uid)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.revoke or args.revoke_all:
        try:
            return _run_revoke(args)
        except Exception:
            print("IRIS membership revoke failed", file=sys.stderr)
            return 1
    try:
        load_uids = _resolve_uid_loader(args)
        interval, ttl = _resolve_timing(args)
        portal_directory._directory()
    except Exception:
        print("IRIS membership configuration invalid", file=sys.stderr)
        return 2
    if args.user_ids and not args.watch:
        try:
            for uid in load_uids():
                refresh(uid, ttl=ttl, require_tenant_map=True)
        except Exception:
            print("IRIS membership refresh failed", file=sys.stderr)
            return 1
        return 0
    if args.watch:
        logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
        stop = threading.Event()
        _install_stop_signals(stop)
        sync_forever(load_uids, interval_s=interval, ttl=ttl,
                     require_tenant_map=True, stop_event=stop, on_round=_log_round)
        return 0
    summary = _run_sync_round(load_uids, ttl=ttl, require_tenant_map=True)
    if summary["errors"] or summary["revoked"]:
        print("IRIS membership refresh failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
