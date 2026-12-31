"""The Telegram bot (T1 and T2): it tells allowed chats what happened in their tenants and answers
read-only commands. Without a token, or with no allowed chat, it logs once that it is disabled and idles. Every CHATOPS_HEALTH_S the platform's
            state (the case store through iris-mcp, the bridge's GET /health, and on it the data path the bridge
            reads: Flink's jobs, the consumer groups' lag, the recent-events table): a condition read on two polls in a row,
            and held its FOR_S, and its clearing, go to the chats holding CHATOPS_PLATFORM_TENANT (`sys`, the
            platform's own).
  commands  long polling `getUpdates`: /status, /queue, /cases, /progress, /case <id>, /help from an allowed user
            in an allowed chat, read through iris-mcp for that chat's tenants alone. Anyone else gets no answer.

It reads only: iris-mcp's chat port serves reads alone (`iris_enrich.CHAT_TOOLS`), and the bridge is asked
GET /health. Every message is built by `edge.render`.
"""
from __future__ import annotations

import logging
import os
import threading
import time

import httpx

from _common import secret_env
from agents.mcp_client import call
from chatops import edge
from chatops.telegram import ApiError, Bot, Conflict, Refused, RetryAfter, TOKEN_SHAPE, quiet

log = logging.getLogger("aletheia.chatops")

TOKEN_ENV = "CHATOPS_TELEGRAM_TOKEN"
CHATS_ENV = "CHATOPS_CHATS"
IRIS = edge.iris_base(os.getenv("CHATOPS_IRIS_URL", ""))
POLL_S = max(5, int(os.getenv("CHATOPS_POLL_S", "15")))
HEALTH_S = max(10, int(os.getenv("CHATOPS_HEALTH_S", "30")))
NOTIFY_BANDS = tuple(b.strip() for b in os.getenv("CHATOPS_NOTIFY_BANDS", "P1,P2").split(",") if b.strip())
PLATFORM_TENANT = os.getenv("CHATOPS_PLATFORM_TENANT", "sys")
SWEEP_STALE_S = int(os.getenv("CHATOPS_SWEEP_STALE_S", "600"))
BRIDGE_HEALTH = os.getenv("BRIDGE_HEALTH_URL", "http://cep-iris-bridge.aletheia.svc.cluster.local:8080/health")
OVERLAP_MS = 30_000
SEEN_KEEP_MS = 24 * 3600_000
LONG_POLL_S = 50
COMMAND_GAP_S = 2.0
UNLISTED_LOG_S = 3600
TOOL_TIMEOUT_S = 30
PROGRESS_GAP_S = max(10, int(os.getenv("CHATOPS_PROGRESS_GAP_S", "60")))
ANALYST_SLA_OFF = frozenset(t.strip() for t in os.getenv("CHATOPS_ANALYST_SLA_OFF", "").split(",") if t.strip())
PROGRESS_TIMEOUT_S = 90
HELD_ALARM_S = 3600
FLINK_DOWN_FOR_S = 300
INGEST_LAG_MAX = 100_000
INGEST_LAG_FOR_S = 600
RECENT_STALE_S = 900
RECENT_STALE_FOR_S = 300
READ_FAILED_FOR_S = 300
DATA_PATH_STALE_S = 300
HUNTS_SILENT_S = 2 * 3600
HUNTS_DOWN_FOR_S = 600
FAULTS_UNREAD_FOR_S = 4500
FAULTS_STALE_S = 9000
FAULTS = ("log_source_silent", "host_storage_failing")
FOR_S = {"flink_down": FLINK_DOWN_FOR_S, "ingest_lag": INGEST_LAG_FOR_S, "recent_stale": RECENT_STALE_FOR_S,
         "lag_unread": READ_FAILED_FOR_S, "recent_unread": READ_FAILED_FOR_S, "data_path_unread": READ_FAILED_FOR_S,
         "hunts_stopped": HUNTS_DOWN_FOR_S, "faults_unread": FAULTS_UNREAD_FOR_S}
DETAIL = {"flink_down": ("jm", "flink_running", "flink_expected"), "ingest_lag": ("lag_max",),
          "recent_stale": ("recent_age_s",), "hunts_stopped": ("hunts_age_s",), **{f: (f,) for f in FAULTS}}
COMMANDS = ("status", "queue", "cases", "progress", "case", "alerts", "help")


def _dict(got) -> dict:
    """An iris-mcp answer as the dict every chat tool returns; anything else is a failure."""
    return got if isinstance(got, dict) else {"error": f"answered {type(got).__name__}"}


def _source_down(got: dict) -> str:
    """"iris_mcp" when the call did not reach iris-mcp, "iris" when IRIS did not answer it, "store" when the
    store did not answer, else ""."""
    if str(got.get("error_kind") or "").startswith("mcp_"):
        return "iris_mcp"
    if got.get("iris_unavailable"):
        return "iris"
    return "store" if got.get("error") else ""


def _data_path(dp) -> dict | None:
    """What the bot keeps of the bridge's data-path read: when it was read; Flink's expected jobs and how many run
    (None: the JobManager did not answer); each watched group's `(lag, lag at the read before)` and when soc-events
    last grew (lags None: Kafka was not read); the newest event's arrival in the recent-events table (recent_read
    False: not read); hunt-engine's last good read of a tenant (hunts None: it did not answer, or its scheduler does not
    run), each operational hunt's, and the faults they still report (faults None: not read). None when the bridge sends something else."""
    try:
        fl, lag, ix, hu, fa = (dp.get(k) if isinstance(dp.get(k), dict) else {}
                               for k in ("flink", "lag", "recent", "hunts", "faults"))
        groups = lag.get("groups") if not lag.get("error") and isinstance(lag.get("groups"), dict) else None
        return {"at": float(dp["at"]), "flink_expected": int(fl.get("expected") or 0),
                "flink_running": None if fl.get("error") or fl.get("running") is None else int(fl["running"]),
                "lags": None if groups is None else {
                    g: (int(v["lag"]), None if v.get("before") is None else int(v["before"]))
                    for g, v in groups.items() if isinstance(v, dict) and v.get("lag") is not None},
                "topic_grew_at": float(lag.get("topic_grew_at") or 0) or None,
                "recent_read": not ix.get("error") and "newest" in ix,
                "recent_newest": float(ix.get("newest") or 0) or None,
                "hunts": float(hu["ok_at"]) if hu.get("running") is True and hu.get("loaded") else None,
                "fault_hunts": {f: float((hu.get("operations") or {}).get(f) or 0) for f in FAULTS},
                "faults": {f: int(fa["open"].get(f) or 0) for f in FAULTS} if isinstance(fa.get("open"), dict) else None}
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


class Bridge:
    """What the bot keeps of the bridge's /health: numbers and flags, read off by name, nothing else."""

    @staticmethod
    def read() -> dict | None:
        try:
            h = httpx.get(BRIDGE_HEALTH, timeout=5).json()
            q = h.get("queue") if isinstance(h.get("queue"), dict) else {}
            bands = q.get("bands") if isinstance(q.get("bands"), dict) else {}
            return {"started": float(h.get("started") or 0), "sweep_at": float(q.get("at") or 0),
                    "waiting": int(q.get("eligible") or 0),
                    "waiting_by": {b: int((bands.get(b) or {}).get("waiting") or 0) for b in ("P1", "P2", "P3")},
                    "kira_running": len(h.get("kira_running") or []),
                    "running_ids": [int(c) for c in h.get("kira_running") or [] if str(c).isdigit()],
                    "kira_read": h.get("kira_running_read"),
                    "lanes_open_until": float(h.get("kira_lanes_open_until") or 0),
                    "dispatch_held": bool(h.get("identity_waiting")),
                    "refused_at": float((h.get("unfinished") or {}).get("refused_at") or 0),
                    "data_path": _data_path(h["data_path"]) if isinstance(h.get("data_path"), dict) else None}
        except Exception as e:                                    # noqa: BLE001 — unreachable is an answer
            log.info("CHATOPS bridge /health unreadable (%s)", type(e).__name__)
            return None


def _data_conds(dp: dict, now: float) -> tuple:
    """`(conditions, snapshot fields)` of one data-path read. A read that failed raises its own condition, never the
    one it could not decide: Kafka unread is `lag_unread`, not `ingest_lag`; only Flink's JobManager or hunt-engine not
    answering is itself `flink_down` or `hunts_stopped`. A fault whose hunt has not read every tenant lately is
    unknown, never over. The recent-events table is stale only while soc-events grows: a quiet platform is not an alarm."""
    if now - dp["at"] > DATA_PATH_STALE_S:
        return {"data_path_unread": True}, {}
    blind = [f for f in FAULTS if dp["hunts"] is None or now - dp["fault_hunts"][f] > FAULTS_STALE_S]
    faults = {f: n for f, n in (dp["faults"] or {}).items() if f not in blind}
    conds = {"data_path_unread": False, "lag_unread": dp["lags"] is None, "recent_unread": not dp["recent_read"],
             "flink_down": dp["flink_running"] is None or dp["flink_running"] < dp["flink_expected"],
             "hunts_stopped": dp["hunts"] is None or now - dp["hunts"] > HUNTS_SILENT_S,
             "faults_unread": dp["faults"] is None or bool(blind) and dp["hunts"] is not None,
             **{f: n > 0 for f, n in faults.items()}}
    snap = {"flink_expected": dp["flink_expected"], **faults}
    if dp["hunts"] is not None:
        snap["hunts_age_s"] = max(0, int(now - dp["hunts"]))
    if dp["flink_running"] is None:
        snap["jm"] = "unreachable"
    else:
        snap.update(jm="ok", flink_running=dp["flink_running"])
    if dp["lags"] is not None:
        conds["ingest_lag"] = any(n > INGEST_LAG_MAX and before is not None and n >= before
                                  for n, before in dp["lags"].values())
        if dp["lags"]:
            snap["lag_max"] = max(n for n, _b in dp["lags"].values())
        if dp["recent_read"]:
            grew = dp["topic_grew_at"]
            conds["recent_stale"] = grew is not None and grew - (dp["recent_newest"] or 0.0) > RECENT_STALE_S
    if dp["recent_read"] and dp["recent_newest"]:
        snap["recent_age_s"] = max(0, int(now - dp["recent_newest"]))
    return conds, snap


class Health:
    """The platform conditions, each raised after two reads in a row (one in FOR_S once it has held that long) and
    cleared after two reads in a row without it."""

    def __init__(self):
        self.raised: dict = {}
        self.streak: dict = {}
        self.counted: dict = {}
        self.bridge_seen = False

    @staticmethod
    def read(now: float) -> tuple:
        ready = _dict(call("iris", "case_state_ready", {}, timeout=TOOL_TIMEOUT_S))
        down = _source_down(ready)
        bridge = Bridge.read()
        conds = {"iris_mcp_unreachable": down == "iris_mcp",
                 "store_not_ready": None if down == "iris_mcp" else ready.get("ready") is not True,
                 "bridge_unreachable": bridge is None}
        held = _dict(call("iris", "alerts_held", {}, timeout=TOOL_TIMEOUT_S))
        conds["alerts_held"] = None if _source_down(held) else int(held.get("oldest_s") or 0) > HELD_ALARM_S
        if bridge is not None:
            since = bridge["sweep_at"] or bridge["started"]
            conds.update(sweep_stale=bool(since) and now - since > SWEEP_STALE_S,
                         kira_lanes_open=bridge["lanes_open_until"] > now,
                         kira_unreachable=bridge["kira_read"] is False,
                         dispatch_held=bridge["dispatch_held"],
                         alerts_refused=now - bridge["refused_at"] < HELD_ALARM_S)
        snap = {"store": "unknown" if down == "iris_mcp" else ("ready" if ready.get("ready") is True else "not ready"),
                "iris_mcp": "unreachable" if down == "iris_mcp" else "ok",
                "bridge": "unreachable" if bridge is None else "ok"}
        if bridge is not None:
            if bridge["sweep_at"]:
                snap["sweep_age_s"] = max(0, int(now - bridge["sweep_at"]))
            snap.update(kira_running=bridge["kira_running"],
                        kira_lanes="open" if bridge["lanes_open_until"] > now else "ok",
                        dispatch="held" if bridge["dispatch_held"] else "ok", waiting=bridge["waiting"],
                        **{f"waiting_{b}": n for b, n in bridge["waiting_by"].items()})
            if bridge.get("data_path") is not None:
                more, fields = _data_conds(bridge["data_path"], now)
                conds.update(more)
                snap.update(fields)
        return conds, snap

    def changes(self, conds: dict, now: float, snap: dict) -> list:
        """`[(condition, "raised"|"cleared", seconds)]` this read decides: raised when read on two reads in a row and,
        for one in FOR_S, held that long (with the seconds it held); cleared on two reads in a row without it (with
        the seconds since it was raised). An operational fault is raised again when `snap` counts more of them than the
        read before: one machine long gone would hide the next source that dies."""
        out = []
        self.bridge_seen = self.bridge_seen or conds.get("bridge_unreachable") is False
        if not self.bridge_seen:
            conds = dict(conds, bridge_unreachable=None)
        for c, v in conds.items():
            if v is None:
                continue
            last, n, since = self.streak.get(c, (None, 0, now))
            n, since = (n + 1, since) if v == last else (1, now)
            self.streak[c] = (v, n, since)
            if n < 2:
                continue
            if v and c not in self.raised and now - since >= FOR_S.get(c, 0):
                self.raised[c] = now
                out.append((c, "raised", int(now - since) if c in FOR_S else 0))
            elif not v and c in self.raised:
                out.append((c, "cleared", int(now - self.raised.pop(c))))
        said = {c for c, _change, _took in out}
        for f in (f for f in FAULTS if f in self.raised and f in snap):
            if f not in said and snap[f] > self.counted[f]:
                out.append((f, "raised", 0))
            self.counted[f] = snap[f]
        return out


def render_event(ev: dict, iris_url: str = "") -> edge.Message:
    """Render one allowlisted ChatOps notification event (including TP progression on `report_ready`)."""
    return edge.render(str(ev.get("event")), ev, iris_url or IRIS)


class ChatOps:
    def __init__(self, bot: Bot, chats: dict, bot_name: str = ""):
        self.bot, self.chats, self.bot_name = bot, chats, bot_name
        self.tenants = sorted({t for c in chats.values() for t in c.tenants})
        self.mark = 0
        self.more = False
        self.seen: dict = {}
        self.listed: dict = {}
        self.health = Health()
        self.asked: dict = {}
        self.progress_at: dict = {}
        self.unlisted: dict = {}
        self.lock = threading.Lock()

    def send(self, chat_id: int, message: edge.Message) -> None:
        with self.lock:
            try:
                self.bot.send(chat_id, message)
            except (ApiError, Conflict, Refused) as e:
                log.warning("CHATOPS send_failed chat=%s: %s", chat_id, e)
            time.sleep(1.1)

    def platform_chats(self) -> list:
        return edge.chats_for(PLATFORM_TENANT, self.chats)

    def wanted(self, ev: dict) -> bool:
        kind = ev.get("event")
        if kind == "sla" and ev.get("clock") == "analyst" and ev.get("tenant_id") in ANALYST_SLA_OFF:
            return False
        return kind in ("campaign_opened", "agent_gave_up", "sla", "case_merged", "incident_split", "case_reopened",
                        "reopen_proposed") or (kind in ("case_opened", "report_ready")
                                               and ev.get("band") in NOTIFY_BANDS)

    def poll_events(self) -> None:
        if not self.mark:
            got = _dict(call("iris", "chat_events", {"since_ms": 0, "tenant_ids": self.tenants},
                             timeout=TOOL_TIMEOUT_S))
            if not got.get("error"):
                self.mark = int(got.get("now_ms") or 0)
                log.info("CHATOPS watching tenants=%s from now_ms=%s", ",".join(self.tenants), self.mark)
            return
        since = self.mark if self.more else max(1, self.mark - OVERLAP_MS)
        self.more = False
        got = _dict(call("iris", "chat_events", {"since_ms": since, "tenant_ids": self.tenants},
                         timeout=TOOL_TIMEOUT_S))
        if got.get("error"):
            log.info("CHATOPS events unread (%s)", _source_down(got) or "error")
            return
        out: dict = {}
        evs = [e for e in got.get("events") or [] if isinstance(e, dict)]
        joins = [e for e in evs if e.get("event") == "member_joined"]
        merges = [e for e in evs if e.get("event") == "case_merged"]
        for ev in [e for e in evs if e.get("event") not in ("member_joined", "case_merged")]:
            at = int(ev.get("at_ms") or 0)
            self.mark = max(self.mark, at)
            key = (ev.get("event"), ev.get("tenant_id"), ev.get("case_id"), ev.get("iris_epoch"),
                   ev.get("transition_id") or "")
            if key in self.seen:
                continue
            self.seen[key] = at
            if not self.wanted(ev):
                continue
            if ev.get("event") == "campaign_opened":
                self.listed[(ev.get("tenant_id"), ev.get("case_id"), ev.get("iris_epoch"))] = (
                    int(got.get("now_ms") or at), frozenset(ev.get("member_cases") or []))
            msg = render_event(ev, IRIS)
            for chat_id in edge.chats_for(ev.get("tenant_id"), self.chats):
                out.setdefault(chat_id, []).append(msg)
        merged: dict = {}
        for ev in merges:
            at = int(ev.get("at_ms") or 0)
            self.mark = max(self.mark, at)
            key = ("case_merged", ev.get("tenant_id"), ev.get("case_id"), ev.get("iris_epoch"),
                   ev.get("transition_id") or "")
            if key in self.seen:
                continue
            self.seen[key] = at
            listed = set().union(*[ids for (t, c, _e), (_at, ids) in self.listed.items()
                                   if t == ev.get("tenant_id") and c == ev.get("container")] or [set()])
            if ev.get("case_id") in listed:
                continue
            g = merged.setdefault((ev.get("tenant_id"), ev.get("container")), dict(
                {"tenant_id": ev.get("tenant_id"), "case_id": ev.get("container"), "merged": []},
                **{k: v for k, v in (ev.get("container_name") or {}).items() if k in ("kind", "rule_name",
                                                                                     "campaign_kind")}))
            g["merged"].append({k: ev.get(k) for k in ("case_id", "kind", "rule_name", "campaign_kind", "cause",
                                                       "members") if ev.get(k) is not None})
        for fields in merged.values():
            msg = edge.render("case_merged", fields, IRIS)
            for chat_id in edge.chats_for(fields["tenant_id"], self.chats):
                out.setdefault(chat_id, []).append(msg)
        grew: dict = {}
        for ev in joins:
            at = int(ev.get("at_ms") or 0)
            self.mark = max(self.mark, at)
            umbrella = (ev.get("tenant_id"), ev.get("case_id"), ev.get("iris_epoch"))
            key = ("member_joined", *umbrella, ev.get("member_ref") or "")
            if key in self.seen:
                continue
            self.seen[key] = at
            listed_at, listed = self.listed.get(umbrella, (0, frozenset()))
            cid = int(ev.get("member_case_id") or 0)
            if cid or at <= listed_at:
                continue
            g = grew.setdefault(umbrella, {"tenant_id": umbrella[0], "case_id": umbrella[1], "cases": set(),
                                           "alerts": 0, "campaign_kind": ev.get("campaign_kind")})
            if cid:
                g["cases"].add(cid)
            else:
                g["alerts"] += 1
        for g in grew.values():
            fields = {"tenant_id": g["tenant_id"], "case_id": g["case_id"], "campaign_kind": g["campaign_kind"]}
            if g["cases"]:
                fields["member_cases"] = sorted(g["cases"])
            if g["alerts"]:
                fields["member_alerts"] = g["alerts"]
            msg = edge.render("campaign_grew", fields, IRIS)
            for chat_id in edge.chats_for(g["tenant_id"], self.chats):
                out.setdefault(chat_id, []).append(msg)
        self.more = bool(got.get("more"))
        for k in [k for k, at in self.seen.items() if at < self.mark - SEEN_KEEP_MS]:
            self.seen.pop(k, None)
        for k in [k for k, (at, _) in self.listed.items() if at < self.mark - SEEN_KEEP_MS]:
            self.listed.pop(k, None)
        for chat_id, msgs in out.items():
            self.send(chat_id, edge.join(msgs))
            log.info("CHATOPS notified chat=%s events=%d", chat_id, len(msgs))

    def poll_health(self) -> None:
        now = time.time()
        conds, snap = Health.read(now)
        for cond, change, took in self.health.changes(conds, now, snap):
            log.warning("CHATOPS platform condition=%s %s", cond, change)
            detail = {k: snap[k] for k in DETAIL.get(cond, ()) if k in snap} if change == "raised" else {}
            msg = edge.render("alarm", {"condition": cond, "change": change, "for_s": took, **detail})
            for chat_id in self.platform_chats():
                self.send(chat_id, msg)

    def notify_loop(self) -> None:
        next_health = 0.0
        while True:
            try:
                self.poll_events()
                if time.monotonic() >= next_health:
                    self.poll_health()
                    next_health = time.monotonic() + HEALTH_S
            except Exception:                                     # noqa: BLE001 — logged, polled again
                log.exception("CHATOPS notify pass failed")
                self.more = False
            time.sleep(0 if self.more else POLL_S)

    def answer(self, chat: edge.Chat, name: str, arg) -> edge.Message:
        names = list(chat.tenants)
        if name == "case":
            arg = (arg or "").removeprefix("#")
            if not (arg.isascii() and arg.isdigit() and 0 < int(arg) < 2 ** 63):
                return edge.render("help", {})
            got = _dict(call("iris", "chat_case", {"case_id": int(arg), "tenant_ids": names}, timeout=TOOL_TIMEOUT_S))
            if got.get("absent"):
                return edge.render("no_case", {"case_id": int(arg)})
            down = _source_down(got)
            return edge.render("unavailable", {"source": down}) if down else edge.render("case", got, IRIS)
        if name in ("progress", "cases"):
            return self.progress(chat, name)
        if name == "alerts":
            got = _dict(call("iris", "alert_stats", {"tenant_ids": names, "days": 1}, timeout=TOOL_TIMEOUT_S))
            down = _source_down(got)
            if down:
                return edge.render("unavailable", {"source": down})
            rows = [t for t in got.get("tenants") or [] if isinstance(t, dict)]
            seen = {t.get("tenant_id") for t in rows}
            rows += [{"tenant_id": n, "received": 0} for n in names if n not in seen]
            return edge.join([edge.render("alerts", t) for t in rows])
        if name in ("status", "queue"):
            got = _dict(call("iris", "chat_queue", {"tenant_ids": names}, timeout=TOOL_TIMEOUT_S))
            down = _source_down(got)
            parts = []
            if name == "status" and PLATFORM_TENANT in chat.tenants:
                parts.append(edge.render("platform", Health.read(time.time())[1]))
            if down:
                parts.append(edge.render("unavailable", {"source": down}))
            else:
                parts += [edge.render(name, t) for t in got.get("tenants") or [] if isinstance(t, dict)]
            return edge.join(parts)
        return edge.render("help", {})

    def progress(self, chat: edge.Chat, kind: str = "progress") -> edge.Message:
        """/progress, or /cases (`kind`), for the chat's tenants: one read, the cases Kira works now taken from the
        bridge as `make agent-status` takes them; either asked again within PROGRESS_GAP_S, the chat is told when to
        ask."""
        now = time.monotonic()
        last = self.progress_at.get(chat.chat_id)
        if last is not None and now - last < PROGRESS_GAP_S:
            return edge.render("wait", {"wait_s": int(PROGRESS_GAP_S - (now - last)) + 1})
        self.progress_at[chat.chat_id] = now
        bridge = Bridge.read()
        got = _dict(call("iris", "chat_progress", {"tenant_ids": list(chat.tenants),
                                                   "running": (bridge or {}).get("running_ids") or []},
                         timeout=PROGRESS_TIMEOUT_S))
        down = _source_down(got)
        if down:
            return edge.render("unavailable", {"source": down})
        extra = {"running_unknown": True} if bridge is None else {}
        return edge.join([edge.render(kind, dict(t, **extra), IRIS)
                          for t in got.get("tenants") or [] if isinstance(t, dict)])

    def handle(self, update: dict) -> None:
        got = edge.allowed(update, self.chats)
        if got is None:
            self._unlisted(update)
            return
        chat, uid, text = got
        name, arg = edge.command(text, self.bot_name)
        if name is None:
            return
        now = time.monotonic()
        if now - self.asked.get(uid, -COMMAND_GAP_S) < COMMAND_GAP_S:
            return
        self.asked[uid] = now
        log.info("CHATOPS command=/%s chat=%s user=%s", name if name in COMMANDS else "?", chat.chat_id, uid)
        self.send(chat.chat_id, self.answer(chat, name, arg))

    def _unlisted(self, update: dict) -> None:
        msg = update.get("message") if isinstance(update, dict) else None
        if not isinstance(msg, dict):
            return
        key = (msg["chat"].get("id") if isinstance(msg.get("chat"), dict) else None,
               msg["from"].get("id") if isinstance(msg.get("from"), dict) else None)
        if not all(isinstance(k, int) for k in key):
            return
        if time.monotonic() - self.unlisted.get(key, -UNLISTED_LOG_S) >= UNLISTED_LOG_S:
            self.unlisted[key] = time.monotonic()
            log.info("CHATOPS unlisted chat=%s user=%s — no answer; declare them in telegram-chatops.chats "
                     "to allow", key[0], key[1])

    def command_loop(self) -> None:
        offset = 0
        try:
            pending = self.bot.updates(-1, 0)
            offset = max([u.get("update_id", 0) for u in pending if isinstance(u, dict)] or [-1]) + 1
        except (ApiError, Conflict, RetryAfter) as e:
            log.warning("CHATOPS could not skip the pending updates: %s", e)
        while True:
            try:
                for u in self.bot.updates(offset, LONG_POLL_S):
                    if isinstance(u, dict) and isinstance(u.get("update_id"), int):
                        offset = max(offset, u["update_id"] + 1)
                        self.handle(u)
            except Refused as e:
                log.error("CHATOPS state=refused %s — Telegram no longer accepts the token; commands stop", e)
                return
            except Conflict as e:
                log.error("CHATOPS %s — a webhook is set on this bot or another process polls it; this bot "
                          "only long-polls. Asked again in 60s", e)
                time.sleep(60)
            except RetryAfter as e:
                time.sleep(min(e.seconds, 60) + 1)
            except Exception as e:                                # noqa: BLE001 — logged, asked again
                log.warning("CHATOPS getUpdates failed (%s) — asked again in 10s", type(e).__name__)
                time.sleep(10)


def _idle(reason: str) -> None:
    log.warning("CHATOPS state=disabled reason=%s", reason)
    threading.Event().wait()


def main() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")
    quiet()
    token = secret_env.declared(TOKEN_ENV)
    if not token:
        return _idle("no bot token (telegram-chatops.bot-token is unset)")
    if not TOKEN_SHAPE.fullmatch(token):
        return _idle("telegram-chatops.bot-token is not a bot token's shape")
    chats, problems = edge.parse_chats(os.getenv(CHATS_ENV, ""))
    for p in problems:
        log.warning("CHATOPS %s — left out", p)
    if not chats:
        return _idle("no allowed chat (telegram-chatops.chats declares none)")
    bot = Bot(token)
    while True:
        try:
            me = bot.me()
            break
        except Refused:
            return _idle("Telegram refused the token")
        except (ApiError, Conflict, RetryAfter) as e:
            log.warning("CHATOPS getMe failed (%s) — asked again in 30s", e)
            time.sleep(30)
    ops = ChatOps(bot, chats, str(me.get("username") or ""))
    log.info("CHATOPS state=enabled chats=%d tenants=%s platform_chats=%d iris_link=%s", len(chats),
             ",".join(ops.tenants), len(ops.platform_chats()), "yes" if IRIS else "no")
    try:
        bot.set_commands(edge.BOT_COMMANDS)
    except (ApiError, Conflict, RetryAfter) as e:
        log.warning("CHATOPS setMyCommands skipped (%s)", e)
    for c in chats.values():
        ops.send(c.chat_id, edge.render("started", {"tenant_ids": list(c.tenants),
                                                    "platform": PLATFORM_TENANT in c.tenants}))
    threads = [threading.Thread(target=ops.notify_loop, name="chatops-notify", daemon=True),
               threading.Thread(target=ops.command_loop, name="chatops-commands", daemon=True)]
    for t in threads:
        t.start()
    while all(t.is_alive() for t in threads):
        time.sleep(30)
    log.error("CHATOPS a loop stopped — the process ends so the pod restarts")
    raise SystemExit(1)


if __name__ == "__main__":
    main()
