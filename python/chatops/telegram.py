"""Telegram's Bot API over HTTPS, by long polling (`getUpdates`): the bot asks, nothing reaches it from outside,
so it has no Service and never sets a webhook.

The token is part of every request path, so it is kept out of every log line: httpx's request log is held at
WARNING (`quiet`) and every error text passes `_redact`.
"""
from __future__ import annotations

import logging
import re
import time

import httpx

from chatops.edge import Message

log = logging.getLogger("aletheia.chatops.telegram")

API = "https://api.telegram.org"
TOKEN_SHAPE = re.compile(r"\d{5,16}:[A-Za-z0-9_-]{30,64}")
_SEND_TRIES = 3
PART_GAP_S = 3.1


class Refused(Exception):
    """Telegram refused the token (401/404): nothing more can be sent or asked."""


class Conflict(Exception):
    """409: a webhook is set on this bot, or another process polls it."""


class RetryAfter(Exception):
    def __init__(self, seconds: int):
        super().__init__(f"retry after {seconds}s")
        self.seconds = seconds


class ApiError(Exception):
    """Any other refusal or transport failure; the text is redacted."""


def quiet() -> None:
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


class Bot:
    def __init__(self, token: str, client: httpx.Client | None = None):
        if not TOKEN_SHAPE.fullmatch(str(token or "")):
            raise ValueError("not a Telegram bot token")
        self._token = token
        self._http = client or httpx.Client(base_url=f"{API}/bot{token}/",
                                            timeout=httpx.Timeout(10.0, read=70.0))

    def _redact(self, text) -> str:
        return str(text).replace(self._token, "<token>")

    def _call(self, method: str, payload: dict) -> object:
        try:
            r = self._http.post(method, json=payload)
        except httpx.HTTPError as e:
            raise ApiError(self._redact(f"{method}: {type(e).__name__}: {e}")) from None
        try:
            body = r.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        if r.status_code in (401, 404):
            raise Refused(f"{method}: HTTP {r.status_code}")
        if r.status_code == 409:
            raise Conflict(f"{method}: {self._redact(body.get('description') or 'conflict')}")
        if r.status_code == 429:
            raise RetryAfter(int((body.get("parameters") or {}).get("retry_after") or 5))
        if r.status_code != 200 or not body.get("ok"):
            raise ApiError(self._redact(f"{method}: HTTP {r.status_code} {body.get('description') or ''}"))
        return body.get("result")

    def me(self) -> dict:
        got = self._call("getMe", {})
        return got if isinstance(got, dict) else {}

    def updates(self, offset: int, wait_s: int) -> list:
        got = self._call("getUpdates", {"offset": int(offset), "timeout": int(wait_s), "allowed_updates": ["message"]})
        return got if isinstance(got, list) else []

    def _send_part(self, chat_id: int, part: str, entities: list) -> None:
        payload = {"chat_id": chat_id, "text": part, "disable_web_page_preview": True}
        if entities:
            payload["entities"] = entities
        for attempt in range(1, _SEND_TRIES + 1):
            try:
                self._call("sendMessage", payload)
                return
            except RetryAfter as e:
                if attempt == _SEND_TRIES:
                    raise ApiError(f"sendMessage: still rate-limited after {attempt} tries") from None
                time.sleep(min(e.seconds, 60) + 1)
            except ApiError as e:
                if "entities" in payload and "HTTP 400" in str(e):
                    log.warning("CHATOPS sendMessage entity fallback (%s)", e)
                    payload.pop("entities", None)
                    self._call("sendMessage", payload)
                    return
                raise

    def send(self, chat_id: int, message: Message) -> None:
        """`message` to one chat, in as many parts as Telegram's limit needs, PART_GAP_S apart. Rich MessageEntity
        formatting with automatic plain-text fallback on HTTP 400, no link preview."""
        if not isinstance(message, Message):
            raise TypeError("a chat is sent only what chatops.edge.render built")
        for i, (part, entities) in enumerate(message.rich_parts()):
            if i:
                time.sleep(PART_GAP_S)
            self._send_part(int(chat_id), part, entities)

    def set_commands(self, commands: tuple) -> None:
        """Register the bot's slash-command menu via `setMyCommands`."""
        rows = [{"command": str(cmd), "description": str(desc)} for cmd, desc in commands]
        self._call("setMyCommands", {"commands": rows})
