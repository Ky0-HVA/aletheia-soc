"""Sync client for the phishing-detection MCP tool, called from VERA's `_node_act`.

Delegates transport and persistent session pooling to `agents.mcp_client` so callers
reuse one streamable-http session instead of reconnecting per URL. Any transport / SDK /
timeout error returns `{"error": ...}` so investigations stay fail-safe.
"""
from __future__ import annotations

import logging
import os
import re
import time

from agents import mcp_client

log = logging.getLogger("aletheia.phishing_tool")

MCP_URL        = os.getenv("PHISHING_MCP_URL",
                           "http://phishing-mcp.aletheia.svc.cluster.local:8080/mcp")
MCP_TIMEOUT_S  = float(os.getenv("PHISHING_MCP_TIMEOUT_S", "10"))
TOTAL_BUDGET_S = float(os.getenv("PHISHING_TOTAL_BUDGET_S", str(MCP_TIMEOUT_S)))
MAX_URLS       = int(os.getenv("PHISHING_MAX_URLS", "3"))
TOOL_NAME      = "check_phishing_url"

_URL_RX = re.compile(r"(?i)\b(?:https?|hxxps?|ftp)[:\[\]]{0,3}//[^\s\"'<>]{1,400}")


def _defang(u: str) -> str:
    return (u.replace("hxxp", "http").replace("hXXp", "http")
             .replace("[:]", ":").replace("[.]", ".").replace("(dot)", ".").rstrip(".,;)]}"))


def extract_urls(*sources, limit: int = MAX_URLS) -> list[str]:
    """Pull URLs (incl. defanged) out of alert fields / free text. Deduped, capped."""
    seen: set[str] = set()
    out: list[str] = []
    for s in sources:
        if not s:
            continue
        for m in _URL_RX.finditer(str(s)):
            u = _defang(m.group(0))
            if u and u not in seen:
                seen.add(u)
                out.append(u)
                if len(out) >= limit:
                    return out
    return out


def check_phishing_url(url: str, *, timeout: float | None = None) -> dict:
    """Blocking phishing assessment via the MCP server. Returns the verdict dict
    ({is_phishing, confidence, threat_indicators, ...}) or {"error": ...}. Never raises."""
    if not url or not isinstance(url, str):
        return {"error": "empty or non-string url"}
    clock = MCP_TIMEOUT_S if timeout is None else float(timeout)
    try:
        mcp_client._ENDPOINTS["phishing"] = MCP_URL
        out = mcp_client.call("phishing", TOOL_NAME, {"url": url}, timeout=clock)
        return out if isinstance(out, dict) else {"result": out}
    except Exception as e:
        log.info("[phishing_tool] MCP call failed (non-fatal): %r", e)
        return {"error": repr(e)}


def check_urls(urls, *, budget_s: float | None = None) -> list[dict]:
    """Score several URLs under one shared time budget; each result carries its `url`. Empty list on no input."""
    items = list(urls or [])
    if not items:
        return []
    total = TOTAL_BUDGET_S if budget_s is None else float(budget_s)
    deadline = time.monotonic() + total
    out: list[dict] = []
    for u in items:
        rem = deadline - time.monotonic()
        if rem <= 0:
            out.append({"url": u, "error": f"phishing_total_budget_exceeded after {total:.1f}s",
                        "error_kind": "mcp_timeout"})
            continue
        out.append({"url": u, **check_phishing_url(u, timeout=min(MCP_TIMEOUT_S, rem))})
    return out
