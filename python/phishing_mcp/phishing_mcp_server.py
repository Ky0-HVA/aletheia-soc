"""Aletheia — Phishing-URL Detection MCP server.

A standalone Model-Context-Protocol server exposing ONE tool, `check_phishing_url`,
for the Kira/TORA/VERA triad to call during triage. Air-gapped by design: the
inference is fully local (no outbound lookups), so it is safe to run inside the
`aletheia` namespace with the default-deny NetworkPolicy.

Transport is selectable via MCP_TRANSPORT:
  * `stdio`           — local dev / `mcp dev` (default)
  * `streamable-http` — the k8s Deployment (agents connect to http://phishing-mcp:8080/mcp)

The verdict is LEXICAL: no image model exists yet, and a stand-in score must not move a verdict.
Everything else (schema, validation, structured output, error handling, transport) is production-shaped.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("aletheia.phishing_mcp")

PHISH_THRESHOLD = float(os.getenv("PHISH_THRESHOLD", "0.60"))
MAX_URL_LEN     = int(os.getenv("PHISH_MAX_URL_LEN", "2048"))
MODEL_VERSION   = os.getenv("PHISH_MODEL_VERSION", "lexical-0.2.0")

_SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "country", "kim",
    "work", "click", "link", "review", "loan", "date", "racing", "stream", "gdn",
}
_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "rebrand.ly", "shorturl.at",
}
_BRANDS = {
    "paypal": "paypal.com", "microsoft": "microsoft.com", "office365": "office.com",
    "apple": "apple.com", "icloud": "icloud.com", "google": "google.com",
    "amazon": "amazon.com", "netflix": "netflix.com", "facebook": "facebook.com",
    "instagram": "instagram.com", "linkedin": "linkedin.com", "dhl": "dhl.com",
    "fedex": "fedex.com", "chase": "chase.com", "wellsfargo": "wellsfargo.com",
    "coinbase": "coinbase.com", "binance": "binance.com", "docusign": "docusign.com",
}
_CREDENTIAL_KEYWORDS = re.compile(
    r"(?i)\b(login|log-?in|signin|sign-?on|verify|verification|secure|account|update|"
    r"confirm|webscr|banking|password|passwd|credential|invoice|billing|unlock|suspend)\b"
)
_HEX_HOST = re.compile(r"(?i)^(?:[0-9a-f]{2}[.\-]?){6,}$")


class PhishingVerdict(BaseModel):
    """Structured tool output — mirrors the SOC alert contract."""
    url: str = Field(description="The URL that was assessed (echoed for traceability).")
    is_phishing: bool = Field(description="True when confidence >= the decision threshold.")
    confidence: float = Field(ge=0.0, le=1.0, description="Calibrated phishing likelihood [0,1].")
    threat_indicators: list[str] = Field(
        default_factory=list,
        description="Human-readable signals that fired (explainability for the analyst).",
    )
    model_version: str = Field(default=MODEL_VERSION, description="Detector version for audit.")


def _extract_features(url: str) -> tuple[dict, list[str]]:
    parts = urlsplit(url.strip())
    scheme = (parts.scheme or "").lower()
    netloc = parts.netloc or ""
    userinfo, _, hostport = netloc.rpartition("@")
    host = (parts.hostname or hostport.split(":")[0] or "").lower()
    port = parts.port
    path_q = f"{parts.path}?{parts.query}" if parts.query else parts.path
    labels = host.split(".") if host else []
    tld = labels[-1] if len(labels) >= 2 else ""

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    indicators: list[str] = []
    f: dict[str, float] = {}

    if scheme in ("data", "javascript", "vbscript"):
        f["dangerous_scheme"] = 1.0
        indicators.append(f"Dangerous URI scheme: {scheme}:")
    if is_ip:
        f["ip_literal"] = 1.0
        indicators.append("IP-literal host (no domain name)")
    if userinfo:
        f["userinfo"] = 1.0
        indicators.append("Embedded credentials / '@' in the authority (obfuscation)")
    if host.startswith("xn--") or ".xn--" in host:
        f["punycode"] = 1.0
        indicators.append("Punycode / possible homoglyph domain (xn--)")
    if tld in _SUSPICIOUS_TLDS:
        f["suspicious_tld"] = 1.0
        indicators.append(f"High-risk TLD: .{tld}")
    if host in _URL_SHORTENERS:
        f["shortener"] = 1.0
        indicators.append("Known URL shortener (destination hidden)")
    n_sub = max(0, len(labels) - 2)
    if n_sub >= 4:
        f["many_subdomains"] = 1.0
        indicators.append(f"Excessive subdomains ({n_sub})")
    if port is not None and port not in (80, 443):
        f["nonstandard_port"] = 1.0
        indicators.append(f"Non-standard port: {port}")
    if len(url) > 75:
        f["overlong"] = 1.0
        indicators.append(f"Overlong URL ({len(url)} chars)")
    if host and (_HEX_HOST.match(host) or host.count("-") >= 4):
        f["obfuscated_host"] = 1.0
        indicators.append("Hex/hyphen-heavy host (obfuscation)")

    kw = set(m.group(0).lower() for m in _CREDENTIAL_KEYWORDS.finditer(path_q or ""))
    if kw:
        f["credential_keywords"] = min(1.0, 0.4 * len(kw))
        indicators.append(f"Credential-harvest keywords in path/query: {', '.join(sorted(kw))}")

    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
    text = netloc.lower() + path_q.lower()
    for token, legit in _BRANDS.items():
        if re.search(rf"(?<![a-z0-9]){re.escape(token)}", text) and registrable != legit:
            f["brand_lookalike"] = 1.0
            indicators.append(f"Brand look-alike: '{token}' outside the legitimate domain "
                              f"(host={host or '?'}, expected {legit})")
            break

    return f, indicators


_WEIGHTS = {
    "dangerous_scheme": 0.60, "ip_literal": 0.35, "userinfo": 0.35, "punycode": 0.25,
    "brand_lookalike": 0.45, "suspicious_tld": 0.18, "credential_keywords": 0.25,
    "shortener": 0.12, "many_subdomains": 0.12, "nonstandard_port": 0.10,
    "overlong": 0.06, "obfuscated_host": 0.14,
}


def assess_url(url: str) -> PhishingVerdict:
    """Pure, side-effect-free assessment — importable + unit-testable without the MCP SDK."""
    features, indicators = _extract_features(url)
    confidence = round(min(1.0, sum(_WEIGHTS.get(k, 0.0) * v for k, v in features.items())), 4)
    return PhishingVerdict(
        url=url, is_phishing=confidence >= PHISH_THRESHOLD,
        confidence=confidence, threat_indicators=indicators,
    )


def check_phishing_url(url: str) -> PhishingVerdict:
    """Assess whether a URL is a phishing / credential-harvesting page.

    Args:
        url: The absolute URL to assess (http/https; defanged forms are tolerated).

    Returns:
        PhishingVerdict with is_phishing, confidence [0,1] and the threat_indicators
        that fired (explainable for the analyst).

    Raises:
        ValueError: the input is empty, non-string or exceeds the size guard.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("`url` must be a non-empty string")
    if len(url) > MAX_URL_LEN:
        raise ValueError(f"`url` exceeds {MAX_URL_LEN} chars (size guard)")
    try:
        verdict = assess_url(url)
    except ValueError:
        raise
    except Exception as e:
        fp = hashlib.sha256(url.encode("utf-8", "ignore")).hexdigest()[:12]
        log.exception("[phishing] inference failed url_fp=%s: %r", fp, e)
        raise ValueError("internal inference error") from e
    log.info("[phishing] is_phishing=%s confidence=%.3f indicators=%d",
             verdict.is_phishing, verdict.confidence, len(verdict.threat_indicators))
    return verdict


try:
    from mcp.server.fastmcp import FastMCP
    _HAVE_MCP = True
except ImportError:  # pragma: no cover — SDK absent in the offline unit-test env
    _HAVE_MCP = False


def build_server():
    if not _HAVE_MCP:
        raise RuntimeError("the `mcp` SDK is not installed — add `mcp>=1.2.0` to requirements.txt")
    server = FastMCP(
        "aletheia-phishing",
        host=os.getenv("MCP_HOST", "0.0.0.0"),
        port=int(os.getenv("MCP_PORT", "8080")),
    )
    server.tool()(check_phishing_url)
    return server


def main() -> None:
    transport = os.getenv("MCP_TRANSPORT", "stdio")
    log.info("[phishing] starting MCP server transport=%s model=%s", transport, MODEL_VERSION)
    build_server().run(transport=transport)


if __name__ == "__main__":
    main()
