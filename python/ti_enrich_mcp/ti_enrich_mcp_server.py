"""ti-enrich-mcp — online threat-intel enrichment (VT/OTX/Shodan → ThreatScore) as an MCP tool.

Wraps `tora_enricher.app.enrich_ioc`. This is the ONE server with external egress (the TI
providers over 443) — its NetworkPolicy keeps the existing RFC1918-excluded carve-out. Owns the
VT/OTX/SHODAN keys. Importing the module builds the FastAPI app object too (harmless — uvicorn
is not started); we only serve `enrich_ioc` over MCP here.
"""
import sys

sys.path.insert(0, "/app")

from tora_enricher.app import enrich_ioc      # noqa: E402
from mcp_common.server import run_server       # noqa: E402


def main() -> None:
    run_server("aletheia-ti-enrich", [enrich_ioc])


if __name__ == "__main__":
    main()
