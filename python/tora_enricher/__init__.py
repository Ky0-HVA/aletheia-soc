"""tora_enricher — Threat-Intel enrichment worker (the ONLY egress carve-out).

Air-gap doctrine: every other pod is default-deny egress. This worker alone is
allowed out to VirusTotal / AlienVault OTX / Shodan (netpol carve-out). It
exposes POST /enrich {ioc, ioc_type} → an aggregated ThreatScore, memoised in
Redis so the online lookups are amortised across cases and survive restarts.

Graceful by construction: a provider with no API key is skipped, an offline
network yields verdict "unknown" (score 0) — never an exception on the case path."""
