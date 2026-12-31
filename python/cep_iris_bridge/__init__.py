"""cep_iris_bridge — the Kafka→IRIS dispatcher.

Consumes detection topics (soc-cep-alerts / soc-sigma-alerts / soc-threat-scores),
enriches each alert (TI · threat-score · entity-graph · UEBA), asks TORA to
triage, and on ESCALATE opens a DFIR-IRIS case + dispatches Kira. Graceful:
runs without Kafka/Redis/IRIS reachable (logs + retries), never hard-crashes."""
