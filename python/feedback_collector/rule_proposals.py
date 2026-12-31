"""HITL detection-engineering: an agent PROPOSES a Sigma rule, a human APPROVES it before it can fire.

The queue lived in the `.aletheia-sigma-rules` registry, an OpenSearch index, and approval pushed the rule into
OpenSearch Security Analytics. Both went with OpenSearch. Until the rule lifecycle has its schema
in knowledge-postgres (OSR-1, step 1) and an approved rule reaches the Flink rule set through the signed content
bundle (OSR-1, step 3), there is no queue to file a proposal in and nothing an approval could make live. So every
proposal endpoint (`/propose-detection`, `/detection-proposals`, `/detection-proposals/{id}/review`) answers 503 with
this one reason, and VERA records the refusal on its ledger as a named skip (`vera_agent._submit_proposed_detection`).
Nothing is queued in the meantime: an agent's proposal is inert, and losing it costs a suggestion, never a detection.
"""
from __future__ import annotations

UNAVAILABLE = "rule lifecycle moves to PostgreSQL with OSR-1"
