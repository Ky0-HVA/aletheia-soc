FROM python:3.11.18-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd -g 1000 aletheia \
 && useradd  -u 1000 -g 1000 -m -s /sbin/nologin aletheia

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY _common             /app/_common
COPY agents              /app/agents
COPY iceberg_janitor     /app/iceberg_janitor
COPY hunt_engine         /app/hunt_engine
COPY feedback_collector  /app/feedback_collector
COPY cep_iris_bridge     /app/cep_iris_bridge
COPY tora_enricher       /app/tora_enricher
COPY phishing_mcp        /app/phishing_mcp
COPY mcp_common          /app/mcp_common
COPY iris_mcp            /app/iris_mcp
COPY soc_data_mcp        /app/soc_data_mcp
COPY ti_enrich_mcp       /app/ti_enrich_mcp
COPY chatops             /app/chatops
COPY tenant_registry     /app/tenant_registry
COPY s3_collector        /app/s3_collector

RUN python -m agents.content > /app/CONTENT_BASELINE

ARG CODE_SHA=unstamped
RUN echo "$CODE_SHA" > /app/CODE_SHA

RUN chown -R aletheia:aletheia /app
USER aletheia

EXPOSE 8080
CMD ["python", "-m", "agents.tora_agent"]
