"""Pydantic-validated parameterized ClickHouse SQL templates, rendered for VERA's `template_query` steps.

The rendered statement runs as an ordinary `ch_sql` step, and its outcome is read by `iris_enrich.retrieval_state`
like every other lake query.
"""
from __future__ import annotations

from datetime import datetime
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from _common.lake_schema import COVERAGE_COLUMNS, EVENT_COLUMNS, NEVER_WRITTEN, PROCESS_COLUMNS
from _common.tenants import valid as _valid_tenant
from agents import account_scope, entity_scope, entity_table

TABLE_COLUMNS: dict[str, frozenset[str]] = {
    "events": frozenset(c for c in EVENT_COLUMNS if c not in NEVER_WRITTEN),
    "processes": frozenset(PROCESS_COLUMNS),
    "coverage": frozenset(COVERAGE_COLUMNS),
}

_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9_.:@/\\-]{1,256}$")
_ASKS_HOST = "hostname = '{entity}'"
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z)?$")


class TemplateSpec(BaseModel):
    """Immutable definition of one parameterized ClickHouse SQL template."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    template_id: str = Field(min_length=1)
    table: Literal["events", "processes", "coverage"]
    description: str = Field(min_length=1)
    columns: tuple[str, ...] = Field(min_length=1)
    output_aliases: tuple[str, ...] = ()
    account_columns: tuple[str, ...] = ()
    sql_body: str = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_schema_columns(self) -> TemplateSpec:
        allowed = TABLE_COLUMNS[self.table]
        invalid = [col for col in self.columns if col not in allowed]
        if invalid:
            raise ValueError(f"template {self.template_id!r} references unknown {self.table} columns: {invalid}")
        return self


SQL_TEMPLATES: dict[str, TemplateSpec] = {
    "host_outbound_connections": TemplateSpec(
        template_id="host_outbound_connections",
        table="events",
        description="Outbound network flows and connection edges originating from hostname or src_ip.",
        columns=(
            "event_id", "time", "hostname", "src_hostname", "src_ip", "src_port",
            "dst_ip", "dst_hostname", "dst_port", "protocol", "direction",
            "app_name", "outcome", "bytes_out", "bytes_in", "rule_id", "process_name", "cmd_line",
        ),
        sql_body=(
            "SELECT event_id, time, hostname, src_ip, src_port, dst_ip, dst_hostname, dst_port, "
            "protocol, direction, app_name, outcome, bytes_out, bytes_in, rule_id, process_name, cmd_line "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR src_ip = '{entity}' OR src_hostname = '{entity}') "
            "AND (ifNull(dst_ip, '') != '' OR ifNull(dst_hostname, '') != '' OR ifNull(dst_port, 0) > 0)"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "host_inbound_connections": TemplateSpec(
        template_id="host_inbound_connections",
        table="events",
        description="Inbound peer connections reaching hostname or dst_ip.",
        columns=(
            "event_id", "time", "hostname", "src_ip", "src_hostname", "src_port",
            "dst_ip", "dst_hostname", "dst_port", "protocol", "direction",
            "app_name", "outcome", "bytes_in", "bytes_out", "rule_id", "user_name",
        ),
        sql_body=(
            "SELECT event_id, time, hostname, src_ip, src_hostname, src_port, dst_ip, dst_hostname, dst_port, "
            "protocol, direction, app_name, outcome, bytes_in, bytes_out, rule_id, user_name "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR dst_ip = '{entity}' OR dst_hostname = '{entity}') "
            "AND ifNull(src_ip, '') != ''"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "host_process_tree": TemplateSpec(
        template_id="host_process_tree",
        table="processes",
        description="Process execution ancestry from {processes} joined on ppid=pid for hostname.",
        columns=(
            "hostname", "process_name", "cmd_line", "pid", "ppid",
            "user_name", "session_id", "max_severity", "rule_id", "first_seen", "last_seen", "event_count",
        ),
        output_aliases=("parent_process_name", "process_pid", "parent_pid"),
        sql_body=(
            "SELECT c.hostname, c.process_name, ifNull(p.process_name, '') AS parent_process_name, "
            "c.cmd_line, c.pid AS process_pid, c.ppid AS parent_pid, c.user_name, "
            "c.session_id, c.max_severity, c.rule_id, c.first_seen, c.last_seen, c.event_count "
            "FROM {processes} AS c "
            "LEFT JOIN {processes} AS p ON c.ppid = p.pid AND c.hostname = p.hostname "
            "WHERE c.hostname = '{entity}'"
            "{proc_time_filter} "
            "ORDER BY c.first_seen DESC "
            "LIMIT {limit}"
        ),
    ),
    "user_auth_timeline": TemplateSpec(
        template_id="user_auth_timeline",
        table="events",
        description="Authentication timeline across user_name, user_key, actor_user, and target_user.",
        account_columns=("user_name", "user_key", "target_user", "actor_user"),
        columns=(
            "event_id", "time", "user_name", "user_key", "actor_user", "target_user",
            "logon_type", "auth_protocol", "src_ip", "src_hostname", "hostname", "dst_ip",
            "outcome", "rule_id", "rule_description", "app_name", "category_uid",
        ),
        sql_body=(
            "SELECT event_id, time, user_name, user_key, actor_user, target_user, "
            "logon_type, auth_protocol, src_ip, src_hostname, hostname, dst_ip, "
            "outcome, rule_id, rule_description, app_name "
            "FROM {events} "
            "WHERE {account} "
            "AND (ifNull(logon_type, '') != '' OR ifNull(auth_protocol, '') != '' "
            "OR category_uid = 3 OR ifNull(rule_id, '') ILIKE '%auth%' "
            "OR ifNull(rule_id, '') ILIKE '%logon%')"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "smb_lateral_sessions": TemplateSpec(
        template_id="smb_lateral_sessions",
        table="events",
        description="SMB lateral sessions (EID 5140/5145, smb-session, or dst_port=445) for host or IP.",
        columns=(
            "event_id", "time", "hostname", "src_ip", "src_hostname", "dst_ip", "dst_hostname",
            "dst_port", "protocol", "app_name", "user_name", "user_key", "target_user",
            "logon_type", "outcome", "rule_id", "file_path", "raw",
        ),
        sql_body=(
            "SELECT event_id, time, hostname, src_ip, src_hostname, dst_ip, dst_hostname, dst_port, "
            "protocol, user_name, user_key, target_user, logon_type, outcome, rule_id, file_path, raw "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR src_ip = '{entity}' OR dst_ip = '{entity}' "
            "OR src_hostname = '{entity}' OR dst_hostname = '{entity}') "
            "AND (dst_port = 445 OR rule_id IN ('win_eid_5140', 'win_eid_5145', 'smb-session') "
            "OR ifNull(app_name, '') ILIKE '%smb%' OR ifNull(protocol, '') = 'smb')"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "web_worker_requests": TemplateSpec(
        template_id="web_worker_requests",
        table="events",
        description="HTTP/web worker requests touching host or IP.",
        columns=(
            "event_id", "time", "hostname", "src_ip", "dst_ip", "dst_hostname", "dst_port",
            "http_method", "url_path", "url_query", "http_status", "http_user_agent",
            "http_referer", "user_name", "process_name", "cmd_line", "rule_id", "outcome",
        ),
        sql_body=(
            "SELECT event_id, time, hostname, src_ip, dst_ip, dst_hostname, dst_port, "
            "http_method, url_path, url_query, http_status, http_user_agent, http_referer, "
            "user_name, process_name, cmd_line, rule_id, outcome "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR dst_ip = '{entity}' OR dst_hostname = '{entity}' "
            "OR src_ip = '{entity}') "
            "AND (ifNull(url_path, '') != '' OR ifNull(http_method, '') != '' OR ifNull(http_status, 0) > 0)"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "service_and_scheduled_tasks": TemplateSpec(
        template_id="service_and_scheduled_tasks",
        table="events",
        description="Service creation and scheduled task persistence activity on host.",
        columns=(
            "event_id", "time", "hostname", "src_hostname", "user_name", "process_name",
            "parent_process_name", "cmd_line", "target_process", "rule_id", "rule_description",
            "reg_key", "file_path", "raw",
        ),
        sql_body=(
            "SELECT event_id, time, hostname, user_name, process_name, parent_process_name, "
            "cmd_line, target_process, rule_id, rule_description, reg_key, file_path, raw "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR src_hostname = '{entity}') "
            "AND (rule_id IN ('win_eid_4697', 'win_eid_4698', 'win_eid_7045', "
            "'win_eid_4699', 'win_eid_4700', 'win_eid_4702') "
            "OR process_name IN ('sc.exe', 'schtasks.exe', 'systemctl', 'systemd', 'service', 'crontab', 'at.exe') "
            "OR ifNull(cmd_line, '') ILIKE '%schtasks%' "
            "OR ifNull(cmd_line, '') ILIKE '%sc create%' "
            "OR ifNull(cmd_line, '') ILIKE '%systemctl%')"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "dns_queries_by_host": TemplateSpec(
        template_id="dns_queries_by_host",
        table="events",
        description="DNS queries issued by host or src_ip.",
        columns=(
            "event_id", "time", "hostname", "src_ip", "dst_ip", "dst_port",
            "dns_query", "process_name", "cmd_line", "app_name", "outcome", "rule_id",
        ),
        sql_body=(
            "SELECT event_id, time, hostname, src_ip, dst_ip, dst_port, dns_query, "
            "process_name, cmd_line, app_name, outcome, rule_id "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR src_ip = '{entity}') "
            "AND (ifNull(dns_query, '') != '' OR dst_port = 53)"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "container_pod_activity": TemplateSpec(
        template_id="container_pod_activity",
        table="events",
        description="Container/pod execution, Kubernetes audit, and runtime alerts for pod or host.",
        columns=(
            "event_id", "time", "hostname", "app_name", "user_name", "user_key",
            "src_ip", "dst_ip", "process_name", "parent_process_name", "cmd_line",
            "file_path", "rule_id", "rule_description", "outcome", "raw",
        ),
        sql_body=(
            "SELECT event_id, time, hostname, app_name, user_name, user_key, src_ip, dst_ip, "
            "process_name, parent_process_name, cmd_line, file_path, rule_id, rule_description, outcome, raw "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR app_name = '{entity}' OR ifNull(raw, '') ILIKE '%{entity}%')"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "privilege_or_rbac_changes": TemplateSpec(
        template_id="privilege_or_rbac_changes",
        table="events",
        description="Privilege escalation, group membership, or Kubernetes RBAC modifications.",
        account_columns=("user_name", "user_key", "target_user", "actor_user"),
        columns=(
            "event_id", "time", "hostname", "app_name", "user_name", "user_key",
            "actor_user", "target_user", "target_domain", "target_uid", "src_ip",
            "outcome", "rule_id", "rule_description", "process_name", "cmd_line", "raw",
        ),
        sql_body=(
            "SELECT event_id, time, hostname, app_name, user_name, user_key, actor_user, target_user, "
            "target_domain, target_uid, src_ip, outcome, rule_id, rule_description, process_name, cmd_line, raw "
            "FROM {events} "
            "WHERE (hostname = '{entity}'{or_account} OR app_name = '{entity}') "
            "AND (ifNull(target_user, '') != '' OR ifNull(rule_id, '') ILIKE '%rbac%' "
            "OR ifNull(rule_id, '') ILIKE '%priv%' OR ifNull(rule_id, '') ILIKE '%sudo%' "
            "OR ifNull(rule_id, '') ILIKE '%group%' OR ifNull(rule_id, '') ILIKE '%role%' "
            "OR ifNull(rule_id, '') IN ('win_eid_4672', 'win_eid_4728', 'win_eid_4732', 'win_eid_4756') "
            "OR process_name IN ('sudo', 'su', 'usermod', 'groupadd', 'net.exe', 'net1.exe', 'kubectl'))"
            "{time_filter} "
            "ORDER BY time DESC "
            "LIMIT {limit}"
        ),
    ),
    "egress_volume_by_host": TemplateSpec(
        template_id="egress_volume_by_host",
        table="events",
        description="Outbound egress bytes_out/bytes_in and flow count aggregated by destination.",
        columns=(
            "hostname", "src_ip", "src_hostname", "dst_ip", "dst_hostname",
            "dst_port", "app_name", "bytes_out", "bytes_in", "time",
        ),
        output_aliases=("total_bytes_out", "total_bytes_in", "flow_count", "first_seen", "last_seen"),
        sql_body=(
            "SELECT dst_ip, dst_hostname, dst_port, app_name, "
            "sum(ifNull(bytes_out, 0)) AS total_bytes_out, "
            "sum(ifNull(bytes_in, 0)) AS total_bytes_in, "
            "count() AS flow_count, "
            "minOrNull(time) AS first_seen, "
            "maxOrNull(time) AS last_seen "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR src_ip = '{entity}' OR src_hostname = '{entity}') "
            "AND (ifNull(bytes_out, 0) > 0 OR ifNull(dst_ip, '') != '' OR ifNull(dst_hostname, '') != '')"
            "{time_filter} "
            "GROUP BY dst_ip, dst_hostname, dst_port, app_name "
            "ORDER BY total_bytes_out DESC, flow_count DESC "
            "LIMIT {limit}"
        ),
    ),
    "stream_liveness_probe": TemplateSpec(
        template_id="stream_liveness_probe",
        table="events",
        description="Verify whether telemetry events exist for hostname, src_ip, or user in window.",
        account_columns=("user_name", "user_key"),
        columns=("hostname", "src_ip", "dst_ip", "user_name", "user_key", "time"),
        output_aliases=("stream_events", "first_seen", "last_seen"),
        sql_body=(
            "SELECT count() AS stream_events, minOrNull(time) AS first_seen, maxOrNull(time) AS last_seen "
            "FROM {events} "
            "WHERE (hostname = '{entity}' OR src_ip = '{entity}' OR dst_ip = '{entity}'{or_account})"
            "{time_filter} "
            "LIMIT {limit}"
        ),
    ),
}


def _normalize_timestamp(raw: str, field_name: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if not _TS_RE.fullmatch(val):
        raise ValueError(f"{field_name} must match YYYY-MM-DD HH:MM:SS or ISO-8601 UTC format")
    base = val.rstrip("Z").replace("T", " ").split(".", 1)[0]
    datetime.strptime(base, "%Y-%m-%d %H:%M:%S")
    return base


class TemplateQueryRequest(BaseModel):
    """Strictly validated parameters for rendering one of `SQL_TEMPLATES`."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    template_id: str
    entity: str
    start_time: str = ""
    end_time: str = ""
    limit: int = Field(default=100, ge=1, le=500)
    alert: dict = Field(default_factory=dict, repr=False)

    @field_validator("tenant_id")
    @classmethod
    def _check_tenant(cls, v: str) -> str:
        if not _valid_tenant(v):
            raise ValueError(f"invalid tenant_id: {v!r}")
        return v

    @field_validator("template_id")
    @classmethod
    def _check_template_id(cls, v: str) -> str:
        if v not in SQL_TEMPLATES:
            raise ValueError(f"unknown template_id: {v!r}")
        return v

    @field_validator("entity")
    @classmethod
    def _check_entity(cls, v: str) -> str:
        if not isinstance(v, str) or not _SAFE_VALUE_RE.fullmatch(v):
            raise ValueError("entity contains disallowed characters or exceeds 256 bytes")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise ValueError("entity contains control characters")
        if v.endswith("\\") or "--" in v or "/*" in v or "*/" in v:
            raise ValueError("entity contains disallowed SQL sequence")
        return v

    @field_validator("start_time")
    @classmethod
    def _check_start_time(cls, v: str) -> str:
        return _normalize_timestamp(v, "start_time")

    @field_validator("end_time")
    @classmethod
    def _check_end_time(cls, v: str) -> str:
        return _normalize_timestamp(v, "end_time")

    @model_validator(mode="after")
    def _check_window_order(self) -> TemplateQueryRequest:
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("start_time must not be after end_time")
        return self


def _account(req: TemplateQueryRequest, spec: TemplateSpec) -> str:
    """`req.entity` asked as an account on the template's account columns, by the one writer of an account's
    clause (`entity_scope.account_predicate`): bound as the case's table binds it (`entity_table.build` over
    `req.alert`), else by its spelling alone. "" when it is one machine's account with nothing to bind it to — a
    template that also asks hosts then asks it as a host only, when the case holds a host of that name or no case
    was given; any other raises: asked by the name alone it would read every machine's account of that name, and
    asked as a host it would return a zero about nothing."""
    table = entity_table.build(req.alert) if req.alert else []
    asked = req.entity.strip().lower()
    held = [e for e in table if asked in {str(a.get("value") or "").lower() for a in [e, *(e.get("aliases") or ())]}]
    entry = next((e for e in held if e.get("kind") == "user"), None)
    scope = entry.get("machine") if entry is not None else account_scope.machine(req.entity)
    clause = entity_scope.account_predicate(spec.account_columns, req.entity, scope, TABLE_COLUMNS["events"])
    as_host = _ASKS_HOST in spec.sql_body and (not table or any(e.get("kind") == "host" for e in held))
    if not clause and not as_host:
        raise ValueError(
            f"entity {req.entity!r} is an account each machine has its own of, and the case names no machine for "
            f"it: this template would read every machine's. Its scope is UNKNOWN — give the key its events carry "
            f"in `user_key` (`<host>\\{req.entity}`)")
    return clause


def _build_time_filter(start_time: str, end_time: str, *, process_table: bool) -> str:
    parts: list[str] = []
    if process_table:
        if start_time:
            parts.append(f"AND c.last_seen >= '{start_time}'")
        if end_time:
            parts.append(f"AND c.first_seen <= '{end_time}'")
    else:
        if start_time:
            parts.append(f"AND time >= '{start_time}'")
        if end_time:
            parts.append(f"AND time <= '{end_time}'")
    return (" " + " ".join(parts)) if parts else ""


def render_template(req: TemplateQueryRequest) -> str:
    """Render a validated `TemplateQueryRequest` into a ClickHouse SQL statement."""
    spec = SQL_TEMPLATES[req.template_id]
    account = _account(req, spec) if spec.account_columns else ""
    safe_entity = req.entity.replace("\\", "\\\\")
    time_filter = _build_time_filter(req.start_time, req.end_time, process_table=False)
    proc_time_filter = _build_time_filter(req.start_time, req.end_time, process_table=True)
    return spec.sql_body.format(
        events="{events}",
        processes="{processes}",
        coverage="{coverage}",
        entity=safe_entity,
        account=account,
        or_account=f" OR {account}" if account else "",
        limit=int(req.limit),
        time_filter=time_filter,
        proc_time_filter=proc_time_filter,
    )


__all__ = [
    "TemplateSpec",
    "SQL_TEMPLATES",
    "TemplateQueryRequest",
    "render_template",
]
