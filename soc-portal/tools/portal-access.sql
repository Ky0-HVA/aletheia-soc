-- Fresh installation only. Pre-provision three new accounts with independent random credentials.
-- portal_view_definer must have HOST NONE from creation. Never repurpose an existing user or role.
-- Stop on any error. Review existing grants separately before upgrading a previous installation.
CREATE TABLE soc_state.portal_access
(
    at DateTime64(6, 'UTC') DEFAULT now64(6),
    id UUID DEFAULT generateUUIDv4(),
    kind Enum8('tenant'=1, 'no_tenant'=2, 'gap'=3),
    tenant_id LowCardinality(String),
    payload String,
    CONSTRAINT in_scope CHECK (kind = 'tenant' AND tenant_id = 'lab') OR (kind != 'tenant' AND tenant_id = '')
)
ENGINE = MergeTree PARTITION BY toYYYYMM(at) ORDER BY (at, id)
TTL toDateTime(at) + INTERVAL 366 DAY;

CREATE ROLE portal_audit_role;
GRANT SELECT, INSERT ON soc_state.portal_access TO portal_audit_role;
GRANT portal_audit_role TO portal_audit;
ALTER USER portal_audit DEFAULT ROLE portal_audit_role;

-- Non-login SELECT-only definer for lab-only views. Avoids row policies that affect existing accounts.
ALTER USER portal_view_definer HOST NONE;
ALTER USER portal_view_definer DEFAULT ROLE NONE;
GRANT SELECT ON soc_state.case_alert TO portal_view_definer;
GRANT SELECT ON soc_state.case_verdicts TO portal_view_definer;
GRANT SELECT ON soc_state.case_transitions TO portal_view_definer;
GRANT SELECT ON soc_state.case_links TO portal_view_definer;
GRANT SELECT ON soc_state.case_members TO portal_view_definer;

-- Lab-only SQL SECURITY DEFINER views. ClickHouse views disallow caller-side FINAL (ILLEGAL_FINAL),
-- so ReplacingMergeTree tables expose separate non-FINAL and FINAL views for exact query semantics.
CREATE VIEW soc_state.portal_lab_case_alert
  DEFINER = portal_view_definer SQL SECURITY DEFINER AS
  SELECT * FROM soc_state.case_alert WHERE tenant_id = 'lab';

CREATE VIEW soc_state.portal_lab_case_alert_final
  DEFINER = portal_view_definer SQL SECURITY DEFINER AS
  SELECT * FROM soc_state.case_alert FINAL WHERE tenant_id = 'lab';

CREATE VIEW soc_state.portal_lab_case_members
  DEFINER = portal_view_definer SQL SECURITY DEFINER AS
  SELECT * FROM soc_state.case_members WHERE tenant_id = 'lab';

CREATE VIEW soc_state.portal_lab_case_members_final
  DEFINER = portal_view_definer SQL SECURITY DEFINER AS
  SELECT * FROM soc_state.case_members FINAL WHERE tenant_id = 'lab';

CREATE VIEW soc_state.portal_lab_case_verdicts
  DEFINER = portal_view_definer SQL SECURITY DEFINER AS
  SELECT * FROM soc_state.case_verdicts WHERE tenant_id = 'lab';

CREATE VIEW soc_state.portal_lab_case_transitions
  DEFINER = portal_view_definer SQL SECURITY DEFINER AS
  SELECT * FROM soc_state.case_transitions WHERE tenant_id = 'lab';

CREATE VIEW soc_state.portal_lab_case_links
  DEFINER = portal_view_definer SQL SECURITY DEFINER AS
  SELECT * FROM soc_state.case_links WHERE tenant_id = 'lab';

-- Separate case reads from the audit writer. Neither account is an agent writer,
-- and portal_reader has SELECT only on the lab-scoped views (never on base tables).
CREATE ROLE portal_reader_role;
GRANT SELECT ON soc_state.portal_lab_case_alert TO portal_reader_role;
GRANT SELECT ON soc_state.portal_lab_case_alert_final TO portal_reader_role;
GRANT SELECT ON soc_state.portal_lab_case_members TO portal_reader_role;
GRANT SELECT ON soc_state.portal_lab_case_members_final TO portal_reader_role;
GRANT SELECT ON soc_state.portal_lab_case_verdicts TO portal_reader_role;
GRANT SELECT ON soc_state.portal_lab_case_transitions TO portal_reader_role;
GRANT SELECT ON soc_state.portal_lab_case_links TO portal_reader_role;
GRANT portal_reader_role TO portal_reader;
ALTER USER portal_reader DEFAULT ROLE portal_reader_role;
