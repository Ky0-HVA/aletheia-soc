package io.aletheia.soc.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.io.Serializable;
import java.time.Instant;

@JsonIgnoreProperties(ignoreUnknown = true)
public class OCSFEvent implements Serializable {
    public String  tenant_id;
    public String  org_id;
    public String  event_id;
    public Instant time;

    public Instant ingest_ts;
    public Long    category_uid;
    public Long    class_uid;
    public Long    activity_id;
    public Long    severity_id;
    public String  src_ip;
    public String  dst_ip;
    public String  hostname;

    public String  fqdn;
    public String  user_name;
    public String  rule_id;
    public String  rule_description;

    public String  process_name;
    public String  process_pid;
    public String  parent_pid;
    public String  parent_process_name;
    public String  cmd_line;
    public String  session_id;

    public String  http_method;
    public String  url_path;
    public String  url_query;
    public String  http_referer;
    public String  http_user_agent;

    public String  reg_key;
    public String  reg_value;
    public String  file_path;
    public String  image_loaded;
    public String  dns_query;
    public String  wmi_target;

    public Long    dst_port;
    public Long    src_port;
    public String  protocol;

    public String[] indicators;

    public String  actor_user;
    public String  actor_domain;
    public String  actor_uid;
    public String  target_user;
    public String  target_domain;
    public String  target_uid;
    public String  logon_type;
    public String  auth_protocol;
    public String  src_hostname;
    public String  dst_hostname;
    public String  direction;
    public String  device_vendor;
    public String  device_product;
    public String  device_name;
    public String  outcome;
    public Long    http_status;
    public String  process_hash;
    public String  file_hash;
    public String  process_path;
    public String  original_file_name;
    public String  parent_cmd_line;
    public String  app_name;
    public Long    bytes_in;
    public Long    bytes_out;

    public String   user_key;
    public String   user_key_basis;
    public String   session_issuer;
    public String[] obs_ip;
    public String[] obs_hostname;
    public String[] obs_url;
    public String[] obs_hash;
    public String[] obs_email;

    public String   device_ip;

    public String   correlation_uid;

    public Long     duration;
    public String   target_process;

    public String   src_uid;

    public String  raw;
}
