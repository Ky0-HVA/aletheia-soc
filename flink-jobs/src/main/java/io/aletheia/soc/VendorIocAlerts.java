package io.aletheia.soc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.apache.flink.api.connector.sink2.Sink;
import org.apache.flink.connector.base.DeliveryGuarantee;
import org.apache.flink.connector.kafka.sink.KafkaRecordSerializationSchema;
import org.apache.flink.connector.kafka.sink.KafkaSink;
import org.apache.flink.streaming.api.datastream.DataStream;
import org.apache.flink.util.ParameterTool;
import org.apache.kafka.clients.producer.ProducerRecord;

import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

public final class VendorIocAlerts {
    private VendorIocAlerts() {}

    static final ObjectMapper M = new ObjectMapper();
    public static final String VENDOR = "vendor";
    public static final String TI = "ti";
    static final String TI_RULE = "ioc-match:ipv4-addr";

    private static final Set<String> RULE_IS_DETECTION = Set.of("crowdstrike", "wazuh");

    public static final class Settings implements Serializable {
        private static final long serialVersionUID = 1L;
        public boolean enabled = true;
        public String sigmaTopic = "soc-sigma-alerts";
        public String tiTopic = "soc-ti-alerts";
        public String iocFile = "/etc/aletheia/offline-ioc-list.txt";

        public String overridesFile;
        public long minSeverity = 4;

        public long maxEventAgeSeconds = 259_200;

        public long ruleCap = 200;

        public long channelCap = 1000;

        public long repeatDirect = 20;

        public long refreshSeconds = 900;

        public long windowSeconds = 3600;

        public static Settings from(ParameterTool p, String iocFile, String overridesFile) {
            Settings s = new Settings();
            s.enabled = !"off".equalsIgnoreCase(p.get("vendor-ioc", "on"));
            s.sigmaTopic = p.get("sigma-alerts-topic", s.sigmaTopic);
            s.tiTopic = p.get("ti-alerts-topic", s.tiTopic);
            s.iocFile = iocFile;
            s.overridesFile = overridesFile;
            s.minSeverity = p.getLong("vendor-min-severity", s.minSeverity);
            s.maxEventAgeSeconds = p.getLong("vendor-max-event-age-s", s.maxEventAgeSeconds);
            s.ruleCap = p.getLong("alert-rule-cap", s.ruleCap);
            s.channelCap = p.getLong("alert-channel-cap", s.channelCap);
            s.repeatDirect = p.getLong("alert-repeat-direct", s.repeatDirect);
            s.refreshSeconds = p.getLong("alert-refresh-s", s.refreshSeconds);
            s.windowSeconds = p.getLong("vendor-window-s", s.windowSeconds);
            if (s.refreshSeconds <= 0 || s.windowSeconds < 2 * s.refreshSeconds) {
                throw new IllegalArgumentException("alert-refresh-s must be positive and at most half of vendor-window-s: "
                    + s.refreshSeconds + ", " + s.windowSeconds);
            }
            return s;
        }
    }

    public static class Candidate implements Serializable {
        public String tenant;
        public String channel;
        public String topic;
        public String ruleId;

        public String scope = "";
        public int severity;

        public String detail = "";
        public String docId;

        public long arrivedMs;

        public String windowKey = "";
        public String alert;

        public Candidate() {}
    }

    public static class OutAlert implements Serializable {
        public String topic;
        public String key;
        public String value;

        public OutAlert() {}

        public OutAlert(String topic, String key, String value) {
            this.topic = topic;
            this.key = key;
            this.value = value;
        }
    }

    public static void wire(DataStream<WireEvent> records, Sink<OutAlert> sink, Settings s) {
        records
            .process(new VendorIocMatcher(s))
            .name("vendor-ioc-match")
            .uid("threat-score-vendor-ioc-match")
            .keyBy(c -> c.tenant)
            .process(new AlertGate(s))
            .name("vendor-ioc-gate")
            .uid("threat-score-vendor-ioc-gate")
            .sinkTo(sink)
            .name("vendor-ioc-alerts-sink")
            .uid("threat-score-vendor-ioc-sink");
    }

    private static final class Routed implements KafkaRecordSerializationSchema<OutAlert> {
        private static final long serialVersionUID = 1L;

        @Override
        public ProducerRecord<byte[], byte[]> serialize(OutAlert a, KafkaSinkContext context, Long timestamp) {
            return new ProducerRecord<>(a.topic, a.key.getBytes(StandardCharsets.UTF_8),
                                        a.value.getBytes(StandardCharsets.UTF_8));
        }
    }

    public static KafkaSink<OutAlert> buildSink(String bootstrap, Properties kafkaProps, String txPrefix) {
        return KafkaSink.<OutAlert>builder()
            .setBootstrapServers(bootstrap)
            .setRecordSerializer(new Routed())
            .setDeliveryGuarantee(DeliveryGuarantee.AT_LEAST_ONCE)
            .setKafkaProducerConfig(kafkaProps)
            .setTransactionalIdPrefix(txPrefix)
            .build();
    }

    static boolean said(JsonNode n) {
        if (n == null || n.isNull() || n.isMissingNode()) return false;
        if (n.isTextual()) return !n.asText().isEmpty();
        if (n.isNumber()) return n.asDouble() != 0;
        if (n.isBoolean()) return n.asBoolean();
        return !n.isContainerNode() || n.size() > 0;
    }

    private static String text(JsonNode n) {
        return said(n) ? n.asText().strip() : "";
    }

    private static String detailText(String key, JsonNode n) {
        if (n != null && n.isNumber() && ("class_uid".equals(key) || "activity_id".equals(key))) {
            return n.asText().strip();
        }
        return text(n);
    }

    static String tenant(ObjectNode src) {
        return text(src.get("tenant_id"));
    }

    static long severity(ObjectNode src) {
        JsonNode n = src.get("severity_id");
        if (n == null) return 0;
        if (n.isNumber()) return n.asLong();
        try {
            return n.isTextual() ? Long.parseLong(n.asText().strip()) : 0;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    static String matchedIoc(ObjectNode src, IocList iocs) {
        for (String field : new String[] {"dst_ip", "src_ip"}) {
            JsonNode n = src.get(field);
            if (n != null && n.isTextual() && iocs.contains(n.asText())) return n.asText();
        }
        return null;
    }

    private static JsonNode orNested(ObjectNode src, String field, String obj, String nested) {
        JsonNode top = src.get(field);
        if (said(top)) return top;
        JsonNode o = src.get(obj);
        return o != null && o.isObject() ? o.get(nested) : null;
    }

    static void putEntities(ObjectNode alert, ObjectNode src) {
        alert.set("user_name", orNested(src, "user_name", "user", "name"));
        alert.set("user_key", src.get("user_key"));
        alert.set("user_key_basis", src.get("user_key_basis"));
        alert.set("hostname", orNested(src, "hostname", "device", "hostname"));
        alert.set("src_ip", orNested(src, "src_ip", "src_endpoint", "ip"));
        alert.set("dst_ip", orNested(src, "dst_ip", "dst_endpoint", "ip"));
        alert.set("src_uid", src.get("src_uid"));
    }

    private static ObjectNode stamped(ObjectNode src) {
        JsonNode al = src.get("aletheia");
        return al != null && al.isObject() ? (ObjectNode) al : M.createObjectNode();
    }

    static String vendor(ObjectNode src) {
        JsonNode v = stamped(src).get("vendor");
        return said(v) ? v.asText() : "unknown";
    }

    static ObjectNode vendorAlert(ObjectNode src, String tenant, long minSeverity) {
        String vendor = vendor(src);
        ObjectNode a = M.createObjectNode();
        a.put("alert_type", "VENDOR_ALERT");
        a.put("rule_id", "vendor-verdict:" + vendor);
        a.put("rule_name", "High-severity " + vendor + " event");
        a.put("tenant_id", tenant);
        if (src.has("severity_id")) a.set("severity_id", src.get("severity_id")); else a.put("severity_id", minSeverity);
        a.set("class_uid", src.get("class_uid"));
        putEntities(a, src);
        a.set("event_time", src.get("time"));
        ObjectNode al = a.putObject("aletheia");
        al.put("detection_pillar", "vendor_verdict");
        al.put("vendor", vendor);
        al.set("product", stamped(src).get("product"));
        a.set("_raw", src);
        return a;
    }

    static ObjectNode tiAlert(ObjectNode src, String tenant, String matched) {
        ObjectNode a = M.createObjectNode();
        a.put("alert_type", "TI_IOC_MATCH");
        a.put("rule_id", TI_RULE);
        a.put("rule_name", "IOC match: " + matched);
        a.put("tenant_id", tenant);
        a.put("severity_id", Math.max(severity(src), 4));
        a.set("class_uid", src.get("class_uid"));
        putEntities(a, src);
        a.set("event_time", src.get("time"));
        ObjectNode al = a.putObject("aletheia");
        al.put("detection_pillar", "threat_intel");
        al.put("ioc", matched);
        a.set("_raw", src);
        return a;
    }

    static final Set<String> SAYS = Set.of("class_uid", "activity_id", "severity_id", "rule_id", "app_name",
        "process_name", "process_path", "original_file_name", "process_hash", "cmd_line", "parent_process_name",
        "parent_cmd_line", "target_process", "file_path", "file_hash", "image_loaded", "reg_key", "reg_value",
        "wmi_target", "dns_query", "http_method", "http_status", "http_referer", "http_user_agent", "url_path",
        "url_query", "dst_port", "protocol", "direction", "src_hostname", "dst_hostname", "actor_user", "actor_domain",
        "target_user", "target_domain", "logon_type", "auth_protocol", "outcome", "device_vendor", "device_product",
        "device_name", "device_ip", "actor_uid", "target_uid", "session_issuer", "indicators", "obs_ip", "obs_hostname", "obs_url", "obs_hash", "obs_email");

    static final Set<String> PASSES = Set.of("time", "ingest_ts", "event_id", "raw", "session_id", "correlation_uid",
        "process_pid", "parent_pid", "src_port", "bytes_in", "bytes_out", "duration", "tenant_id", "org_id",
        "category_uid", "fqdn", "rule_description", "user_key_basis", "user_name", "user_key", "hostname", "src_ip", "dst_ip", "src_uid");

    private static final Pattern CLOCK = Pattern.compile("\\d{4}-\\d{2}-\\d{2}|\\d{1,2}:\\d{2}:\\d{2}(?:[.,]\\d+)?");

    private static final Pattern OWN = Pattern.compile("(?i)(cve-\\d{4}-\\d+)|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
        + "|0x[0-9a-f]+|\\b(?=[a-f]*\\d)[0-9a-f]{8,}\\b|\\d+");

    static String detail(String channel, String scope, ObjectNode src, ObjectNode alert) {
        StringBuilder b = new StringBuilder(channel).append('\u001e').append(scope).append('\u001e')
            .append(fullHost(src, text(alert.get("hostname")).toLowerCase(Locale.ROOT)));
        for (String k : new String[] {"user_name", "user_key", "src_ip", "dst_ip", "src_uid"}) {
            b.append('\u001e').append(text(alert.get(k)));
        }
        for (String k : new TreeSet<>(SAYS)) {
            JsonNode v = src.get(k);
            b.append('\u001e').append(v == null ? "" : v.isContainerNode() ? v.toString() : detailText(k, v));
        }
        b.append('\u001e').append(CLOCK.matcher(text(src.get("rule_description"))).replaceAll("#"));
        JsonNode raw = src.get("raw");
        String record = raw == null ? "" : raw.isContainerNode() ? raw.toString() : text(raw);
        b.append('\u001e').append(OWN.matcher(record).replaceAll(m -> m.group(1) != null ? m.group(1) : "#"));
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(b.toString().getBytes(StandardCharsets.UTF_8));
            return channel + "|" + HexFormat.of().formatHex(d, 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String label(String host) {
        int dot = host.indexOf('.');
        return dot < 0 ? host : host.substring(0, dot);
    }

    private static boolean digits(String s) {
        return !s.isEmpty() && s.chars().allMatch(Character::isDigit);
    }

    private static boolean agentHost(String vendor, ObjectNode src, String host) {
        if ("crowdstrike".equals(vendor)) return true;
        JsonNode agent = src.get("agent");
        String name = agent != null && agent.isObject() ? label(text(agent.get("name")).toLowerCase(Locale.ROOT)) : "";
        return !text(src.get("device_ip")).isEmpty() || (!name.isEmpty() && name.equals(label(host)));
    }

    private static final Set<String> RATED_BY_RELAY = Set.of("webproxy", "iis", "sharepoint_uls");

    private static String relayRule(ObjectNode src, String host) {
        JsonNode relay = stamped(src).path("wazuh_relay");
        return label(text(relay.get("agent_name")).toLowerCase(Locale.ROOT)).equals(label(host))
            ? text(relay.path("verdict").get("rule_id")) : "";
    }

    private static ObjectNode vendorRecord(ObjectNode src) {
        JsonNode raw = src.get("raw");
        if (raw != null && raw.isTextual() && raw.asText().stripLeading().startsWith("{")) {
            try {
                raw = M.readTree(raw.asText());
            } catch (java.io.IOException e) {
                raw = null;
            }
        }
        return raw != null && raw.isObject() ? (ObjectNode) raw : M.createObjectNode();
    }

    static String fullHost(ObjectNode src, String host) {
        ObjectNode raw = vendorRecord(src);
        String first = label(host);
        String[] names = {text(src.get("fqdn")), host, text(raw.get("fqdn")), text(raw.get("hostname"))};
        for (String name : names) {
            String v = name.toLowerCase(Locale.ROOT);
            while (v.endsWith(".")) v = v.substring(0, v.length() - 1);
            if (v.contains(".") && label(v).equals(first) && !digits(v.replace(".", "")) && !v.contains(":")) {
                return v;
            }
        }
        return host;
    }

    static String windowKey(ObjectNode src, ObjectNode alert) {
        String host = text(alert.get("hostname")).toLowerCase(Locale.ROOT);
        String vendor = vendor(src).strip().toLowerCase(Locale.ROOT);
        boolean own = RULE_IS_DETECTION.contains(vendor);
        String rule = own ? text(src.get("rule_id")) : RATED_BY_RELAY.contains(vendor) ? relayRule(src, host) : "";
        if (host.isEmpty() || !digits(rule) || (own && !agentHost(vendor, src, host))) {
            return "";
        }
        return vendor + "\u001f" + fullHost(src, host) + "\u001f" + rule;
    }

    static long epochMs(JsonNode n, long orElse) {
        if (n == null) return orElse;
        if (n.isNumber()) return n.asDouble() < 1e11 ? Math.round(n.asDouble() * 1000) : n.asLong();
        try {
            return n.isTextual() ? OffsetDateTime.parse(n.asText().strip()).toInstant().toEpochMilli() : orElse;
        } catch (DateTimeParseException e) {
            try {
                return Instant.parse(n.asText().strip()).toEpochMilli();
            } catch (DateTimeParseException e2) {
                return orElse;
            }
        }
    }
}
