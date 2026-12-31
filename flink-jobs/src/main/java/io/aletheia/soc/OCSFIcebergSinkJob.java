package io.aletheia.soc;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.api.common.eventtime.WatermarkStrategy;
import org.apache.flink.api.common.functions.FlatMapFunction;
import org.apache.flink.api.common.serialization.SimpleStringSchema;
import org.apache.flink.api.common.typeinfo.Types;
import org.apache.flink.configuration.CheckpointingOptions;
import org.apache.flink.configuration.Configuration;
import org.apache.flink.util.Collector;
import org.apache.flink.util.ParameterTool;
import org.apache.flink.connector.kafka.source.KafkaSource;
import org.apache.flink.connector.kafka.source.enumerator.initializer.OffsetsInitializer;
import org.apache.flink.streaming.api.datastream.DataStream;
import org.apache.flink.streaming.api.environment.StreamExecutionEnvironment;
import org.apache.flink.table.api.Schema;
import org.apache.flink.table.api.bridge.java.StreamTableEnvironment;
import org.apache.flink.types.Row;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Collections;
import java.util.Properties;

public class OCSFIcebergSinkJob {
    private static final ObjectMapper M = new ObjectMapper().findAndRegisterModules();

    public static void main(String[] args) throws Exception {
        ParameterTool p = ParameterTool.fromArgs(args);
        String bootstrap   = p.getRequired("kafka-bootstrap");

        String topics      = p.get("kafka-topic", "soc-events,soc-old-events");
        String kafkaUser   = p.getRequired("kafka-user");
        String kafkaPass   = Secrets.requiredEnv("KAFKA_PASS");
        String catalogUri  = p.getRequired("catalog-uri");
        String warehouse   = p.getRequired("warehouse");
        String tableFqn    = p.get("table", "soc.events");

        String catalogToken = Secrets.optionalEnv("CATALOG_TOKEN", "");

        String securityProtocol = p.get("security-protocol", "SASL_SSL");
        String caLocation       = p.get("ssl-ca-location", "/etc/ssl/aletheia-ca/ca.crt");

        String groupId       = p.get("group-id", "flink-iceberg-sink-ceph");
        String catalogName   = p.get("catalog-name", "aletheia");
        String s3Endpoint    = p.get("s3-endpoint", "");
        String checkpointDir = p.get("checkpoint-dir", "");

        StreamExecutionEnvironment env = StreamExecutionEnvironment.getExecutionEnvironment();
        env.enableCheckpointing(60_000);
        if (!checkpointDir.isEmpty()) {

            Configuration ckpt = new Configuration();
            ckpt.set(CheckpointingOptions.CHECKPOINTS_DIRECTORY, checkpointDir);
            env.configure(ckpt);
        }

        env.setParallelism(3);

        Properties kafkaProps = new Properties();
        kafkaProps.setProperty("security.protocol", securityProtocol);
        kafkaProps.setProperty("sasl.mechanism",    "SCRAM-SHA-256");
        kafkaProps.setProperty("sasl.jaas.config",
            "org.apache.kafka.common.security.scram.ScramLoginModule required "
            + "username=\"" + kafkaUser + "\" password=\"" + kafkaPass + "\";");
        if (securityProtocol.endsWith("_SSL")) {
            kafkaProps.setProperty("ssl.truststore.type",     "PEM");
            kafkaProps.setProperty("ssl.truststore.location", caLocation);
            kafkaProps.setProperty("ssl.endpoint.identification.algorithm", "https");
        }

        KafkaSource<String> source = KafkaSource.<String>builder()
            .setBootstrapServers(bootstrap)
            .setTopics(Arrays.asList(topics.split(",")))
            .setGroupId(groupId)

            .setStartingOffsets(OffsetsInitializer.offsets(Collections.emptyMap()))
            .setValueOnlyDeserializer(new SimpleStringSchema())
            .setProperties(kafkaProps)
            .build();

        DataStream<Row> rows = env
            .fromSource(source, WatermarkStrategy.noWatermarks(), "kafka-soc-events")

            .flatMap(new FlatMapFunction<String, Row>() {
                @Override
                public void flatMap(String json, Collector<Row> out) {
                    OCSFEvent e;
                    try {
                        e = M.readValue(json, OCSFEvent.class);
                    } catch (Exception ex) {
                        return;
                    }

                    String inds = e.indicators == null ? null : String.join(" ", e.indicators);
                    String oIp = e.obs_ip == null ? null : String.join(" ", e.obs_ip);
                    String oHost = e.obs_hostname == null ? null : String.join(" ", e.obs_hostname);
                    String oUrl = e.obs_url == null ? null : String.join(" ", e.obs_url);
                    String oHash = e.obs_hash == null ? null : String.join(" ", e.obs_hash);
                    String oMail = e.obs_email == null ? null : String.join(" ", e.obs_email);
                    out.collect(Row.of(
                        e.tenant_id, e.org_id, e.event_id,
                        e.time == null ? null : LocalDateTime.ofInstant(e.time, ZoneOffset.UTC),
                        e.category_uid, e.class_uid, e.activity_id, e.severity_id,
                        e.src_ip, e.dst_ip, e.hostname, e.user_name,
                        e.rule_id, e.rule_description, e.raw,
                        e.ingest_ts == null ? null
                            : LocalDateTime.ofInstant(e.ingest_ts, ZoneOffset.UTC),

                        e.process_name, e.process_pid, e.parent_process_name, e.parent_pid,
                        e.cmd_line, e.session_id,
                        e.http_method, e.url_path, e.url_query, e.http_referer, e.http_user_agent,
                        e.reg_key, e.reg_value, e.file_path, e.image_loaded, e.dns_query, e.wmi_target,
                        e.dst_port, e.src_port, e.protocol, inds, e.fqdn,
                        e.actor_user, e.actor_domain, e.actor_uid,
                        e.target_user, e.target_domain, e.target_uid,
                        e.logon_type, e.auth_protocol, e.src_hostname, e.dst_hostname, e.direction,
                        e.device_vendor, e.device_product, e.device_name, e.outcome, e.http_status,
                        e.process_hash, e.file_hash, e.process_path, e.original_file_name,
                        e.parent_cmd_line, e.app_name, e.bytes_in, e.bytes_out,
                        e.user_key, e.user_key_basis, e.session_issuer,
                        oIp, oHost, oUrl, oHash, oMail, e.device_ip, e.correlation_uid,
                        e.duration, e.target_process, e.src_uid));
                }
            })

            .returns(Types.ROW_NAMED(
                new String[]{"tenant_id", "org_id", "event_id", "time", "category_uid",
                             "class_uid", "activity_id", "severity_id", "src_ip", "dst_ip",
                             "hostname", "user_name", "rule_id", "rule_description", "raw",
                             "ingest_ts",
                             "process_name", "process_pid", "parent_process_name", "parent_pid",
                             "cmd_line", "session_id",
                             "http_method", "url_path", "url_query", "http_referer",
                             "http_user_agent",
                             "reg_key", "reg_value", "file_path", "image_loaded", "dns_query", "wmi_target",
                             "dst_port", "src_port", "protocol", "indicators", "fqdn",
                             "actor_user", "actor_domain", "actor_uid",
                             "target_user", "target_domain", "target_uid",
                             "logon_type", "auth_protocol", "src_hostname", "dst_hostname", "direction",
                             "device_vendor", "device_product", "device_name", "outcome", "http_status",
                             "process_hash", "file_hash", "process_path", "original_file_name",
                             "parent_cmd_line", "app_name", "bytes_in", "bytes_out",
                             "user_key", "user_key_basis", "session_issuer",
                             "obs_ip", "obs_hostname", "obs_url", "obs_hash", "obs_email", "device_ip",
                             "correlation_uid", "duration", "target_process", "src_uid"},
                Types.STRING, Types.STRING, Types.STRING, Types.LOCAL_DATE_TIME, Types.LONG,
                Types.LONG, Types.LONG, Types.LONG, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.STRING, Types.STRING, Types.STRING,
                Types.LOCAL_DATE_TIME,
                Types.STRING, Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.STRING, Types.STRING, Types.STRING, Types.STRING,
                Types.LONG, Types.LONG, Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.STRING, Types.STRING, Types.LONG,
                Types.STRING, Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.LONG, Types.LONG,
                Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.STRING, Types.STRING, Types.STRING, Types.STRING, Types.STRING,
                Types.STRING, Types.LONG, Types.STRING, Types.STRING));

        StreamTableEnvironment tEnv = StreamTableEnvironment.create(env);
        String tokenProp = catalogToken.isEmpty()
            ? ""
            : "  ,'token'='" + catalogToken + "'";

        String endpointProp = s3Endpoint.isEmpty()
            ? ""
            : "  ,'s3.endpoint'='" + s3Endpoint + "'";
        tEnv.executeSql(
            "CREATE CATALOG " + catalogName + " WITH ("
          + "  'type'='iceberg',"
          + "  'catalog-type'='rest',"
          + "  'uri'='" + catalogUri + "',"
          + "  'warehouse'='" + warehouse + "',"
          + "  'io-impl'='org.apache.iceberg.aws.s3.S3FileIO',"
          + "  's3.path-style-access'='true'"
          +  tokenProp
          +  endpointProp
          + ")");
        tEnv.executeSql("USE CATALOG " + catalogName);

        Schema schema = Schema.newBuilder()
            .column("tenant_id",        "STRING")
            .column("org_id",           "STRING")
            .column("event_id",         "STRING")
            .column("time",             "TIMESTAMP(6)")
            .column("category_uid",     "BIGINT")
            .column("class_uid",        "BIGINT")
            .column("activity_id",      "BIGINT")
            .column("severity_id",      "BIGINT")
            .column("src_ip",           "STRING")
            .column("dst_ip",           "STRING")
            .column("hostname",         "STRING")
            .column("user_name",        "STRING")
            .column("rule_id",          "STRING")
            .column("rule_description", "STRING")
            .column("raw",              "STRING")
            .column("ingest_ts",        "TIMESTAMP(6)")
            .column("process_name",       "STRING")
            .column("process_pid",        "STRING")
            .column("parent_process_name", "STRING")
            .column("parent_pid",         "STRING")
            .column("cmd_line",           "STRING")
            .column("session_id",         "STRING")
            .column("http_method",        "STRING")
            .column("url_path",           "STRING")
            .column("url_query",          "STRING")
            .column("http_referer",       "STRING")
            .column("http_user_agent",    "STRING")
            .column("reg_key",           "STRING")
            .column("reg_value",         "STRING")
            .column("file_path",         "STRING")
            .column("image_loaded",      "STRING")
            .column("dns_query",         "STRING")
            .column("wmi_target",        "STRING")
            .column("dst_port",          "BIGINT")
            .column("src_port",          "BIGINT")
            .column("protocol",          "STRING")
            .column("indicators",        "STRING")
            .column("fqdn",              "STRING")
            .column("actor_user",         "STRING")
            .column("actor_domain",       "STRING")
            .column("actor_uid",          "STRING")
            .column("target_user",        "STRING")
            .column("target_domain",      "STRING")
            .column("target_uid",         "STRING")
            .column("logon_type",         "STRING")
            .column("auth_protocol",      "STRING")
            .column("src_hostname",       "STRING")
            .column("dst_hostname",       "STRING")
            .column("direction",          "STRING")
            .column("device_vendor",      "STRING")
            .column("device_product",     "STRING")
            .column("device_name",        "STRING")
            .column("outcome",            "STRING")
            .column("http_status",        "BIGINT")
            .column("process_hash",       "STRING")
            .column("file_hash",          "STRING")
            .column("process_path",       "STRING")
            .column("original_file_name", "STRING")
            .column("parent_cmd_line",    "STRING")
            .column("app_name",           "STRING")
            .column("bytes_in",           "BIGINT")
            .column("bytes_out",          "BIGINT")
            .column("user_key",           "STRING")
            .column("user_key_basis",     "STRING")
            .column("session_issuer",     "STRING")
            .column("obs_ip",             "STRING")
            .column("obs_hostname",       "STRING")
            .column("obs_url",            "STRING")
            .column("obs_hash",           "STRING")
            .column("obs_email",          "STRING")
            .column("device_ip",          "STRING")
            .column("correlation_uid",    "STRING")
            .column("duration",           "BIGINT")
            .column("target_process",     "STRING")
            .column("src_uid",            "STRING")
            .build();

        tEnv.createTemporaryView("ocsf_stream",
            tEnv.fromDataStream(rows, schema));

        tEnv.executeSql(
            "INSERT INTO " + tableFqn + " (`tenant_id`, `org_id`, `event_id`, `time`, `category_uid`, "
          + "`class_uid`, `activity_id`, `severity_id`, `src_ip`, `dst_ip`, `hostname`, `user_name`, "
          + "`rule_id`, `rule_description`, `raw`, `ingest_ts`, "
          + "`process_name`, `process_pid`, `parent_process_name`, `parent_pid`, "
          + "`cmd_line`, `session_id`, `http_method`, `url_path`, `url_query`, "
          + "`http_referer`, `http_user_agent`, "
          + "`reg_key`, `reg_value`, `file_path`, `image_loaded`, `dns_query`, `wmi_target`, "
          + "`dst_port`, `src_port`, `protocol`, `indicators`, `fqdn`, "
          + "`actor_user`, `actor_domain`, `actor_uid`, `target_user`, `target_domain`, `target_uid`, "
          + "`logon_type`, `auth_protocol`, `src_hostname`, `dst_hostname`, `direction`, "
          + "`device_vendor`, `device_product`, `device_name`, `outcome`, `http_status`, "
          + "`process_hash`, `file_hash`, `process_path`, `original_file_name`, "
          + "`parent_cmd_line`, `app_name`, `bytes_in`, `bytes_out`, "
          + "`user_key`, `user_key_basis`, `session_issuer`, "
          + "`obs_ip`, `obs_hostname`, `obs_url`, `obs_hash`, `obs_email`, `device_ip`, "
          + "`correlation_uid`, `duration`, `target_process`, `src_uid`) SELECT * FROM ocsf_stream");
    }
}
