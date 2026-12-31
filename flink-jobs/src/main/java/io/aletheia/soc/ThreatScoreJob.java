package io.aletheia.soc;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.aletheia.soc.cep.MatchExtractors;
import io.aletheia.soc.cep.WhereDSL;
import io.aletheia.soc.model.OCSFEvent;
import io.aletheia.soc.model.ThreatScoreState;
import io.aletheia.soc.model.UserIdentity;
import io.aletheia.soc.sigma.SigmaMatcher;
import org.apache.flink.api.common.eventtime.WatermarkStrategy;
import org.apache.flink.api.common.functions.RuntimeContext;
import org.apache.flink.api.common.serialization.SimpleStringSchema;
import org.apache.flink.api.common.state.StateTtlConfig;
import org.apache.flink.api.common.state.ValueState;
import org.apache.flink.api.common.state.ValueStateDescriptor;
import org.apache.flink.api.common.typeinfo.TypeHint;
import org.apache.flink.api.common.typeinfo.TypeInformation;
import org.apache.flink.api.connector.sink2.Sink;
import org.apache.flink.api.connector.source.Source;
import org.apache.flink.api.java.tuple.Tuple4;
import org.apache.flink.util.ParameterTool;
import org.apache.flink.api.common.functions.OpenContext;
import org.apache.flink.connector.base.DeliveryGuarantee;
import org.apache.flink.connector.kafka.sink.KafkaRecordSerializationSchema;
import org.apache.flink.connector.kafka.sink.KafkaSink;
import org.apache.flink.connector.kafka.source.KafkaSource;
import org.apache.flink.connector.kafka.source.enumerator.initializer.OffsetsInitializer;
import org.apache.flink.core.execution.CheckpointingMode;
import org.apache.flink.metrics.MetricGroup;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;
import org.apache.flink.streaming.api.datastream.DataStream;
import org.apache.flink.streaming.api.datastream.SingleOutputStreamOperator;
import org.apache.flink.streaming.api.environment.StreamExecutionEnvironment;
import org.apache.flink.streaming.api.functions.KeyedProcessFunction;
import org.apache.flink.streaming.api.functions.ProcessFunction;
import org.apache.flink.util.Collector;
import org.apache.flink.util.OutputTag;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

public class ThreatScoreJob {
    private static final ObjectMapper M = new ObjectMapper().findAndRegisterModules();

    public static void main(String[] args) throws Exception {
        ParameterTool p = ParameterTool.fromArgs(args);
        String bootstrap        = p.getRequired("kafka-bootstrap");
        String inTopic          = p.get("kafka-topic",      "soc-events");
        String outScoresTopic   = p.get("scores-topic",     "soc-threat-scores");
        String outAlertsTopic   = p.get("alerts-topic",     "soc-cep-alerts");
        String kafkaUser        = p.getRequired("kafka-user");
        String kafkaPass        = Secrets.requiredEnv("KAFKA_PASS");
        String securityProtocol = p.get("security-protocol", "SASL_SSL");
        String caLocation       = p.get("ssl-ca-location", "/etc/ssl/aletheia-ca/ca.crt");
        String weightsFile      = p.get("weights-file",
            "/etc/aletheia/threat-score-weights.yaml");
        String iocFile          = p.get("ioc-file",
            "/etc/aletheia/offline-ioc-list.txt");
        String sigmaFile        = p.get("sigma-rules-file",
            "/etc/aletheia/sigma-rules.json");
        int sigmaMaxShrinkPct   = SigmaMatcher.checkedShrinkPct(
            p.getInt("sigma-max-shrink-pct", SigmaMatcher.MAX_SHRINK_PCT));

        StreamExecutionEnvironment env = createEnv();

        Properties kafkaProps = new Properties();
        kafkaProps.setProperty("security.protocol", securityProtocol);
        kafkaProps.setProperty("sasl.mechanism",    "SCRAM-SHA-256");
        kafkaProps.setProperty("sasl.jaas.config",
            "org.apache.kafka.common.security.scram.ScramLoginModule required "
            + "username=\"" + kafkaUser + "\" password=\"" + kafkaPass + "\";");
        if (securityProtocol.endsWith("_SSL")) {
            kafkaProps.setProperty("ssl.truststore.type", "PEM");
            kafkaProps.setProperty("ssl.truststore.location", caLocation);
            kafkaProps.setProperty("ssl.endpoint.identification.algorithm", "https");
        }

        KafkaSource<WireEvent> source = KafkaSource.<WireEvent>builder()
            .setBootstrapServers(bootstrap)
            .setTopics(inTopic)
            .setGroupId("flink-threat-score")

            .setStartingOffsets(OffsetsInitializer.committedOffsets(OffsetResetStrategy.EARLIEST))
            .setDeserializer(new WireEventDeserializer())
            .setProperties(kafkaProps)
            .build();

        WatermarkStrategy<WireEvent> wm = EventClock.strategy(w -> w.event);

        KafkaSink<String> sinkScores = buildSink(bootstrap, outScoresTopic, kafkaProps, "threatscore-scores");

        KafkaSink<String> sinkAlerts = buildSink(bootstrap, outAlertsTopic, kafkaProps, "threatscore-alerts");

        KafkaSink<VendorIocAlerts.OutAlert> sinkVendorIoc =
            VendorIocAlerts.buildSink(bootstrap, kafkaProps, "threatscore-vendor-ioc");

        DataStream<WireEvent> records = wire(env, source, wm, sinkScores, sinkAlerts, sigmaFile, sigmaMaxShrinkPct,
                                             weightsFile, iocFile);
        VendorIocAlerts.wire(records, sinkVendorIoc, VendorIocAlerts.Settings.from(p, iocFile, sigmaFile));

        env.execute("ThreatScoreJob");
    }

    static StreamExecutionEnvironment createEnv() {
        StreamExecutionEnvironment env = StreamExecutionEnvironment.getExecutionEnvironment();
        env.enableCheckpointing(60_000, CheckpointingMode.AT_LEAST_ONCE);
        env.setParallelism(2);
        return env;
    }

    static KafkaSink<String> buildSink(String bootstrap, String topic, Properties kafkaProps, String txPrefix) {
        return KafkaSink.<String>builder()
            .setBootstrapServers(bootstrap)
            .setRecordSerializer(KafkaRecordSerializationSchema.builder()
                .setTopic(topic)
                .setValueSerializationSchema(new SimpleStringSchema())
                .build())
            .setDeliveryGuarantee(DeliveryGuarantee.AT_LEAST_ONCE)
            .setKafkaProducerConfig(kafkaProps)
            .setTransactionalIdPrefix(txPrefix)
            .build();
    }

    static DataStream<WireEvent> wire(StreamExecutionEnvironment env,
                     Source<WireEvent, ?, ?> source,
                     WatermarkStrategy<WireEvent> wm,
                     Sink<String> sinkScores,
                     Sink<String> sinkAlerts,
                     String sigmaFile,
                     int sigmaMaxShrinkPct,
                     String weightsFile,
                     String iocFile) {
        DataStream<WireEvent> records = env
            .fromSource(source, wm, "kafka-ocsf", TypeInformation.of(WireEvent.class))
            .uid("threat-score-source");
        DataStream<OCSFEvent> events = records
            .flatMap((WireEvent w, Collector<OCSFEvent> out) -> {
                if (w != null && w.event != null && w.event.tenant_id != null) out.collect(w.event);
            })
            .returns(OCSFEvent.class)
            .uid("threat-score-valid");

        SingleOutputStreamOperator<Tuple4<String, String, OCSFEvent, String[]>> fanout = events
            .process(new Fanout(sigmaFile, sigmaMaxShrinkPct))
            .returns(TypeInformation.of(new TypeHint<Tuple4<String, String, OCSFEvent, String[]>>() {}))
            .name("sigma-match+fanout")
            .uid("threat-score-fanout");

        SingleOutputStreamOperator<String> scoreUpdates = fanout
            .keyBy(t -> t.f0 + "|" + t.f1)
            .process(new ThreatScoreUpdater(weightsFile, iocFile))
            .name("threat-score-updater")
            .uid("threat-score-updater");

        scoreUpdates.sinkTo(sinkScores)
            .name("threat-score-scores-sink")
            .uid("threat-score-scores-sink");

        scoreUpdates.getSideOutput(ThreatScoreUpdater.CROSSINGS)
            .union(fanout.getSideOutput(Fanout.REALTIME))
            .sinkTo(sinkAlerts)
            .name("threat-score-alerts-sink")
            .uid("threat-score-alerts-sink");
        return records;
    }

    static final class Fanout
            extends ProcessFunction<OCSFEvent, Tuple4<String, String, OCSFEvent, String[]>> {
        static final OutputTag<String> REALTIME = new OutputTag<String>("sigma-realtime") {};
        private final String sigmaFile;
        private final int sigmaMaxShrinkPct;
        private transient SigmaMatcher sigma;

        Fanout(String sigmaFile, int sigmaMaxShrinkPct) {
            this.sigmaFile = sigmaFile;
            this.sigmaMaxShrinkPct = sigmaMaxShrinkPct;
        }

        @Override
        public void open(OpenContext openContext) {
            MetricGroup metrics = null;
            try {
                RuntimeContext rc = getRuntimeContext();
                if (rc != null) {
                    metrics = rc.getMetricGroup();
                }
            } catch (IllegalStateException ignored) {

            }
            sigma = SigmaMatcher.open(sigmaFile, sigmaMaxShrinkPct, metrics);
        }

        @Override
        public void processElement(OCSFEvent e, Context ctx,
                                   Collector<Tuple4<String, String, OCSFEvent, String[]>> out) throws Exception {
            String person = UserIdentity.personKey(e);
            if (e.src_ip == null && person == null && e.hostname == null) return;
            String[] hits = sigma.match(e, System.currentTimeMillis());
            for (String hit : hits) {
                String detection = sigma.realtime(hit);
                if (detection != null && !sigma.isScoreOnly(e.tenant_id, hit)) {
                    ctx.output(REALTIME, M.writeValueAsString(realtimeAlert(e, detection, hit, sigma.title(hit), sigma.techniques(hit))));
                }
            }
            for (int i = 0; i < hits.length; i++) {
                if (!sigma.label(hits[i]).isEmpty()) hits[i] += " " + sigma.label(hits[i]);
            }
            if (e.src_ip   != null) out.collect(Tuple4.of(e.tenant_id, "src_ip:" + e.src_ip,   e, hits));
            if (person     != null) out.collect(Tuple4.of(e.tenant_id, "user:"   + person,     e, hits));
            if (e.hostname != null) out.collect(Tuple4.of(e.tenant_id, "host:"   + e.hostname, e, hits));
        }
    }

    static Map<String, Object> realtimeAlert(OCSFEvent e, String detection, String hit, String title,
                                             List<String> techniques) {
        Map<String, Object> a = new LinkedHashMap<>();
        String at = (e.time != null ? e.time : Instant.now()).toString();
        a.put("ts",               at);
        a.put("event_time",       at);
        a.put("tenant_id",        e.tenant_id);
        a.put("alert_type",       detection);
        a.put("rule_id",          detection);
        a.put("rule_name",        hit.substring(hit.indexOf(':') + 1));
        a.put("rule_description", title == null || title.isEmpty() ? "Sigma rule " + hit : title);
        a.put("severity_id",      5);
        a.put("detection_pillar", "sigma_realtime");
        if (!techniques.isEmpty()) a.put("mitre_techniques", techniques);
        if (e.hostname != null)   a.put("hostname",  e.hostname);
        if (e.src_ip != null)     a.put("src_ip",    e.src_ip);
        if (e.dst_ip != null)     a.put("dst_ip",    e.dst_ip);
        if (e.user_name != null)  a.put("user_name", e.user_name);
        if (e.user_key != null && !e.user_key.isBlank()) {
            a.put("user_key", e.user_key);
            if (e.user_key_basis != null) a.put("user_key_basis", e.user_key_basis);
        }
        a.put("matched_events",   List.of(MatchExtractors.eventRef(e)));
        return a;
    }

    public static class ThreatScoreUpdater
            extends KeyedProcessFunction<String, Tuple4<String, String, OCSFEvent, String[]>, String> {

        private final String weightsFile;
        private final String iocFile;
        transient ValueState<ThreatScoreState> state;
        transient ValueState<Double> dualUseState;
        private transient Map<String, Double> dualUseFallback;
        transient Map<String, Double> weights;
        transient Set<String>         iocSet;
        private transient long lastWeightsLoad;

        private static final long   HALF_LIFE_SECONDS = 3600;
        static final double         THRESHOLD_AUTO_CASE = 70.0;

        private static final long   NEW_CROSSING_MS     = 45 * 60 * 1000;
        private static final double DEFAULT_DUAL_USE_CAP = 45.0;
        private static final double EMIT_DELTA_RATIO    = 0.05;
        private static final long   WEIGHTS_RELOAD_MS   = 10 * 60 * 1000;

        static final Map<String, Double> SIGMA_WEIGHTS = Map.of(
            "sigma_low", 4.0, "sigma_medium", 8.0, "sigma_high", 15.0, "sigma_critical", 25.0);

        private static final long   SIGMA_REPEAT_MS     = HALF_LIFE_SECONDS * 1000;
        private static final int    SIGMA_SEEN_MAX      = 64;
        private static final long   API_CLASS_UID       = 6003L;
        private static final Set<String> NAMES_CALL_AND_OBJECT =
            Set.of("cloudtrail", "azure_activity", "azure_key_vault", "k8s_audit");
        private static final int    MAX_CONTRIBUTORS    = 10;

        static final OutputTag<String> CROSSINGS = new OutputTag<String>("threat-score-crossings") {};

        private static final java.util.regex.Pattern SUSPICIOUS_PROC = java.util.regex.Pattern.compile(
            "(?i)("
            + "-encodedcommand\\b|frombase64string|-w(?:indowstyle)?\\s+hidden\\b|invoke-expression|\\biex\\b"
            + "|downloadstring|downloadfile|net\\.webclient|invoke-webrequest"
            + "|certutil.*(-urlcache|-decode)|bitsadmin.*transfer|curl .*http|wget .*http"
            + "|\\\\temp\\\\|\\\\appdata\\\\local\\\\temp|/tmp/|/dev/shm/"
            + "|vssadmin.*(delete|resize).*shadow|wbadmin.*delete|bcdedit.*(recoveryenabled|safeboot)"
            + "|reg(\\.exe)? save|ntdsutil|ldifde|mimikatz|sekurlsa|lsass|comsvcs.*minidump"
            + "|set-mppreference -disable|stop-service.*(defender|sensor|falcon)|defenderremover"
            + "|net(\\.exe|1)? user .*/add|net(\\.exe|1)? localgroup .*administrators .*/add"
            + "|schtasks.*/create|sc(\\.exe)? create |new-service"
            + "|psexec|wmic.*process call create|rundll32.*javascript:|regsvr32.*scrobj"
            + "|godpotato|juicypotato|printspoofer|rubeus|sharphound|goddi|anydesk|rustscan"
            + ")");

        private static final java.util.regex.Pattern POWERSHELL_IMAGE = java.util.regex.Pattern.compile(
            "(?i)(?:^|[\\\\/\\s\"'])(?:powershell(?:_ise)?|pwsh)(?:\\.exe|\\.dll)?(?:$|\\b|[\"'])");

        private static final java.util.regex.Pattern POWERSHELL_SHORT_FLAGS = java.util.regex.Pattern.compile(
            "(?i)(?:^|\\s)(?:[-/\\u2013\\u2014\\u2015](?:enc(?:odedcommand)?\\b|e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\\s+[\"']?[A-Za-z0-9+][A-Za-z0-9+/=]{15,})|-nop\\b|-w(?:indowstyle)?\\s+1\\b)");

        private static final java.util.regex.Pattern POWERSHELL_INLINE_SHORT_FLAGS = java.util.regex.Pattern.compile(
            "(?i)(?:^|[\\\\/\\s\"'])(?:powershell(?:_ise)?|pwsh)(?:\\.exe)?(?:\"|')?\\s+[^;|&\\r\\n]*?(?:(?<=[\\s\"'])[-/\\u2013\\u2014\\u2015](?:enc(?:odedcommand)?\\b|e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?\\s+[\"']?[A-Za-z0-9+][A-Za-z0-9+/=]{15,})|-nop\\b|-w(?:indowstyle)?\\s+1\\b)");

        static boolean isSuspiciousProcess(OCSFEvent e) {
            if (matchesSuspicious(e.rule_description)
                    || matchesSuspicious(e.cmd_line)
                    || matchesSuspicious(e.process_name)) {
                return true;
            }
            if (matchesPattern(POWERSHELL_IMAGE, e.process_name)
                    || matchesPattern(POWERSHELL_IMAGE, e.original_file_name)
                    || matchesPattern(POWERSHELL_IMAGE, e.process_path)) {
                return matchesPattern(POWERSHELL_SHORT_FLAGS, e.rule_description)
                    || matchesPattern(POWERSHELL_SHORT_FLAGS, e.cmd_line)
                    || matchesPattern(POWERSHELL_SHORT_FLAGS, e.process_name);
            }
            return matchesPattern(POWERSHELL_INLINE_SHORT_FLAGS, e.rule_description)
                || matchesPattern(POWERSHELL_INLINE_SHORT_FLAGS, e.cmd_line);
        }

        private static boolean matchesSuspicious(String s) {
            return matchesPattern(SUSPICIOUS_PROC, s);
        }

        private static boolean matchesPattern(java.util.regex.Pattern p, String s) {
            return s != null && !s.isEmpty() && p.matcher(s).find();
        }

        static boolean isK8sAuditEvent(OCSFEvent e) {
            if (e == null || e.class_uid == null || e.class_uid != 6003L) {
                return false;
            }
            if (e.device_product != null && !e.device_product.isBlank()) {
                return "k8s_audit".equalsIgnoreCase(e.device_product.trim());
            }
            if (e.raw == null || e.raw.isBlank() || !e.raw.contains("k8s_audit")) {
                return false;
            }
            try {
                com.fasterxml.jackson.databind.JsonNode root = M.readTree(e.raw);
                String prod = root.path("aletheia").path("product").asText("");
                return "k8s_audit".equalsIgnoreCase(prod.trim());
            } catch (Exception ignored) {
                return false;
            }
        }

        static boolean isRoutineK8s404(OCSFEvent e) {
            if (!isK8sAuditEvent(e)
                    || e.rule_id == null || !e.rule_id.startsWith("get:")
                    || !"failure".equalsIgnoreCase(e.outcome)) {
                return false;
            }
            if (e.http_status != null) {
                return e.http_status == 404L;
            }
            if (e.raw == null || e.raw.isBlank()) {
                return false;
            }
            try {
                com.fasterxml.jackson.databind.JsonNode root = M.readTree(e.raw);
                com.fasterxml.jackson.databind.JsonNode code = root.path("responseStatus").path("code");
                return code.isIntegralNumber() && code.asInt() == 404;
            } catch (Exception ignored) {
                return false;
            }
        }

        static boolean isK8sPrivescRule(OCSFEvent e) {
            if (e.rule_id == null) return false;
            switch (e.rule_id) {
                case "create:clusterrolebindings":
                case "update:clusterrolebindings":
                case "patch:clusterrolebindings":
                case "create:rolebindings":
                case "update:rolebindings":
                case "patch:rolebindings":
                case "create:clusterroles":
                case "update:clusterroles":
                case "patch:clusterroles":
                case "create:serviceaccounts/token":
                    return true;
                default:
                    return false;
            }
        }

        private static boolean isFailedCallAgain(ThreatScoreState s, OCSFEvent e, long t) {
            if (e.class_uid == null || e.class_uid != API_CLASS_UID || e.rule_id == null
                    || !"failure".equals(e.outcome)
                    || e.device_product == null || !NAMES_CALL_AND_OBJECT.contains(e.device_product)) return false;
            if (s.failedCallMs == null) s.failedCallMs = new LinkedHashMap<>();
            boolean again = countedAlready(s.failedCallMs,
                e.severity_id + "|" + WhereDSL.strField(e, "cloud_caller") + "|" + e.rule_id + "|"
                    + WhereDSL.strField(e, "cloud_object"), t);
            keepNewest(s.failedCallMs, s.lastUpdateMs);
            return again;
        }

        private static boolean countedAlready(Map<String, Long> seenMs, String what, long t) {
            Long seen = seenMs.get(what);
            if (seen != null && Math.abs(t - seen) < SIGMA_REPEAT_MS) return true;
            seenMs.put(what, seen == null ? t : Math.max(seen, t));
            return false;
        }

        private static void keepNewest(LinkedHashMap<String, Long> seenMs, long clock) {
            if (seenMs.size() <= SIGMA_SEEN_MAX) return;
            seenMs.values().removeIf(at -> clock - at >= SIGMA_REPEAT_MS);
            Iterator<String> oldest = seenMs.keySet().iterator();
            while (seenMs.size() > SIGMA_SEEN_MAX) { oldest.next(); oldest.remove(); }
        }

        static boolean isDualUseContributor(String key, OCSFEvent e) {
            if ("k8s_privesc".equals(key)) return true;
            return isK8sAuditEvent(e) && key.startsWith("severity_id=");
        }

        private double readDualUseScore(String key) throws IOException {
            if (dualUseState != null) {
                Double v = dualUseState.value();
                return v != null ? v : 0.0;
            }
            return dualUseFallback != null ? dualUseFallback.getOrDefault(key, 0.0) : 0.0;
        }

        private void writeDualUseScore(String key, double value) throws IOException {
            if (dualUseState != null) {
                dualUseState.update(value);
            } else {
                if (dualUseFallback == null) dualUseFallback = new java.util.HashMap<>();
                dualUseFallback.put(key, value);
            }
        }

        public ThreatScoreUpdater(String weightsFile, String iocFile) {
            this.weightsFile = weightsFile;
            this.iocFile     = iocFile;
        }

        @Override
        public void open(OpenContext openContext) {

            StateTtlConfig ttl = StateTtlConfig.newBuilder(Duration.ofHours(24))
                .setUpdateType(StateTtlConfig.UpdateType.OnReadAndWrite)
                .cleanupInRocksdbCompactFilter(1000L)
                .build();
            ValueStateDescriptor<ThreatScoreState> d =
                new ValueStateDescriptor<>("score-state", ThreatScoreState.class);
            d.enableTimeToLive(ttl);
            state = getRuntimeContext().getState(d);
            ValueStateDescriptor<Double> dualDesc =
                new ValueStateDescriptor<>("dual-use-score", Double.class);
            dualDesc.enableTimeToLive(ttl);
            dualUseState = getRuntimeContext().getState(dualDesc);
            reloadWeights();
        }

        private static final java.util.logging.Logger LOG =
            java.util.logging.Logger.getLogger(ThreatScoreJob.class.getName());

        synchronized void reloadWeights() {
            try {
                String text = new String(Files.readAllBytes(Paths.get(weightsFile)));
                weights = M.readValue(text, new TypeReference<Map<String, Double>>() {});
            } catch (IOException e) {
                if (weights == null) {
                    throw new IllegalStateException("threat-score weights unreadable: " + weightsFile, e);
                }
                LOG.severe("[threat-score] weights reload failed (" + weightsFile
                           + ") — keeping the last good weights: " + e);
            }
            try {
                Set<String> loaded = new java.util.HashSet<>(Files.readAllLines(Paths.get(iocFile)));
                loaded.removeIf(s -> s.startsWith("#") || s.isBlank());
                iocSet = loaded;
            } catch (IOException e) {
                if (iocSet == null) {
                    throw new IllegalStateException("threat-score IOC list unreadable: " + iocFile, e);
                }
                LOG.severe("[threat-score] IOC list reload failed (" + iocFile + ") — keeping the last good "
                           + iocSet.size() + " IOC(s): " + e);
            }
            lastWeightsLoad = System.currentTimeMillis();
        }

        @Override
        public void processElement(Tuple4<String, String, OCSFEvent, String[]> in,
                                   Context ctx, Collector<String> out) throws Exception {
            long now = System.currentTimeMillis();
            if (now - lastWeightsLoad > WEIGHTS_RELOAD_MS) {
                reloadWeights();
            }
            OCSFEvent e = in.f2;

            Long stamped = ctx.timestamp();
            long t = Math.min(stamped != null ? stamped : now, now);
            String stateKey = in.f0 + "|" + in.f1;
            ThreatScoreState s = state.value();
            boolean isNewState = (s == null);
            if (isNewState) {
                String[] kindAndV = in.f1.split(":", 2);
                s = ThreatScoreState.init(in.f0, kindAndV[0], kindAndV[1], t);
            }

            double oldScore = s.score;
            double dualScore = isNewState ? 0.0 : readDualUseScore(stateKey);
            double weightAt = 1.0;
            if (t >= s.lastUpdateMs) {
                double decay = Math.exp(-(t - s.lastUpdateMs) / 1000.0 / HALF_LIFE_SECONDS);
                s.score *= decay;
                dualScore *= decay;
                if (decay < 1.0 && !s.contributors.isEmpty()) {
                    Iterator<Map.Entry<String, Double>> it = s.contributors.entrySet().iterator();
                    while (it.hasNext()) {
                        Map.Entry<String, Double> ce = it.next();
                        double decayed = ce.getValue() * decay;
                        if (decayed < 0.01) {
                            it.remove();
                        } else {
                            ce.setValue(decayed);
                        }
                    }
                }
                s.lastUpdateMs = t;
            } else {
                weightAt = Math.exp(-(s.lastUpdateMs - t) / 1000.0 / HALF_LIFE_SECONDS);
            }
            double decayedScore = s.score;

            LinkedHashMap<String, Double> applied = new LinkedHashMap<>();
            if (e.severity_id != null
                    && e.severity_id >= weights.getOrDefault("base_severity_floor", 3.0)
                    && !isRoutineK8s404(e)
                    && !isFailedCallAgain(s, e, t)) {
                applied.put("severity_id=" + e.severity_id,
                            weights.getOrDefault("base_severity_mul", 2.0) * e.severity_id);
            }

            if (e.class_uid != null && e.class_uid == 1007L && isSuspiciousProcess(e)) {
                applied.put("process_event", weights.getOrDefault("process_event", 4.0));
            }
            if (e.rule_id != null && e.rule_id.startsWith("auth-fail")) {
                applied.put("auth_fail", weights.getOrDefault("auth_fail", 5.0));
            }
            if (isK8sPrivescRule(e)) {
                applied.put("k8s_privesc", weights.getOrDefault("k8s_privesc", 15.0));
            }
            if (e.rule_id != null && e.rule_id.contains("ConsoleLogin")
                    && "root".equals(e.user_name)) {
                applied.put("cloudtrail_root", weights.getOrDefault("cloudtrail_root", 20.0));
            }
            if (e.src_ip != null && iocSet.contains(e.src_ip)) {
                applied.put("ioc_match:" + e.src_ip, weights.getOrDefault("ioc_match", 20.0));
            }

            if (s.sigmaSeenMs == null) s.sigmaSeenMs = new LinkedHashMap<>();
            if (in.f3 != null) {
                for (String hit : in.f3) {
                    int colon = hit.indexOf(':');
                    String weightKey = colon < 0 ? hit : hit.substring(0, colon);
                    double w = weights.getOrDefault(weightKey, SIGMA_WEIGHTS.getOrDefault(weightKey, 0.0));
                    if (w > 0 && !countedAlready(s.sigmaSeenMs, hit, t)) applied.put(hit, w);
                }
            }
            keepNewest(s.sigmaSeenMs, s.lastUpdateMs);
            double dualUseCap = weights.getOrDefault("dual_use_cap", DEFAULT_DUAL_USE_CAP);
            double dualRaw = 0.0;
            for (Map.Entry<String, Double> c : applied.entrySet()) {
                if (isDualUseContributor(c.getKey(), e)) {
                    dualRaw += c.getValue();
                }
            }
            double dualWeighted = dualRaw * weightAt;
            double dualRoom = Math.max(0.0, dualUseCap - dualScore);
            double dualScale = (dualWeighted > 0.0) ? Math.min(1.0, dualRoom / dualWeighted) : 1.0;

            boolean anyAdded = false;
            double dualAdded = 0.0;
            for (Map.Entry<String, Double> c : applied.entrySet()) {
                boolean dual = isDualUseContributor(c.getKey(), e);
                double v = c.getValue() * weightAt * (dual ? dualScale : 1.0);
                if (v <= 0.0) continue;
                anyAdded = true;
                if (dual) dualAdded += v;
                s.score += v;

                s.contributors.merge(c.getKey(), v, Math::max);
            }
            if (dualAdded > 0.0) {
                dualScore = Math.min(dualUseCap, dualScore + dualAdded);
            }
            if (anyAdded && "user".equals(s.entityKind)) {
                if (decayedScore < 1.0) s.userKeyBasis = null;
                s.userKeyBasis = UserIdentity.weaker(s.userKeyBasis, e.user_key_basis);
            }

            while (s.contributors.size() > MAX_CONTRIBUTORS) {
                String smallest = null;
                for (Map.Entry<String, Double> c : s.contributors.entrySet()) {
                    if (smallest == null || c.getValue() < s.contributors.get(smallest)) smallest = c.getKey();
                }
                s.contributors.remove(smallest);
                s.contributorsOmitted++;
            }

            boolean over    = anyAdded && s.score >= THRESHOLD_AUTO_CASE;
            boolean crossed = over && decayedScore < THRESHOLD_AUTO_CASE && s.lastUpdateMs - s.lastOverMs >= NEW_CROSSING_MS;
            if (over) s.lastOverMs = s.lastUpdateMs;
            state.update(s);
            writeDualUseScore(stateKey, dualScore);

            boolean delta   = Math.abs(s.score - oldScore) / Math.max(oldScore, 1.0) >= EMIT_DELTA_RATIO;

            if (crossed || delta) {
                Map<String, Object> payload = new LinkedHashMap<>();

                payload.put("ts",            Instant.ofEpochMilli(now).toString());
                payload.put("event_time",    Instant.ofEpochMilli(s.lastUpdateMs).toString());
                payload.put("tenant_id",     s.tenantId);
                payload.put("entity_kind",   s.entityKind);
                payload.put("entity_value",  s.entityValue);
                if ("user".equals(s.entityKind)) {

                    if (e.user_name != null) payload.put("user_name", e.user_name);
                    if (e.user_key != null && !e.user_key.isBlank()) {
                        payload.put("user_key", e.user_key);
                        if (s.userKeyBasis != null) payload.put("user_key_basis", s.userKeyBasis);
                    }
                }
                payload.put("score",         Math.round(s.score * 100.0) / 100.0);
                payload.put("delta",         Math.round((s.score - oldScore) * 100.0) / 100.0);
                payload.put("contributors",  s.contributors);
                payload.put("contributors_omitted", s.contributorsOmitted);
                payload.put("detection_pillar", "threat_score");
                if (crossed) {
                    payload.put("crossed",      true);
                    payload.put("alert_type",   "THREAT_SCORE_CROSSED");
                    payload.put("severity_id",  4);
                    payload.put("rule_id",      "threat_score>=" + (int)THRESHOLD_AUTO_CASE);
                    payload.put("rule_description",
                        "Composite threat score crossed " + (int)THRESHOLD_AUTO_CASE);
                }
                out.collect(M.writeValueAsString(payload));
                if (crossed) {

                    Map<String, Object> alert = new LinkedHashMap<>(payload);
                    alert.put("ts",             payload.get("event_time"));
                    alert.put("matched_events", List.of(MatchExtractors.eventRef(e)));
                    ctx.output(CROSSINGS, M.writeValueAsString(alert));
                }
            }
        }
    }
}
