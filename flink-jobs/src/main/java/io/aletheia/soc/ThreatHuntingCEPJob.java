package io.aletheia.soc;

import io.aletheia.soc.cep.CEPPatterns;
import io.aletheia.soc.cep.CepPrefilter;
import io.aletheia.soc.cep.CepRule;
import io.aletheia.soc.cep.CepRuleLoader;
import io.aletheia.soc.cep.MatchExtractors;
import io.aletheia.soc.cep.OncePerValue;
import io.aletheia.soc.cep.WhereDSL;
import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.api.common.eventtime.WatermarkStrategy;
import org.apache.flink.api.common.serialization.SimpleStringSchema;
import org.apache.flink.api.connector.sink2.Sink;
import org.apache.flink.api.connector.source.Source;
import org.apache.flink.api.java.functions.KeySelector;
import org.apache.flink.util.ParameterTool;
import org.apache.flink.cep.CEP;
import org.apache.flink.cep.pattern.Pattern;
import org.apache.flink.configuration.Configuration;
import org.apache.flink.connector.base.DeliveryGuarantee;
import org.apache.flink.connector.kafka.sink.KafkaRecordSerializationSchema;
import org.apache.flink.connector.kafka.sink.KafkaSink;
import org.apache.flink.connector.kafka.source.KafkaSource;
import org.apache.flink.connector.kafka.source.enumerator.initializer.OffsetsInitializer;
import org.apache.flink.core.execution.CheckpointingMode;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;
import org.apache.flink.streaming.api.datastream.CustomSinkOperatorUidHashes;
import org.apache.flink.streaming.api.datastream.DataStream;
import org.apache.flink.streaming.api.datastream.KeyedStream;
import org.apache.flink.streaming.api.datastream.SingleOutputStreamOperator;
import org.apache.flink.streaming.api.environment.StreamExecutionEnvironment;
import org.apache.flink.streaming.api.functions.ProcessFunction;
import org.apache.flink.streaming.api.graph.StreamGraph;
import org.apache.flink.streaming.api.graph.StreamGraphHasherV2;
import org.apache.flink.util.Collector;
import org.apache.flink.util.OutputTag;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

public class ThreatHuntingCEPJob {

    public static void main(String[] args) throws Exception {
        ParameterTool p = ParameterTool.fromArgs(args);
        String bootstrap = p.getRequired("kafka-bootstrap");
        String inTopic   = p.get("kafka-topic",  "soc-events");
        String outTopic  = p.get("alerts-topic", "soc-cep-alerts");
        String kafkaUser = p.getRequired("kafka-user");
        String kafkaPass = Secrets.requiredEnv("KAFKA_PASS");

        String securityProtocol = p.get("security-protocol", "SASL_SSL");
        String caLocation       = p.get("ssl-ca-location", "/etc/ssl/aletheia-ca/ca.crt");
        String rulesFile        = p.get("cep-rules-file", "/etc/cep/cep-rules.yaml");

        List<CepRule> rules = CepRuleLoader.load(rulesFile);

        StreamExecutionEnvironment env = createEnv();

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

        KafkaSource<OCSFEvent> source = KafkaSource.<OCSFEvent>builder()
            .setBootstrapServers(bootstrap)
            .setTopics(inTopic)
            .setGroupId("flink-cep-hunter")

            .setStartingOffsets(OffsetsInitializer.committedOffsets(OffsetResetStrategy.EARLIEST))
            .setValueOnlyDeserializer(new OCSFDeserializer())
            .setProperties(kafkaProps)
            .build();

        WatermarkStrategy<OCSFEvent> wm = EventClock.strategy(e -> e);

        KafkaSink<String> sink = buildSink(bootstrap, outTopic, kafkaProps);

        wire(env, source, wm, sink, rules, rulesFile);

        env.execute("ThreatHuntingCEPJob");
    }

    static StreamExecutionEnvironment createEnv() {
        StreamExecutionEnvironment env = StreamExecutionEnvironment.getExecutionEnvironment();
        env.enableCheckpointing(60_000, CheckpointingMode.AT_LEAST_ONCE);
        env.setParallelism(2);
        return env;
    }

    static KafkaSink<String> buildSink(String bootstrap, String outTopic, Properties kafkaProps) {
        return KafkaSink.<String>builder()
            .setBootstrapServers(bootstrap)
            .setRecordSerializer(KafkaRecordSerializationSchema.builder()
                .setTopic(outTopic)
                .setValueSerializationSchema(new SimpleStringSchema())
                .build())
            .setDeliveryGuarantee(DeliveryGuarantee.AT_LEAST_ONCE)
            .setKafkaProducerConfig(kafkaProps)
            .build();
    }

    public static void wire(StreamExecutionEnvironment env, Source<OCSFEvent, ?, ?> from,
                            WatermarkStrategy<OCSFEvent> wm, Sink<String> sink, List<CepRule> all, String rulesFile) {

        DataStream<OCSFEvent> source = env.fromSource(from, wm, "kafka-ocsf");
        List<CepRule> rules = new ArrayList<>();
        List<Pattern<OCSFEvent, OCSFEvent>> patterns = new ArrayList<>();
        List<CepPrefilter> prefilters = new ArrayList<>();
        List<OutputTag<OCSFEvent>> routes = new ArrayList<>();
        for (CepRule r : all) {
            if (r == null || r.isDeprecated() || r.steps == null || r.steps.isEmpty()) continue;
            Pattern<OCSFEvent, OCSFEvent> pattern = CEPPatterns.build(r);
            rules.add(r);
            patterns.add(pattern);
            prefilters.add(CepPrefilter.of(r, pattern));
            routes.add(new OutputTag<>("rule-" + routes.size(), source.getType()));
        }
        if (rules.isEmpty()) {
            throw new IllegalStateException(
                "No stable CEP rules loaded from '" + rulesFile + "' (or bundled /cep-rules.yaml)");
        }

        SingleOutputStreamOperator<OCSFEvent> routed = source
            .filter(e -> e != null && e.time != null && e.tenant_id != null).uid("event-valid")
            .transform("never-late", source.getType(), new EventClock.NeverLate()).uid("never-late")
            .process(new RouteByRule(prefilters, routes), source.getType())
            .name("cep-prefilter").uid("cep-prefilter");

        int legacyCount = Math.min(rules.size(), 11);
        List<String> before = idsBeforeUids(env, from, sink, legacyCount);

        List<DataStream<String>> alertStreams = new ArrayList<>();
        Set<String> uids = new HashSet<>();
        for (int i = 0; i < rules.size(); i++) {
            final CepRule r = rules.get(i);
            final List<String> keyBy = (r.key_by == null) ? List.of() : r.key_by;
            KeySelector<OCSFEvent, String> key = e -> {
                StringBuilder sb = new StringBuilder();
                for (String f : keyBy) {
                    String v = WhereDSL.strField(e, f);
                    sb.append(v == null ? "" : v).append('|');
                }
                return sb.toString();
            };
            String uid = "cep-rule-" + r.name;
            while (!uids.add(uid)) uid += "#";
            KeyedStream<OCSFEvent, String> keyed = routed.getSideOutput(routes.get(i)).keyBy(key);
            if (r.steps.get(0).distinct != null) {
                keyed = keyed.process(new OncePerValue(r.steps.get(0)), source.getType())
                    .name("cep-distinct-" + r.name).uid(uid.replaceFirst("rule", "distinct")).keyBy(key);
            }

            SingleOutputStreamOperator<String> alerts = CEP.pattern(keyed, patterns.get(i), (a, b) -> a.time.compareTo(b.time))
                .select((Map<String, List<OCSFEvent>> m) -> MatchExtractors.toAlert(r, m))
                .name("cep-" + r.name);
            alerts.uid(uid);
            if (i < legacyCount) alerts.setUidHash(before.get(i));
            alertStreams.add(alerts);
        }
        DataStream<String> union = alertStreams.get(0);
        for (int i = 1; i < alertStreams.size(); i++) union = union.union(alertStreams.get(i));
        var savedSink = CustomSinkOperatorUidHashes.builder().setWriterUidHash(before.get(legacyCount));
        if (before.size() > legacyCount + 1) savedSink.setCommitterUidHash(before.get(legacyCount + 1));
        union.sinkTo(sink, savedSink.build()).uid("cep-alerts");
    }

    private static List<String> idsBeforeUids(StreamExecutionEnvironment env, Source<OCSFEvent, ?, ?> from,
                                              Sink<String> sink, int rules) {
        var shape = new StreamExecutionEnvironment(Configuration.fromMap(env.getConfiguration().toMap()));
        shape.setParallelism(env.getParallelism());
        DataStream<OCSFEvent> events = shape.fromSource(from, WatermarkStrategy.noWatermarks(), "events").filter(e -> true);
        List<Integer> nodes = new ArrayList<>();
        DataStream<String> union = null;
        for (int i = 0; i < rules; i++) {
            DataStream<String> keyed = events.keyBy(e -> "").map(e -> "");
            nodes.add(keyed.getId());
            union = (union == null) ? keyed : union.union(keyed);
        }
        union.sinkTo(sink);
        StreamGraph graph = shape.getStreamGraph();
        for (int n = nodes.get(0); !graph.getStreamNode(n).getOutEdges().isEmpty(); ) {
            n = graph.getStreamNode(n).getOutEdges().get(0).getTargetId();
            nodes.add(n);
        }
        Map<Integer, byte[]> ids = new StreamGraphHasherV2().traverseStreamGraphAndGenerateHashes(graph);
        return nodes.stream().map(n -> HexFormat.of().formatHex(ids.get(n))).toList();
    }

    private static final class RouteByRule extends ProcessFunction<OCSFEvent, OCSFEvent> {
        private final ArrayList<CepPrefilter> prefilters;
        private final ArrayList<OutputTag<OCSFEvent>> routes;

        RouteByRule(List<CepPrefilter> prefilters, List<OutputTag<OCSFEvent>> routes) {
            this.prefilters = new ArrayList<>(prefilters);
            this.routes = new ArrayList<>(routes);
        }

        @Override
        public void processElement(OCSFEvent e, Context ctx, Collector<OCSFEvent> out) throws Exception {
            for (int i = 0; i < routes.size(); i++) {
                if (prefilters.get(i).passes(e)) ctx.output(routes.get(i), e);
            }
        }
    }
}
