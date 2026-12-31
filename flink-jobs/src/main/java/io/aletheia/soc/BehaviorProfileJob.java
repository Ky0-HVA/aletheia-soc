package io.aletheia.soc;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.aletheia.soc.model.BehaviorProfile;
import io.aletheia.soc.model.OCSFEvent;
import io.aletheia.soc.model.UserIdentity;
import org.apache.flink.api.common.eventtime.WatermarkStrategy;
import org.apache.flink.api.common.functions.FlatMapFunction;
import org.apache.flink.api.common.serialization.SimpleStringSchema;
import org.apache.flink.api.common.state.StateTtlConfig;
import org.apache.flink.api.common.state.ValueState;
import org.apache.flink.api.common.state.ValueStateDescriptor;
import org.apache.flink.api.common.typeinfo.TypeHint;
import org.apache.flink.api.common.typeinfo.TypeInformation;
import org.apache.flink.api.connector.sink2.Sink;
import org.apache.flink.api.connector.source.Source;
import org.apache.flink.api.java.tuple.Tuple3;
import org.apache.flink.util.ParameterTool;
import org.apache.flink.api.common.functions.OpenContext;
import org.apache.flink.connector.base.DeliveryGuarantee;
import org.apache.flink.connector.kafka.sink.KafkaRecordSerializationSchema;
import org.apache.flink.connector.kafka.sink.KafkaSink;
import org.apache.flink.connector.kafka.source.KafkaSource;
import org.apache.flink.connector.kafka.source.enumerator.initializer.OffsetsInitializer;
import org.apache.flink.core.execution.CheckpointingMode;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;
import org.apache.flink.streaming.api.datastream.DataStream;
import org.apache.flink.streaming.api.environment.StreamExecutionEnvironment;
import org.apache.flink.streaming.api.functions.KeyedProcessFunction;
import org.apache.flink.util.Collector;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;

public class BehaviorProfileJob {
    private static final ObjectMapper M = new ObjectMapper().findAndRegisterModules();

    public static void main(String[] args) throws Exception {
        ParameterTool p = ParameterTool.fromArgs(args);
        String bootstrap        = p.getRequired("kafka-bootstrap");
        String inTopic          = p.get("kafka-topic",   "soc-events");
        String outTopic         = p.get("ueba-topic",    "soc-ueba-signals");
        String kafkaUser        = p.getRequired("kafka-user");
        String kafkaPass        = Secrets.requiredEnv("KAFKA_PASS");
        String securityProtocol = p.get("security-protocol", "SASL_SSL");
        String caLocation       = p.get("ssl-ca-location", "/etc/ssl/aletheia-ca/ca.crt");
        String workstationPattern = p.get(
            "workstation-host-pattern",
            Secrets.optionalEnv("UEBA_WORKSTATION_HOST_PATTERN", UebaUpdater.DEFAULT_WORKSTATION_PATTERN));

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

        KafkaSource<OCSFEvent> source = KafkaSource.<OCSFEvent>builder()
            .setBootstrapServers(bootstrap)
            .setTopics(inTopic)
            .setGroupId("flink-ueba")

            .setStartingOffsets(OffsetsInitializer.committedOffsets(OffsetResetStrategy.EARLIEST))
            .setValueOnlyDeserializer(new OCSFDeserializer())
            .setProperties(kafkaProps)
            .build();

        WatermarkStrategy<OCSFEvent> wm = EventClock.strategy(e -> e);

        KafkaSink<String> sink = buildSink(bootstrap, outTopic, kafkaProps);

        wire(env, source, wm, sink, workstationPattern);
        env.execute("BehaviorProfileJob");
    }

    static StreamExecutionEnvironment createEnv() {
        StreamExecutionEnvironment env = StreamExecutionEnvironment.getExecutionEnvironment();
        env.enableCheckpointing(60_000, CheckpointingMode.AT_LEAST_ONCE);
        env.setParallelism(1);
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

    static void wire(StreamExecutionEnvironment env,
                     Source<OCSFEvent, ?, ?> source,
                     WatermarkStrategy<OCSFEvent> wm,
                     Sink<String> sink,
                     String workstationPattern) {
        DataStream<OCSFEvent> events = env.fromSource(source, wm, "kafka-ocsf")
            .uid("ueba-source")
            .filter(e -> e != null && e.tenant_id != null && e.time != null)
            .uid("ueba-valid");

        DataStream<Tuple3<String, String, OCSFEvent>> fanout =
            events.flatMap(new FlatMapFunction<OCSFEvent, Tuple3<String, String, OCSFEvent>>() {
                @Override
                public void flatMap(OCSFEvent e, Collector<Tuple3<String, String, OCSFEvent>> out) {
                    String person = UserIdentity.personKey(e);
                    if (person     != null) out.collect(Tuple3.of(e.tenant_id, "user:"   + person,     e));
                    if (e.hostname != null) out.collect(Tuple3.of(e.tenant_id, "host:"   + e.hostname, e));
                    if (e.src_ip   != null) out.collect(Tuple3.of(e.tenant_id, "src_ip:" + e.src_ip,   e));
                }
            })
            .returns(TypeInformation.of(new TypeHint<Tuple3<String, String, OCSFEvent>>() {}))
            .name("ueba-fanout")
            .uid("ueba-fanout");

        DataStream<String> signals = fanout
            .keyBy(t -> t.f0 + "|" + t.f1)
            .process(new UebaUpdater(workstationPattern))
            .name("ueba-updater")
            .uid("ueba-updater");

        signals.sinkTo(sink)
            .name("ueba-signals-sink")
            .uid("ueba-signals-sink");
    }

    public static class UebaUpdater
            extends KeyedProcessFunction<String, Tuple3<String, String, OCSFEvent>, String> {

        transient ValueState<BehaviorProfile> state;
        static final String DEFAULT_WORKSTATION_PATTERN = "^(?:ws|pc|desktop|laptop)-.+";
        private final String workstationPatternSpec;
        private transient Pattern workstationPattern;

        public UebaUpdater() {
            this(DEFAULT_WORKSTATION_PATTERN);
        }

        public UebaUpdater(String workstationPatternSpec) {
            this.workstationPatternSpec =
                (workstationPatternSpec == null || workstationPatternSpec.isBlank())
                    ? DEFAULT_WORKSTATION_PATTERN
                    : workstationPatternSpec.trim();
        }

        private static final double ALPHA           = 0.15;
        private static final long   MIN_DAYS         = 3;
        private static final long   MIN_HIST         = 20;
        private static final int    MIN_PROCS        = 40;
        private static final long   DORMANT_DAYS     = 14;
        private static final double Z_THRESHOLD      = 3.0;
        private static final int    EMIT_THRESHOLD   = 20;

        private static final long   AUTH_CLASS_UID   = 3002L;
        private static final long   AUTH_FINDING_UID = 2004L;
        private static final long   PROC_CLASS_UID   = 1007L;

        private static final long   SESSION_IDLE_MS  = 24 * 3_600_000L;
        private static final long   XS_GAP_MS        = 30 * 60_000L;
        private static final long   PRIV_AFTER_MS    = 15 * 60_000L;
        private static final long   MIN_SYSTEM_HIST  = 50;
        private static final int    FANOUT_HOSTS     = 3;

        private static final java.util.Set<Long> PRIV_CLASSES = java.util.Set.of(3001L, 3003L, 3005L, 3006L);

        private static final java.util.Set<String> MACHINE_LOGON_IDS = java.util.Set.of("0x3e7", "0x3e4", "0x3e5");
        private static final java.util.regex.Pattern PRIV_RULE = java.util.regex.Pattern.compile("(?i)^(?:"
            + "win_eid_(?:4672|4697|4698|4704|4720|4722|4724|4728|4732|4756|7045)"
            + "|auth-sudo-linux"
            + "|create:(?:cluster)?rolebindings(?:/.*)?"
            + "|(?:attach|put)(?:user|role|group)policy|createaccesskey|createuser|createloginprofile"
            + "|addusertogroup|updateassumerolepolicy"
            + "|o365-(?:add member to role|add user|reset user password|add service principal credentials"
            + "|add app role assignment[^.]*|consent to application)\\.?"
            + "|idp-(?:user\\.account\\.privilege\\.grant|group\\.user_membership\\.add"
            + "|user\\.mfa\\.factor\\.(?:reset_all|deactivate)|user\\.account\\.reset_password"
            + "|system\\.idp\\.lifecycle\\.create|system\\.api_token\\.create)"
            + "|vsphere-(?:permission(?:added|updated)event|role(?:added|updated)event|esx\\.audit\\.(?:ssh|shell)\\.enabled)"
            + ")$");
        private static final java.util.regex.Pattern PRIV_CMD = java.util.regex.Pattern.compile("(?i)("
            + "\\bnet(?:\\.exe|1)?\\s+(?:user|localgroup|group)\\b.*\\s/add\\b"
            + "|add-(?:ad|local)groupmember|new-aduser|new-localuser"
            + "|\\busermod\\b.*\\s-a?G\\b|\\buseradd\\b|\\bvisudo\\b|/etc/sudoers)");

        private static final Pattern WORKSTATION_HOST =
            Pattern.compile(DEFAULT_WORKSTATION_PATTERN, Pattern.CASE_INSENSITIVE);
        private static final Set<String> EXCLUDED_BASELINE_LOGON_TYPES =
            Set.of("4", "5", "batch", "service");
        private static final Set<String> EXCLUDED_AUTH_ACCOUNTS =
            Set.of("anonymous logon", "anonymous", "system", "local service", "network service",
                   "nt authority\\system", "nt authority\\local service",
                   "nt authority\\network service", "nt authority\\anonymous logon");
        private static final Pattern SERVICE_ACCOUNT =
            Pattern.compile("(?i)(?:^|[_\\-\\\\])(?:svc|runner)(?:$|[_\\-@.\\d])|^svc[a-z0-9_\\-]*");
        private static final Set<String> SHELL_PROCS =
            Set.of("cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh");
        private static final Set<String> INTERACTIVE_LOGON_TYPES =
            Set.of("2", "10", "interactive", "remoteinteractive");
        private static final Set<String> NON_INTERACTIVE_LOGON_TYPES =
            Set.of("3", "4", "5", "8", "9", "network", "batch", "service", "networkcleartext", "newcredentials");
        private static final long   MIN_EGRESS_SAMPLES     = 10;
        private static final long   MIN_EGRESS_FLOOR_BYTES = 10_485_760L;

        static String subnet24(String ip) {
            if (ip == null) return null;
            String s = ip.trim();
            if (s.isEmpty()) return null;
            if (s.indexOf(':') >= 0) return ipv6Subnet64(s);
            int a = s.indexOf('.');
            if (a < 0) return null;
            int b = s.indexOf('.', a + 1);
            if (b < 0) return null;
            int c = s.indexOf('.', b + 1);
            if (c < 0) return null;
            return s.substring(0, c) + ".0/24";
        }

        private static String cleanIpLiteral(String raw) {
            String s = raw.trim();
            if (s.startsWith("[") && s.endsWith("]") && s.length() > 2) s = s.substring(1, s.length() - 1);
            int pct = s.indexOf('%');
            if (pct >= 0) s = s.substring(0, pct);
            if (s.isEmpty()) return null;
            for (int i = 0; i < s.length(); i++) {
                char ch = s.charAt(i);
                boolean ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')
                    || (ch >= 'A' && ch <= 'F') || ch == ':' || ch == '.';
                if (!ok) return null;
            }
            return s;
        }

        private static String ipv6Subnet64(String raw) {
            String clean = cleanIpLiteral(raw);
            if (clean == null) return null;
            try {
                InetAddress addr = InetAddress.getByName(clean);
                byte[] b = addr.getAddress();
                if (addr instanceof Inet4Address || b.length == 4) {
                    return (b[0] & 0xff) + "." + (b[1] & 0xff) + "." + (b[2] & 0xff) + ".0/24";
                }
                if (addr instanceof Inet6Address && b.length == 16) {
                    int h0 = ((b[0] & 0xff) << 8) | (b[1] & 0xff);
                    int h1 = ((b[2] & 0xff) << 8) | (b[3] & 0xff);
                    int h2 = ((b[4] & 0xff) << 8) | (b[5] & 0xff);
                    int h3 = ((b[6] & 0xff) << 8) | (b[7] & 0xff);
                    return String.format(Locale.ROOT, "%x:%x:%x:%x::/64", h0, h1, h2, h3);
                }
                return null;
            } catch (Exception ignored) {
                return null;
            }
        }

        static String publicSubnet(String ip) {
            String sn = subnet24(ip);
            if (sn == null) return null;
            if (sn.endsWith("::/64")) {
                String clean = cleanIpLiteral(ip);
                if (clean == null) return null;
                try {
                    InetAddress addr = InetAddress.getByName(clean);
                    byte[] b = addr.getAddress();
                    if (b.length != 16) return null;
                    boolean ula = (b[0] & 0xfe) == 0xfc;
                    boolean linkLocal = (b[0] & 0xff) == 0xfe && (b[1] & 0xc0) == 0x80;
                    if (addr.isAnyLocalAddress() || addr.isLoopbackAddress()
                            || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()
                            || addr.isMulticastAddress() || ula || linkLocal) {
                        return null;
                    }
                    return sn;
                } catch (Exception ignored) {
                    return null;
                }
            }
            String[] o = sn.split("\\.", 3);
            int a, b;
            try { a = Integer.parseInt(o[0]); b = Integer.parseInt(o[1]); } catch (NumberFormatException x) { return null; }
            boolean internal = a == 10 || a == 127 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)
                || (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127);
            return internal ? null : sn;
        }

        private Pattern compiledWorkstationPattern() {
            if (workstationPattern == null) {
                try {
                    workstationPattern = Pattern.compile(workstationPatternSpec, Pattern.CASE_INSENSITIVE);
                } catch (Exception ignored) {
                    workstationPattern = WORKSTATION_HOST;
                }
            }
            return workstationPattern;
        }

        private boolean isWorkstation(String host) {
            return host != null && compiledWorkstationPattern().matcher(host).matches();
        }

        static boolean isMachineOrAnonymousAccount(String account) {
            if (account == null || account.isBlank()) return false;
            String s = account.trim().toLowerCase(Locale.ROOT);
            if (EXCLUDED_AUTH_ACCOUNTS.contains(s)) return true;
            int at = s.indexOf('@');
            String local = at > 0 ? s.substring(0, at) : s;
            int slash = Math.max(local.lastIndexOf('\\'), local.lastIndexOf('/'));
            if (slash >= 0 && slash + 1 < local.length()) local = local.substring(slash + 1);
            if (EXCLUDED_AUTH_ACCOUNTS.contains(local)) return true;
            return local.endsWith("$") || local.startsWith("dwm-") || local.startsWith("umfd-");
        }

        static boolean isAuthEvent(OCSFEvent e) {
            return e.class_uid != null
                && (e.class_uid == AUTH_CLASS_UID
                    || (e.class_uid == AUTH_FINDING_UID && e.rule_id != null && e.rule_id.startsWith("auth-")));
        }

        static boolean isLoginBaselineAuth(OCSFEvent e, String userEntityValue) {
            if (!isAuthEvent(e)) return false;
            String lt = lowerOrNull(e.logon_type);
            if (lt != null && EXCLUDED_BASELINE_LOGON_TYPES.contains(lt)) return false;
            String sid = lowerOrNull(e.session_id);
            if (sid != null && MACHINE_LOGON_IDS.contains(sid)) return false;
            if (isMachineOrAnonymousAccount(e.user_name)
                    || isMachineOrAnonymousAccount(e.user_key)
                    || isMachineOrAnonymousAccount(userEntityValue)) {
                return false;
            }
            return true;
        }

        private static boolean isServiceAccount(String account) {
            if (account == null || account.isBlank()) return false;
            String s = account.trim();
            int at = s.indexOf('@');
            if (at > 0) s = s.substring(0, at);
            int slash = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
            if (slash >= 0 && slash + 1 < s.length()) s = s.substring(slash + 1);
            return SERVICE_ACCOUNT.matcher(s).find();
        }

        private static String adminPortProto(Long dstPort) {
            if (dstPort == null) return null;
            switch (dstPort.intValue()) {
                case 22:   return "ssh";
                case 3389: return "rdp";
                case 5985: return "winrm";
                case 5986: return "winrm-tls";
                case 445:  return "smb";
                default:   return null;
            }
        }

        private int checkLateralEdges(BehaviorProfile b, String kind, OCSFEvent e,
                                      boolean isAuth, List<String> reasons) {
            boolean isSmb = e.rule_id != null && e.rule_id.startsWith("smb-session");
            boolean isNet = e.class_uid != null && e.class_uid == 4001L;
            if (!isAuth && !isSmb && !isNet) return 0;
            String explicitDst = hostKey(e.dst_hostname);
            String reportedHost = hostKey(e.hostname);
            String dstHost = explicitDst != null ? explicitDst : reportedHost;
            if (dstHost == null) return 0;

            String srcHost = hostKey(e.src_hostname);
            if (srcHost == null && explicitDst != null && reportedHost != null && !reportedHost.equals(dstHost)) {
                srcHost = reportedHost;
            }
            String srcSubnet = subnet24(e.src_ip);
            boolean srcIsServer = (srcHost != null && b.knownServerHosts.contains(srcHost))
                || (e.src_ip != null && b.knownServerHosts.contains(e.src_ip));

            int dev = 0;
            if (srcHost != null && !srcHost.equals(dstHost) && isWorkstation(srcHost) && isWorkstation(dstHost)) {
                String wsEdge = srcHost + "->" + dstHost;
                if (b.histTotal >= MIN_HIST && !b.knownAccessEdges.contains(wsEdge)) {
                    reasons.add("peer_workstation_lateral=" + wsEdge);
                    dev += 30;
                }
                b.addAccessEdge(wsEdge);
                return dev;
            }
            if (!isAuth && !isSmb) return 0;

            String srcLabel = srcHost != null ? srcHost
                : (e.src_ip != null && b.knownServerHosts.contains(e.src_ip) ? e.src_ip : srcSubnet);
            if (srcLabel == null) return 0;
            String edge = srcLabel + "->" + dstHost;
            if ("user".equals(kind)
                    && b.histTotal >= MIN_HIST
                    && !b.knownIps.isEmpty()
                    && b.knownAccessEdges.size() >= 2
                    && srcIsServer
                    && !isWorkstation(dstHost)
                    && !dstHost.equals(srcHost)
                    && !b.knownAccessEdges.contains(edge)) {
                reasons.add("lateral_server_to_server_hop=" + edge);
                dev += 35;
            }
            b.addAccessEdge(edge);
            if (!isWorkstation(dstHost)) {
                b.addServerHost(dstHost);
                if (e.dst_ip != null && !e.dst_ip.isBlank()) b.addServerHost(e.dst_ip.trim());
                if (explicitDst == null && e.device_ip != null && !e.device_ip.isBlank()) {
                    b.addServerHost(e.device_ip.trim());
                }
            }
            return dev;
        }

        private static int checkServiceAccountDrift(BehaviorProfile b, String value, OCSFEvent e,
                                                    boolean isAuth, boolean isProc, List<String> reasons) {
            boolean svcProfile = (b.nonInteractiveLogons >= MIN_HIST && b.interactiveLogons == 0)
                || isServiceAccount(value) || isServiceAccount(e.user_name);
            String lt = lowerOrNull(e.logon_type);
            if (isAuth && lt != null) {
                if (INTERACTIVE_LOGON_TYPES.contains(lt)) {
                    int dev = 0;
                    if (svcProfile) {
                        reasons.add("service_account_interactive_or_shell");
                        dev = 35;
                    }
                    b.interactiveLogons++;
                    return dev;
                }
                if (NON_INTERACTIVE_LOGON_TYPES.contains(lt)) {
                    b.nonInteractiveLogons++;
                }
            } else if (isProc && e.process_name != null && svcProfile) {
                String proc = e.process_name.trim().toLowerCase(Locale.ROOT);
                int slash = Math.max(proc.lastIndexOf('\\'), proc.lastIndexOf('/'));
                if (slash >= 0) proc = proc.substring(slash + 1);
                if (SHELL_PROCS.contains(proc)) {
                    reasons.add("service_account_interactive_or_shell");
                    return 35;
                }
            }
            return 0;
        }

        private static int checkAdminProtocol(BehaviorProfile b, OCSFEvent e, List<String> reasons) {
            String authProto = lowerOrNull(e.auth_protocol);
            String portProto = adminPortProto(e.dst_port);
            if (authProto == null && portProto == null) return 0;

            int dev = 0;
            boolean warm = b.histTotal >= MIN_HIST && b.knownProtocols.size() >= 2;
            String unseen = null;
            if (authProto != null && !b.knownProtocols.contains(authProto)) {
                unseen = authProto;
            } else if (portProto != null && !b.knownProtocols.contains(portProto)) {
                unseen = portProto;
            }
            if (warm && unseen != null) {
                reasons.add("new_admin_protocol=" + unseen);
                dev += 20;
            }
            if (authProto != null) b.addProtocol(authProto);
            if (portProto != null) b.addProtocol(portProto);
            return dev;
        }

        private static boolean writerIsSource(OCSFEvent e) {
            String source = hostKey(e.src_hostname);
            return source != null && source.equals(hostKey(e.hostname));
        }

        private static boolean sentBy(String kind, OCSFEvent e) {
            boolean own = e.src_ip == null || e.src_ip.equals(e.device_ip) || writerIsSource(e);
            if (own || !"src_ip".equals(kind)) return own || !"host".equals(kind);
            return !("inbound".equals(e.direction) || ("external".equals(e.direction) && e.dst_ip != null && e.dst_ip.equals(e.device_ip)));
        }

        private static int checkEgressSpike(BehaviorProfile b, String kind, OCSFEvent e, List<String> reasons) {
            if (e.bytes_out == null || e.bytes_out <= 0 || !sentBy(kind, e)) return 0;
            long bytes = e.bytes_out;
            int dev = 0;
            if (b.bytesOutSamples >= MIN_EGRESS_SAMPLES) {
                double threshold = Math.max(
                    MIN_EGRESS_FLOOR_BYTES,
                    b.ewmaBytesOutMean + 4.0 * Math.sqrt(Math.max(0.0, b.ewmaBytesOutVar)));
                if (bytes > threshold) {
                    reasons.add("egress_bytes_spike=" + bytes);
                    dev += 30;
                }
            }
            if (b.bytesOutSamples == 0) {
                b.ewmaBytesOutMean = bytes;
                b.ewmaBytesOutVar = 0.0;
            } else {
                double delta = bytes - b.ewmaBytesOutMean;
                b.ewmaBytesOutMean += ALPHA * delta;
                b.ewmaBytesOutVar = (1.0 - ALPHA) * (b.ewmaBytesOutVar + ALPHA * delta * delta);
            }
            b.bytesOutSamples++;
            return dev;
        }

        private static String hostKey(String h) {
            if (h == null) return null;
            String v = h.trim().toLowerCase(java.util.Locale.ROOT);
            while (v.startsWith("\\")) v = v.substring(1);
            if (v.isEmpty() || v.equals("-") || v.equals("localhost") || v.indexOf(':') >= 0) return null;
            boolean address = true;
            for (int i = 0; i < v.length() && address; i++) {
                char c = v.charAt(i);
                address = (c >= '0' && c <= '9') || c == '.';
            }
            if (address) return null;
            int dot = v.indexOf('.');
            return dot > 0 ? v.substring(0, dot) : v;
        }

        static boolean isPrivileged(OCSFEvent e) {
            return (e.class_uid != null && PRIV_CLASSES.contains(e.class_uid))
                || (e.rule_id != null && PRIV_RULE.matcher(e.rule_id).matches())
                || (e.class_uid != null && e.class_uid == PROC_CLASS_UID && e.cmd_line != null
                    && PRIV_CMD.matcher(e.cmd_line).find());
        }

        private static String lowerOrNull(String s) {
            return s == null || s.isBlank() ? null : s.trim().toLowerCase(java.util.Locale.ROOT);
        }

        private static final class SessionHit {
            BehaviorProfile.IssuerSession issuer;
            BehaviorProfile.UserSession   person;
            int deviation;
        }

        private static SessionHit sessionContext(BehaviorProfile b, OCSFEvent e, long evMs,
                                                 boolean newSubnet, List<String> reasons) {
            SessionHit hit = new SessionHit();
            String basis = lowerOrNull(e.user_key_basis);

            boolean inSession = e.session_id != null && !e.session_id.isBlank()
                    && !MACHINE_LOGON_IDS.contains(e.session_id.trim().toLowerCase());
            List<String> hosts = new ArrayList<>(2);
            for (String h : new String[] {hostKey(e.hostname), inSession ? hostKey(e.dst_hostname) : null}) {
                if (h != null && !hosts.contains(h)) hosts.add(h);
            }
            List<String> touched = hosts;
            if (hosts.isEmpty()) {
                String svc = lowerOrNull(e.session_issuer);
                if (svc == null) svc = lowerOrNull(e.device_product);
                touched = svc == null ? List.of() : List.of(svc);
            }
            List<String> firstTouch = new ArrayList<>();
            if (b.daysObserved >= 1 && b.systemEvents >= MIN_SYSTEM_HIST) {
                for (String t : touched) if (!b.knownSystems.contains(t)) firstTouch.add(t);
            }

            if (inSession) {
                String issuer = lowerOrNull(e.session_issuer);
                if (issuer == null) issuer = "";
                BehaviorProfile.IssuerSession s = b.session(issuer, e.session_id, evMs, SESSION_IDLE_MS);
                s.seen(evMs, e.class_uid, basis);
                String sid = issuer.isEmpty() ? e.session_id : issuer + "/" + e.session_id;
                String sn = subnet24(e.src_ip);
                if (sn != null && !s.subnets.contains(sn)) {
                    if (s.subnets.size() < BehaviorProfile.MAX_SESSION_SUBNETS) {
                        String before = String.join(",", s.subnets);
                        s.subnets.add(sn);
                        if (!before.isEmpty()) {
                            reasons.add("session_src_change=" + sn + " session=" + sid + " before=" + before);
                            hit.deviation += 25;
                        }
                    } else {
                        s.subnetsOmitted++;
                    }
                }
                boolean grew = false;
                for (String h : hosts) {
                    if (s.hosts.contains(h)) continue;
                    if (s.hosts.size() < BehaviorProfile.MAX_SESSION_HOSTS) { s.hosts.add(h); grew = true; }
                    else s.hostsOmitted++;
                }
                if (grew && s.hosts.size() >= FANOUT_HOSTS) {
                    reasons.add("session_host_fanout=" + s.hosts.size() + " session=" + sid
                                + " hosts=" + String.join(",", s.hosts));
                    hit.deviation += 25;
                }
                List<String> newHosts = new ArrayList<>(hosts);
                newHosts.retainAll(firstTouch);
                if (!newHosts.isEmpty()) {
                    reasons.add("session_new_host=" + String.join(",", newHosts) + " session=" + sid);
                    hit.deviation += 20;
                    firstTouch.removeAll(newHosts);
                }
                hit.issuer = s;
            }

            if (e.user_key != null && !e.user_key.isBlank() && !"local".equals(basis)) {
                BehaviorProfile.UserSession x = b.userSession;
                if (x == null || evMs - x.lastMs > XS_GAP_MS) {
                    x = BehaviorProfile.UserSession.start(evMs);
                    b.userSession = x;
                }
                if (evMs >= x.startMs - XS_GAP_MS) {
                    x.seen(evMs, basis);
                    for (String t : touched) {
                        if (x.systems.contains(t)) continue;
                        if (x.systems.size() < BehaviorProfile.MAX_XS_SYSTEMS) x.systems.add(t);
                        else x.systemsOmitted++;
                    }
                    if (!firstTouch.isEmpty()) {
                        reasons.add("xsession_new_system=" + String.join(",", firstTouch));
                        hit.deviation += 20;
                    }
                    String system = touched.isEmpty() ? null : touched.get(0);
                    boolean login = e.rule_id != null && e.rule_id.startsWith("auth-success");
                    boolean newSource = login && newSubnet;
                    String pub = publicSubnet(e.src_ip);
                    if (login && pub != null && system != null && !x.loginSources.containsKey(pub)) {
                        String from = null;
                        for (Map.Entry<String, String> ls : x.loginSources.entrySet()) {
                            if (!ls.getValue().equals(system)) from = ls.getKey() + "@" + ls.getValue();
                        }
                        if (x.loginSources.size() < BehaviorProfile.MAX_XS_SOURCES) x.loginSources.put(pub, system);
                        else x.loginSourcesOmitted++;
                        if (from != null) {
                            reasons.add("xsession_src_change=" + pub + "@" + system + " before=" + from);
                            hit.deviation += 25;
                            newSource = true;
                        }
                    }
                    if (newSource) {
                        x.newSourceLoginMs = evMs;
                        x.newSourceLogin = system == null ? subnet24(e.src_ip) : subnet24(e.src_ip) + "@" + system;
                        x.privReported = false;
                    }
                    long since = evMs - x.newSourceLoginMs;
                    if (!x.privReported && x.newSourceLoginMs > 0 && since >= 0 && since <= PRIV_AFTER_MS
                            && isPrivileged(e)) {
                        reasons.add("xsession_priv_after_new_src="
                                    + (e.rule_id != null ? e.rule_id : "class_uid_" + e.class_uid)
                                    + " login=" + x.newSourceLogin + " after=" + since / 1000 + "s");
                        hit.deviation += 35;
                        x.privReported = true;
                    }
                    hit.person = x;
                }
            }

            for (String t : touched) b.touch(t);
            if (!touched.isEmpty()) b.systemEvents++;
            return hit;
        }

        private static Map<String, Object> view(BehaviorProfile.IssuerSession s) {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("issuer",      s.issuer);
            v.put("id",          s.id);
            v.put("start",       java.time.Instant.ofEpochMilli(s.startMs).toString());
            v.put("last_seen",   java.time.Instant.ofEpochMilli(s.lastMs).toString());
            v.put("events",      s.events);
            v.put("hosts",       new ArrayList<>(s.hosts));
            if (s.hostsOmitted > 0) v.put("hosts_omitted", s.hostsOmitted);
            v.put("src_subnets", new ArrayList<>(s.subnets));
            if (s.subnetsOmitted > 0) v.put("src_subnets_omitted", s.subnetsOmitted);
            v.put("classes",     s.classes);
            if (s.classesOmitted > 0) v.put("classes_omitted", s.classesOmitted);
            if (s.basis != null) v.put("confidence", s.basis);
            v.put("inferred",    s.inferred);
            return v;
        }

        private static Map<String, Object> view(BehaviorProfile.UserSession x) {
            Map<String, Object> v = new LinkedHashMap<>();
            v.put("start",       java.time.Instant.ofEpochMilli(x.startMs).toString());
            v.put("last_seen",   java.time.Instant.ofEpochMilli(x.lastMs).toString());
            v.put("events",      x.events);
            v.put("systems",     new ArrayList<>(x.systems));
            if (x.systemsOmitted > 0) v.put("systems_omitted", x.systemsOmitted);
            List<String> logins = new ArrayList<>();
            for (Map.Entry<String, String> ls : x.loginSources.entrySet()) logins.add(ls.getKey() + "@" + ls.getValue());
            v.put("login_sources", logins);
            if (x.loginSourcesOmitted > 0) v.put("login_sources_omitted", x.loginSourcesOmitted);
            if (x.basis != null) v.put("confidence", x.basis);
            v.put("inferred",    x.inferred);
            return v;
        }

        @Override
        public void open(OpenContext openContext) {
            StateTtlConfig ttl = StateTtlConfig.newBuilder(Duration.ofDays(30))
                .setUpdateType(StateTtlConfig.UpdateType.OnReadAndWrite)
                .cleanupInRocksdbCompactFilter(1000L)
                .build();
            ValueStateDescriptor<BehaviorProfile> d =
                new ValueStateDescriptor<>("ueba-profile", BehaviorProfile.class);
            d.enableTimeToLive(ttl);
            state = getRuntimeContext().getState(d);
        }

        @Override
        public void processElement(Tuple3<String, String, OCSFEvent> in,
                                   Context ctx, Collector<String> out) throws Exception {
            OCSFEvent e = in.f2;
            long evMs      = e.time.toEpochMilli();
            long epochDay  = Math.floorDiv(evMs, 86_400_000L);
            int  hourOfDay = (int) (Math.floorMod(evMs, 86_400_000L) / 3_600_000L);
            String[] kv = in.f1.split(":", 2);
            String kind = kv[0], value = kv.length > 1 ? kv[1] : "";

            BehaviorProfile b = state.value();
            if (b == null) b = BehaviorProfile.init(in.f0, kind, value, epochDay, evMs);

            if (epochDay > b.curDayEpoch) {
                b.closeDay(ALPHA);
                b.curDayEpoch = epochDay;
            }
            if (epochDay == b.curDayEpoch) {
                b.curDayCount++;
            }

            long gapDays = (b.lastUpdateMs > 0 && evMs > b.lastUpdateMs) ? (evMs - b.lastUpdateMs) / 86_400_000L : 0;
            b.lastUpdateMs = Math.max(b.lastUpdateMs, evMs);

            List<String> reasons = new ArrayList<>();
            int deviation = 0;
            double std = b.stdDev();

            if (b.daysObserved >= MIN_DAYS && b.ewmaMean > 0) {
                double z = (b.curDayCount - b.ewmaMean) / Math.max(std, 1.0);
                if (z >= Z_THRESHOLD) {
                    reasons.add(String.format("daily_rate_spike z=%.1f (%d vs mean %.1f)",
                                              z, b.curDayCount, b.ewmaMean));
                    deviation += (int) Math.min(50, z * 10);
                }
            }

            boolean isRawAuth = isAuthEvent(e);
            boolean isAuth = isLoginBaselineAuth(e, "user".equals(kind) ? value : null);
            boolean newSubnet = false;
            if (isAuth) {

                if (b.histTotal >= MIN_HIST && b.hourHist[hourOfDay] == 0) {
                    reasons.add("new_login_hour=" + hourOfDay + "Z");
                    deviation += 30;
                }
                b.hourHist[hourOfDay]++;
                b.histTotal++;

                String subnet = subnet24(e.src_ip);
                if (("user".equals(kind) || "host".equals(kind)) && subnet != null) {
                    if (b.histTotal >= MIN_HIST && !b.knownIps.isEmpty() && !b.knownIps.contains(subnet)) {
                        reasons.add("new_src_subnet=" + subnet);
                        deviation += 25;
                        newSubnet = true;
                    }
                    b.addIp(subnet);
                }

                if ("user".equals(kind) && b.daysObserved >= MIN_DAYS && gapDays >= DORMANT_DAYS) {
                    reasons.add("dormant_reactivation=" + gapDays + "d");
                    deviation += 15;
                }
            }

            boolean isProc = e.class_uid != null && e.class_uid == PROC_CLASS_UID;
            if (isProc && "host".equals(kind) && e.process_name != null && !e.process_name.isEmpty()) {
                if (b.knownProcs.size() >= MIN_PROCS && !b.knownProcs.contains(e.process_name)) {
                    reasons.add("new_process_on_host=" + e.process_name);
                    deviation += 20;
                }
                b.addProc(e.process_name);
            }

            if ("user".equals(kind) || "host".equals(kind)) {
                deviation += checkLateralEdges(b, kind, e, isAuth, reasons);
                deviation += checkAdminProtocol(b, e, reasons);
            }
            deviation += checkEgressSpike(b, kind, e, reasons);
            if ("user".equals(kind)) {
                deviation += checkServiceAccountDrift(b, value, e, isRawAuth, isProc, reasons);
            }

            SessionHit hit = null;
            if ("user".equals(kind)) {
                hit = sessionContext(b, e, evMs, newSubnet, reasons);
                deviation += hit.deviation;
            }

            state.update(b);

            if (deviation >= EMIT_THRESHOLD && !reasons.isEmpty()) {
                deviation = Math.min(100, deviation);
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("ts",            java.time.Instant.ofEpochMilli(evMs).toString());
                payload.put("tenant_id",     b.tenantId);
                payload.put("entity_kind",   b.entityKind);
                payload.put("entity_value",  b.entityValue);
                payload.put("ueba_deviation", deviation);
                payload.put("baseline_rate", Math.round(b.ewmaMean * 100.0) / 100.0);
                payload.put("current_rate",  b.curDayCount);
                payload.put("reasons",       reasons);
                payload.put("detection_pillar", "ueba");
                payload.put("alert_type",    "UEBA_ANOMALY");
                payload.put("severity_id",   deviation >= 50 ? 4 : 3);
                payload.put("rule_id",       "ueba:" + reasons.get(0).split("[ =]")[0]);
                payload.put("rule_description",
                    "UEBA behavioural deviation for " + b.entityKind + " " + b.entityValue);

                if ("host".equals(kind))   payload.put("hostname",  value);
                if ("src_ip".equals(kind)) payload.put("src_ip",    value);

                if ("src_ip".equals(kind) && hostKey(e.src_hostname) != null && !writerIsSource(e)) {
                    payload.put("src_hostname", hostKey(e.src_hostname));
                }
                if (hit != null) {

                    payload.put("user_name", e.user_name != null ? e.user_name : value);
                    String confidence = lowerOrNull(e.user_key_basis);
                    boolean inferred = "name".equals(confidence);
                    if (e.user_key != null && !e.user_key.isBlank()) {
                        payload.put("user_key", e.user_key);
                        if (confidence != null) payload.put("user_key_basis", confidence);
                    }
                    if (hit.issuer != null) {
                        confidence = UserIdentity.weaker(confidence, hit.issuer.basis);
                        inferred |= hit.issuer.inferred;
                        payload.put("session", view(hit.issuer));
                    }
                    if (hit.person != null) {
                        confidence = UserIdentity.weaker(confidence, hit.person.basis);
                        inferred |= hit.person.inferred;
                        payload.put("user_session", view(hit.person));
                    }
                    if (confidence != null) payload.put("confidence", confidence);
                    payload.put("inferred", inferred);
                }
                out.collect(M.writeValueAsString(payload));
            }
        }
    }
}
