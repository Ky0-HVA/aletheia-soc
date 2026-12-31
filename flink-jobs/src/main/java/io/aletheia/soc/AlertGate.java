package io.aletheia.soc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.aletheia.soc.VendorIocAlerts.Candidate;
import io.aletheia.soc.VendorIocAlerts.OutAlert;
import io.aletheia.soc.VendorIocAlerts.Settings;
import io.aletheia.soc.cep.MatchExtractors;
import org.apache.flink.api.common.functions.OpenContext;
import org.apache.flink.api.common.state.MapState;
import org.apache.flink.api.common.state.MapStateDescriptor;
import org.apache.flink.api.common.state.StateTtlConfig;
import org.apache.flink.metrics.MetricGroup;
import org.apache.flink.streaming.api.functions.KeyedProcessFunction;
import org.apache.flink.util.Collector;

import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.logging.Logger;

public final class AlertGate extends KeyedProcessFunction<String, Candidate, OutAlert> {
    private static final long serialVersionUID = 1L;
    private static final Logger LOG = Logger.getLogger(AlertGate.class.getName());
    private static final long HOUR_MS = 3_600_000;

    static final int LISTED_MAX = MatchExtractors.LISTED_MAX, LISTED_BYTES = MatchExtractors.LISTED_BYTES;

    private static final Set<String> SENSORS = Set.of("falco", "tetragon");
    private static final String[][] TOUCHED = {{"file_hash", "hash"}, {"reg_key", "registry key"}, {"reg_value", "value"},
        {"target_user", "account"}, {"target_process", "process"}, {"image_loaded", "module"}, {"wmi_target", "WMI target"}};

    public static class Held implements Serializable {
        public String window;
        public String topic;
        public String key;
        public String channel;
        public boolean flood;

        public long sent;
        public long count;
        public long fresh;
        public long firstMs;
        public long lastMs;

        public String alert;
        public String docId;

        public String names = "{}";

        public boolean full;

        public long seenMs;

        public Held() {}
    }

    private final Settings s;
    transient MapState<String, Long> counts;

    transient MapState<String, String> windows;

    transient MapState<String, Held> held;
    transient ChannelMetrics metrics;

    public AlertGate(Settings s) { this.s = s; }

    private static StateTtlConfig ttl(Duration life) {
        return StateTtlConfig.newBuilder(life)
            .setUpdateType(StateTtlConfig.UpdateType.OnCreateAndWrite)
            .setStateVisibility(StateTtlConfig.StateVisibility.NeverReturnExpired)
            .cleanupInRocksdbCompactFilter(1000L)
            .build();
    }

    private static <V> MapStateDescriptor<String, V> state(String name, Class<V> type, Duration life) {
        MapStateDescriptor<String, V> d = new MapStateDescriptor<>(name, String.class, type);
        d.enableTimeToLive(ttl(life));
        return d;
    }

    @Override
    public void open(OpenContext openContext) {
        Duration window = Duration.ofSeconds(s.windowSeconds);
        counts = getRuntimeContext().getMapState(state("alert-counts", Long.class, Duration.ofHours(2)));
        windows = getRuntimeContext().getMapState(state("vendor-windows", String.class, window));

        held = getRuntimeContext().getMapState(state("alert-held", Held.class, Duration.ofDays(7)));
        attach(getRuntimeContext().getMetricGroup());
    }

    void attach(MetricGroup group) {
        metrics = new ChannelMetrics(group);
    }

    @Override
    public void processElement(Candidate c, Context ctx, Collector<OutAlert> out) throws Exception {
        long now = ctx.timerService().currentProcessingTime();
        admit(c, now).forEach(out::collect);
        long every = s.refreshSeconds * 1000;
        ctx.timerService().registerProcessingTimeTimer((now / every + 1) * every);
    }

    @Override
    public void onTimer(long timestamp, OnTimerContext ctx, Collector<OutAlert> out) throws Exception {
        refresh(timestamp).forEach(out::collect);
        if (!held.isEmpty()) ctx.timerService().registerProcessingTimeTimer(timestamp + s.refreshSeconds * 1000);
    }

    List<OutAlert> admit(Candidate c, long nowMs) throws Exception {
        List<OutAlert> out = new ArrayList<>(1);
        String key = c.detail;
        Held h = held.get(key);
        String window = c.windowKey.isEmpty() ? window(h, c) : window(c);
        boolean flood = false;
        if (h == null || !h.window.equals(window)) {
            flood = !spend(c, nowMs);
            if (flood) {
                key = summaryKey(c, nowMs);
                h = held.get(key);
                window = window(h, c);
            }
        }
        boolean opens = h == null || !h.window.equals(window);
        if (opens) {
            if (h != null && h.fresh > 0) out.add(tell(h));
            if (h == null) counts.put(live(c.channel), count(live(c.channel)) + 1);
            h = open(c, window, flood);
        }
        add(h, c);
        h.seenMs = nowMs;
        if (opens || (h.flood ? h.full && spend("names", c, nowMs) : h.sent < s.repeatDirect && spend("repeat", c, nowMs))) {
            out.add(tell(h));
        } else {
            metrics.channel(c.channel, h.flood ? "summarised" : "held");
        }
        held.put(key, h);
        return out;
    }

    List<OutAlert> refresh(long nowMs) throws Exception {
        List<String> due = new ArrayList<>();
        List<String> over = new ArrayList<>();
        Map<String, Long> kept = new HashMap<>(Map.of(VendorIocAlerts.VENDOR, 0L, VendorIocAlerts.TI, 0L));
        for (Map.Entry<String, Held> e : held.entries()) {
            Held h = e.getValue();
            if (h.fresh == 0 && nowMs - h.seenMs > s.windowSeconds * 1000) {
                over.add(e.getKey());
                continue;
            }
            kept.merge(h.channel, 1L, Long::sum);
            if (h.fresh > 0) due.add(e.getKey());
        }
        for (String key : over) held.remove(key);
        for (Map.Entry<String, Long> e : kept.entrySet()) counts.put(live(e.getKey()), e.getValue());
        List<OutAlert> out = new ArrayList<>(due.size());
        for (String key : due) {
            Held h = held.get(key);
            if (h == null) continue;
            out.add(tell(h));
            held.put(key, h);
        }
        return out;
    }

    private boolean near(long firstMs, long lastMs, Candidate c) {
        long width = s.windowSeconds * 1000;
        return firstMs - width <= c.arrivedMs && c.arrivedMs <= lastMs + width;
    }

    private String window(Held h, Candidate c) {
        return h != null && near(h.firstMs, h.lastMs, c) ? h.window : c.docId;
    }

    private String window(Candidate c) throws Exception {
        String key = c.windowKey;
        String[] was = windows.contains(key) ? windows.get(key).split("\\|", 3) : null;
        long first = c.arrivedMs;
        long last = c.arrivedMs;
        String id = c.docId;
        if (was != null && near(Long.parseLong(was[0]), Long.parseLong(was[1]), c)) {
            first = Long.parseLong(was[0]);
            last = Math.max(Long.parseLong(was[1]), c.arrivedMs);
            id = was[2];
        }
        windows.put(key, first + "|" + last + "|" + id);
        return id;
    }

    private long count(String key) throws Exception {
        Long v = counts.get(key);
        return v == null ? 0 : v;
    }

    private static String hour(String what, String channel, long nowMs) {
        return what + "|" + channel + "|" + nowMs / HOUR_MS;
    }

    private static String live(String channel) {
        return "live|" + channel;
    }

    private static String rule(Candidate c) {
        return c.channel + "|" + c.severity + "|" + c.scope;
    }

    private boolean spend(Candidate c, long nowMs) throws Exception {
        String channel = hour("new", c.channel, nowMs);
        String rule = hour("rule", rule(c), nowMs);
        if (count(channel) >= s.channelCap || count(live(c.channel)) >= s.channelCap || count(rule) >= s.ruleCap) return false;
        counts.put(channel, count(channel) + 1);
        counts.put(rule, count(rule) + 1);
        return true;
    }

    private boolean spend(String what, Candidate c, long nowMs) throws Exception {
        String key = hour(what, c.channel, nowMs);
        if (count(key) >= s.channelCap) return false;
        counts.put(key, count(key) + 1);
        return true;
    }

    private String summaryKey(Candidate c, long nowMs) throws Exception {
        String mine = "flood|" + rule(c);
        if (held.contains(mine)) return mine;
        String opened = hour("flood", c.channel, nowMs);
        if (count(opened) >= s.channelCap || count(live(c.channel)) >= 2L * s.channelCap) {
            return "flood|" + c.channel + "|" + c.severity;
        }
        counts.put(opened, count(opened) + 1);
        LOG.warning("[vendor-ioc] flood: tenant=" + c.tenant + " channel=" + c.channel + " rule=" + c.scope.replace('\u001f', ' ')
                    + " passed " + s.ruleCap + " different detections in the hour, or its channel " + s.channelCap
                    + ": the rest are told in one summary alert every " + s.refreshSeconds + " s");
        return mine;
    }

    private static Held open(Candidate c, String window, boolean flood) {
        Held h = new Held();
        h.window = window;
        h.topic = c.topic;
        h.key = c.tenant + ":" + c.ruleId;
        h.channel = c.channel;
        h.flood = flood;
        h.firstMs = c.arrivedMs;
        h.lastMs = c.arrivedMs;
        return h;
    }

    private static void add(Held h, Candidate c) throws Exception {
        h.count++;
        h.fresh++;
        h.firstMs = Math.min(h.firstMs, c.arrivedMs);
        h.lastMs = Math.max(h.lastMs, c.arrivedMs);
        if (h.alert == null || !h.flood) {
            h.alert = c.alert;
            h.docId = c.docId;
        }
        if (h.flood) name(h, c);
    }

    private static Map<String, String> named(Candidate c, JsonNode alert) {
        JsonNode raw = alert.path("_raw");
        String ran = raw.path("cmd_line").asText(""), query = raw.path("url_query").asText("");
        String parent = raw.path("parent_process_name").asText(""), to = raw.path("dst_ip").asText("");
        Map<String, String> out = new LinkedHashMap<>();
        out.put("rules", c.scope.substring(c.scope.indexOf('\u001f') + 1));
        out.put("hosts", alert.path("hostname").asText(""));
        out.put("users", alert.path("user_name").asText(""));
        out.put("src_ips", alert.path("src_ip").asText(""));
        out.put("dst_ips", alert.path("dst_ip").asText(""));
        out.put("commands", MatchExtractors.said(ran, parent));
        out.put("files", raw.path("file_path").asText(""));
        out.put("urls", raw.path("url_path").asText("") + (query.isEmpty() ? "" : "?" + query));
        out.put("names", raw.path("dns_query").asText(""));

        out.put("sentences", ran.isBlank() ? raw.path("rule_description").asText("") : "");
        StringJoiner touched = new StringJoiner(" | ");
        for (String[] t : TOUCHED) {
            String v = raw.path(t[0]).asText("");
            boolean who = t[0].equals("target_user") && raw.path("class_uid").asLong() == MatchExtractors.SIGN_IN;
            if (!v.isBlank() && !who) touched.add(t[1] + " " + v);
        }
        if (ran.isBlank() && !raw.path("process_name").asText("").isBlank()) touched.add("program " + raw.path("process_name").asText());

        if (SENSORS.contains(raw.path("aletheia").path("vendor").asText("")) && !to.isBlank()) touched.add("to " + to + ":" + raw.path("dst_port").asText(""));
        out.put("touched", touched.toString());
        return out;
    }

    private static void name(Held h, Candidate c) throws Exception {
        ObjectNode all = (ObjectNode) VendorIocAlerts.M.readTree(h.names);
        JsonNode alert = VendorIocAlerts.M.readTree(c.alert);
        int used = h.names.getBytes(StandardCharsets.UTF_8).length;
        for (Map.Entry<String, String> list : named(c, alert).entrySet()) {
            String v = list.getValue();
            if (v.isEmpty()) continue;
            ArrayNode got = all.withArray(list.getKey());
            boolean known = false;
            for (JsonNode x : got) known |= x.asText().equals(v);
            if (known) continue;
            int size = VendorIocAlerts.M.writeValueAsBytes(v).length + 1;
            if (got.size() < LISTED_MAX && used + size < LISTED_BYTES) {
                got.add(v);
                used += size;
                h.full |= got.size() == LISTED_MAX;
            } else {
                ObjectNode more = all.withObject("/not_listed");
                more.put(list.getKey(), more.path(list.getKey()).asLong() + 1);
                h.full = true;
            }
        }
        h.names = VendorIocAlerts.M.writeValueAsString(all);
    }

    private OutAlert tell(Held h) throws Exception {
        ObjectNode alert = (ObjectNode) VendorIocAlerts.M.readTree(h.alert);
        ObjectNode win = alert.putObject("dedup_window");
        win.put("id", h.window);
        win.put("opened", h.window.equals(h.docId) && h.sent == 0);
        if (h.fresh > 1 || h.flood) {
            ObjectNode repeat = alert.putObject("repeat");
            repeat.put("count", h.count);
            repeat.put("new", h.fresh);
            repeat.put("first", Instant.ofEpochMilli(h.firstMs).toString());
            repeat.put("last", Instant.ofEpochMilli(h.lastMs).toString());
            if (h.flood) {
                repeat.put("flood", true);
                repeat.setAll((ObjectNode) VendorIocAlerts.M.readTree(h.names));
                h.names = "{}";
                h.full = false;
            }
        }
        h.sent++;
        h.fresh = 0;
        if (!h.flood) h.alert = null;
        metrics.channel(h.channel, "emitted");
        return new OutAlert(h.topic, h.key, VendorIocAlerts.M.writeValueAsString(alert));
    }
}
