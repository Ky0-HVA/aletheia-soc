package io.aletheia.soc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.aletheia.soc.VendorIocAlerts.Candidate;
import io.aletheia.soc.VendorIocAlerts.Settings;
import io.aletheia.soc.model.OCSFEvent;
import io.aletheia.soc.sigma.SigmaMatcher;
import org.apache.flink.api.common.functions.OpenContext;
import org.apache.flink.metrics.MetricGroup;
import org.apache.flink.streaming.api.functions.ProcessFunction;
import org.apache.flink.util.Collector;

import java.io.IOException;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.logging.Logger;

public final class VendorIocMatcher extends ProcessFunction<WireEvent, Candidate> {
    private static final long serialVersionUID = 1L;
    private static final Logger LOG = Logger.getLogger(VendorIocMatcher.class.getName());

    private final Settings s;
    private transient IocList iocs;
    private transient Map<String, Set<String>> muted;
    private transient long lastMutesMs;
    transient ChannelMetrics metrics;

    public VendorIocMatcher(Settings s) { this.s = s; }

    @Override
    public void open(OpenContext openContext) {
        MetricGroup group = null;
        try {
            group = getRuntimeContext().getMetricGroup();
        } catch (IllegalStateException ignored) {

        }
        metrics = new ChannelMetrics(group);
        iocs = IocList.open(s.iocFile);
        muted = Map.of();
        loadMutes();
        lastMutesMs = System.currentTimeMillis();
        LOG.info("[vendor-ioc] " + (s.enabled ? "on" : "OFF (--vendor-ioc off): no vendor verdict and no IOC match "
                 + "is raised by this job") + "; " + iocs.size() + " address indicator(s), vendor severity >= "
                 + s.minSeverity);
    }

    private void loadMutes() {
        if (s.overridesFile == null) return;
        try {
            muted = SigmaMatcher.disabledByTenant(s.overridesFile);
        } catch (IOException | RuntimeException e) {
            LOG.severe("[vendor-ioc] tenant overrides unreadable (" + s.overridesFile + ") — keeping the mutes of "
                       + muted.size() + " tenant(s) in memory: " + e);
        }
    }

    private void reloadIfDue(long nowMs) {
        iocs.reloadIfDue(nowMs);
        if (nowMs - lastMutesMs > IocList.RELOAD_MS) {
            lastMutesMs = nowMs;
            loadMutes();
        }
    }

    private boolean typedMiss(OCSFEvent e) {
        return e != null && (e.severity_id == null || e.severity_id < s.minSeverity)
            && !iocs.contains(e.src_ip) && !iocs.contains(e.dst_ip);
    }

    @Override
    public void processElement(WireEvent w, Context ctx, Collector<Candidate> out) throws Exception {
        if (!s.enabled || w == null || w.json == null) return;
        long now = System.currentTimeMillis();
        reloadIfDue(now);
        if (typedMiss(w.event)) return;
        JsonNode doc;
        try {
            doc = VendorIocAlerts.M.readTree(w.json);
        } catch (IOException e) {
            return;
        }
        if (doc == null || !doc.isObject()) return;
        ObjectNode src = (ObjectNode) doc;
        boolean verdict = VendorIocAlerts.severity(src) >= s.minSeverity;
        String ioc = VendorIocAlerts.matchedIoc(src, iocs);
        if (!verdict && ioc == null) return;
        long happened = VendorIocAlerts.epochMs(src.get("time"), now);
        if (now - happened > s.maxEventAgeSeconds * 1000) {
            if (verdict) metrics.channel(VendorIocAlerts.VENDOR, "old");
            if (ioc != null) metrics.channel(VendorIocAlerts.TI, "old");
            return;
        }
        String tenant = VendorIocAlerts.tenant(src);
        long arrived = VendorIocAlerts.epochMs(src.get("ingest_ts"), now);
        if (verdict) {
            ObjectNode alert = tenant.isEmpty() ? null : VendorIocAlerts.vendorAlert(src, tenant, s.minSeverity);
            raise(out, w, src, tenant, VendorIocAlerts.VENDOR, s.sigmaTopic, alert,
                  VendorIocAlerts.vendor(src) + "\u001f" + src.path("rule_id").asText(""), arrived,
                  alert == null ? "" : VendorIocAlerts.windowKey(src, alert));
        }
        if (ioc != null) {
            ObjectNode alert = tenant.isEmpty() ? null : VendorIocAlerts.tiAlert(src, tenant, ioc);
            raise(out, w, src, tenant, VendorIocAlerts.TI, s.tiTopic, alert, ioc, arrived, "");
        }
    }

    private void raise(Collector<Candidate> out, WireEvent w, ObjectNode src, String tenant, String channel, String topic,
                       ObjectNode alert, String scope, long arrived, String windowKey) throws IOException {
        metrics.channel(channel, "matched");
        if (alert == null) {
            metrics.channel(channel, "untenanted");
            LOG.warning("[vendor-ioc] " + channel + " event " + w.id + " names no tenant_id — not emitted");
            return;
        }
        Candidate c = new Candidate();
        c.tenant = tenant;
        c.channel = channel;
        c.topic = topic;
        c.ruleId = alert.get("rule_id").asText();
        c.scope = scope;
        c.severity = alert.path("severity_id").asInt();
        c.detail = VendorIocAlerts.detail(channel, scope, src, alert);
        c.docId = w.id;
        c.arrivedMs = arrived;
        c.windowKey = windowKey;
        if (muted.getOrDefault(tenant, Set.of()).contains(c.ruleId.toLowerCase(Locale.ROOT))) {
            metrics.suppressed(tenant, channel, "muted");
            return;
        }
        c.alert = VendorIocAlerts.M.writeValueAsString(alert);
        out.collect(c);
    }
}
