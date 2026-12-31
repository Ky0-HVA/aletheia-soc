package io.aletheia.soc;

import org.apache.flink.metrics.Counter;
import org.apache.flink.metrics.MetricGroup;
import org.apache.flink.metrics.SimpleCounter;

import java.util.HashMap;
import java.util.Map;

final class ChannelMetrics {
    private final MetricGroup root;
    private final Map<String, Counter> counters = new HashMap<>();

    ChannelMetrics(MetricGroup operatorGroup) {
        this.root = operatorGroup == null ? null : operatorGroup.addGroup("vendor_ioc");
    }

    void channel(String channel, String name) {
        counters.computeIfAbsent(name + "|" + channel, k -> root == null ? new SimpleCounter()
            : root.addGroup("channel", channel).counter(name)).inc();
    }

    void suppressed(String tenant, String channel, String reason) {
        counters.computeIfAbsent("suppressed|" + tenant + "|" + channel + "|" + reason,
            k -> root == null ? new SimpleCounter()
                : root.addGroup("tenant_id", tenant).addGroup("channel", channel).addGroup("reason", reason)
                      .counter("suppressed")).inc();
    }

    long count(String key) {
        Counter c = counters.get(key);
        return c == null ? 0 : c.getCount();
    }
}
