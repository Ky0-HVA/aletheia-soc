package io.aletheia.soc.cep;

import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.api.common.functions.OpenContext;
import org.apache.flink.api.common.state.MapState;
import org.apache.flink.api.common.state.MapStateDescriptor;
import org.apache.flink.api.common.state.StateTtlConfig;
import org.apache.flink.streaming.api.functions.KeyedProcessFunction;
import org.apache.flink.util.Collector;

import java.time.Duration;
import java.util.ArrayList;

public final class OncePerValue extends KeyedProcessFunction<String, OCSFEvent, OCSFEvent> {
    private static final long serialVersionUID = 1L;
    private static final int PARTS = 15;

    private final ArrayList<String> fields;
    private final Duration window;
    transient MapState<String, Long> sent;

    public OncePerValue(CepRule.Step s) {
        this.fields = new ArrayList<>(s.distinct);
        this.window = Duration.ofSeconds(s.within_seconds);
    }

    @Override
    public void open(OpenContext ctx) {
        var d = new MapStateDescriptor<>("sent", String.class, Long.class);
        d.enableTimeToLive(StateTtlConfig.newBuilder(window).build());
        sent = getRuntimeContext().getMapState(d);
    }

    @Override
    public void processElement(OCSFEvent e, Context ctx, Collector<OCSFEvent> out) throws Exception {
        String value = WhereDSL.valueOf(e, fields);
        if (value == null) return;
        long at = e.time.toEpochMilli();
        if (ctx.timestamp() <= ctx.timerService().currentWatermark()) {
            out.collect(e);
            return;
        }
        Long before = sent.get(value);
        if (before != null && Math.abs(at - before) < window.toMillis() / PARTS) return;
        sent.put(value, at);
        out.collect(e);
    }
}
