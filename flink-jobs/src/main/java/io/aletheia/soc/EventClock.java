package io.aletheia.soc;

import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.api.common.eventtime.WatermarkStrategy;
import org.apache.flink.metrics.Counter;
import org.apache.flink.streaming.api.operators.AbstractStreamOperator;
import org.apache.flink.streaming.api.operators.OneInputStreamOperator;
import org.apache.flink.streaming.api.watermark.Watermark;
import org.apache.flink.streaming.runtime.streamrecord.StreamRecord;
import org.apache.flink.util.function.SerializableFunction;

import java.time.Duration;

public final class EventClock {
    private EventClock() {}

    static final long KEEP_LATE_MS = Duration.ofMinutes(15).toMillis();

    public static <T> WatermarkStrategy<T> strategy(SerializableFunction<T, OCSFEvent> event) {
        return WatermarkStrategy
            .<T>forBoundedOutOfOrderness(Duration.ofSeconds(Secrets.watermarkOutOfOrdernessSeconds()))
            .withTimestampAssigner((r, recordTs) -> stamp(r == null ? null : event.apply(r), recordTs, System.currentTimeMillis()))
            .withIdleness(Duration.ofMinutes(1));
    }

    static long stamp(OCSFEvent e, long recordTs, long now) {
        return e == null || e.time == null ? recordTs : Math.min(e.time.toEpochMilli(), now);
    }

    static final class NeverLate extends AbstractStreamOperator<OCSFEvent> implements OneInputStreamOperator<OCSFEvent, OCSFEvent> {
        private transient long watermark;
        private transient Counter kept;
        private transient Counter tooLate;

        @Override
        public void open() throws Exception {
            super.open();
            watermark = Long.MIN_VALUE;
            kept = getMetricGroup().counter("lateEventsKept");
            tooLate = getMetricGroup().counter("lateEventsTooOld");
        }

        @Override
        public void processElement(StreamRecord<OCSFEvent> r) {
            if (r.hasTimestamp() && r.getTimestamp() <= watermark) {
                boolean keep = watermark - r.getTimestamp() <= KEEP_LATE_MS;
                (keep ? kept : tooLate).inc();
                if (keep) r.setTimestamp(watermark + 1);
            }
            output.collect(r);
        }

        @Override
        public void processWatermark(Watermark mark) throws Exception {
            watermark = mark.getTimestamp();
            super.processWatermark(mark);
        }
    }
}
