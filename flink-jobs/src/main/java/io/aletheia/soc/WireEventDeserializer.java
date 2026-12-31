package io.aletheia.soc;

import org.apache.flink.api.common.typeinfo.TypeInformation;
import org.apache.flink.connector.kafka.source.reader.deserializer.KafkaRecordDeserializationSchema;
import org.apache.flink.util.Collector;
import org.apache.kafka.clients.consumer.ConsumerRecord;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class WireEventDeserializer implements KafkaRecordDeserializationSchema<WireEvent> {
    private static final long serialVersionUID = 1L;
    private final OCSFDeserializer typed = new OCSFDeserializer();

    @Override
    public void deserialize(ConsumerRecord<byte[], byte[]> record, Collector<WireEvent> out) throws IOException {
        byte[] value = record.value();
        if (value == null || value.length == 0) return;
        out.collect(new WireEvent(record.topic() + "/" + record.partition() + "/" + record.offset(),
                                  new String(value, StandardCharsets.UTF_8), typed.deserialize(value)));
    }

    @Override
    public TypeInformation<WireEvent> getProducedType() {
        return TypeInformation.of(WireEvent.class);
    }
}
