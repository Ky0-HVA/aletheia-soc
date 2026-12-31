package io.aletheia.soc;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.api.common.serialization.DeserializationSchema;
import org.apache.flink.api.common.typeinfo.TypeInformation;

import java.io.IOException;

public class OCSFDeserializer implements DeserializationSchema<OCSFEvent> {
    private static final long serialVersionUID = 1L;
    private static final ObjectMapper M = new ObjectMapper()
        .findAndRegisterModules()
        .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    @Override
    public OCSFEvent deserialize(byte[] message) throws IOException {
        if (message == null || message.length == 0) return null;
        try {
            return M.readValue(message, OCSFEvent.class);
        } catch (IOException e) {

            return null;
        }
    }

    @Override
    public boolean isEndOfStream(OCSFEvent nextElement) { return false; }

    @Override
    public TypeInformation<OCSFEvent> getProducedType() {
        return TypeInformation.of(OCSFEvent.class);
    }
}
