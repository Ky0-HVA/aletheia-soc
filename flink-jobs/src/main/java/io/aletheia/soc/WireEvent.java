package io.aletheia.soc;

import io.aletheia.soc.model.OCSFEvent;

import java.io.Serializable;

public class WireEvent implements Serializable {

    public String id;
    public String json;

    public OCSFEvent event;

    public WireEvent() {}

    public WireEvent(String id, String json, OCSFEvent event) {
        this.id = id;
        this.json = json;
        this.event = event;
    }
}
