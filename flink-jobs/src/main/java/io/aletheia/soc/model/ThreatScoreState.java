package io.aletheia.soc.model;

import java.io.Serializable;

public class ThreatScoreState implements Serializable {
    private static final long serialVersionUID = 1L;

    public String tenantId;
    public String entityKind;
    public String entityValue;
    public double score;
    public long   lastUpdateMs;

    public java.util.LinkedHashMap<String, Double> contributors = new java.util.LinkedHashMap<>();

    public long contributorsOmitted;

    public java.util.LinkedHashMap<String, Long> sigmaSeenMs = new java.util.LinkedHashMap<>();

    public java.util.LinkedHashMap<String, Long> failedCallMs = new java.util.LinkedHashMap<>();

    public String userKeyBasis;

    public long lastOverMs;

    public static ThreatScoreState init(String tid, String kind, String v, long now) {
        ThreatScoreState s = new ThreatScoreState();
        s.tenantId = tid; s.entityKind = kind; s.entityValue = v;
        s.score = 0.0; s.lastUpdateMs = now;
        return s;
    }
}
