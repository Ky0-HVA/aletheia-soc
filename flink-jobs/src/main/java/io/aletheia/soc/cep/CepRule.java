package io.aletheia.soc.cep;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;

import java.io.Serializable;
import java.util.List;

@JsonIgnoreProperties(ignoreUnknown = true)
public class CepRule implements Serializable {
    public String name;
    public int severity = 3;
    public String status = "stable";
    public List<String> mitre;
    public List<String> key_by;
    public boolean keep_empty_key = false;
    public List<Step> steps;

    long window() {
        return steps.stream().mapToLong(s -> s.within_seconds * 1000L).filter(w -> w > 0).min().orElse(Long.MAX_VALUE);
    }

    public boolean isDeprecated() { return "deprecated".equalsIgnoreCase(status); }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Step implements Serializable {
        public String  as;

        @JsonProperty("where")
        public transient JsonNode where;
        public int     times_or_more = 0;
        public List<String> distinct;
        public int     within_seconds = 0;
    }
}
