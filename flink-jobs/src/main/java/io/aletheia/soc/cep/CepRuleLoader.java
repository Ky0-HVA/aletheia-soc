package io.aletheia.soc.cep;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class CepRuleLoader {
    private CepRuleLoader() {}
    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class RuleSet { public List<CepRule> rules; }

    public static List<CepRule> load(String path) throws Exception {
        if (path != null && !path.isEmpty()) {
            Path p = Path.of(path);
            if (Files.isRegularFile(p)) {
                try (InputStream in = Files.newInputStream(p)) { return parse(in); }
            }
        }
        try (InputStream in = CepRuleLoader.class.getResourceAsStream("/cep-rules.yaml")) {
            if (in == null) {
                throw new IllegalStateException("CEP rules not found at '" + path + "' and no bundled /cep-rules.yaml");
            }
            return parse(in);
        }
    }

    static List<CepRule> parse(InputStream in) throws Exception {
        RuleSet rs = YAML.readValue(in, RuleSet.class);
        return (rs == null || rs.rules == null) ? List.of() : rs.rules;
    }
}
