package io.aletheia.soc;

public final class Secrets {
    private Secrets() {}

    public static String requiredEnv(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) {
            throw new IllegalStateException(
                "environment variable " + name + " is unset or empty. Credentials are read from the "
              + "environment, never from argv; check the secretKeyRef on this pod.");
        }
        return v;
    }

    public static String optionalEnv(String name, String fallback) {
        String v = System.getenv(name);
        return (v == null || v.isBlank()) ? fallback : v;
    }

    public static long watermarkOutOfOrdernessSeconds() {
        String raw = optionalEnv("FLINK_WATERMARK_OUT_OF_ORDERNESS_S", "90").trim();
        try {
            long parsed = Long.parseLong(raw);
            return Math.max(0L, parsed);
        } catch (NumberFormatException ignored) {
            return 90L;
        }
    }
}
