package io.aletheia.soc.model;

public final class UserIdentity {
    private UserIdentity() {}

    public static String personKey(OCSFEvent e) {
        if (e.user_key != null && !e.user_key.isBlank()) return e.user_key;
        if (e.user_name == null || e.user_name.isBlank() || e.user_name.endsWith("$")) return null;
        return e.user_name;
    }

    static int rank(String basis) {
        if (basis == null || basis.isBlank()) return Integer.MAX_VALUE;
        switch (basis) {
            case "uid":
            case "cert":    return 4;
            case "upn":     return 3;
            case "netbios": return 2;
            case "name":    return 1;
            default:        return 0;
        }
    }

    public static String weaker(String a, String b) {
        String w = rank(b) < rank(a) ? b : a;
        return w == null || w.isBlank() ? null : w;
    }
}
