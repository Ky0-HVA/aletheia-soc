package io.aletheia.soc.sigma;

import com.fasterxml.jackson.databind.JsonNode;
import io.aletheia.soc.model.OCSFEvent;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

final class SigmaExpr {
    private SigmaExpr() {}

    interface Node { boolean eval(View v); }

    static final class Stats { long overBudget; }

    static final String[] FIELDS = {
        "process_name", "parent_process_name", "cmd_line", "user_name", "computer",
        "process_pid", "parent_pid", "session_id", "file_path", "image_loaded", "reg_key",
        "reg_value", "dns_query", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
        "url_path", "url_query", "http_method", "http_referer", "http_user_agent", "rule_id",
        "process_path", "original_file_name", "parent_cmd_line", "src_hostname", "dst_hostname",
        "actor_user", "actor_domain", "actor_uid", "logon_type",
    };
    static final int PROCESS_NAME = field("process_name");

    static int field(String name) {
        for (int i = 0; i < FIELDS.length; i++) {
            if (FIELDS[i].equals(name)) return i;
        }
        throw new IllegalArgumentException("unknown field `" + name + "`");
    }

    static String read(OCSFEvent e, int f) {
        switch (FIELDS[f]) {
            case "process_name":        return e.process_name;
            case "parent_process_name": return e.parent_process_name;
            case "cmd_line":            return e.cmd_line;
            case "user_name":           return e.user_name;
            case "computer":            return e.fqdn != null && !e.fqdn.isEmpty() ? e.fqdn : e.hostname;
            case "process_pid":         return e.process_pid;
            case "parent_pid":          return e.parent_pid;
            case "session_id":          return e.session_id;
            case "file_path":           return e.file_path;
            case "image_loaded":        return e.image_loaded;
            case "reg_key":             return e.reg_key;
            case "reg_value":           return e.reg_value;
            case "dns_query":           return e.dns_query;
            case "src_ip":              return e.src_ip;
            case "dst_ip":              return e.dst_ip;
            case "src_port":            return e.src_port == null ? null : Long.toString(e.src_port);
            case "dst_port":            return e.dst_port == null ? null : Long.toString(e.dst_port);
            case "protocol":            return e.protocol;
            case "url_path":            return e.url_path;
            case "url_query":           return e.url_query;
            case "http_method":         return e.http_method;
            case "http_referer":        return e.http_referer;
            case "http_user_agent":     return e.http_user_agent;
            case "rule_id":             return e.rule_id;
            case "process_path":        return e.process_path;
            case "original_file_name":  return e.original_file_name;
            case "parent_cmd_line":     return e.parent_cmd_line;
            case "src_hostname":        return e.src_hostname;
            case "dst_hostname":        return e.dst_hostname;
            case "actor_user":          return e.actor_user;
            case "actor_domain":        return e.actor_domain;
            case "actor_uid":           return e.actor_uid;
            case "logon_type":          return e.logon_type;
            default: throw new IllegalStateException("field `" + FIELDS[f] + "` has no reader");
        }
    }

    static {
        OCSFEvent probe = new OCSFEvent();
        for (int i = 0; i < FIELDS.length; i++) read(probe, i);
    }

    static final class View {
        private final OCSFEvent e;
        private final String[] raw = new String[FIELDS.length];
        private final String[] low = new String[FIELDS.length];
        private final boolean[] got = new boolean[FIELDS.length];

        View(OCSFEvent e) { this.e = e; }

        String raw(int f) {
            if (!got[f]) { raw[f] = read(e, f); got[f] = true; }
            return raw[f];
        }

        String lower(int f) {
            String l = low[f];
            if (l == null) {
                String r = raw(f);
                if (r == null) return null;
                l = low[f] = r.toLowerCase(Locale.ROOT);
            }
            return l;
        }
    }

    static Node parse(JsonNode n, Stats stats) {
        if (n == null || !n.isObject()) throw new IllegalArgumentException("a node must be an object");
        if (n.has("field")) return Leaf.parse(n, stats);
        if (n.has("all")) return new All(children(n.get("all"), stats));
        if (n.has("any")) return new Any(children(n.get("any"), stats));
        if (n.has("not")) return new Not(parse(n.get("not"), stats));
        throw new IllegalArgumentException("a node is a leaf (`field`) or all/any/not");
    }

    private static Node[] children(JsonNode arr, Stats stats) {
        if (arr == null || !arr.isArray() || arr.size() == 0) {
            throw new IllegalArgumentException("all/any needs a non-empty array");
        }
        Node[] out = new Node[arr.size()];
        for (int i = 0; i < out.length; i++) out[i] = parse(arr.get(i), stats);
        return out;
    }

    static final class All implements Node {
        private final Node[] c;
        All(Node[] c) { this.c = c; }
        public boolean eval(View v) {
            for (Node n : c) if (!n.eval(v)) return false;
            return true;
        }
    }

    static final class Any implements Node {
        private final Node[] c;
        Any(Node[] c) { this.c = c; }
        public boolean eval(View v) {
            for (Node n : c) if (n.eval(v)) return true;
            return false;
        }
    }

    static final class Not implements Node {
        private final Node c;
        Not(Node c) { this.c = c; }
        public boolean eval(View v) { return !c.eval(v); }
    }

    static final class Leaf implements Node {
        static final int EQ = 0, CONTAINS = 1, STARTSWITH = 2, ENDSWITH = 3, GLOB = 4, RE = 5,
                         CIDR = 6, NULL = 7, EXISTS = 8;
        private static final String[] OPS = {"eq", "contains", "startswith", "endswith", "glob", "re",
                                             "cidr", "null", "exists"};

        private static final int REGEX_BUDGET = 100_000, READS_PER_CHAR = 16;

        private final int field, op;
        private final boolean all, cased;
        private final String[] values;
        private final int[][] globs;
        private final Pattern[] patterns;
        private final Cidr[] nets;
        private final Stats stats;

        private Leaf(int field, int op, boolean all, boolean cased, String[] values, int[][] globs,
                     Pattern[] patterns, Cidr[] nets, Stats stats) {
            this.field = field; this.op = op; this.all = all; this.cased = cased; this.values = values;
            this.globs = globs; this.patterns = patterns; this.nets = nets; this.stats = stats;
        }

        static Leaf parse(JsonNode n, Stats stats) {
            int field = field(n.path("field").asText());
            String opName = n.path("op").asText();
            int op = -1;
            for (int i = 0; i < OPS.length; i++) if (OPS[i].equals(opName)) op = i;
            if (op < 0) throw new IllegalArgumentException("unknown op `" + opName + "`");
            boolean all = n.path("every").asBoolean(false);
            boolean cased = n.path("cased").asBoolean(false);
            if (op == NULL || op == EXISTS) {
                return new Leaf(field, op, false, false, new String[0], null, null, null, stats);
            }
            JsonNode vs = n.get("values");
            if (vs == null || !vs.isArray() || vs.size() == 0) {
                throw new IllegalArgumentException(opName + " on " + FIELDS[field] + " has no values");
            }
            String[] values = new String[vs.size()];
            for (int i = 0; i < values.length; i++) {
                String s = vs.get(i).asText();

                values[i] = (cased || op == RE || op == CIDR) ? s : s.toLowerCase(Locale.ROOT);
            }
            int[][] globs = null;
            Pattern[] patterns = null;
            Cidr[] nets = null;
            if (op == GLOB) {
                globs = new int[values.length][];
                for (int i = 0; i < values.length; i++) globs[i] = glob(values[i]);
            } else if (op == RE) {
                int flags = 0;
                String f = n.path("flags").asText("");
                if (f.indexOf('i') >= 0) flags |= Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE;
                if (f.indexOf('m') >= 0) flags |= Pattern.MULTILINE;
                if (f.indexOf('s') >= 0) flags |= Pattern.DOTALL;
                patterns = new Pattern[values.length];
                for (int i = 0; i < values.length; i++) patterns[i] = Pattern.compile(values[i], flags);
            } else if (op == CIDR) {
                nets = new Cidr[values.length];
                for (int i = 0; i < values.length; i++) nets[i] = Cidr.parse(values[i]);
            }
            return new Leaf(field, op, all, cased, values, globs, patterns, nets, stats);
        }

        public boolean eval(View v) {
            if (op == NULL || op == EXISTS) {
                String s = v.raw(field);
                boolean empty = s == null || s.isEmpty();
                return op == NULL ? empty : !empty;
            }
            String s;
            if (op == CIDR) {
                s = v.raw(field);
                byte[] addr = s == null ? null : Cidr.address(s);
                if (addr == null) return false;
                for (Cidr c : nets) {
                    if (c.contains(addr) != all) return !all;
                }
                return all;
            }
            s = (op == RE || cased) ? v.raw(field) : v.lower(field);
            if (s == null) return false;
            for (int i = 0; i < values.length; i++) {
                if (test(i, s) != all) return !all;
            }
            return all;
        }

        private boolean test(int i, String s) {
            switch (op) {
                case EQ:         return s.equals(values[i]);
                case CONTAINS:   return s.contains(values[i]);
                case STARTSWITH: return s.startsWith(values[i]);
                case ENDSWITH:   return s.endsWith(values[i]);
                case GLOB:       return globMatch(globs[i], s);
                case RE:
                    try {
                        int reads = (int) Math.min(Integer.MAX_VALUE, Math.max(REGEX_BUDGET, (long) READS_PER_CHAR * s.length()));
                        return patterns[i].matcher(new Budgeted(s, new int[]{reads})).find();
                    } catch (Budgeted.Exhausted x) {
                        stats.overBudget++;
                        return false;
                    }
                default: throw new IllegalStateException("op " + op);
            }
        }
    }

    private static final int STAR = -1, ONE = -2;

    static int[] glob(String p) {
        List<Integer> out = new ArrayList<>();
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            if (c == '\\' && i + 1 < p.length()) out.add((int) p.charAt(++i));
            else if (c == '*') { if (out.isEmpty() || out.get(out.size() - 1) != STAR) out.add(STAR); }
            else if (c == '?') out.add(ONE);
            else out.add((int) c);
        }
        int[] a = new int[out.size()];
        for (int i = 0; i < a.length; i++) a[i] = out.get(i);
        return a;
    }

    static boolean globMatch(int[] p, String s) {
        int si = 0, pi = 0, star = -1, mark = 0;
        while (si < s.length()) {
            if (pi < p.length && (p[pi] == ONE || p[pi] == s.charAt(si))) { si++; pi++; }
            else if (pi < p.length && p[pi] == STAR) { star = pi++; mark = si; }
            else if (star >= 0) { pi = star + 1; si = ++mark; }
            else return false;
        }
        while (pi < p.length && p[pi] == STAR) pi++;
        return pi == p.length;
    }

    static final class Budgeted implements CharSequence {
        static final class Exhausted extends RuntimeException {
            Exhausted() { super(null, null, false, false); }
        }
        private static final Exhausted EXHAUSTED = new Exhausted();
        private final CharSequence s;
        private final int[] left;

        Budgeted(CharSequence s, int[] left) { this.s = s; this.left = left; }

        public char charAt(int i) {
            if (--left[0] < 0) throw EXHAUSTED;
            return s.charAt(i);
        }
        public int length() { return s.length(); }
        public CharSequence subSequence(int a, int b) { return new Budgeted(s.subSequence(a, b), left); }
        @Override public String toString() { return s.toString(); }
    }

    static final class Cidr {
        private final byte[] net;
        private final int bits;

        private Cidr(byte[] net, int bits) { this.net = net; this.bits = bits; }

        static Cidr parse(String s) {
            int slash = s.indexOf('/');
            byte[] a = address(slash < 0 ? s : s.substring(0, slash));
            if (a == null) throw new IllegalArgumentException("not a network: " + s);
            int bits = slash < 0 ? a.length * 8 : Integer.parseInt(s.substring(slash + 1));
            if (bits < 0 || bits > a.length * 8) throw new IllegalArgumentException("bad prefix: " + s);
            return new Cidr(a, bits);
        }

        boolean contains(byte[] a) {
            if (a.length != net.length) return false;
            int full = bits / 8, rest = bits % 8;
            for (int i = 0; i < full; i++) if (a[i] != net[i]) return false;
            if (rest == 0) return true;
            int mask = (0xff << (8 - rest)) & 0xff;
            return (a[full] & mask) == (net[full] & mask);
        }

        static byte[] address(String s) {
            s = s.trim();
            int zone = s.indexOf('%');
            if (zone >= 0) s = s.substring(0, zone);
            return s.indexOf(':') >= 0 ? v6(s) : v4(s);
        }

        static byte[] v4(String s) {
            byte[] out = new byte[4];
            int part = 0, val = -1;
            for (int i = 0; i <= s.length(); i++) {
                char c = i < s.length() ? s.charAt(i) : '.';
                if (c == '.') {
                    if (val < 0 || part > 3) return null;
                    out[part++] = (byte) val;
                    val = -1;
                } else if (c >= '0' && c <= '9') {
                    val = (val < 0 ? 0 : val * 10) + (c - '0');
                    if (val > 255) return null;
                } else {
                    return null;
                }
            }
            return part == 4 ? out : null;
        }

        static byte[] v6(String s) {
            int dbl = s.indexOf("::");
            if (dbl >= 0 && s.indexOf("::", dbl + 1) >= 0) return null;
            int[] head = groups(dbl >= 0 ? s.substring(0, dbl) : s);
            int[] tail = dbl >= 0 ? groups(s.substring(dbl + 2)) : new int[0];
            if (head == null || tail == null) return null;
            int n = head.length + tail.length;
            if (dbl < 0 ? n != 8 : n > 7) return null;
            byte[] out = new byte[16];
            for (int i = 0; i < head.length; i++) {
                out[2 * i] = (byte) (head[i] >> 8);
                out[2 * i + 1] = (byte) head[i];
            }
            for (int i = 0; i < tail.length; i++) {
                int j = 8 - tail.length + i;
                out[2 * j] = (byte) (tail[i] >> 8);
                out[2 * j + 1] = (byte) tail[i];
            }
            return out;
        }

        private static int[] groups(String s) {
            if (s.isEmpty()) return new int[0];
            String[] parts = s.split(":", -1);
            List<Integer> g = new ArrayList<>();
            for (int i = 0; i < parts.length; i++) {
                String p = parts[i];
                if (i == parts.length - 1 && p.indexOf('.') >= 0) {
                    byte[] four = v4(p);
                    if (four == null) return null;
                    g.add(((four[0] & 0xff) << 8) | (four[1] & 0xff));
                    g.add(((four[2] & 0xff) << 8) | (four[3] & 0xff));
                    continue;
                }
                if (p.isEmpty() || p.length() > 4) return null;
                int v = 0;
                for (int k = 0; k < p.length(); k++) {
                    int d = Character.digit(p.charAt(k), 16);
                    if (d < 0) return null;
                    v = v * 16 + d;
                }
                g.add(v);
            }
            int[] out = new int[g.size()];
            for (int i = 0; i < out.length; i++) out[i] = g.get(i);
            return out;
        }
    }
}
