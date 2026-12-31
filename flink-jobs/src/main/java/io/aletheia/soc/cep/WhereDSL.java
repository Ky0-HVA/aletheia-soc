package io.aletheia.soc.cep;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.api.common.functions.OpenContext;
import org.apache.flink.cep.pattern.conditions.IterativeCondition;
import org.apache.flink.cep.pattern.conditions.RichIterativeCondition;
import org.apache.flink.metrics.Counter;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public final class WhereDSL {
    private WhereDSL() {}

    private static final ObjectMapper MAPPER = new ObjectMapper();

    interface Cond extends Serializable {
        boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> ctx) throws Exception;

        default boolean mayHold(OCSFEvent e) throws Exception { return true; }
    }

    interface EventCond extends Cond {
        boolean test(OCSFEvent e);
        @Override default boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> ctx) { return test(e); }
        @Override default boolean mayHold(OCSFEvent e) { return test(e); }
    }

    public static IterativeCondition<OCSFEvent> compile(JsonNode where) {
        Cond root = build(where);
        return new Compiled(root, root == TRUE, null);
    }

    public static IterativeCondition<OCSFEvent> compile(CepRule.Step s) {
        if (s.distinct == null) return compile(s.where);
        return new Compiled(new And(new Cond[] { build(s.where), new AnotherValue(s.distinct, s.as) }), false, null);
    }

    static IterativeCondition<OCSFEvent> compile(CepRule rule, int step) {
        Compiled own = (Compiled) compile(rule.steps.get(step));
        return new Compiled(own.root, own.unconditional, new InPlace(rule, step));
    }

    static final class Compiled extends RichIterativeCondition<OCSFEvent> {
        private final Cond root;
        final boolean unconditional;
        private final InPlace place;
        private transient Counter refused;
        private transient OCSFEvent lastRefused;
        Compiled(Cond root, boolean unconditional, InPlace place) { this.root = root; this.unconditional = unconditional; this.place = place; }

        @Override public void open(OpenContext ctx) {
            if (place != null && refused == null) refused = getRuntimeContext().getMetricGroup().counter("outOfPlace_" + place.step);
        }
        @Override public boolean filter(OCSFEvent e, Context<OCSFEvent> ctx) throws Exception {
            if (e == null || !root.eval(e, ctx)) return false;
            if (place == null || place.eval(e, ctx)) return true;
            if (e != lastRefused && refused != null) refused.inc();
            lastRefused = e;
            return false;
        }
        boolean mayHold(OCSFEvent e) throws Exception { return e != null && root.mayHold(e); }
    }

    static Cond build(JsonNode n) {
        if (n == null || n.isNull() || n.size() == 0) return TRUE;
        if (n.has("any_of")) return new Or(children(n.get("any_of")));
        if (n.has("all_of")) return new And(children(n.get("all_of")));
        List<Cond> leaves = new ArrayList<>();
        Iterator<String> it = n.fieldNames();
        while (it.hasNext()) { String op = it.next(); leaves.add(leaf(op, n.get(op))); }
        return leaves.size() == 1 ? leaves.get(0) : new And(leaves.toArray(new Cond[0]));
    }

    private static Cond[] children(JsonNode arr) {
        List<Cond> cs = new ArrayList<>();
        if (arr != null && arr.isArray()) for (JsonNode c : arr) cs.add(build(c));
        return cs.toArray(new Cond[0]);
    }

    private static Cond leaf(String op, JsonNode v) {
        switch (op) {
            case "rule_id_equals": return new RuleIdPfx(v.asText(), true);
            case "rule_id_prefix": return new RuleIdPfx(v.asText(), false);
            case "rule_id_in":     return new StrIn("rule_id", texts(v));
            case "class_uid_equals":    return new LongEq("class_uid", v.asLong());
            case "category_uid_equals": return new LongEq("category_uid", v.asLong());
            case "category_uid_in":     return new LongIn("category_uid", longs(v));
            case "activity_id_equals":  return new LongEq("activity_id", v.asLong());
            case "severity_id_gte":     return new SevGte(v.asLong());
            case "user_name_equals":    return new StrEq("user_name", v.asText());
            case "user_name_in":        return new StrIn("user_name", texts(v));

            case "field_equals":        return new StrEq(v.get("field").asText(), v.get("value").asText());
            case "field_in":            return new StrIn(v.get("field").asText(), texts(v.get("values")));
            case "field_not_in":        return new StrNotIn(v.get("field").asText(), texts(v.get("values")));
            case "field_regex": {
                JsonNode pat = v.has("pattern") ? v.get("pattern") : (v.has("regex") ? v.get("regex") : v.get("value"));
                return new StrRegex(v.get("field").asText(), pat.asText());
            }
            case "field_not_regex":
                return new StrNotRegex(v.get("field").asText(), v.get("pattern").asText());
            case "field_not_empty":     return new NotEmpty(v.get("field") == null ? v.asText() : v.get("field").asText());
            case "field_equals_prior":     return new EqPrior(v.get("field").asText(), v.get("step").asText(), false);
            case "field_not_equals_prior": return new EqPrior(v.get("field").asText(), v.get("step").asText(), true);
            case "field_in_prior":         return new InPrior(v.get("field").asText(), v.get("step").asText());
            case "field_not_in_prior":     return new NotInPrior(v.get("field").asText(), v.get("step").asText());

            case "field_equals_prior_field":
                return new EqPriorField(v.get("field").asText(), v.get("prior_field").asText(), v.get("step").asText());
            case "time_delta_gt_seconds_from_prior":
                return new TimeDeltaPrior(v.get("step").asText(), v.get("seconds").asLong());
            case "actor_in_prior_k8s_subjects":
                return new ActorInPriorK8sSubjects(v.isTextual() ? v.asText() : v.get("step").asText());
            case "geo_country_equals": return new RawEq("geo.country", v.asText());
            case "geo_country_in":     return new RawIn("geo.country", texts(v));
            case "device_managed_is":  return new RawEq("device.managed", String.valueOf(v.asBoolean()));
            case "raw_equals":         return new RawEq(v.get("path").asText(), v.get("value").asText());
            default: throw new IllegalArgumentException("WhereDSL: unknown operator '" + op + "'");
        }
    }

    private static String[] texts(JsonNode arr) {
        List<String> l = new ArrayList<>();
        if (arr != null && arr.isArray()) for (JsonNode e : arr) l.add(e.asText());
        else if (arr != null) l.add(arr.asText());
        return l.toArray(new String[0]);
    }
    private static long[] longs(JsonNode arr) {
        List<Long> l = new ArrayList<>();
        if (arr != null && arr.isArray()) for (JsonNode e : arr) l.add(e.asLong());
        else if (arr != null) l.add(arr.asLong());
        long[] out = new long[l.size()];
        for (int i = 0; i < out.length; i++) out[i] = l.get(i);
        return out;
    }

    private static final java.util.regex.Pattern BUCKET_OF = java.util.regex.Pattern.compile("^(?:arn:[^/,]*:)?([^/,]+)/.*$");
    private static final java.util.regex.Pattern ROLE_SESSION =
        java.util.regex.Pattern.compile("(?i)^(arn:[^:]+:sts::\\d+:assumed-role/(?!awsreservedsso_)[^/]+)/.*$");
    public static String strField(OCSFEvent e, String f) {
        switch (f) {
            case "tenant_id": return e.tenant_id;
            case "org_id":    return e.org_id;
            case "event_id":  return e.event_id;
            case "src_ip":    return e.src_ip;
            case "dst_ip":    return e.dst_ip;
            case "src_uid":   return e.src_uid;
            case "hostname":  return e.hostname;
            case "user_name": return e.user_name;
            case "rule_id":   return e.rule_id;
            case "rule_description": return e.rule_description;
            case "process_name": return e.process_name;
            case "process_pid":  return e.process_pid;
            case "parent_pid":   return e.parent_pid;

            case "parent_process_name": return e.parent_process_name;
            case "cmd_line":     return e.cmd_line;
            case "session_id":   return e.session_id;
            case "url_path":     return e.url_path;

            case "cloud_object":
                return e.url_path == null || e.rule_id == null || !e.rule_id.contains("Object") ? e.url_path
                    : BUCKET_OF.matcher(e.url_path).replaceFirst("$1");
            case "session_issuer":     return e.session_issuer;
            case "user_key":           return io.aletheia.soc.model.UserIdentity.personKey(e);

            case "cloud_caller": {
                String caller = io.aletheia.soc.model.UserIdentity.personKey(e);
                return caller == null ? null : ROLE_SESSION.matcher(caller).replaceFirst("$1");
            }
            case "src_or_host_user": {
                if (e.src_ip != null && !e.src_ip.isEmpty()) return "ip:" + e.src_ip;
                String person = io.aletheia.soc.model.UserIdentity.personKey(e);
                boolean hasHost = e.hostname != null && !e.hostname.isEmpty();
                boolean hasPerson = person != null && !person.isEmpty();
                if (hasHost && hasPerson) return "host:" + e.hostname + "|user:" + person;
                if (hasHost) return "host:" + e.hostname;
                if (hasPerson) return "user:" + person;
                return (e.device_ip != null && !e.device_ip.isEmpty()) ? "dip:" + e.device_ip : null;
            }
            case "src_or_host": {
                if (e.src_ip != null && !e.src_ip.isEmpty()) return "ip:" + e.src_ip;
                String sh = normalizeShortHost(e.src_hostname);
                if (sh != null) return "shost:" + sh;
                if (e.hostname != null && !e.hostname.isEmpty()) return "host:" + e.hostname;
                return (e.device_ip != null && !e.device_ip.isEmpty()) ? "dip:" + e.device_ip : null;
            }
            case "host_or_src": {
                if (e.hostname != null && !e.hostname.isEmpty()) return "host:" + e.hostname;
                if (e.device_name != null && !e.device_name.isEmpty()) return "dev:" + e.device_name;
                if (e.device_ip != null && !e.device_ip.isEmpty()) return "dip:" + e.device_ip;
                if (e.src_ip != null && !e.src_ip.isEmpty()) return "ip:" + e.src_ip;
                return (e.session_id != null && !e.session_id.isEmpty()) ? "ses:" + e.session_id : null;
            }
            case "target_endpoint":
                if (e.dst_ip != null && !e.dst_ip.isEmpty()) return e.dst_ip;
                if (e.dst_hostname != null && !e.dst_hostname.isEmpty()) return e.dst_hostname;
                return e.hostname;
            case "user_key_basis":     return e.user_key_basis;
            case "actor_user":         return e.actor_user;
            case "actor_domain":       return e.actor_domain;
            case "actor_uid":          return e.actor_uid;
            case "target_user":        return e.target_user;
            case "target_domain":      return e.target_domain;
            case "target_uid":         return e.target_uid;
            case "logon_type":         return e.logon_type;
            case "auth_protocol":      return e.auth_protocol;
            case "src_hostname":       return e.src_hostname;
            case "dst_hostname":       return e.dst_hostname;
            case "direction":          return e.direction;
            case "device_vendor":      return e.device_vendor;
            case "device_product":     return e.device_product;
            case "device_name":        return e.device_name;
            case "outcome":            return e.outcome;
            case "process_hash":       return e.process_hash;
            case "file_hash":          return e.file_hash;
            case "process_path":       return e.process_path;
            case "original_file_name": return e.original_file_name;
            case "parent_cmd_line":    return e.parent_cmd_line;
            case "app_name":           return e.app_name;
            default:          return rawField(e, f);
        }
    }
    static Long longField(OCSFEvent e, String f) {
        switch (f) {
            case "class_uid":    return e.class_uid;
            case "category_uid": return e.category_uid;
            case "activity_id":  return e.activity_id;
            case "severity_id":  return e.severity_id;
            default:             return null;
        }
    }
    static String rawField(OCSFEvent e, String dotted) {
        if (e.raw == null || e.raw.isEmpty()) return null;
        try {
            JsonNode n = walkRaw(MAPPER.readTree(e.raw), dotted);
            return (n == null || n.isNull()) ? null : n.asText();
        } catch (Exception ex) { return null; }
    }

    private static JsonNode walkRaw(JsonNode n, String path) {
        if (n == null || path.isEmpty()) return n;
        JsonNode exact = n.get(path);
        if (exact != null) return exact;
        int dot = path.indexOf('.');
        if (dot < 0) return null;
        return walkRaw(n.get(path.substring(0, dot)), path.substring(dot + 1));
    }

    static final Cond TRUE = new EventCond() {
        @Override public boolean test(OCSFEvent e) { return true; }
    };

    static final class And implements Cond {
        private final Cond[] cs; And(Cond[] cs) { this.cs = cs; }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            for (Cond x : cs) if (!x.eval(e, c)) return false; return true;
        }
        @Override public boolean mayHold(OCSFEvent e) throws Exception {
            for (Cond x : cs) if (!x.mayHold(e)) return false; return true;
        }
    }
    static final class Or implements Cond {
        private final Cond[] cs; Or(Cond[] cs) { this.cs = cs; }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            for (Cond x : cs) if (x.eval(e, c)) return true; return false;
        }
        @Override public boolean mayHold(OCSFEvent e) throws Exception {
            for (Cond x : cs) if (x.mayHold(e)) return true; return false;
        }
    }
    static final class RuleIdPfx implements EventCond {
        private final String v; private final boolean exact; RuleIdPfx(String v, boolean exact) { this.v = v; this.exact = exact; }
        public boolean test(OCSFEvent e) {
            return e.rule_id != null && (exact ? e.rule_id.equals(v) : e.rule_id.startsWith(v));
        }
    }
    static final class StrEq implements EventCond {
        private final String f, v; StrEq(String f, String v) { this.f = f; this.v = v; }
        public boolean test(OCSFEvent e) { return v.equals(strField(e, f)); }
    }
    static final class NotEmpty implements EventCond {
        private final String f; NotEmpty(String f) { this.f = f; }
        public boolean test(OCSFEvent e) {
            String x = strField(e, f); return x != null && !x.isEmpty();
        }
    }
    static final class StrIn implements EventCond {
        private final String f; private final Set<String> vs;
        StrIn(String f, String[] v) { this.f = f; this.vs = new LinkedHashSet<>(); for (String s : v) vs.add(s); }
        public boolean test(OCSFEvent e) {
            String x = strField(e, f); return x != null && vs.contains(x);
        }
    }
    static final class StrNotIn implements EventCond {
        private final String f; private final Set<String> vs;
        StrNotIn(String f, String[] v) { this.f = f; this.vs = new LinkedHashSet<>(); for (String s : v) vs.add(s); }
        public boolean test(OCSFEvent e) {
            String x = strField(e, f); return x == null || x.isEmpty() || !vs.contains(x);
        }
    }
    static final class LongEq implements EventCond {
        private final String f; private final long v; LongEq(String f, long v) { this.f = f; this.v = v; }
        public boolean test(OCSFEvent e) {
            Long x = longField(e, f); return x != null && x == v;
        }
    }
    static final class LongIn implements EventCond {
        private final String f; private final long[] vs; LongIn(String f, long[] vs) { this.f = f; this.vs = vs; }
        public boolean test(OCSFEvent e) {
            Long x = longField(e, f); if (x == null) return false;
            for (long v : vs) if (x == v) return true; return false;
        }
    }
    static final class SevGte implements EventCond {
        private final long v; SevGte(long v) { this.v = v; }
        public boolean test(OCSFEvent e) {
            return e.severity_id != null && e.severity_id >= v;
        }
    }
    static final class EqPrior implements Cond {
        private final String field, step; private final boolean negate;
        EqPrior(String field, String step, boolean negate) { this.field = field; this.step = step; this.negate = negate; }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            String cur = strField(e, field); if (cur == null) return false;
            String prior = null;
            for (OCSFEvent p : c.getEventsForPattern(step)) { String v = strField(p, field); if (v != null) prior = v; }
            if (prior == null) return false;
            boolean eq = cur.equals(prior);
            return negate ? !eq : eq;
        }
    }
    static final class InPrior implements Cond {
        private final String field, step; InPrior(String field, String step) { this.field = field; this.step = step; }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            String cur = strField(e, field); if (cur == null) return false;
            for (OCSFEvent p : c.getEventsForPattern(step)) if (cur.equals(strField(p, field))) return true;
            return false;
        }
    }
    static final class NotInPrior implements Cond {
        private final String field, step;
        NotInPrior(String field, String step) { this.field = field; this.step = step; }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            String cur = strField(e, field);
            if (cur == null) return false;
            for (OCSFEvent p : c.getEventsForPattern(step)) {
                if (cur.equals(strField(p, field))) return false;
            }
            return true;
        }
    }

    public static String valueOf(OCSFEvent e, List<String> fields) {
        StringBuilder sb = new StringBuilder();
        boolean any = false;
        for (String f : fields) {
            String v = strField(e, f);
            any |= v != null && !v.isEmpty();
            sb.append(v == null ? "" : v).append('\n');
        }
        return any ? sb.toString() : null;
    }

    static final class AnotherValue implements Cond {
        private final ArrayList<String> fields; private final String step;
        AnotherValue(List<String> fields, String step) { this.fields = new ArrayList<>(fields); this.step = step; }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            String cur = valueOf(e, fields);
            if (cur == null) return false;
            for (OCSFEvent p : c.getEventsForPattern(step)) if (cur.equals(valueOf(p, fields))) return false;
            return true;
        }
        @Override public boolean mayHold(OCSFEvent e) { return valueOf(e, fields) != null; }
    }

    static final class InPlace implements Cond {
        private static final int KEYS_MAX = 10_000;
        private final ArrayList<String> before = new ArrayList<>(); private final ArrayList<Integer> least = new ArrayList<>();
        private final ArrayList<String> keyBy; private final String step; private final long window;
        private transient Map<String, Long> apart;
        private transient long since;
        InPlace(CepRule rule, int step) {
            for (CepRule.Step s : rule.steps.subList(0, step)) { before.add(s.as); least.add(s.times_or_more); }
            this.keyBy = new ArrayList<>(rule.key_by == null ? List.of() : rule.key_by);
            this.step = rule.steps.get(step).as;
            this.window = rule.window();
        }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            long at = e.time.toEpochMilli(), first = at, last = at;
            if (before.isEmpty() && windowKept(e, at, c.timestamp())) return true;
            for (int i = 0; i < before.size(); i++) {
                int came = 0;
                for (OCSFEvent p : c.getEventsForPattern(before.get(i))) {
                    long own = p.time.toEpochMilli();
                    if (own > at || at - own >= window) {
                        if (least.get(i) < 2) return false;
                        continue;
                    }
                    came++;
                    first = Math.min(first, own);
                }
                if (came < least.get(i)) return false;
            }
            for (OCSFEvent p : c.getEventsForPattern(step)) {
                first = Math.min(first, p.time.toEpochMilli());
                last = Math.max(last, p.time.toEpochMilli());
            }
            return last - first < window;
        }

        private boolean windowKept(OCSFEvent e, long at, long now) {
            if (apart == null) { apart = new HashMap<>(); since = now; }
            String key = apart.isEmpty() && at == now ? "" : keyBy.stream().map(f -> strField(e, f)).map(String::valueOf).collect(Collectors.joining("|"));
            if (at != now) apart.merge(key, now, Math::max);
            if (apart.size() > KEYS_MAX) apart.values().removeIf(t -> now - t >= window);
            if (apart.size() > KEYS_MAX) { apart.clear(); since = now; }
            return now - Math.max(since, apart.getOrDefault(key, since)) >= window;
        }
    }
    static final class StrRegex implements EventCond {
        private final String f;
        private final Pattern p;
        StrRegex(String f, String regex) { this.f = f; this.p = Pattern.compile(regex); }
        public boolean test(OCSFEvent e) {
            String x = strField(e, f);
            return x != null && !x.isEmpty() && p.matcher(x).find();
        }
    }

    static final class StrNotRegex implements EventCond {
        private final StrRegex r;
        StrNotRegex(String f, String regex) { this.r = new StrRegex(f, regex); }
        public boolean test(OCSFEvent e) { return !r.test(e); }
    }
    static String normalizeShortHost(String host) {
        if (host == null) return null;
        String s = host.trim();
        while (s.startsWith("\\")) s = s.substring(1);
        s = s.toLowerCase(java.util.Locale.ROOT);
        if (s.isEmpty()) return null;
        if (!s.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$") && !s.contains(":")) {
            int dot = s.indexOf('.');
            if (dot > 0) s = s.substring(0, dot);
        }
        return s.isEmpty() ? null : s;
    }

    static final class EqPriorField implements Cond {
        private final String field, priorField, step;
        EqPriorField(String field, String priorField, String step) { this.field = field; this.priorField = priorField; this.step = step; }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            String cur = strField(e, field); if (cur == null || cur.isEmpty()) return false;
            String prior = null;
            for (OCSFEvent p : c.getEventsForPattern(step)) { String v = strField(p, priorField); if (v != null && !v.isEmpty()) prior = v; }
            if (prior == null) return false;
            if (field.endsWith("hostname") && priorField.endsWith("hostname")) {
                String lhs = normalizeShortHost(cur);
                String rhs = normalizeShortHost(prior);
                return lhs != null && rhs != null && lhs.equals(rhs);
            }
            return cur.equals(prior);
        }
    }
    static final class TimeDeltaPrior implements Cond {
        private final String step; private final long seconds; TimeDeltaPrior(String step, long seconds) { this.step = step; this.seconds = seconds; }
        public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            if (e.time == null) return false;
            java.time.Instant first = null;
            for (OCSFEvent p : c.getEventsForPattern(step)) { if (p.time != null) { first = p.time; break; } }
            if (first == null) return false;
            return (e.time.getEpochSecond() - first.getEpochSecond()) > seconds;
        }
    }
    static final class RawEq implements EventCond {
        private final String path, v; RawEq(String path, String v) { this.path = path; this.v = v; }
        public boolean test(OCSFEvent e) { return v.equals(rawField(e, path)); }
    }
    static final class RawIn implements EventCond {
        private final String path; private final Set<String> vs;
        RawIn(String path, String[] v) { this.path = path; this.vs = new LinkedHashSet<>(); for (String s : v) vs.add(s); }
        public boolean test(OCSFEvent e) {
            String x = rawField(e, path); return x != null && vs.contains(x);
        }
    }
    static final class ActorInPriorK8sSubjects implements Cond {
        private final String step;
        ActorInPriorK8sSubjects(String step) { this.step = step; }
        @Override public boolean eval(OCSFEvent e, IterativeCondition.Context<OCSFEvent> c) throws Exception {
            String execKey = io.aletheia.soc.model.UserIdentity.personKey(e);
            String execUser = e.user_name;
            if ((execKey == null || execKey.isEmpty()) && (execUser == null || execUser.isEmpty())) return false;
            for (OCSFEvent p : c.getEventsForPattern(step)) {
                if (matchesGrantSubjects(p, execKey, execUser)) return true;
            }
            return false;
        }
    }

    private static boolean matchesGrantSubjects(OCSFEvent grant, String execKey, String execUser) {
        if (grant == null || grant.raw == null || grant.raw.isEmpty()) return false;
        try {
            JsonNode root = MAPPER.readTree(grant.raw);
            JsonNode subjects = walkRaw(root, "requestObject.subjects");
            if (subjects == null || !subjects.isArray()) return false;
            String bindingNs = "";
            JsonNode nsNode = walkRaw(root, "objectRef.namespace");
            if (nsNode != null && !nsNode.isNull()) bindingNs = nsNode.asText("").trim();
            for (JsonNode s : subjects) {
                if (s == null || !s.isObject()) continue;
                String kind = s.path("kind").asText("").trim();
                String name = s.path("name").asText("").trim();
                if (name.isEmpty()) continue;
                String candidate = null;
                if ("ServiceAccount".equalsIgnoreCase(kind)) {
                    String ns = s.path("namespace").asText("").trim();
                    if (ns.isEmpty()) ns = bindingNs;
                    if (!ns.isEmpty()) candidate = "system:serviceaccount:" + ns + ":" + name;
                } else if ("User".equalsIgnoreCase(kind)) {
                    candidate = name;
                }
                if (candidate != null && (sameIdentity(candidate, execKey) || sameIdentity(candidate, execUser))) {
                    return true;
                }
            }
        } catch (Exception ignored) {
            return false;
        }
        return false;
    }

    private static boolean sameIdentity(String candidate, String actor) {
        return actor != null && !actor.isEmpty() && candidate.equalsIgnoreCase(actor.trim());
    }
}
