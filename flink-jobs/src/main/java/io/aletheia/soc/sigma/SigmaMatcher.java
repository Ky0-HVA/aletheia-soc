package io.aletheia.soc.sigma;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.metrics.Counter;
import org.apache.flink.metrics.MetricGroup;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.logging.Logger;
import java.util.zip.CRC32;
import java.util.zip.GZIPInputStream;

public final class SigmaMatcher {
    public static final String FORMAT = "aletheia-sigma/1";
    static final String[] NONE = new String[0];
    private static final long RELOAD_MS = 10 * 60 * 1000;

    public static final int MAX_SHRINK_PCT = 50, MAX_SHRINK_PCT_MIN = 10, MAX_SHRINK_PCT_MAX = 90;
    private static final ObjectMapper M = new ObjectMapper();

    private static final Logger LOG = Logger.getLogger(SigmaMatcher.class.getName());

    private final String path;
    private final int maxShrinkPct;
    private final ConcurrentHashMap<String, RuleCounters> telemetry = new ConcurrentHashMap<>();
    private MetricGroup sigmaMetricGroup;
    private Ruleset rules;
    private long crc = -1;
    private long lastLoadMs;
    private boolean refused;

    private SigmaMatcher(String path, int maxShrinkPct) { this.path = path; this.maxShrinkPct = maxShrinkPct; }

    public static int checkedShrinkPct(int pct) {
        if (pct < MAX_SHRINK_PCT_MIN || pct > MAX_SHRINK_PCT_MAX) {
            throw new IllegalArgumentException("sigma-max-shrink-pct=" + pct + " is outside "
                                               + MAX_SHRINK_PCT_MIN + ".." + MAX_SHRINK_PCT_MAX);
        }
        return pct;
    }

    public static SigmaMatcher open(String path, int maxShrinkPct) {
        return open(path, maxShrinkPct, null);
    }

    public static SigmaMatcher open(String path, int maxShrinkPct, MetricGroup metricGroup) {
        SigmaMatcher m = new SigmaMatcher(path, checkedShrinkPct(maxShrinkPct));
        if (metricGroup != null) {
            m.sigmaMetricGroup = metricGroup.addGroup("sigma");
        }
        try {
            m.load();
        } catch (IOException | RuntimeException e) {
            throw new IllegalStateException("sigma rules unreadable: " + path, e);
        }
        m.lastLoadMs = System.currentTimeMillis();
        return m;
    }

    public synchronized void registerMetrics(MetricGroup metricGroup) {
        if (metricGroup == null || this.sigmaMetricGroup != null) return;
        this.sigmaMetricGroup = metricGroup.addGroup("sigma");
        if (rules != null) {
            rules.bindTelemetry(telemetry, sigmaMetricGroup);
        }
        for (Map.Entry<String, RuleCounters> entry : telemetry.entrySet()) {
            int sep = entry.getKey().indexOf('|');
            if (sep > 0) {
                entry.getValue().attach(sigmaMetricGroup, entry.getKey().substring(0, sep),
                                        entry.getKey().substring(sep + 1));
            }
        }
    }

    public String[] match(OCSFEvent e, long nowMs) {
        if (nowMs - lastLoadMs > RELOAD_MS) {
            lastLoadMs = nowMs;
            if (rules.stats.overBudget > 0) {
                LOG.warning("[sigma] " + rules.stats.overBudget + " regex evaluation(s) hit the step "
                            + "budget since the last read and counted as no match");
                rules.stats.overBudget = 0;
            }
            try {
                load();
            } catch (IOException | RuntimeException ex) {
                LOG.severe("[sigma] reload failed (" + path + ") — keeping the last good "
                           + rules.size + " rule(s): " + ex);
            }
        }
        return rules.match(e);
    }

    public boolean isScoreOnly(String tenantId, String hitKey) {
        Rule r = rules.byKey.get(hitKey);
        return r != null && rules.hasOverride(rules.scoreOnlyByTenant, tenantId, r);
    }

    public Map<String, Map<String, Long>> snapshotTelemetry() {
        return rules.snapshotTelemetry();
    }

    public String realtime(String hitKey) {
        Rule r = rules.byKey.get(hitKey);
        return r == null ? null : r.realtime;
    }

    public List<String> techniques(String hitKey) {
        Rule r = rules.byKey.get(hitKey);
        return r == null ? List.of() : r.techniques;
    }

    public String label(String hitKey) {
        Rule r = rules.byKey.get(hitKey);
        return r == null ? "" : r.kind.isEmpty() ? r.title : r.title + " (" + r.kind + ")";
    }

    public String title(String hitKey) {
        Rule r = rules.byKey.get(hitKey);
        return r == null ? "" : r.title;
    }

    private static byte[] plain(byte[] bytes) throws IOException {
        if (bytes.length > 1 && bytes[0] == (byte) 0x1f && bytes[1] == (byte) 0x8b) {
            try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(bytes))) {
                return in.readAllBytes();
            }
        }
        return bytes;
    }

    public static Map<String, Set<String>> disabledByTenant(String path) throws IOException {
        Map<String, Set<String>> out = new HashMap<>();
        JsonNode overrides = M.readTree(plain(Files.readAllBytes(Paths.get(path)))).get("tenant_overrides");
        if (overrides != null && overrides.isObject()) {
            overrides.fields().forEachRemaining(
                ent -> Ruleset.collectIds(out, ent.getKey(), ent.getValue().get("disabled")));
        }
        return out;
    }

    private void load() throws IOException {
        byte[] bytes = Files.readAllBytes(Paths.get(path));
        CRC32 c = new CRC32();
        c.update(bytes);
        if (rules != null && c.getValue() == crc) {
            if (refused) LOG.info("[sigma] " + path + " is back to the " + rules.size + " rule(s) in memory");
            refused = false;
            return;
        }
        Ruleset r = Ruleset.parse(M.readTree(plain(bytes)));
        if (rules != null && (long) (rules.size - r.size) * 100 > (long) rules.size * maxShrinkPct) {

            LOG.severe("[sigma] REFUSED " + path + ": it holds " + r.size + " rule(s)"
                       + (r.rejected.isEmpty() ? "" : " and " + r.rejected.size() + " rejected")
                       + ", more than " + maxShrinkPct + "% fewer than the " + rules.size
                       + " in memory, which stay. A file this small is read only at a job start");
            refused = true;
            return;
        }
        r.bindTelemetry(telemetry, sigmaMetricGroup);
        rules = r;
        crc = c.getValue();
        refused = false;
        String msg = "[sigma] " + r.size + " rule(s) loaded from " + path
                   + (r.rejected.isEmpty() ? "" : "; " + r.rejected.size() + " rejected, first: "
                      + r.rejected.subList(0, Math.min(3, r.rejected.size())));
        if (r.size == 0 || !r.rejected.isEmpty()) LOG.warning(msg); else LOG.info(msg);
    }

    private static final class FlinkCounters {
        final Counter evaluated;
        final Counter matched;
        final Counter missingContext;
        final Counter suppressedByTenant;

        FlinkCounters(Counter evaluated, Counter matched, Counter missingContext, Counter suppressedByTenant) {
            this.evaluated = evaluated;
            this.matched = matched;
            this.missingContext = missingContext;
            this.suppressedByTenant = suppressedByTenant;
        }
    }

    static final class RuleCounters {
        final LongAdder evaluated = new LongAdder();
        final LongAdder matched = new LongAdder();
        final LongAdder missingContext = new LongAdder();
        final LongAdder suppressedByTenant = new LongAdder();
        volatile FlinkCounters flink;

        void attach(MetricGroup sigmaGroup, String tenant, String ruleKey) {
            if (sigmaGroup == null || flink != null) return;
            synchronized (this) {
                if (flink != null) return;
                MetricGroup scoped = sigmaGroup.addGroup("tenant_id", tenant).addGroup("rule_key", ruleKey);
                Counter ev = scoped.counter("evaluated");
                Counter ma = scoped.counter("matched");
                Counter mc = scoped.counter("missing_context");
                Counter su = scoped.counter("suppressed_by_tenant");
                long evSum = evaluated.sum();
                long maSum = matched.sum();
                long mcSum = missingContext.sum();
                long suSum = suppressedByTenant.sum();
                if (evSum > 0) ev.inc(evSum);
                if (maSum > 0) ma.inc(maSum);
                if (mcSum > 0) mc.inc(mcSum);
                if (suSum > 0) su.inc(suSum);
                flink = new FlinkCounters(ev, ma, mc, su);
            }
        }

        void incEvaluated() {
            evaluated.increment();
            FlinkCounters f = flink;
            if (f != null) f.evaluated.inc();
        }

        void incMatched() {
            matched.increment();
            FlinkCounters f = flink;
            if (f != null) f.matched.inc();
        }

        void incMissingContext() {
            missingContext.increment();
            FlinkCounters f = flink;
            if (f != null) f.missingContext.inc();
        }

        void incSuppressedByTenant() {
            suppressedByTenant.increment();
            FlinkCounters f = flink;
            if (f != null) f.suppressedByTenant.inc();
        }
    }

    static final class Ruleset {
        final SigmaExpr.Stats stats = new SigmaExpr.Stats();
        final List<String> rejected = new ArrayList<>();
        private final Map<String, Bucket> byRuleId = new HashMap<>();
        private final Map<String, Bucket> byPrefix = new LinkedHashMap<>();
        private final Map<Long, Bucket> byClass = new HashMap<>();
        final Map<String, Rule> byKey = new HashMap<>();
        final Map<String, Set<String>> disabledByTenant = new HashMap<>();
        final Map<String, Set<String>> scoreOnlyByTenant = new HashMap<>();
        ConcurrentHashMap<String, RuleCounters> telemetry = new ConcurrentHashMap<>();
        private MetricGroup sigmaMetricGroup;
        int size;

        static Ruleset parse(JsonNode root) {
            String format = root == null ? "" : root.path("format").asText();
            if (!FORMAT.equals(format)) {
                throw new IllegalArgumentException("not an " + FORMAT + " file (format=`" + format + "`)");
            }
            JsonNode arr = root.get("rules");
            if (arr == null || !arr.isArray()) throw new IllegalArgumentException("no `rules` array");
            Ruleset rs = new Ruleset();
            JsonNode overrides = root.get("tenant_overrides");
            if (overrides != null && overrides.isObject()) {
                overrides.fields().forEachRemaining(ent -> {
                    String tid = ent.getKey();
                    JsonNode ov = ent.getValue();
                    collectIds(rs.disabledByTenant, tid, ov.get("disabled"));
                    collectIds(rs.scoreOnlyByTenant, tid, ov.get("score_only"));
                });
            }
            Set<String> seen = new HashSet<>();
            for (JsonNode n : arr) {
                try {
                    Rule r = Rule.parse(n, rs.stats);
                    if (!seen.add(r.key)) throw new IllegalArgumentException("duplicate rule id");
                    rs.add(r);
                } catch (RuntimeException ex) {
                    rs.rejected.add(n.path("id").asText("?") + ": " + ex.getMessage());
                }
            }
            return rs;
        }

        private static void collectIds(Map<String, Set<String>> dst, String tenantId, JsonNode list) {
            if (list == null || !list.isArray()) return;
            Set<String> out = dst.computeIfAbsent(tenantId, k -> new HashSet<>());
            for (JsonNode x : list) {
                String val = x.asText("").trim().toLowerCase(Locale.ROOT);
                if (!val.isEmpty()) out.add(val);
            }
        }

        boolean hasOverride(Map<String, Set<String>> table, String tenantId, Rule r) {
            if (tenantId == null || table.isEmpty()) return false;
            Set<String> ids = table.get(tenantId);
            if (ids == null || ids.isEmpty()) return false;
            return ids.contains(r.id) || ids.contains(r.key)
                || (r.realtime != null && ids.contains(r.realtime.toLowerCase(Locale.ROOT)));
        }

        void bindTelemetry(ConcurrentHashMap<String, RuleCounters> shared, MetricGroup metricGroup) {
            if (shared != null) this.telemetry = shared;
            this.sigmaMetricGroup = metricGroup;
        }

        RuleCounters counterFor(String tenantId, String ruleKey) {
            String t = (tenantId == null || tenantId.isEmpty()) ? "_unknown" : tenantId;
            RuleCounters ctr = telemetry.computeIfAbsent(t + "|" + ruleKey, k -> new RuleCounters());
            if (sigmaMetricGroup != null && ctr.flink == null) {
                ctr.attach(sigmaMetricGroup, t, ruleKey);
            }
            return ctr;
        }

        Map<String, Map<String, Long>> snapshotTelemetry() {
            Map<String, Map<String, Long>> out = new LinkedHashMap<>();
            for (Map.Entry<String, RuleCounters> e : telemetry.entrySet()) {
                RuleCounters c = e.getValue();
                Map<String, Long> row = new LinkedHashMap<>();
                row.put("evaluated", c.evaluated.sum());
                row.put("matched", c.matched.sum());
                row.put("missing_context", c.missingContext.sum());
                row.put("suppressed_by_tenant", c.suppressedByTenant.sum());
                out.put(e.getKey(), row);
            }
            return out;
        }

        private void add(Rule r) {
            byKey.put(r.key, r);
            if (r.ruleIds != null) {
                for (String id : r.ruleIds) byRuleId.computeIfAbsent(id, k -> new Bucket()).add(r);
            } else if (r.prefix != null) {
                byPrefix.computeIfAbsent(r.prefix, k -> new Bucket()).add(r);
            } else {
                for (long c : r.classUids) byClass.computeIfAbsent(c, k -> new Bucket()).add(r);
            }
            size++;
        }

        String[] match(OCSFEvent e) {
            if (size == 0) return NONE;
            SigmaExpr.View v = null;
            List<String> hits = null;
            if (e.rule_id != null) {
                Bucket b = byRuleId.get(e.rule_id);
                if (b != null) {
                    v = new SigmaExpr.View(e);
                    hits = b.match(this, e, v, hits);
                }
                for (Map.Entry<String, Bucket> p : byPrefix.entrySet()) {
                    if (e.rule_id.startsWith(p.getKey())) {
                        if (v == null) v = new SigmaExpr.View(e);
                        hits = p.getValue().match(this, e, v, hits);
                    }
                }
            }
            if (e.class_uid != null) {
                Bucket b = byClass.get(e.class_uid);
                if (b != null) {
                    if (v == null) v = new SigmaExpr.View(e);
                    hits = b.match(this, e, v, hits);
                }
            }
            return hits == null ? NONE : oneAct(hits);
        }

        private String[] oneAct(List<String> hits) {
            List<String> kept = new ArrayList<>(hits.size());
            int ours = -1;
            Rule theirs = null;
            for (String key : hits) {
                Rule r = byKey.get(key);
                if (!r.community) {
                    kept.add(key);
                    ours = Math.max(ours, r.rank);
                } else if (theirs == null || r.rank > theirs.rank || (r.rank == theirs.rank && r.id.compareTo(theirs.id) < 0)) {
                    theirs = r;
                }
            }
            if (theirs != null && theirs.rank > ours) kept.add(theirs.key);
            return kept.toArray(NONE);
        }
    }

    static final class Bucket {
        private final List<Rule> scan = new ArrayList<>();
        private final Map<String, List<Rule>> byName = new HashMap<>();

        void add(Rule r) {
            if (r.index == null) scan.add(r);
            else for (String n : r.index) byName.computeIfAbsent(n, k -> new ArrayList<>()).add(r);
        }

        List<String> match(Ruleset rs, OCSFEvent e, SigmaExpr.View v, List<String> hits) {
            for (Rule r : scan) hits = r.test(rs, e, v, hits);
            if (!byName.isEmpty()) {
                String name = v.lower(SigmaExpr.PROCESS_NAME);
                List<Rule> rsByName = name == null ? null : byName.get(name);
                if (rsByName != null) for (Rule r : rsByName) hits = r.test(rs, e, v, hits);
            }
            return hits;
        }
    }

    static final class Rule {
        private static final List<String> LEVELS = List.of("informational", "low", "medium", "high", "critical");
        final String id;
        final String key;
        final Set<String> ruleIds;
        final String prefix;
        final long[] classUids;
        final long[] activityIds;
        final String[] index;
        final int[] requiredFields;
        final SigmaExpr.Node expr;
        String title = "";

        boolean community;

        String kind = "";
        int rank;

        String realtime;
        List<String> techniques = List.of();

        private Rule(String id, String key, Set<String> ruleIds, String prefix, long[] classUids,
                     long[] activityIds, String[] index, int[] requiredFields, SigmaExpr.Node expr) {
            this.id = id; this.key = key; this.ruleIds = ruleIds; this.prefix = prefix; this.classUids = classUids;
            this.activityIds = activityIds; this.index = index; this.requiredFields = requiredFields; this.expr = expr;
        }

        static Rule parse(JsonNode n, SigmaExpr.Stats stats) {
            String id = n.path("id").asText("");
            String level = n.path("level").asText("");
            if (id.isEmpty() || id.indexOf(':') >= 0) throw new IllegalArgumentException("bad id");
            if (!LEVELS.contains(level)) throw new IllegalArgumentException("bad level `" + level + "`");
            JsonNode g = n.path("gate");
            Set<String> ruleIds = null;
            if (g.has("rule_id")) {
                ruleIds = new HashSet<>();
                for (JsonNode x : g.get("rule_id")) ruleIds.add(x.asText());
                if (ruleIds.isEmpty()) throw new IllegalArgumentException("empty gate.rule_id");
            }
            String prefix = g.path("rule_id_prefix").asText("");
            if (prefix.isEmpty()) prefix = null;
            long[] classUids = longs(g.get("class_uid"));
            long[] activityIds = longs(g.get("activity_id"));

            if (ruleIds == null && prefix == null && classUids == null) {
                throw new IllegalArgumentException("no gate");
            }
            String[] index = null;
            JsonNode ix = n.get("index");
            if (ix != null && ix.isArray() && ix.size() > 0) {
                index = new String[ix.size()];
                for (int i = 0; i < index.length; i++) index[i] = ix.get(i).asText().toLowerCase(Locale.ROOT);
            }
            int[] reqFields = new int[0];
            JsonNode rf = n.get("required_fields");
            if (rf != null && rf.isArray() && rf.size() > 0) {
                List<Integer> rfList = new ArrayList<>(rf.size());
                for (JsonNode x : rf) rfList.add(SigmaExpr.field(x.asText()));
                reqFields = rfList.stream().mapToInt(Integer::intValue).toArray();
            }
            Rule r = new Rule(id.toLowerCase(Locale.ROOT), "sigma_" + level + ":" + id, ruleIds, prefix,
                              classUids, activityIds, index, reqFields, SigmaExpr.parse(n.get("match"), stats));
            r.title = n.path("title").asText("");
            r.community = n.path("community").asBoolean(false);
            if (r.community) {
                String author = n.path("author").asText("").trim();
                String act = n.path("tactic").asText("") + ", " + n.path("kill_chain").asText("");
                r.kind = author.isEmpty() ? act : act + "; by " + author;
            }
            r.rank = LEVELS.indexOf(level);
            String rt = n.path("realtime").asText("");
            r.realtime = rt.isEmpty() ? null : rt;
            List<String> ts = new ArrayList<>();
            for (JsonNode t : n.path("realtime_techniques")) ts.add(t.asText());
            r.techniques = List.copyOf(ts);
            return r;
        }

        private static long[] longs(JsonNode a) {
            if (a == null || !a.isArray() || a.size() == 0) return null;
            long[] out = new long[a.size()];
            for (int i = 0; i < out.length; i++) out[i] = a.get(i).asLong();
            return out;
        }

        private static boolean in(long[] set, Long v) {
            if (set == null) return true;
            if (v == null) return false;
            for (long x : set) if (x == v) return true;
            return false;
        }

        List<String> test(Ruleset rs, OCSFEvent e, SigmaExpr.View v, List<String> hits) {
            if (!in(classUids, e.class_uid) || !in(activityIds, e.activity_id)) return hits;
            if (ruleIds != null && (e.rule_id == null || !ruleIds.contains(e.rule_id))) return hits;
            if (prefix != null && (e.rule_id == null || !e.rule_id.startsWith(prefix))) return hits;
            RuleCounters ctr = rs.counterFor(e.tenant_id, key);
            if (rs.hasOverride(rs.disabledByTenant, e.tenant_id, this)) {
                ctr.incSuppressedByTenant();
                return hits;
            }
            ctr.incEvaluated();
            if (!expr.eval(v)) {
                if (hasMissingRequiredField(v)) ctr.incMissingContext();
                return hits;
            }
            ctr.incMatched();
            if (hits == null) hits = new ArrayList<>(2);
            hits.add(key);
            return hits;
        }

        private boolean hasMissingRequiredField(SigmaExpr.View v) {
            for (int f : requiredFields) {
                String raw = v.raw(f);
                if (raw == null || raw.isEmpty()) return true;
            }
            return false;
        }
    }
}
