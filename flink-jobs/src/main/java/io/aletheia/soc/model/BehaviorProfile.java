package io.aletheia.soc.model;

import java.io.Serializable;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;

public class BehaviorProfile implements Serializable {
    private static final long serialVersionUID = 1L;

    public static final int MAX_IPS   = 50;
    public static final int MAX_PROCS = 200;
    public static final int MAX_SESSIONS        = 8;
    public static final int MAX_SESSION_HOSTS   = 16;
    public static final int MAX_SESSION_SUBNETS = 8;
    public static final int MAX_SESSION_CLASSES = 16;
    public static final int MAX_SYSTEMS         = 128;
    public static final int MAX_XS_SYSTEMS      = 16;
    public static final int MAX_XS_SOURCES      = 8;
    public static final int MAX_ACCESS_EDGES    = 256;
    public static final int MAX_SERVER_HOSTS    = 128;
    public static final int MAX_PROTOCOLS       = 32;

    public String tenantId;
    public String entityKind;
    public String entityValue;

    public double ewmaMean;
    public double ewmaVar;
    public long   daysObserved;
    public long   curDayEpoch;
    public long   curDayCount;

    public long[] hourHist = new long[24];
    public long   histTotal;

    public LinkedHashSet<String> knownIps = new LinkedHashSet<>();

    public LinkedHashSet<String> knownProcs = new LinkedHashSet<>();

    public LinkedHashSet<String> knownAccessEdges = new LinkedHashSet<>();
    public LinkedHashSet<String> knownServerHosts = new LinkedHashSet<>();
    public LinkedHashSet<String> knownProtocols   = new LinkedHashSet<>();
    public long   nonInteractiveLogons;
    public long   interactiveLogons;
    public double ewmaBytesOutMean;
    public double ewmaBytesOutVar;
    public long   bytesOutSamples;

    public LinkedHashMap<String, IssuerSession> sessions = new LinkedHashMap<>();
    public UserSession userSession;
    public LinkedHashSet<String> knownSystems = new LinkedHashSet<>();
    public long systemEvents;

    public long lastUpdateMs;

    public static class IssuerSession implements Serializable {
        private static final long serialVersionUID = 1L;
        public String issuer;
        public String id;
        public long startMs;
        public long lastMs;
        public long events;
        public LinkedHashSet<String> hosts = new LinkedHashSet<>();
        public long hostsOmitted;
        public LinkedHashSet<String> subnets = new LinkedHashSet<>();
        public long subnetsOmitted;
        public LinkedHashMap<Long, Long> classes = new LinkedHashMap<>();
        public long classesOmitted;
        public String basis;
        public boolean inferred;

        public void seen(long evMs, Long classUid, String eventBasis) {
            events++;
            startMs = Math.min(startMs, evMs);
            lastMs  = Math.max(lastMs, evMs);
            if (classUid != null) {
                if (classes.containsKey(classUid) || classes.size() < MAX_SESSION_CLASSES) {
                    classes.merge(classUid, 1L, Long::sum);
                } else {
                    classesOmitted++;
                }
            }
            basis = UserIdentity.weaker(basis, eventBasis);
            inferred |= "name".equals(eventBasis);
        }
    }

    public static class UserSession implements Serializable {
        private static final long serialVersionUID = 1L;
        public long startMs;
        public long lastMs;
        public long events;
        public LinkedHashSet<String> systems = new LinkedHashSet<>();
        public long systemsOmitted;

        public LinkedHashMap<String, String> loginSources = new LinkedHashMap<>();
        public long loginSourcesOmitted;
        public long newSourceLoginMs;
        public String newSourceLogin;
        public boolean privReported;
        public String basis;
        public boolean inferred;

        public static UserSession start(long evMs) {
            UserSession x = new UserSession();
            x.startMs = evMs;
            x.lastMs = evMs;
            return x;
        }

        public void seen(long evMs, String eventBasis) {
            events++;
            startMs = Math.min(startMs, evMs);
            lastMs  = Math.max(lastMs, evMs);
            basis = UserIdentity.weaker(basis, eventBasis);
            inferred |= "name".equals(eventBasis);
        }
    }

    public IssuerSession session(String issuer, String id, long evMs, long idleMs) {
        sessions.values().removeIf(s -> evMs - s.lastMs > idleMs);
        String k = issuer + "|" + id;
        IssuerSession s = sessions.get(k);
        if (s == null) {
            s = new IssuerSession();
            s.issuer = issuer; s.id = id; s.startMs = evMs; s.lastMs = evMs;
            sessions.put(k, s);
            while (sessions.size() > MAX_SESSIONS) {
                String oldest = null;
                long at = Long.MAX_VALUE;
                for (Map.Entry<String, IssuerSession> c : sessions.entrySet()) {
                    if (c.getValue().lastMs < at) { at = c.getValue().lastMs; oldest = c.getKey(); }
                }
                sessions.remove(oldest);
            }
        }
        return s;
    }

    public void touch(String system) {
        knownSystems.remove(system);
        knownSystems.add(system);
        while (knownSystems.size() > MAX_SYSTEMS) {
            knownSystems.remove(knownSystems.iterator().next());
        }
    }

    public static BehaviorProfile init(String tid, String kind, String v,
                                       long epochDay, long now) {
        BehaviorProfile b = new BehaviorProfile();
        b.tenantId = tid; b.entityKind = kind; b.entityValue = v;
        b.ewmaMean = 0.0; b.ewmaVar = 0.0; b.daysObserved = 0;
        b.curDayEpoch = epochDay; b.curDayCount = 0;
        b.histTotal = 0; b.lastUpdateMs = now;
        return b;
    }

    public void closeDay(double alpha) {
        double delta = curDayCount - ewmaMean;
        if (daysObserved == 0) {
            ewmaMean = curDayCount;
            ewmaVar  = 0.0;
        } else {
            ewmaMean += alpha * delta;
            ewmaVar   = (1.0 - alpha) * (ewmaVar + alpha * delta * delta);
        }
        daysObserved++;
        curDayCount = 0;
    }

    public double stdDev() {
        return ewmaVar > 0 ? Math.sqrt(ewmaVar) : 0.0;
    }

    private static void addBounded(LinkedHashSet<String> set, String value, int cap) {
        if (value == null || value.isBlank()) return;
        set.add(value);
        while (set.size() > cap) {
            set.remove(set.iterator().next());
        }
    }

    public void addIp(String ip) {
        addBounded(knownIps, ip, MAX_IPS);
    }

    public void addProc(String proc) {
        addBounded(knownProcs, proc, MAX_PROCS);
    }

    public void addAccessEdge(String edge) {
        addBounded(knownAccessEdges, edge, MAX_ACCESS_EDGES);
    }

    public void addServerHost(String host) {
        addBounded(knownServerHosts, host, MAX_SERVER_HOSTS);
    }

    public void addProtocol(String proto) {
        addBounded(knownProtocols, proto, MAX_PROTOCOLS);
    }
}
