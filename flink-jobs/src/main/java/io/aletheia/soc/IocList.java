package io.aletheia.soc;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.Set;
import java.util.logging.Logger;
import java.util.regex.Pattern;

final class IocList {
    private static final Logger LOG = Logger.getLogger(IocList.class.getName());
    static final long RELOAD_MS = 60_000;
    private static final Pattern IPV4 = Pattern.compile(
        "(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)");

    private final String path;
    private Set<String> ips;
    private long lastLoadMs;

    private IocList(String path) { this.path = path; }

    static IocList open(String path) {
        IocList l = new IocList(path);
        l.load();
        l.lastLoadMs = System.currentTimeMillis();
        return l;
    }

    static boolean isIp(String v) {
        if (IPV4.matcher(v).matches()) return true;
        if (v.indexOf(':') < 0 || v.indexOf('%') >= 0 || v.indexOf('/') >= 0) return false;
        try {
            InetAddress.getByName(v);
            return true;
        } catch (UnknownHostException | SecurityException e) {
            return false;
        }
    }

    static String canonical(String v) {
        if (v.indexOf(':') < 0 || !isIp(v)) return v;
        try {
            return InetAddress.getByName(v).getHostAddress();
        } catch (UnknownHostException | SecurityException e) {
            return v;
        }
    }

    boolean contains(String ip) {
        return ip != null && ips.contains(canonical(ip));
    }

    int size() { return ips.size(); }

    void reloadIfDue(long nowMs) {
        if (nowMs - lastLoadMs <= RELOAD_MS) return;
        lastLoadMs = nowMs;
        load();
    }

    private void load() {
        try {
            Set<String> loaded = new HashSet<>();
            for (String line : Files.readAllLines(Paths.get(path))) {
                String v = line.strip();
                if (!v.isEmpty() && !v.startsWith("#") && isIp(v)) loaded.add(canonical(v));
            }
            ips = loaded;
        } catch (IOException e) {
            if (ips == null) throw new IllegalStateException("IOC list unreadable: " + path, e);
            LOG.severe("[vendor-ioc] IOC list reload failed (" + path + ") — keeping the last good "
                       + ips.size() + " address(es): " + e);
        }
    }
}
