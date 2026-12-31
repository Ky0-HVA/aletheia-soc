package io.aletheia.soc.cep;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.aletheia.soc.model.OCSFEvent;
import io.aletheia.soc.model.UserIdentity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class MatchExtractors {
    private MatchExtractors() {}
    private static final ObjectMapper M = new ObjectMapper().findAndRegisterModules();

    public static Map<String, Object> eventRef(OCSFEvent e) {
        Map<String, Object> ref = new LinkedHashMap<>();
        if (e.event_id != null) ref.put("event_id", e.event_id);
        if (e.time != null)     ref.put("time", e.time.toString());
        if (e.hostname != null && !e.hostname.isBlank())         ref.put("hostname", e.hostname);
        if (e.fqdn != null && !e.fqdn.isBlank())                 ref.put("fqdn", e.fqdn);
        if (e.src_hostname != null && !e.src_hostname.isBlank()) ref.put("src_hostname", e.src_hostname);
        if (e.dst_hostname != null && !e.dst_hostname.isBlank()) ref.put("dst_hostname", e.dst_hostname);
        if (e.src_ip != null && !e.src_ip.isBlank())             ref.put("src_ip", e.src_ip);
        if (e.dst_ip != null && !e.dst_ip.isBlank())             ref.put("dst_ip", e.dst_ip);
        if (e.src_uid != null && !e.src_uid.isBlank())           ref.put("src_uid", e.src_uid);
        if (e.user_name != null && !e.user_name.isBlank())       ref.put("user_name", e.user_name);
        if (e.user_key != null && !e.user_key.isBlank())         ref.put("user_key", e.user_key);
        if (e.user_key_basis != null && !e.user_key_basis.isBlank()) ref.put("user_key_basis", e.user_key_basis);
        did(ref, "rule_id", e.rule_id);
        did(ref, "rule_description", e.rule_description);
        did(ref, "cmd_line", e.cmd_line);
        did(ref, "process_name", e.process_name);
        did(ref, "parent_process_name", e.parent_process_name);
        did(ref, "file_path", e.file_path);
        did(ref, "file_hash", e.file_hash);
        did(ref, "reg_key", e.reg_key);
        did(ref, "reg_value", e.reg_value);
        if (e.class_uid == null || e.class_uid != SIGN_IN) did(ref, "target_user", e.target_user);
        did(ref, "target_process", e.target_process);
        did(ref, "image_loaded", e.image_loaded);
        did(ref, "wmi_target", e.wmi_target);
        did(ref, "url_path", e.url_path);
        did(ref, "url_query", e.url_query);
        did(ref, "dns_query", e.dns_query);
        if (e.raw != null)      ref.put("raw", e.raw);
        return ref;
    }

    public static final long SIGN_IN = 3002;

    public static final int LISTED_MAX = 200, LISTED_BYTES = 262_144;

    public static String said(String ran, String parent) {
        String did = ran.strip(), by = parent.strip();
        return did.isEmpty() || by.isEmpty() ? did : by + " started " + did;
    }

    private static void did(Map<String, Object> ref, String column, String value) {
        if (value != null && !value.isBlank()) ref.put(column, value);
    }

    private static void collectNonBlank(java.util.Set<String> target, String value) {
        if (value != null && !value.isBlank()) target.add(value.trim());
    }

    private static String clientAddress(OCSFEvent last, Map<String, List<OCSFEvent>> match) {
        if (last.src_ip != null && !last.src_ip.isBlank()) return last.src_ip;
        if (last.src_uid == null || last.src_uid.isBlank()) return "";
        return match.values().stream().flatMap(List::stream)
            .filter(e -> last.src_uid.equals(e.src_uid) && e.src_ip != null && !e.src_ip.isBlank())
            .map(e -> e.src_ip).findFirst().orElse("");
    }

    private static java.util.Set<String> personsUnder(CepRule rule, OCSFEvent last, List<OCSFEvent> step) {
        if (step == null || step.size() < 2 || rule.key_by == null) return null;
        java.util.Set<String> persons = new java.util.LinkedHashSet<>();
        for (OCSFEvent e : step) collectNonBlank(persons, UserIdentity.personKey(e));
        boolean address = rule.key_by.contains("src_or_host_user") && last.src_ip != null && !last.src_ip.isBlank();
        boolean role = rule.key_by.contains("cloud_caller") && persons.size() > 1;
        return address || role ? persons : null;
    }

    private static Map<String, List<OCSFEvent>> upToTheNext(CepRule rule, Map<String, List<OCSFEvent>> match) {
        Map<String, List<OCSFEvent>> out = new LinkedHashMap<>(match);
        for (int i = 0; i + 1 < rule.steps.size(); i++) {
            List<OCSFEvent> run = match.get(rule.steps.get(i).as), next = match.get(rule.steps.get(i + 1).as);
            if (rule.steps.get(i).times_or_more < 2 || run == null || next == null || next.isEmpty()) continue;
            long at = next.get(0).time.toEpochMilli();
            out.put(rule.steps.get(i).as, run.stream()
                .filter(e -> e.time.toEpochMilli() <= at && at - e.time.toEpochMilli() < rule.window()).toList());
        }
        return out;
    }

    public static String toAlert(CepRule rule, Map<String, List<OCSFEvent>> whole) throws Exception {
        Map<String, List<OCSFEvent>> match = upToTheNext(rule, whole);

        OCSFEvent last = null;
        List<OCSFEvent> lastStep = null;
        java.util.Set<String> hosts = new java.util.LinkedHashSet<>();
        java.util.Set<String> ips = new java.util.LinkedHashSet<>();
        for (CepRule.Step s : rule.steps) {
            List<OCSFEvent> evs = match.get(s.as);
            if (evs != null && !evs.isEmpty()) {
                last = evs.get(evs.size() - 1);
                lastStep = evs;
                for (OCSFEvent ev : evs) {
                    collectNonBlank(hosts, ev.hostname);
                    collectNonBlank(hosts, ev.src_hostname);
                    collectNonBlank(hosts, ev.dst_hostname);
                    collectNonBlank(ips, ev.src_ip);
                    collectNonBlank(ips, ev.dst_ip);
                }
            }
        }
        java.util.Set<String> persons = personsUnder(rule, last, lastStep);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("alert_type", rule.name);
        out.put("severity_id", rule.severity);
        out.put("rule_id", "cep-" + rule.name.toLowerCase());
        out.put("detection_pillar", "cep");
        if (rule.mitre != null) out.put("mitre_techniques", rule.mitre);
        if (last != null) {
            out.put("tenant_id", last.tenant_id);
            out.put("src_ip",    clientAddress(last, match));
            if (last.src_uid != null && !last.src_uid.isBlank()) out.put("src_uid", last.src_uid);
            out.put("dst_ip",    last.dst_ip    == null ? "" : last.dst_ip);
            out.put("hostname",  last.hostname  == null ? "" : last.hostname);
            if (last.src_hostname != null && !last.src_hostname.isBlank()) out.put("src_hostname", last.src_hostname);
            if (last.dst_hostname != null && !last.dst_hostname.isBlank()) out.put("dst_hostname", last.dst_hostname);
            out.put("user_name", persons != null || last.user_name == null ? "" : last.user_name);
            if (persons == null && last.user_key != null && !last.user_key.isBlank()) {

                String basis = null;
                for (List<OCSFEvent> evs : match.values()) {
                    for (OCSFEvent ev : evs) {
                        if (last.user_key.equals(ev.user_key)) basis = UserIdentity.weaker(basis, ev.user_key_basis);
                    }
                }
                out.put("user_key", last.user_key);
                if (basis != null) out.put("user_key_basis", basis);
            }
            out.put("time",      last.time);
        }
        if (!hosts.isEmpty()) out.put("involved_hosts", new ArrayList<>(hosts));
        if (!ips.isEmpty())   out.put("involved_ips", new ArrayList<>(ips));
        if (persons != null)  out.put("involved_users", new ArrayList<>(persons));
        Map<String, Object> steps = new LinkedHashMap<>();
        List<Map<String, Object>> matched = new ArrayList<>();
        int listed = 0, bytes = 0;
        for (CepRule.Step s : rule.steps) {
            List<OCSFEvent> evs = match.get(s.as);
            if (evs == null || evs.isEmpty()) continue;
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("count", evs.size());
            info.put("first_time", evs.get(0).time);
            info.put("last_time",  evs.get(evs.size() - 1).time);
            info.put("rule_id",    evs.get(evs.size() - 1).rule_id);

            List<String> ran = new ArrayList<>();
            int left = 0;
            for (String v : evs.stream().filter(ev -> ev.cmd_line != null && !ev.cmd_line.isBlank())
                    .map(ev -> said(ev.cmd_line, ev.parent_process_name == null ? "" : ev.parent_process_name))
                    .distinct().toList()) {
                int size = M.writeValueAsBytes(v).length + 1;
                if (listed < LISTED_MAX && bytes + size < LISTED_BYTES) {
                    ran.add(v);
                    listed++;
                    bytes += size;
                } else left++;
            }
            if (!ran.isEmpty()) info.put("commands", ran);
            if (left > 0) info.put("commands_not_listed", left);
            steps.put(s.as, info);

            for (OCSFEvent ev : evs.size() == 1 ? evs : List.of(evs.get(0), evs.get(evs.size() - 1))) {
                Map<String, Object> ref = new LinkedHashMap<>();
                ref.put("step", s.as);
                ref.putAll(eventRef(ev));
                matched.add(ref);
            }
        }
        out.put("steps", steps);
        out.put("matched_events", matched);
        return M.writeValueAsString(out);
    }
}
