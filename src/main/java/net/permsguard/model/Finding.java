package net.permsguard.model;

import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/** One security issue detected by the rules engine. */
public final class Finding {

    public final String ruleId;
    public final Severity severity;
    public final String subject;
    public final HolderType subjectType;
    public final String holder;
    public final HolderType holderType;
    public final String node;                 // null for structural findings (cycles, weights)
    public final String message;
    public final String risk;
    public final String fix;                  // exact LuckPerms command to fix it
    public final List<String> path;           // inheritance path, subject first, holder last
    public final Map<String, String> contexts;
    public final Instant expiry;
    public final List<String> exceptions;     // negated children of a wildcard

    public Finding(String ruleId, Severity severity, String subject, HolderType subjectType,
                   String holder, HolderType holderType, String node, String message,
                   String risk, String fix, List<String> path, Map<String, String> contexts,
                   Instant expiry, List<String> exceptions) {
        this.ruleId = ruleId;
        this.severity = severity;
        this.subject = subject;
        this.subjectType = subjectType;
        this.holder = holder;
        this.holderType = holderType;
        this.node = node;
        this.message = message;
        this.risk = risk;
        this.fix = fix;
        this.path = path == null ? null : List.copyOf(path);
        this.contexts = contexts == null ? Map.of() : Map.copyOf(contexts);
        this.expiry = expiry;
        this.exceptions = exceptions == null ? List.of() : List.copyOf(exceptions);
    }

    public boolean inherited() {
        return path != null && !path.isEmpty() && !path.get(path.size() - 1).equals(subject);
    }

    public String pathString() {
        return path == null ? null : String.join(" -> ", path);
    }

    public String dedupKey() {
        return ruleId + "|" + severity + "|" + subject + "|" + node + "|" + holder
                + "|" + (path == null ? "" : String.join(">", path));
    }

    public String expiryIso() {
        return expiry == null ? null : expiry.toString();
    }

    public String contextsStr() {
        if (contexts.isEmpty()) {
            return "(global)";
        }
        StringBuilder sb = new StringBuilder();
        contexts.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .forEach(e -> {
                    if (sb.length() > 0) sb.append(", ");
                    sb.append(e.getKey()).append('=').append(e.getValue());
                });
        return sb.toString();
    }

    public static Finding copyWithExceptions(Finding f, List<String> exceptions) {
        return new Finding(f.ruleId, f.severity, f.subject, f.subjectType, f.holder, f.holderType,
                f.node, f.message, f.risk, f.fix, f.path, f.contexts, f.expiry, exceptions);
    }

    public static List<String> safeExceptions(List<String> list) {
        return list == null ? Collections.emptyList() : list;
    }
}
