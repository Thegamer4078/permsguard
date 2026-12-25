package net.permsguard.model;

import java.time.Instant;
import java.util.Map;

/**
 * Immutable copy of one LuckPerms permission node, decoupled from the
 * LuckPerms API so the rules engine is fully unit-testable.
 */
public record NodeSnapshot(String key, boolean value, Map<String, String> contexts, Instant expiry) {

    public boolean hasExpiry() {
        return expiry != null;
    }

    public boolean isExpired(Instant now) {
        return expiry != null && expiry.isBefore(now);
    }

    public String expiryIso() {
        return expiry == null ? null : expiry.toString();
    }

    public String contextsStr() {
        if (contexts == null || contexts.isEmpty()) {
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
}
