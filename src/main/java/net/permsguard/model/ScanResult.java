package net.permsguard.model;

import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** Full result of one scan: findings, score and scope summary. */
public final class ScanResult {

    public final Instant startedAt;
    public final long durationMs;
    public final int groups;
    public final int users;
    public final int nodes;
    public final List<Finding> findings;
    public final int score;
    public final String grade;

    public ScanResult(Instant startedAt, long durationMs, int groups, int users, int nodes,
                      List<Finding> findings, int score, String grade) {
        this.startedAt = startedAt;
        this.durationMs = durationMs;
        this.groups = groups;
        this.users = users;
        this.nodes = nodes;
        this.findings = List.copyOf(findings);
        this.score = score;
        this.grade = grade;
    }

    public Map<Severity, Integer> counts() {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        for (Finding f : findings) {
            counts.merge(f.severity, 1, Integer::sum);
        }
        return counts;
    }
}
