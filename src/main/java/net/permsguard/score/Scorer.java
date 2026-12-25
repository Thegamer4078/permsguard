package net.permsguard.score;

import net.permsguard.model.Finding;
import net.permsguard.model.Severity;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Security score 0-100: each finding costs its severity weight, but the total
 * penalty per severity class is capped so a single class cannot zero out the
 * whole score.
 */
public final class Scorer {

    public static final Map<Severity, Integer> DEFAULT_WEIGHTS = defaultWeights();
    public static final Map<Severity, Integer> DEFAULT_CAPS = defaultCaps();

    private Scorer() {
    }

    private static Map<Severity, Integer> defaultWeights() {
        Map<Severity, Integer> m = new EnumMap<>(Severity.class);
        m.put(Severity.CRITICAL, 12);
        m.put(Severity.HIGH, 7);
        m.put(Severity.MEDIUM, 3);
        m.put(Severity.LOW, 1);
        return Map.copyOf(m);
    }

    private static Map<Severity, Integer> defaultCaps() {
        Map<Severity, Integer> m = new EnumMap<>(Severity.class);
        m.put(Severity.CRITICAL, 40);
        m.put(Severity.HIGH, 30);
        m.put(Severity.MEDIUM, 20);
        m.put(Severity.LOW, 10);
        return Map.copyOf(m);
    }

    public static int compute(List<Finding> findings, Map<Severity, Integer> weights,
                              Map<Severity, Integer> caps) {
        Map<Severity, Integer> w = weights == null || weights.isEmpty() ? DEFAULT_WEIGHTS : weights;
        Map<Severity, Integer> c = caps == null || caps.isEmpty() ? DEFAULT_CAPS : caps;

        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Finding f : findings) {
            counts.merge(f.severity, 1, Integer::sum);
        }

        int penalty = 0;
        for (Map.Entry<Severity, Integer> e : counts.entrySet()) {
            int weight = w.getOrDefault(e.getKey(), 0);
            int cap = c.getOrDefault(e.getKey(), 100);
            penalty += Math.min(cap, weight * e.getValue());
        }
        return Math.max(0, Math.min(100, 100 - penalty));
    }

    public static String grade(int score) {
        if (score >= 90) return "A";
        if (score >= 75) return "B";
        if (score >= 60) return "C";
        if (score >= 40) return "D";
        return "F";
    }
}
