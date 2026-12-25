package net.permsguard.model;

/** Finding severities, ordered from least to most serious. */
public enum Severity {
    LOW(0), MEDIUM(1), HIGH(2), CRITICAL(3);

    private final int rank;

    Severity(int rank) {
        this.rank = rank;
    }

    public int rank() {
        return rank;
    }

    public static Severity fromString(String s) {
        return Severity.valueOf(s.trim().toUpperCase());
    }
}
