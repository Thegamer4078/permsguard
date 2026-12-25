package net.permsguard.config;

import net.permsguard.model.Severity;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.FileConfiguration;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Immutable rule + plugin configuration, loaded from config.yml. */
public final class PluginConfig {

    // --- whitelist / context policy entries ---
    public record WhitelistEntry(String subject, String nodePattern, String reason) {
    }

    public record ContextPolicy(String pattern, Map<String, String> requiredContexts,
                                boolean requireAnyContext, Severity severity) {
    }

    // --- scan / plugin behaviour ---
    public final boolean includeOfflineUsers;
    public final boolean alertsEnabled;
    public final Severity alertMinSeverity;
    public final boolean scheduledEnabled;
    public final int scheduledIntervalHours;
    public final boolean announceWorseScore;
    public final boolean reportsSave;
    public final List<String> reportFormats;

    // --- rules ---
    public final Set<String> trustedGroups;
    public final Set<String> lowTrustGroups;
    public final List<String> dangerousWildcards;
    public final Severity genericWildcardSeverity;
    public final List<String> adminKeywords;
    public final List<WhitelistEntry> whitelist;
    public final List<ContextPolicy> contextPolicies;
    public final boolean expiredEnabled;
    public final Severity expiredSeverity;
    public final boolean weightsCheck;
    public final boolean cyclesEnabled;
    public final Severity cycleSeverity;

    // --- rcon-firewall audit integration ---
    public final boolean rconAuditEnabled;
    public final String rconAuditPath;
    public final int rconAuditMaxEvents;
    public final Severity rconBlockedSeverity;
    public final Severity rconDangerousSeverity;
    public final List<String> rconDangerousPatterns;

    // --- scoring ---
    public final Map<Severity, Integer> scoreWeights;
    public final Map<Severity, Integer> scoreCaps;

    // --- engine options ---
    public final boolean skipOnTrusted;
    public final boolean flagInheritedOnTrusted;
    public final Set<Severity> propagateSeverities;
    public final int maxPaths;
    public final int maxDepth;
    public final int maxUserFindings;

    private PluginConfig(Builder b) {
        this.includeOfflineUsers = b.includeOfflineUsers;
        this.alertsEnabled = b.alertsEnabled;
        this.alertMinSeverity = b.alertMinSeverity;
        this.scheduledEnabled = b.scheduledEnabled;
        this.scheduledIntervalHours = b.scheduledIntervalHours;
        this.announceWorseScore = b.announceWorseScore;
        this.reportsSave = b.reportsSave;
        this.reportFormats = List.copyOf(b.reportFormats);
        this.trustedGroups = Set.copyOf(b.trustedGroups);
        this.lowTrustGroups = Set.copyOf(b.lowTrustGroups);
        this.dangerousWildcards = List.copyOf(b.dangerousWildcards);
        this.genericWildcardSeverity = b.genericWildcardSeverity;
        this.adminKeywords = List.copyOf(b.adminKeywords);
        this.whitelist = List.copyOf(b.whitelist);
        this.contextPolicies = List.copyOf(b.contextPolicies);
        this.expiredEnabled = b.expiredEnabled;
        this.expiredSeverity = b.expiredSeverity;
        this.weightsCheck = b.weightsCheck;
        this.cyclesEnabled = b.cyclesEnabled;
        this.cycleSeverity = b.cycleSeverity;
        this.rconAuditEnabled = b.rconAuditEnabled;
        this.rconAuditPath = b.rconAuditPath;
        this.rconAuditMaxEvents = b.rconAuditMaxEvents;
        this.rconBlockedSeverity = b.rconBlockedSeverity;
        this.rconDangerousSeverity = b.rconDangerousSeverity;
        this.rconDangerousPatterns = List.copyOf(b.rconDangerousPatterns);
        this.scoreWeights = Map.copyOf(b.scoreWeights);
        this.scoreCaps = Map.copyOf(b.scoreCaps);
        this.skipOnTrusted = b.skipOnTrusted;
        this.flagInheritedOnTrusted = b.flagInheritedOnTrusted;
        this.propagateSeverities = Set.copyOf(b.propagateSeverities);
        this.maxPaths = b.maxPaths;
        this.maxDepth = b.maxDepth;
        this.maxUserFindings = b.maxUserFindings;
    }

    public boolean isTrustedGroup(String groupName) {
        return trustedGroups.contains(groupName.toLowerCase(Locale.ROOT));
    }

    public boolean isTrustedUser(Set<String> memberships) {
        for (String m : memberships) {
            if (trustedGroups.contains(m.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    /** Build a config from the plugin's config.yml. */
    public static PluginConfig load(FileConfiguration fc) {
        Builder b = new Builder();

        b.includeOfflineUsers = fc.getBoolean("scan.include-offline-users", true);
        b.alertsEnabled = fc.getBoolean("alerts.enabled", true);
        b.alertMinSeverity = Severity.fromString(fc.getString("alerts.min-severity", "HIGH"));
        b.scheduledEnabled = fc.getBoolean("scheduled.enabled", true);
        b.scheduledIntervalHours = Math.max(1, fc.getInt("scheduled.interval-hours", 12));
        b.announceWorseScore = fc.getBoolean("scheduled.announce-on-worse-score", true);
        b.reportsSave = fc.getBoolean("reports.save", true);
        List<String> formats = fc.getStringList("reports.formats");
        b.reportFormats = formats.isEmpty() ? List.of("markdown", "json") : formats;

        b.trustedGroups = lower(fc.getStringList("rules.trusted-groups"));
        b.lowTrustGroups = lower(fc.getStringList("rules.low-trust-groups"));
        b.dangerousWildcards = fc.getStringList("rules.dangerous-wildcards");
        b.genericWildcardSeverity = Severity.fromString(fc.getString("rules.generic-wildcard-severity", "HIGH"));
        List<String> kws = fc.getStringList("rules.admin-keywords");
        b.adminKeywords = new ArrayList<>();
        for (String k : kws) {
            b.adminKeywords.add(k.toLowerCase(Locale.ROOT));
        }

        for (Map<?, ?> entry : fc.getMapList("rules.whitelist")) {
            Object node = entry.get("node");
            if (node == null) {
                throw new IllegalArgumentException("whitelist entry without 'node': " + entry);
            }
            Object subject = entry.get("subject");
            Object reason = entry.get("reason");
            b.whitelist.add(new WhitelistEntry(
                    subject == null ? null : String.valueOf(subject),
                    String.valueOf(node),
                    reason == null ? "" : String.valueOf(reason)));
        }

        // Replace (not append to) the builder's default lists with what the file defines.
        b.whitelist = new ArrayList<>();
        b.contextPolicies = new ArrayList<>();
        for (Map<?, ?> entry : fc.getMapList("rules.context-policy")) {
            Object pattern = entry.get("pattern");
            if (pattern == null) {
                throw new IllegalArgumentException("context-policy entry without 'pattern': " + entry);
            }
            Map<String, String> required = new LinkedHashMap<>();
            Object rc = entry.get("required-contexts");
            if (rc instanceof Map<?, ?> m) {
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    required.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
            Object requireAny = entry.get("require-any-context");
            Object sev = entry.get("severity");
            b.contextPolicies.add(new ContextPolicy(
                    String.valueOf(pattern),
                    required,
                    Boolean.parseBoolean(String.valueOf(requireAny != null ? requireAny : "false")),
                    Severity.fromString(String.valueOf(sev != null ? sev : "MEDIUM"))));
        }

        b.expiredEnabled = fc.getBoolean("rules.expired.enabled", true);
        b.expiredSeverity = Severity.fromString(fc.getString("rules.expired.severity", "MEDIUM"));
        b.weightsCheck = fc.getBoolean("rules.weights-check", true);
        b.cyclesEnabled = fc.getBoolean("rules.cycles.enabled", true);
        b.cycleSeverity = Severity.fromString(fc.getString("rules.cycles.severity", "MEDIUM"));

        b.rconAuditEnabled = fc.getBoolean("rcon-audit.enabled", true);
        b.rconAuditPath = fc.getString("rcon-audit.path", "rcon-audit.jsonl");
        b.rconAuditMaxEvents = Math.max(1, fc.getInt("rcon-audit.max-events", 2000));
        b.rconBlockedSeverity = Severity.fromString(fc.getString("rcon-audit.blocked-severity", "MEDIUM"));
        b.rconDangerousSeverity = Severity.fromString(fc.getString("rcon-audit.dangerous-severity", "LOW"));
        List<String> rconPatterns = fc.getStringList("rcon-audit.dangerous-patterns");
        b.rconDangerousPatterns = new ArrayList<>();
        for (String p : rconPatterns) {
            b.rconDangerousPatterns.add(p.toLowerCase(Locale.ROOT));
        }

        readScoreMap(fc.getConfigurationSection("scoring.weights"), b.scoreWeights);
        readScoreMap(fc.getConfigurationSection("scoring.caps"), b.scoreCaps);

        b.skipOnTrusted = fc.getBoolean("options.skip-findings-on-trusted-holders", true);
        b.flagInheritedOnTrusted = fc.getBoolean("options.flag-inherited-on-trusted-subjects", false);
        b.propagateSeverities = EnumSet.noneOf(Severity.class);
        List<String> prop = fc.getStringList("options.propagate-severities");
        if (prop.isEmpty()) {
            b.propagateSeverities.add(Severity.CRITICAL);
            b.propagateSeverities.add(Severity.HIGH);
        } else {
            for (String s : prop) {
                b.propagateSeverities.add(Severity.fromString(s));
            }
        }
        b.maxPaths = Math.max(1, fc.getInt("options.max-inheritance-paths-per-node", 25));
        b.maxDepth = Math.max(1, fc.getInt("options.max-inheritance-depth", 10));
        b.maxUserFindings = Math.max(1, fc.getInt("options.max-user-findings-per-node", 50));

        return new PluginConfig(b);
    }

    private static void readScoreMap(ConfigurationSection section, Map<Severity, Integer> target) {
        if (section == null) {
            return;
        }
        for (String key : section.getKeys(false)) {
            target.put(Severity.fromString(key), section.getInt(key));
        }
    }

    private static Set<String> lower(List<String> list) {
        Set<String> out = new HashSet<>();
        for (String s : list) {
            out.add(s.toLowerCase(Locale.ROOT));
        }
        return out;
    }

    /** Builder for tests and programmatic construction. */
    public static final class Builder {
        private boolean includeOfflineUsers = true;
        private boolean alertsEnabled = true;
        private Severity alertMinSeverity = Severity.HIGH;
        private boolean scheduledEnabled = true;
        private int scheduledIntervalHours = 12;
        private boolean announceWorseScore = true;
        private boolean reportsSave = true;
        private List<String> reportFormats = List.of("markdown", "json");

        private Set<String> trustedGroups = Set.of("admin", "owner", "console", "senior-admin");
        private Set<String> lowTrustGroups = Set.of("default", "guest", "member", "vip");
        private List<String> dangerousWildcards = List.of(
                "*", "minecraft.*", "bukkit.*", "spigot.*", "paper.*",
                "luckperms.*", "worldedit.*", "essentials.*", "plugin.*");
        private Severity genericWildcardSeverity = Severity.HIGH;
        private List<String> adminKeywords = List.of(
                "op", "deop", "stop", "restart", "reload", "ban", "unban", "whitelist",
                "gamemode", "give", "execute", "commandblock", "command_block", "lp",
                "luckperms", "bypass", "exempt", "override", "admin", "staff", "console",
                "plugman", "spark", "timings");
        private List<WhitelistEntry> whitelist = new ArrayList<>();
        private List<ContextPolicy> contextPolicies = new ArrayList<>(List.of(
                new ContextPolicy("worldedit.*", Map.of(), true, Severity.MEDIUM),
                new ContextPolicy("luckperms.*", Map.of(), true, Severity.MEDIUM)));
        private boolean expiredEnabled = true;
        private Severity expiredSeverity = Severity.MEDIUM;
        private boolean weightsCheck = true;
        private boolean cyclesEnabled = true;
        private Severity cycleSeverity = Severity.MEDIUM;
        private boolean rconAuditEnabled = true;
        private String rconAuditPath = "rcon-audit.jsonl";
        private int rconAuditMaxEvents = 2000;
        private Severity rconBlockedSeverity = Severity.MEDIUM;
        private Severity rconDangerousSeverity = Severity.LOW;
        private List<String> rconDangerousPatterns = List.of(
                "op *", "deop *", "stop", "whitelist off", "whitelist remove *",
                "pardon *", "save-off", "difficulty *", "defaultgamemode *",
                "lp user * permission set *");
        private Map<Severity, Integer> scoreWeights = new EnumMap<>(net.permsguard.score.Scorer.DEFAULT_WEIGHTS);
        private Map<Severity, Integer> scoreCaps = new EnumMap<>(net.permsguard.score.Scorer.DEFAULT_CAPS);
        private boolean skipOnTrusted = true;
        private boolean flagInheritedOnTrusted = false;
        private Set<Severity> propagateSeverities = EnumSet.of(Severity.CRITICAL, Severity.HIGH);
        private int maxPaths = 25;
        private int maxDepth = 10;
        private int maxUserFindings = 50;

        public Builder includeOfflineUsers(boolean v) { this.includeOfflineUsers = v; return this; }
        public Builder alertsEnabled(boolean v) { this.alertsEnabled = v; return this; }
        public Builder alertMinSeverity(Severity v) { this.alertMinSeverity = v; return this; }
        public Builder scheduledEnabled(boolean v) { this.scheduledEnabled = v; return this; }
        public Builder scheduledIntervalHours(int v) { this.scheduledIntervalHours = v; return this; }
        public Builder announceWorseScore(boolean v) { this.announceWorseScore = v; return this; }
        public Builder reportsSave(boolean v) { this.reportsSave = v; return this; }
        public Builder reportFormats(List<String> v) { this.reportFormats = v; return this; }
        public Builder trustedGroups(Set<String> v) { this.trustedGroups = v; return this; }
        public Builder lowTrustGroups(Set<String> v) { this.lowTrustGroups = v; return this; }
        public Builder dangerousWildcards(List<String> v) { this.dangerousWildcards = v; return this; }
        public Builder genericWildcardSeverity(Severity v) { this.genericWildcardSeverity = v; return this; }
        public Builder adminKeywords(List<String> v) { this.adminKeywords = v; return this; }
        public Builder whitelist(List<WhitelistEntry> v) { this.whitelist = v; return this; }
        public Builder contextPolicies(List<ContextPolicy> v) { this.contextPolicies = v; return this; }
        public Builder expiredEnabled(boolean v) { this.expiredEnabled = v; return this; }
        public Builder expiredSeverity(Severity v) { this.expiredSeverity = v; return this; }
        public Builder weightsCheck(boolean v) { this.weightsCheck = v; return this; }
        public Builder cyclesEnabled(boolean v) { this.cyclesEnabled = v; return this; }
        public Builder cycleSeverity(Severity v) { this.cycleSeverity = v; return this; }
        public Builder rconAuditEnabled(boolean v) { this.rconAuditEnabled = v; return this; }
        public Builder rconAuditPath(String v) { this.rconAuditPath = v; return this; }
        public Builder rconAuditMaxEvents(int v) { this.rconAuditMaxEvents = v; return this; }
        public Builder rconBlockedSeverity(Severity v) { this.rconBlockedSeverity = v; return this; }
        public Builder rconDangerousSeverity(Severity v) { this.rconDangerousSeverity = v; return this; }
        public Builder rconDangerousPatterns(List<String> v) { this.rconDangerousPatterns = v; return this; }
        public Builder scoreWeights(Map<Severity, Integer> v) { this.scoreWeights = v; return this; }
        public Builder scoreCaps(Map<Severity, Integer> v) { this.scoreCaps = v; return this; }
        public Builder skipOnTrusted(boolean v) { this.skipOnTrusted = v; return this; }
        public Builder flagInheritedOnTrusted(boolean v) { this.flagInheritedOnTrusted = v; return this; }
        public Builder propagateSeverities(Set<Severity> v) { this.propagateSeverities = v; return this; }
        public Builder maxPaths(int v) { this.maxPaths = v; return this; }
        public Builder maxDepth(int v) { this.maxDepth = v; return this; }
        public Builder maxUserFindings(int v) { this.maxUserFindings = v; return this; }

        public PluginConfig build() {
            return new PluginConfig(this);
        }
    }
}
