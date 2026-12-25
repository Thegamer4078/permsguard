package net.permsguard.rules;

import net.permsguard.config.PluginConfig;
import net.permsguard.config.PluginConfig.ContextPolicy;
import net.permsguard.model.Finding;
import net.permsguard.model.HolderSnapshot;
import net.permsguard.model.HolderType;
import net.permsguard.model.NodeSnapshot;
import net.permsguard.model.RconAuditEvent;
import net.permsguard.model.ScanResult;
import net.permsguard.model.Severity;
import net.permsguard.score.Scorer;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * PermsGuard rules engine.
 *
 * <p>Rules: (1) dangerous wildcards, (2) inheritance propagation with exact
 * paths, (3) admin/bypass keywords, (4) expired temporary nodes and critical
 * nodes assigned directly to users, (5) context policy violations,
 * (6) incongruent group weights, (7) RCON audit log events, plus
 * inheritance-cycle detection.</p>
 */
public final class RulesEngine {

    /** Classification of a value:true node. */
    public record Classification(String ruleId, Severity severity, String keyword) {
    }

    private final PluginConfig cfg;
    private final Set<String> seen = new HashSet<>();

    public RulesEngine(PluginConfig cfg) {
        this.cfg = cfg;
    }

    public ScanResult run(List<HolderSnapshot> holders, Instant now) {
        return run(holders, now, List.of());
    }

    /**
     * Full run, optionally including RCON audit events collected by the
     * companion RconGuard firewall / rcon-firewall proxy.
     */
    public ScanResult run(List<HolderSnapshot> holders, Instant now, List<RconAuditEvent> rconEvents) {
        Instant startedAt = Instant.now();
        long start = System.currentTimeMillis();
        seen.clear();
        List<Finding> findings = new ArrayList<>();

        GroupGraph graph = new GroupGraph(holders);

        int groups = 0;
        int users = 0;
        int nodes = 0;
        for (HolderSnapshot h : holders) {
            if (h.isGroup()) {
                groups++;
            } else {
                users++;
            }
            nodes += h.nodes().size();
        }

        for (HolderSnapshot h : holders) {
            if (h.isGroup()) {
                checkGroup(h, graph, now, findings);
            } else {
                checkUser(h, now, findings);
            }
        }
        if (cfg.cyclesEnabled) {
            checkCycles(graph, findings);
        }
        if (cfg.weightsCheck) {
            checkWeights(holders, findings);
        }
        checkRconAudit(rconEvents, findings, now);

        List<Finding> finalFindings = finalizeFindings(findings);
        int score = Scorer.compute(finalFindings, cfg.scoreWeights, cfg.scoreCaps);
        return new ScanResult(startedAt, System.currentTimeMillis() - start,
                groups, users, nodes, finalFindings, score, Scorer.grade(score));
    }

    // ------------------------------------------------------------- group path

    private void checkGroup(HolderSnapshot group, GroupGraph graph, Instant now, List<Finding> out) {
        boolean trusted = cfg.isTrustedGroup(group.name());
        for (NodeSnapshot node : group.nodes()) {
            if (!node.value()) {
                continue;
            }
            Optional<Classification> cls = classify(cfg, node);
            if (cls.isPresent() && !(trusted && cfg.skipOnTrusted)) {
                Classification c = cls.get();
                List<String> exceptions = "wildcard".equals(c.ruleId())
                        ? exceptionsFor(group, node) : List.of();
                out.add(nodeFinding(c, group.name(), HolderType.GROUP, group.name(),
                        HolderType.GROUP, node, null, exceptions));
            }
            if (cfg.expiredEnabled && node.isExpired(now)) {
                out.add(expiredFinding(group.name(), HolderType.GROUP, group.name(), HolderType.GROUP, node));
            }
            for (ContextPolicy policy : cfg.contextPolicies) {
                if (Matcher.wildcardMatch(node.key(), policy.pattern()) && missingContexts(node, policy)) {
                    out.add(contextFinding(policy, group.name(), HolderType.GROUP, group.name(),
                            HolderType.GROUP, node));
                }
            }
            if (cls.isPresent() && cfg.propagateSeverities.contains(cls.get().severity())) {
                propagate(group, node, cls.get(), graph, out);
            }
        }
    }

    private void propagate(HolderSnapshot holder, NodeSnapshot node, Classification cls,
                           GroupGraph graph, List<Finding> out) {
        String holderKey = holder.name().toLowerCase(Locale.ROOT);
        List<List<String>> paths = graph.inheritingGroupPaths(holderKey, cfg.maxPaths, cfg.maxDepth);
        List<String> exceptions = "wildcard".equals(cls.ruleId()) ? exceptionsFor(holder, node) : List.of();

        for (List<String> path : paths) {
            String subject = path.get(0);
            if (!cfg.flagInheritedOnTrusted && cfg.isTrustedGroup(subject)) {
                continue;
            }
            out.add(nodeFinding(cls, subject, HolderType.GROUP, holder.name(), HolderType.GROUP,
                    node, path, exceptions));
        }
        for (GroupGraph.UserPath up : graph.usersInheriting(holderKey, paths, cfg.maxUserFindings)) {
            if (!cfg.flagInheritedOnTrusted && cfg.isTrustedUser(up.user().memberships())) {
                continue;
            }
            out.add(nodeFinding(cls, up.user().name(), HolderType.USER, holder.name(), HolderType.GROUP,
                    node, up.path(), exceptions));
        }
    }

    // -------------------------------------------------------------- user path

    private void checkUser(HolderSnapshot user, Instant now, List<Finding> out) {
        boolean trusted = cfg.isTrustedUser(user.memberships());
        for (NodeSnapshot node : user.nodes()) {
            if (!node.value()) {
                continue;
            }
            Optional<Classification> cls = classify(cfg, node);
            if (cls.isPresent() && !(trusted && cfg.skipOnTrusted)) {
                out.add(nodeFinding(cls.get(), user.name(), HolderType.USER, user.name(),
                        HolderType.USER, node, null, List.of()));
            }
            if (cfg.expiredEnabled && node.isExpired(now)) {
                out.add(expiredFinding(user.name(), HolderType.USER, user.name(), HolderType.USER, node));
            }
            for (ContextPolicy policy : cfg.contextPolicies) {
                if (Matcher.wildcardMatch(node.key(), policy.pattern()) && missingContexts(node, policy)) {
                    out.add(contextFinding(policy, user.name(), HolderType.USER, user.name(),
                            HolderType.USER, node));
                }
            }
        }
    }

    // ------------------------------------------------------------ classification

    /** Classify a value:true node (also used by the realtime alert listener). */
    public static Optional<Classification> classify(PluginConfig cfg, NodeSnapshot node) {
        if (!node.value()) {
            return Optional.empty();
        }
        if (Matcher.isWildcardKey(node.key())) {
            if (node.key().equals("*")) {
                return Optional.of(new Classification("wildcard", Severity.CRITICAL, null));
            }
            List<String> nonBare = new ArrayList<>();
            for (String p : cfg.dangerousWildcards) {
                if (!p.equals("*")) {
                    nonBare.add(p);
                }
            }
            if (Matcher.matchesAny(node.key(), nonBare)) {
                return Optional.of(new Classification("wildcard", Severity.CRITICAL, null));
            }
            return Optional.of(new Classification("wildcard", cfg.genericWildcardSeverity, null));
        }
        for (String kw : cfg.adminKeywords) {
            if (Matcher.keywordInKey(kw, node.key())) {
                return Optional.of(new Classification("admin_keyword", Severity.HIGH, kw));
            }
        }
        return Optional.empty();
    }

    private List<String> exceptionsFor(HolderSnapshot holder, NodeSnapshot wildcardNode) {
        if (!Matcher.isWildcardKey(wildcardNode.key())) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (NodeSnapshot n : holder.nodes()) {
            if (!n.key().equals(wildcardNode.key()) && !n.value()
                    && Matcher.wildcardMatch(n.key(), wildcardNode.key())) {
                out.add(n.key() + " (negated)");
            }
        }
        return out;
    }

    private boolean missingContexts(NodeSnapshot node, ContextPolicy policy) {
        if (policy.requireAnyContext() && node.contexts().isEmpty()) {
            return true;
        }
        for (Map.Entry<String, String> e : policy.requiredContexts().entrySet()) {
            if (!node.contexts().getOrDefault(e.getKey(), "").equals(e.getValue())) {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------- finding factories

    private String lpTarget(HolderType type, String name) {
        return type == HolderType.GROUP ? "group " + name : "user " + name;
    }

    private String unsetCommand(HolderType holderType, String holder, String key) {
        return holderType == HolderType.GROUP
                ? "/lp group " + holder + " permission unset " + key
                : "/lp user " + holder + " permission unset " + key;
    }

    private Finding nodeFinding(Classification cls, String subject, HolderType subjectType,
                                String holder, HolderType holderType, NodeSnapshot node,
                                List<String> path, List<String> exceptions) {
        String targetDesc = subjectType == HolderType.GROUP
                ? "group '" + subject + "'" : "user '" + subject + "'";
        String message;
        String risk;
        if ("wildcard".equals(cls.ruleId())) {
            message = "dangerous wildcard `" + node.key() + "` granted to " + targetDesc;
            risk = "A wildcard grants every current and future sub-permission of this namespace, "
                    + "including moderation, admin and bypass commands added later by plugin updates.";
            if (!exceptions.isEmpty()) {
                risk += " Negated exceptions found: " + String.join(", ", exceptions)
                        + ". Negations do not protect against nodes added after they were set.";
            }
        } else {
            message = "admin keyword '" + cls.keyword() + "' matched by `" + node.key()
                    + "` granted to " + targetDesc;
            risk = "The key matches sensitive keyword '" + cls.keyword()
                    + "' and grants server-control or bypass capability that should be reserved for staff.";
        }
        if (subjectType == HolderType.USER && path == null) {
            risk += " It is assigned directly to the user instead of through a group "
                    + "(classic 'forgotten admin' pattern).";
        }
        if (path != null) {
            message += " [inherited]";
        }
        if (node.hasExpiry()) {
            message += " (temporary, expires " + node.expiryIso() + ")";
        }
        return new Finding(cls.ruleId(), cls.severity(), subject, subjectType, holder, holderType,
                node.key(), message, risk, unsetCommand(holderType, holder, node.key()),
                path, node.contexts(), node.expiry(), exceptions);
    }

    private Finding contextFinding(ContextPolicy policy, String subject, HolderType subjectType,
                                   String holder, HolderType holderType, NodeSnapshot node) {
        String targetDesc = subjectType == HolderType.GROUP
                ? "group '" + subject + "'" : "user '" + subject + "'";
        List<String> requirements = new ArrayList<>();
        if (policy.requireAnyContext()) {
            requirements.add("at least one context");
        }
        for (Map.Entry<String, String> e : policy.requiredContexts().entrySet()) {
            requirements.add(e.getKey() + "=" + e.getValue());
        }
        String message = "sensitive permission `" + node.key() + "` on " + targetDesc
                + " granted with " + node.contextsStr();
        String risk = "Policy requires this permission to be scoped (" + String.join(", ", requirements)
                + "); a global grant is far more powerful than intended. "
                + "Re-add it with the expected contexts (server/world).";
        return new Finding("context_scope", policy.severity(), subject, subjectType, holder,
                holderType, node.key(), message, risk, unsetCommand(holderType, holder, node.key()),
                null, node.contexts(), node.expiry(), List.of());
    }

    private Finding expiredFinding(String subject, HolderType subjectType, String holder,
                                   HolderType holderType, NodeSnapshot node) {
        String targetDesc = subjectType == HolderType.GROUP
                ? "group '" + subject + "'" : "user '" + subject + "'";
        String message = "expired temporary permission `" + node.key() + "` still present on "
                + targetDesc + " (expired " + node.expiryIso() + ")";
        String risk = "This temporary grant has already expired but the node is still stored - "
                + "a leftover from manual actions. Stale nodes can be silently reactivated by "
                + "backups/rollbacks and clutter audits.";
        return new Finding("expired_node", cfg.expiredSeverity, subject, subjectType, holder,
                holderType, node.key(), message, risk, unsetCommand(holderType, holder, node.key()),
                null, node.contexts(), node.expiry(), List.of());
    }

    // ------------------------------------------------------- structural checks

    private void checkCycles(GroupGraph graph, List<Finding> out) {
        for (List<String> cycle : graph.findCycles()) {
            List<String> loop = new ArrayList<>(cycle);
            loop.add(cycle.get(0));
            for (int i = 0; i < cycle.size(); i++) {
                String name = cycle.get(i);
                String next = cycle.get((i + 1) % cycle.size());
                out.add(new Finding(
                        "inheritance_cycle", cfg.cycleSeverity, name, HolderType.GROUP,
                        name, HolderType.GROUP, null,
                        "group '" + name + "' is part of an inheritance cycle: " + String.join(" -> ", loop),
                        "Groups involved in an inheritance loop have an undefined resolution order: "
                                + "negations, priorities and audits become unreliable. Break the loop "
                                + "by removing one parent link.",
                        "/lp group " + name + " permission unset group." + next,
                        loop, Map.of(), null, List.of()));
            }
        }
    }

    private void checkWeights(List<HolderSnapshot> holders, List<Finding> out) {
        int tMax = Integer.MIN_VALUE;
        int tMin = Integer.MAX_VALUE;
        boolean any = false;
        for (HolderSnapshot h : holders) {
            if (h.isGroup() && h.weight() != null && cfg.isTrustedGroup(h.name())) {
                any = true;
                tMax = Math.max(tMax, h.weight());
                tMin = Math.min(tMin, h.weight());
            }
        }
        if (!any) {
            return;
        }
        for (HolderSnapshot h : holders) {
            if (!h.isGroup() || h.weight() == null || cfg.isTrustedGroup(h.name())) {
                continue;
            }
            Severity sev;
            int ref;
            if (h.weight() >= tMax) {
                sev = Severity.MEDIUM;
                ref = tMax;
            } else if (h.weight() >= tMin) {
                sev = Severity.LOW;
                ref = tMin;
            } else {
                continue;
            }
            out.add(new Finding(
                    "group_weight", sev, h.name(), HolderType.GROUP, h.name(), HolderType.GROUP, null,
                    "group '" + h.name() + "' has weight " + h.weight()
                            + ", which outweighs staff reference weight " + ref,
                    "Weight affects prefix/meta resolution and parent-choice heuristics in LuckPerms; "
                            + "a player-facing group should never outrank staff groups.",
                    "/lp group " + h.name() + " setweight " + (tMin - 1),
                    null, Map.of(), null, List.of()));
        }
    }

    // ------------------------------------------------------- rcon audit check

    /**
     * Findings from the RCON audit log: blocked command attempts and sensitive
     * commands that were allowed through. Events without a command (connect,
     * auth, lifecycle) are ignored.
     */
    private void checkRconAudit(List<RconAuditEvent> events, List<Finding> out, Instant now) {
        if (events == null || events.isEmpty()) {
            return;
        }
        for (RconAuditEvent e : events) {
            if (!"command".equals(e.kind()) || e.command() == null || e.command().isBlank()) {
                continue;
            }
            String command = e.command();
            String client = e.client();
            String tsIso = e.ts() == null ? "?" : e.ts().toString();
            String reason = e.reason() == null ? "-" : e.reason();
            if (!e.allowed()) {
                out.add(new Finding(
                        "rcon_blocked_attempt", cfg.rconBlockedSeverity,
                        client, HolderType.CLIENT, client, HolderType.CLIENT, command,
                        "RCON command `" + command + "` from client '" + client
                                + "' was BLOCKED at " + tsIso + " (" + reason + ")",
                        "Someone attempted a restricted command through the RCON firewall. "
                                + "Repeated blocks from unknown hosts indicate probing or a "
                                + "compromised admin machine.",
                        "(manual review) inspect the RCON audit log and the firewall allowlist",
                        null, Map.of(), null, List.of()));
                continue;
            }
            String lower = command.toLowerCase(Locale.ROOT);
            for (String pattern : cfg.rconDangerousPatterns) {
                if (Matcher.wildcardMatch(lower, pattern.toLowerCase(Locale.ROOT))) {
                    out.add(new Finding(
                            "rcon_dangerous_command", cfg.rconDangerousSeverity,
                            client, HolderType.CLIENT, client, HolderType.CLIENT, command,
                            "sensitive RCON command `" + command + "` executed from '"
                                    + client + "' at " + tsIso,
                            "Sensitive commands executed via RCON should be limited to authorized "
                                    + "admin hosts; review the audit trail for unexpected sources.",
                            "(manual review) verify the source host is authorized",
                            null, Map.of(), null, List.of()));
                    break; // one finding per event, even if several patterns match
                }
            }
        }
    }

    // ---------------------------------------------------------------- finalize

    private boolean whitelisted(Finding f) {
        for (PluginConfig.WhitelistEntry entry : cfg.whitelist) {
            if (f.node == null) {
                continue;
            }
            if (!Matcher.wildcardMatch(f.node.toLowerCase(Locale.ROOT),
                    entry.nodePattern().toLowerCase(Locale.ROOT))) {
                continue;
            }
            if (entry.subject() == null) {
                return true;
            }
            String sp = entry.subject().toLowerCase(Locale.ROOT);
            if (sp.equals(f.subject.toLowerCase(Locale.ROOT))
                    || Matcher.wildcardMatch(f.subject.toLowerCase(Locale.ROOT), sp)) {
                return true;
            }
        }
        return false;
    }

    private List<Finding> finalizeFindings(List<Finding> findings) {
        Set<String> seenKeys = new LinkedHashSet<>();
        List<Finding> out = new ArrayList<>();
        for (Finding f : findings) {
            if (whitelisted(f)) {
                continue;
            }
            if (seenKeys.add(f.dedupKey())) {
                out.add(f);
            }
        }
        out.sort((a, b) -> {
            int bySeverity = Integer.compare(b.severity.rank(), a.severity.rank());
            if (bySeverity != 0) {
                return bySeverity;
            }
            int bySubject = a.subject.compareToIgnoreCase(b.subject);
            if (bySubject != 0) {
                return bySubject;
            }
            return String.valueOf(a.node).compareToIgnoreCase(String.valueOf(b.node));
        });
        return out;
    }
}
