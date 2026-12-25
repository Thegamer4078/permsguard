package net.permsguard.rules;

import net.permsguard.SampleData;
import net.permsguard.config.PluginConfig;
import net.permsguard.config.PluginConfig.WhitelistEntry;
import net.permsguard.model.Finding;
import net.permsguard.model.HolderType;
import net.permsguard.model.RconAuditEvent;
import net.permsguard.model.ScanResult;
import net.permsguard.model.Severity;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RulesEngineTest {

    private final List<Finding> findings =
            new RulesEngine(defaultConfig()).run(SampleData.holders(), SampleData.NOW).findings;

    private static PluginConfig defaultConfig() {
        return new PluginConfig.Builder().build();
    }

    private static List<Finding> find(List<Finding> list, String ruleId, String subject, String node) {
        Predicate<Finding> ruleOk = ruleId == null ? f -> true : f -> ruleId.equals(f.ruleId);
        Predicate<Finding> nodeOk = node == null ? f -> true : f -> node.equals(f.node);
        return list.stream()
                .filter(ruleOk)
                .filter(f -> subject == null || f.subject.equals(subject))
                .filter(nodeOk)
                .toList();
    }

    // ------------------------------------------------------- rule 1: wildcards

    @Test
    void vipWorldeditWildcardCritical() {
        List<Finding> hits = find(findings, "wildcard", "vip", "worldedit.*");
        assertEquals(1, hits.size());
        assertEquals(Severity.CRITICAL, hits.get(0).severity);
    }

    @Test
    void helperEssentialsWildcardKeepsExceptions() {
        List<Finding> hits = find(findings, "wildcard", "helper", "essentials.*");
        assertEquals(1, hits.size());
        assertTrue(hits.get(0).exceptions.stream().anyMatch(e -> e.contains("essentials.ban")));
    }

    @Test
    void builderLuckpermsWildcardCritical() {
        assertEquals(1, find(findings, "wildcard", "builder", "luckperms.*").size());
    }

    @Test
    void adminBareStarIsTrustedAndSkipped() {
        assertTrue(find(findings, "wildcard", "admin", "*").isEmpty());
    }

    // --------------------------------------------------- rule 2: inheritance

    @Test
    void defaultInheritsWorldeditWildcard() {
        List<Finding> hits = find(findings, "wildcard", "default", "worldedit.*");
        assertEquals(1, hits.size());
        assertEquals(List.of("default", "vip"), hits.get(0).path);
        assertEquals("vip", hits.get(0).holder);
    }

    @Test
    void userInheritsWildcardWithExactPath() {
        List<Finding> hits = find(findings, "wildcard", "OldBuilder99", "worldedit.*");
        assertEquals(1, hits.size());
        assertEquals(List.of("OldBuilder99", "default", "vip"), hits.get(0).path);
    }

    @Test
    void helperInheritsLuckpermsWildcardTransitively() {
        List<Finding> hits = find(findings, "wildcard", "helper", "luckperms.*");
        assertEquals(1, hits.size());
        assertEquals(List.of("helper", "mod", "builder"), hits.get(0).path);
    }

    // ----------------------------------------------- rule 3: admin keywords

    @Test
    void giveInBuilderAndInherited() {
        assertEquals(1, find(findings, "admin_keyword", "builder", "minecraft.command.give").size());
        assertEquals(1, find(findings, "admin_keyword", "mod", "minecraft.command.give").size());
    }

    @Test
    void userDirectBypass() {
        List<Finding> hits = find(findings, "admin_keyword", "Steve_VIP", "worldguard.region.bypass");
        assertEquals(1, hits.size());
        assertEquals(Severity.HIGH, hits.get(0).severity);
    }

    @Test
    void userDirectLuckpermsSet() {
        assertEquals(1, find(findings, "admin_keyword", "DevMike", "luckperms.user.permission.set").size());
    }

    @Test
    void temporaryNodeMentionsExpiry() {
        List<Finding> hits = find(findings, "admin_keyword", "DevMike", "bukkit.command.reload");
        assertEquals(1, hits.size());
        assertTrue(hits.get(0).message.contains("temporary"));
    }

    // ----------------------------------------- rule 4: forgotten admin/expired

    @Test
    void expiredGodNodeOnUser() {
        List<Finding> hits = find(findings, "expired_node", "Steve_VIP", "essentials.god");
        assertEquals(1, hits.size());
        assertEquals(Severity.MEDIUM, hits.get(0).severity);
    }

    @Test
    void futureExpiryIsNotExpired() {
        assertTrue(find(findings, "expired_node", "DevMike", "bukkit.command.reload").isEmpty());
    }

    // -------------------------------------------------- rule 5: context scope

    @Test
    void globalWorldeditWildcardFlagged() {
        List<Finding> hits = find(findings, "context_scope", "vip", "worldedit.*");
        assertEquals(1, hits.size());
        assertEquals(Severity.MEDIUM, hits.get(0).severity);
    }

    @Test
    void globalWandFlagged() {
        assertEquals(1, find(findings, "context_scope", "OldBuilder99", "worldedit.wand").size());
    }

    @Test
    void scopedAdminNodesNotContextFlagged() {
        assertTrue(find(findings, "context_scope", "admin", null).isEmpty());
    }

    // -------------------------------------------------- rule 6: group weights

    @Test
    void vipOutweighsAdmin() {
        List<Finding> hits = find(findings, "group_weight", "vip", null);
        assertEquals(1, hits.size());
        assertEquals(Severity.MEDIUM, hits.get(0).severity);
    }

    @Test
    void helperBelowStaffWeightNotFlagged() {
        assertTrue(find(findings, "group_weight", "helper", null).isEmpty());
    }

    // ----------------------------------------------------------------- cycles

    @Test
    void builderModCycleFlaggedForBothMembers() {
        List<Finding> hits = find(findings, "inheritance_cycle", null, null);
        Set<String> subjects = hits.stream().map(f -> f.subject).collect(Collectors.toSet());
        assertEquals(Set.of("builder", "mod"), subjects);
        assertTrue(hits.stream().allMatch(f -> f.severity == Severity.MEDIUM));
    }

    // ------------------------------------------------------ false positives

    @Test
    void cleanNodesNotFlagged() {
        assertTrue(find(findings, null, null, "essentials.kick").isEmpty());
        assertTrue(find(findings, null, null, "essentials.help").isEmpty());
        assertTrue(find(findings, null, null, "minecraft.command.teleport").isEmpty());
    }

    @Test
    void trustedAdminGroupHasNoFindings() {
        assertTrue(findings.stream().noneMatch(f -> f.subject.equals("admin")));
    }

    @Test
    void trustedUserHasNoFindings() {
        assertTrue(findings.stream().noneMatch(f -> f.subject.equals("Notch")));
    }

    @Test
    void noDuplicates() {
        long distinct = findings.stream().map(Finding::dedupKey).distinct().count();
        assertEquals(findings.size(), distinct);
    }

    // -------------------------------------------------------------- whitelist

    @Test
    void nodeOnlyWhitelistSilencesNodeEverywhere() {
        PluginConfig cfg = new PluginConfig.Builder()
                .whitelist(List.of(new WhitelistEntry(null, "worldedit.*", "")))
                .build();
        List<Finding> out = new RulesEngine(cfg).run(SampleData.holders(), SampleData.NOW).findings;
        assertTrue(out.stream().noneMatch(f -> "wildcard".equals(f.ruleId)
                && "worldedit.*".equals(f.node)));
    }

    @Test
    void subjectScopedWhitelistOnlySilencesThatSubject() {
        PluginConfig cfg = new PluginConfig.Builder()
                .whitelist(List.of(new WhitelistEntry("vip", "worldedit.*", "accepted by staff vote")))
                .build();
        List<Finding> out = new RulesEngine(cfg).run(SampleData.holders(), SampleData.NOW).findings;
        assertTrue(out.stream().noneMatch(f -> f.ruleId.equals("wildcard")
                && f.subject.equals("vip") && "worldedit.*".equals(f.node)));
        // downstream subjects are still flagged
        assertEquals(1, find(out, "wildcard", "default", "worldedit.*").size());
    }

    // ------------------------------------------------- full result consistency

    @Test
    void expectedCountsScoreAndGrade() {
        ScanResult result = new RulesEngine(defaultConfig()).run(SampleData.holders(), SampleData.NOW);
        Map<Severity, Integer> counts = result.counts();
        assertEquals(10, counts.get(Severity.CRITICAL));
        assertEquals(11, counts.get(Severity.HIGH));
        assertEquals(8, counts.get(Severity.MEDIUM));
        assertEquals(0, counts.get(Severity.LOW));
        assertEquals(10, result.score);
        assertEquals("F", result.grade);
        assertEquals(6, result.groups);
        assertEquals(4, result.users);
        assertEquals(33, result.nodes);
    }

    // ---------------------------------------------------- rcon audit findings

    private static RconAuditEvent rconEvent(String client, String kind, String command,
                                            boolean allowed, String reason) {
        return new RconAuditEvent(Instant.parse("2026-12-25T10:00:00Z"),
                client, kind, command, allowed, reason);
    }

    @Test
    void rconAuditBlockedAndDangerousFindings() {
        List<RconAuditEvent> events = List.of(
                rconEvent("203.0.113.66", "command", "stop", false, "blocked:stop"),
                rconEvent("203.0.113.66", "command", "op Steve", true, "ok"),
                rconEvent("203.0.113.10", "command", "save-all", true, null),
                rconEvent("203.0.113.66", "auth", null, false, "bad password"));
        List<Finding> out = new RulesEngine(defaultConfig())
                .run(SampleData.holders(), SampleData.NOW, events).findings;

        List<Finding> blocked = find(out, "rcon_blocked_attempt", null, null);
        assertEquals(1, blocked.size());
        Finding b = blocked.get(0);
        assertEquals(Severity.MEDIUM, b.severity);          // config default
        assertEquals("203.0.113.66", b.subject);
        assertEquals(HolderType.CLIENT, b.subjectType);
        assertEquals(HolderType.CLIENT, b.holderType);
        assertEquals("stop", b.node);
        assertTrue(b.message.contains("BLOCKED"));
        assertTrue(b.message.contains("203.0.113.66"));

        List<Finding> dangerous = find(out, "rcon_dangerous_command", null, null);
        assertEquals(1, dangerous.size());
        Finding d = dangerous.get(0);
        assertEquals(Severity.LOW, d.severity);             // config default
        assertEquals("203.0.113.66", d.subject);
        assertEquals(HolderType.CLIENT, d.subjectType);
        assertEquals("op Steve", d.node);
        assertTrue(d.message.contains("op Steve"));
    }

    @Test
    void rconAuditSeveritiesFollowConfig() {
        PluginConfig cfg = new PluginConfig.Builder()
                .rconBlockedSeverity(Severity.CRITICAL)
                .rconDangerousSeverity(Severity.HIGH)
                .rconDangerousPatterns(List.of("stop", "op *"))
                .build();
        List<RconAuditEvent> events = List.of(
                rconEvent("10.1.1.1", "command", "stop", false, "x"),
                rconEvent("10.1.1.1", "command", "op Bob", true, "ok"));
        List<Finding> out = new RulesEngine(cfg)
                .run(SampleData.holders(), SampleData.NOW, events).findings;
        assertEquals(Severity.CRITICAL, find(out, "rcon_blocked_attempt", null, null).get(0).severity);
        assertEquals(Severity.HIGH, find(out, "rcon_dangerous_command", null, null).get(0).severity);
    }

    @Test
    void rconAuditWithoutEventsAddsNoFindings() {
        ScanResult base = new RulesEngine(defaultConfig()).run(SampleData.holders(), SampleData.NOW);
        ScanResult withEmpty = new RulesEngine(defaultConfig())
                .run(SampleData.holders(), SampleData.NOW, List.of());
        assertEquals(base.findings.size(), withEmpty.findings.size());
        assertTrue(base.findings.stream().noneMatch(f -> f.ruleId.startsWith("rcon_")));
    }
}
