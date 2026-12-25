"""Rules-engine tests: every detection rule, plus false-positive guards."""
import textwrap

from permsguard.config import PermsGuardConfig
from permsguard.analyzer.rules import RulesEngine

NOW = 1_800_000_000


class TestRule1Wildcards:
    def test_vip_worldedit_wildcard(self, sample_findings, find):
        hits = find(sample_findings, rule_id="wildcard", subject="vip", node="worldedit.*")
        assert len(hits) == 1 and hits[0].severity == "CRITICAL"

    def test_helper_essentials_wildcard_with_exceptions(self, sample_findings, find):
        hits = find(sample_findings, rule_id="wildcard", subject="helper", node="essentials.*")
        assert len(hits) == 1
        assert any("essentials.ban" in e for e in hits[0].exceptions)

    def test_builder_luckperms_wildcard(self, sample_findings, find):
        hits = find(sample_findings, rule_id="wildcard", subject="builder", node="luckperms.*")
        assert len(hits) == 1 and hits[0].severity == "CRITICAL"

    def test_admin_bare_star_is_trusted_and_skipped(self, sample_findings, find):
        assert not find(sample_findings, subject="admin", node="*")


class TestRule2Inheritance:
    def test_default_inherits_worldedit_wildcard(self, sample_findings, find):
        hits = find(sample_findings, rule_id="wildcard", subject="default", node="worldedit.*")
        assert len(hits) == 1
        assert hits[0].path == ["default", "vip"]
        assert hits[0].holder == "vip"

    def test_user_inherits_wildcard_with_exact_path(self, sample_findings, find):
        hits = find(sample_findings, rule_id="wildcard", subject="OldBuilder99", node="worldedit.*")
        assert len(hits) == 1
        assert hits[0].path == ["OldBuilder99", "default", "vip"]
        assert hits[0].subject_type == "user"

    def test_helper_inherits_luckperms_wildcard_transitively(self, sample_findings, find):
        hits = find(sample_findings, rule_id="wildcard", subject="helper", node="luckperms.*")
        assert len(hits) == 1
        assert hits[0].path == ["helper", "mod", "builder"]


class TestRule3AdminKeywords:
    def test_give_in_builder_and_inherited(self, sample_findings, find):
        assert find(sample_findings, rule_id="admin_keyword", subject="builder", node="minecraft.command.give")
        assert find(sample_findings, rule_id="admin_keyword", subject="mod", node="minecraft.command.give")

    def test_user_direct_bypass(self, sample_findings, find):
        hits = find(sample_findings, rule_id="admin_keyword", subject="Steve_VIP",
                    node="worldguard.region.bypass")
        assert len(hits) == 1 and hits[0].severity == "HIGH"

    def test_user_direct_luckperms_set(self, sample_findings, find):
        assert find(sample_findings, rule_id="admin_keyword", subject="DevMike",
                    node="luckperms.user.permission.set")

    def test_temporary_node_mentions_expiry(self, sample_findings, find):
        hits = find(sample_findings, rule_id="admin_keyword", subject="DevMike",
                    node="bukkit.command.reload")
        assert len(hits) == 1
        assert "temporary" in hits[0].message


class TestRule4ForgottenAdminAndExpired:
    def test_expired_god_node_on_user(self, sample_findings, find):
        hits = find(sample_findings, rule_id="expired_node", subject="Steve_VIP", node="essentials.god")
        assert len(hits) == 1 and hits[0].severity == "MEDIUM"

    def test_future_expiry_is_not_expired(self, sample_findings, find):
        assert not find(sample_findings, rule_id="expired_node", subject="DevMike",
                        node="bukkit.command.reload")


class TestRule5Contexts:
    def test_global_worldedit_wildcard_flagged(self, sample_findings, find):
        hits = find(sample_findings, rule_id="context_scope", subject="vip", node="worldedit.*")
        assert len(hits) == 1 and hits[0].severity == "MEDIUM"

    def test_global_wand_flagged(self, sample_findings, find):
        assert find(sample_findings, rule_id="context_scope", subject="OldBuilder99",
                    node="worldedit.wand")

    def test_scoped_node_not_flagged(self, sample_findings, find):
        # admin's minecraft.command.stop has server=survival but is not a policy pattern anyway;
        # admin's global nodes must not yield context findings (trusted holder skipped).
        assert not find(sample_findings, rule_id="context_scope", subject="admin")


class TestRule6Weights:
    def test_vip_outweighs_admin(self, sample_findings, find):
        hits = find(sample_findings, rule_id="group_weight", subject="vip")
        assert len(hits) == 1 and hits[0].severity == "MEDIUM"

    def test_helper_below_staff_weight_not_flagged(self, sample_findings, find):
        assert not find(sample_findings, rule_id="group_weight", subject="helper")


class TestCycles:
    def test_builder_mod_cycle_flagged(self, sample_findings, find):
        hits = find(sample_findings, rule_id="inheritance_cycle")
        subjects = {f.subject for f in hits}
        assert subjects == {"builder", "mod"}
        assert all(f.severity == "MEDIUM" for f in hits)


class TestFalsePositives:
    def test_clean_nodes_not_flagged(self, sample_findings, find):
        assert not find(sample_findings, node="essentials.kick")
        assert not find(sample_findings, node="essentials.help")
        assert not find(sample_findings, node="minecraft.command.teleport")

    def test_trusted_admin_group_has_no_findings(self, sample_findings, find):
        assert not find(sample_findings, subject="admin")

    def test_trusted_user_has_no_findings(self, sample_findings, find):
        assert not find(sample_findings, subject="Notch")

    def test_no_duplicates(self, sample_findings):
        keys = [f.dedup_key() for f in sample_findings]
        assert len(keys) == len(set(keys))


class TestWhitelist:
    def _config_with(self, whitelist):
        return PermsGuardConfig.from_raw({"whitelist": whitelist})

    def test_node_only_whitelist(self, sample_data, find):
        cfg = self._config_with(["worldedit.*"])
        findings = RulesEngine(cfg, sample_data, now=NOW).run()
        assert not [f for f in findings if f.rule_id == "wildcard" and f.node == "worldedit.*"]

    def test_subject_scoped_whitelist(self, sample_data, find):
        cfg = self._config_with([
            {"subject": "vip", "node": "worldedit.*", "reason": "accepted by staff vote"}
        ])
        findings = RulesEngine(cfg, sample_data, now=NOW).run()
        assert not find(findings, rule_id="wildcard", subject="vip", node="worldedit.*")
        # other subjects still flagged
        assert find(findings, rule_id="wildcard", subject="default", node="worldedit.*")


class TestScoringIntegration:
    def test_score_is_low_for_broken_sample(self, sample_findings):
        from permsguard.scoring import compute_score, grade

        score = compute_score(sample_findings)
        assert 0 <= score <= 40
        assert grade(score) == "F"
