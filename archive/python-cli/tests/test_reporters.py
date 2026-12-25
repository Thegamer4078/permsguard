"""Reporter tests: table, JSON and Markdown outputs."""
import json

from permsguard.reporter import build_report_dict, render_json, render_markdown, render_table
from permsguard.scoring import compute_score, grade


def make_report(sample_findings):
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in sample_findings:
        counts[f.severity] += 1
    meta = {
        "tool": "permsguard",
        "version": "1.0.0",
        "file": "sample.json",
        "generated": "2026-01-01 00:00 UTC",
        "summary": {"groups": 6, "users": 4, "permission_nodes": 33,
                    "score": compute_score(sample_findings), "grade": grade(compute_score(sample_findings))},
    }
    return build_report_dict(meta, sample_findings)


class TestTable:
    def test_contains_header_and_score(self, sample_findings):
        out = render_table(make_report(sample_findings), color=False)
        assert "PermsGuard" in out
        assert "SCORE" in out
        assert "/100" in out

    def test_lists_findings_and_fixes(self, sample_findings):
        out = render_table(make_report(sample_findings), color=False)
        assert "worldedit.*" in out
        assert "/lp group vip permission unset worldedit.*" in out
        assert "default -> vip" in out

    def test_no_ansi_when_disabled(self, sample_findings):
        out = render_table(make_report(sample_findings), color=False)
        assert "\x1b[" not in out

    def test_empty_report(self):
        report = build_report_dict(
            {"tool": "permsguard", "version": "1.0.0", "file": "x", "generated": "g",
             "summary": {"groups": 0, "users": 0, "permission_nodes": 0, "score": 100, "grade": "A"}},
            [],
        )
        out = render_table(report, color=False)
        assert "No issues found" in out


class TestJson:
    def test_valid_json_roundtrip(self, sample_findings):
        report = make_report(sample_findings)
        parsed = json.loads(render_json(report))
        assert parsed["tool"] == "permsguard"
        assert parsed["summary"]["score"] == report["summary"]["score"]
        assert len(parsed["findings"]) == len(sample_findings)

    def test_finding_shape(self, sample_findings):
        parsed = json.loads(render_json(make_report(sample_findings)))
        first = parsed["findings"][0]
        for key in ("rule_id", "severity", "subject", "subject_type", "node", "path",
                    "contexts", "exceptions", "message", "risk", "fix", "inherited"):
            assert key in first


class TestMarkdown:
    def test_sections_and_fix_commands(self, sample_findings):
        out = render_markdown(make_report(sample_findings))
        assert "# PermsGuard Security Report" in out
        assert "## CRITICAL" in out
        assert "`/lp group vip permission unset worldedit.*`" in out
        assert "Inheritance path" in out

    def test_counts_table(self, sample_findings):
        out = render_markdown(make_report(sample_findings))
        assert "| Severity | Findings |" in out
        assert "| CRITICAL |" in out
