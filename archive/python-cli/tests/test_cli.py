"""End-to-end CLI tests (module entry point, formats, exit codes)."""
import json
from pathlib import Path

from permsguard.cli import main

EXAMPLE = str(Path(__file__).resolve().parent.parent / "examples" / "sample_luckperms_export.json")
NOW = ["--now", "1800000000"]


class TestScanJson:
    def test_json_output_and_exit_code(self, capsys):
        code = main(["scan", EXAMPLE, "--format", "json", *NOW])
        out = capsys.readouterr().out
        report = json.loads(out)
        assert report["tool"] == "permsguard"
        assert len(report["findings"]) > 0
        assert code == 1  # --fail-level CRITICAL default, sample has criticals

    def test_fail_level_none(self, capsys):
        code = main(["scan", EXAMPLE, "--format", "json", "--fail-level", "none", *NOW])
        assert code == 0

    def test_fail_level_low_also_fails(self, capsys):
        code = main(["scan", EXAMPLE, "--format", "json", "--fail-level", "LOW", *NOW])
        assert code == 1

    def test_min_severity_filter(self, capsys):
        main(["scan", EXAMPLE, "--format", "json", "--min-severity", "HIGH", *NOW])
        report = json.loads(capsys.readouterr().out)
        assert {f["severity"] for f in report["findings"]} <= {"HIGH", "CRITICAL"}


class TestScanTableAndMarkdown:
    def test_table_output(self, capsys):
        main(["scan", EXAMPLE, "--no-color", *NOW])
        out = capsys.readouterr().out
        assert "SCORE" in out
        assert "CRITICAL" in out
        assert "\x1b[" not in out

    def test_markdown_output(self, capsys):
        main(["scan", EXAMPLE, "--format", "markdown", *NOW])
        out = capsys.readouterr().out
        assert "# PermsGuard Security Report" in out

    def test_output_file(self, tmp_path, capsys):
        target = tmp_path / "report.md"
        main(["scan", EXAMPLE, "--format", "markdown", "-o", str(target), *NOW])
        assert "# PermsGuard Security Report" in target.read_text(encoding="utf-8")
        assert "Report written to" in capsys.readouterr().err


class TestErrors:
    def test_missing_file_exit_2(self):
        assert main(["scan", "no/such/file.json"]) == 2

    def test_missing_config_exit_2(self):
        assert main(["scan", EXAMPLE, "--config", "no/such/rules.yaml"]) == 2

    def test_missing_positional_arg_error(self):
        try:
            main(["scan"])
        except SystemExit as exc:
            assert exc.code == 2
