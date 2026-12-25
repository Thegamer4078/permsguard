"""Config loading tests: search order, merging, validation."""
import textwrap
from pathlib import Path

import pytest

from permsguard.config import BUNDLED_DEFAULT, ConfigError, load_config

ROOT = Path(__file__).resolve().parent.parent


class TestLoadConfig:
    def test_explicit_path(self):
        cfg = load_config(str(ROOT / "rules" / "default_rules.yaml"))
        assert "admin" in cfg.trusted_groups
        assert "worldedit.*" in cfg.dangerous_wildcards

    def test_bundled_default_exists(self):
        assert BUNDLED_DEFAULT.exists()

    def test_missing_explicit_path_raises(self):
        with pytest.raises(ConfigError):
            load_config("no/such/file.yaml")

    def test_invalid_severity_raises(self, tmp_path):
        f = tmp_path / "rules.yaml"
        f.write_text("generic_wildcard_severity: INSANE\n", encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(str(f))

    def test_invalid_whitelist_entry_raises(self, tmp_path):
        f = tmp_path / "rules.yaml"
        f.write_text("whitelist:\n  - 42\n", encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(str(f))

    def test_user_overrides_merge_with_defaults(self, tmp_path):
        f = tmp_path / "rules.yaml"
        f.write_text(textwrap.dedent("""\
            trusted_groups: [owner]
            scoring:
              weights:
                CRITICAL: 20
        """), encoding="utf-8")
        cfg = load_config(str(f))
        assert cfg.trusted_groups == frozenset({"owner"})
        assert cfg.score_weights["CRITICAL"] == 20
        # untouched defaults survive
        assert cfg.score_weights["HIGH"] == 7
        assert "luckperms.*" in cfg.dangerous_wildcards
