"""Shared fixtures: sample export, default config, findings and a finder helper."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from permsguard.analyzer.rules import RulesEngine  # noqa: E402
from permsguard.config import load_config  # noqa: E402
from permsguard.parser import load_input, parse_export  # noqa: E402

EXAMPLE = ROOT / "examples" / "sample_luckperms_export.json"
# Fixed "now" so expired/temporary assertions are deterministic:
# 1_700_000_000 (Nov 2023) is in the past, 1_893_456_000 (Jan 2030) is future.
NOW = 1_800_000_000


@pytest.fixture(scope="session")
def sample_data():
    return parse_export(load_input(EXAMPLE), source_name=str(EXAMPLE))


@pytest.fixture(scope="session")
def default_config():
    return load_config(ROOT / "rules" / "default_rules.yaml")


@pytest.fixture(scope="session")
def sample_findings(sample_data, default_config):
    return RulesEngine(default_config, sample_data, now=NOW).run()


@pytest.fixture
def find():
    def _find(findings, **kw):
        out = findings
        for key, val in kw.items():
            if key == "node_in":
                out = [f for f in out if f.node and kw_matches(f.node, val)]
            elif key == "path_has":
                out = [f for f in out if f.path and val in f.path]
            else:
                out = [f for f in out if getattr(f, key) == val]
        return out

    def kw_matches(node, pattern):
        import fnmatch

        return fnmatch.fnmatchcase(node, pattern)

    return _find
