"""Loading and validation of the YAML rule configuration."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

from .models import SEVERITIES
from .scoring import DEFAULT_SCORE_CAPS, DEFAULT_SCORE_WEIGHTS

# Where the CLI looks for a config when --config is not given.
SEARCH_PATHS = (
    Path("rules/default_rules.yaml"),
    Path("permsguard_rules.yaml"),
    Path(".permsguard.yaml"),
)
# Copy shipped inside the package (works after `pip install` from anywhere).
BUNDLED_DEFAULT = Path(__file__).parent / "data" / "default_rules.yaml"

# Mirror of rules/default_rules.yaml — kept in sync so the tool also works
# with zero config files on disk.
DEFAULTS = {
    "trusted_groups": ["admin", "owner", "console"],
    "low_trust_groups": ["default", "guest", "member", "vip"],
    "dangerous_wildcards": [
        "*",
        "minecraft.*",
        "bukkit.*",
        "spigot.*",
        "paper.*",
        "luckperms.*",
        "worldedit.*",
        "essentials.*",
        "plugin.*",
    ],
    "generic_wildcard_severity": "HIGH",
    "admin_keywords": [
        "op", "deop", "stop", "restart", "reload", "ban", "unban", "whitelist",
        "gamemode", "give", "execute", "commandblock", "command_block", "lp",
        "luckperms", "bypass", "exempt", "override", "admin", "staff", "console",
        "plugman", "spark", "timings",
    ],
    "whitelist": [],
    "context_policy": [
        {"pattern": "worldedit.*", "severity": "MEDIUM", "require_any_context": True},
        {"pattern": "luckperms.*", "severity": "MEDIUM", "require_any_context": True},
    ],
    "expired": {"enabled": True, "severity": "MEDIUM"},
    "weights_check": True,
    "cycles": {"enabled": True, "severity": "MEDIUM"},
    "scoring": {"weights": DEFAULT_SCORE_WEIGHTS, "caps": DEFAULT_SCORE_CAPS},
    "options": {
        "skip_findings_on_trusted_holders": True,
        "flag_inherited_on_trusted_subjects": False,
        "propagate_severities": ["CRITICAL", "HIGH"],
        "max_inheritance_paths_per_node": 25,
        "max_inheritance_depth": 10,
        "max_user_findings_per_node": 50,
    },
}


class ConfigError(Exception):
    """Raised when the rule configuration is missing or invalid."""


def _check_severity(value, where: str) -> str:
    sev = str(value).upper()
    if sev not in SEVERITIES:
        raise ConfigError(f"Invalid severity '{value}' in {where} (allowed: {', '.join(SEVERITIES)})")
    return sev


@dataclass(frozen=True)
class ContextPolicy:
    """Sensitive permissions that must be scoped via contexts."""

    pattern: str
    required_contexts: dict
    require_any_context: bool
    severity: str


@dataclass
class PermsGuardConfig:
    source: str = "<defaults>"
    trusted_groups: frozenset = frozenset()
    low_trust_groups: frozenset = frozenset()
    dangerous_wildcards: tuple = ()
    admin_keywords: tuple = ()
    whitelist: tuple = ()            # (subject|None, node_pattern, reason)
    context_policies: tuple = ()     # tuple[ContextPolicy]
    generic_wildcard_severity: str = "HIGH"
    skip_on_trusted: bool = True
    flag_inherited_on_trusted: bool = False
    propagate_severities: tuple = ("CRITICAL", "HIGH")
    max_paths: int = 25
    max_depth: int = 10
    max_user_findings: int = 50
    weights_check: bool = True
    cycles_enabled: bool = True
    cycle_severity: str = "MEDIUM"
    expired_enabled: bool = True
    expired_severity: str = "MEDIUM"
    score_weights: dict = field(default_factory=dict)
    score_caps: dict = field(default_factory=dict)

    @classmethod
    def from_raw(cls, raw: dict, source: str = "<defaults>") -> "PermsGuardConfig":
        opts = raw.get("options") or {}
        scoring = raw.get("scoring") or {}
        cycles = raw.get("cycles") or {}
        expired = raw.get("expired") or {}

        policies = []
        for entry in raw.get("context_policy") or []:
            if not isinstance(entry, dict) or "pattern" not in entry:
                raise ConfigError(f"Invalid context_policy entry: {entry!r} (needs a 'pattern')")
            policies.append(ContextPolicy(
                pattern=str(entry["pattern"]),
                required_contexts={
                    str(k): str(v) for k, v in (entry.get("required_contexts") or {}).items()
                },
                require_any_context=bool(entry.get("require_any_context", False)),
                severity=_check_severity(entry.get("severity", "MEDIUM"), "context_policy"),
            ))

        whitelist = []
        for entry in raw.get("whitelist") or []:
            if isinstance(entry, str):
                whitelist.append((None, entry, "whitelisted"))
            elif isinstance(entry, dict) and "node" in entry:
                whitelist.append((entry.get("subject"), str(entry["node"]), str(entry.get("reason", ""))))
            else:
                raise ConfigError(
                    f"Invalid whitelist entry: {entry!r} (use a node string or {{subject, node}})"
                )

        return cls(
            source=source,
            trusted_groups=frozenset(str(g).lower() for g in raw.get("trusted_groups") or []),
            low_trust_groups=frozenset(str(g).lower() for g in raw.get("low_trust_groups") or []),
            dangerous_wildcards=tuple(str(p) for p in raw.get("dangerous_wildcards") or []),
            admin_keywords=tuple(str(k).lower() for k in raw.get("admin_keywords") or []),
            whitelist=tuple(whitelist),
            context_policies=tuple(policies),
            generic_wildcard_severity=_check_severity(
                raw.get("generic_wildcard_severity", "HIGH"), "generic_wildcard_severity"
            ),
            skip_on_trusted=bool(opts.get("skip_findings_on_trusted_holders", True)),
            flag_inherited_on_trusted=bool(opts.get("flag_inherited_on_trusted_subjects", False)),
            propagate_severities=tuple(
                opts.get("propagate_severities") or ["CRITICAL", "HIGH"]
            ),
            max_paths=int(opts.get("max_inheritance_paths_per_node", 25)),
            max_depth=int(opts.get("max_inheritance_depth", 10)),
            max_user_findings=int(opts.get("max_user_findings_per_node", 50)),
            weights_check=bool(raw.get("weights_check", True)),
            cycles_enabled=bool(cycles.get("enabled", True)),
            cycle_severity=_check_severity(cycles.get("severity", "MEDIUM"), "cycles.severity"),
            expired_enabled=bool(expired.get("enabled", True)),
            expired_severity=_check_severity(expired.get("severity", "MEDIUM"), "expired.severity"),
            score_weights={k: int(v) for k, v in (scoring.get("weights") or DEFAULT_SCORE_WEIGHTS).items()},
            score_caps={k: int(v) for k, v in (scoring.get("caps") or DEFAULT_SCORE_CAPS).items()},
        )


def _deep_merge(base: dict, override: dict) -> dict:
    """Merge `override` over `base`; nested dicts are merged key by key."""
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _read_yaml(path: Path) -> dict:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"Config root must be a mapping, got {type(raw).__name__} in {path}")
    return raw


def load_config(path: Optional[str] = None) -> PermsGuardConfig:
    """Load the rule configuration.

    Order: explicit --config path, then cwd candidates, then the copy bundled
    with the package, then built-in defaults.
    """
    candidates = [Path(path)] if path is not None else list(SEARCH_PATHS)
    for cand in candidates:
        if cand.exists():
            return PermsGuardConfig.from_raw(_deep_merge(DEFAULTS, _read_yaml(cand)), str(cand))
    if path is not None:
        raise ConfigError(f"Config file not found: {path}")
    if BUNDLED_DEFAULT.exists():
        raw = _read_yaml(BUNDLED_DEFAULT)
        return PermsGuardConfig.from_raw(_deep_merge(DEFAULTS, raw), str(BUNDLED_DEFAULT))
    return PermsGuardConfig.from_raw(DEFAULTS, "<built-in defaults>")
