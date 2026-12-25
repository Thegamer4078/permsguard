"""Core data structures shared by parsers, analyzers and reporters."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

# Ordered from least to most severe.
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def severity_rank(sev: str) -> int:
    """LOW=0 ... CRITICAL=3; unknown severities rank as LOW."""
    try:
        return SEVERITIES.index(sev.upper())
    except ValueError:
        return 0


def _fmt_expiry(epoch: Optional[int]) -> Optional[str]:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


@dataclass
class PermissionNode:
    """A single permission entry attached to a group or a user."""

    key: str
    value: bool
    contexts: dict = field(default_factory=dict)  # e.g. {"server": "survival", "world": "world"}
    expiry: Optional[int] = None                  # epoch seconds; None = permanent
    source: str = "?"                             # "group:<name>" or "user:<name>"

    @property
    def is_negated(self) -> bool:
        return not self.value

    def is_expired(self, now: Optional[float] = None) -> bool:
        if self.expiry is None:
            return False
        if now is None:
            now = datetime.now(timezone.utc).timestamp()
        return self.expiry < now

    def expiry_iso(self) -> Optional[str]:
        return _fmt_expiry(self.expiry)

    def contexts_str(self) -> str:
        if not self.contexts:
            return "(global)"
        return ", ".join(f"{k}={v}" for k, v in sorted(self.contexts.items()))


@dataclass
class Group:
    name: str
    weight: Optional[int]
    nodes: list            # list[PermissionNode]
    parents: list          # names of groups this group inherits from


@dataclass
class User:
    uuid: str
    name: str
    primary_group: Optional[str]
    groups: list           # all known memberships (lowercase)
    nodes: list            # list[PermissionNode]


@dataclass
class ServerData:
    """A fully parsed permission snapshot of a server."""

    source_name: str
    groups: dict           # lowercase name -> Group
    users: dict            # lowercase uuid -> User

    @property
    def total_nodes(self) -> int:
        return sum(len(g.nodes) for g in self.groups.values()) + sum(
            len(u.nodes) for u in self.users.values()
        )


@dataclass
class Finding:
    """One security issue detected by the rules engine."""

    rule_id: str
    severity: str
    subject: str              # group or user the finding is reported for
    subject_type: str         # "group" | "user"
    holder: str               # group/user that actually holds the node
    holder_type: str          # "group" | "user"
    node: Optional[str]       # permission key, or None for structural findings
    message: str
    risk: str
    fix: str                  # exact LuckPerms command to fix it
    path: Optional[list] = None       # inheritance path, subject first, holder last
    contexts: dict = field(default_factory=dict)
    expiry: Optional[int] = None
    exceptions: list = field(default_factory=list)  # negated children of a wildcard

    def path_str(self) -> Optional[str]:
        return " -> ".join(self.path) if self.path else None

    def dedup_key(self):
        return (
            self.rule_id,
            self.severity,
            self.subject,
            self.node,
            self.holder,
            tuple(self.path) if self.path else (),
        )

    def expiry_iso(self) -> Optional[str]:
        return _fmt_expiry(self.expiry)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "subject": self.subject,
            "subject_type": self.subject_type,
            "holder": self.holder,
            "holder_type": self.holder_type,
            "node": self.node,
            "inherited": bool(self.path and self.path[-1] != self.subject),
            "path": self.path,
            "contexts": self.contexts,
            "expiry": self.expiry,
            "expiry_iso": self.expiry_iso(),
            "exceptions": self.exceptions,
            "message": self.message,
            "risk": self.risk,
            "fix": self.fix,
        }
