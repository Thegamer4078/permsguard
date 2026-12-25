"""PermsGuard rules engine.

Implements the detection rules over a parsed export:
  1. wildcard      — dangerous/global wildcards (CRITICAL/HIGH)
  2. propagation   — the same findings inherited by groups and users
                     down the inheritance tree, with exact paths
  3. admin_keyword — admin/bypass/OP/server-management keywords (HIGH)
  4. expired_node  — expired temporary nodes still present (MEDIUM)
                     + critical nodes assigned directly to users
  5. context_scope — sensitive permissions granted globally when the
                     policy requires scoping (LOW/MEDIUM)
  6. group_weight  — non-staff groups outweighing staff groups (LOW/MEDIUM)
  + inheritance_cycle — group inheritance loops (configurable)
"""
from __future__ import annotations

from ..models import Finding, Group, PermissionNode, ServerData, User
from ..utils.matching import is_wildcard_key, keyword_in_key, matches_any, wildcard_match
from .inheritance import InheritanceGraph


class RulesEngine:
    def __init__(self, config, data: ServerData, now: float | None = None):
        self.cfg = config
        self.data = data
        self.graph = InheritanceGraph(data)
        self.now = now
        self._findings: list[Finding] = []
        self._seen: set = set()

    # ---------------------------------------------------------------- public

    def run(self) -> list[Finding]:
        for group in self.data.groups.values():
            self._check_group(group)
        for user in self.data.users.values():
            self._check_user(user)
        if self.cfg.cycles_enabled:
            self._check_cycles()
        if self.cfg.weights_check:
            self._check_weights()
        return self._finalize()

    # ------------------------------------------------------------- internals

    def _add(self, finding: Finding) -> None:
        key = finding.dedup_key()
        if key not in self._seen:
            self._seen.add(key)
            self._findings.append(finding)

    def _is_trusted(self, group_name: str) -> bool:
        return group_name.lower() in self.cfg.trusted_groups

    def _user_is_trusted(self, user: User) -> bool:
        return any(g.lower() in self.cfg.trusted_groups for g in user.groups)

    def _holder_type(self, holder: str) -> str:
        return "group" if holder.lower() in self.data.groups else "user"

    def _classify(self, node: PermissionNode):
        """(rule_id, severity, matched_keyword|None) for a value:true node."""
        if not node.value:
            return None
        if is_wildcard_key(node.key):
            if node.key == "*":
                return ("wildcard", "CRITICAL", None)
            non_bare = [p for p in self.cfg.dangerous_wildcards if p != "*"]
            if matches_any(node.key, non_bare):
                return ("wildcard", "CRITICAL", None)
            return ("wildcard", self.cfg.generic_wildcard_severity, None)
        for kw in self.cfg.admin_keywords:
            if keyword_in_key(kw, node.key):
                return ("admin_keyword", "HIGH", kw)
        return None

    def _exceptions_for(self, holder: Group | User, wildcard_node: PermissionNode) -> list:
        """Negated children of a wildcard, e.g. -essentials.ban under essentials.*."""
        if not is_wildcard_key(wildcard_node.key):
            return []
        out = []
        for n in holder.nodes:
            if n.key != wildcard_node.key and not n.value and wildcard_match(n.key, wildcard_node.key):
                out.append(f"{n.key} (negated)")
        return out

    # ------------------------------------------------------- finding factories

    def _node_finding(self, rule_id, severity, subject, subject_type, holder, node: PermissionNode,
                      *, path=None, exceptions=None, keyword=None) -> Finding:
        holder_type = self._holder_type(holder)
        target_desc = f"{subject_type} '{subject}'"
        if rule_id == "wildcard":
            message = f"dangerous wildcard `{node.key}` granted to {target_desc}"
            risk = ("A wildcard grants every current and future sub-permission of this namespace, "
                    "including moderation, admin and bypass commands added later by plugin updates.")
            if exceptions:
                risk += " Negated exceptions found: " + ", ".join(exceptions) + \
                        ". Negations do not protect against nodes added after they were set."
        elif rule_id == "admin_keyword":
            message = f"admin keyword '{keyword}' matched by `{node.key}` granted to {target_desc}"
            risk = (f"The key matches sensitive keyword '{keyword}' and grants server-control or "
                    "bypass capability that should be reserved for staff groups.")
        else:  # pragma: no cover - defensive
            message, risk = f"`{node.key}` on {target_desc}", "Unknown risk."

        if subject_type == "user" and path is None:
            risk += (" It is assigned directly to the user instead of through a group "
                     "(classic 'forgotten admin' pattern).")
        if path is not None:
            message += " [inherited]"
        if node.expiry is not None:
            message += f" (temporary, expires {node.expiry_iso()})"

        cmd = "group" if holder_type == "group" else "user"
        fix = f"/lp {cmd} {holder} permission unset {node.key}"
        return Finding(rule_id=rule_id, severity=severity, subject=subject, subject_type=subject_type,
                       holder=holder, holder_type=holder_type, node=node.key, message=message,
                       risk=risk, fix=fix, path=path, contexts=node.contexts, expiry=node.expiry,
                       exceptions=exceptions or [])

    def _context_finding(self, policy, subject, subject_type, holder, node: PermissionNode) -> Finding:
        holder_type = self._holder_type(holder)
        requirements = []
        if policy.require_any_context:
            requirements.append("at least one context")
        requirements += [f"{k}={v}" for k, v in policy.required_contexts.items()]
        message = (f"sensitive permission `{node.key}` on {subject_type} '{subject}' "
                   f"granted with {node.contexts_str()}")
        risk = ("Policy requires this permission to be scoped (" + ", ".join(requirements) +
                "); a global grant is far more powerful than intended. Re-add it with the "
                "expected contexts (server/world).")
        cmd = "group" if holder_type == "group" else "user"
        fix = f"/lp {cmd} {holder} permission unset {node.key}"
        return Finding(rule_id="context_scope", severity=policy.severity, subject=subject,
                       subject_type=subject_type, holder=holder, holder_type=holder_type,
                       node=node.key, message=message, risk=risk, fix=fix,
                       contexts=node.contexts, expiry=node.expiry)

    def _expired_finding(self, subject, subject_type, holder, node: PermissionNode) -> Finding:
        holder_type = self._holder_type(holder)
        cmd = "group" if holder_type == "group" else "user"
        message = (f"expired temporary permission `{node.key}` still present on "
                   f"{subject_type} '{subject}' (expired {node.expiry_iso()})")
        risk = ("This temporary grant has already expired but the node is still stored in the "
                "export - a leftover from manual actions. Stale nodes can be silently "
                "reactivated by backups/rollbacks and clutter audits.")
        fix = f"/lp {cmd} {holder} permission unset {node.key}"
        return Finding(rule_id="expired_node", severity=self.cfg.expired_severity, subject=subject,
                       subject_type=subject_type, holder=holder, holder_type=holder_type,
                       node=node.key, message=message, risk=risk, fix=fix,
                       contexts=node.contexts, expiry=node.expiry)

    # ------------------------------------------------------------ group checks

    def _check_group(self, group: Group) -> None:
        trusted = self._is_trusted(group.name)
        for node in group.nodes:
            if not node.value:
                continue
            cls = self._classify(node)
            if cls and not (trusted and self.cfg.skip_on_trusted):
                rule_id, sev, kw = cls
                exceptions = self._exceptions_for(group, node) if rule_id == "wildcard" else []
                self._add(self._node_finding(rule_id, sev, group.name, "group", group.name, node,
                                             exceptions=exceptions, keyword=kw))
            if self.cfg.expired_enabled and node.is_expired(self.now):
                self._add(self._expired_finding(group.name, "group", group.name, node))
            for policy in self.cfg.context_policies:
                if wildcard_match(node.key, policy.pattern) and self._missing_contexts(node, policy):
                    self._add(self._context_finding(policy, group.name, "group", group.name, node))
            if cls and cls[1] in self.cfg.propagate_severities:
                self._propagate(group, node, cls)

    def _propagate(self, holder: Group, node: PermissionNode, cls) -> None:
        """Emit findings for every group/user that transitively inherits `holder`."""
        rule_id, sev, kw = cls
        holder_key = holder.name.lower()
        paths = self.graph.inheriting_group_paths(holder_key, self.cfg.max_paths, self.cfg.max_depth)
        exceptions = self._exceptions_for(holder, node) if rule_id == "wildcard" else []

        for path in paths:
            subject = path[0]
            if not self.cfg.flag_inherited_on_trusted and self._is_trusted(subject):
                continue
            self._add(self._node_finding(rule_id, sev, subject, "group", holder.name, node,
                                         path=path, exceptions=exceptions, keyword=kw))

        for user, upath in self.graph.users_inheriting(holder_key, paths, self.cfg.max_user_findings):
            if not self.cfg.flag_inherited_on_trusted and self._user_is_trusted(user):
                continue
            self._add(self._node_finding(rule_id, sev, user.name, "user", holder.name, node,
                                         path=upath, exceptions=exceptions, keyword=kw))

    # ------------------------------------------------------------- user checks

    def _check_user(self, user: User) -> None:
        trusted = self._user_is_trusted(user)
        for node in user.nodes:
            if not node.value:
                continue
            cls = self._classify(node)
            if cls and not (trusted and self.cfg.skip_on_trusted):
                rule_id, sev, kw = cls
                self._add(self._node_finding(rule_id, sev, user.name, "user", user.name, node,
                                             keyword=kw))
            if self.cfg.expired_enabled and node.is_expired(self.now):
                self._add(self._expired_finding(user.name, "user", user.name, node))
            for policy in self.cfg.context_policies:
                if wildcard_match(node.key, policy.pattern) and self._missing_contexts(node, policy):
                    self._add(self._context_finding(policy, user.name, "user", user.name, node))

    # ------------------------------------------------------- structural checks

    def _missing_contexts(self, node: PermissionNode, policy) -> bool:
        if policy.require_any_context and not node.contexts:
            return True
        for k, v in policy.required_contexts.items():
            if node.contexts.get(k) != str(v):
                return True
        return False

    def _check_cycles(self) -> None:
        for cycle in self.graph.find_cycles():
            loop = cycle + [cycle[0]]
            for i, name in enumerate(cycle):
                nxt = cycle[(i + 1) % len(cycle)]
                self._add(Finding(
                    rule_id="inheritance_cycle",
                    severity=self.cfg.cycle_severity,
                    subject=name,
                    subject_type="group",
                    holder=name,
                    holder_type="group",
                    node=None,
                    message=f"group '{name}' is part of an inheritance cycle: {' -> '.join(loop)}",
                    risk=("Groups involved in an inheritance loop have an undefined resolution "
                          "order: negations, priorities and audits become unreliable. Break the "
                          "loop by removing one parent link."),
                    fix=f"/lp group {name} permission unset group.{nxt}",
                    path=list(loop),
                ))

    def _check_weights(self) -> None:
        trusted_weights = [g.weight for g in self.data.groups.values()
                           if self._is_trusted(g.name) and g.weight is not None]
        if not trusted_weights:
            return
        tmax, tmin = max(trusted_weights), min(trusted_weights)
        for g in self.data.groups.values():
            if g.weight is None or self._is_trusted(g.name):
                continue
            if g.weight >= tmax:
                sev, ref = "MEDIUM", tmax
            elif g.weight >= tmin:
                sev, ref = "LOW", tmin
            else:
                continue
            self._add(Finding(
                rule_id="group_weight",
                severity=sev,
                subject=g.name,
                subject_type="group",
                holder=g.name,
                holder_type="group",
                node=None,
                message=f"group '{g.name}' has weight {g.weight}, which outweighs "
                        f"staff reference weight {ref}",
                risk=("Weight affects prefix/meta resolution and parent-choice heuristics in "
                      "LuckPerms; a player-facing group should never outrank staff groups."),
                fix=f"/lp group {g.name} setweight {tmin - 1}",
            ))

    # --------------------------------------------------------------- finalize

    def _whitelisted(self, f: Finding) -> bool:
        for subject_pat, node_pat, _reason in self.cfg.whitelist:
            if f.node is None:
                continue
            if not wildcard_match(f.node.lower(), node_pat.lower()):
                continue
            if subject_pat is None:
                return True
            sp = subject_pat.lower()
            if sp == f.subject.lower() or wildcard_match(f.subject.lower(), sp):
                return True
        return False

    def _finalize(self) -> list[Finding]:
        out = [f for f in self._findings if not self._whitelisted(f)]
        out.sort(key=lambda f: (-{"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}.get(f.severity, 0),
                                f.subject, f.node or ""))
        return out
