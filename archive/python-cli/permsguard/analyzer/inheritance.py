"""Builds and queries the group/user inheritance graph.

Direction conventions:
  - group G has a value:true `group.P` node  =>  G *inherits* P
  - self.parents[G]  = set of parents G inherits from
  - self.children[P] = set of groups that inherit P directly
"""
from __future__ import annotations

from collections import defaultdict

from ..models import ServerData


def _canonical_cycle(cycle: list) -> list:
    """Rotate a cycle so its smallest element comes first (dedup helper)."""
    n = len(cycle)
    rotations = [tuple(cycle[i:] + cycle[:i]) for i in range(n)]
    return list(min(rotations))


class InheritanceGraph:
    def __init__(self, data: ServerData):
        self.data = data
        self.parents: dict[str, set] = {}
        self.children: dict[str, set] = defaultdict(set)
        for g in data.groups.values():
            key = g.name.lower()
            valid = {p.lower() for p in g.parents if p.lower() in data.groups}
            self.parents[key] = valid
            for p in valid:
                self.children[p].add(key)

        self.user_memberships: dict[str, set] = {}
        for u in data.users.values():
            self.user_memberships[u.uuid.lower()] = {m for m in u.groups if m in data.groups}

    # ---------------------------------------------------------------- queries

    def inheriting_group_paths(self, target_key: str, max_paths: int = 25,
                               max_depth: int = 10) -> list:
        """All inheritance paths ending at `target_key`.

        Each path is [subject, ..., target]: the first element is a group that
        (transitively) inherits the target, the last element is the target
        itself. Cycles are guarded via an on-path visited set.
        """
        target = target_key.lower()
        results: list = []

        def dfs(current: str, path: list, on_path: set) -> None:
            if len(results) >= max_paths or len(path) > max_depth:
                return
            for child in sorted(self.children.get(current, ())):
                if child in on_path:  # cycle: stop this branch
                    continue
                new_path = [child] + path
                results.append(list(new_path))
                dfs(child, new_path, on_path | {child})

        dfs(target, [target], {target})
        return results

    def users_inheriting(self, target_key: str, group_paths: list,
                         max_users: int = 50) -> list:
        """(User, path) pairs for every user that transitively inherits target.

        `group_paths` is the result of inheriting_group_paths() for the same
        target. Each returned path starts with the user's display name.
        Users get at most one path per target (the shortest found).
        """
        target = target_key.lower()
        by_subject: dict[str, list] = {}
        for p in sorted(group_paths, key=len):
            by_subject.setdefault(p[0], []).append(p)

        out: list = []
        for uuid in sorted(self.user_memberships):
            if len(out) >= max_users:
                break
            user = self.data.users[uuid]
            memberships = self.user_memberships[uuid]
            chosen: list | None = None
            if target in memberships:
                chosen = [user.name, target]
            else:
                for m in sorted(memberships):
                    ps = by_subject.get(m)
                    if ps:
                        chosen = [user.name] + ps[0]
                        break
            if chosen:
                out.append((user, chosen))
        return out

    def find_cycles(self) -> list:
        """Canonicalized inheritance cycles, e.g. ['builder', 'mod']."""
        cycles: list = []
        seen: set = set()
        visited: set = set()

        def dfs(node: str, stack: list) -> None:
            stack.append(node)
            visited.add(node)
            for parent in sorted(self.parents.get(node, ())):
                if parent in stack:
                    i = stack.index(parent)
                    canon = _canonical_cycle(stack[i:])
                    key = tuple(canon)
                    if key not in seen:
                        seen.add(key)
                        cycles.append(canon)
                elif parent not in visited:
                    dfs(parent, stack)
            stack.pop()

        for g in sorted(self.parents):
            if g not in visited:
                dfs(g, [])
        return cycles
