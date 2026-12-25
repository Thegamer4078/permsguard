package net.permsguard.rules;

import net.permsguard.model.HolderSnapshot;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Inheritance graph built from holder snapshots.
 *
 * <p>Direction conventions: group G with a value:true {@code group.P} node
 * inherits P; {@code parents(G)} = groups G inherits from;
 * {@code children(P)} = groups that inherit P directly.</p>
 */
public final class GroupGraph {

    /** A user plus the exact inheritance path leading to a target group. */
    public record UserPath(HolderSnapshot user, List<String> path) {
    }

    private final List<HolderSnapshot> holders;
    private final Map<String, HolderSnapshot> groupsByName = new HashMap<>();
    private final Map<String, HolderSnapshot> usersByName = new HashMap<>();
    private final Map<String, Set<String>> parents = new HashMap<>();
    private final Map<String, Set<String>> children = new HashMap<>();
    private final Map<String, Set<String>> userMemberships = new HashMap<>();

    public GroupGraph(List<HolderSnapshot> holders) {
        this.holders = List.copyOf(holders);
        // pass 1: index groups and users by lower-case name
        for (HolderSnapshot h : holders) {
            String key = h.name().toLowerCase(Locale.ROOT);
            if (h.isGroup()) {
                groupsByName.put(key, h);
            } else {
                usersByName.put(key, h);
            }
        }
        // pass 2: edges (only towards known groups)
        for (HolderSnapshot h : holders) {
            String key = h.name().toLowerCase(Locale.ROOT);
            if (h.isGroup()) {
                Set<String> valid = new LinkedHashSet<>();
                for (String p : h.parents()) {
                    String pk = p.toLowerCase(Locale.ROOT);
                    if (groupsByName.containsKey(pk) && !pk.equals(key)) {
                        valid.add(pk);
                    }
                }
                parents.put(key, valid);
            } else {
                Set<String> ms = new LinkedHashSet<>();
                for (String m : h.memberships()) {
                    String mk = m.toLowerCase(Locale.ROOT);
                    if (groupsByName.containsKey(mk)) {
                        ms.add(mk);
                    }
                }
                userMemberships.put(key, ms);
            }
        }
        for (Map.Entry<String, Set<String>> e : parents.entrySet()) {
            for (String p : e.getValue()) {
                children.computeIfAbsent(p, k -> new LinkedHashSet<>()).add(e.getKey());
            }
        }
    }

    /**
     * All inheritance paths ending at {@code target} (lower-case group name).
     * Each path is [subject, ..., target]: first element is a group that
     * transitively inherits the target, last element is the target itself.
     * Cycles are guarded via an on-path visited set.
     */
    public List<List<String>> inheritingGroupPaths(String target, int maxPaths, int maxDepth) {
        List<List<String>> results = new ArrayList<>();
        dfs(target, new ArrayList<>(List.of(target)),
                new HashSet<>(Set.of(target)), results, maxPaths, maxDepth);
        return results;
    }

    private void dfs(String current, List<String> path, Set<String> onPath,
                     List<List<String>> results, int maxPaths, int maxDepth) {
        if (results.size() >= maxPaths || path.size() > maxDepth) {
            return;
        }
        for (String child : new TreeSet<>(children.getOrDefault(current, Set.of()))) {
            if (onPath.contains(child)) {
                continue; // cycle: stop this branch
            }
            List<String> newPath = new ArrayList<>();
            newPath.add(child);
            newPath.addAll(path);
            results.add(newPath);
            onPath.add(child);
            dfs(child, newPath, onPath, results, maxPaths, maxDepth);
            onPath.remove(child);
        }
    }

    /**
     * Users that transitively inherit {@code target}, each with the exact path
     * (user display name first). At most one path per user (the shortest found).
     */
    public List<UserPath> usersInheriting(String target, List<List<String>> groupPaths, int maxUsers) {
        String t = target.toLowerCase(Locale.ROOT);
        Map<String, List<List<String>>> bySubject = new HashMap<>();
        List<List<String>> sorted = new ArrayList<>(groupPaths);
        sorted.sort((a, b) -> Integer.compare(a.size(), b.size()));
        for (List<String> p : sorted) {
            bySubject.computeIfAbsent(p.get(0), k -> new ArrayList<>()).add(p);
        }

        List<UserPath> out = new ArrayList<>();
        for (Map.Entry<String, Set<String>> e : new TreeMap<>(userMemberships).entrySet()) {
            if (out.size() >= maxUsers) {
                break;
            }
            HolderSnapshot user = usersByName.get(e.getKey());
            if (user == null) {
                continue;
            }
            List<String> chosen = null;
            if (e.getValue().contains(t)) {
                chosen = List.of(user.name(), t);
            } else {
                for (String m : new TreeSet<>(e.getValue())) {
                    List<List<String>> ps = bySubject.get(m);
                    if (ps != null && !ps.isEmpty()) {
                        List<String> p = new ArrayList<>();
                        p.add(user.name());
                        p.addAll(ps.get(0));
                        chosen = p;
                        break;
                    }
                }
            }
            if (chosen != null) {
                out.add(new UserPath(user, chosen));
            }
        }
        return out;
    }

    /** Canonicalized inheritance cycles, e.g. ["builder", "mod"]. */
    public List<List<String>> findCycles() {
        List<List<String>> cycles = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        Set<String> visited = new HashSet<>();

        for (String g : new TreeSet<>(parents.keySet())) {
            if (!visited.contains(g)) {
                dfsCycle(g, new ArrayList<>(), visited, seen, cycles);
            }
        }
        return cycles;
    }

    private void dfsCycle(String node, List<String> stack, Set<String> visited,
                          Set<String> seen, List<List<String>> cycles) {
        stack.add(node);
        visited.add(node);
        for (String parent : new TreeSet<>(parents.getOrDefault(node, Set.of()))) {
            if (stack.contains(parent)) {
                int i = stack.indexOf(parent);
                List<String> canon = canonicalCycle(stack.subList(i, stack.size()));
                String key = String.join("|", canon);
                if (!seen.contains(key)) {
                    seen.add(key);
                    cycles.add(canon);
                }
            } else if (!visited.contains(parent)) {
                dfsCycle(parent, stack, visited, seen, cycles);
            }
        }
        stack.remove(stack.size() - 1);
    }

    private static List<String> canonicalCycle(List<String> cycle) {
        int n = cycle.size();
        List<String> best = null;
        for (int i = 0; i < n; i++) {
            List<String> rot = new ArrayList<>(cycle.subList(i, n));
            rot.addAll(cycle.subList(0, i));
            if (best == null || String.join("|", rot).compareTo(String.join("|", best)) < 0) {
                best = rot;
            }
        }
        return best;
    }
}
