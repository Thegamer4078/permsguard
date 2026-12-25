package net.permsguard.model;

import java.util.List;
import java.util.Set;

/**
 * Immutable copy of a permission holder (group or user) with all its nodes.
 *
 * <p>For groups, {@code parents} contains the names of groups inherited via
 * value:true {@code group.<name>} nodes; {@code weight} is the group weight
 * (null when unset). For users, {@code memberships} contains all known group
 * memberships and {@code parents} is empty.</p>
 */
public record HolderSnapshot(
        String name,
        HolderType type,
        Integer weight,
        List<String> parents,
        Set<String> memberships,
        List<NodeSnapshot> nodes
) {
    public boolean isGroup() {
        return type == HolderType.GROUP;
    }

    public boolean isUser() {
        return type == HolderType.USER;
    }
}
