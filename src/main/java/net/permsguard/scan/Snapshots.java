package net.permsguard.scan;

import net.luckperms.api.context.Context;
import net.luckperms.api.model.group.Group;
import net.luckperms.api.model.user.User;
import net.luckperms.api.node.Node;
import net.luckperms.api.node.types.InheritanceNode;
import net.permsguard.model.HolderSnapshot;
import net.permsguard.model.HolderType;
import net.permsguard.model.NodeSnapshot;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Converts LuckPerms API objects into immutable engine snapshots. */
public final class Snapshots {

    private Snapshots() {
    }

    public static NodeSnapshot ofNode(Node node) {
        Map<String, String> contexts = new LinkedHashMap<>();
        for (Context context : node.getContexts()) {
            contexts.put(context.getKey(), context.getValue());
        }
        return new NodeSnapshot(
                node.getKey(),
                node.getValue(),
                Map.copyOf(contexts),
                node.hasExpiry() ? node.getExpiry() : null);
    }

    public static HolderSnapshot ofGroup(Group group) {
        List<NodeSnapshot> nodes = new ArrayList<>();
        Set<String> parents = new LinkedHashSet<>();
        for (Node node : group.getNodes()) {
            nodes.add(ofNode(node));
            if (node instanceof InheritanceNode in && node.getValue()) {
                parents.add(in.getGroupName().toLowerCase(Locale.ROOT));
            }
        }
        Integer weight = group.getWeight().isPresent() ? group.getWeight().getAsInt() : null;
        return new HolderSnapshot(group.getName(), HolderType.GROUP, weight,
                List.copyOf(parents), Set.of(), List.copyOf(nodes));
    }

    public static HolderSnapshot ofUser(User user) {
        UUID uuid = user.getUniqueId();
        String username = user.getUsername();
        String name = username != null && !username.isBlank() ? username : uuid.toString();
        List<NodeSnapshot> nodes = new ArrayList<>();
        Set<String> memberships = new LinkedHashSet<>();
        String primary = user.getPrimaryGroup();
        if (primary != null && !primary.isBlank()) {
            memberships.add(primary.toLowerCase(Locale.ROOT));
        }
        for (Node node : user.getNodes()) {
            nodes.add(ofNode(node));
            if (node instanceof InheritanceNode in && node.getValue()) {
                memberships.add(in.getGroupName().toLowerCase(Locale.ROOT));
            }
        }
        return new HolderSnapshot(name, HolderType.USER, null,
                List.of(), Set.copyOf(memberships), List.copyOf(nodes));
    }

    /** Snapshot for an offline user known only by UUID and a set of storage nodes. */
    public static HolderSnapshot ofOfflineUser(UUID uuid, String displayName, Collection<Node> nodes) {
        List<NodeSnapshot> snapshots = new ArrayList<>();
        Set<String> memberships = new LinkedHashSet<>();
        for (Node node : nodes) {
            snapshots.add(ofNode(node));
            if (node instanceof InheritanceNode in && node.getValue()) {
                memberships.add(in.getGroupName().toLowerCase(Locale.ROOT));
            }
        }
        String name = displayName != null && !displayName.isBlank() ? displayName : uuid.toString();
        return new HolderSnapshot(name, HolderType.USER, null,
                List.of(), Set.copyOf(memberships), List.copyOf(snapshots));
    }
}
