package net.permsguard;

import net.permsguard.model.HolderSnapshot;
import net.permsguard.model.HolderType;
import net.permsguard.model.NodeSnapshot;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Test fixture replicating the planted mistakes of the original
 * sample_luckperms_export.json (archived CLI sample).
 */
public final class SampleData {

    /** Fixed "now" so expiry assertions are deterministic. */
    public static final Instant NOW = Instant.ofEpochSecond(1_800_000_000);
    public static final Instant PAST = Instant.ofEpochSecond(1_700_000_000);
    public static final Instant FUTURE = Instant.ofEpochSecond(1_893_456_000);

    private SampleData() {
    }

    public static NodeSnapshot node(String key) {
        return new NodeSnapshot(key, true, Map.of(), null);
    }

    public static NodeSnapshot negated(String key) {
        return new NodeSnapshot(key, false, Map.of(), null);
    }

    public static NodeSnapshot nodeWithExpiry(String key, Instant expiry) {
        return new NodeSnapshot(key, true, Map.of(), expiry);
    }

    public static NodeSnapshot nodeWithContext(String key, String ctxKey, String ctxValue) {
        return new NodeSnapshot(key, true, Map.of(ctxKey, ctxValue), null);
    }

    public static HolderSnapshot group(String name, Integer weight, List<String> parents,
                                       NodeSnapshot... nodes) {
        return new HolderSnapshot(name, HolderType.GROUP, weight, List.copyOf(parents),
                Set.of(), List.of(nodes));
    }

    public static HolderSnapshot user(String name, List<String> memberships, NodeSnapshot... nodes) {
        return new HolderSnapshot(name, HolderType.USER, null, List.of(),
                Set.copyOf(memberships), List.of(nodes));
    }

    public static List<HolderSnapshot> holders() {
        List<HolderSnapshot> out = new ArrayList<>();

        out.add(group("default", 10, List.of("vip"),
                node("group.vip"),
                node("essentials.help"),
                node("essentials.home"),
                node("essentials.msg"),
                node("essentials.kit"),
                node("essentials.kits.starter"),
                node("essentials.spawn")));

        out.add(group("vip", 1000, List.of(),
                node("worldedit.*"),
                node("essentials.fly"),
                node("essentials.hat"),
                node("essentials.nick")));

        out.add(group("helper", 20, List.of("mod"),
                node("group.mod"),
                node("essentials.*"),
                negated("essentials.ban"),
                node("essentials.mute")));

        out.add(group("mod", 30, List.of("builder"),
                node("group.builder"),
                node("essentials.gamemode"),
                node("essentials.kick"),
                node("minecraft.command.teleport")));

        out.add(group("builder", 40, List.of("mod"),
                node("group.mod"),
                node("luckperms.*"),
                node("minecraft.command.give")));

        out.add(group("admin", 50, List.of(),
                node("essentials.ban"),
                node("essentials.tempban"),
                node("minecraft.command.op"),
                nodeWithContext("minecraft.command.stop", "server", "survival"),
                node("*")));

        out.add(user("Notch", List.of("admin")));

        out.add(user("Steve_VIP", List.of("vip", "default"),
                nodeWithExpiry("essentials.god", PAST),
                node("worldguard.region.bypass")));

        out.add(user("DevMike", List.of("default"),
                node("luckperms.user.permission.set"),
                nodeWithExpiry("bukkit.command.reload", FUTURE)));

        out.add(user("OldBuilder99", List.of("default", "builder"),
                node("group.builder"),
                node("worldedit.wand")));

        return out;
    }
}
