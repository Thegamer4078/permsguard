package net.permsguard.alert;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;
import net.luckperms.api.LuckPerms;
import net.luckperms.api.event.EventSubscription;
import net.luckperms.api.event.node.NodeAddEvent;
import net.luckperms.api.model.group.Group;
import net.luckperms.api.model.user.User;
import net.luckperms.api.node.Node;
import net.permsguard.PermsGuardPlugin;
import net.permsguard.config.PluginConfig;
import net.permsguard.model.HolderType;
import net.permsguard.model.NodeSnapshot;
import net.permsguard.model.Severity;
import net.permsguard.rules.RulesEngine;
import net.permsguard.scan.Snapshots;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Level;

/**
 * Realtime alerts: subscribes to LuckPerms {@link NodeAddEvent} and warns
 * online admins the instant a dangerous permission is assigned.
 */
public final class AlertListener {

    private final PermsGuardPlugin plugin;
    private final LuckPerms luckPerms;
    private EventSubscription<NodeAddEvent> subscription;

    public AlertListener(PermsGuardPlugin plugin, LuckPerms luckPerms) {
        this.plugin = plugin;
        this.luckPerms = luckPerms;
    }

    public void register() {
        unregister();
        subscription = luckPerms.getEventBus().subscribe(NodeAddEvent.class, this::onNodeAdd);
    }

    public void unregister() {
        if (subscription != null) {
            subscription.close();
            subscription = null;
        }
    }

    public boolean isRegistered() {
        return subscription != null;
    }

    private void onNodeAdd(NodeAddEvent event) {
        try {
            handle(event);
        } catch (Exception e) {
            plugin.getLogger().log(Level.WARNING, "Alert handling failed", e);
        }
    }

    private void handle(NodeAddEvent event) {
        PluginConfig cfg = plugin.config();
        if (!cfg.alertsEnabled) {
            return;
        }
        Node node = event.getNode();
        if (node == null || !node.getValue()) {
            return;
        }
        NodeSnapshot snapshot = Snapshots.ofNode(node);
        Optional<RulesEngine.Classification> cls = RulesEngine.classify(cfg, snapshot);
        if (cls.isEmpty() || cls.get().severity().rank() < cfg.alertMinSeverity.rank()) {
            return;
        }

        net.luckperms.api.model.PermissionHolder target = event.getTarget();
        if (target == null) {
            return;
        }
        HolderType targetType;
        String targetName;
        boolean trusted;
        if (target instanceof Group group) {
            targetType = HolderType.GROUP;
            targetName = group.getName();
            trusted = cfg.isTrustedGroup(targetName);
        } else if (target instanceof User user) {
            targetType = HolderType.USER;
            String username = user.getUsername();
            targetName = username != null && !username.isBlank()
                    ? username : user.getUniqueId().toString();
            Set<String> memberships = new LinkedHashSet<>();
            if (user.getPrimaryGroup() != null) {
                memberships.add(user.getPrimaryGroup().toLowerCase(Locale.ROOT));
            }
            user.getNodes().stream()
                    .filter(n -> n instanceof net.luckperms.api.node.types.InheritanceNode in && n.getValue())
                    .forEach(n -> memberships.add(
                            ((net.luckperms.api.node.types.InheritanceNode) n).getGroupName()
                                    .toLowerCase(Locale.ROOT)));
            trusted = cfg.isTrustedUser(memberships);
        } else {
            return;
        }
        if (trusted && cfg.skipOnTrusted) {
            return;
        }

        RulesEngine.Classification c = cls.get();
        String targetDesc = targetType == HolderType.GROUP
                ? "group '" + targetName + "'" : "user '" + targetName + "'";
        String fix = targetType == HolderType.GROUP
                ? "/lp group " + targetName + " permission unset " + node.getKey()
                : "/lp user " + targetName + " permission unset " + node.getKey();

        Component alert = Component.text()
                .append(Component.text("[PermsGuard] ", NamedTextColor.DARK_RED, TextDecoration.BOLD))
                .append(Component.text("DANGEROUS NODE ADDED ", NamedTextColor.RED, TextDecoration.BOLD))
                .append(Component.text(snapshot.key() + " ", NamedTextColor.WHITE))
                .append(Component.text("on " + targetDesc + " ", NamedTextColor.GRAY))
                .append(Component.text("[" + c.severity() + "]", severityColor(c.severity())))
                .append(Component.text("  FIX: ", NamedTextColor.DARK_GRAY))
                .append(Component.text(fix, NamedTextColor.GREEN)
                        .clickEvent(ClickEvent.suggestCommand(fix)))
                .build();

        // Hop to the main thread before touching Bukkit API.
        Bukkit.getScheduler().runTask(plugin, () -> {
            Bukkit.getConsoleSender().sendMessage(alert);
            for (Player p : Bukkit.getOnlinePlayers()) {
                if (p.hasPermission("permsguard.alerts")) {
                    p.sendMessage(alert);
                }
            }
        });
    }

    private static NamedTextColor severityColor(Severity severity) {
        return switch (severity) {
            case CRITICAL -> NamedTextColor.DARK_RED;
            case HIGH -> NamedTextColor.RED;
            case MEDIUM -> NamedTextColor.YELLOW;
            case LOW -> NamedTextColor.GRAY;
        };
    }
}
