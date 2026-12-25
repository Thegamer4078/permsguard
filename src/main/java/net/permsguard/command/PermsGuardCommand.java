package net.permsguard.command;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;
import net.permsguard.PermsGuardPlugin;
import net.permsguard.model.Finding;
import net.permsguard.model.ScanResult;
import net.permsguard.model.Severity;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabExecutor;
import org.jetbrains.annotations.NotNull;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.logging.Level;

/** /permsguard <scan|alerts|reload|help> */
public final class PermsGuardCommand implements TabExecutor {

    private static final int MAX_CHAT_FINDINGS = 10;

    private final PermsGuardPlugin plugin;

    public PermsGuardCommand(PermsGuardPlugin plugin) {
        this.plugin = plugin;
    }

    // ---------------------------------------------------------------- output

    private Component prefix() {
        return Component.text("[PermsGuard] ", NamedTextColor.AQUA, TextDecoration.BOLD);
    }

    private void line(CommandSender sender, Component c) {
        sender.sendMessage(prefix().append(c));
    }

    private static NamedTextColor severityColor(Severity s) {
        return switch (s) {
            case CRITICAL -> NamedTextColor.DARK_RED;
            case HIGH -> NamedTextColor.RED;
            case MEDIUM -> NamedTextColor.YELLOW;
            case LOW -> NamedTextColor.GRAY;
        };
    }

    private static NamedTextColor scoreColor(int score) {
        if (score >= 90) return NamedTextColor.GREEN;
        if (score >= 75) return NamedTextColor.YELLOW;
        if (score >= 40) return NamedTextColor.GOLD;
        return NamedTextColor.DARK_RED;
    }

    /** Summary + findings, sent to a chat/console audience. */
    public void sendSummary(CommandSender sender, ScanResult result, List<Path> saved) {
        boolean console = !(sender instanceof org.bukkit.entity.Player);
        int max = console ? Integer.MAX_VALUE : MAX_CHAT_FINDINGS;

        line(sender, Component.text("Scan completed in " + result.durationMs + " ms - "
                + result.groups + " groups | " + result.users + " users | "
                + result.nodes + " permission nodes", NamedTextColor.GRAY));

        line(sender, Component.text()
                .append(Component.text("SECURITY SCORE: ", NamedTextColor.WHITE))
                .append(Component.text(result.score + "/100 (" + result.grade + ")",
                        scoreColor(result.score), TextDecoration.BOLD))
                .build());

        net.kyori.adventure.text.TextComponent.Builder counts = Component.text();
        boolean first = true;
        for (Map.Entry<Severity, Integer> e : result.counts().entrySet()) {
            if (!first) {
                counts.append(Component.text("  ", NamedTextColor.DARK_GRAY));
            }
            first = false;
            counts.append(Component.text(e.getKey().name() + " ", NamedTextColor.WHITE))
                    .append(Component.text(String.valueOf(e.getValue()), severityColor(e.getKey())));
        }
        line(sender, counts.build());

        if (result.findings.isEmpty()) {
            line(sender, Component.text("No issues found. Your permission tree looks clean.",
                    NamedTextColor.GREEN));
            return;
        }

        List<Finding> shown = result.findings.subList(0, Math.min(max, result.findings.size()));
        for (Finding f : shown) {
            String subject = f.subjectType.name().toLowerCase(Locale.ROOT) + " '" + f.subject + "'";
            line(sender, Component.text()
                    .append(Component.text("[" + f.severity + "] ", severityColor(f.severity),
                            TextDecoration.BOLD))
                    .append(Component.text(subject + " ", NamedTextColor.WHITE))
                    .append(Component.text(f.node != null ? f.node : f.message, NamedTextColor.GRAY))
                    .build());
            if (f.path != null) {
                line(sender, Component.text()
                        .append(Component.text("    Path: ", NamedTextColor.DARK_GRAY))
                        .append(Component.text(pathWithNode(f) + "  [inherited]",
                                NamedTextColor.GRAY))
                        .build());
            }
            if (f.expiry != null) {
                line(sender, Component.text()
                        .append(Component.text("    Expires: ", NamedTextColor.DARK_GRAY))
                        .append(Component.text(f.expiryIso(), NamedTextColor.GRAY))
                        .build());
            }
            if (!f.exceptions.isEmpty()) {
                line(sender, Component.text()
                        .append(Component.text("    Except: ", NamedTextColor.DARK_GRAY))
                        .append(Component.text(String.join(", ", f.exceptions), NamedTextColor.GRAY))
                        .build());
            }
            line(sender, Component.text()
                    .append(Component.text("    FIX: ", NamedTextColor.DARK_GRAY))
                    .append(Component.text(f.fix, NamedTextColor.GREEN)
                            .clickEvent(ClickEvent.suggestCommand(f.fix)))
                    .build());
        }
        if (result.findings.size() > shown.size()) {
            line(sender, Component.text("... and " + (result.findings.size() - shown.size())
                    + " more (see the saved report)", NamedTextColor.DARK_GRAY));
        }
        for (Path p : saved) {
            line(sender, Component.text("Report saved: " + p, NamedTextColor.DARK_GRAY));
        }
    }

    private static String pathWithNode(Finding f) {
        List<String> parts = new ArrayList<>(f.path);
        if (f.node != null) {
            parts.add(f.node);
        }
        return String.join(" -> ", parts);
    }

    // ------------------------------------------------------------ command API

    @Override
    public boolean onCommand(@NotNull CommandSender sender, @NotNull Command command,
                             @NotNull String label, String @NotNull [] args) {
        if (args.length == 0 || args[0].equalsIgnoreCase("help")) {
            sendHelp(sender);
            return true;
        }
        switch (args[0].toLowerCase(Locale.ROOT)) {
            case "scan" -> runScan(sender);
            case "alerts" -> handleAlerts(sender, args);
            case "reload" -> {
                plugin.reloadPluginConfig();
                line(sender, Component.text("Configuration reloaded.", NamedTextColor.GREEN));
            }
            default -> sendHelp(sender);
        }
        return true;
    }

    private void sendHelp(CommandSender sender) {
        line(sender, Component.text("PermsGuard - LuckPerms security scanner", NamedTextColor.WHITE));
        line(sender, Component.text("/permsguard scan - run a full security audit", NamedTextColor.GRAY));
        line(sender, Component.text("/permsguard alerts <on|off|status> - realtime alerts", NamedTextColor.GRAY));
        line(sender, Component.text("/permsguard reload - reload the configuration", NamedTextColor.GRAY));
    }

    private void runScan(CommandSender sender) {
        boolean includeOffline = plugin.config().includeOfflineUsers;
        line(sender, Component.text("Scanning (offline users: " + (includeOffline ? "yes" : "no")
                + ") - this runs in the background...", NamedTextColor.GRAY));

        plugin.scanner().scan(includeOffline)
                .whenComplete((result, error) -> {
                    plugin.getLogger().info("[permsguard] scan callback fired (error=" + error + ")");
                    try {
                        if (error != null) {
                            plugin.getLogger().log(Level.SEVERE, "Scan failed", error);
                            Bukkit.getScheduler().runTask(plugin,
                                    () -> line(sender, Component.text("Scan failed: " + error.getMessage(),
                                            NamedTextColor.RED)));
                            return;
                        }
                        List<Path> saved = plugin.saveReports(result);
                        plugin.getLogger().info("[permsguard] reports saved: " + saved.size());
                        Bukkit.getScheduler().runTask(plugin, () -> {
                            try {
                                sendSummary(sender, result, saved);
                            } catch (Throwable t) {
                                plugin.getLogger().log(Level.SEVERE, "sendSummary failed", t);
                            }
                        });
                        plugin.recordScore(result.score);
                    } catch (Throwable t) {
                        plugin.getLogger().log(Level.SEVERE, "scan callback failed", t);
                    }
                });
    }

    private void handleAlerts(CommandSender sender, String[] args) {
        if (args.length < 2) {
            line(sender, Component.text("Realtime alerts are currently "
                    + (plugin.alertsActive() ? "ON" : "OFF"), NamedTextColor.GRAY));
            line(sender, Component.text("Usage: /permsguard alerts <on|off>", NamedTextColor.GRAY));
            return;
        }
        switch (args[1].toLowerCase(Locale.ROOT)) {
            case "on" -> {
                plugin.setAlerts(true);
                line(sender, Component.text("Realtime alerts enabled.", NamedTextColor.GREEN));
            }
            case "off" -> {
                plugin.setAlerts(false);
                line(sender, Component.text("Realtime alerts disabled.", NamedTextColor.YELLOW));
            }
            case "status" -> line(sender, Component.text("Realtime alerts are currently "
                    + (plugin.alertsActive() ? "ON" : "OFF"), NamedTextColor.GRAY));
            default -> line(sender, Component.text("Usage: /permsguard alerts <on|off>",
                    NamedTextColor.RED));
        }
    }

    @Override
    public List<String> onTabComplete(@NotNull CommandSender sender, @NotNull Command command,
                                      @NotNull String alias, String @NotNull [] args) {
        if (args.length == 1) {
            List<String> subs = List.of("scan", "alerts", "reload", "help");
            List<String> out = new ArrayList<>();
            for (String s : subs) {
                if (s.startsWith(args[0].toLowerCase(Locale.ROOT))) {
                    out.add(s);
                }
            }
            return out;
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("alerts")) {
            List<String> out = new ArrayList<>();
            for (String s : List.of("on", "off", "status")) {
                if (s.startsWith(args[1].toLowerCase(Locale.ROOT))) {
                    out.add(s);
                }
            }
            return out;
        }
        return List.of();
    }
}
