package net.permsguard;

import net.luckperms.api.LuckPerms;
import net.luckperms.api.LuckPermsProvider;
import net.permsguard.alert.AlertListener;
import net.permsguard.command.PermsGuardCommand;
import net.permsguard.config.PluginConfig;
import net.permsguard.model.ScanResult;
import net.permsguard.report.ReportWriter;
import net.permsguard.scan.Scanner;
import org.bukkit.Bukkit;
import org.bukkit.command.PluginCommand;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitTask;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.logging.Level;

/**
 * PermsGuard — security scanner for LuckPerms permissions.
 *
 * <p>Features: on-demand scans (/permsguard scan) with a 0-100 security score,
 * realtime alerts when dangerous nodes are added, scheduled periodic scans and
 * Markdown/JSON reports saved to plugins/PermsGuard/reports/.</p>
 */
public final class PermsGuardPlugin extends JavaPlugin {

    private PluginConfig config;
    private LuckPerms luckPerms;
    private AlertListener alertListener;
    private BukkitTask scheduledTask;
    private Integer lastScore;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        try {
            config = PluginConfig.load(getConfig());
        } catch (Exception e) {
            getLogger().log(Level.SEVERE, "Invalid config.yml - fix it and restart. " + e.getMessage(), e);
            getServer().getPluginManager().disablePlugin(this);
            return;
        }
        if (!setupLuckPerms()) {
            getLogger().severe("LuckPerms not found: install LuckPerms (or keep it enabled before PermsGuard).");
            getServer().getPluginManager().disablePlugin(this);
            return;
        }

        PermsGuardCommand executor = new PermsGuardCommand(this);
        PluginCommand command = getCommand("permsguard");
        if (command != null) {
            command.setExecutor(executor);
            command.setTabCompleter(executor);
        }

        if (config.alertsEnabled) {
            startAlerts();
        }
        if (config.scheduledEnabled) {
            startScheduled();
        }
        getLogger().info("PermsGuard enabled - run /permsguard scan for a security audit.");
    }

    @Override
    public void onDisable() {
        stopScheduled();
        if (alertListener != null) {
            alertListener.unregister();
        }
    }

    private boolean setupLuckPerms() {
        try {
            luckPerms = LuckPermsProvider.get();
            return true;
        } catch (IllegalStateException e) {
            return false;
        }
    }

    // ---------------------------------------------------------------- alerts

    public void startAlerts() {
        if (alertListener == null) {
            alertListener = new AlertListener(this, luckPerms);
        }
        alertListener.register();
    }

    public void stopAlerts() {
        if (alertListener != null) {
            alertListener.unregister();
        }
    }

    public void setAlerts(boolean on) {
        if (on) {
            startAlerts();
        } else {
            stopAlerts();
        }
    }

    public boolean alertsActive() {
        return alertListener != null && alertListener.isRegistered();
    }

    // -------------------------------------------------------------- schedule

    public void startScheduled() {
        stopScheduled();
        long periodTicks = config.scheduledIntervalHours * 3600L * 20L;
        scheduledTask = Bukkit.getScheduler().runTaskTimerAsynchronously(
                this, this::runScheduledScan, 20L * 60L, periodTicks);
    }

    public void stopScheduled() {
        if (scheduledTask != null) {
            scheduledTask.cancel();
            scheduledTask = null;
        }
    }

    private void runScheduledScan() {
        try {
            ScanResult result = scanner().scan(config.includeOfflineUsers).join();
            List<Path> saved = saveReports(result);
            boolean worse = lastScore != null && result.score < lastScore;
            recordScore(result.score);
            Bukkit.getScheduler().runTask(this, () -> {
                PermsGuardCommand executor = new PermsGuardCommand(this);
                if (worse && config.announceWorseScore) {
                    executor.sendSummary(Bukkit.getConsoleSender(), result, saved);
                    for (org.bukkit.entity.Player p : Bukkit.getOnlinePlayers()) {
                        if (p.hasPermission("permsguard.admin")) {
                            executor.sendSummary(p, result, List.of());
                        }
                    }
                } else {
                    executor.sendSummary(Bukkit.getConsoleSender(), result, saved);
                }
            });
        } catch (Exception e) {
            getLogger().log(Level.WARNING, "Scheduled scan failed", e);
        }
    }

    // ----------------------------------------------------------------- misc

    /** Save reports to plugins/PermsGuard/reports/ if enabled in config. */
    public List<Path> saveReports(ScanResult result) {
        if (!config.reportsSave) {
            return List.of();
        }
        try {
            return ReportWriter.save(getDataFolder().toPath(), result, config.reportFormats);
        } catch (IOException e) {
            getLogger().log(Level.WARNING, "Could not save reports", e);
            return List.of();
        }
    }

    public void recordScore(int score) {
        this.lastScore = score;
    }

    public void reloadPluginConfig() {
        reloadConfig();
        config = PluginConfig.load(getConfig());
        if (config.alertsEnabled) {
            startAlerts();
        } else {
            stopAlerts();
        }
        if (config.scheduledEnabled) {
            startScheduled();
        } else {
            stopScheduled();
        }
    }

    public PluginConfig config() {
        return config;
    }

    public LuckPerms luckPerms() {
        return luckPerms;
    }

    public Scanner scanner() {
        Map<UUID, String> names = new HashMap<>();
        for (net.luckperms.api.model.user.User user : luckPerms.getUserManager().getLoadedUsers()) {
            String username = user.getUsername();
            if (username != null && !username.isBlank()) {
                names.put(user.getUniqueId(), username);
            }
        }
        return new Scanner(luckPerms, config, getLogger(), names::get, resolveRconAuditLog());
    }

    /**
     * Resolves the configured RCON audit log path; relative paths are resolved
     * against plugins/PermsGuard/. Returns null when disabled or unset.
     */
    private Path resolveRconAuditLog() {
        if (!config.rconAuditEnabled || config.rconAuditPath == null
                || config.rconAuditPath.isBlank()) {
            return null;
        }
        Path p = Path.of(config.rconAuditPath);
        // getDataFolder() can itself be relative on Paper 1.20.4: absolutize both sides.
        return p.isAbsolute() ? p : getDataFolder().toPath().toAbsolutePath().resolve(p);
    }
}
