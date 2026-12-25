package net.permsguard.scan;

import net.luckperms.api.LuckPerms;
import net.luckperms.api.model.group.Group;
import net.luckperms.api.model.user.User;
import net.luckperms.api.node.Node;
import net.luckperms.api.node.matcher.NodeMatcher;
import net.permsguard.config.PluginConfig;
import net.permsguard.model.HolderSnapshot;
import net.permsguard.model.RconAuditEvent;
import net.permsguard.model.ScanResult;
import net.permsguard.rules.RulesEngine;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;

/** Runs a full security scan against live LuckPerms data (async). */
public final class Scanner {

    private final LuckPerms luckPerms;
    private final PluginConfig config;
    private final Logger logger;
    private final Function<UUID, String> usernameResolver;
    private final Path rconAuditLog;

    public Scanner(LuckPerms luckPerms, PluginConfig config, Logger logger,
                   Function<UUID, String> usernameResolver) {
        this(luckPerms, config, logger, usernameResolver, null);
    }

    /**
     * @param rconAuditLog path of the RCON audit JSONL log (null = skip the
     *                     RCON audit check); used when {@code rcon-audit.enabled}
     *                     is set to include companion-plugin events in the report.
     */
    public Scanner(LuckPerms luckPerms, PluginConfig config, Logger logger,
                   Function<UUID, String> usernameResolver, Path rconAuditLog) {
        this.luckPerms = luckPerms;
        this.config = config;
        this.logger = logger;
        this.usernameResolver = usernameResolver;
        this.rconAuditLog = rconAuditLog;
    }

    /**
     * Scan all groups plus all users. Loaded users are scanned from memory;
     * offline users come from a storage-wide node search
     * ({@code searchAll}), keyed by UUID when the username is unknown.
     * Heavy work happens on a background thread.
     */
    public CompletableFuture<ScanResult> scan(boolean includeOfflineUsers) {
        return CompletableFuture.supplyAsync(() -> {
            logger.info("[permsguard] scan task started (offline=" + includeOfflineUsers + ")");
            try {
                List<HolderSnapshot> holders = new ArrayList<>();
                int groups = 0;
                for (Group group : luckPerms.getGroupManager().getLoadedGroups()) {
                    holders.add(Snapshots.ofGroup(group));
                    groups++;
                }
                logger.info("[permsguard] groups snapshotted: " + groups);

                Set<UUID> seenUsers = new HashSet<>();
                int users = 0;
                for (User user : luckPerms.getUserManager().getLoadedUsers()) {
                    holders.add(Snapshots.ofUser(user));
                    seenUsers.add(user.getUniqueId());
                    users++;
                }
                logger.info("[permsguard] loaded users snapshotted: " + users);

                if (includeOfflineUsers) {
                    try {
                        logger.info("[permsguard] storage-wide user search starting...");
                        Map<UUID, Collection<Node>> storage =
                                luckPerms.getUserManager().searchAll(NodeMatcher.keyStartsWith("")).join();
                        logger.info("[permsguard] storage search returned " + storage.size() + " users");
                        for (Map.Entry<UUID, Collection<Node>> e : storage.entrySet()) {
                            if (!seenUsers.add(e.getKey())) {
                                continue; // already scanned from memory
                            }
                            holders.add(Snapshots.ofOfflineUser(e.getKey(),
                                    usernameResolver.apply(e.getKey()), e.getValue()));
                        }
                    } catch (Exception e) {
                        logger.log(Level.WARNING,
                                "Storage-wide user search failed; scanning loaded users only", e);
                    }
                }
                logger.info("[permsguard] running engine on " + holders.size() + " holders...");
                ScanResult result = new RulesEngine(config).run(holders, Instant.now(), readRconAuditEvents());
                logger.info("[permsguard] engine finished: " + result.findings.size() + " findings");
                return result;
            } catch (Throwable t) {
                logger.log(Level.SEVERE, "[permsguard] scan task crashed", t);
                throw t instanceof RuntimeException re ? re : new IllegalStateException(t);
            }
        });
    }

    /**
     * Reads the companion RCON audit log when enabled in the config; a missing
     * or unreadable log only degrades to an empty event list, never fails the scan.
     */
    private List<RconAuditEvent> readRconAuditEvents() {
        if (!config.rconAuditEnabled || rconAuditLog == null) {
            return List.of();
        }
        try {
            List<RconAuditEvent> events =
                    RconAuditLogReader.read(rconAuditLog, config.rconAuditMaxEvents);
            logger.info("[permsguard] rcon audit events read: " + events.size());
            return events;
        } catch (IOException e) {
            logger.log(Level.WARNING,
                    "Could not read RCON audit log " + rconAuditLog + "; continuing without it", e);
            return List.of();
        }
    }
}
