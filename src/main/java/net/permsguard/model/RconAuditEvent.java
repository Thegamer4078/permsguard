package net.permsguard.model;

import java.time.Instant;

/**
 * One entry from the rcon-firewall audit log (rcon-audit.jsonl).
 * Kinds: connect, disconnect, auth, command, connect_denied, ratelimit,
 * firewall_start, upstream_down.
 */
public record RconAuditEvent(Instant ts, String client, String kind, String command,
                             boolean allowed, String reason) {
}
