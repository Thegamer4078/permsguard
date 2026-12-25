package net.permsguard.scan;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import net.permsguard.model.RconAuditEvent;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads JSONL audit logs in both supported schemas, auto-detected per line:
 *
 * <ul>
 *   <li>Format A - python rcon-firewall proxy:
 *       {@code {"ts":..,"client":..,"kind":..,"command":..,"allowed":..,"reason":..}}</li>
 *   <li>Format B - RconGuard plugin audit log:
 *       {@code {"timestamp_utc":..,"source_ip":..,"endpoint":..,"auth_actor":..,
 *       "command_redacted":..,"decision":..,"reason":..}}</li>
 * </ul>
 */
public final class RconAuditLogReader {

    private RconAuditLogReader() {
    }

    /** Returns the last {@code maxEvents} valid entries; empty when the file is absent. */
    public static List<RconAuditEvent> read(Path file, int maxEvents) throws IOException {
        if (!Files.isRegularFile(file)) {
            return List.of();
        }
        List<RconAuditEvent> all = new ArrayList<>();
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            RconAuditEvent e = parse(line);
            if (e != null) {
                all.add(e);
            }
        }
        if (all.size() <= maxEvents) {
            return all;
        }
        return new ArrayList<>(all.subList(all.size() - maxEvents, all.size()));
    }

    static RconAuditEvent parse(String line) {
        if (line == null || line.isBlank()) {
            return null;
        }
        try {
            JsonObject o = JsonParser.parseString(line.trim()).getAsJsonObject();
            if (o.has("timestamp_utc")) {
                return parseFormatB(o);
            }
            return parseFormatA(o);
        } catch (Exception e) {
            return null; // malformed or partial line: skip
        }
    }

    /** Python proxy schema: ts/client/kind/command/allowed/reason. */
    private static RconAuditEvent parseFormatA(JsonObject o) {
        Instant ts = Instant.parse(o.get("ts").getAsString());
        String client = o.has("client") ? o.get("client").getAsString() : "?";
        String kind = o.has("kind") ? o.get("kind").getAsString() : "?";
        String command = o.has("command") && !o.get("command").isJsonNull()
                ? o.get("command").getAsString() : null;
        boolean allowed = !o.has("allowed") || o.get("allowed").isJsonNull()
                || o.get("allowed").getAsBoolean();
        String reason = o.has("reason") && !o.get("reason").isJsonNull()
                ? o.get("reason").getAsString() : null;
        return new RconAuditEvent(ts, client, kind, command, allowed, reason);
    }

    /** RconGuard plugin schema: timestamp_utc/source_ip/command_redacted/decision/reason. */
    private static RconAuditEvent parseFormatB(JsonObject o) {
        Instant ts = Instant.parse(o.get("timestamp_utc").getAsString());
        String client = o.has("source_ip") && !o.get("source_ip").isJsonNull()
                ? o.get("source_ip").getAsString() : "?";
        String command = o.has("command_redacted") && !o.get("command_redacted").isJsonNull()
                ? o.get("command_redacted").getAsString() : null;
        boolean allowed = o.has("decision")
                && "ALLOWED".equals(o.get("decision").getAsString());
        String reason = o.has("reason") && !o.get("reason").isJsonNull()
                ? o.get("reason").getAsString() : null;
        return new RconAuditEvent(ts, client, "command", command, allowed, reason);
    }
}
