package net.permsguard.scan;

import net.permsguard.model.RconAuditEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RconAuditLogReaderTest {

    private static final String FORMAT_A =
            "{\"ts\":\"2026-12-25T10:15:30Z\",\"client\":\"1.2.3.4\",\"kind\":\"command\","
                    + "\"command\":\"stop\",\"allowed\":false,\"reason\":\"blocked:stop\"}";

    private static final String FORMAT_B =
            "{\"timestamp_utc\":\"2026-12-25T10:15:31.123Z\",\"source_ip\":\"5.6.7.8\","
                    + "\"endpoint\":\"/v1/command\",\"auth_actor\":\"default\","
                    + "\"command_redacted\":\"op Steve\",\"decision\":\"DENIED_POLICY\","
                    + "\"reason\":\"policy: op not allowed\"}";

    @TempDir
    Path tempDir;

    private Path write(String content) throws IOException {
        Path file = tempDir.resolve("audit.jsonl");
        Files.writeString(file, content);
        return file;
    }

    @Test
    void parsesFormatA() throws IOException {
        List<RconAuditEvent> events = RconAuditLogReader.read(write(FORMAT_A + "\n"), 100);
        assertEquals(1, events.size());
        RconAuditEvent e = events.get(0);
        assertEquals(Instant.parse("2026-12-25T10:15:30Z"), e.ts());
        assertEquals("1.2.3.4", e.client());
        assertEquals("command", e.kind());
        assertEquals("stop", e.command());
        assertFalse(e.allowed());
        assertEquals("blocked:stop", e.reason());
    }

    @Test
    void parsesFormatB() throws IOException {
        List<RconAuditEvent> events = RconAuditLogReader.read(write(FORMAT_B + "\n"), 100);
        assertEquals(1, events.size());
        RconAuditEvent e = events.get(0);
        assertEquals(Instant.parse("2026-12-25T10:15:31.123Z"), e.ts());
        assertEquals("5.6.7.8", e.client());
        assertEquals("command", e.kind());
        assertEquals("op Steve", e.command());
        assertFalse(e.allowed()); // decision DENIED_POLICY
        assertEquals("policy: op not allowed", e.reason());
    }

    @Test
    void formatBAllowedDecisionMapsToAllowed() throws IOException {
        String line = "{\"timestamp_utc\":\"2026-12-25T10:00:00Z\",\"source_ip\":\"9.9.9.9\","
                + "\"command_redacted\":\"save-all\",\"decision\":\"ALLOWED\",\"reason\":\"ok\"}";
        List<RconAuditEvent> events = RconAuditLogReader.read(write(line + "\n"), 100);
        assertEquals(1, events.size());
        assertTrue(events.get(0).allowed());
        assertEquals("save-all", events.get(0).command());
    }

    @Test
    void parsesBothFormatsInTheSameFile() throws IOException {
        List<RconAuditEvent> events =
                RconAuditLogReader.read(write(FORMAT_A + "\n" + FORMAT_B + "\n"), 100);
        assertEquals(2, events.size());
        assertEquals("1.2.3.4", events.get(0).client());
        assertEquals("5.6.7.8", events.get(1).client());
    }

    @Test
    void skipsBlankAndMalformedLines() throws IOException {
        String content = String.join("\n",
                "",
                "not json at all",
                "{\"ts\":\"no-timestamp\"}",            // bad Instant
                "[\"array\",\"line\"]",                 // not an object
                "{\"timestamp_utc\":\"nope\"}",         // format B with bad Instant
                FORMAT_A,
                "  ");
        List<RconAuditEvent> events = RconAuditLogReader.read(write(content + "\n"), 100);
        assertEquals(1, events.size());
        assertEquals("1.2.3.4", events.get(0).client());
        assertEquals("stop", events.get(0).command());
    }

    @Test
    void keepsOnlyTheLastMaxEvents() throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            sb.append("{\"ts\":\"2026-12-25T10:15:0").append(i)
                    .append("Z\",\"client\":\"c").append(i)
                    .append("\",\"kind\":\"command\",\"command\":\"cmd")
                    .append(i).append("\",\"allowed\":true}\n");
        }
        List<RconAuditEvent> events = RconAuditLogReader.read(write(sb.toString()), 3);
        assertEquals(3, events.size());
        assertEquals("c7", events.get(0).client());
        assertEquals("c9", events.get(2).client());
    }

    @Test
    void missingFileReturnsEmptyList() throws IOException {
        List<RconAuditEvent> events =
                RconAuditLogReader.read(tempDir.resolve("does-not-exist.jsonl"), 100);
        assertTrue(events.isEmpty());
    }

    @Test
    void parseReturnsNullForNullAndBlank() {
        assertNull(RconAuditLogReader.parse(null));
        assertNull(RconAuditLogReader.parse("   "));
    }
}
