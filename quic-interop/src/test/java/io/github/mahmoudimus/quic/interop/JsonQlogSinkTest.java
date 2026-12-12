package io.github.mahmoudimus.quic.interop;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JsonQlogSinkTest {

    @TempDir
    Path tempDir;

    @Test
    void reusesWriterUntilClosedAndDoesNotLeakOnTrailingDrainingEvents() throws Exception {
        JsonQlogSink sink = new JsonQlogSink(tempDir, "client");
        sink.event("0a1b2c3d", 1_000_000L, "transport:packet_sent", "{\"pn\":0}");
        assertEquals(1, sink.openWriterCount());

        sink.event("0a1b2c3d", 3_500_000L, "connectivity:connection_closed", "{\"application_code\":0}");
        assertEquals(0, sink.openWriterCount(), "writer closed on connection_closed");

        // Trailing packets during 3*PTO closing/draining state must still be logged without re-caching a writer.
        sink.event("0a1b2c3d", 6_000_000L, "transport:packet_received", "{\"pn\":1}");
        assertEquals(0, sink.openWriterCount(), "trailing event after close must not leak an open writer");

        List<String> lines = Files.readAllLines(tempDir.resolve("client-0a1b2c3d.sqlog"), StandardCharsets.UTF_8);
        assertEquals(4, lines.size());
        assertTrue(lines.get(0).startsWith("\u001e{\"qlog_version\":\"0.3\""));
        assertTrue(lines.get(1).contains("\"time\":0.0"));
        assertTrue(lines.get(2).contains("\"connectivity:connection_closed\""));
        assertTrue(lines.get(3).contains("\"time\":5.0"));
    }

    @Test
    void rejectsInvalidIdentifiers() throws Exception {
        JsonQlogSink sink = new JsonQlogSink(tempDir, "server");
        assertThrows(IllegalArgumentException.class,
                () -> sink.event("../escape", 0L, "transport:packet_sent", "{}"));
        assertThrows(IllegalArgumentException.class,
                () -> sink.event("deadbeef", 0L, "bad name", "{}"));
        assertEquals(0, sink.openWriterCount());
    }
}
