package io.github.mahmoudimus.quic.interop;

import io.github.mahmoudimus.quic.connection.QlogSink;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** qlog 0.3 JSON text sequences, flushed per event so terminating a server preserves its log. */
final class JsonQlogSink implements QlogSink {
    private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]+");
    private static final Pattern EVENT_NAME = Pattern.compile("[a-zA-Z0-9_:.-]+");

    private final Path directory;
    private final String role;
    private final Map<String, Long> origins = new HashMap<>();
    private final Map<String, Writer> writers = new HashMap<>();
    private final Set<String> closed = new HashSet<>();

    JsonQlogSink(Path directory, String role) throws IOException {
        this.directory = directory;
        this.role = role;
        Files.createDirectories(directory);
    }

    @Override public synchronized void event(String connection, long timeNanos, String name, String data) {
        if (!HEX.matcher(connection).matches() || !EVENT_NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("invalid qlog identifier");
        }
        Path path = directory.resolve(role + "-" + connection + ".sqlog");
        boolean first = !origins.containsKey(connection);
        if (first) {
            origins.put(connection, timeNanos);
        }
        double milliseconds = (timeNanos - origins.get(connection)) / 1_000_000.0;
        String header = first
                ? "\u001e{\"qlog_version\":\"0.3\",\"qlog_format\":\"JSON-SEQ\",\"trace\":{"
                        + "\"vantage_point\":{\"type\":\"" + role + "\"},\"common_fields\":{\"group_id\":\""
                        + connection + "\",\"time_format\":\"relative\"}}}\n"
                : null;
        String record = "\u001e{\"time\":" + milliseconds + ",\"name\":\"" + name + "\",\"data\":" + data + "}\n";
        if (closed.contains(connection)) {
            try (Writer trailing = Files.newBufferedWriter(path, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                if (header != null) {
                    trailing.write(header);
                }
                trailing.write(record);
                trailing.flush();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            return;
        }
        try {
            Writer writer = writers.get(connection);
            if (writer == null) {
                writer = Files.newBufferedWriter(path, StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
                writers.put(connection, writer);
            }
            if (header != null) {
                writer.write(header);
            }
            writer.write(record);
            writer.flush();
            if ("connectivity:connection_closed".equals(name)) {
                closed.add(connection);
                writers.remove(connection);
                writer.close();
            }
        } catch (IOException e) {
            Writer failed = writers.remove(connection);
            if (failed != null) {
                try {
                    failed.close();
                } catch (IOException suppressed) {
                    e.addSuppressed(suppressed);
                }
            }
            throw new UncheckedIOException(e);
        }
    }

    synchronized int openWriterCount() {
        return writers.size();
    }
}
