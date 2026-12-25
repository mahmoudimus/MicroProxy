package org.microproxy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * An HTTP/1.1 origin that parses what the proxy sends it as strictly as RFC 9112 allows and
 * records every request, so that a test can tell exactly which requests reached it. Anything it
 * cannot parse is recorded as {@code ERROR}, and a request cut off by the proxy closing the
 * connection as {@code TRUNCATED}; either way nothing after it on that connection is read.
 *
 * <p>Answers are {@code 200} with the body {@code ok:<target>} unless a raw answer was scripted
 * for the target with {@link #script}; a scripted answer is written as it is, and the connection
 * stays open afterwards so that a proxy that wrongly reuses it reads what follows.
 */
final class RecordingOrigin implements AutoCloseable {

    /** One request the origin parsed. */
    record Seen(int connection, String method, String target, List<String> headers, String body) {
        String summary() {
            return method + " " + target + (body.isEmpty() ? "" : " body=" + body);
        }

        /** The values of the header {@code name} (any case), in order. */
        List<String> header(String name) {
            List<String> out = new ArrayList<>();
            for (String h : headers) {
                int colon = h.indexOf(':');
                if (h.substring(0, colon).equalsIgnoreCase(name)) out.add(h.substring(colon + 1).strip());
            }
            return out;
        }
    }

    private final ServerSocket server;
    private final List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, byte[]> scripts = new ConcurrentHashMap<>();
    private final Map<String, Later> later = new ConcurrentHashMap<>();
    private final AtomicInteger idleCloses = new AtomicInteger();
    /**
     * Whether the origin reads lengths as lenient servers do: the first element of a {@code
     * Content-Length} list (none is zero), the first field when there are several, and a message
     * with {@code chunked} anywhere in its {@code Transfer-Encoding} chunked, ahead of any length.
     */
    volatile boolean lenient;

    /** Bytes written some time after an answer: a server that sends more than it was asked for. */
    private record Later(Wait when, byte[] bytes) {}

    /** Returns when it is time to write them. */
    @FunctionalInterface
    interface Wait {
        void await() throws InterruptedException;
    }

    private final AtomicInteger connections = new AtomicInteger();
    private final List<Socket> open = Collections.synchronizedList(new ArrayList<>());

    RecordingOrigin() {
        try {
            server = new ServerSocket(0, 50, TestSupport.LOOPBACK);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        Thread.ofVirtual().start(() -> {
            while (!server.isClosed()) {
                try {
                    Socket s = server.accept();
                    open.add(s);
                    int id = connections.incrementAndGet();
                    Thread.ofVirtual().start(() -> {
                        try (s) {
                            serve(id, s);
                        } catch (IOException e) {
                            // the peer went away
                        }
                    });
                } catch (IOException e) {
                    return;
                }
            }
        });
    }

    int port() {
        return server.getLocalPort();
    }

    String authority() {
        return "127.0.0.1:" + port();
    }

    InetSocketAddress address() {
        return new InetSocketAddress(TestSupport.LOOPBACK, port());
    }

    /** Answers a request for {@code target} with {@code raw}, verbatim. */
    void script(String target, String raw) {
        scripts.put(target, raw.getBytes(StandardCharsets.ISO_8859_1));
    }

    /** Answers a request for {@code target} with {@code first}, and writes {@code extra} {@code delayMillis} later. */
    void scriptThen(String target, String first, int delayMillis, String extra) {
        scriptThen(target, first, () -> Thread.sleep(delayMillis), extra);
    }

    /** Answers a request for {@code target} with {@code first}, and writes {@code extra} once {@code wait} returns. */
    void scriptThen(String target, String first, Wait wait, String extra) {
        scripts.put(target, first.getBytes(StandardCharsets.ISO_8859_1));
        later.put(target, new Later(wait, extra.getBytes(StandardCharsets.ISO_8859_1)));
    }

    /** How many times the peer closed a connection between requests. */
    int idleCloses() {
        return idleCloses.get();
    }

    /** How many requests (and errors) were recorded so far. */
    int mark() {
        return seen.size();
    }

    /** The requests recorded since {@code mark}. */
    List<Seen> since(int mark) {
        synchronized (seen) {
            return new ArrayList<>(seen.subList(mark, seen.size()));
        }
    }

    int connections() {
        return connections.get();
    }

    @Override
    public void close() throws IOException {
        server.close();
        synchronized (open) {
            for (Socket s : open) {
                try {
                    s.close();
                } catch (IOException e) {
                    // already closed
                }
            }
        }
    }

    private static final class Bad extends Exception {
        Bad(String why) {
            super(why);
        }
    }

    private void serve(int id, Socket s) throws IOException {
        s.setSoTimeout(30_000);
        InputStream in = new java.io.BufferedInputStream(s.getInputStream());
        OutputStream out = s.getOutputStream();
        while (true) {
            Seen request;
            try {
                request = readRequest(id, in);
            } catch (Bad e) {
                seen.add(new Seen(id, "ERROR", e.getMessage(), List.of(), ""));
                out.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
                return;
            }
            if (request == null) return;
            seen.add(request);
            byte[] scripted = scripts.get(request.target());
            if (scripted != null) {
                out.write(scripted);
                out.flush();
                Later l = later.get(request.target());
                if (l != null) {
                    Thread.ofVirtual().start(() -> {
                        try {
                            l.when().await();
                            synchronized (out) {
                                out.write(l.bytes());
                                out.flush();
                            }
                        } catch (IOException | InterruptedException e) {
                            // the proxy closed the connection: what the test looks for
                        }
                    });
                }
                continue;
            }
            byte[] body = ("ok:" + request.target()).getBytes(StandardCharsets.ISO_8859_1);
            boolean close = request.header("connection").stream().anyMatch(v -> v.equalsIgnoreCase("close"));
            out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n"
                    + (close ? "Connection: close\r\n" : "") + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            out.write(body);
            out.flush();
            if (close) return;
        }
    }

    /** The next request, or null when the peer closed between requests. */
    private Seen readRequest(int id, InputStream in) throws IOException, Bad {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) >= 0) {
            head.write(b);
            if (head.size() > 65_536) throw new Bad("head too large");
            if (b == 0) throw new Bad("NUL in head");
            if (b == '\n') {
                byte[] bytes = head.toByteArray();
                if (bytes.length < 2 || bytes[bytes.length - 2] != '\r') throw new Bad("bare LF");
                if (bytes.length >= 4 && bytes[bytes.length - 3] == '\n' && bytes[bytes.length - 4] == '\r') break;
            } else if (b == '\r') {
                // must be followed by LF
                int next = in.read();
                if (next != '\n') {
                    if (next < 0) break;
                    throw new Bad("bare CR");
                }
                head.write(next);
                byte[] bytes = head.toByteArray();
                if (bytes.length >= 4 && bytes[bytes.length - 3] == '\n' && bytes[bytes.length - 4] == '\r') break;
            }
        }
        if (head.size() == 0) {
            idleCloses.incrementAndGet();
            return null;
        }
        String text = head.toString(StandardCharsets.ISO_8859_1);
        if (!text.endsWith("\r\n\r\n")) {
            seen.add(new Seen(id, "TRUNCATED", "head", List.of(), ""));
            return null;
        }
        String[] lines = text.substring(0, text.length() - 4).split("\r\n", -1);
        String[] start = lines[0].split(" ", -1);
        if (start.length != 3 || start[0].isEmpty() || start[1].isEmpty() || !start[2].startsWith("HTTP/1.")) {
            throw new Bad("request line: " + lines[0]);
        }
        List<String> headers = new ArrayList<>();
        List<String> transferCodings = new ArrayList<>();
        List<String> lengths = new ArrayList<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.startsWith(" ") || line.startsWith("\t")) throw new Bad("obs-fold");
            int colon = line.indexOf(':');
            if (colon <= 0) throw new Bad("header line: " + line);
            String name = line.substring(0, colon);
            for (int k = 0; k < name.length(); k++) {
                if (!isTokenChar(name.charAt(k))) throw new Bad("header name: " + name);
            }
            String value = line.substring(colon + 1).strip();
            headers.add(name + ": " + value);
            if (name.equalsIgnoreCase("transfer-encoding")) {
                for (String coding : value.split(",", -1)) transferCodings.add(coding.strip().toLowerCase(Locale.ROOT));
            } else if (name.equalsIgnoreCase("content-length")) {
                lengths.add(value);
            }
        }
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        try {
            if (lenient) {
                if (transferCodings.contains("chunked")) {
                    readChunked(in, body);
                } else if (!lengths.isEmpty()) {
                    String first = lengths.getFirst();
                    int comma = first.indexOf(',');
                    String element = (comma < 0 ? first : first.substring(0, comma)).strip();
                    if (!element.chars().allMatch(c -> c >= '0' && c <= '9') || element.length() > 9) {
                        throw new Bad("Content-Length: " + first);
                    }
                    int length = element.isEmpty() ? 0 : Integer.parseInt(element);
                    byte[] data = in.readNBytes(length);
                    if (data.length != length) {
                        seen.add(new Seen(id, "TRUNCATED", "body", List.of(), ""));
                        return null;
                    }
                    body.writeBytes(data);
                }
            } else if (!transferCodings.isEmpty()) {
                if (!lengths.isEmpty()) throw new Bad("both Transfer-Encoding and Content-Length");
                long chunked = transferCodings.stream().filter("chunked"::equals).count();
                if (chunked != 1 || !transferCodings.getLast().equals("chunked")) {
                    throw new Bad("transfer coding: " + transferCodings);
                }
                readChunked(in, body);
            } else if (!lengths.isEmpty()) {
                long length = -1;
                for (String v : lengths) {
                    if (v.isEmpty() || v.length() > 9 || !v.chars().allMatch(c -> c >= '0' && c <= '9')) {
                        throw new Bad("Content-Length: " + v);
                    }
                    long n = Long.parseLong(v);
                    if (length >= 0 && n != length) throw new Bad("differing Content-Length");
                    length = n;
                }
                byte[] data = in.readNBytes((int) length);
                if (data.length != length) {
                    seen.add(new Seen(id, "TRUNCATED", "body", List.of(), ""));
                    return null;
                }
                body.writeBytes(data);
            }
        } catch (java.io.EOFException e) {
            seen.add(new Seen(id, "TRUNCATED", "body", List.of(), ""));
            return null;
        }
        return new Seen(id, start[0], start[1], headers, body.toString(StandardCharsets.ISO_8859_1));
    }

    private static boolean isTokenChar(char c) {
        return c > 0x20 && c < 0x7f && "\"(),/:;<=>?@[\\]{}".indexOf(c) < 0;
    }

    private static String line(InputStream in) throws IOException, Bad {
        StringBuilder sb = new StringBuilder();
        while (true) {
            int b = in.read();
            if (b < 0) throw new java.io.EOFException();
            if (b == '\r') {
                if (in.read() != '\n') throw new Bad("bare CR");
                return sb.toString();
            }
            if (b == '\n') throw new Bad("bare LF");
            sb.append((char) b);
        }
    }

    private static void readChunked(InputStream in, ByteArrayOutputStream body) throws IOException, Bad {
        while (true) {
            String size = line(in);
            int semi = size.indexOf(';');
            String hex = semi >= 0 ? size.substring(0, semi).stripTrailing() : size;
            if (hex.isEmpty() || hex.length() > 8 || !hex.chars().allMatch(c -> Character.digit(c, 16) >= 0)) {
                throw new Bad("chunk size: " + size);
            }
            int n = Integer.parseInt(hex, 16);
            if (n == 0) {
                while (!line(in).isEmpty()) {
                    // trailer fields
                }
                return;
            }
            byte[] data = in.readNBytes(n);
            if (data.length != n) throw new java.io.EOFException();
            body.writeBytes(data);
            if (!line(in).isEmpty()) throw new Bad("data after chunk");
        }
    }
}
