package org.microproxy.extras;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Settings;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.microproxy.TestSupport;
import org.microproxy.contentviews.Protobuf;

/**
 * A gRPC authorization service at the level of HTTP/2 frames, so that a test can have it answer in any
 * way at all. Its messages are made and read with {@link Protobuf}, not with the filter's own code.
 */
final class GrpcAuthzPeer implements AutoCloseable {

    /** A call, as it arrived. */
    record Call(int connection, int stream, Map<String, String> headers, byte[] framed) {
        byte[] message() {
            return Arrays.copyOfRange(framed, 5, framed.length);
        }

        /** The {@code CheckRequest}, by field numbers. */
        Map<Object, Object> request() {
            try {
                return Protobuf.decode(message()).toPlain();
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        }
    }

    /** Answers a call. */
    @FunctionalInterface
    interface Answer {
        void to(Call call, Peer peer) throws Exception;
    }

    private final TestSupport.RawServer server;
    private final String scheme;
    final List<Call> calls = new CopyOnWriteArrayList<>();
    final AtomicInteger connections = new AtomicInteger();
    /** Connections that ended, on either side. */
    final AtomicInteger ended = new AtomicInteger();
    volatile Answer answer = (call, peer) -> peer.message(call, allow(Map.of()));
    /** What the server's SETTINGS say. */
    volatile Map<Integer, Long> settings = Map.of();
    /** Whether it begins with its SETTINGS. */
    volatile boolean sendsSettings = true;
    /** How often a frame was larger than a stream's window once the client had those settings. */
    final AtomicInteger overruns = new AtomicInteger();
    /** The PINGs the client answered. */
    final AtomicInteger pings = new AtomicInteger();
    /** Called with each new connection, before its preface is read. */
    volatile java.util.function.Consumer<Socket> accepted = s -> { };

    GrpcAuthzPeer() {
        this(null, "h2");
    }

    /** With {@code tls} it serves TLS, choosing {@code alpn}. */
    GrpcAuthzPeer(SSLContext tls, String alpn) {
        scheme = tls == null ? "grpc" : "grpcs";
        server = TestSupport.rawServer(s -> {
            accepted.accept(s);
            try {
                if (tls == null) {
                    new Peer(s, connections.incrementAndGet()).serve();
                    return;
                }
                try (SSLSocket secure = (SSLSocket) tls.getSocketFactory().createSocket(s, null, s.getPort(), true)) {
                    secure.setUseClientMode(false);
                    SSLParameters p = secure.getSSLParameters();
                    if (alpn != null) p.setApplicationProtocols(new String[] {alpn});
                    secure.setSSLParameters(p);
                    secure.startHandshake();
                    new Peer(secure, connections.incrementAndGet()).serve();
                }
            } finally {
                ended.incrementAndGet();
            }
        });
    }

    java.net.URI uri() {
        return java.net.URI.create(scheme + "://127.0.0.1:" + server.port());
    }

    @Override
    public void close() throws Exception {
        server.close();
    }

    // ---- messages ------------------------------------------------------------------------------------

    /** {@code CheckResponse { status {}, ok_response: ok }}. */
    static byte[] allow(Map<?, ?> ok) {
        return Protobuf.encode(Map.of(1, Map.of(), 3, ok));
    }

    /** {@code CheckResponse { status { code: 7 }, denied_response: denied }}. */
    static byte[] deny(Map<?, ?> denied) {
        return Protobuf.encode(Map.of(1, Map.of(1, 7), 2, denied));
    }

    /** A {@code HeaderValueOption}. */
    static Map<?, ?> header(String name, String value) {
        return Map.of(1, Map.of(1, name, 2, value));
    }

    /** A {@code HeaderValueOption} with {@code append}. */
    static Map<?, ?> append(String name, String value) {
        return Map.of(1, Map.of(1, name, 2, value), 2, Map.of(1, true));
    }

    static byte[] framed(byte[] message) {
        byte[] out = new byte[5 + message.length];
        java.nio.ByteBuffer.wrap(out).put((byte) 0).putInt(message.length).put(message);
        return out;
    }

    // ---- a connection --------------------------------------------------------------------------------

    /** The server's side of a connection. */
    final class Peer {
        final Socket socket;
        final int connection;
        final FrameWriter writer;
        final FrameReader reader;
        private final HpackEncoder encoder = new HpackEncoder();
        private final HpackDecoder decoder = new HpackDecoder();
        /** What may still be sent: on the connection, on a new stream, and on the call's stream. */
        private long connectionWindow = 65_535;
        private long initialWindow = 65_535;
        private long streamWindow;

        Peer(Socket socket, int connection) throws IOException {
            this.socket = socket;
            this.connection = connection;
            writer = new FrameWriter(new BufferedOutputStream(socket.getOutputStream()));
            reader = new FrameReader(new BufferedInputStream(socket.getInputStream()));
            Long largest = settings.get(Http2Settings.MAX_FRAME_SIZE);
            if (largest != null) reader.setMaxFrameSize(largest.intValue());
        }

        void serve() throws Exception {
            reader.readClientPreface();
            if (sendsSettings) writer.writeSettings(settings);
            writer.flush();
            Map<String, String> headers = null;
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            boolean acknowledged = false;
            long window = Long.MAX_VALUE;
            while (true) {
                Frame frame = reader.readFrame();
                if (frame == null) return;
                switch (frame) {
                    case Frame.Settings s when !s.ack() -> {
                        initialWindow = s.values().getOrDefault(Http2Settings.INITIAL_WINDOW_SIZE, initialWindow);
                        writer.writeSettingsAck();
                        writer.flush();
                    }
                    case Frame.Settings s -> {
                        acknowledged = true;
                        Long table = settings.get(Http2Settings.HEADER_TABLE_SIZE);
                        if (table != null) decoder.setMaxHeaderTableSize(table.intValue());
                    }
                    case Frame.WindowUpdate w -> update(w);
                    case Frame.Ping p when p.ack() -> pings.incrementAndGet();
                    case Frame.Headers h -> {
                        // (Each frame is made room for at once, so none may be larger than the first window.)
                        if (acknowledged) window = settings.getOrDefault(Http2Settings.INITIAL_WINDOW_SIZE, window);
                        streamWindow = initialWindow;
                        headers = new java.util.TreeMap<>();
                        for (HeaderField f : decoder.decode(h.streamId(), h.fieldBlock())) headers.put(f.name(), f.value());
                    }
                    case Frame.Data d -> {
                        if (d.flowControlledLength() > window) overruns.incrementAndGet();
                        body.writeBytes(d.data());
                        if (!d.endStream() && d.flowControlledLength() > 0) {
                            writer.writeWindowUpdate(0, d.flowControlledLength());
                            writer.writeWindowUpdate(d.streamId(), d.flowControlledLength());
                            writer.flush();
                        }
                        if (d.endStream()) {
                            Call call = new Call(connection, d.streamId(), headers, body.toByteArray());
                            body.reset();
                            calls.add(call);
                            answer.to(call, this);
                            writer.flush();
                        }
                    }
                    default -> { }
                }
            }
        }

        private void update(Frame.WindowUpdate w) {
            if (w.streamId() == 0) connectionWindow += w.increment();
            else streamWindow += w.increment();
        }

        void headers(Call call, boolean end, String... fields) throws IOException {
            List<HeaderField> list = new ArrayList<>();
            for (int i = 0; i < fields.length; i += 2) list.add(new HeaderField(fields[i], fields[i + 1]));
            writer.writeHeaders(call.stream(), encoder.encode(list), end);
        }

        void data(Call call, byte[] data, boolean end) throws IOException {
            int at = 0;
            do {
                int n = (int) Math.min(Math.min(16_384, data.length - at), Math.min(connectionWindow, streamWindow));
                if (n == 0 && at < data.length) {
                    // The client has to make room first.
                    writer.flush();
                    Frame frame = reader.readFrame();
                    if (frame == null) throw new IOException("closed");
                    if (frame instanceof Frame.WindowUpdate w) update(w);
                    continue;
                }
                connectionWindow -= n;
                streamWindow -= n;
                writer.writeData(call.stream(), data, at, n, end && at + n == data.length);
                at += n;
            } while (at < data.length);
        }

        /** A whole answer with {@code message} and status 0. */
        void message(Call call, byte[] message) throws IOException {
            raw(call, framed(message), "grpc-status", "0");
        }

        /** An answer with {@code body} as it is and these trailers; without any, the data ends the stream. */
        void raw(Call call, byte[] body, String... trailers) throws IOException {
            headers(call, false, ":status", "200", "content-type", "application/grpc");
            data(call, body, trailers.length == 0);
            if (trailers.length > 0) headers(call, true, trailers);
        }

        void reset(Call call, ErrorCode code) throws IOException {
            writer.writeRstStream(call.stream(), code);
        }
    }
}
