package org.microproxy.impl;

import io.github.mahmoudimus.http2.ErrorCode;
import io.github.mahmoudimus.http2.Frame;
import io.github.mahmoudimus.http2.FrameReader;
import io.github.mahmoudimus.http2.FrameWriter;
import io.github.mahmoudimus.http2.HeaderField;
import io.github.mahmoudimus.http2.HpackDecoder;
import io.github.mahmoudimus.http2.HpackEncoder;
import io.github.mahmoudimus.http2.Http2Headers;
import io.github.mahmoudimus.http2.Http2Settings;
import io.github.mahmoudimus.http2.ResponseHeaders;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * A gRPC health check's call ({@code grpc.health.v1.Health/Check}) on a connection that speaks
 * HTTP/2, and its messages, encoded and decoded here by hand: the request {@code
 * HealthCheckRequest { string service = 1; }} and the answer {@code HealthCheckResponse {
 * ServingStatus status = 1; }}, each behind gRPC's 5-byte prefix.
 *
 * <p>It passes only on {@code :status} 200, a {@code content-type} of {@code application/grpc},
 * one {@code grpc-status}, {@code 0}, in the trailers and one uncompressed message whose status is
 * {@code SERVING}, as Envoy's gRPC check does. The answer's heads and trailers are checked as the
 * codec checks a response's ({@link Http2Headers}), its DATA against its {@code content-length}
 * and against the flow-control window the check never opens further, and the server's first frame
 * must be its SETTINGS. What it reads is bounded: at most {@link HealthProbes#MAX_GRPC_MESSAGE}
 * bytes of DATA, {@link HealthProbes#MAX_GRPC_READ} bytes of frames in all (frames of unknown
 * types included), each field block at most the codec's 64 KiB, and no frame read once the
 * deadline has passed. A PING is answered.
 */
final class GrpcHealth {

    /** {@code HealthCheckResponse.ServingStatus}'s {@code SERVING}. */
    static final int SERVING = 1;

    private static final String[] STATUS_NAMES = {"UNKNOWN", "SERVING", "NOT_SERVING", "SERVICE_UNKNOWN"};

    /** The most characters of a {@code grpc-message} a failure keeps. */
    private static final int MAX_FAILURE_MESSAGE = 200;

    private GrpcHealth() {}

    /**
     * Calls {@code Check} on stream 1 of {@code socket}, as a new HTTP/2 connection.
     *
     * @return null if the server is serving, else what it answered instead
     * @throws IOException if the answer is not a well-formed one within the bounds and the deadline
     */
    static String check(Socket socket, String authority, String scheme, String serviceName, long deadline)
            throws IOException {
        FrameWriter writer = new FrameWriter(new BufferedOutputStream(socket.getOutputStream(), 4096));
        FrameReader reader = new FrameReader(new BufferedInputStream(socket.getInputStream(), 16_384));
        // (Delivered, so that they count in what is read.)
        reader.setDeliverUnknownFrames(true);
        HpackDecoder decoder = new HpackDecoder();
        writer.writeClientPreface();
        writer.writeSettings(Map.of());
        writer.flush();
        List<HeaderField> request = List.of(new HeaderField(":method", "POST"),
                new HeaderField(":scheme", scheme), new HeaderField(":path", HealthProbes.GRPC_CHECK_PATH),
                new HeaderField(":authority", authority), new HeaderField("content-type", "application/grpc"),
                new HeaderField("te", "trailers"), new HeaderField("user-agent", HealthProbes.USER_AGENT));
        try {
            return answer(socket, reader, writer, decoder, new Request(writer, request, frame(request(serviceName))), deadline);
        } finally {
            try {
                writer.writeGoAway(0, ErrorCode.NO_ERROR, new byte[0]);
                writer.flush();
            } catch (IOException e) {
                // closing anyway
            }
        }
    }

    /** The call as it goes out: once the server's SETTINGS allow a stream, its message as the stream's window lets it. */
    private static final class Request {
        private final FrameWriter writer;
        private final List<HeaderField> head;
        private final byte[] message;
        private final HpackEncoder encoder = new HpackEncoder();
        private boolean first = true;
        private boolean open;
        private int at;
        /** The stream's window. (The connection's, at its first size, has room for the longest message.) */
        private long window = Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE;
        private long initialWindow = window;

        Request(FrameWriter writer, List<HeaderField> head, byte[] message) {
            this.writer = writer;
            this.head = head;
            this.message = message;
        }

        void settings(Frame.Settings s) throws IOException {
            Long table = s.values().get(Http2Settings.HEADER_TABLE_SIZE);
            if (table != null) encoder.setMaxHeaderTableSize(table);
            long initial = s.values().getOrDefault(Http2Settings.INITIAL_WINDOW_SIZE, initialWindow);
            window += initial - initialWindow;
            initialWindow = initial;
            writer.writeSettingsAck();
            // (Streams are allowed unless the first SETTINGS say otherwise.)
            if (!open && s.values().getOrDefault(Http2Settings.MAX_CONCURRENT_STREAMS, first ? 1L : 0L) != 0) {
                writer.writeHeaders(1, encoder.encode(head), false);
                open = true;
            }
            first = false;
            send();
        }

        void window(int more) throws IOException {
            window += more;
            send();
        }

        private void send() throws IOException {
            int n = (int) Math.min(message.length - at, window);
            if (open && n > 0) {
                writer.writeData(1, message, at, n, at + n == message.length);
                at += n;
                window -= n;
            }
            writer.flush();
        }
    }

    private static String answer(Socket socket, FrameReader reader, FrameWriter writer, HpackDecoder decoder,
            Request request, long deadline) throws IOException {
        long read = 0;
        boolean settings = false;
        ResponseHeaders head = null;
        // (Flow-controlled bytes, padding included: the check never opens the window past its first size.)
        long window = 0;
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        while (true) {
            socket.setSoTimeout(HealthProbes.remainingMillis(deadline));
            Frame frame = reader.readFrame();
            if (frame == null) throw new IOException("the server closed the connection before it answered");
            read += reader.lastFrameBytes();
            if (read > HealthProbes.MAX_GRPC_READ) {
                throw new IOException("the server sent more than " + HealthProbes.MAX_GRPC_READ + " bytes of frames");
            }
            if (!settings) {
                if (!(frame instanceof Frame.Settings first) || first.ack()) {
                    throw new IOException("the server's first frame is not its SETTINGS");
                }
                settings = true;
            }
            switch (frame) {
                case Frame.Settings s when !s.ack() -> request.settings(s);
                case Frame.WindowUpdate w when w.streamId() == 1 -> request.window(w.increment());
                case Frame.Ping p when !p.ack() -> {
                    writer.writePing(true, p.opaqueData());
                    writer.flush();
                }
                case Frame.Headers h when h.streamId() == 1 -> {
                    List<HeaderField> fields = decoder.decode(1, h.fieldBlock());
                    if (head == null) {
                        ResponseHeaders response = Http2Headers.toResponse(1, fields);
                        // (An interim answer comes before the head.)
                        if (response.isInformational()) {
                            if (h.endStream()) throw new IOException("an interim answer ended the stream");
                            if (response.get("grpc-status") != null) {
                                throw new IOException("a grpc-status in an interim answer");
                            }
                            continue;
                        }
                        if (response.status() != 200) return "status " + response.status();
                        if (response.getAll("content-type").size() > 1) {
                            throw new IOException("an answer with more than one content-type");
                        }
                        String type = response.get("content-type");
                        if (!grpcContentType(type)) return "content-type " + (type == null ? "none" : type);
                        if (!h.endStream()) {
                            if (response.get("grpc-status") != null) {
                                throw new IOException("a grpc-status in a head the trailers follow");
                            }
                            head = response;
                            continue;
                        }
                        // (Trailers-only: the head is the trailers too.)
                        Http2Headers.checkContentLength(1, response.contentLength(), 0, true);
                        return verdict(response.fields(), data.toByteArray(), false);
                    }
                    if (!h.endStream()) throw new IOException("trailers that do not end the stream");
                    Http2Headers.checkContentLength(1, head.contentLength(), data.size(), true);
                    return verdict(Http2Headers.validateTrailers(1, fields), data.toByteArray(),
                            details(head.fields()));
                }
                case Frame.Data d when d.streamId() == 1 -> {
                    if (head == null) throw new IOException("DATA before the answer's head");
                    window += d.flowControlledLength();
                    if (window > Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE) {
                        throw new IOException("the server sent more than the flow-control window of "
                                + Http2Settings.DEFAULT_INITIAL_WINDOW_SIZE + " bytes");
                    }
                    if (data.size() + d.data().length > HealthProbes.MAX_GRPC_MESSAGE) {
                        throw new IOException("the answer's messages are longer than "
                                + HealthProbes.MAX_GRPC_MESSAGE + " bytes");
                    }
                    data.write(d.data());
                    Http2Headers.checkContentLength(1, head.contentLength(), data.size(), false);
                    if (d.endStream()) throw new IOException("the answer ended without trailers (no grpc-status)");
                }
                case Frame.RstStream r when r.streamId() == 1 ->
                    throw new IOException("the server reset the stream (" + ErrorCode.forCode(r.errorCode()) + ")");
                case Frame.GoAway g when g.lastStreamId() < 1 ->
                    throw new IOException("the server sent GOAWAY (" + ErrorCode.forCode(g.errorCode()) + ")");
                default -> {
                    // nothing to do (a GOAWAY that lets stream 1 finish included)
                }
            }
        }
    }

    /**
     * The verdict of trailers {@code fields} after messages {@code data}, the head before them
     * having had an error's details if {@code headDetails}: null when serving.
     */
    private static String verdict(List<HeaderField> fields, byte[] data, boolean headDetails) throws IOException {
        String grpcStatus = null;
        for (HeaderField f : fields) {
            if (!f.name().equals("grpc-status")) continue;
            if (grpcStatus != null) throw new IOException("the answer has more than one grpc-status");
            grpcStatus = f.value();
        }
        if (grpcStatus == null) throw new IOException("the answer has no grpc-status");
        if (!grpcStatus.matches("[0-9]{1,9}")) throw new IOException("a malformed grpc-status");
        // (Only the literal 0 is OK: "00" is a status of its own, and a failure.)
        if (!grpcStatus.equals("0")) {
            String message = value(fields, "grpc-message");
            if (message == null) return "grpc-status " + grpcStatus;
            if (message.length() > MAX_FAILURE_MESSAGE) message = message.substring(0, MAX_FAILURE_MESSAGE) + "...";
            return "grpc-status " + grpcStatus + ": " + message;
        }
        // (Details of an error, with no error: metadata that says both, which is no SERVING.)
        if (headDetails || details(fields)) return "grpc-status 0 with grpc-status-details-bin";
        int status = servingStatus(unframe(data));
        return status == SERVING ? null : statusName(status);
    }

    /** {@code HealthCheckResponse.ServingStatus}'s name of {@code status}, else the number. */
    static String statusName(int status) {
        return status >= 0 && status < STATUS_NAMES.length ? STATUS_NAMES[status] : "serving status " + status;
    }

    /** Whether {@code value} has a {@code ,} outside a quoted string (whose {@code \\} escapes the next character). */
    static boolean joinsAnother(String value) {
        boolean quoted = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (quoted && c == '\\') {
                i++;
            } else if (c == '"') {
                quoted = !quoted;
            } else if (c == ',' && !quoted) {
                return true;
            }
        }
        return false;
    }

    /** Whether {@code fields} have an error's details: a {@code grpc-status-details-bin} that is not empty. */
    private static boolean details(List<HeaderField> fields) {
        for (HeaderField f : fields) {
            if (f.name().equals("grpc-status-details-bin") && !f.value().isEmpty()) return true;
        }
        return false;
    }

    /**
     * Whether {@code type} is gRPC's: {@code application/grpc}, alone or followed by {@code +} or
     * {@code ;}, and one value: no {@code ,} outside a quoted string, which would join another
     * (RFC 9110 section 5.6.6 lets a parameter's quoted value hold one).
     */
    static boolean grpcContentType(String type) {
        if (type == null || joinsAnother(type)) return false;
        String t = type.toLowerCase(java.util.Locale.ROOT);
        return t.equals("application/grpc") || t.startsWith("application/grpc+") || t.startsWith("application/grpc;");
    }

    private static String value(List<HeaderField> fields, String name) {
        for (HeaderField f : fields) {
            if (f.name().equals(name)) return f.value();
        }
        return null;
    }

    /** {@code HealthCheckRequest { service = serviceName }}: empty for the whole server (null). */
    static byte[] request(String serviceName) {
        if (serviceName == null || serviceName.isEmpty()) return new byte[0];
        byte[] name = serviceName.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x0a); // field 1, length-delimited
        varint(out, name.length);
        out.writeBytes(name);
        return out.toByteArray();
    }

    private static void varint(ByteArrayOutputStream out, long value) {
        while ((value & ~0x7fL) != 0) {
            out.write((int) (value & 0x7f) | 0x80);
            value >>>= 7;
        }
        out.write((int) value);
    }

    /** {@code message} behind gRPC's prefix: not compressed, then its length in 4 bytes. */
    static byte[] frame(byte[] message) {
        byte[] framed = new byte[5 + message.length];
        int n = message.length;
        framed[1] = (byte) (n >>> 24);
        framed[2] = (byte) (n >>> 16);
        framed[3] = (byte) (n >>> 8);
        framed[4] = (byte) n;
        System.arraycopy(message, 0, framed, 5, n);
        return framed;
    }

    /**
     * The one message in {@code data}, from behind its prefix.
     *
     * @throws IOException if there is no whole message, more than one, or a compressed one
     */
    static byte[] unframe(byte[] data) throws IOException {
        if (data.length < 5) throw new IOException("the answer has no whole message");
        if (data[0] != 0) {
            throw new IOException(data[0] == 1 ? "the answer's message is compressed, which was not offered"
                    : "the answer's message has an unknown flag " + (data[0] & 0xff));
        }
        long length = ((data[1] & 0xffL) << 24) | ((data[2] & 0xff) << 16) | ((data[3] & 0xff) << 8) | (data[4] & 0xff);
        if (length > data.length - 5) throw new IOException("the answer's message is cut short");
        if (length < data.length - 5) throw new IOException("the answer has more than one message");
        return java.util.Arrays.copyOfRange(data, 5, data.length);
    }

    /**
     * {@code HealthCheckResponse.status} of {@code message} ({@code UNKNOWN}, 0, when it is not
     * there), the last one when it is there twice, as protobuf reads a field given twice; the
     * fields it does not know skipped.
     *
     * @throws IOException if it is not a protobuf message
     */
    static int servingStatus(byte[] message) throws IOException {
        int[] at = {0};
        long status = 0;
        while (at[0] < message.length) {
            long tag = readVarint(message, at);
            int field = (int) (tag >>> 3);
            if (tag >>> 3 > 0x1fffffffL || field == 0) throw new IOException("a malformed protobuf field number");
            switch ((int) (tag & 7)) {
                case 0 -> {
                    long v = readVarint(message, at);
                    if (field == 1) status = v;
                }
                case 1 -> skip(message, at, 8);
                case 2 -> {
                    long length = readVarint(message, at);
                    // (Judged as the long it is: a negative one, or one past the end, is no length.)
                    if (length < 0 || length > message.length - at[0]) {
                        throw new IOException("a protobuf field's length (" + length + ") is not that of what is left");
                    }
                    skip(message, at, (int) length);
                }
                case 5 -> skip(message, at, 4);
                default -> throw new IOException("a protobuf field of wire type " + (tag & 7));
            }
        }
        // (An enum is an int32: its value is the varint's low 32 bits.)
        return (int) status;
    }

    private static void skip(byte[] message, int[] at, int n) throws IOException {
        if (n < 0 || n > message.length - at[0]) throw new IOException("a protobuf field is cut short");
        at[0] += n;
    }

    private static long readVarint(byte[] message, int[] at) throws IOException {
        long value = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (at[0] >= message.length) throw new IOException("a protobuf varint is cut short");
            int b = message[at[0]++] & 0xff;
            // (The tenth byte holds the 64th bit alone: more is past a varint's 64 bits.)
            if (shift == 63 && b > 1) throw new IOException("a protobuf varint past 64 bits");
            value |= (long) (b & 0x7f) << shift;
            if ((b & 0x80) == 0) return value;
        }
        throw new IOException("a protobuf varint longer than 10 bytes");
    }
}
