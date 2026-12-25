package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/**
 * A gRPC health check's call ({@link GrpcHealth}) against a server written frame by frame: what it
 * sends, which answers pass (only {@code SERVING} with {@code grpc-status} 0), and the bounds on
 * what it reads.
 */
// (On a thread of its own, so that a check that never ends fails its test rather than the run.)
@org.junit.jupiter.api.Timeout(value = 60, threadMode = org.junit.jupiter.api.Timeout.ThreadMode.SEPARATE_THREAD)
class GrpcHealthTest {

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** Ends the servers' waits. */
    private final CountDownLatch done = new CountDownLatch(1);

    @AfterEach
    void close() throws Exception {
        done.countDown();
        for (AutoCloseable c : closing) c.close();
    }

    /** What the server got: the request's fields and its DATA. */
    record Call(List<HeaderField> fields, byte[] body) {
        String get(String name) {
            for (HeaderField f : fields) {
                if (f.name().equals(name)) return f.value();
            }
            return null;
        }
    }

    /** What the server answers, once it has the whole request. */
    @FunctionalInterface
    interface Answer {
        void answer(FrameWriter out, HpackEncoder hpack) throws Exception;
    }

    private final List<Call> calls = new CopyOnWriteArrayList<>();
    /** The server's reader of the last connection, for an answer that reads more. */
    private final java.util.concurrent.atomic.AtomicReference<FrameReader> serverIn =
            new java.util.concurrent.atomic.AtomicReference<>();

    /** Thrown by an {@link Answer} to have its server close the connection. */
    private static final class Closing extends IOException {
        private static final long serialVersionUID = 1L;
    }

    /** An h2c server that reads one call on stream 1, then answers it so, then waits. */
    private TestSupport.RawServer server(Answer answer) {
        TestSupport.RawServer s = TestSupport.rawServer(socket -> {
            // (So that no read of this server waits without end.)
            socket.setSoTimeout(60_000);
            FrameReader in = new FrameReader(new BufferedInputStream(socket.getInputStream()));
            FrameWriter out = new FrameWriter(new BufferedOutputStream(socket.getOutputStream()));
            in.readClientPreface();
            out.writeSettings(Map.of());
            out.flush();
            HpackDecoder decoder = new HpackDecoder();
            List<HeaderField> fields = null;
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            while (true) {
                Frame f = in.readFrame();
                if (f == null) return; // the check went away
                if (f instanceof Frame.Headers h) fields = decoder.decode(h.streamId(), h.fieldBlock());
                if (f instanceof Frame.Data d) {
                    body.write(d.data());
                    if (d.endStream()) break;
                }
            }
            calls.add(new Call(fields, body.toByteArray()));
            serverIn.set(in);
            try {
                answer.answer(out, new HpackEncoder());
            } catch (Closing e) {
                return;
            }
            out.flush();
            done.await();
        });
        closing.add(s);
        return s;
    }

    private static List<HeaderField> head(String... nameValues) {
        List<HeaderField> fields = new ArrayList<>();
        for (int i = 0; i < nameValues.length; i += 2) fields.add(new HeaderField(nameValues[i], nameValues[i + 1]));
        return fields;
    }

    /** {@code :status} 200, gRPC's content type; then a message of {@code response}; then {@code grpc-status}. */
    private static Answer answering(byte[] response, String grpcStatus) {
        return (out, hpack) -> {
            out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc")), false);
            byte[] framed = GrpcHealth.frame(response);
            out.writeData(1, framed, 0, framed.length, false);
            out.writeHeaders(1, hpack.encode(head("grpc-status", grpcStatus)), true);
        };
    }

    /** {@code HealthCheckResponse { status }}. */
    private static byte[] status(int status) {
        return new byte[] {0x08, (byte) status};
    }

    private String check(TestSupport.RawServer s, String serviceName) throws IOException {
        return check(s, serviceName, System.nanoTime() + TimeUnit.SECONDS.toNanos(30));
    }

    private String check(TestSupport.RawServer s, String serviceName, long deadline) throws IOException {
        try (Socket socket = new Socket(s.address().getAddress(), s.port())) {
            socket.setSoTimeout(30_000);
            return GrpcHealth.check(socket, "members.test:50051", "http", serviceName, deadline);
        }
    }

    @Test
    void aServingServerPassesAndTheCallIsGrpcsHealthCheck() throws Exception {
        TestSupport.RawServer s = server(answering(status(1), "0"));
        assertNull(check(s, "pkg.Service"));
        Call call = calls.getFirst();
        assertEquals("POST", call.get(":method"));
        assertEquals("http", call.get(":scheme"));
        assertEquals("/grpc.health.v1.Health/Check", call.get(":path"));
        assertEquals("members.test:50051", call.get(":authority"));
        assertEquals("application/grpc", call.get("content-type"));
        assertEquals("trailers", call.get("te"));
        assertEquals(HealthProbes.USER_AGENT, call.get("user-agent"));
        // The prefix (not compressed, 13 bytes), then field 1, length-delimited: "pkg.Service".
        assertEquals("000000000d0a0b706b672e53657276696365", HexFormat.of().formatHex(call.body()));
    }

    /** The next frame that is not an acknowledgement. */
    private static Frame next(FrameReader in) throws IOException {
        while (true) {
            Frame f = in.readFrame();
            if (f == null) throw new IOException("the check went away");
            if (!(f instanceof Frame.Settings s && s.ack())) return f;
        }
    }

    /** Fails unless the check has nothing to send by now: a PING's answer comes next. */
    private static void nothingYet(FrameReader in, FrameWriter out) throws IOException {
        out.writePing(false, 7);
        out.flush();
        Frame f = next(in);
        if (!(f instanceof Frame.Ping p) || !p.ack()) throw new IOException("sent too early: " + f);
    }

    /** What the server's SETTINGS say is kept to: no stream at first, no header table, and no more DATA than it gives window for. */
    @Test
    void theServersSettingsAreKeptTo() throws Exception {
        List<String> log = new CopyOnWriteArrayList<>();
        TestSupport.RawServer s = TestSupport.rawServer(socket -> {
            try {
                socket.setSoTimeout(20_000);
                FrameReader in = new FrameReader(new BufferedInputStream(socket.getInputStream()));
                FrameWriter out = new FrameWriter(new BufferedOutputStream(socket.getOutputStream()));
                out.writeSettings(Map.of(Http2Settings.MAX_CONCURRENT_STREAMS, 0L, Http2Settings.HEADER_TABLE_SIZE, 0L,
                        Http2Settings.INITIAL_WINDOW_SIZE, 10L));
                out.flush();
                in.readClientPreface();
                next(in); // its SETTINGS
                nothingYet(in, out);
                out.writeSettings(Map.of(Http2Settings.MAX_CONCURRENT_STREAMS, 1L, Http2Settings.INITIAL_WINDOW_SIZE, 0L));
                out.flush();
                HpackDecoder decoder = new HpackDecoder();
                decoder.setMaxHeaderTableSize(0);
                Frame.Headers head = (Frame.Headers) next(in);
                log.add(decoder.decode(1, head.fieldBlock()).getFirst().value() + " " + head.endStream());
                nothingYet(in, out);
                for (int window : new int[] {5, 100}) {
                    if (window == 5) out.writeSettings(Map.of(Http2Settings.INITIAL_WINDOW_SIZE, 5L));
                    else out.writeWindowUpdate(1, window);
                    out.flush();
                    Frame.Data d = (Frame.Data) next(in);
                    log.add(HexFormat.of().formatHex(d.data()) + " " + d.endStream());
                    nothingYet(in, out);
                }
                answering(status(1), "0").answer(out, new HpackEncoder());
                out.flush();
            } catch (IOException | RuntimeException e) {
                log.add(e.toString());
                throw e;
            }
            done.await();
        });
        closing.add(s);
        try {
            assertNull(check(s, "pkg.Service"));
        } finally {
            assertEquals(List.of("POST false", "000000000d false", "0a0b706b672e53657276696365 true"), log);
        }
    }

    @Test
    void withoutAServiceNameItAsksAboutTheWholeServer() throws Exception {
        TestSupport.RawServer s = server(answering(status(1), "0"));
        assertNull(check(s, null));
        assertEquals("0000000000", HexFormat.of().formatHex(calls.getFirst().body()));
    }

    @Test
    void everyOtherServingStatusFails() throws Exception {
        assertEquals("NOT_SERVING", check(server(answering(status(2), "0")), null));
        assertEquals("SERVICE_UNKNOWN", check(server(answering(status(3), "0")), null));
        assertEquals("UNKNOWN", check(server(answering(status(0), "0")), null));
        assertEquals("UNKNOWN", check(server(answering(new byte[0], "0")), null), "no status: its default");
        assertEquals("serving status 7", check(server(answering(status(7), "0")), null));
    }

    @Test
    void aGrpcStatusOtherThanZeroFailsEvenWithServing() throws Exception {
        assertEquals("grpc-status 12", check(server(answering(status(1), "12")), null));
        // Trailers-only, as a server without the health service answers.
        TestSupport.RawServer s = server((out, hpack) -> out.writeHeaders(1, hpack.encode(head(":status", "200",
                "content-type", "application/grpc", "grpc-status", "12", "grpc-message", "unimplemented")), true));
        assertEquals("grpc-status 12: unimplemented", check(s, null));
        assertEquals("grpc-status 00", check(server(answering(status(1), "00")), null), "only the literal 0 is OK");
        // An error's details with no error: contradictory, so no SERVING.
        TestSupport.RawServer details = server((out, hpack) -> {
            out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc")), false);
            byte[] framed = GrpcHealth.frame(status(1));
            out.writeData(1, framed, 0, framed.length, false);
            out.writeHeaders(1, hpack.encode(head("grpc-status", "0", "grpc-status-details-bin", "CAA")), true);
        });
        assertEquals("grpc-status 0 with grpc-status-details-bin", check(details, null));
        // So in the head the trailers follow.
        TestSupport.RawServer inTheHead = server((out, hpack) -> {
            out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc",
                    "grpc-status-details-bin", "CAA")), false);
            byte[] framed = GrpcHealth.frame(status(1));
            out.writeData(1, framed, 0, framed.length, false);
            out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
        });
        assertEquals("grpc-status 0 with grpc-status-details-bin", check(inTheHead, null));
        // And in a trailers-only head.
        assertEquals("grpc-status 0 with grpc-status-details-bin", check(server((out, hpack) -> out.writeHeaders(1,
                hpack.encode(head(":status", "200", "content-type", "application/grpc", "grpc-status", "0",
                        "grpc-status-details-bin", "CAA")), true)), null));
        // Empty details are none, in the head and in the trailers.
        TestSupport.RawServer empty = server((out, hpack) -> {
            out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc",
                    "grpc-status-details-bin", "")), false);
            byte[] framed = GrpcHealth.frame(status(1));
            out.writeData(1, framed, 0, framed.length, false);
            out.writeHeaders(1, hpack.encode(head("grpc-status", "0", "grpc-status-details-bin", "")), true);
        });
        assertNull(check(empty, null));
    }

    /**
     * One grpc-status, in the trailers (or a trailers-only head), of digits: a status in a head the
     * trailers follow, two in the trailers, or a signed one fails, whatever comes after.
     */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource(delimiter = '|', value = {
        "head|a grpc-status in a head the trailers follow",
        "twice|more than one grpc-status",
        "twice in a trailers-only head|more than one grpc-status",
        "+0|a malformed grpc-status",
        "-0|a malformed grpc-status"})
    void aGrpcStatusIsOneZeroInTheTrailers(String how, String why) throws Exception {
        TestSupport.RawServer s = server((out, hpack) -> {
            byte[] one = GrpcHealth.frame(status(1));
            switch (how) {
                case "head" -> {
                    out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc",
                            "grpc-status", "0")), false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
                }
                case "twice" -> {
                    out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc")), false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0", "grpc-status", "14")), true);
                }
                case "twice in a trailers-only head" -> out.writeHeaders(1, hpack.encode(head(":status", "200",
                        "content-type", "application/grpc", "grpc-status", "14", "grpc-status", "0")), true);
                default -> answering(status(1), how).answer(out, hpack);
            }
        });
        IOException e = assertThrows(IOException.class, () -> check(s, null));
        assertTrue(e.getMessage().contains(why), e.getMessage());
    }

    @Test
    void aStatusOtherThan200OrAnotherContentTypeFails() throws Exception {
        assertEquals("status 503", check(server((out, hpack) ->
                out.writeHeaders(1, hpack.encode(head(":status", "503")), true)), null));
        assertEquals("content-type text/plain", check(server((out, hpack) ->
                out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "text/plain")), true)), null));
        assertEquals("content-type none", check(server((out, hpack) ->
                out.writeHeaders(1, hpack.encode(head(":status", "200", "grpc-status", "0")), true)), null));
    }

    @Test
    void anInterimAnswerComesBeforeTheHead() throws Exception {
        TestSupport.RawServer s = server((out, hpack) -> {
            out.writeHeaders(1, hpack.encode(head(":status", "103")), false);
            answering(status(1), "0").answer(out, hpack);
        });
        assertNull(check(s, null));
    }

    @Test
    void theGrpcContentTypeMayHaveASuffixOrParameters() {
        assertTrue(GrpcHealth.grpcContentType("application/grpc"));
        assertTrue(GrpcHealth.grpcContentType("application/grpc+proto"));
        assertTrue(GrpcHealth.grpcContentType("Application/GRPC;charset=utf-8"));
        assertTrue(!GrpcHealth.grpcContentType("application/grpcx"));
        assertTrue(!GrpcHealth.grpcContentType("application/grpc-web"));
        assertTrue(!GrpcHealth.grpcContentType(null));
        assertTrue(!GrpcHealth.grpcContentType("application/grpc+proto, text/plain"), "two values in one field");
        assertTrue(!GrpcHealth.grpcContentType("application/grpc,"));
        assertTrue(!GrpcHealth.grpcContentType("application/grpc, text/plain"));
        assertTrue(!GrpcHealth.grpcContentType("application/grpc;a=b, x/y"));
        // A comma in a quoted parameter value is the parameter's (RFC 9110 section 5.6.6).
        assertTrue(GrpcHealth.grpcContentType("application/grpc+proto;foo=\"a,b\""));
        // An escaped quote does not end the quoted string; the comma after its end does join another.
        assertTrue(GrpcHealth.grpcContentType("application/grpc;foo=\"a\\\",b\""));
        assertTrue(!GrpcHealth.grpcContentType("application/grpc;foo=\"a\\\\\",b"));
    }

    /** Answers that are not a well-formed one: a failure of the check, as a broken connection's. */
    @ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource(delimiter = '|', value = {
        "no trailers|ended without trailers",
        "no grpc-status|no grpc-status",
        "malformed grpc-status|a malformed grpc-status",
        "compressed|is compressed",
        "unknown flag|unknown flag 2",
        "two messages|more than one message",
        "cut short|cut short",
        "no message|no whole message",
        "data first|DATA before the answer's head",
        "reset|reset the stream (INTERNAL_ERROR)",
        "goaway|sent GOAWAY",
        "trailers go on|trailers that do not end the stream",
        "interim ends|an interim answer ended the stream",
        "no status|missing :status",
        "malformed status|invalid :status 2x0",
        "two :status|duplicate :status",
        "grpc-status in an interim answer|a grpc-status in an interim answer",
        "two content-types|more than one content-type",
        "pseudo-header in trailers|pseudo-header field :status in trailers",
        "longer than content-length|more than content-length 3",
        "shorter than content-length|content-length is 9",
        "closed|''"})
    void aMalformedAnswerFails(String how, String why) throws Exception {
        TestSupport.RawServer s = server((out, hpack) -> {
            // (Encoded with an encoder of its own: an answer that does not send it leaves this one's table as it was.)
            byte[] head = new HpackEncoder().encode(head(":status", "200", "content-type", "application/grpc"));
            byte[] one = GrpcHealth.frame(status(1));
            switch (how) {
                case "no trailers" -> {
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, one.length, true);
                }
                case "no grpc-status" -> {
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-message", "fine")), true);
                }
                case "malformed grpc-status" -> answering(status(1), "OK").answer(out, hpack);
                case "unknown flag" -> {
                    one[0] = 2;
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
                }
                case "no message" -> {
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, 4, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
                }
                case "grpc-status in an interim answer" -> {
                    out.writeHeaders(1, hpack.encode(head(":status", "100", "grpc-status", "0")), false);
                    answering(status(1), "0").answer(out, hpack);
                }
                case "two content-types" -> {
                    out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc",
                            "content-type", "text/plain")), false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
                }
                case "two :status" -> out.writeHeaders(1, hpack.encode(head(":status", "200", ":status", "200",
                        "content-type", "application/grpc", "grpc-status", "0")), true);
                case "pseudo-header in trailers" -> {
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head(":status", "200", "grpc-status", "0")), true);
                }
                case "longer than content-length", "shorter than content-length" -> {
                    out.writeHeaders(1, new HpackEncoder().encode(head(":status", "200", "content-type",
                            "application/grpc", "content-length", how.startsWith("longer") ? "3" : "9")), false);
                    out.writeData(1, one, 0, one.length, false);
                    // (Past its content-length, the answer fails at once: no trailers need come.)
                    if (how.startsWith("shorter")) out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
                }
                case "interim ends" -> out.writeHeaders(1, hpack.encode(head(":status", "100")), true);
                case "no status" -> out.writeHeaders(1, hpack.encode(head("content-type", "application/grpc")), true);
                case "malformed status" -> out.writeHeaders(1, hpack.encode(head(":status", "2x0")), true);
                case "compressed" -> {
                    one[0] = 1;
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
                }
                case "two messages" -> {
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
                }
                case "cut short" -> {
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, one.length - 1, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
                }
                case "data first" -> out.writeData(1, one, 0, one.length, false);
                case "reset" -> {
                    out.writeHeaders(1, head, false);
                    out.writeRstStream(1, ErrorCode.INTERNAL_ERROR);
                }
                case "goaway" -> out.writeGoAway(0, ErrorCode.NO_ERROR, new byte[0]);
                case "trailers go on" -> {
                    out.writeHeaders(1, head, false);
                    out.writeData(1, one, 0, one.length, false);
                    out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), false);
                }
                case "closed" -> {
                    out.writeHeaders(1, head, false);
                    out.flush();
                    throw new Closing();
                }
                default -> throw new AssertionError(how);
            }
        });
        IOException e = assertThrows(IOException.class, () -> check(s, null));
        assertTrue(e.getMessage().contains(why), e.getMessage());
    }

    /** A GOAWAY that lets the check's stream finish is no failure. */
    @Test
    void aGoAwayAfterTheStreamIsNoFailure() throws Exception {
        TestSupport.RawServer s = server((out, hpack) -> {
            out.writeGoAway(1, ErrorCode.NO_ERROR, new byte[0]);
            answering(status(1), "0").answer(out, hpack);
        });
        assertNull(check(s, null));
    }

    /** At most so much of the answer's messages is read, though the server may send more. */
    @ParameterizedTest
    @ValueSource(ints = {0, 1})
    void theMessagesBudgetIsExact(int over) throws Exception {
        int length = HealthProbes.MAX_GRPC_MESSAGE - 5 + over;
        // Field 2 (unknown, skipped), length-delimited, to fill the budget; then the status.
        ByteArrayOutputStream message = new ByteArrayOutputStream();
        message.write(0x12);
        int pad = length - 1 - 2 - 2;
        message.write(0x80 | (pad & 0x7f));
        message.write(pad >>> 7);
        message.writeBytes(new byte[pad]);
        message.writeBytes(status(1));
        assertEquals(length, message.size());
        TestSupport.RawServer s = server((out, hpack) -> {
            out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc")), false);
            byte[] framed = GrpcHealth.frame(message.toByteArray());
            for (int at = 0; at < framed.length; at += 1000) {
                out.writeData(1, framed, at, Math.min(1000, framed.length - at), false);
            }
            out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
        });
        if (over == 0) {
            assertNull(check(s, null));
        } else {
            IOException e = assertThrows(IOException.class, () -> check(s, null));
            assertTrue(e.getMessage().contains("longer than " + HealthProbes.MAX_GRPC_MESSAGE), e.getMessage());
        }
    }

    /** A server that sends frames without end is cut off after so many bytes of them. */
    @Test
    void atMostSoManyBytesOfFramesAreRead() throws Exception {
        AtomicLong sent = new AtomicLong();
        TestSupport.RawServer s = server((out, hpack) -> {
            // (The check's answers to the PINGs are read, or each side would wait for the other to read.)
            FrameReader in = serverIn.get();
            Thread.ofVirtual().start(() -> {
                try {
                    while (in.readFrame() != null) { }
                } catch (IOException e) {
                    // the check went away
                }
            });
            try {
                while (true) {
                    out.writePing(false, 7);
                    out.flush();
                    sent.addAndGet(17);
                }
            } catch (IOException e) {
                // the check went away
            }
        });
        IOException e = assertThrows(IOException.class, () -> check(s, null));
        assertTrue(e.getMessage().contains("more than " + HealthProbes.MAX_GRPC_READ + " bytes"), e.getMessage());
    }

    /** Frames of types the codec does not know count in what is read too. */
    @Test
    void framesOfUnknownTypesCountInWhatIsRead() throws Exception {
        TestSupport.RawServer s = server((out, hpack) -> {
            try {
                while (true) {
                    out.writeFrame(new Frame.Unknown(0xfa, 0, 0, new byte[64]));
                    out.flush();
                }
            } catch (IOException e) {
                // the check went away
            }
        });
        IOException e = assertThrows(IOException.class, () -> check(s, null));
        assertTrue(e.getMessage().contains("more than " + HealthProbes.MAX_GRPC_READ + " bytes"), e.getMessage());
    }

    /** Padding counts against the window the check never opens, though it is no message. */
    @Test
    void paddedDataPastTheWindowFails() throws Exception {
        TestSupport.RawServer s = server((out, hpack) -> {
            out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc")), false);
            // 256 bytes of window each (the Pad Length octet and 255 of padding), no data: 256 * 256 is 65,536.
            for (int i = 0; i < 256; i++) out.writeFrame(new Frame.Data(1, new byte[0], false, 256));
            answering(status(1), "0").answer(out, hpack);
        });
        IOException e = assertThrows(IOException.class, () -> check(s, null));
        assertTrue(e.getMessage().contains("flow-control window of 65535"), e.getMessage());
        TestSupport.RawServer within = server((out, hpack) -> {
            out.writeHeaders(1, hpack.encode(head(":status", "200", "content-type", "application/grpc")), false);
            // The whole window, the message included: 255 * 256 + 7 + 248.
            for (int i = 0; i < 255; i++) out.writeFrame(new Frame.Data(1, new byte[0], false, 256));
            byte[] framed = GrpcHealth.frame(status(1));
            out.writeFrame(new Frame.Data(1, framed, false, 256 - 1 - framed.length));
            out.writeHeaders(1, hpack.encode(head("grpc-status", "0")), true);
        });
        assertNull(check(within, null));
    }

    /** A PING is answered with its own data, so a server that waits for the answer answers in turn. */
    @Test
    void aPingIsAnswered() throws Exception {
        List<Long> acks = new CopyOnWriteArrayList<>();
        TestSupport.RawServer s = server((out, hpack) -> {
            out.writePing(false, 0x1122334455667788L);
            out.flush();
            while (acks.isEmpty()) {
                Frame f = serverIn.get().readFrame();
                if (f == null) return; // the check went away
                if (f instanceof Frame.Ping p && p.ack()) acks.add(p.opaqueData());
            }
            answering(status(1), "0").answer(out, hpack);
        });
        assertNull(check(s, null));
        assertEquals(List.of(0x1122334455667788L), acks);
    }

    /** The server's first frame is its SETTINGS (RFC 9113 section 3.4). */
    @Test
    void theServersFirstFrameIsItsSettings() throws Exception {
        TestSupport.RawServer s = TestSupport.rawServer(socket -> {
            FrameReader in = new FrameReader(new BufferedInputStream(socket.getInputStream()));
            FrameWriter out = new FrameWriter(new BufferedOutputStream(socket.getOutputStream()));
            in.readClientPreface();
            out.writePing(false, 1);
            out.writeSettings(Map.of());
            out.flush();
            done.await();
        });
        closing.add(s);
        IOException e = assertThrows(IOException.class, () -> check(s, null));
        assertTrue(e.getMessage().contains("first frame is not its SETTINGS"), e.getMessage());
    }

    /** No frame is read once the deadline has passed: the check times out. */
    @Test
    void noFrameIsReadOnceTheDeadlineHasPassed() throws Exception {
        TestSupport.RawServer s = server(answering(status(1), "0"));
        assertThrows(SocketTimeoutException.class, () -> check(s, null, System.nanoTime()));
    }

    @Test
    void theServingStatusIsReadAsProtobufReadsIt() throws Exception {
        assertEquals(1, GrpcHealth.servingStatus(status(1)));
        assertEquals(0, GrpcHealth.servingStatus(new byte[0]));
        assertEquals(2, GrpcHealth.servingStatus(new byte[] {0x08, 0x01, 0x08, 0x02}), "the last one");
        // Unknown fields of each wire type skipped: varint, 64-bit, length-delimited, 32-bit.
        assertEquals(1, GrpcHealth.servingStatus(HexFormat.of().parseHex(
                "10ff01" + "19" + "0102030405060708" + "2203616263" + "2d01020304" + "0801")));
        // A field number over two bytes of varint.
        assertEquals(3, GrpcHealth.servingStatus(HexFormat.of().parseHex("f8070508" + "03")));
        // A negative enum value, ten bytes of varint: its low 32 bits.
        assertEquals(-1, GrpcHealth.servingStatus(HexFormat.of().parseHex("08ffffffffffffffffff01")));
        for (String bad : List.of("08", "0880", "1a05616263", "19010203", "2d0102", "0b", "0c", "0e", "0f", "00",
                "08ffffffffffffffffffff01")) {
            assertThrows(IOException.class, () -> GrpcHealth.servingStatus(HexFormat.of().parseHex(bad)), bad);
        }
        // The tenth byte of a varint holds the 64th bit alone: 1 plus 2 << 63 is no SERVING.
        assertThrows(IOException.class, () -> GrpcHealth.servingStatus(HexFormat.of().parseHex("0881808080808080808002")));
        assertEquals(0, GrpcHealth.servingStatus(HexFormat.of().parseHex("0880808080808080808001")),
                "2^63: its low 32 bits");
        assertEquals("NOT_SERVING", GrpcHealth.statusName(2));
        assertEquals("serving status -1", GrpcHealth.statusName(-1));
    }

    /**
     * A length-delimited field's length is judged as the 64-bit number it is: negative (as -11,
     * F5 FF FF FF FF FF FF FF FF 01, which rewound the cursor without end) or past the end fails at
     * once.
     */
    @ParameterizedTest
    @ValueSource(strings = {"12f5ffffffffffffffff01", "12ffffffffffffffffff01", "1280808080808080808001",
        "12ffffffff0f", "12808080800808", "120301", "12ffffffff07"})
    void aLengthNegativeOrPastTheEndFails(String hex) {
        IOException e = assertThrows(IOException.class, () -> GrpcHealth.servingStatus(HexFormat.of().parseHex(hex)));
        assertTrue(e.getMessage().contains("length") || e.getMessage().contains("cut short"), e.getMessage());
    }

    @Test
    void theRequestIsHealthCheckRequestBehindItsPrefix() throws Exception {
        assertArrayEquals(new byte[0], GrpcHealth.request(null));
        assertArrayEquals(new byte[0], GrpcHealth.request(""));
        assertEquals("0a0161", HexFormat.of().formatHex(GrpcHealth.request("a")));
        String longName = "s".repeat(200);
        byte[] encoded = GrpcHealth.request(longName);
        assertEquals("0ac801", HexFormat.of().formatHex(encoded, 0, 3), "a length of two bytes of varint");
        assertEquals(longName, new String(encoded, 3, 200, StandardCharsets.US_ASCII));
        assertArrayEquals(status(1), GrpcHealth.unframe(GrpcHealth.frame(status(1))));
        assertEquals("0000000304", HexFormat.of().formatHex(GrpcHealth.frame(new byte[0x0304]), 0, 5));
    }

    /**
     * An h2c member behind a TLS chained proxy: the socket is the proxy's TLS, whose ALPN is not the
     * member's, and the check passes.
     */
    @Test
    void anH2cMemberBehindATlsChainedProxyIsChecked() throws Exception {
        TestSupport.RawServer s = server(answering(status(1), "0"));
        org.microproxy.tls.SelfSignedSslContextSource tls = new org.microproxy.tls.SelfSignedSslContextSource();
        HttpProxyServer chained = TestBootstrap.bootstrap().withPort(0).withSslContextSource(tls).start();
        closing.add(chained::abort);
        javax.net.ssl.SSLContext trusting = org.microproxy.tls.SslContexts.trusting(tls.getCertificate());
        org.microproxy.ChainedProxy encrypted = new org.microproxy.ChainedProxyAdapter() {
            @Override
            public java.net.InetSocketAddress getChainedProxyAddress() {
                return chained.getListenAddress();
            }

            @Override
            public boolean requiresEncryption() {
                return true;
            }

            @Override
            public javax.net.ssl.SSLContext getSslContext() {
                return trusting;
            }
        };
        HttpProxyServer started = TestBootstrap.bootstrap().withPort(0)
                .withChainProxyManager((request, queue, details) -> queue.add(encrypted)).start();
        closing.add(started::abort);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) started;
        HealthProbes.Dial dial = HealthProbes.Dial.of(server, new ReverseProxyMode("h2c", "127.0.0.1", s.port()));
        assertNull(HealthProbes.grpc(server, dial, null, null, System.nanoTime() + TimeUnit.SECONDS.toNanos(30)));
        assertEquals(1, calls.size());
    }

    /** Through {@link HealthProbes}: an h2c member, with its own {@code :authority} unless told. */
    @Test
    void anH2cMemberIsCheckedWithItsAuthority() throws Exception {
        TestSupport.RawServer s = server(answering(status(1), "0"));
        HttpProxyServer started = TestBootstrap.bootstrap().withPort(0).start();
        closing.add(started::abort);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) started;
        HealthProbes.Dial dial = HealthProbes.Dial.of(server, new ReverseProxyMode("h2c", "127.0.0.1", s.port()));
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        assertNull(HealthProbes.grpc(server, dial, "pkg.Service", null, deadline));
        assertNull(HealthProbes.grpc(server, dial, null, "other.test", deadline));
        assertEquals(List.of("127.0.0.1:" + s.port(), "other.test"),
                calls.stream().map(c -> c.get(":authority")).toList());
        assertEquals(List.of("http", "http"), calls.stream().map(c -> c.get(":scheme")).toList(), "h2c is http");
        assertThrows(IllegalArgumentException.class, () -> HealthProbes.grpc(server,
                HealthProbes.Dial.of(server, new ReverseProxyMode("http", "127.0.0.1", s.port())), null, null,
                deadline), "plain http is no HTTP/2");
    }
}
