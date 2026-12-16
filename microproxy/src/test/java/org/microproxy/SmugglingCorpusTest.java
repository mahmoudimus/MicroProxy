package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.github.mahmoudimus.quic.QuicStream;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * Request and response smuggling corpus. Each malformed message is sent to the proxy over a raw
 * HTTP/1.1 socket, over HTTP/2 (cleartext, prior knowledge) and over HTTP/3, with a strict
 * {@link RecordingOrigin} behind it. A message must be rejected (an error status, a stream reset
 * or a closed connection, and nothing forwarded) or normalized (forwarded as the one request it
 * unambiguously is). A benign request on a fresh connection, and on the same client connection
 * when it is still open, must then get its own answer: the proxy's pooled connection to the origin
 * must not have been left desynchronized.
 *
 * <p>The origin parses every request as strictly as RFC 9112 allows, and is not forgiving: a
 * request it cannot parse is recorded as {@code ERROR}, which fails the case even when the
 * message was "normalized".
 */
@Timeout(value = 300, unit = TimeUnit.SECONDS)
class SmugglingCorpusTest {

    private enum Verdict { REJECT, NORMALIZE, EITHER }

    private static final String SMUGGLED = "GET /smuggled HTTP/1.1\r\nHost: h\r\n\r\n";

    private RecordingOrigin origin;
    private HttpProxyServer proxy;
    private boolean started;
    private SelfSignedSslContextSource tls;
    private HttpProxyServer reverse;

    @BeforeEach
    void start() {
        started = true;
        origin = new RecordingOrigin();
        proxy = TestBootstrap.bootstrap().withPort(0).withProxyAlias("corpus").withHttp2Cleartext(true)
                .withSharedServerConnectionPool(true).start();
    }

    @AfterEach
    void stop() throws IOException {
        if (!started) return;
        started = false;
        if (reverse != null) reverse.abort();
        proxy.abort();
        origin.close();
    }

    // ---------------------------------------------------------------------------------------
    // What the origin saw

    private static boolean ours(RecordingOrigin.Seen s) {
        return s.target().startsWith("/warm") || s.target().startsWith("/benign");
    }

    /** The requests of the case itself: not the warm-up or benign ones, not a request cut short. */
    private List<String> forwarded(int mark) {
        List<String> out = new ArrayList<>();
        for (RecordingOrigin.Seen s : origin.since(mark)) {
            if (s.method().equals("TRUNCATED") || ours(s)) continue;
            out.add(s.summary());
        }
        return out;
    }

    /** Why a case fails, or null. */
    private static String judge(Verdict verdict, List<String> expected, boolean answered2xx, String observed,
            List<String> forwarded, String benign) {
        boolean ok = switch (verdict) {
            case REJECT -> !answered2xx && forwarded.isEmpty();
            case NORMALIZE -> answered2xx && forwarded.equals(expected);
            case EITHER -> answered2xx ? forwarded.equals(expected) : forwarded.isEmpty();
        };
        if (benign != null) return benign + " [" + observed + ", origin saw " + forwarded + "]";
        return ok ? null : "expected " + verdict + (expected.isEmpty() ? "" : " " + expected) + " but " + observed
                + ", origin saw " + forwarded;
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/1.1 over a raw socket

    private final class Conn implements AutoCloseable {
        final Socket socket;
        final InputStream in;

        Conn() throws IOException {
            socket = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
            socket.setSoTimeout(5_000);
            in = new BufferedInputStream(socket.getInputStream());
        }

        /** Sends {@code raw} and reads the final response; status 0 if the connection closed, -1 if it timed out. */
        Reply send(String raw) {
            try {
                socket.getOutputStream().write(raw.replace("%O%", origin.authority()).getBytes(StandardCharsets.ISO_8859_1));
                socket.getOutputStream().flush();
                return read();
            } catch (SocketTimeoutException e) {
                return new Reply(-1, "", false);
            } catch (IOException e) {
                return new Reply(0, "", false);
            } catch (NumberFormatException | IndexOutOfBoundsException e) {
                // framing the proxy sent that a client cannot read
                return new Reply(0, "unreadable response: " + e.getMessage(), true);
            }
        }

        Reply read() throws IOException {
            while (true) {
                String head = TestSupport.readUntil(in, "\r\n\r\n");
                if (!head.endsWith("\r\n\r\n")) return new Reply(0, head, false);
                String[] lines = head.split("\r\n");
                int status = Integer.parseInt(lines[0].split(" ")[1]);
                long length = -1;
                boolean chunked = false;
                boolean close = false;
                for (int i = 1; i < lines.length; i++) {
                    String l = lines[i].toLowerCase(Locale.ROOT);
                    if (l.startsWith("content-length:")) length = Long.parseLong(l.substring(15).strip());
                    if (l.startsWith("transfer-encoding:") && l.contains("chunked")) chunked = true;
                    if (l.startsWith("connection:") && l.contains("close")) close = true;
                }
                if (status / 100 == 1) continue;
                ByteArrayOutputStream body = new ByteArrayOutputStream();
                if (status == 204 || status == 304) {
                    // no body
                } else if (chunked) {
                    while (true) {
                        int size = Integer.parseInt(TestSupport.readUntil(in, "\r\n").strip().split(";")[0], 16);
                        if (size == 0) {
                            TestSupport.readUntil(in, "\r\n");
                            break;
                        }
                        body.write(in.readNBytes(size));
                        TestSupport.readUntil(in, "\r\n");
                    }
                } else if (length >= 0) {
                    body.write(in.readNBytes((int) length));
                } else {
                    body.write(in.readAllBytes());
                    close = true;
                }
                return new Reply(status, body.toString(StandardCharsets.ISO_8859_1), close);
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private record Reply(int status, String body, boolean closes) {
        boolean is2xx() {
            return status / 100 == 2;
        }

        String describe() {
            return status == 0 ? "the connection closed" : status == -1 ? "no answer" : "status " + status;
        }
    }

    private static String get(String target) {
        return "GET http://%O%" + target + " HTTP/1.1\r\nHost: %O%\r\n\r\n";
    }

    /** The warm-up request that leaves a pooled connection to the origin. */
    private void warm() throws IOException {
        try (Conn c = new Conn()) {
            Reply r = c.send(get("/warm"));
            assertEquals("ok:/warm", r.body(), "warm-up: " + r);
        }
    }

    /** Null when a fresh connection gets its own answer, else why not. */
    private String benignOnFreshConnection() throws IOException {
        try (Conn c = new Conn()) {
            Reply r = c.send(get("/benign-c"));
            if (r.status() != 200 || !r.body().equals("ok:/benign-c")) {
                return "a benign request on a fresh connection got " + r.describe() + " " + quote(r.body());
            }
        }
        return null;
    }

    private static String quote(String s) {
        return "'" + s.replace("\r", "\\r").replace("\n", "\\n") + "'";
    }

    private static String post(String headers, String body) {
        return "POST http://%O%/x HTTP/1.1\r\nHost: %O%\r\n" + headers + "\r\n" + body;
    }

    private record H1Case(String name, String request, Verdict verdict, List<String> forwarded) {
        H1Case(String name, String request, Verdict verdict, String... forwarded) {
            this(name, request, verdict, List.of(forwarded));
        }
    }

    private static List<H1Case> h1Cases() {
        List<H1Case> c = new ArrayList<>();
        String chunkedHello = "5\r\nhello\r\n0\r\n\r\n";
        // Content-Length and Transfer-Encoding conflicts (RFC 9112 section 6.3)
        c.add(new H1Case("cl_te_both", post("Content-Length: 4\r\nTransfer-Encoding: chunked\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_cl_both", post("Transfer-Encoding: chunked\r\nContent-Length: 4\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_two_lines_differ", post("Content-Length: 4\r\nContent-Length: 5\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_list_differ", post("Content-Length: 4, 5\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_two_lines_same", post("Content-Length: 4\r\nContent-Length: 4\r\n", "abcd"), Verdict.NORMALIZE, "POST /x body=abcd"));
        c.add(new H1Case("cl_list_same", post("Content-Length: 4, 4\r\n", "abcd"), Verdict.NORMALIZE, "POST /x body=abcd"));
        c.add(new H1Case("cl_plus", post("Content-Length: +4\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_minus", post("Content-Length: -4\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_hex", post("Content-Length: 0x4\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_decimal_point", post("Content-Length: 4.0\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_empty", post("Content-Length:\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_overflow", post("Content-Length: 99999999999999999999\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_space_before_colon", post("Content-Length : 4\r\n", "abcd" + SMUGGLED), Verdict.REJECT));
        // Transfer-Encoding values
        c.add(new H1Case("te_gzip_only", post("Transfer-Encoding: gzip\r\n", chunkedHello), Verdict.REJECT));
        c.add(new H1Case("te_chunked_not_last", post("Transfer-Encoding: chunked, identity\r\n", chunkedHello), Verdict.REJECT));
        c.add(new H1Case("te_chunked_then_gzip_lines", post("Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n", chunkedHello), Verdict.REJECT));
        c.add(new H1Case("te_chunked_twice", post("Transfer-Encoding: chunked, chunked\r\n", chunkedHello), Verdict.REJECT));
        c.add(new H1Case("te_two_chunked_lines", post("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", chunkedHello), Verdict.REJECT));
        c.add(new H1Case("te_space_before_colon", post("Transfer-Encoding : chunked\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_vertical_tab", post("Transfer-Encoding: \u000bchunked\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_form_feed", post("Transfer-Encoding: \u000cchunked\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_trailing_vertical_tab", post("Transfer-Encoding: chunked\u000b\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_nul", post("Transfer-Encoding: chunked\u0000\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_xchunked", post("Transfer-Encoding: xchunked\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_chunkedx", post("Transfer-Encoding: chunkedx\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_quoted", post("Transfer-Encoding: \"chunked\"\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_empty", post("Transfer-Encoding:\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_http10", "POST http://%O%/x HTTP/1.0\r\nHost: %O%\r\nTransfer-Encoding: chunked\r\n\r\n" + chunkedHello + SMUGGLED, Verdict.REJECT));
        c.add(new H1Case("te_tab_ows", post("Transfer-Encoding:\tchunked\r\n", chunkedHello), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("te_mixed_case", post("Transfer-Encoding: ChUnKeD\r\n", chunkedHello), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("te_mixed_case_name", post("tRaNsFeR-eNcOdInG: chunked\r\n", chunkedHello), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("te_identity_chunked", post("Transfer-Encoding: identity, chunked\r\n", chunkedHello), Verdict.EITHER, "POST /x body=hello"));
        c.add(new H1Case("te_gzip_chunked", post("Transfer-Encoding: gzip, chunked\r\n", chunkedHello), Verdict.EITHER, "POST /x body=hello"));
        // List forms: one number or coding, whatever else is on the line, sent on as exactly that
        c.add(new H1Case("cl_trailing_comma", post("Content-Length: 5,\r\n", "hello"), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("cl_leading_comma", post("Content-Length: ,5\r\n", "hello"), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("cl_then_empty_list_line", post("Content-Length: 5\r\nContent-Length: ,\r\n", "hello"), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("cl_empty_list_then_number_line", post("Content-Length: ,\r\nContent-Length: 5\r\n", "hello"), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("cl_only_commas", post("Content-Length: ,\r\n", "hello" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_only_commas_and_space", post("Content-Length: , ,\r\n", "hello" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("te_trailing_comma", post("Transfer-Encoding: chunked,\r\n", chunkedHello), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("te_leading_comma", post("Transfer-Encoding: ,chunked\r\n", chunkedHello), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("te_then_empty_list_line", post("Transfer-Encoding: chunked\r\nTransfer-Encoding: ,\r\n", chunkedHello), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("te_only_commas", post("Transfer-Encoding: ,\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("cl_te_list_forms", post("Content-Length: 5,\r\nTransfer-Encoding: chunked,\r\n", chunkedHello + SMUGGLED), Verdict.REJECT));
        // Chunk sizes, extensions and terminators
        c.add(new H1Case("chunk_size_17_digits", post("Transfer-Encoding: chunked\r\n", "10000000000000000\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_size_16_digits_max", post("Transfer-Encoding: chunked\r\n", "ffffffffffffffff\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_size_wraps_to_5", post("Transfer-Encoding: chunked\r\n", "10000000000000005\r\nhello\r\n0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("chunk_size_plus", post("Transfer-Encoding: chunked\r\n", "+5\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_size_minus", post("Transfer-Encoding: chunked\r\n", "-5\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_size_0x", post("Transfer-Encoding: chunked\r\n", "0x5\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_size_leading_space", post("Transfer-Encoding: chunked\r\n", " 5\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_size_empty", post("Transfer-Encoding: chunked\r\n", "\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_extension", post("Transfer-Encoding: chunked\r\n", "5;name=value\r\nhello\r\n0\r\n\r\n"), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("chunk_extension_after_space", post("Transfer-Encoding: chunked\r\n", "5 ;name=value\r\nhello\r\n0\r\n\r\n"), Verdict.EITHER, "POST /x body=hello"));
        c.add(new H1Case("chunk_extension_bare_cr", post("Transfer-Encoding: chunked\r\n", "5;a=b\rX\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_extension_bare_lf", post("Transfer-Encoding: chunked\r\n", "5;a=b\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_data_longer_than_size", post("Transfer-Encoding: chunked\r\n", "3\r\nhello\r\n0\r\n\r\n"), Verdict.REJECT));
        c.add(new H1Case("chunk_trailer_framing_fields", post("Transfer-Encoding: chunked\r\n", "5\r\nhello\r\n0\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"),
                Verdict.EITHER, "POST /x body=hello"));
        // Line endings, whitespace and folding
        c.add(new H1Case("bare_lf_everywhere", "POST http://%O%/x HTTP/1.1\nHost: %O%\nContent-Length: 4\n\nabcd" + SMUGGLED, Verdict.REJECT));
        c.add(new H1Case("bare_lf_in_header", post("X-A: 1\nTransfer-Encoding: chunked\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("bare_cr_in_header", post("X-A: 1\rTransfer-Encoding: chunked\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("nul_in_value", post("X-A: a\u0000b\r\n", ""), Verdict.REJECT));
        c.add(new H1Case("obs_fold", post("X-A: 1\r\n Transfer-Encoding: chunked\r\n", "0\r\n\r\n" + SMUGGLED), Verdict.REJECT));
        c.add(new H1Case("obs_fold_tab", post("X-A: 1\r\n\tContent-Length: 0\r\n", ""), Verdict.REJECT));
        c.add(new H1Case("space_before_colon", post("X-A : 1\r\n", ""), Verdict.REJECT));
        c.add(new H1Case("tab_before_colon", post("X-A\t: 1\r\n", ""), Verdict.REJECT));
        c.add(new H1Case("name_with_paren", post("X(A): 1\r\n", ""), Verdict.REJECT));
        c.add(new H1Case("name_empty", post(": 1\r\n", ""), Verdict.REJECT));
        c.add(new H1Case("no_colon", post("X-A\r\n", ""), Verdict.REJECT));
        // Bodies where none is expected, and Expect
        c.add(new H1Case("get_with_body", "GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nContent-Length: 5\r\n\r\nhello", Verdict.NORMALIZE, "GET /x body=hello"));
        c.add(new H1Case("get_with_smuggled_body", "GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nContent-Length: " + SMUGGLED.length() + "\r\n\r\n" + SMUGGLED,
                Verdict.NORMALIZE, "GET /x body=" + SMUGGLED));
        c.add(new H1Case("get_with_chunked_body", "GET http://%O%/x HTTP/1.1\r\nHost: %O%\r\nTransfer-Encoding: chunked\r\n\r\n" + chunkedHello, Verdict.NORMALIZE, "GET /x body=hello"));
        c.add(new H1Case("expect_continue_with_body", post("Expect: 100-continue\r\nContent-Length: 5\r\n", "hello"), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("expect_continue_chunked", post("Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n", chunkedHello), Verdict.NORMALIZE, "POST /x body=hello"));
        c.add(new H1Case("expect_unknown", post("Expect: bogus\r\nContent-Length: 5\r\n", "hello"), Verdict.EITHER, "POST /x body=hello"));
        c.add(new H1Case("expect_continue_http10", "POST http://%O%/x HTTP/1.0\r\nHost: %O%\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello",
                Verdict.EITHER, "POST /x body=hello"));
        return c;
    }

    @Test
    void http1RequestsAreRejectedOrNormalized() throws Exception {
        runHttp1(false);
    }

    /** The same cases against an origin that reads the first element of a list, and lets chunked win. */
    @Test
    void http1RequestsAreRejectedOrNormalizedForALenientOrigin() throws Exception {
        runHttp1(true);
    }

    private void runHttp1(boolean lenient) throws Exception {
        origin.lenient = lenient;
        List<String> failures = new ArrayList<>();
        for (H1Case c : h1Cases()) {
            warm();
            int mark = origin.mark();
            String benign = null;
            Reply reply;
            try (Conn b = new Conn()) {
                reply = b.send(c.request());
                if (reply.status() > 0 && !reply.closes()) {
                    Reply again = b.send(get("/benign-b"));
                    if (again.status() > 0 && !(again.status() == 200 && again.body().equals("ok:/benign-b"))
                            && !again.closes()) {
                        benign = "a benign request on the same connection got " + again.describe() + " " + quote(again.body());
                    }
                }
            }
            String fresh = benignOnFreshConnection();
            if (benign == null) benign = fresh;
            List<String> forwarded = forwarded(mark);
            String observed = reply.describe();
            System.out.println("CORPUS h1" + (lenient ? "-lenient " : " ") + c.name() + ": " + observed + ", origin saw " + forwarded
                    + (benign == null ? "" : ", DESYNC: " + benign));
            String why = judge(c.verdict(), c.forwarded(), reply.is2xx(), observed, forwarded, benign);
            if (why != null) failures.add(c.name() + ": " + why);
        }
        assertEquals(List.of(), failures, "HTTP/1.1 corpus failures" + (lenient ? " (lenient origin)" : ""));
    }

    // ---------------------------------------------------------------------------------------
    // Responses from the origin

    /** @param noReuse whether the next request must go to a new connection (the response itself made this one unsafe) */
    private record ResponseCase(String name, String raw, boolean noReuse) {
        ResponseCase(String name, String raw) {
            this(name, raw, false);
        }
    }

    private static final String POISON = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON";

    private static List<ResponseCase> responseCases() {
        List<ResponseCase> c = new ArrayList<>();
        c.add(new ResponseCase("cl_and_te", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("te_and_cl", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nok\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("cl_and_te_nothing_follows",
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", true));
        c.add(new ResponseCase("te_and_cl_nothing_follows",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 40\r\n\r\n2\r\nok\r\n0\r\n\r\n", true));
        c.add(new ResponseCase("cl_trailing_comma", "HTTP/1.1 200 OK\r\nContent-Length: 2,\r\n\r\nok" + POISON));
        c.add(new ResponseCase("cl_leading_comma", "HTTP/1.1 200 OK\r\nContent-Length: ,2\r\n\r\nok" + POISON));
        c.add(new ResponseCase("cl_only_commas", "HTTP/1.1 200 OK\r\nContent-Length: ,\r\n\r\nok" + POISON));
        c.add(new ResponseCase("cl_then_empty_list_line", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: ,\r\n\r\nok" + POISON));
        c.add(new ResponseCase("te_trailing_comma", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\n\r\n2\r\nok\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("te_then_empty_list_line", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: ,\r\n\r\n2\r\nok\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("cl_two_lines_differ", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 8\r\n\r\nok" + POISON));
        c.add(new ResponseCase("cl_list_differ", "HTTP/1.1 200 OK\r\nContent-Length: 2, 8\r\n\r\nok" + POISON));
        c.add(new ResponseCase("cl_plus", "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok" + POISON));
        c.add(new ResponseCase("te_space_before_colon", "HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("te_chunked_not_last", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n2\r\nok\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("te_chunked_twice", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("te_vertical_tab", "HTTP/1.1 200 OK\r\nTransfer-Encoding: \u000bchunked\r\nContent-Length: 2\r\n\r\nok" + POISON));
        c.add(new ResponseCase("chunk_size_overflow", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000002\r\nok\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("chunk_data_longer", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nokay\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("bare_lf_head", "HTTP/1.1 200 OK\nContent-Length: 2\n\nok" + POISON));
        c.add(new ResponseCase("bare_lf_hides_length", "HTTP/1.1 200 OK\r\nX-A: 1\nContent-Length: 2\r\nContent-Length: 40\r\n\r\nok" + POISON));
        c.add(new ResponseCase("obs_fold", "HTTP/1.1 200 OK\r\nX-A: 1\r\n Content-Length: 40\r\nContent-Length: 2\r\n\r\nok" + POISON));
        c.add(new ResponseCase("extra_bytes_after_body", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" + POISON));
        c.add(new ResponseCase("extra_bytes_after_chunked_body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n" + POISON));
        c.add(new ResponseCase("extra_bytes_after_empty_204", "HTTP/1.1 204 No Content\r\n\r\n" + POISON));
        c.add(new ResponseCase("extra_bytes_after_head_like_304", "HTTP/1.1 304 Not Modified\r\nContent-Length: 40\r\n\r\n" + POISON));
        c.add(new ResponseCase("extra_bytes_after_interim", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" + POISON));
        return c;
    }

    @Test
    void responsesFromADesynchronizedOriginDoNotPoisonLaterRequests() throws Exception {
        List<String> failures = new ArrayList<>();
        for (ResponseCase c : responseCases()) {
            // A proxy and origin of its own, so that one case's leftovers cannot show up in the next.
            stop();
            start();
            String target = "/r-" + c.name();
            origin.script(target, c.raw());
            warm();
            int mark = origin.mark();
            try (Conn b = new Conn()) {
                Reply reply = b.send(get(target));
                String sameConnection = null;
                if (reply.status() > 0 && !reply.closes()) {
                    Reply again = b.send(get("/benign-b"));
                    if (again.status() > 0 && again.body().contains("POISON")) {
                        sameConnection = "a benign request on the same connection got " + quote(again.body());
                    }
                }
                String fresh = benignOnFreshConnection();
                String second = fresh == null ? benignOnFreshConnection() : null;
                String bad = sameConnection != null ? sameConnection : fresh != null ? fresh : second;
                boolean poisonedFirst = reply.body().contains("POISON");
                System.out.println("CORPUS response " + c.name() + ": the client got " + reply.describe() + " " + quote(reply.body())
                        + (bad == null ? "" : ", DESYNC: " + bad));
                if (bad != null) failures.add(c.name() + ": " + bad);
                if (poisonedFirst) failures.add(c.name() + ": the answer to the request itself carried the poison");
            }
            for (String f : forwarded(mark)) {
                if (f.startsWith("ERROR")) failures.add(c.name() + ": the origin could not parse what the proxy sent: " + f);
            }
            if (c.noReuse()) {
                List<RecordingOrigin.Seen> seen = origin.since(mark);
                int answered = seen.stream().filter(x -> x.target().equals(target)).findFirst().orElseThrow().connection();
                for (RecordingOrigin.Seen x : seen) {
                    if (x.target().startsWith("/benign") && x.connection() == answered) {
                        failures.add(c.name() + ": " + x.target() + " was sent down the connection the response made unsafe");
                    }
                }
            }
        }
        assertEquals(List.of(), failures, "response corpus failures");
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/2

    private record H2Case(String name, Function<H2TestClient, List<io.github.mahmoudimus.http2.HeaderField>> fields,
            byte[] body, boolean data, Verdict verdict, List<String> forwarded) {
        H2Case(String name, Function<H2TestClient, List<io.github.mahmoudimus.http2.HeaderField>> fields, Verdict verdict,
                String... forwarded) {
            this(name, fields, null, false, verdict, List.of(forwarded));
        }

        H2Case withBody(String body) {
            return new H2Case(name, fields, body.getBytes(StandardCharsets.ISO_8859_1), true, verdict, forwarded);
        }
    }

    private static io.github.mahmoudimus.http2.HeaderField f2(String name, String value) {
        return new io.github.mahmoudimus.http2.HeaderField(name, value);
    }

    private static Function<H2TestClient, List<io.github.mahmoudimus.http2.HeaderField>> get2(String... extra) {
        return h2 -> h2.request("GET", "/x", extra);
    }

    private static Function<H2TestClient, List<io.github.mahmoudimus.http2.HeaderField>> post2(String... extra) {
        return h2 -> h2.request("POST", "/x", extra);
    }

    /** The request's header list, built by hand: {@code method}, {@code path}, then each of {@code more}. */
    private static Function<H2TestClient, List<io.github.mahmoudimus.http2.HeaderField>> list2(
            Function<H2TestClient, List<io.github.mahmoudimus.http2.HeaderField>> base,
            java.util.function.Consumer<List<io.github.mahmoudimus.http2.HeaderField>> edit) {
        return h2 -> {
            List<io.github.mahmoudimus.http2.HeaderField> l = new ArrayList<>(base.apply(h2));
            edit.accept(l);
            return l;
        };
    }

    private static List<H2Case> h2Cases() {
        List<H2Case> c = new ArrayList<>();
        // Connection-specific fields (RFC 9113 section 8.2.2)
        c.add(new H2Case("connection", get2("connection", "keep-alive"), Verdict.REJECT));
        c.add(new H2Case("connection_close", get2("connection", "close"), Verdict.REJECT));
        c.add(new H2Case("keep_alive", get2("keep-alive", "timeout=5"), Verdict.REJECT));
        c.add(new H2Case("proxy_connection", get2("proxy-connection", "keep-alive"), Verdict.REJECT));
        c.add(new H2Case("transfer_encoding_chunked", post2("transfer-encoding", "chunked"), Verdict.REJECT));
        c.add(new H2Case("transfer_encoding_identity", post2("transfer-encoding", "identity"), Verdict.REJECT));
        c.add(new H2Case("upgrade", get2("upgrade", "websocket"), Verdict.REJECT));
        c.add(new H2Case("te_gzip", get2("te", "gzip"), Verdict.REJECT));
        c.add(new H2Case("te_trailers_and_gzip", get2("te", "trailers, gzip"), Verdict.REJECT));
        c.add(new H2Case("te_chunked", get2("te", "chunked"), Verdict.REJECT));
        c.add(new H2Case("te_trailers", get2("te", "trailers"), Verdict.NORMALIZE, "GET /x"));
        // Names and values
        c.add(new H2Case("value_cr", get2("x-a", "a\rb"), Verdict.REJECT));
        c.add(new H2Case("value_lf", get2("x-a", "a\nb"), Verdict.REJECT));
        c.add(new H2Case("value_crlf_injects_header", get2("x-a", "a\r\ntransfer-encoding: chunked"), Verdict.REJECT));
        c.add(new H2Case("value_nul", get2("x-a", "a\u0000b"), Verdict.REJECT));
        c.add(new H2Case("value_leading_space", get2("x-a", " a"), Verdict.REJECT));
        c.add(new H2Case("value_trailing_tab", get2("x-a", "a\t"), Verdict.REJECT));
        c.add(new H2Case("name_crlf", get2("x-a\r\nx-b", "c"), Verdict.REJECT));
        c.add(new H2Case("name_nul", get2("x-a\u0000", "c"), Verdict.REJECT));
        c.add(new H2Case("name_uppercase", get2("X-A", "c"), Verdict.REJECT));
        c.add(new H2Case("name_colon", get2("x:a", "c"), Verdict.REJECT));
        c.add(new H2Case("name_space", get2("x a", "c"), Verdict.REJECT));
        c.add(new H2Case("name_empty", get2("", "c"), Verdict.REJECT));
        c.add(new H2Case("name_paren", get2("x(a)", "c"), Verdict.REJECT));
        c.add(new H2Case("name_del", get2("x\u007fa", "c"), Verdict.REJECT));
        // Pseudo-headers
        c.add(new H2Case("path_space", h2 -> h2.request("GET", "/x y"), Verdict.REJECT));
        c.add(new H2Case("path_http_version", h2 -> h2.request("GET", "/x HTTP/1.1"), Verdict.REJECT));
        c.add(new H2Case("path_smuggled_request_line", h2 -> h2.request("GET", "/x HTTP/1.1 GET /smuggled"), Verdict.REJECT));
        c.add(new H2Case("path_tab", h2 -> h2.request("GET", "/x\ty"), Verdict.REJECT));
        c.add(new H2Case("path_empty", h2 -> h2.request("GET", ""), Verdict.REJECT));
        c.add(new H2Case("path_no_slash", h2 -> h2.request("GET", "x"), Verdict.REJECT));
        c.add(new H2Case("path_asterisk_get", h2 -> h2.request("GET", "*"), Verdict.REJECT));
        c.add(new H2Case("path_crlf", h2 -> h2.request("GET", "/x\r\nx-a: b"), Verdict.REJECT));
        c.add(new H2Case("path_nul", h2 -> h2.request("GET", "/x\u0000y"), Verdict.REJECT));
        c.add(new H2Case("path_fragment", h2 -> h2.request("GET", "/x#y"), Verdict.EITHER, "GET /x#y"));
        c.add(new H2Case("duplicate_path", list2(get2(), l -> l.add(f2(":path", "/y"))), Verdict.REJECT));
        c.add(new H2Case("duplicate_method", list2(get2(), l -> l.add(f2(":method", "POST"))), Verdict.REJECT));
        c.add(new H2Case("duplicate_scheme", list2(get2(), l -> l.add(f2(":scheme", "https"))), Verdict.REJECT));
        c.add(new H2Case("duplicate_authority", list2(get2(), l -> l.add(f2(":authority", "evil.example"))), Verdict.REJECT));
        c.add(new H2Case("pseudo_after_regular", h2 -> {
            List<io.github.mahmoudimus.http2.HeaderField> l = new ArrayList<>(h2.request("GET", "/x", "x-a", "1"));
            l.add(f2(":path", "/y"));
            return l;
        }, Verdict.REJECT));
        c.add(new H2Case("unknown_pseudo", list2(get2(), l -> l.add(2, f2(":foo", "bar"))), Verdict.REJECT));
        c.add(new H2Case("response_pseudo_in_request", list2(get2(), l -> l.add(2, f2(":status", "200"))), Verdict.REJECT));
        c.add(new H2Case("method_with_space", h2 -> h2.request("GET /smuggled", "/x"), Verdict.REJECT));
        c.add(new H2Case("method_with_crlf", h2 -> h2.request("GET\r\nX-A: b", "/x"), Verdict.REJECT));
        c.add(new H2Case("method_empty", h2 -> h2.request("", "/x"), Verdict.REJECT));
        c.add(new H2Case("missing_path", list2(get2(), l -> l.removeIf(h -> h.name().equals(":path"))), Verdict.REJECT));
        c.add(new H2Case("missing_method", list2(get2(), l -> l.removeIf(h -> h.name().equals(":method"))), Verdict.REJECT));
        c.add(new H2Case("missing_scheme", list2(get2(), l -> l.removeIf(h -> h.name().equals(":scheme"))), Verdict.REJECT));
        c.add(new H2Case("connect_with_path", h2 -> List.of(f2(":method", "CONNECT"), f2(":authority", h2.authority), f2(":path", "/x")), Verdict.REJECT));
        c.add(new H2Case("authority_with_space", h2 -> List.of(f2(":method", "GET"), f2(":scheme", "http"), f2(":authority", "a b"),
                f2(":path", "/x")), Verdict.REJECT));
        c.add(new H2Case("connect_authority_with_space", h2 -> List.of(f2(":method", "CONNECT"), f2(":authority", "a b:443")), Verdict.REJECT));
        c.add(new H2Case("connect_with_scheme", h2 -> List.of(f2(":method", "CONNECT"), f2(":scheme", "http"), f2(":authority", h2.authority)), Verdict.REJECT));
        // Content-Length against the DATA frames
        c.add(new H2Case("content_length_ok", post2("content-length", "5"), Verdict.NORMALIZE, "POST /x body=hello").withBody("hello"));
        c.add(new H2Case("get_headers_end_stream_with_content_length", get2("content-length", "5"), Verdict.REJECT));
        c.add(new H2Case("post_headers_end_stream_with_content_length", post2("content-length", "5"), Verdict.REJECT));
        c.add(new H2Case("headers_end_stream_with_content_length_zero", post2("content-length", "0"), Verdict.NORMALIZE, "POST /x"));
        c.add(new H2Case("content_length_less_than_data", post2("content-length", "3"), Verdict.REJECT).withBody("hello" + SMUGGLED));
        c.add(new H2Case("content_length_more_than_data", post2("content-length", "50"), Verdict.REJECT).withBody("hello"));
        c.add(new H2Case("content_length_differ", post2("content-length", "5", "content-length", "6"), Verdict.REJECT).withBody("hello"));
        c.add(new H2Case("content_length_list_differ", post2("content-length", "5, 6"), Verdict.REJECT).withBody("hello"));
        c.add(new H2Case("content_length_list_same", post2("content-length", "5, 5"), Verdict.EITHER, "POST /x body=hello").withBody("hello"));
        c.add(new H2Case("content_length_plus", post2("content-length", "+5"), Verdict.REJECT).withBody("hello"));
        c.add(new H2Case("content_length_negative", post2("content-length", "-5"), Verdict.REJECT).withBody("hello"));
        c.add(new H2Case("content_length_hex", post2("content-length", "0x5"), Verdict.REJECT).withBody("hello"));
        c.add(new H2Case("content_length_empty", post2("content-length", ""), Verdict.REJECT).withBody("hello"));
        return c;
    }

    private H2TestClient h2() throws IOException {
        return H2TestClient.cleartext(proxy.getListenAddress(), origin.authority()).handshake();
    }

    /** Null when a fresh HTTP/2 connection gets its own answer. */
    private String benignOverH2() {
        try (H2TestClient h2 = h2()) {
            h2.get(1, "/benign-c");
            H2TestClient.Response r = h2.response(1);
            if (r.reset() != null || r.status() != 200 || !r.text().equals("ok:/benign-c")) {
                return "a benign request on a fresh HTTP/2 connection got " + r.status() + " " + quote(r.text())
                        + (r.reset() == null ? "" : " reset " + r.reset());
            }
            return null;
        } catch (IOException e) {
            return "a benign request on a fresh HTTP/2 connection failed: " + e;
        }
    }

    @Test
    void http2RequestsAreRejectedOrNormalized() throws Exception {
        List<String> failures = new ArrayList<>();
        for (H2Case c : h2Cases()) {
            warm();
            int mark = origin.mark();
            String observed;
            boolean ok2xx = false;
            String desync = null;
            try (H2TestClient h2 = h2()) {
                try {
                    h2.headers(3, c.fields().apply(h2), !c.data());
                    if (c.data()) h2.data(3, c.body(), true);
                    H2TestClient.Response r = h2.response(3);
                    if (r.reset() != null) {
                        observed = "stream reset " + r.reset();
                    } else {
                        observed = "status " + r.status();
                        ok2xx = r.status() / 100 == 2;
                    }
                } catch (IllegalArgumentException e) {
                    observed = "the test client could not encode it: " + e.getMessage();
                } catch (IOException e) {
                    observed = "connection closed (" + e.getMessage() + ")";
                }
                try {
                    h2.get(5, "/benign-b");
                    H2TestClient.Response again = h2.response(5);
                    if (again.reset() == null && !(again.status() == 200 && again.text().equals("ok:/benign-b"))) {
                        desync = "a benign request on the same connection got " + again.status() + " " + quote(again.text());
                    }
                } catch (IOException e) {
                    // closed, which is a legitimate answer to a connection-level error
                }
            }
            if (desync == null) desync = benignOverH2();
            List<String> forwarded = forwarded(mark);
            System.out.println("CORPUS h2 " + c.name() + ": " + observed + ", origin saw " + forwarded
                    + (desync == null ? "" : ", DESYNC: " + desync));
            String why = judge(c.verdict(), c.forwarded(), ok2xx, observed, forwarded, desync);
            if (why != null) failures.add(c.name() + ": " + why);
            if (c.verdict() == Verdict.REJECT && observed.startsWith("connection closed")) {
                failures.add(c.name() + ": one malformed request closed the whole connection (" + observed + ")");
            }
        }
        assertEquals(List.of(), failures, "HTTP/2 corpus failures");
    }

    // ---------------------------------------------------------------------------------------
    // HTTP/3, through a reverse proxy to the same origin

    private record H3Case(String name,
            Function<H3TestClient, List<io.github.mahmoudimus.http3.HeaderField>> fields, byte[] body, boolean data,
            Verdict verdict, List<String> forwarded) {
        H3Case(String name, Function<H3TestClient, List<io.github.mahmoudimus.http3.HeaderField>> fields, Verdict verdict,
                String... forwarded) {
            this(name, fields, null, false, verdict, List.of(forwarded));
        }

        H3Case withBody(String body) {
            return new H3Case(name, fields, body.getBytes(StandardCharsets.ISO_8859_1), true, verdict, forwarded);
        }
    }

    private static io.github.mahmoudimus.http3.HeaderField f3(String name, String value) {
        return new io.github.mahmoudimus.http3.HeaderField(name, value);
    }

    private static List<io.github.mahmoudimus.http3.HeaderField> extra3(String... extra) {
        List<io.github.mahmoudimus.http3.HeaderField> l = new ArrayList<>();
        for (int i = 0; i < extra.length; i += 2) l.add(f3(extra[i], extra[i + 1]));
        return l;
    }

    private static Function<H3TestClient, List<io.github.mahmoudimus.http3.HeaderField>> get3(String... extra) {
        return c -> c.head("GET", "/x", extra3(extra));
    }

    private static Function<H3TestClient, List<io.github.mahmoudimus.http3.HeaderField>> post3(String... extra) {
        return c -> c.head("POST", "/x", extra3(extra));
    }

    private static Function<H3TestClient, List<io.github.mahmoudimus.http3.HeaderField>> list3(
            Function<H3TestClient, List<io.github.mahmoudimus.http3.HeaderField>> base,
            java.util.function.Consumer<List<io.github.mahmoudimus.http3.HeaderField>> edit) {
        return c -> {
            List<io.github.mahmoudimus.http3.HeaderField> l = new ArrayList<>(base.apply(c));
            edit.accept(l);
            return l;
        };
    }

    private static List<H3Case> h3Cases() {
        List<H3Case> c = new ArrayList<>();
        c.add(new H3Case("connection", get3("connection", "keep-alive"), Verdict.REJECT));
        c.add(new H3Case("connection_close", get3("connection", "close"), Verdict.REJECT));
        c.add(new H3Case("keep_alive", get3("keep-alive", "timeout=5"), Verdict.REJECT));
        c.add(new H3Case("proxy_connection", get3("proxy-connection", "keep-alive"), Verdict.REJECT));
        c.add(new H3Case("transfer_encoding_chunked", post3("transfer-encoding", "chunked"), Verdict.REJECT));
        c.add(new H3Case("upgrade", get3("upgrade", "websocket"), Verdict.REJECT));
        c.add(new H3Case("te_gzip", get3("te", "gzip"), Verdict.REJECT));
        c.add(new H3Case("te_trailers_and_gzip", get3("te", "trailers, gzip"), Verdict.REJECT));
        c.add(new H3Case("te_trailers", get3("te", "trailers"), Verdict.NORMALIZE, "GET /x"));
        c.add(new H3Case("value_cr", get3("x-a", "a\rb"), Verdict.REJECT));
        c.add(new H3Case("value_lf", get3("x-a", "a\nb"), Verdict.REJECT));
        c.add(new H3Case("value_crlf_injects_header", get3("x-a", "a\r\ntransfer-encoding: chunked"), Verdict.REJECT));
        c.add(new H3Case("value_nul", get3("x-a", "a\u0000b"), Verdict.REJECT));
        c.add(new H3Case("name_crlf", get3("x-a\r\nx-b", "c"), Verdict.REJECT));
        c.add(new H3Case("name_nul", get3("x-a\u0000", "c"), Verdict.REJECT));
        c.add(new H3Case("name_uppercase", get3("X-A", "c"), Verdict.REJECT));
        c.add(new H3Case("name_colon", get3("x:a", "c"), Verdict.REJECT));
        c.add(new H3Case("name_space", get3("x a", "c"), Verdict.REJECT));
        c.add(new H3Case("name_empty", get3("", "c"), Verdict.REJECT));
        c.add(new H3Case("path_space", c3 -> c3.head("GET", "/x y", List.of()), Verdict.REJECT));
        c.add(new H3Case("path_http_version", c3 -> c3.head("GET", "/x HTTP/1.1", List.of()), Verdict.REJECT));
        c.add(new H3Case("path_smuggled_request_line", c3 -> c3.head("GET", "/x HTTP/1.1 GET /smuggled", List.of()), Verdict.REJECT));
        c.add(new H3Case("path_tab", c3 -> c3.head("GET", "/x\ty", List.of()), Verdict.REJECT));
        c.add(new H3Case("path_empty", c3 -> c3.head("GET", "", List.of()), Verdict.REJECT));
        c.add(new H3Case("path_no_slash", c3 -> c3.head("GET", "x", List.of()), Verdict.REJECT));
        c.add(new H3Case("path_crlf", c3 -> c3.head("GET", "/x\r\nx-a: b", List.of()), Verdict.REJECT));
        c.add(new H3Case("path_nul", c3 -> c3.head("GET", "/x\u0000y", List.of()), Verdict.REJECT));
        c.add(new H3Case("duplicate_path", list3(get3(), l -> l.add(f3(":path", "/y"))), Verdict.REJECT));
        c.add(new H3Case("duplicate_method", list3(get3(), l -> l.add(f3(":method", "POST"))), Verdict.REJECT));
        c.add(new H3Case("duplicate_authority", list3(get3(), l -> l.add(f3(":authority", "evil.example"))), Verdict.REJECT));
        c.add(new H3Case("pseudo_after_regular", c3 -> {
            List<io.github.mahmoudimus.http3.HeaderField> l = new ArrayList<>(c3.head("GET", "/x", extra3("x-a", "1")));
            l.add(f3(":path", "/y"));
            return l;
        }, Verdict.REJECT));
        c.add(new H3Case("unknown_pseudo", list3(get3(), l -> l.add(2, f3(":foo", "bar"))), Verdict.REJECT));
        c.add(new H3Case("response_pseudo_in_request", list3(get3(), l -> l.add(2, f3(":status", "200"))), Verdict.REJECT));
        c.add(new H3Case("method_with_space", c3 -> c3.head("GET /smuggled", "/x", List.of()), Verdict.REJECT));
        c.add(new H3Case("method_with_crlf", c3 -> c3.head("GET\r\nX-A: b", "/x", List.of()), Verdict.REJECT));
        c.add(new H3Case("method_empty", c3 -> c3.head("", "/x", List.of()), Verdict.REJECT));
        c.add(new H3Case("missing_path", list3(get3(), l -> l.removeIf(h -> h.name().equals(":path"))), Verdict.REJECT));
        c.add(new H3Case("missing_scheme", list3(get3(), l -> l.removeIf(h -> h.name().equals(":scheme"))), Verdict.REJECT));
        c.add(new H3Case("connect_with_path", c3 -> List.of(f3(":method", "CONNECT"), f3(":authority", "127.0.0.1:1"), f3(":path", "/x")), Verdict.REJECT));
        c.add(new H3Case("content_length_ok", post3("content-length", "5"), Verdict.NORMALIZE, "POST /x body=hello").withBody("hello"));
        c.add(new H3Case("get_headers_end_stream_with_content_length", get3("content-length", "5"), Verdict.REJECT));
        c.add(new H3Case("post_headers_end_stream_with_content_length", post3("content-length", "5"), Verdict.REJECT));
        c.add(new H3Case("headers_end_stream_with_content_length_zero", post3("content-length", "0"), Verdict.NORMALIZE, "POST /x"));
        c.add(new H3Case("content_length_less_than_data", post3("content-length", "3"), Verdict.REJECT).withBody("hello" + SMUGGLED));
        c.add(new H3Case("content_length_more_than_data", post3("content-length", "50"), Verdict.REJECT).withBody("hello"));
        c.add(new H3Case("content_length_differ", post3("content-length", "5", "content-length", "6"), Verdict.REJECT).withBody("hello"));
        c.add(new H3Case("content_length_list_differ", post3("content-length", "5, 6"), Verdict.REJECT).withBody("hello"));
        c.add(new H3Case("content_length_list_same", post3("content-length", "5, 5"), Verdict.EITHER, "POST /x body=hello").withBody("hello"));
        c.add(new H3Case("content_length_plus", post3("content-length", "+5"), Verdict.REJECT).withBody("hello"));
        c.add(new H3Case("content_length_negative", post3("content-length", "-5"), Verdict.REJECT).withBody("hello"));
        return c;
    }

    private H3TestClient h3() throws IOException {
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, reverse.getListenAddress().getPort());
        return H3TestClient.connect(address, "localhost", tls.getCertificate(), new H3TestClient.Options());
    }

    @Test
    void http3RequestsAreRejectedOrNormalized() throws Exception {
        tls = new SelfSignedSslContextSource();
        reverse = TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://" + origin.authority())
                .withSslContextSource(tls).withHttp3(true).withSharedServerConnectionPool(true).start();
        List<String> failures = new ArrayList<>();
        for (H3Case c : h3Cases()) {
            warmThrough(reverse);
            int mark = origin.mark();
            String observed;
            boolean ok2xx = false;
            String desync = null;
            try (H3TestClient client = h3()) {
                try {
                    QuicStream s = client.send(c.fields().apply(client), !c.data());
                    if (c.data()) {
                        new io.github.mahmoudimus.http3.Http3FrameWriter(s.getOutputStream()).writeData(c.body(), 0, c.body().length);
                        s.getOutputStream().close();
                    }
                    H3TestClient.Response r = client.readResponse(s);
                    observed = "status " + r.status();
                    ok2xx = r.status() / 100 == 2;
                } catch (io.github.mahmoudimus.quic.QuicStreamException e) {
                    observed = "stream reset 0x" + Long.toHexString(e.errorCode());
                } catch (IllegalArgumentException e) {
                    observed = "the test client could not encode it: " + e.getMessage();
                } catch (IOException e) {
                    observed = "connection closed (" + e.getMessage() + ")";
                }
                try {
                    H3TestClient.Response again = client.get("/benign-b");
                    if (!(again.status() == 200 && again.text().equals("ok:/benign-b"))) {
                        desync = "a benign request on the same connection got " + again.status() + " " + quote(again.text());
                    }
                } catch (IOException e) {
                    // closed, which is a legitimate answer to a connection-level error
                }
            }
            if (desync == null) {
                try (H3TestClient client = h3()) {
                    H3TestClient.Response r = client.get("/benign-c");
                    if (!(r.status() == 200 && r.text().equals("ok:/benign-c"))) {
                        desync = "a benign request on a fresh HTTP/3 connection got " + r.status() + " " + quote(r.text());
                    }
                } catch (IOException e) {
                    desync = "a benign request on a fresh HTTP/3 connection failed: " + e;
                }
            }
            List<String> forwarded = forwarded(mark);
            System.out.println("CORPUS h3 " + c.name() + ": " + observed + ", origin saw " + forwarded
                    + (desync == null ? "" : ", DESYNC: " + desync));
            String why = judge(c.verdict(), c.forwarded(), ok2xx, observed, forwarded, desync);
            if (why != null) failures.add(c.name() + ": " + why);
            if (c.verdict() == Verdict.REJECT && observed.startsWith("connection closed")) {
                failures.add(c.name() + ": one malformed request closed the whole connection (" + observed + ")");
            }
        }
        assertEquals(List.of(), failures, "HTTP/3 corpus failures");
    }

    private void warmThrough(HttpProxyServer ignored) throws IOException {
        try (H3TestClient client = h3()) {
            assertEquals("ok:/warm", client.get("/warm").text(), "warm-up");
        }
    }
}
