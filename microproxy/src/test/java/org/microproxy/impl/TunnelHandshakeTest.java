package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpHeaders;

class TunnelHandshakeTest {

    private static final String TOKEN = "s3cr3t-T0ken_value.~+/==";

    /** An empty HTTP/2 SETTINGS frame: length 0, type 4, flags 0, stream 0. */
    private static final byte[] SETTINGS = {0, 0, 0, 4, 0, 0, 0, 0, 0};

    private static final String VALID = "GET /.well-known/microproxy-tunnel HTTP/1.1\r\n"
            + "Host: relay.example.com\r\n"
            + "Connection: Upgrade\r\n"
            + "Upgrade: microproxy-tunnel/1\r\n"
            + "Authorization: Bearer " + TOKEN + "\r\n"
            + "MicroProxy-Backend: notebooks\r\n"
            + "\r\n";

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static TunnelHandshake.Head read(String head) throws IOException {
        return TunnelHandshake.readRequest(new ByteArrayInputStream(ascii(head)), TunnelHandshake.MAX_HEAD_BYTES);
    }

    private static int refusal(String head) {
        return assertThrows(HttpParseException.class, () -> read(head)).status().code();
    }

    /** {@link #VALID} with {@code from} replaced by {@code to}. */
    private static String with(String from, String to) {
        assertTrue(VALID.contains(from), from);
        return VALID.replace(from, to);
    }

    /** Counts the bytes read through it, to show what a reader consumed. */
    private static final class CountingInput extends FilterInputStream {
        long count;

        CountingInput(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            int b = super.read();
            if (b >= 0) count++;
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int n = super.read(b, off, len);
            if (n > 0) count += n;
            return n;
        }
    }

    @Test
    void roundTripsTheRequestAndTheAccept() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        TunnelHandshake.writeRequest(wire, "relay.example.com", TunnelHandshake.PATH, "notebooks", TOKEN);
        assertEquals(VALID, wire.toString(StandardCharsets.ISO_8859_1));

        TunnelHandshake.Head head = TunnelHandshake.readRequest(
                new ByteArrayInputStream(wire.toByteArray()), TunnelHandshake.MAX_HEAD_BYTES);
        assertEquals("relay.example.com", head.host());
        assertEquals("notebooks", head.backend());
        assertEquals(TOKEN, head.bearerToken());
        assertEquals("notebooks", head.headers().get(TunnelHandshake.BACKEND_HEADER));

        ByteArrayOutputStream accept = new ByteArrayOutputStream();
        TunnelHandshake.writeAccept(accept);
        assertEquals("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: microproxy-tunnel/1\r\n\r\n",
                accept.toString(StandardCharsets.ISO_8859_1));
        HttpHeaders headers = TunnelHandshake.readResponse(new ByteArrayInputStream(accept.toByteArray()));
        assertEquals(TunnelHandshake.UPGRADE_TOKEN, headers.get("Upgrade"));
    }

    @Test
    void requestWithoutTokenOmitsAuthorization() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        TunnelHandshake.writeRequest(wire, "[::1]:8443", "/tunnel", "a", null);
        assertFalse(wire.toString(StandardCharsets.ISO_8859_1).contains("Authorization"));
        TunnelHandshake.Head head = TunnelHandshake.parse(wire.toByteArray(), "/tunnel");
        assertEquals("[::1]:8443", head.host());
        assertNull(head.bearerToken());
    }

    @Test
    void bytesAfterThe101StayInTheStream() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        TunnelHandshake.writeAccept(wire);
        wire.write(SETTINGS);
        InputStream in = new ByteArrayInputStream(wire.toByteArray());
        TunnelHandshake.readResponse(in);
        assertArrayEquals(SETTINGS, in.readAllBytes());
    }

    @Test
    void headToStringLeavesOutTheCredentials() throws IOException {
        TunnelHandshake.Head head = read(with("Connection: Upgrade\r\n",
                "Connection: Upgrade\r\nProxy-Authorization: Basic cHJveHk6c2VjcmV0\r\n"));
        assertEquals(TOKEN, head.bearerToken());
        String text = head.toString();
        assertFalse(text.contains(TOKEN), text);
        assertFalse(text.contains("Bearer"), text);
        assertFalse(text.contains("cHJveHk6c2VjcmV0"), text);
        assertTrue(text.contains("relay.example.com"), text);
        assertTrue(text.contains("notebooks"), text);
        assertTrue(text.contains("Authorization: <redacted>"), text);
        assertTrue(text.contains("Proxy-Authorization: <redacted>"), text);
        // The headers themselves are unchanged.
        assertEquals("Bearer " + TOKEN, head.headers().get("Authorization"));
    }

    @Test
    void interimResponsesBeforeThe101AreSkipped() throws IOException {
        String accept = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\n\r\n";
        for (String interim : List.of(
                "HTTP/1.1 100 Continue\r\n\r\n",
                "HTTP/1.1 102 Processing\r\n\r\n",
                "HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\n",
                "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n",
                "HTTP/1.1 199\r\n\r\n")) {
            InputStream in = new ByteArrayInputStream(concat(ascii(interim + accept), SETTINGS));
            HttpHeaders headers = TunnelHandshake.readResponse(in);
            assertEquals(TunnelHandshake.UPGRADE_TOKEN, headers.get("Upgrade"), interim);
            assertNull(headers.get("Link"), interim);
            assertArrayEquals(SETTINGS, in.readAllBytes(), interim);
        }
        // The final answer after interim ones is still checked.
        assertEquals(401, assertThrows(TunnelHandshake.RefusedException.class,
                () -> response("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 401 Unauthorized\r\n\r\n")).status());
        assertEquals(502, assertThrows(HttpParseException.class,
                () -> response("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\n"))
                .status().code());
        assertEquals(502, assertThrows(HttpParseException.class,
                () -> response("HTTP/1.1 100 Continue\r\nbad\r\n\r\n" + accept)).status().code());
        assertThrows(EOFException.class, () -> response("HTTP/1.1 100 Continue\r\n\r\n"));
    }

    @Test
    void interimResponsesCountTowardTheHeadLimit() throws IOException {
        String interim = "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n";
        String accept = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\n\r\n";
        int both = interim.length() + accept.length();
        TunnelHandshake.readResponse(new ByteArrayInputStream(ascii(interim + accept)), both);

        CountingInput in = new CountingInput(new ByteArrayInputStream(concat(ascii(interim + accept), SETTINGS)));
        HttpParseException e = assertThrows(HttpParseException.class, () -> TunnelHandshake.readResponse(in, both - 1));
        assertEquals(502, e.status().code());
        assertEquals(both - 1, in.count);

        // Fewer than four bytes left after an interim head cannot hold another.
        CountingInput shortIn = new CountingInput(new ByteArrayInputStream(ascii(interim + accept)));
        assertEquals(502, assertThrows(HttpParseException.class,
                () -> TunnelHandshake.readResponse(shortIn, interim.length() + 3)).status().code());
        assertEquals(interim.length(), shortIn.count);

        // A relay that sends nothing but interim heads runs out of budget.
        String flood = "HTTP/1.1 100 Continue\r\n\r\n".repeat(1000);
        assertEquals(502, assertThrows(HttpParseException.class,
                () -> TunnelHandshake.readResponse(new ByteArrayInputStream(ascii(flood)))).status().code());
    }

    @Test
    void bytesAfterTheRequestStayInTheStream() throws IOException {
        InputStream in = new ByteArrayInputStream(concat(ascii(VALID), SETTINGS));
        TunnelHandshake.readRequest(in, TunnelHandshake.MAX_HEAD_BYTES);
        assertArrayEquals(SETTINGS, in.readAllBytes());
    }

    @Test
    void oversizeHeadIsRefusedWithoutReadingPastTheLimit() {
        int max = 64;
        CountingInput in = new CountingInput(new ByteArrayInputStream(concat(ascii(VALID), SETTINGS)));
        HttpParseException e = assertThrows(HttpParseException.class, () -> TunnelHandshake.readRequest(in, max));
        assertEquals(431, e.status().code());
        assertEquals(max, in.count);

        CountingInput response = new CountingInput(new ByteArrayInputStream(
                ascii("HTTP/1.1 101 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\nX: " + "y".repeat(100) + "\r\n\r\n")));
        HttpParseException tooLong = assertThrows(HttpParseException.class, () -> TunnelHandshake.readResponse(response, 32));
        assertEquals(502, tooLong.status().code());
        assertEquals(32, response.count);
    }

    @Test
    void headOfExactlyTheLimitIsAccepted() throws IOException {
        byte[] bytes = ascii(VALID);
        TunnelHandshake.Head head =
                TunnelHandshake.readRequest(new ByteArrayInputStream(concat(bytes, SETTINGS)), bytes.length);
        assertEquals("notebooks", head.backend());
        assertThrows(HttpParseException.class,
                () -> TunnelHandshake.readRequest(new ByteArrayInputStream(bytes), bytes.length - 1));
    }

    @Test
    void missingOrDuplicateBackendIsRefused() {
        assertEquals(400, refusal(with("MicroProxy-Backend: notebooks\r\n", "")));
        assertEquals(400, refusal(with("MicroProxy-Backend: notebooks\r\n",
                "MicroProxy-Backend: notebooks\r\nMicroProxy-Backend: other\r\n")));
        assertEquals(400, refusal(with("MicroProxy-Backend: notebooks\r\n",
                "MicroProxy-Backend: notebooks\r\nmicroproxy-backend: notebooks\r\n")));
        assertEquals(400, refusal(with("notebooks", "")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Notebooks", "NOTEBOOKS", "..", "a..b", "../etc", "a.b", "-a", "a b", "a,b", "a/b",
        "a\rb", "a\nb", "a\u0000b", "été"})
    void invalidBackendNamesAreRefused(String backend) {
        assertEquals(400, refusal(with("notebooks", backend)));
        assertFalse(TunnelHandshake.isBackendName(backend));
        assertThrows(IllegalArgumentException.class, () -> TunnelHandshake.writeRequest(
                new ByteArrayOutputStream(), "relay", TunnelHandshake.PATH, backend, TOKEN));
    }

    @Test
    void backendNamesAreLowerCaseDnsLabels() {
        assertTrue(TunnelHandshake.isBackendName("a"));
        assertTrue(TunnelHandshake.isBackendName("0"));
        assertTrue(TunnelHandshake.isBackendName("notebooks-2"));
        assertTrue(TunnelHandshake.isBackendName("a" + "b".repeat(62)));
        assertFalse(TunnelHandshake.isBackendName("a" + "b".repeat(63)));
        assertFalse(TunnelHandshake.isBackendName(""));
        assertFalse(TunnelHandshake.isBackendName(null));
    }

    @Test
    void wrongOrMissingUpgradeGets426() {
        assertEquals(426, refusal(with("microproxy-tunnel/1", "websocket")));
        assertEquals(426, refusal(with("microproxy-tunnel/1", "microproxy-tunnel/2")));
        assertEquals(426, refusal(with("Upgrade: microproxy-tunnel/1\r\n", "")));
        assertEquals(426, refusal(with("Connection: Upgrade\r\n", "")));
        assertEquals(426, refusal(with("Connection: Upgrade\r\n", "Connection: keep-alive\r\n")));
        // The token goes in Upgrade; Connection lists only the "upgrade" option.
        assertEquals(426, refusal(with("Connection: Upgrade\r\nUpgrade: microproxy-tunnel/1\r\n",
                "Connection: microproxy-tunnel/1\r\n")));
        assertEquals(426, refusal(with("Connection: Upgrade\r\n", "Connection: microproxy-tunnel/1\r\n")));
    }

    @Test
    void headerNamesAndUpgradeTokensIgnoreCase() throws IOException {
        String head = "GET /.well-known/microproxy-tunnel HTTP/1.1\r\n"
                + "host: relay\r\n"
                + "CONNECTION: keep-alive, UPGRADE\r\n"
                + "upgrade: h2c, MicroProxy-Tunnel/1\r\n"
                + "AUTHORIZATION: bearer   " + TOKEN + "\r\n"
                + "microproxy-backend:\tnotebooks \r\n"
                + "\r\n";
        TunnelHandshake.Head parsed = read(head);
        assertEquals("relay", parsed.host());
        assertEquals("notebooks", parsed.backend());
        assertEquals(TOKEN, parsed.bearerToken());
    }

    @Test
    void requestLineMustBeGetOfTheTunnelPathOverHttp11() throws IOException {
        assertEquals(404, refusal(with(TunnelHandshake.PATH, "/")));
        assertEquals(404, refusal(with(TunnelHandshake.PATH, TunnelHandshake.PATH + "?x=1")));
        assertEquals(404, refusal(with(TunnelHandshake.PATH, TunnelHandshake.PATH + "/")));
        assertEquals(404, refusal(with(TunnelHandshake.PATH, "/.well-known/MICROPROXY-TUNNEL")));
        assertEquals(405, refusal(with("GET ", "POST ")));
        assertEquals(405, refusal(with("GET ", "get ")));
        assertEquals(400, refusal(with("HTTP/1.1\r\nHost", "HTTP/1.0\r\nHost")));
        assertEquals(400, refusal(with("GET /", "GET  /")));
        assertEquals(400, refusal(with(" HTTP/1.1\r\nHost", " HTTP/1.1 \r\nHost")));
        // A configured path.
        assertEquals("notebooks", TunnelHandshake.parse(ascii(with(TunnelHandshake.PATH, "/t")), "/t").backend());
        assertEquals(404, assertThrows(HttpParseException.class, () -> TunnelHandshake.parse(ascii(VALID), "/t"))
                .status().code());
    }

    @Test
    void lineEndingsAndControlCharactersAreStrict() {
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "Connection: Upgrade\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "Connection: Upgrade\r\r\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "X: a\rb\r\nConnection: Upgrade\r\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "X: a\u0000b\r\nConnection: Upgrade\r\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "X: a\u007fb\r\nConnection: Upgrade\r\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "X: a\u0001b\r\nConnection: Upgrade\r\n")));
        // obs-fold
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "X: a\r\n b\r\nConnection: Upgrade\r\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "X: a\r\n\tb\r\nConnection: Upgrade\r\n")));
        // whitespace before the colon, and no colon
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "Connection : Upgrade\r\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "Connection Upgrade\r\n")));
        // a leading empty line
        assertEquals(400, refusal("\r\n" + VALID));
    }

    @Test
    void htabInsideAValueIsAllowed() throws IOException {
        assertEquals("a\tb", read(with("Connection: Upgrade\r\n", "X: a\tb\r\nConnection: Upgrade\r\n"))
                .headers().get("X"));
    }

    @Test
    void parseRequiresTheHeadAndNothingElse() {
        byte[] head = ascii(VALID);
        assertThrows(HttpParseException.class, () -> TunnelHandshake.parse(concat(head, SETTINGS)));
        assertThrows(HttpParseException.class,
                () -> TunnelHandshake.parse(ascii(VALID.substring(0, VALID.length() - 2))));
        assertThrows(HttpParseException.class, () -> TunnelHandshake.parse(new byte[0]));
    }

    @Test
    void hostIsRequiredOnce() {
        assertEquals(400, refusal(with("Host: relay.example.com\r\n", "")));
        assertEquals(400, refusal(with("Host: relay.example.com\r\n", "Host:\r\n")));
        assertEquals(400, refusal(with("Host: relay.example.com\r\n", "Host: a\r\nHost: b\r\n")));
        assertEquals(400, refusal(with("Host: relay.example.com\r\n", "Host: relay.example.com, relay.example.com\r\n")));
    }

    /** The Host is checked before the path and the method, at both entry points: a 400, never a 404 or a 405. */
    @Test
    void theHostIsCheckedBeforeThePathAndTheMethod() {
        String twoHosts = with("Host: relay.example.com\r\n", "Host: a\r\nHost: b\r\n");
        assertEquals(400, refusal(twoHosts.replace("GET /.well-known/microproxy-tunnel ", "GET /elsewhere ")));
        assertEquals(400, refusal(twoHosts.replace("GET /", "POST /")));
        HttpHeaders headers = new HttpHeaders().add("Host", "a").add("Host", "b").add("Connection", "Upgrade")
                .add("Upgrade", "microproxy-tunnel/1").add("MicroProxy-Backend", "notebooks");
        for (String[] line : List.of(new String[] {"GET", "/elsewhere"}, new String[] {"POST", TunnelHandshake.PATH})) {
            assertEquals(400, assertThrows(HttpParseException.class,
                    () -> TunnelHandshake.check(line[0], line[1], "HTTP/1.1", headers, TunnelHandshake.PATH)).status().code(),
                    String.join(" ", line));
        }
    }

    @Test
    void aBodyIsRefused() throws IOException {
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "Transfer-Encoding: chunked\r\nConnection: Upgrade\r\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n", "Content-Length: 9\r\nConnection: Upgrade\r\n")));
        assertEquals(400, refusal(with("Connection: Upgrade\r\n",
                "Content-Length: 0\r\nContent-Length: 0\r\nConnection: Upgrade\r\n")));
        assertEquals("notebooks", read(with("Connection: Upgrade\r\n", "Content-Length: 0\r\nConnection: Upgrade\r\n"))
                .backend());
    }

    @Test
    void bearerTokenIsReadOnlyFromABearerAuthorization() throws IOException {
        assertNull(read(with("Bearer " + TOKEN, "Basic dXNlcjpwYXNz")).bearerToken());
        assertNull(read(with("Bearer " + TOKEN, "Bearer")).bearerToken());
        assertNull(read(with("Bearer " + TOKEN, "Bearer ")).bearerToken());
        assertNull(read(with("Bearer " + TOKEN, "Bearer a b")).bearerToken());
        assertNull(read(with("Bearer " + TOKEN, "Bearer a=b")).bearerToken());
        assertNull(read(with("Bearer " + TOKEN, "Bearerx " + TOKEN)).bearerToken());
        assertNull(read(with("Authorization: Bearer " + TOKEN + "\r\n", "")).bearerToken());
        assertEquals(400, refusal(with("Authorization: Bearer " + TOKEN + "\r\n",
                "Authorization: Bearer a\r\nAuthorization: Bearer b\r\n")));
    }

    @Test
    void truncatedHeadIsEof() {
        for (int cut : new int[] {0, 1, 20, VALID.length() - 1}) {
            assertThrows(EOFException.class, () -> read(VALID.substring(0, cut)), "cut at " + cut);
        }
        assertThrows(EOFException.class, () -> TunnelHandshake.readResponse(new ByteArrayInputStream(new byte[0])));
        assertThrows(EOFException.class, () -> TunnelHandshake.readResponse(
                new ByteArrayInputStream(ascii("HTTP/1.1 101 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\n"))));
    }

    @Test
    void readResponseRequiresA101ToTheTunnel() {
        TunnelHandshake.RefusedException ok = assertThrows(TunnelHandshake.RefusedException.class,
                () -> response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        assertEquals(200, ok.status());
        assertEquals(401, assertThrows(TunnelHandshake.RefusedException.class,
                () -> response("HTTP/1.1 401 Unauthorized\r\n\r\n")).status());

        for (String bad : List.of(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n",
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: microproxy-tunnel/1, h2c\r\n\r\n",
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\nUpgrade: h2c\r\n\r\n",
                "HTTP/1.0 101 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\n\r\n",
                "HTTP/1.1 1O1 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\n\r\n",
                "HTTP/1.1 1011 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\n\r\n",
                "HTTP/1.1 101 Switching Protocols\nUpgrade: microproxy-tunnel/1\r\n\r\n",
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: microproxy-tunnel/1\r\n folded\r\n\r\n")) {
            HttpParseException e = assertThrows(HttpParseException.class, () -> response(bad), bad);
            assertEquals(502, e.status().code(), bad);
        }
    }

    @Test
    void readResponseAcceptsAnyReasonAndTokenCase() throws IOException {
        response("HTTP/1.1 101\r\nupgrade: MICROPROXY-TUNNEL/1\r\n\r\n");
        response("HTTP/1.1 101 \r\nUpgrade: microproxy-tunnel/1\r\n\r\n");
    }

    private static HttpHeaders response(String head) throws IOException {
        return TunnelHandshake.readResponse(new ByteArrayInputStream(ascii(head)));
    }

    @Test
    void refusalsNeverEchoTheRequest() throws IOException {
        String backend = "evil-backend-name";
        String request = with("notebooks", backend)
                .replace("Upgrade: microproxy-tunnel/1", "Upgrade: websocket");
        HttpParseException e = assertThrows(HttpParseException.class, () -> read(request));
        assertEquals(426, e.status().code());
        assertFalse(e.getMessage().contains(TOKEN));
        assertFalse(e.getMessage().contains(backend));
        assertFalse(e.getMessage().contains("websocket"));

        for (int status : new int[] {400, 401, 403, 404, 405, 426, 429, 431, 503}) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            TunnelHandshake.writeRefusal(out, status);
            String text = out.toString(StandardCharsets.ISO_8859_1);
            assertTrue(text.startsWith("HTTP/1.1 " + status + " "), text);
            assertTrue(text.contains("\r\nConnection: " + (status == 426 ? "Upgrade, close" : "close") + "\r\n"), text);
            assertFalse(text.contains(TOKEN), text);
            assertFalse(text.contains(backend), text);
            int bodyStart = text.indexOf("\r\n\r\n") + 4;
            int length = Integer.parseInt(text.replaceAll("(?s).*\r\nContent-Length: (\\d+)\r\n.*", "$1"));
            assertEquals(text.length() - bodyStart, length, text);
        }
    }

    @Test
    void refusalsCarryTheHeadersTheirStatusNeeds() throws IOException {
        assertTrue(refusalText(401).contains("\r\nWWW-Authenticate: Bearer realm=\"microproxy-tunnel\"\r\n"));
        assertTrue(refusalText(405).contains("\r\nAllow: GET\r\n"));
        assertTrue(refusalText(426).contains("\r\nUpgrade: microproxy-tunnel/1\r\n"));
        assertThrows(IllegalArgumentException.class, () -> refusalText(500));
        assertThrows(IllegalArgumentException.class, () -> refusalText(101));
    }

    private static String refusalText(int status) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        TunnelHandshake.writeRefusal(out, status);
        return out.toString(StandardCharsets.ISO_8859_1);
    }

    @Test
    void readResponseReportsARefusalWrittenByTheRelay() throws IOException {
        for (int status : new int[] {401, 403, 426, 429, 503}) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            TunnelHandshake.writeRefusal(out, status);
            assertEquals(status, assertThrows(TunnelHandshake.RefusedException.class,
                    () -> TunnelHandshake.readResponse(new ByteArrayInputStream(out.toByteArray()))).status());
        }
    }

    @Test
    void writeRequestRefusesFieldsItCannotSendAndWritesNothing() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertThrows(IllegalArgumentException.class,
                () -> TunnelHandshake.writeRequest(out, "relay\r\nX: 1", TunnelHandshake.PATH, "a", TOKEN));
        assertThrows(IllegalArgumentException.class,
                () -> TunnelHandshake.writeRequest(out, "", TunnelHandshake.PATH, "a", TOKEN));
        assertThrows(IllegalArgumentException.class,
                () -> TunnelHandshake.writeRequest(out, "relay", "no-slash", "a", TOKEN));
        assertThrows(IllegalArgumentException.class,
                () -> TunnelHandshake.writeRequest(out, "relay", "/a b", "a", TOKEN));
        assertThrows(IllegalArgumentException.class,
                () -> TunnelHandshake.writeRequest(out, "relay", TunnelHandshake.PATH, "a", "tok en"));
        assertThrows(IllegalArgumentException.class,
                () -> TunnelHandshake.writeRequest(out, "relay", TunnelHandshake.PATH, "a", "tok\r\nX: 1"));
        assertThrows(IllegalArgumentException.class,
                () -> TunnelHandshake.writeRequest(out, "relay", TunnelHandshake.PATH, "a", ""));
        assertEquals(0, out.size());
    }

    @Test
    void anInstanceGoesAfterTheBackendAndIsReadBack() throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        TunnelHandshake.writeRequest(wire, "relay.example.com", TunnelHandshake.PATH, "notebooks", TOKEN, "nb-1.pod_7");
        assertEquals(with("MicroProxy-Backend: notebooks\r\n",
                "MicroProxy-Backend: notebooks\r\nMicroProxy-Agent-Instance: nb-1.pod_7\r\n"),
                wire.toString(StandardCharsets.ISO_8859_1));
        TunnelHandshake.Head head = TunnelHandshake.readRequest(
                new ByteArrayInputStream(wire.toByteArray()), TunnelHandshake.MAX_HEAD_BYTES);
        assertEquals("nb-1.pod_7", head.instance());
        assertEquals(null, read(VALID).instance(), "none named");
        ByteArrayOutputStream none = new ByteArrayOutputStream();
        TunnelHandshake.writeRequest(none, "relay.example.com", TunnelHandshake.PATH, "notebooks", TOKEN, null);
        assertEquals(VALID, none.toString(StandardCharsets.ISO_8859_1));
    }

    @Test
    void anInstanceOfTheLongestLengthIsAcceptedAndOneLongerRefused() throws IOException {
        String longest = "i".repeat(org.microproxy.AgentOptions.MAX_INSTANCE_LENGTH);
        assertEquals(64, longest.length());
        assertEquals(longest, read(with("\r\n\r\n", "\r\nMicroProxy-Agent-Instance: " + longest + "\r\n\r\n")).instance());
        assertEquals(400, refusal(with("\r\n\r\n", "\r\nMicroProxy-Agent-Instance: " + longest + "i\r\n\r\n")));
        assertThrows(IllegalArgumentException.class, () -> TunnelHandshake.writeRequest(
                new ByteArrayOutputStream(), "relay", TunnelHandshake.PATH, "a", TOKEN, longest + "i"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "a b", "a,b", "a@b", "a/b", "a:b", "a;b", "(a)", "a\"b", "été", "a\u0000b"})
    void invalidInstancesAreRefused(String instance) {
        assertEquals(400, refusal(with("\r\n\r\n", "\r\nMicroProxy-Agent-Instance: " + instance + "\r\n\r\n")));
        assertFalse(org.microproxy.AgentOptions.isInstance(instance));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertThrows(IllegalArgumentException.class, () -> TunnelHandshake.writeRequest(
                out, "relay", TunnelHandshake.PATH, "a", TOKEN, instance));
        assertEquals(0, out.size());
    }

    @Test
    void everyTokenCharacterMakesAnInstance() throws IOException {
        String all = "!#$%&'*+-.^_`|~09AZaz";
        assertTrue(org.microproxy.AgentOptions.isInstance(all));
        assertEquals(all, read(with("\r\n\r\n", "\r\nMicroProxy-Agent-Instance: " + all + "\r\n\r\n")).instance());
    }

    @Test
    void aSecondInstanceIsRefused() {
        assertEquals(400, refusal(with("\r\n\r\n",
                "\r\nMicroProxy-Agent-Instance: a\r\nMicroProxy-Agent-Instance: a\r\n\r\n")));
        assertEquals(400, refusal(with("\r\n\r\n",
                "\r\nMicroProxy-Agent-Instance: a\r\nmicroproxy-agent-instance: b\r\n\r\n")));
    }

    @Test
    void headLimitBelowFourIsAProgrammingError() {
        assertThrows(IllegalArgumentException.class,
                () -> TunnelHandshake.readRequest(new ByteArrayInputStream(ascii(VALID)), 3));
    }
}
