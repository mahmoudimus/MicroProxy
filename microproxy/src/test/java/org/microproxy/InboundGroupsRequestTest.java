package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** What a client of a group says within its connection in order to have a request taken for another group's. */
class InboundGroupsRequestTest extends InboundGroupsSetup {

    private Server red;
    private Server blue;

    @BeforeEach
    void serve() throws Exception {
        red = server("red");
        blue = server("blue");
        serve(groups(group(RED, red.at()), group(BLUE, blue.at())), true);
    }

    private static final List<String> SAME = List.of("red.test", "RED.test", "red.test.", "red.test:443", "red.test:1", "red.test:65535", "Red.Test.:80");
    private static final List<String> OTHERS = List.of("blue.test", "www.red.test", "nobody.test", "127.0.0.1", "[::1]", "test", "red.test.blue.test",
            "red.test..", "xn--rd-bja.test");
    private static final List<String> NONE = List.of("red.test:", "red.test:65536", "red.test:x", "user@red.test", "red.test@blue.test", "red.test/", "red.test,blue.test:80:80",
            "red.test blue.test", "", "[:::]", "[ab]", "[::1", "[::1]x", "red.test%ZZ", "red%2etest", "red.test%00", "[red.test]", "[fe80::1%ZZ]", "::1:443");

    private String said(String head) throws Exception {
        try (SSLSocket s = connect("red.test")) {
            TestSupport.write(s.getOutputStream(), head.replace("\n", "\r\n") + "Connection: close\r\n\r\n");
            return new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        }
    }

    private void refused(int status, String head) throws Exception {
        int before = red.asked().get();
        String answer = said(head);
        assertTrue(answer.startsWith("HTTP/1.1 " + status), head + " got " + answer);
        for (String word : List.of("group", "blue")) assertFalse(answer.contains(word), answer);
        assertEquals(before, red.asked().get(), head);
        assertEquals(0, blue.asked().get(), head);
    }

    @Test
    void overHttp1() throws Exception {
        for (String host : SAME) assertEquals("red", body(said("GET / HTTP/1.1\nHost: " + host + "\n")), host);
        for (String host : SAME) assertEquals("red", body(said("GET https://" + host + "/ HTTP/1.1\nHost: red.test\n")), host);
        for (String host : OTHERS) refused(421, "GET / HTTP/1.1\nHost: " + host + "\n");
        for (String host : NONE) refused(400, "GET / HTTP/1.1\nHost: " + host + "\n");
        refused(400, "GET / HTTP/1.1\n");
        refused(400, "GET / HTTP/1.0\n");
        refused(400, "GET / HTTP/1.1\nHost: red.test\nHost: red.test\n");
        refused(400, "GET / HTTP/1.1\nHost: red.test\nHost: blue.test\n");
        // (The target is what counts, and no proxy before this one may have gone by the other.)
        for (String scheme : List.of("http", "https", "HTTPS")) {
            refused(400, "GET " + scheme + "://blue.test/ HTTP/1.1\nHost: red.test\n");
            refused(400, "GET " + scheme + "://red.test/ HTTP/1.1\nHost: blue.test\n");
            refused(421, "GET " + scheme + "://blue.test/ HTTP/1.1\nHost: blue.test\n");
            refused(400, "GET " + scheme + "://blue.test@red.test/ HTTP/1.1\nHost: red.test\n");
            refused(400, "GET " + scheme + "://red.test@blue.test/ HTTP/1.1\nHost: red.test\n");
        }
        refused(400, "CONNECT blue.test:443 HTTP/1.1\nHost: blue.test:443\n");
        refused(400, "CONNECT red.test:443 HTTP/1.1\nHost: red.test\n");
        refused(400, "CONNECT " + blue.at() + " HTTP/1.1\nHost: red.test\n");
    }

    /** Nothing in a header says whose a request is. */
    @Test
    void noHeaderNamesAGroup() throws Exception {
        for (String header : List.of("X-Forwarded-Host", "Forwarded", "X-Original-Host", "X-Group", "Group", "X-Forwarded-Server", "X-Rewrite-URL", "Proxy-Authorization")) {
            for (String value : List.of("blue", "blue.test", "host=blue.test", "https://blue.test/")) {
                assertEquals("red", body(said("GET / HTTP/1.1\nHost: red.test\n" + header + ": " + value + "\n")), header);
            }
        }
        assertEquals(0, blue.asked().get());
    }

    /** One connection is one group's for its life, whatever it asked for before. */
    @Test
    void aConnectionStaysItsGroups() throws Exception {
        try (SSLSocket s = connect("red.test")) {
            assertEquals("red", ask(s, "red.test"));
            TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: blue.test\r\nConnection: close\r\n\r\n");
            String answer = new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(answer.startsWith("HTTP/1.1 421"), answer);
        }
        assertEquals(0, blue.asked().get());
    }

    /** Names and values in turn; those of a request whose {@code scheme} is null are those of a CONNECT. */
    private static List<String> fields(String method, String scheme, String authority, String... more) {
        List<String> fields = new ArrayList<>(List.of(":method", method));
        if (scheme != null) fields.addAll(List.of(":scheme", scheme, ":path", "/"));
        if (authority != null) fields.addAll(List.of(":authority", authority));
        fields.addAll(List.of(more));
        return fields;
    }

    private interface Asker {
        /** The status and the body; 0 if the stream was reset. */
        String ask(List<String> fields) throws Exception;
    }

    private static <F> List<F> pairs(List<String> fields, java.util.function.BiFunction<String, String, F> field) {
        List<F> all = new ArrayList<>();
        for (int i = 0; i < fields.size(); i += 2) all.add(field.apply(fields.get(i), fields.get(i + 1)));
        return all;
    }

    private void multiplexed(Asker client) throws Exception {
        for (String host : SAME) assertEquals("200 red", client.ask(fields("GET", "https", host)), host);
        assertEquals("200 red", client.ask(fields("GET", "https", null, "host", "red.test")));
        for (String host : OTHERS) {
            assertEquals(host + " 421", host + " " + client.ask(fields("GET", "https", host)).split(" ")[0]);
            // (Only the one request is refused, and those of the connection's own name go on.)
            assertEquals("200 red", client.ask(fields("GET", "https", "red.test")));
        }
        int before = red.asked().get();
        for (String none : List.of("red.test:65536", "[:::]", "[ab]", "red.test%ZZ", "red%2etest", "[fe80::1%ZZ]")) {
            assertEquals(none + " 400", none + " " + client.ask(fields("GET", "https", none)).split(" ")[0]);
        }
        for (List<String> none : List.of(fields("CONNECT", null, "blue.test:443"), fields("CONNECT", null, "red.test:443"),
                fields("CONNECT", null, blue.at()))) {
            assertEquals(none + " 400", none + " " + client.ask(none).split(" ")[0]);
        }
        // (A malformed request, RFC 9113 8.1.1 and RFC 9114 4.1.2: its stream is reset, and the connection goes on.)
        for (List<String> malformed : List.of(fields("GET", "https", null), fields("GET", "https", ""), fields("GET", "https", "user@red.test"), fields("GET", "https", "red.test", "host", "blue.test"),
                fields("GET", "https", "blue.test", "host", "red.test"))) {
            assertEquals(malformed + " 0", malformed + " " + client.ask(malformed));
        }
        assertEquals(before, red.asked().get());
        assertEquals("200 red", client.ask(fields("GET", "https", "red.test")));
        assertEquals(0, blue.asked().get());
    }

    @Test
    void overHttp2() throws Exception {
        int[] stream = {1};
        try (H2TestClient h2 = H2TestClient.over(connect("red.test", "h2"), "red.test").handshake()) {
            multiplexed(fields -> {
                int id = stream[0];
                stream[0] += 2;
                h2.headers(id, pairs(fields, io.github.mahmoudimus.http2.HeaderField::new), true);
                H2TestClient.Response r = h2.response(id);
                return r.reset() != null ? "0" : r.status() + " " + r.text();
            });
        }
    }

    @Test
    void overHttp3() throws Exception {
        try (H3TestClient h3 = H3TestClient.connect(at(), "red.test", CA.getCertificate())) {
            multiplexed(fields -> {
                try {
                    H3TestClient.Response r = h3.readResponse(h3.send(pairs(fields, io.github.mahmoudimus.http3.HeaderField::new), true));
                    return r.status() + " " + r.text();
                } catch (io.github.mahmoudimus.quic.QuicStreamException e) {
                    return "0";
                }
            });
        }
    }

    private void hello(byte[] records) throws Exception {
        try (java.net.Socket s = new java.net.Socket(at().getAddress(), at().getPort())) {
            s.setSoTimeout(20_000);
            s.getOutputStream().write(records);
            s.getInputStream().readAllBytes();
        }
    }

    /** An operator can see who tried. */
    @Test
    void refusalsAreLogged() throws Exception {
        serve(groups(group(RED, red.at()), GroupSettings.builder(new Group("gone")).serverNames("gone.test").state(GroupSettings.State.SEALED)), true);
        try (PolicyLines lines = new PolicyLines(false)) {
            hello(TlsHellos.records(TlsHellos.build(List.of(), null, 0x0304), 16_000));
            hello(TlsHellos.records(TlsHellos.build(List.of("nobody.test"), null, 0x0304), 16_000));
            hello(TlsHellos.records(TlsHellos.build(List.of("gone.test"), null, 0x0304), 16_000));
            TestSupport.eventually("who had no name", () -> lines.with("decision=denied", "kind=group", "reason=no_server_name").size() == 1);
            TestSupport.eventually("who had another", () -> lines.with("decision=denied", "kind=group", "reason=unknown_server_name", "host=nobody.test").size() == 1);
            TestSupport.eventually("whose is sealed", () -> lines.with("decision=denied", "kind=group", "reason=sealed", "host=gone.test", "group=gone").size() == 1);
            for (String name : new String[] {"nobody.test", "gone.test"}) {
                org.junit.jupiter.api.Assertions.assertThrows(java.io.IOException.class, () -> H3TestClient.connect(at(), name, null).close());
            }
            TestSupport.eventually("who had another over QUIC", () -> lines.with("kind=group", "reason=unknown_server_name", "host=nobody.test", "protocol=http3").size() == 1);
            TestSupport.eventually("whose is sealed over QUIC", () -> lines.with("kind=group", "reason=sealed", "host=gone.test", "group=gone", "protocol=http3").size() == 1);
            said("GET / HTTP/1.1\nHost: blue.test\n");
            said("GET / HTTP/1.1\nHost: blue.test/x\n");
            TestSupport.eventually("who asked for another host", () -> lines.with("decision=denied", "kind=host", "reason=group", "group=red", "host=blue.test", "reaches=red.test", "action=421").size() == 1);
            TestSupport.eventually("who asked for none", () -> lines.with("decision=denied", "kind=host", "reason=group", "group=red", "action=400").size() == 1);
        }
    }
}
