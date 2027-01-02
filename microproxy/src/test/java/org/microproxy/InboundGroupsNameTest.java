package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.connection.SessionCache;
import io.github.mahmoudimus.quic.tls.ClientSessionMemoryCache;
import io.github.mahmoudimus.quic.tls.ClientSessionStore;
import io.github.mahmoudimus.quic.tls.SessionTicket;
import io.github.mahmoudimus.quic.token.TokenStore;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.GroupRulesProbe;
import org.microproxy.tls.SslContexts;

/** What a client of one group does within TLS in order to have a connection of another's: one name first, and another after. */
class InboundGroupsNameTest extends InboundGroupsSetup {

    private Server red;
    private Server blue;

    @BeforeEach
    void serve() throws Exception {
        red = server("red");
        blue = server("blue");
        serve(groups(group(RED, red.at()), group(BLUE, blue.at())),
                b -> b.withHttp3(true).withTlsProtocols("TLSv1.3", "TLSv1.2"));
    }

    private SSLSocket over(SSLContext client, String name, String version) throws IOException {
        // (The same peer for the JDK, so that it offers the session it has, whatever name is asked for.)
        SSLSocket s = (SSLSocket) client.getSocketFactory().createSocket(new Socket(at().getAddress(), at().getPort()), "one.test", at().getPort(), true);
        closing.add(s);
        s.setSoTimeout(20_000);
        SSLParameters p = s.getSSLParameters();
        p.setServerNames(name == null ? List.of() : List.of(new SNIHostName(name)));
        p.setEndpointIdentificationAlgorithm(null);
        s.setSSLParameters(p);
        s.setEnabledProtocols(new String[] {version});
        s.startHandshake();
        return s;
    }

    private static String subjectNames(SSLSocket s) throws IOException {
        try {
            return String.valueOf(((java.security.cert.X509Certificate) s.getSession().getPeerCertificates()[0]).getSubjectAlternativeNames());
        } catch (java.security.cert.CertificateParsingException e) {
            throw new IOException(e);
        }
    }

    /** The JDK's client resumes a session with the name it was made for, whatever it was told: it is that group's still. */
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void aResumedSessionIsItsGroups(String version) throws Exception {
        SSLContext client = SslContexts.trusting(CA.getCertificate());
        try (SSLSocket s = over(client, "red.test", version)) {
            assertEquals("red", ask(s, "red.test"));
            assertTrue(subjectNames(s).contains("red.test"), subjectNames(s));
        }
        try (SSLSocket s = over(client, "blue.test", version)) {
            assertEquals("red", ask(s, "red.test"));
            assertTrue(assertThrows(AssertionError.class, () -> ask(s, "blue.test")).getMessage().contains(" 421 "));
        }
        assertEquals(0, blue.asked().get());
    }

    /** One that offers the session of another name gets a handshake of its own, with the certificate of the name it asks for. */
    @ParameterizedTest
    @ValueSource(strings = {"blue", "red"})
    void aSessionOfOneGroupIsNoneOfAnother(String owner) throws Exception {
        String its = owner + ".test";
        String others = owner.equals("blue") ? "red.test" : "blue.test";
        ByteArrayOutputStream sent = new ByteArrayOutputStream();
        Socket told = new Socket(at().getAddress(), at().getPort()) {
            @Override
            public InputStream getInputStream() throws IOException {
                return new FilterInputStream(super.getInputStream()) {
                    @Override
                    public int read() throws IOException {
                        byte[] one = new byte[1];
                        return read(one, 0, 1) < 0 ? -1 : one[0] & 0xff;
                    }

                    @Override
                    public int read(byte[] b, int off, int len) throws IOException {
                        int n = super.read(b, off, len);
                        if (n > 0) sent.write(b, off, n);
                        return n;
                    }
                };
            }
        };
        try (SSLSocket s = (SSLSocket) SslContexts.trusting(CA.getCertificate()).getSocketFactory().createSocket(told, its, at().getPort(), true)) {
            s.setSoTimeout(20_000);
            s.setEnabledProtocols(new String[] {"TLSv1.2"});
            s.setEnabledCipherSuites(new String[] {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"});
            assertEquals(owner, ask(s, its));
        }
        byte[] ticket = TlsHellos.ticket(sent.toByteArray());
        // (JDK 25 resumes only sessions with the certificate that is shown to clients without a name: here that of blue.)
        if (owner.equals("blue")) {
            assertFalse(certificate(said(List.of(its), ticket), its), "resumed: no certificate is shown");
        }
        byte[] said = said(List.of(others), ticket);
        assertTrue(certificate(said, others), java.util.HexFormat.of().formatHex(said));
        assertFalse(certificate(said, its));
        for (List<String> nobodys : List.of(List.of("nobody.test"), List.<String>of())) {
            assertEquals("15030300020270", java.util.HexFormat.of().formatHex(said(nobodys, ticket)));
        }
    }

    private static boolean certificate(byte[] said, String name) {
        return new String(said, StandardCharsets.ISO_8859_1).contains(name);
    }

    /** All that the proxy says to a ClientHello with these names and the ticket, and no more from the client. */
    private byte[] said(List<String> names, byte[] ticket) throws Exception {
        return said(TlsHellos.records(TlsHellos.tls12(names, ticket), 16_000));
    }

    /** Two names, in one list or in two, which two readers may take differently: that is no hello, whosever they are. */
    @Test
    void twoNamesInOneHello() throws Exception {
        for (List<String> names : List.of(List.of("red.test", "blue.test"), List.of("blue.test", "red.test"), List.of("red.test", "nobody.test"),
                List.of("nobody.test", "red.test"), List.of("red.test", "red.test"))) {
            byte[] one = said(names, new byte[0]);
            byte[] two = said(TlsHellos.records(TlsHellos.twoLists(names.subList(0, 1), names.subList(1, 2)), 16_000));
            for (byte[] said : List.of(one, two)) {
                // (An alert and no more: the proxy's own, or the JDK's that such a hello is none.)
                assertEquals(7, said.length, names + " " + hex(said));
                assertEquals(0x15, said[0]);
            }
        }
    }

    /** TLS 1.2 has a second handshake on the same connection, whose ClientHello is encrypted: there is none with groups. */
    @Test
    void noRenegotiation() throws Exception {
        for (String name : new String[] {"red.test", "blue.test", "nobody.test", null}) {
            for (boolean resumed : new boolean[] {true, false}) {
                SSLSocket s = over(SslContexts.trusting(CA.getCertificate()), "red.test", "TLSv1.2");
                assertEquals("red", ask(s, "red.test"));
                int before = red.asked().get();
                assertThrows(IOException.class, () -> renegotiate(s, name, resumed), name + " " + resumed);
                assertEquals(before, red.asked().get());
                assertEquals(0, blue.asked().get());
            }
        }
    }

    private static void renegotiate(SSLSocket s, String name, boolean resumed) throws IOException {
        SSLParameters p = s.getSSLParameters();
        p.setServerNames(name == null ? List.of() : List.of(new SNIHostName(name)));
        s.setSSLParameters(p);
        if (!resumed) s.getSession().invalidate();
        s.startHandshake();
        ask(s, "red.test");
    }

    /** A proxy without groups looks at none of this: what the JDK takes goes on, with whatever name. */
    @Test
    void withoutGroupsTheHandshakeIsTheJdks() throws Exception {
        proxy = MicroProxy.bootstrap().withPort(0).withSslContextSource(certificates()).withTlsProtocols("TLSv1.3", "TLSv1.2")
                .withReverseProxy("http://" + red.at()).start();
        closing.add(proxy::abort);
        for (String name : new String[] {null, "nobody.test"}) {
            SSLSocket s = over(SslContexts.trusting(CA.getCertificate()), "red.test", "TLSv1.2");
            assertEquals("red", ask(s, "red.test"));
            renegotiate(s, name, false);
        }
        assertEquals(0x16, twoHellos(List.of("red.test"), List.of())[0]);
        assertEquals(0x16, twoHellos(List.of("red.test"), List.of("blue.test"))[0]);
        // (More records than are taken with groups.)
        assertEquals(0x16, said(TlsHellos.records(hello("nobody.test"), 1))[0]);
    }

    /** A whole ClientHello of TLS 1.3, which needs no second one. */
    private static byte[] hello(String name) throws Exception {
        byte[] none = {0x16, 3, 3, 0, 44, 2, 0, 0, 40, 3, 3};
        return TlsHellos.tls13(List.of(name), Arrays.copyOf(none, 49));
    }

    private static byte[] joined(byte[]... parts) {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        for (byte[] p : parts) all.writeBytes(p);
        return all.toByteArray();
    }

    @Test
    void aHelloInPieces() throws Exception {
        byte[] hello = hello("red.test");
        for (int records : new int[] {1, 2, 32}) {
            byte[] said = said(TlsHellos.records(hello, (hello.length + records - 1) / records));
            assertEquals(0x16, said[0], "in " + records);
        }
        for (String name : List.of("red.test", "nobody.test")) {
            byte[] one = hello(name);
            // (Nothing is said, whoever's the name is: it has not been looked for.)
            assertEquals(0, said(TlsHellos.records(one, 1)).length, name);
            assertEquals(0, said(TlsHellos.records(one, one.length / 33)).length, name);
        }
        // (The same for the second one, which has the connection's name.)
        for (int size : new int[] {1, 16_000}) {
            try (Socket s = new Socket(at().getAddress(), at().getPort())) {
                s.setSoTimeout(20_000);
                s.getOutputStream().write(TlsHellos.records(TlsHellos.tls13(List.of("red.test"), null), 16_000));
                byte[] retry = record(s);
                s.getOutputStream().write(TlsHellos.records(TlsHellos.tls13(List.of("red.test"), retry), size));
                assertEquals(size == 1 ? 0x15 : 0x16, record(s)[0], "" + size);
            }
        }
    }

    /** One that says it has more than 64 KiB is not waited for: the first one and the second. */
    @Test
    void aHelloThatIsTooLarge() throws Exception {
        for (boolean second : new boolean[] {false, true}) {
            for (int size : new int[] {(1 << 16) + 1, (1 << 24) - 1}) {
                try (Socket s = new Socket(at().getAddress(), at().getPort())) {
                    s.setSoTimeout(20_000);
                    byte[] retry = null;
                    if (second) {
                        s.getOutputStream().write(TlsHellos.records(TlsHellos.tls13(List.of("red.test"), null), 16_000));
                        retry = record(s);
                    }
                    byte[] hello = second ? TlsHellos.tls13(List.of("red.test"), retry) : hello("red.test");
                    hello[1] = (byte) (size >> 16);
                    hello[2] = (byte) (size >> 8);
                    hello[3] = (byte) size;
                    s.getOutputStream().write(TlsHellos.records(hello, 16_000));
                    s.setSoTimeout(5_000); // (half of the time for a handshake)
                    assertTrue(drained(s), second + " " + size);
                }
            }
        }
    }

    /** More than one where one is due: in one record, in two, before and after the version is agreed on. */
    @Test
    void noHelloThatNobodyAskedFor() throws Exception {
        byte[] red13 = hello("red.test");
        byte[] first = TlsHellos.tls13(List.of("red.test"), null);
        for (String other : List.of("red.test", "blue.test")) {
            byte[] second = hello(other);
            // (Behind it in the same record, whole or in part, where nobody would look for its name.)
            assertEquals("15030300020270", hex(said(TlsHellos.records(joined(red13, second), 16_000))));
            assertEquals("15030300020270", hex(said(TlsHellos.records(joined(first, second), 16_000))));
            assertEquals("15030300020270", hex(said(TlsHellos.records(joined(first, Arrays.copyOf(second, 3)), 16_000))));
            // (A handshake that is over its first one, or is of TLS 1.2: the JDK ends it.)
            for (byte[] begun : List.of(red13, TlsHellos.tls12(List.of("red.test"), new byte[0]))) {
                ends(joined(TlsHellos.records(begun, 16_000), TlsHellos.records(second, 16_000)));
            }
            // (After a HelloRetryRequest: two of them.)
            try (Socket s = new Socket(at().getAddress(), at().getPort())) {
                s.setSoTimeout(20_000);
                s.getOutputStream().write(TlsHellos.records(first, 16_000));
                byte[] retry = record(s);
                byte[] asked = TlsHellos.records(TlsHellos.tls13(List.of("red.test"), retry), 16_000);
                s.getOutputStream().write(joined(asked, TlsHellos.records(second, 16_000)));
                assertTrue(drained(s), "it ends");
            }
        }
        assertEquals(0, blue.asked().get());
        assertEquals(0, red.asked().get());
    }

    private void ends(byte[] sent) throws Exception {
        try (Socket s = new Socket(at().getAddress(), at().getPort())) {
            s.setSoTimeout(5_000);
            s.getOutputStream().write(sent);
            assertTrue(drained(s), "it ends");
        }
    }

    /** Whether the proxy ends the connection, without the client doing so. */
    private static boolean drained(Socket s) {
        try {
            s.getInputStream().readAllBytes();
            return true;
        } catch (java.net.SocketTimeoutException e) {
            return false;
        } catch (IOException reset) {
            return true;
        }
    }

    /** One that comes byte by byte, or never ends, has the time of a handshake in all: the first one and the second. */
    @Test
    void aHelloThatNeverEnds() throws Exception {
        serve(groups(group(RED, red.at())), b -> b.withTlsHandshakeTimeout(Duration.ofSeconds(1)));
        byte[] hello = TlsHellos.records(hello("red.test"), 16_000);
        byte[] first = TlsHellos.records(TlsHellos.tls13(List.of("red.test"), null), 16_000);
        for (boolean second : new boolean[] {false, true}) {
            try (Socket s = new Socket(at().getAddress(), at().getPort())) {
                s.setSoTimeout(50);
                long began = System.nanoTime();
                if (second) s.getOutputStream().write(first);
                int sent = 0;
                boolean over = false;
                while (!over && System.nanoTime() - began < TimeUnit.SECONDS.toNanos(10)) {
                    try {
                        if (sent < hello.length - 1) s.getOutputStream().write(hello[sent++]);
                        // (The read's timeout is the pause between two bytes.)
                        over = s.getInputStream().read() < 0;
                    } catch (java.net.SocketTimeoutException e) {
                        // still open
                    } catch (IOException e) {
                        over = true;
                    }
                }
                long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began);
                assertTrue(over && took < 8_000, second + ": " + took + " ms");
            }
        }
        // (Nor may it say nothing at all.)
        try (Socket s = new Socket(at().getAddress(), at().getPort())) {
            s.setSoTimeout(8_000);
            assertTrue(drained(s));
        }
    }

    /** All that the proxy says to {@code sent}, after which the client ends its side. */
    @Override
    byte[] said(byte[] sent) throws IOException {
        try (Socket s = new Socket(at().getAddress(), at().getPort())) {
            s.setSoTimeout(20_000);
            s.getOutputStream().write(sent);
            s.shutdownOutput();
            return s.getInputStream().readAllBytes();
        }
    }

    private static String hex(byte[] b) {
        return java.util.HexFormat.of().formatHex(b);
    }

    /** A client without a key share is asked for another ClientHello, which may have another name. */
    @Test
    void noSecondHelloWithAnotherName() throws Exception {
        for (List<String> second : List.of(List.of("blue.test"), List.of("nobody.test"), List.<String>of())) {
            byte[] said = twoHellos(List.of("red.test"), second);
            assertEquals("15030300020270", java.util.HexFormat.of().formatHex(said), second.toString());
        }
        // (With the same one it goes on, to the handshake's encrypted part.)
        byte[] said = twoHellos(List.of("red.test"), List.of("red.test"));
        assertNotEquals(0x15, said[0], java.util.HexFormat.of().formatHex(said));
    }

    /** What the proxy says to the second of two ClientHellos. */
    private byte[] twoHellos(List<String> first, List<String> second) throws Exception {
        try (Socket s = new Socket(at().getAddress(), at().getPort())) {
            s.setSoTimeout(20_000);
            s.getOutputStream().write(TlsHellos.records(TlsHellos.tls13(first, null), 16_000));
            byte[] retry = record(s);
            assertEquals(0x16, retry[0], "a HelloRetryRequest");
            s.getOutputStream().write(TlsHellos.records(TlsHellos.tls13(second, retry), 16_000));
            return record(s);
        }
    }

    private static byte[] record(Socket s) throws IOException {
        byte[] head = s.getInputStream().readNBytes(5);
        if (head.length < 5) return Arrays.copyOf(head, 5);
        byte[] all = Arrays.copyOf(head, 5 + ((head[3] & 0xff) << 8 | head[4] & 0xff));
        s.getInputStream().readNBytes(all, 5, all.length - 5);
        return all;
    }

    /** Tickets that are offered whatever name is asked for. */
    private static final class AnyName implements ClientSessionStore {
        private final ClientSessionStore all = new ClientSessionMemoryCache();

        @Override
        public void put(String key, SessionTicket ticket) {
            all.put("any", ticket);
        }

        @Override
        public SessionTicket take(String key) {
            return all.take("any");
        }
    }

    private static H3TestClient.Options options(SessionCache sessions, boolean early) {
        H3TestClient.Options o = new H3TestClient.Options();
        o.sessions = sessions;
        o.earlyData = early;
        return o;
    }

    /** How a client is refused over QUIC: all that it is told. */
    private String refusal(String name, H3TestClient.Options options) {
        IOException e = assertThrows(IOException.class, () -> {
            try (H3TestClient h3 = H3TestClient.connect(at(), name, null, options)) {
                h3.get("/");
            }
        });
        return e.getClass().getName() + ": " + e.getMessage();
    }

    private static final class Tickets implements ClientSessionStore {
        private final java.util.concurrent.atomic.AtomicInteger given = new java.util.concurrent.atomic.AtomicInteger();
        private final AnyName all = new AnyName();

        @Override
        public void put(String key, SessionTicket ticket) {
            given.incrementAndGet();
            all.put(key, ticket);
        }

        @Override
        public SessionTicket take(String key) {
            return all.take(key);
        }
    }

    /** Nobody gets a ticket over QUIC, nor sends a request before the handshake is over, whatever the options of HTTP/3 say. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void noTicketsOverQuic(boolean early) throws Exception {
        GroupRulesProbe.anySettings();
        serve(groups(group(RED, red.at()), group(BLUE, blue.at())), b -> b.withHttp3(true)
                .withHttp3Options(Http3Options.builder().zeroRtt(true).build()));
        Tickets tickets = new Tickets();
        SessionCache sessions = new SessionCache(tickets, TokenStore.NONE);
        for (String owner : List.of("red", "red", "blue")) {
            try (H3TestClient h3 = H3TestClient.connect(at(), owner + ".test", CA.getCertificate(), options(sessions, early))) {
                assertTrue(h3.quic.awaitHandshake(Duration.ofSeconds(10)));
                // (The second answer comes after whatever follows the handshake.)
                assertEquals(owner, h3.get("/").text());
                assertEquals(owner, h3.get("/").text());
                assertFalse(h3.quic.isResumed());
                assertFalse(h3.quic.earlyDataAccepted());
            }
        }
        assertEquals(0, tickets.given.get());
    }

    /** What a client kept of a group's connection is no good once the name is another's, or the group is sealed. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aQuicSessionOfBefore(boolean sealed) throws Exception {
        SessionCache sessions = new SessionCache(new AnyName(), TokenStore.NONE);
        try (H3TestClient h3 = H3TestClient.connect(at(), "red.test", CA.getCertificate(), options(sessions, false))) {
            assertEquals("red", h3.get("/").text());
            assertEquals("red", h3.get("/").text());
        }
        int before = red.asked().get();
        proxy.reload(b -> b.withGroups(sealed ? sealed() : transferred(), GroupDirection.INBOUND));
        if (sealed) {
            String nobodys = refusal("nobody.test", options(null, false));
            assertEquals(nobodys, refusal("red.test", options(null, false)));
            assertEquals(nobodys, refusal("red.test", options(sessions, false)));
            assertEquals(nobodys, refusal("red.test", options(sessions, true)));
        } else {
            try (H3TestClient h3 = H3TestClient.connect(at(), "red.test", CA.getCertificate(), options(sessions, false))) {
                assertEquals("blue", h3.get("/").text());
                assertFalse(h3.quic.isResumed(), "a handshake of its own");
            }
        }
        assertEquals(before, red.asked().get());
    }

    private Groups sealed() {
        return groups(group(RED, red.at()).state(GroupSettings.State.SEALED), group(BLUE, blue.at()));
    }

    /** The name of red's is blue's. */
    private Groups transferred() {
        return groups(GroupSettings.builder(RED).serverNames("other.red.test").servers(red.at()).routes(app(red.at())),
                GroupSettings.builder(BLUE).serverNames("blue.test", "red.test").servers(blue.at()).routes(app(blue.at())));
    }

    /** The same over TCP. A session may go on there under its own name: whose the connection is, is looked up all the same. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aTcpSessionOfBefore(boolean sealed) throws Exception {
        SSLContext twelve = SslContexts.trusting(CA.getCertificate());
        SSLContext thirteen = SslContexts.trusting(CA.getCertificate());
        for (SSLContext c : List.of(twelve, thirteen)) {
            try (SSLSocket s = over(c, "red.test", c == twelve ? "TLSv1.2" : "TLSv1.3")) {
                assertEquals("red", ask(s, "red.test"));
            }
        }
        int before = red.asked().get();
        proxy.reload(b -> b.withGroups(sealed ? sealed() : transferred(), GroupDirection.INBOUND));
        for (SSLContext c : List.of(twelve, thirteen)) {
            String version = c == twelve ? "TLSv1.2" : "TLSv1.3";
            if (sealed) {
                String nobodys = assertThrows(IOException.class, () -> over(SslContexts.trusting(CA.getCertificate()), "nobody.test", version)).toString();
                assertEquals(nobodys, assertThrows(IOException.class, () -> over(c, "red.test", version)).toString());
            } else {
                try (SSLSocket s = over(c, "red.test", version)) {
                    assertEquals("blue", ask(s, "red.test"));
                }
            }
        }
        assertEquals(before, red.asked().get());
    }

    /** The name was red's as the handshake began, and is blue's by the time that it is over: the connection is neither's. */
    @Test
    void aNameThatMovesWithinAQuicHandshake() throws Exception {
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        Groups first = groups(group(RED, red.at()), group(BLUE, blue.at()));
        Groups then = transferred();
        // (Two questions are the handshake's: whose the name is, and what the group has.)
        Groups moving = new Groups() {
            private Groups now() {
                return asked.incrementAndGet() > 2 ? then : first;
            }

            @Override
            public java.util.Optional<Group> byServerName(String serverName) {
                return now().byServerName(serverName);
            }

            @Override
            public java.util.Optional<Login> byLogin(String user, String password) {
                return java.util.Optional.empty();
            }

            @Override
            public java.util.Optional<GroupSettings> current(Group group) {
                return now().current(group);
            }

            @Override
            public java.util.Optional<Group> ownerOf(String host, int port) {
                return now().ownerOf(host, port);
            }

            @Override
            public java.util.Set<Owner> ownersOf(java.net.InetAddress address, int port) {
                return now().ownersOf(address, port);
            }
        };
        serve(moving, true);
        refusal("red.test", options(null, false));
        assertTrue(asked.get() > 2);
        assertEquals(0, blue.asked().get());
        assertEquals(0, red.asked().get());
        try (H3TestClient h3 = H3TestClient.connect(at(), "red.test", CA.getCertificate())) {
            assertEquals("blue", h3.get("/").text());
        }
    }
}
