package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.QuicConnectionException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.SslContexts;

/** What one group, or somebody who is in none, tries in order to reach another group or to learn of it, from outside. */
class InboundGroupsTest extends InboundGroupsSetup {

    private static final byte[] UNRECOGNIZED_NAME = {0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70};

    // ---- what a stranger learns -------------------------------------------------------------------

    /** Three that are refused, and nothing tells them apart; the last is a group's, and sealed. */
    private static final List<List<String>> STRANGERS = List.of(List.of(), List.of("nobody.test"), List.of("gone.test"),
            List.of("localhost"), List.of("a.b.gone.test"), List.of("red.test.nobody.test"), List.of("red"), List.of("test"), List.of("*.red.test"),
            List.of("10.0.0.1"), List.of("red.test."), List.of("red.test.."), List.of("r\u00e9d.test"), List.of("red.test\0"), List.of(" red.test"));

    @ParameterizedTest
    @ValueSource(ints = {0x0303, 0x0304})
    void noNameAnUnknownNameAndASealedGroupLookAlike(int version) throws Exception {
        Server red = server("red");
        serve(groups(group(RED, red.at()), GroupSettings.builder(new Group("gone")).serverNames("gone.test", "*.gone.test").state(GroupSettings.State.SEALED)));
        assertEquals("red", body(get("red.test")));
        for (List<String> names : STRANGERS) {
            byte[] hello = TlsHellos.build(names, null, version);
            for (int size : new int[] {16_000, 7}) {
                assertArrayEquals(UNRECOGNIZED_NAME, said(TlsHellos.records(hello, size)), names + " in records of " + size);
            }
        }
    }

    /** As with a real client, which would say which certificate it got. */
    @Test
    void noStrangerSeesACertificate() throws Exception {
        serve(groups(group(RED, server("red").at()), GroupSettings.builder(new Group("gone")).serverNames("gone.test").state(GroupSettings.State.SEALED)));
        for (String name : new String[] {null, "nobody.test", "gone.test"}) {
            for (String protocol : List.of("TLSv1.2", "TLSv1.3")) {
                AtomicInteger certificates = new AtomicInteger();
                try (SSLSocket s = (SSLSocket) SslContexts.trustAll().getSocketFactory().createSocket(new Socket(at().getAddress(), at().getPort()), null, at().getPort(), true)) {
                    s.setSoTimeout(20_000);
                    SSLParameters p = s.getSSLParameters();
                    p.setProtocols(new String[] {protocol});
                    if (name != null) p.setServerNames(List.of(new SNIHostName(name)));
                    s.setSSLParameters(p);
                    IOException e = assertThrows(IOException.class, s::startHandshake, name + " " + protocol);
                    assertTrue(e.getMessage().contains("unrecognized_name"), e.toString());
                    if (s.getHandshakeSession() != null) {
                        try {
                            certificates.addAndGet(s.getHandshakeSession().getPeerCertificates().length);
                        } catch (javax.net.ssl.SSLPeerUnverifiedException none) {
                            // (As it has to be.)
                        }
                    }
                }
                assertEquals(0, certificates.get());
            }
        }
    }

    /** What is no TLS gets no answer that says what is here. */
    @Test
    void whatIsNoTlsGetsNothing() throws Exception {
        serve(groups(group(RED, server("red").at())));
        byte[] plain = said("GET http://red.test/ HTTP/1.1\r\nHost: red.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
        assertFalse(new String(plain, StandardCharsets.ISO_8859_1).contains("HTTP/"));
        assertArrayEquals(plain, said("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void overQuicTheyLookAlikeToo() throws Exception {
        serve(groups(group(RED, server("red").at()), GroupSettings.builder(new Group("gone")).serverNames("gone.test").state(GroupSettings.State.SEALED)), true);
        try (H3TestClient h3 = H3TestClient.connect(at(), "red.test", CA.getCertificate())) {
            assertEquals("red", h3.get("/").text());
        }
        List<String> seen = new ArrayList<>();
        for (String name : new String[] {null, "nobody.test", "gone.test", "a.gone.test", "localhost"}) {
            IOException e = assertThrows(IOException.class, () -> H3TestClient.connect(at(), name, null).close(), String.valueOf(name));
            assertTrue(e instanceof QuicConnectionException, e.toString());
            var error = ((QuicConnectionException) e).error();
            seen.add(error.kind() + " " + error.code() + " " + error.frameType() + " " + error.reason());
        }
        assertEquals(1, Set.copyOf(seen).size(), seen.toString());
        for (String word : List.of("red", "gone", "group", "sealed", ".test")) assertFalse(seen.getFirst().contains(word), seen.toString());
    }

    // ---- what is the same in two groups -------------------------------------------------------------

    /** Two whose files are the same but for the server: nothing that is kept by a name, {@code app}, is the other's. */
    @Test
    void clustersOfOneNameAreTwo() throws Exception {
        Server red = server("red");
        Server blue = server("blue");
        serve(groups(group(RED, red.at()), group(BLUE, blue.at())));
        for (int i = 0; i < 10; i++) {
            assertEquals("red", body(get("red.test")));
            assertEquals("blue", body(get("blue.test")));
        }
        try (SSLSocket r = connect("red.test"); SSLSocket b = connect("blue.test")) {
            for (int i = 0; i < 10; i++) {
                assertEquals("red", ask(r, "red.test"));
                assertEquals("blue", ask(b, "blue.test"));
            }
        }
        assertEquals(20, red.asked().get());
        assertEquals(20, blue.asked().get());
    }

    /** Whose turn it is in a cluster does not say how often another group's was asked. */
    @Test
    void turnsAreTheGroupsOwn() throws Exception {
        Server[] red = {server("r0"), server("r1")};
        Server[] blue = {server("b0"), server("b1")};
        serve(groups(group(RED, red[0].at(), red[1].at()), group(BLUE, blue[0].at(), blue[1].at())));
        List<String> turns = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            turns.add(body(get("red.test")));
            for (int k = 0; k <= i % 3; k++) get("blue.test");
        }
        for (int i = 2; i < 6; i++) assertEquals(turns.get(i - 2), turns.get(i), turns.toString());
        assertEquals(Set.of("r0", "r1"), Set.copyOf(turns));
    }

    // ---- where a request may go -----------------------------------------------------------------------

    /** As {@code groups}, but for whom an address is written. */
    private record Owned(Groups groups, Map<Integer, Set<Groups.Owner>> owners) implements Groups {
        @Override
        public Optional<Group> byServerName(String serverName) {
            return groups.byServerName(serverName);
        }

        @Override
        public Optional<Login> byLogin(String user, String password) {
            return groups.byLogin(user, password);
        }

        @Override
        public Optional<GroupSettings> current(Group group) {
            return groups.current(group);
        }

        @Override
        public Optional<Group> ownerOf(String host, int port) {
            return groups.ownerOf(host, port);
        }

        @Override
        public Set<Owner> ownersOf(InetAddress address, int port) {
            return owners.getOrDefault(port, Set.of());
        }
    }

    /** A program's own groups have no file that would be refused: the address that is connected to is judged. */
    @Test
    void aNameDoesNotLeadToAnothersAddress() throws Exception {
        Server server = server("blue");
        Groups.Owner red = new Groups.Owner(RED, false);
        Groups.Owner redToo = new Groups.Owner(RED, true);
        Groups.Owner blue = new Groups.Owner(BLUE, false);
        Groups.Owner blueToo = new Groups.Owner(BLUE, true);
        Groups two = groups(group(RED, "localhost:" + server.port() + " 127.0.0.0/8 ::1"), GroupSettings.builder(BLUE));
        List<Set<Groups.Owner>> refused = List.of(Set.of(blue), Set.of(blueToo), Set.of(red, blue), Set.of(redToo, blue), Set.of(red, blueToo));
        try (PolicyLines lines = new PolicyLines(false)) {
            for (Set<Groups.Owner> owners : refused) {
                serve(new Owned(two, Map.of(server.port(), owners)));
                String answer = get("red.test");
                assertTrue(answer.startsWith("HTTP/1.1 5"), owners + ": " + answer);
                for (String word : List.of("blue", "group", "127.0.0.1", "::1")) assertFalse(answer.contains(word), answer);
            }
            assertEquals(0, server.asked().get());
            TestSupport.eventually("a line for each", () -> lines.with("decision=denied", "kind=destination", "reason=another_group", "group=red").size() >= refused.size());
        }
        for (Set<Groups.Owner> owners : List.of(Set.of(red), Set.<Groups.Owner>of(), Set.of(redToo, blueToo))) {
            serve(new Owned(two, Map.of(server.port(), owners)));
            assertEquals("blue", body(get("red.test")), owners.toString());
        }
    }

    /** An internal address is not reached by a name without one written after it, and never outside what is. */
    @Test
    void aNameLeadsInsideOnlyWhereTheOperatorSays() throws Exception {
        Server server = server("red");
        serve(groups(group(RED, "localhost:" + server.port())));
        assertTrue(get("red.test").startsWith("HTTP/1.1 5"));
        serve(groups(group(RED, "localhost:" + server.port() + " 127.9.0.0/16 fd00::/8")));
        assertTrue(get("red.test").startsWith("HTTP/1.1 5"));
        assertEquals(0, server.asked().get());
        serve(groups(group(RED, "localhost:" + server.port() + " 127.0.0.0/16 ::1")));
        assertEquals("red", body(get("red.test")));
    }

    /** Who sends no ClientHello, or not all of one, has no group, and holds neither a place for long nor more than a few. */
    @Test
    void whoHasNoGroupHoldsLittle() throws Exception {
        Server red = server("red");
        serve(groups(group(RED, red.at())), b -> b.withMaxConnectionsPerClient(3).withTlsHandshakeTimeout(java.time.Duration.ofSeconds(1)));
        byte[] hello = TlsHellos.records(TlsHellos.build(List.of("red.test"), null, 0x0304), 16_000);
        List<Socket> held = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            Socket s = new Socket(at().getAddress(), at().getPort());
            closing.add(s);
            s.setSoTimeout(20_000);
            s.getOutputStream().write(hello, 0, 20);
            held.add(s);
        }
        try (Socket fourth = new Socket(at().getAddress(), at().getPort())) {
            fourth.setSoTimeout(20_000);
            assertEquals(-1, endOf(fourth));
        }
        for (Socket s : held) assertEquals(-1, endOf(s));
        // (The places are free again once the proxy has closed the connections.)
        TestSupport.eventually("a place", () -> {
            try {
                return "red".equals(body(get("red.test")));
            } catch (IOException e) {
                return false;
            }
        });
    }

    /** What is read last of a connection that the proxy ends, without a byte or with a reset. */
    private static int endOf(Socket s) {
        try {
            return s.getInputStream().read();
        } catch (java.net.SocketTimeoutException e) {
            throw new AssertionError("it is still open", e);
        } catch (IOException reset) {
            return -1;
        }
    }
}
