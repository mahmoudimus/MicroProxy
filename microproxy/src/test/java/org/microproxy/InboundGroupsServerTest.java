package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;
import org.microproxy.impl.GroupRulesProbe;

/**
 * Two groups that have the same cluster, and even the same server: what the proxy keeps of one's connections, and what it finds
 * out for it, is not the other's. Settings that do not go with groups are let through here, so that more is kept.
 */
class InboundGroupsServerTest extends InboundGroupsSetup {

    @Test
    void noConnectionToAServerIsShared() throws Exception {
        H2TestOrigin app = http2();
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        String server = "app.test:" + app.port() + " 127.0.0.0/8 shared";
        serve(apart(at(RED, "https", server), at(BLUE, "https", server)), sharing(false));
        String red = asked(RED);
        assertEquals(red, asked(RED), "another client of the group may go by the same connection");
        String blue = asked(BLUE);
        assertNotEquals(red, blue);
        assertEquals(blue, asked(BLUE));
        assertEquals(red, asked(RED));
        assertEquals(2, app.accepts.get());
    }

    /** The server was red's, and is blue's now: no connection that red's requests were on is handed on. */
    @Test
    void aServerThatMovesLeavesItsConnectionsBehind() throws Exception {
        H2TestOrigin app = http2();
        Server other = server("red");
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        String server = "app.test:" + app.port() + " 127.0.0.0/8";
        serve(groups(at(RED, "https", server), at(BLUE, "http", other.at())), sharing(false));
        String red = asked(RED);
        proxy.reload(b -> b.withGroups(groups(at(RED, "http", other.at()), at(BLUE, "https", server)), GroupDirection.INBOUND));
        assertNotEquals(red, asked(BLUE));
        assertEquals("red", asked(RED));
    }

    /** The certificate is good for both names, and both lead to the same address. */
    @Test
    void noConnectionServesTheNameOfAnothersServer() throws Exception {
        H2TestOrigin app = http2();
        for (String name : List.of("a.test", "b.test")) dns.put(name, List.of(new InetSocketAddress("127.0.0.1", 1)));
        serve(groups(at(RED, "https", "a.test:" + app.port() + " 127.0.0.0/8 shared"), at(BLUE, "https", "b.test:" + app.port() + " 127.0.0.0/8 shared")), sharing(true));
        String red = asked(RED);
        assertNotEquals(red, asked(BLUE));
        assertEquals(red, asked(RED));
        assertEquals(2, app.accepts.get());
    }

    /** The second group asks as the first one's connection is being made, which would be waited for if it were shared. */
    @Test
    void noGroupWaitsForAnothersConnection() throws Exception {
        H2TestOrigin app = http2();
        ServerSocket before = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(before);
        CountDownLatch go = new CountDownLatch(1);
        closing.add(go::countDown);
        AtomicInteger accepted = new AtomicInteger();
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = before.accept();
                    closing.add(s);
                    accepted.incrementAndGet();
                    Thread.ofVirtual().start(() -> relay(s, app, go));
                }
            } catch (IOException over) {
                // closed
            }
        });
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        String server = "app.test:" + before.getLocalPort() + " 127.0.0.0/8 shared";
        serve(apart(at(RED, "https", server), at(BLUE, "https", server)), sharing(false));
        List<FutureTask<String>> answers = new ArrayList<>();
        for (Group g : List.of(RED, BLUE)) {
            FutureTask<String> answer = new FutureTask<>(() -> asked(g));
            answers.add(answer);
            Thread.ofVirtual().start(answer);
            TestSupport.eventually("a connection for " + g, () -> accepted.get() == answers.size());
        }
        go.countDown();
        assertNotEquals(answers.get(0).get(), answers.get(1).get());
    }

    private static void relay(Socket from, H2TestOrigin app, CountDownLatch go) {
        try {
            go.await();
            Socket to = new Socket(TestSupport.LOOPBACK, app.port());
            Thread.ofVirtual().start(() -> copy(to, from));
            copy(from, to);
        } catch (IOException | InterruptedException e) {
            // over
        }
    }

    private static void copy(Socket from, Socket to) {
        try (from; to) {
            from.getInputStream().transferTo(to.getOutputStream());
        } catch (IOException over) {
            // closed
        }
    }

    /** A name of one group's leads to the other's server: by what its DNS says, the range that is written for it would have that. */
    @Test
    void aSharedLookupIsJudgedByEachGroupsOwnRules() throws Exception {
        Server red = server("red");
        InetAddress one = InetAddress.getByName("127.0.0.1");
        dns.put("app.test", List.of(new InetSocketAddress(one, 1)));
        GroupRulesProbe.anySettings();
        try (PolicyLines lines = new PolicyLines(false)) {
            // (The same name and port, and only one of the two may be led to this address.)
            serve(apart(at(RED, "http", "app.test:" + red.port() + " 127.0.0.1/32"), at(BLUE, "http", "app.test:" + red.port() + " 127.0.0.2/32")),
                    b -> b.withServerResolver(resolver()));
            assertEquals("red", asked(RED));
            assertRefused(get("blue.test"));
            assertEquals("red", asked(RED));
            assertEquals(2, red.asked().get());
            assertFalse(lines.with("kind=destination", "group=blue", "host=app.test").isEmpty(), lines.all().toString());
            assertTrue(lines.with("kind=destination", "group=red").isEmpty(), lines.all().toString());
        }
    }

    private static void assertRefused(String answer) {
        assertTrue(answer.startsWith("HTTP/1.1 403") || answer.startsWith("HTTP/1.1 50"), answer);
        for (String word : List.of("group", "red", "blue", "app", "127.0.0")) assertFalse(answer.contains(word), answer);
    }

    /** Neither the address of the cloud's metadata nor the proxy itself is anybody's server, whatever is written for it. */
    @Test
    void aServersNameLeadsNeitherToMetadataNorToTheProxy() throws Exception {
        GroupRulesProbe.anySettings();
        int port;
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = s.getLocalPort();
        }
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        dns.put("blue-app.test", List.of(new InetSocketAddress(InetAddress.getByName("fd00:ec2::254"), 1)));
        try (PolicyLines lines = new PolicyLines(false)) {
            serve(groups(at(RED, "http", "app.test:" + port + " 127.0.0.0/8"), at(BLUE, "http", "blue-app.test:80 fd00::/8")),
                    b -> b.withServerResolver(resolver()).withPort(port));
            assertRefused(get("red.test"));
            assertRefused(get("blue.test"));
            assertEquals(1, lines.with("kind=destination", "group=red", "reason=self_destination").size(), lines.all().toString());
            assertEquals(1, lines.with("kind=destination", "group=blue", "upstream=[fd00:ec2:0:0:0:0:0:254]:80").size(), lines.all().toString());
        }
    }

    /** Each line that names a cluster or a server says whose it is, and no answer does. */
    @Test
    void linesNameTheGroupAndAnswersDoNot() throws Exception {
        try (Socket closed = TestSupport.refusingPort()) {
            int nobody = closed.getLocalPort();
            Server blue = server("blue");
            serve(groups(at(RED, "http", "127.0.0.1:" + nobody), at(BLUE, "http", blue.at())), false);
            List<String> lines = logged(() -> {
                assertRefused(get("red.test"));
                assertEquals("blue", asked(BLUE));
                try (SSLSocket s = connect("blue.test", "h2"); H2TestClient h2 = H2TestClient.over(s, "blue.test").handshake()) {
                    h2.get(1, "/");
                    assertEquals(200, h2.response(1).status());
                }
            });
            assertTrue(lines.stream().anyMatch(l -> l.contains("127.0.0.1:" + nobody)), lines.toString());
            assertTrue(lines.stream().anyMatch(l -> l.contains(blue.at())), lines.toString());
            for (String line : lines) {
                if (line.contains("127.0.0.1:" + nobody)) assertTrue(line.matches("(?s).*group[ =]red\\b.*"), line);
                if (line.contains(blue.at())) assertTrue(line.matches("(?s).*group[ =]blue\\b.*"), line);
            }
        }
    }

    /** A connection that outlasts the client's, as those over HTTP/2 do, says whose it is too. */
    @Test
    void linesOfASharedConnectionNameTheGroup() throws Exception {
        H2TestOrigin app = http2();
        dns.put("app.test", List.of(new InetSocketAddress("127.0.0.1", 1)));
        String server = "app.test:" + app.port() + " 127.0.0.0/8 shared";
        serve(apart(at(RED, "https", server), at(BLUE, "https", server)), sharing(false));
        List<String> lines = logged(() -> {
            asked(RED);
            app.connections.getFirst().goAway(0x7fffffff, io.github.mahmoudimus.http2.ErrorCode.NO_ERROR);
            asked(BLUE);
            app.close();
            TestSupport.eventually("the end of the connections", () -> org.microproxy.impl.Http2OriginsProbe.open(proxy) == 0);
        });
        List<String> those = lines.stream().filter(l -> l.contains("app.test")).toList();
        assertTrue(those.size() > 4, lines.toString());
        for (String line : those) assertTrue(line.matches("(?s).*group[ =](red|blue)\\b.*"), line);
    }

    private static boolean ended(Socket s) {
        try {
            s.setSoTimeout(100);
            return s.getInputStream().read() < 0;
        } catch (java.net.SocketTimeoutException open) {
            return false;
        } catch (IOException over) {
            return true;
        }
    }

    /** A server sends more than it was asked for: the line about that says whose connection it was. */
    @Test
    void linesOfAPoisonedConnectionNameTheGroup() throws Exception {
        ServerSocket talks = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(talks);
        CountDownLatch answered = new CountDownLatch(1);
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = talks.accept();
                    closing.add(s);
                    TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nred");
                    answered.await();
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\n\r\n");
                }
            } catch (IOException | InterruptedException over) {
                // closed
            }
        });
        String at = "127.0.0.1:" + talks.getLocalPort();
        serve(groups(at(RED, "http", at)), false);
        List<String> lines;
        try (SSLSocket s = connect("red.test")) {
            lines = logged(() -> {
                assertEquals("red", ask(s, "red.test"));
                answered.countDown();
                TestSupport.eventually("the connection is closed", () -> closing.getLast() instanceof Socket c && ended(c));
            });
        }
        List<String> those = lines.stream().filter(l -> l.contains("no request asked for")).toList();
        assertFalse(those.isEmpty(), lines.toString());
        for (String line : those) assertTrue(line.contains(at) && line.matches("(?s).*group[ =]red\\b.*"), line);
    }
}
