package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.impl.ReloadProbe;

/**
 * A reload with much open, and an authenticator that asks somebody else: the reload does not hang on it, does not
 * flood it, and asks it only if it is another one than before.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadManyTest {

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;
    private TestSupport.RawServer echo;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : new ArrayList<>(closing).reversed()) c.close();
    }

    private void start(ProxyAuthenticator login) {
        start(login, b -> { });
    }

    private void start(ProxyAuthenticator login, java.util.function.Consumer<HttpProxyServerBootstrap> more) {
        echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closing.add(echo);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withProxyAuthenticator(login);
        more.accept(b);
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private Socket tunnel(String user) throws IOException {
        Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closing.add(s);
        s.setSoTimeout(20_000);
        String target = "127.0.0.1:" + echo.port();
        write(s.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: Basic "
                + Base64.getEncoder().encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8)) + "\r\n\r\n");
        String head = readUntil(s.getInputStream(), "\r\n\r\n");
        if (!head.startsWith("HTTP/1.1 200")) throw new IOException(head);
        // (It is one that lasts from the first byte through it on, which is a moment after the answer.)
        if (!goesOn(s)) throw new IOException("no tunnel");
        return s;
    }

    private static boolean goesOn(Socket s) {
        try {
            write(s.getOutputStream(), "ping\n");
            return readUntil(s.getInputStream(), "\n").equals("ping\n");
        } catch (IOException e) {
            return false;
        }
    }

    /** Lets everybody in, as slowly as a remote service, and counts how often and how many at a time it is asked. */
    private static final class Remote implements ProxyAuthenticator {
        final AtomicInteger asked = new AtomicInteger();
        final AtomicInteger now = new AtomicInteger();
        final AtomicInteger most = new AtomicInteger();
        private final long millis;

        Remote(long millis) {
            this.millis = millis;
        }

        @Override
        public boolean authenticate(String userName, String password) {
            asked.incrementAndGet();
            most.accumulateAndGet(now.incrementAndGet(), Math::max);
            try {
                Thread.sleep(millis);
            } catch (InterruptedException e) {
                return false;
            } finally {
                now.decrementAndGet();
            }
            return true;
        }
    }

    /** 400 tunnels of 40 users: 40 questions, as many at a time as is set. */
    @Test
    void aServiceIsAskedOnceForEachLoginAndIsNotFlooded() throws Exception {
        start(new Remote(0));
        List<Socket> tunnels = new ArrayList<>();
        for (int i = 0; i < 400; i++) tunnels.add(tunnel("user" + i % 40));
        Remote slow = new Remote(100);
        HttpProxyServer.Reloaded reloaded = proxy.reload(b -> b.withProxyAuthenticator(slow).withReloadMaxLoginChecks(8));
        assertEquals("ended 0, unjudged 0, not ended []",
                "ended " + reloaded.ended() + ", unjudged " + reloaded.unjudged() + ", not ended " + reloaded.notEnded());
        assertEquals(40, slow.asked.get());
        assertTrue(slow.most.get() <= 8, "at a time: " + slow.most);
        for (Socket s : tunnels) assertTrue(goesOn(s));
    }

    /**
     * A service that does not answer: the reload ends all the same, those it was not told about in time are ended and
     * counted, and others are served meanwhile.
     */
    @Test
    void whoIsNotConfirmedInTimeIsEndedAndTheReloadGoesOn() throws Exception {
        start(new Remote(0));
        List<Socket> tunnels = new ArrayList<>();
        for (int i = 0; i < 60; i++) tunnels.add(tunnel("user" + i));
        Socket bobs = tunnel("bob");
        CountDownLatch hanging = new CountDownLatch(1);
        AtomicInteger asked = new AtomicInteger();
        ProxyAuthenticator hangs = (user, password) -> {
            if (user.equals("bob")) return true;
            asked.incrementAndGet();
            hanging.countDown();
            // (Nor does it heed an interrupt.)
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
            while (System.nanoTime() < until) java.util.concurrent.locks.LockSupport.parkNanos(until - System.nanoTime());
            return true;
        };
        try (LogLines log = new LogLines("org.microproxy.impl.DefaultHttpProxyServer")) {
            long begun = System.nanoTime();
            CompletableFuture<HttpProxyServer.Reloaded> reload =
                    CompletableFuture.supplyAsync(() -> proxy.reload(b -> b.withProxyAuthenticator(hangs)
                            .withReloadMaxLoginChecks(16).withReloadLoginTimeout(java.time.Duration.ofSeconds(2))));
            assertTrue(hanging.await(20, TimeUnit.SECONDS));
            assertTrue(goesOn(tunnel("bob")), "nobody else is served meanwhile");
            HttpProxyServer.Reloaded reloaded = reload.get(30, TimeUnit.SECONDS);
            assertTrue(TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - begun) < 14, "waited for the service");
            // (Bob's old tunnel may have had no turn, with 16 that hang.)
            assertTrue(reloaded.unjudged() == 60 || reloaded.unjudged() == 61, reloaded.toString());
            assertEquals(reloaded.unjudged(), reloaded.ended());
            // Those that had no turn are not asked about as the time is over: that would be all at once.
            assertTrue(asked.get() <= 17, "asked: " + asked);
            String line = log.await(reloaded.unjudged() + " of 61 logins were not confirmed");
            assertTrue(line.contains("within 2000 ms") && !line.contains("user1") && !line.contains("bob"), line);
        }
        for (Socket s : tunnels) assertTrue(!goesOn(s), "goes on unconfirmed");
        bobs.close();
    }

    /** The log names the setting to raise: here the number, as some were answered and others had no turn. */
    @Test
    void theLogSaysWhatToRaise() throws Exception {
        start(new Remote(0));
        for (int i = 0; i < 20; i++) tunnel("user" + i);
        AtomicInteger asked = new AtomicInteger();
        ProxyAuthenticator answersTwo = (user, password) -> {
            if (asked.incrementAndGet() <= 2) return true;
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException e) {
                return false;
            }
            return true;
        };
        try (LogLines log = new LogLines("org.microproxy.impl.DefaultHttpProxyServer")) {
            HttpProxyServer.Reloaded r = proxy.reload(b -> b.withProxyAuthenticator(answersTwo).withReloadMaxLoginChecks(3)
                    .withReloadLoginTimeout(java.time.Duration.ofSeconds(1)));
            assertEquals(18, r.unjudged());
            assertEquals(5, asked.get());
            String line = log.await("18 of 20 logins were not confirmed");
            assertTrue(line.contains("raise reload_max_login_checks (3)"), line);
        }
    }

    /** A list of the proxy's own needs no turn: who is gone from it ends, however little time and few questions are allowed. */
    @Test
    void aLocalListIsNotWaitedFor() throws Exception {
        start(new Remote(0));
        List<Socket> tunnels = new ArrayList<>();
        BasicCredentials.Builder left = BasicCredentials.builder();
        for (int i = 0; i < 100; i++) {
            tunnels.add(tunnel("user" + i));
            if (i % 2 == 0) left.add("user" + i, "pw");
        }
        HttpProxyServer.Reloaded r = proxy.reload(b -> b.withProxyAuthenticator(left.build()).withReloadMaxLoginChecks(1)
                .withReloadLoginTimeout(java.time.Duration.ofMillis(1)));
        assertEquals("50 0", r.ended() + " " + r.unjudged());
        for (int i = 0; i < 100; i++) assertEquals(i % 2 == 0, goesOn(tunnels.get(i)), "user" + i);
    }

    /** Two reloads at a time: the second begins when the first is done, so the service is never asked by both. */
    @Test
    void reloadsDoNotAskTogether() throws Exception {
        start(new Remote(0));
        for (int i = 0; i < 20; i++) tunnel("user" + i);
        Remote both = new Remote(20);
        List<CompletableFuture<HttpProxyServer.Reloaded>> reloads = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            // (Each another authenticator, which asks the same service.)
            ProxyAuthenticator another = new ProxyAuthenticator() {
                @Override
                public boolean authenticate(String user, String password) {
                    return both.authenticate(user, password);
                }
            };
            reloads.add(CompletableFuture.supplyAsync(
                    () -> proxy.reload(b -> b.withProxyAuthenticator(another).withReloadMaxLoginChecks(4))));
        }
        for (var r : reloads) assertEquals(0, r.get(30, TimeUnit.SECONDS).ended());
        assertEquals(40, both.asked.get());
        assertTrue(both.most.get() <= 4, "at a time: " + both.most);
    }

    /** A client that comes back is asked about too; if the settings change again meanwhile, the newest decide, and only they ask. */
    @Test
    void aQuestionOfReplacedSettingsIsGivenUp() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(s -> {
            while (true) {
                if (readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) return;
                write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        closing.add(origin);
        start(new Remote(0));
        Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closing.add(s);
        s.setSoTimeout(20_000);
        String get = "GET http://127.0.0.1:" + origin.port() + "/ HTTP/1.1\r\nHost: 127.0.0.1:" + origin.port() + "\r\n";
        write(s.getOutputStream(), get + "Proxy-Authorization: Basic YWxpY2U6cHc=\r\n\r\n");
        assertTrue(readUntil(s.getInputStream(), "\r\n\r\nok").startsWith("HTTP/1.1 200"));
        // (Else the request is asked about too, whose answer is there a moment before it is over.)
        TestSupport.eventually("the request is over", () -> ReloadProbe.held(proxy) == 0);
        CountDownLatch asking = new CountDownLatch(1);
        CountDownLatch givenUp = new CountDownLatch(1);
        proxy.reload(b -> b.withProxyAuthenticator((user, password) -> {
            asking.countDown();
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException e) {
                givenUp.countDown();
            }
            return false;
        }).withReloadLoginTimeout(java.time.Duration.ofMinutes(5)));
        write(s.getOutputStream(), get + "\r\n");
        assertTrue(asking.await(20, TimeUnit.SECONDS));
        proxy.reload(b -> b.withProxyAuthenticator(new Remote(0)));
        assertTrue(givenUp.await(20, TimeUnit.SECONDS));
        assertTrue(readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
    }

    /** A change that is about something else asks nobody, however the authenticator is just then; nor does a file read again. */
    @Test
    void aChangeOfSomethingElseAsksNobody() throws Exception {
        AtomicInteger asked = new AtomicInteger();
        start((user, password) -> {
            if (asked.incrementAndGet() > 1) throw new IllegalStateException("down");
            return true;
        });
        Socket s = tunnel("alice");
        HttpProxyServer.Reloaded reloaded = proxy.reload(b -> b.withNormalizePath(true).withAllowTrace(true));
        assertEquals(0, reloaded.ended());
        assertTrue(goesOn(s));
        assertEquals(1, asked.get());
    }

    @Test
    void credentialsReadAgainWithTheSameContentAreTheSame() throws Exception {
        start(BasicCredentials.parse("users", List.of("alice:pw", "bob:pw source=127.0.0.1")));
        Socket s = tunnel("alice");
        proxy.reload(b -> b.withProxyAuthenticator(BasicCredentials.parse("users", List.of("bob:pw source=127.0.0.1", "# a comment", "alice:pw"))));
        assertEquals(0, ReloadProbe.loginsAskedAgain(proxy));
        assertTrue(goesOn(s));
        // One more user is a change: asked, and let in; and not again for the next change of something else.
        proxy.reload(b -> b.withProxyAuthenticator(BasicCredentials.parse("users", List.of("alice:pw", "carol:pw"))));
        assertEquals(1, ReloadProbe.loginsAskedAgain(proxy));
        proxy.reload(b -> b.withAllowTrace(true));
        assertEquals(0, ReloadProbe.loginsAskedAgain(proxy));
        assertTrue(goesOn(s));
    }

    /** Lets everybody in, but does not come back when it is asked again for a reload, until {@code over}. */
    private record Hangs(CountDownLatch over) implements ProxyAuthenticator {
        @Override
        public boolean authenticate(String user, String password) {
            return true;
        }

        @Override
        public AuthResult authenticate(org.microproxy.http.HttpRequest request, FlowContext flow) {
            while (request.uri().equals("0.0.0.0:0") && over.getCount() > 0) {
                try {
                    over.await();
                } catch (InterruptedException e) {
                    // (It waits on.)
                }
            }
            return ProxyAuthenticator.super.authenticate(request, flow);
        }

        @Override
        public boolean equals(Object o) {
            return this == o;
        }

        @Override
        public int hashCode() {
            return System.identityHashCode(this);
        }
    }

    /**
     * An authenticator that does not return, whatever interrupts it, reload after reload: it keeps no more threads than were
     * allowed at a time, however often it is replaced. Whom nobody could be asked about is not let in, and the log says why.
     */
    @Test
    void anAuthenticatorThatNeverReturnsKeepsNoMoreThreads() throws Exception {
        CountDownLatch over = new CountDownLatch(1);
        try (LogLines log = new LogLines("org.microproxy.impl.DefaultHttpProxyServer")) {
            start(new Remote(0), b -> b.withReloadMaxLoginChecks(3).withReloadLoginTimeout(Duration.ofMillis(300)));
            for (int i = 0; i < 4; i++) {
                List<Socket> tunnels = new ArrayList<>();
                for (int user = 0; user < 5; user++) tunnels.add(tunnel("user" + user));
                proxy.reload(b -> b.withProxyAuthenticator(new Hangs(over)));
                for (Socket s : tunnels) assertFalse(goesOn(s), "not confirmed");
                long threads = Thread.getAllStackTraces().entrySet().stream()
                        .filter(e -> e.getKey().getName().startsWith("microproxy-login-again-") && java.util.Arrays.stream(e.getValue())
                                .anyMatch(f -> f.getClassName().equals(Hangs.class.getName()))).count();
                assertTrue(threads <= 3, "after " + (i + 1) + " reloads: " + threads);
            }
            log.await("does not return");
            // A list of our own needs none of them.
            Socket alice = tunnel("alice");
            proxy.reload(b -> b.withProxyAuthenticator(BasicCredentials.builder().add("alice", "pw").build()));
            assertTrue(goesOn(alice));
        } finally {
            over.countDown();
        }
    }

    /** A credential that is good once is refused when it is asked about again. */
    @Test
    void aOneTimeCredentialEndsWithItsAuthenticator() throws Exception {
        java.util.Set<String> used = java.util.concurrent.ConcurrentHashMap.newKeySet();
        ProxyAuthenticator once = (user, password) -> used.add(user);
        start(once);
        Socket s = tunnel("token1");
        proxy.reload(b -> b.withAllowTrace(true));
        assertTrue(goesOn(s));
        assertEquals(1, proxy.reload(b -> b.withProxyAuthenticator((user, password) -> once.authenticate(user, password))).ended());
        assertTrue(!goesOn(s));
        assertTrue(goesOn(tunnel("token2")));
    }
}
