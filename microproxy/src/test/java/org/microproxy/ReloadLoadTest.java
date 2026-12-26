package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.impl.ReloadProbe;

/** Many reloads under requests and tunnels: each request goes by one state, none is lost, and no state stays behind. */
@Timeout(value = 170, unit = TimeUnit.SECONDS)
class ReloadLoadTest {

    private static final int RELOADS = 200;
    private static final int TUNNELS = 100;

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    /**
     * Two settings that differ in two ways: by the first, requests go to server a and keep their mark; by the second,
     * they go to b without it. A request that goes by some of each would show. None is lost: one that a reload comes upon
     * before it is at its server goes there.
     */
    @Test
    void eachRequestGoesByOneState() throws Exception {
        Load load = new Load(true);
        for (int i = 1; i <= RELOADS; i++) load.reload(i % 2);
        load.end();
        assertEquals(0, load.mixed.get());
        assertEquals(0, load.again.get(), load.why.toString());
    }

    /** Where only the servers change, nobody is told to ask again. */
    @Test
    void noRequestIsLostAsServersChange() throws Exception {
        Load load = new Load(false);
        // (Fewer than of the others: each waits for all clients.)
        for (int i = 1; i <= RELOADS / 5; i++) {
            load.reload(i % 2);
            // (So no request meets more than a few of them.)
            int[] before = java.util.Arrays.stream(load.answered).mapToInt(AtomicInteger::get).toArray();
            TestSupport.eventually("an answer for each", () -> !load.lost.isEmpty()
                    || java.util.stream.IntStream.range(0, before.length).allMatch(c -> load.answered[c].get() > before[c]));
        }
        load.end();
        assertEquals(0, load.again.get());
    }

    /** Clients that ask one after the other, of a proxy that sends them to one server or another. */
    private final class Load {
        final AtomicInteger mixed = new AtomicInteger();
        /** Told to ask again. */
        final AtomicInteger again = new AtomicInteger();
        final AtomicInteger[] seen = {new AtomicInteger(), new AtomicInteger()};
        final AtomicInteger[] answered = java.util.stream.Stream.generate(AtomicInteger::new).limit(8).toArray(AtomicInteger[]::new);
        final List<String> lost = new CopyOnWriteArrayList<>();
        /** What the records of those say. */
        final List<String> why = new CopyOnWriteArrayList<>();
        private final AtomicBoolean over = new AtomicBoolean();
        private final List<Thread> clients = new ArrayList<>();
        private final List<Consumer<HttpProxyServerBootstrap>> settings;
        private final HttpProxyServer proxy;

        /** @param marks whether the second settings take the mark of requests too */
        Load(boolean marks) {
            int[] ports = new int[2];
            for (int i = 0; i < 2; i++) {
                int server = i;
                TestSupport.RawServer origin = TestSupport.rawServer(s -> {
                    for (String head; (head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).endsWith("\r\n\r\n"); ) {
                        seen[server].incrementAndGet();
                        boolean marked = head.toLowerCase(java.util.Locale.ROOT).contains("x-mark");
                        if (marks && marked != (server == 0)) mixed.incrementAndGet();
                        TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                });
                closing.add(origin);
                ports[i] = origin.port();
            }
            settings = List.of(b -> b.withReverseRoutes(to(ports[0])).withStrippedRequestHeaders(),
                    b -> b.withReverseRoutes(to(ports[1])).withStrippedRequestHeaders(marks ? new String[] {"x-mark"} : new String[0]));
            HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withSharedServerConnectionPool(true)
                    .plusActivityTracker(new ActivityTrackerAdapter() {
                        @Override
                        public void flowEnded(org.microproxy.FlowRecord r) {
                            if (r.responseCode() == 503) why.add("" + r.responseCodeDetails());
                        }
                    });
            settings.get(0).accept(b);
            proxy = b.start();
            closing.add(proxy::abort);
            for (AtomicInteger answers : answered) clients.add(Thread.ofVirtual().start(() -> ask(answers)));
        }

        private void ask(AtomicInteger answers) {
            while (!over.get()) {
                try (Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
                    s.setSoTimeout(20_000);
                    while (!over.get()) {
                        TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: client.test\r\nX-Mark: 1\r\n\r\n");
                        String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                        s.getInputStream().readNBytes(Integer.parseInt(head.replaceAll("(?is).*content-length: (\\d+).*", "$1")));
                        answers.incrementAndGet();
                        if (head.startsWith("HTTP/1.1 200")) continue;
                        if (!head.startsWith("HTTP/1.1 503")) throw new IOException(head);
                        again.incrementAndGet();
                        if (head.toLowerCase(java.util.Locale.ROOT).contains("connection: close")) break;
                    }
                } catch (IOException | RuntimeException e) {
                    lost.add(e.toString());
                    return;
                }
            }
        }

        void reload(int i) {
            proxy.reload(settings.get(i));
        }

        void end() throws InterruptedException {
            over.set(true);
            for (Thread t : clients) assertTrue(t.join(java.time.Duration.ofSeconds(30)), "a client waits for an answer");
            assertEquals(List.of(), lost);
            assertTrue(seen[0].get() > 0 && seen[1].get() > 0, seen[0] + " " + seen[1]);
            System.out.println("LOAD reloads=" + RELOADS + " requests=" + (seen[0].get() + seen[1].get()) + " again=" + again + " mixed=" + mixed);
        }
    }

    private static ReverseRoutes to(int port) {
        return ReverseRoutes.of(ReverseRoutes.route().to(UpstreamCluster.parse("web=http://127.0.0.1:" + port)));
    }

    /** A tunnel for each state there has been: all go on, and once they are over nothing holds the states. */
    @Test
    void statesGoWithTheTunnelsThatUsedThem() throws Exception {
        TestSupport.RawServer echo = TestSupport.rawServer(s -> s.getInputStream().transferTo(s.getOutputStream()));
        closing.add(echo);
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).start();
        closing.add(proxy::abort);
        List<java.lang.ref.WeakReference<Object>> states = new ArrayList<>();
        List<Socket> tunnels = new ArrayList<>();
        String to = "127.0.0.1:" + echo.port();
        for (int i = 0; i < TUNNELS; i++) {
            Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
            closing.add(s);
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), "CONNECT " + to + " HTTP/1.1\r\nHost: " + to + "\r\n\r\n");
            assertTrue(TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            tunnels.add(s);
            states.add(new java.lang.ref.WeakReference<>(ReloadProbe.state(proxy)));
            boolean trace = i % 2 == 0;
            HttpProxyServer.Reloaded r = proxy.reload(b -> b.withAllowTrace(trace));
            assertEquals(0, r.ended());
        }
        for (Socket s : tunnels) {
            TestSupport.write(s.getOutputStream(), "ping\n");
            assertEquals("ping\n", TestSupport.readUntil(s.getInputStream(), "\n"));
        }
        System.gc();
        System.out.println("STATES tunnels=" + TUNNELS + " held=" + ReloadProbe.held(proxy) + " heap_kb="
                + (Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) / 1024);
        for (Socket s : tunnels) s.close();
        TestSupport.eventually("nothing held", () -> ReloadProbe.held(proxy) == 0);
        TestSupport.eventually("the states collected", () -> {
            System.gc();
            return states.stream().allMatch(r -> r.get() == null);
        });
        assertTrue(Thread.getAllStackTraces().keySet().stream().noneMatch(t -> t.getName().startsWith("microproxy-login-again")));
    }
}
