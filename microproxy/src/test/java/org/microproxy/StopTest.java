package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.impl.CloseProbe;
import org.microproxy.impl.Http2OriginsProbe;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/** A stop that is interrupted, that others join, or that meets a request on its way. The drain time is ten minutes. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class StopTest {

    private final CountDownLatch answer = new CountDownLatch(1);
    private final CountDownLatch asked = new CountDownLatch(1);
    private final AtomicInteger open = new AtomicInteger();
    /** Answers {@code /held} once let to. */
    private final TestSupport.RawServer origin = TestSupport.rawServer(s -> {
        open.incrementAndGet();
        try {
            for (String head; !(head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n")).isEmpty(); ) {
                if (head.contains("/held")) {
                    asked.countDown();
                    answer.await();
                }
                TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        } finally {
            open.decrementAndGet();
        }
    });
    private final String authority = "127.0.0.1:" + origin.port();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        answer.countDown();
        if (proxy != null) proxy.abort();
        origin.close();
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).withDrainTime(Duration.ofMinutes(10))
                .withSharedServerConnectionPool(true);
    }

    private String request(String path) {
        return "GET http://" + authority + path + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n";
    }

    /** A client whose request the origin holds. */
    private Socket held() throws Exception {
        Socket client = ChainTestSupport.open(proxy.getListenAddress());
        TestSupport.write(client.getOutputStream(), request("/held"));
        asked.await();
        return client;
    }

    private static Thread thread(Runnable action) {
        return Thread.ofPlatform().daemon().start(action);
    }

    private static void awaitDrain(HttpProxyServer proxy, Thread stopping) {
        TestSupport.eventually("the drain", () -> proxy.state() == ServerState.DRAINING
                && stopping.getState() == Thread.State.TIMED_WAITING);
    }

    /** An interrupt ends the drain, not the stop: every connection closes, those in the pool too. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void anInterruptedStopClosesEverything(boolean before) throws Exception {
        proxy = bootstrap().start();
        try (Socket client = held(); Socket other = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(other.getOutputStream(), request("/"));
            assertTrue(TestSupport.readUntil(other.getInputStream(), "ok").startsWith("HTTP/1.1 200"));
            assertEquals(2, open.get(), "the held request's connection, and the pool's");
            AtomicBoolean interrupted = new AtomicBoolean();
            CountDownLatch closed = new CountDownLatch(1);
            AtomicBoolean interruptedAtClose = new AtomicBoolean();
            proxy.closeOnStop(() -> {
                interruptedAtClose.set(Thread.currentThread().isInterrupted());
                closed.countDown();
            });
            Thread stopping = thread(() -> {
                if (before) Thread.currentThread().interrupt();
                proxy.stop();
                interrupted.set(Thread.currentThread().isInterrupted());
            });
            if (!before) {
                awaitDrain(proxy, stopping);
                stopping.interrupt();
            }
            stopping.join();
            assertEquals(ServerState.STOPPED, proxy.state());
            assertTrue(interrupted.get(), "the interrupt kept");
            client.setSoTimeout(5_000);
            try {
                assertEquals(-1, client.getInputStream().read(), "the client's connection");
            } catch (SocketException reset) {
                // closed too
            }
            TestSupport.eventually("the pool's connection closed", () -> open.get() == 1);
            assertEquals(0, closed.getCount());
            assertFalse(interruptedAtClose.get(), "a resource would be closed by an interrupted thread");
        }
    }

    /** What ends the JVM must not return before the first stop has: its requests would be cut. */
    @Test
    void aSecondStopWaitsForTheFirst() throws Exception {
        proxy = bootstrap().start();
        try (Socket client = held()) {
            Thread first = thread(proxy::stop);
            awaitDrain(proxy, first);
            CompletableFuture<ServerState> after = new CompletableFuture<>();
            Thread second = thread(() -> {
                proxy.stop();
                after.complete(proxy.state());
            });
            TestSupport.eventually("waiting, or back", () -> after.isDone() || second.getState() == Thread.State.TIMED_WAITING);
            answer.countDown();
            assertTrue(TestSupport.readUntil(client.getInputStream(), "ok").startsWith("HTTP/1.1 200"));
            assertEquals(ServerState.STOPPED, after.get());
            first.join();
        }
    }

    @Test
    void anAbortEndsTheDrainOfAStop() throws Exception {
        proxy = bootstrap().start();
        try (Socket client = held()) {
            Thread first = thread(proxy::stop);
            awaitDrain(proxy, first);
            proxy.abort();
            assertEquals(ServerState.STOPPED, proxy.state());
            first.join();
        }
    }

    /** The stop waits for the request, so the request must not wait for the stop. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aHookThatStopsAStoppingProxyDoesNotWait(boolean http2) throws Exception {
        CountDownLatch inHook = new CountDownLatch(1);
        proxy = bootstrap().withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject object) {
                        if (object instanceof HttpRequest) {
                            inHook.countDown();
                            TestSupport.eventually("the drain", () -> proxy.state() == ServerState.DRAINING);
                            proxy.stop();
                        }
                        return null;
                    }
                };
            }
        }).start();
        CompletableFuture<Integer> status = new CompletableFuture<>();
        thread(() -> {
            try {
                if (http2) {
                    try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
                        c.get(1, "/");
                        status.complete(c.response(1).status());
                    }
                } else {
                    status.complete(ChainTestSupport.status(TestSupport.rawExchange(proxy.getListenAddress(),
                            request("/").replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n"))));
                }
            } catch (IOException | RuntimeException | Error e) {
                status.completeExceptionally(e);
            }
        });
        inHook.await();
        Thread stopping = thread(proxy::stop);
        assertEquals(200, status.get(30, TimeUnit.SECONDS));
        stopping.join();
        assertEquals(ServerState.STOPPED, proxy.state());
    }

    /** Nor what the stop itself runs. */
    @Test
    void aResourceMayStopTheProxyItIsClosedBy() throws Exception {
        proxy = bootstrap().start();
        proxy.closeOnStop(proxy::stop);
        CompletableFuture.runAsync(proxy::stop).get(10, TimeUnit.SECONDS);
        assertEquals(ServerState.STOPPED, proxy.state());
    }

    /** An HTTP/2 stream that makes a connection as the proxy stops is waited for, with what it tells the trackers. */
    @Test
    void aStopWaitsForAStreamThatMakesAnHttp2Connection() throws Exception {
        CountDownLatch connected = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        AtomicBoolean over = new AtomicBoolean();
        HttpProxyServer chained = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
        try {
            proxy = bootstrap().withChainProxyManager(ChainTestSupport.always(
                    Http2ChainedProxyTest.h2c(chained))).plusActivityTracker(new ActivityTrackerAdapter() {
                        @Override
                        public void serverConnected(FullFlowContext flow, InetSocketAddress address) {
                            connected.countDown();
                            awaitWhateverInterrupts(goOn);
                            over.set(true);
                        }
                    }).start();
            try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), authority).handshake()) {
                c.get(1, "/");
                connected.await();
                AtomicBoolean whenStopped = new AtomicBoolean();
                Thread stopping = thread(() -> {
                    proxy.abort();
                    whenStopped.set(over.get());
                });
                // (Its first timed wait after it closed the connections to servers is for the threads.)
                TestSupport.eventually("stopped, or waiting for the threads", () -> !stopping.isAlive()
                        || Http2OriginsProbe.closed(proxy) && stopping.getState() == Thread.State.TIMED_WAITING);
                goOn.countDown();
                stopping.join();
                assertTrue(whenStopped.get(), "stopped while the stream made its connection");
            }
        } finally {
            goOn.countDown();
            chained.abort();
        }
    }

    private static void awaitWhateverInterrupts(CountDownLatch latch) {
        boolean interrupted = false;
        while (true) {
            try {
                latch.await();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }

    /** Interrupts neither end a closed connection's wait for its streams nor lengthen it. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theWaitForAConnectionsStreamsHasOneDeadline(boolean http3) throws Exception {
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
        proxy = bootstrap().withReverseProxy("http://" + authority).withSslContextSource(tls).withHttp3(true).start();
        try (AutoCloseable client = http3
                ? H3TestClient.connect(proxy.getListenAddress(), "localhost", tls.getCertificate())
                : H2TestClient.directTls(proxy.getListenAddress(), "localhost",
                        SslContexts.trusting(tls.getCertificate())).handshake()) {
            if (client instanceof H3TestClient c) c.send(c.head("GET", "/held", java.util.List.of()), true);
            else ((H2TestClient) client).get(1, "/held");
            asked.await();
            long limit = TimeUnit.MILLISECONDS.toNanos(500);
            AtomicLong took = new AtomicLong();
            AtomicBoolean interrupted = new AtomicBoolean();
            Thread waiting = thread(() -> {
                long started = System.nanoTime();
                CloseProbe.awaitStreams(proxy, limit);
                took.set(System.nanoTime() - started);
                interrupted.set(Thread.currentThread().isInterrupted());
            });
            TestSupport.eventually("the wait over", () -> {
                waiting.interrupt();
                return !waiting.isAlive();
            });
            assertTrue(took.get() >= limit, "ended early");
            assertTrue(interrupted.get(), "the interrupt kept");
        }
    }

    /** A resource whose close is interrupted does not keep the others from closing, nor the interrupt. */
    @Test
    void anInterruptedResourceDoesNotLoseTheInterrupt() throws Exception {
        proxy = bootstrap().start();
        CountDownLatch closing = new CountDownLatch(1);
        AtomicBoolean closed = new AtomicBoolean();
        AtomicBoolean interruptedAtClose = new AtomicBoolean();
        proxy.closeOnStop(() -> {
            interruptedAtClose.set(Thread.currentThread().isInterrupted());
            closed.set(true);
        });
        proxy.closeOnStop(() -> Thread.currentThread().interrupt()); // (one that keeps it)
        proxy.closeOnStop(() -> {
            closing.countDown();
            answer.await();
        });
        AtomicBoolean interrupted = new AtomicBoolean();
        Thread stopping = thread(() -> {
            proxy.stop();
            interrupted.set(Thread.currentThread().isInterrupted());
        });
        closing.await();
        stopping.interrupt();
        stopping.join();
        assertTrue(closed.get());
        assertFalse(interruptedAtClose.get(), "closed by an interrupted thread");
        assertTrue(interrupted.get(), "the interrupt kept");
        assertEquals(ServerState.STOPPED, proxy.state());
    }

    /** The interrupt alone, from a resource that throws it on. */
    @Test
    void aResourcesInterruptedExceptionIsTheStopsInterrupt() throws Exception {
        proxy = bootstrap().start();
        proxy.closeOnStop(() -> {
            throw new InterruptedException("as if interrupted");
        });
        proxy.stop();
        assertTrue(Thread.interrupted(), "the interrupt kept");
        assertEquals(ServerState.STOPPED, proxy.state());
    }

    /** A second stop waits for the rest of the drain, not for all of it again, and once it is over not for it at all. */
    @Test
    void aSecondStopWaitsForTheRestOfTheDrainOnly() throws Exception {
        proxy = bootstrap().start();
        CountDownLatch closing = new CountDownLatch(1);
        CountDownLatch letGo = new CountDownLatch(1);
        proxy.closeOnStop(() -> {
            closing.countDown();
            letGo.await();
        });
        try (Socket client = held()) {
            Thread first = thread(proxy::stop);
            awaitDrain(proxy, first);
            assertTrue(CloseProbe.stopTakes(proxy) < Duration.ofMinutes(10).plusSeconds(15).toNanos(), "all of the drain");
            assertTrue(CloseProbe.stopTakes(proxy) > Duration.ofMinutes(9).toNanos(), "the rest of the drain");
            CloseProbe.stopWait(proxy, Duration.ofMillis(100));
            answer.countDown();
            closing.await();
            Thread second = thread(proxy::stop);
            assertTrue(second.join(Duration.ofSeconds(20)), "the drain is over");
            assertTrue(first.isAlive());
            letGo.countDown();
            first.join();
        } finally {
            letGo.countDown();
        }
    }

    @Test
    void anInterruptedSecondStopEndsItsWaitOnly() throws Exception {
        proxy = bootstrap().start();
        try (Socket client = held()) {
            Thread first = thread(proxy::stop);
            awaitDrain(proxy, first);
            AtomicBoolean interrupted = new AtomicBoolean();
            Thread second = thread(() -> {
                proxy.stop();
                interrupted.set(Thread.currentThread().isInterrupted());
            });
            TestSupport.eventually("waiting", () -> second.getState() == Thread.State.TIMED_WAITING);
            second.interrupt();
            second.join();
            assertTrue(interrupted.get(), "the interrupt kept");
            assertEquals(ServerState.DRAINING, proxy.state());
            answer.countDown();
            assertTrue(TestSupport.readUntil(client.getInputStream(), "ok").startsWith("HTTP/1.1 200"));
            first.join();
            assertEquals(ServerState.STOPPED, proxy.state());
        }
    }

    /** An abort from a hook ends the drain, and does not wait for the stop, which here cannot end before the hook has. */
    @Test
    void anAbortFromAHookEndsTheDrainAndDoesNotWait() throws Exception {
        CountDownLatch inHook = new CountDownLatch(1);
        CountDownLatch closing = new CountDownLatch(1);
        CountDownLatch letGo = new CountDownLatch(1);
        CompletableFuture<ServerState> after = new CompletableFuture<>();
        proxy = bootstrap().withFiltersSource(new HttpFiltersSourceAdapter() {
            @Override
            public HttpFilters filterRequest(HttpRequest original, FlowContext flow) {
                return new HttpFiltersAdapter(original, flow) {
                    @Override
                    public HttpResponse clientToProxyRequest(HttpObject object) {
                        if (object instanceof HttpRequest) {
                            inHook.countDown();
                            TestSupport.eventually("the drain", () -> proxy.state() == ServerState.DRAINING);
                            proxy.abort();
                            // (Again once the drain is over, and the stop's interrupt of this thread with it.)
                            awaitWhateverInterrupts(closing);
                            Thread.interrupted();
                            proxy.abort();
                            after.complete(proxy.state());
                        }
                        return null;
                    }
                };
            }
        }).start();
        try (Socket client = ChainTestSupport.open(proxy.getListenAddress())) {
            TestSupport.write(client.getOutputStream(), request("/"));
            inHook.await();
            proxy.closeOnStop(() -> {
                closing.countDown();
                letGo.await();
            });
            Thread stopping = thread(proxy::stop);
            assertEquals(ServerState.DRAINING, after.get(20, TimeUnit.SECONDS), "back before the stop had ended");
            letGo.countDown();
            stopping.join();
            assertEquals(ServerState.STOPPED, proxy.state());
        } finally {
            closing.countDown();
            letGo.countDown();
        }
    }
}
