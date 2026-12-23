package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import javax.management.JMException;
import javax.management.ObjectName;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.AdminTimesProbe;
import org.microproxy.stats.StatsRegistry;

/** Clients that stall do not keep the admin and the stats listener from answering others. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class AdminStallTest {

    private static final InetSocketAddress ANY_LOOPBACK_PORT = new InetSocketAddress(TestSupport.LOOPBACK, 0);

    private final List<Socket> stalled = new ArrayList<>();
    private HttpProxyServer proxy;
    private AdminTimesProbe times;

    /** A client has a second for the head, and two for the rest. */
    private void shortTimes() {
        times = new AdminTimesProbe(Duration.ofSeconds(1), Duration.ofSeconds(2));
    }

    @AfterEach
    void tearDown() throws IOException {
        if (times != null) times.close();
        for (Socket s : stalled) s.close();
        if (proxy != null) proxy.abort();
    }

    private InetSocketAddress start(boolean admin) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0);
        proxy = (admin ? b.withAdmin(ANY_LOOPBACK_PORT) : b.withStatsListener(ANY_LOOPBACK_PORT)).start();
        return admin ? proxy.getAdminAddress() : proxy.getStatsListenerAddress();
    }

    private Socket stall(InetSocketAddress address, String sent) throws IOException {
        Socket s = new Socket(TestSupport.LOOPBACK, address.getPort());
        stalled.add(s);
        s.setSoTimeout(10_000);
        TestSupport.write(s.getOutputStream(), sent);
        return s;
    }

    private static void assertReady(InetSocketAddress address) throws Exception {
        String answer = TestSupport.rawExchange(address, "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assertTrue(answer.startsWith("HTTP/1.1 200") && answer.endsWith("LIVE\n"), answer);
    }

    /** More clients than the listener serves at once, each stalled in a head or in a body it announced. */
    @ParameterizedTest
    @CsvSource({"false, 8, false", "true, 8, false", "false, 100, false", "true, 100, false", "false, 100, true",
        "true, 100, true"})
    void stalledClientsDoNotKeepOthersWaiting(boolean admin, int clients, boolean body) throws Exception {
        InetSocketAddress address = start(admin);
        for (int i = 0; i < clients; i++) {
            Socket s = stall(address, body ? "GET /live HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n"
                    : "GET /ready HTTP/1.1\r\nHost: localhost\r\n");
            // (Answered, although its body has not come: it holds a thread of the listener by now.)
            if (body) assertEquals('H', s.getInputStream().read());
        }
        assertReady(address);
        assertReady(address);
    }

    /** Single bytes do not extend the time a head has. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aHeadThatTricklesInIsCutOff(boolean admin) throws Exception {
        shortTimes();
        InetSocketAddress address = start(admin);
        Socket s = stall(address, "GET /ready HTTP/1.1\r\nHost: localhost\r\nX-Slow: ");
        s.setSoTimeout(100);
        long begun = System.nanoTime();
        boolean closed = false;
        while (!closed && System.nanoTime() - begun < 20_000_000_000L) {
            try {
                TestSupport.write(s.getOutputStream(), "x");
                closed = s.getInputStream().read() < 0;
            } catch (SocketTimeoutException e) {
                // still open: another byte
            } catch (IOException e) {
                closed = true;
            }
        }
        assertTrue(closed, "still open after 20 s");
        assertFalse(System.nanoTime() - begun < 500_000_000L, "a slow client has some time");
        assertReady(address);
    }

    /**
     * The JDK's server forgets a connection whose client never sent the body it announced, also when
     * the answer has none ({@code HEAD}): it counts those it knows for its limit of connections.
     */
    @ParameterizedTest
    @CsvSource({"HEAD, false", "HEAD, true", "GET, false"})
    void noConnectionIsLeftBehind(String method, boolean admin) throws Exception {
        shortTimes();
        InetSocketAddress address = start(admin);
        long before = connectionsKnown();
        for (int i = 0; i < 150; i++) {
            stall(address, method + " /live HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n");
        }
        for (Socket s : stalled) {
            s.setSoTimeout(20_000);
            try {
                s.getInputStream().readAllBytes(); // until it is cut off
            } catch (SocketTimeoutException e) {
                throw new AssertionError("still open", e);
            } catch (IOException e) {
                // reset
            }
        }
        TestSupport.eventually("the connections forgotten", () -> connectionsKnown() <= before + 5);
    }

    /** The JDK's connection objects that something still refers to. */
    private static long connectionsKnown() {
        try {
            String histogram = (String) ManagementFactory.getPlatformMBeanServer().invoke(
                    new ObjectName("com.sun.management:type=DiagnosticCommand"), "gcClassHistogram",
                    new Object[] {new String[0]}, new String[] {String[].class.getName()});
            return histogram.lines().filter(l -> l.contains(" sun.net.httpserver.HttpConnection "))
                    .mapToLong(l -> Long.parseLong(l.strip().split("\\s+")[1])).sum();
        } catch (JMException e) {
            throw new AssertionError(e);
        }
    }

    /** A client that does not read its answer is cut off, though it goes on sending. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aClientThatDoesNotReadIsCutOff(boolean admin) throws Exception {
        shortTimes();
        StatsRegistry registry = StatsRegistry.create();
        // (Some 20 MB: more than the sockets' buffers hold.)
        for (int i = 0; i < 100_000; i++) registry.counter("x".repeat(200) + i);
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withStats(registry);
        proxy = (admin ? b.withAdmin(ANY_LOOPBACK_PORT) : b.withStatsListener(ANY_LOOPBACK_PORT)).start();
        InetSocketAddress address = admin ? proxy.getAdminAddress() : proxy.getStatsListenerAddress();
        Socket s = stall(address, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assertEquals('H', s.getInputStream().read());
        long begun = System.nanoTime();
        boolean closed = false;
        while (!closed && System.nanoTime() - begun < 30_000_000_000L) {
            try {
                TestSupport.write(s.getOutputStream(), "x");
                Thread.sleep(100);
            } catch (IOException e) {
                closed = true;
            }
        }
        assertTrue(closed, "still open after 30 s");
        assertReady(address);
    }
}
