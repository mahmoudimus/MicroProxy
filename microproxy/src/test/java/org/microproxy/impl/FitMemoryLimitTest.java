package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;

/** Asked to, the proxy keeps the buffers of its sockets within the memory limit by itself: nothing else has to be set. */
class FitMemoryLimitTest {

    private static final long MB = 1 << 20;
    /** Asked for: Linux keeps twice that. To servers, receiving and sending, and to clients. */
    private static final List<Integer> FIT = List.of(131_072, 131_072, 131_072, 131_072);
    private static final List<Integer> KERNELS = List.of(0, 0, 0, 0);

    /** What a proxy did at its start, and what it said. */
    private record Started(DownstreamConnectionLimits.Limits limits, int agents, List<Integer> buffers, List<LogRecord> said) {
        String line(Level level) {
            List<LogRecord> of = said.stream().filter(r -> r.getLevel() == level && r.getMessage().contains("memory limit")).toList();
            return of.isEmpty() ? null : new java.util.logging.SimpleFormatter().formatMessage(of.get(0));
        }
    }

    /** A memory limit with room for sockets of {@code mb} beside this JVM's heap; 0 for no limit. */
    private static SocketMemory room(long mb) {
        long heap = DefaultHttpProxyServer.maxHeap();
        return new SocketMemory(mb == 0 ? 0 : heap + (heap > 768 * MB ? heap / 16 : 0) + (180 + mb) * MB, 6 * MB, 4 * MB);
    }

    private static Started start(SocketMemory memory, Consumer<HttpProxyServerBootstrap> settings) {
        List<LogRecord> said = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                said.add(record);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger(LimitLog.class.getName());
        Level before = logger.getLevel();
        logger.setLevel(Level.INFO);
        logger.addHandler(handler);
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) MicroProxy.bootstrap().withPort(0);
        b.socketMemoryForTests = memory;
        b.descriptorsForTests = 100_000;
        settings.accept(b);
        HttpProxyServer server = b.start();
        try {
            DefaultHttpProxyServer s = (DefaultHttpProxyServer) server;
            return new Started(s.downstreamLimits.limits(), s.agentLimits.limit(), List.of(s.socketBuffers.upstreamReceive(),
                    s.socketBuffers.upstreamSend(), s.socketBuffers.clientReceive(), s.socketBuffers.clientSend()), List.copyOf(said));
        } finally {
            server.abort();
            logger.removeHandler(handler);
            logger.setLevel(before);
        }
    }

    private static void fit(HttpProxyServerBootstrap b) {
        b.withFitMemoryLimit(true);
    }

    @Test
    void withoutTheOptionNothingChangesAndTheWarningNamesItFirst() {
        Started s = start(room(106), b -> { });
        assertEquals(KERNELS, s.buffers());
        String warning = s.line(Level.WARNING);
        assertTrue(warning.contains("To keep them within it: start it with --fit-memory-limit, or set the last number"), warning);
    }

    /**
     * 106 MB hold 99 connections with one to a server each, with four buffers of 256 KB. Of those 93 are handed out, as
     * requests that are tried again may have a sixteenth more to servers.
     */
    @Test
    void asManyConnectionsAsFitAndNoWarning() {
        Started s = start(room(106), FitMemoryLimitTest::fit);
        assertEquals(FIT, s.buffers());
        assertEquals(93, s.limits().global());
        assertEquals(23, s.limits().perClient());
        assertEquals(186, s.limits().files(), "those to servers count too");
        assertNull(s.line(Level.WARNING));
        String line = s.line(Level.INFO);
        assertTrue(line.contains("at most 93 client connections, idle ones too, 23 of one address, and buffers of 256 KB for each"), line);
        assertFalse(line.contains("\n"));
    }

    @Test
    void whatIsSetByHandStandsEachByItself() {
        // (One of 1 MB and three of 256 KB: 57 pairs.)
        Started larger = start(room(106), b -> b.withFitMemoryLimit(true).withClientSendBufferSize(512 * 1024));
        assertEquals(List.of(131_072, 131_072, 131_072, 512 * 1024), larger.buffers());
        assertEquals(53, larger.limits().global());
        assertTrue(larger.line(Level.INFO).contains("buffers of 256 to 1024 KB"), larger.line(Level.INFO));
        assertNull(larger.line(Level.WARNING));
        Started fewer = start(room(106), b -> b.withFitMemoryLimit(true).withGlobalDownstreamMaxConnections(50).withMaxConnectionsPerClient(40));
        assertEquals(50, fewer.limits().global());
        assertEquals(40, fewer.limits().perClient());
        assertEquals(FIT, fewer.buffers());
        assertNull(fewer.line(Level.WARNING));
        // (More than fit: they stand, and it is said.)
        Started more = start(room(106), b -> b.withFitMemoryLimit(true).withGlobalDownstreamMaxConnections(500));
        assertEquals(500, more.limits().global());
        String warning = more.line(Level.WARNING);
        assertTrue(warning.contains("lower --global-downstream-max-connections") && !warning.contains("--fit-memory-limit"), warning);
    }

    /** The kernel's sizes stay where the operator has made them small enough: they may grow, and need not be so large at once. */
    @Test
    void theKernelsSizesStayIfTheyAreNoLarger() {
        SocketMemory limit = room(106);
        Started s = start(new SocketMemory(limit.limit(), 256 * 1024, 4 * MB), FitMemoryLimitTest::fit);
        assertEquals(List.of(0, 131_072, 0, 131_072), s.buffers());
        assertEquals(93, s.limits().global());
        assertNull(s.line(Level.WARNING));
    }

    private static List<Integer> sizes(SocketBuffers b) {
        return List.of(b.upstreamReceive(), b.upstreamSend(), b.clientReceive(), b.clientSend());
    }

    /** Each of the four by itself: set by hand it stands, and it is the kernel's where the kernel's are small enough. */
    @Test
    void eachSizeIsDecidedByItself() {
        SocketBuffers none = SocketBuffers.UNSET;
        SocketMemory limit = room(1000);
        long heap = DefaultHttpProxyServer.maxHeap();
        assertEquals(List.of(1, 131_072, 131_072, 131_072), sizes(limit.fit(heap, none.withUpstreamReceive(1)).buffers()));
        assertEquals(List.of(131_072, 1, 131_072, 131_072), sizes(limit.fit(heap, none.withUpstreamSend(1)).buffers()));
        assertEquals(List.of(131_072, 131_072, 1, 131_072), sizes(limit.fit(heap, none.withClientReceive(1)).buffers()));
        assertEquals(List.of(131_072, 131_072, 131_072, 1), sizes(limit.fit(heap, none.withClientSend(1)).buffers()));
        assertEquals(List.of(131_072, 0, 131_072, 0), sizes(new SocketMemory(limit.limit(), 6 * MB, 256 * 1024).fit(heap, none).buffers()));
        assertEquals(KERNELS, sizes(new SocketMemory(limit.limit(), 1024, 1024).fit(heap, none).buffers()));
    }

    /** The process may have fewer descriptors than would fit: then they are the limit, as without the option. */
    @Test
    void noMoreDescriptorsThanTheProcessHas() {
        SocketMemory.Fit fit = new SocketMemory.Fit(SocketBuffers.UNSET, 319, true);
        assertEquals(300, fit.places(false));
        assertEquals(500, fit.descriptors(500, false));
        assertEquals(800, fit.descriptors(100_000, false));
        assertEquals(800, fit.descriptors(-1, false), "not known");
    }

    /** The most that the sockets of {@code s} can hold, whoever has them: a client may have many to servers for one of his own. */
    private static long worst(Started s, long agents) {
        long most = 0;
        long clientSide = 2L * (s.buffers().get(2) + s.buffers().get(3));
        long serverSide = 2L * (s.buffers().get(0) + s.buffers().get(1));
        // (With what a request that is tried again may borrow.)
        long all = s.limits().files() + Math.min(s.limits().files() / 16, 256);
        for (long clients = 0; clients <= s.limits().global(); clients++) {
            most = Math.max(most, (clients + agents) * clientSide + (all - clients) * serverSide);
        }
        return most + most / 16; // (as the kernel keeps to them only roughly)
    }

    /** With sizes that differ the larger side may be all there is: eight clients with a hundred connections to servers, say. */
    @Test
    void noMixOfConnectionsHoldsMoreThanThereIsRoomFor() {
        for (int size : new int[] {65_536, 131_072, 1 << 20}) {
            for (int side = 0; side < 4; side++) {
                int which = side;
                Started s = start(room(500), b -> {
                    b.withFitMemoryLimit(true);
                    if (which == 0) b.withUpstreamReceiveBufferSize(size);
                    if (which == 1) b.withUpstreamSendBufferSize(size);
                    if (which == 2) b.withClientReceiveBufferSize(size);
                    if (which == 3) b.withClientSendBufferSize(size);
                });
                assertTrue(worst(s, 0) <= 500 * MB, s + " holds " + worst(s, 0));
                assertTrue(worst(s, 0) >= 300 * MB, s + " holds only " + worst(s, 0));
            }
        }
    }

    private static final javax.net.ssl.SSLContext TUNNEL = org.microproxy.tls.CertificateAuthority.generate("Test CA").serverContext("localhost");

    private static void relay(HttpProxyServerBootstrap b, Consumer<org.microproxy.RelayOptions.Builder> options) {
        org.microproxy.RelayOptions.Builder r = org.microproxy.RelayOptions.builder()
                .authenticator(org.microproxy.TunnelTokens.parse("docs=t0ken-1", "test"));
        options.accept(r);
        b.withSslContextSource(new org.microproxy.tls.SelfSignedSslContextSource()).withRelay(r.build());
    }

    /** A relay's agents have places of their own, on a port for them or on the clients' listener: they are in it too. */
    @Test
    void theAgentsOfARelayCountToo() {
        for (Consumer<org.microproxy.RelayOptions.Builder> way : List.<Consumer<org.microproxy.RelayOptions.Builder>>of(
                r -> r.tunnelPort(0).tls(() -> TUNNEL), r -> r.sameListener(true))) {
            Started s = start(room(500), b -> relay(b.withFitMemoryLimit(true), way));
            assertTrue(s.agents() > 0);
            assertTrue(worst(s, s.agents()) <= 500 * MB, s + " holds " + worst(s, s.agents()));
            assertNull(s.line(Level.WARNING));
        }
    }

    /** A limit set by hand may use up what is kept for requests that are tried again, or for a relay's agents. */
    @Test
    void aLimitByHandThatLeavesNothingForRetriesOrAgentsIsWarnedOf() {
        assertNull(start(room(106), b -> b.withFitMemoryLimit(true).withGlobalDownstreamMaxConnections(93)).line(Level.WARNING));
        Started all = start(room(106), b -> b.withFitMemoryLimit(true).withGlobalDownstreamMaxConnections(99));
        assertTrue(worst(all, 0) > 106 * MB);
        assertTrue(all.line(Level.WARNING).contains("lower --global-downstream-max-connections to 93, or give it more memory"), all.line(Level.WARNING));
        // (A relay would have as many agents as clients, then.)
        for (int limit : new int[] {0, 10}) {
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> start(room(500), b -> relay(b.withFitMemoryLimit(true)
                    .withGlobalDownstreamMaxConnections(limit), r -> r.sameListener(true))));
            assertTrue(e.getMessage().contains("leave out"), e.getMessage());
        }
        String relay = start(room(106), b -> relay(b.withGlobalDownstreamMaxConnections(500), r -> r.sameListener(true))).line(Level.WARNING);
        assertTrue(relay.contains("start it with --fit-memory-limit and leave out --global-downstream-max-connections, or"), relay);
    }

    private static void agent(HttpProxyServerBootstrap b) {
        b.withAgent(org.microproxy.AgentOptions.builder().relay(java.net.URI.create("https://relay.test")).backend("docs")
                .token(() -> "t0ken").target(org.microproxy.ReverseProxyMode.parse("http://127.0.0.1:1")).build());
    }

    /** An agent's connections, to relays and for their requests, have no limit that could be worked out: it says what to do instead. */
    @Test
    void anAgentIsRefusedAndNotAdvisedToTakeIt() {
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> start(room(500), b -> agent(b.withFitMemoryLimit(true))));
        assertTrue(e.getMessage().contains("--fit-memory-limit") && e.getMessage().contains("sysctls"), e.getMessage());
        String warning = start(room(106), FitMemoryLimitTest::agent).line(Level.WARNING);
        assertTrue(warning.contains("To keep them within it: set the last number of the sysctl"), warning);
        assertFalse(warning.contains("--fit-memory-limit"), warning);
    }

    private static HttpProxyServer server(SocketMemory memory, Consumer<HttpProxyServerBootstrap> settings) {
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) MicroProxy.bootstrap().withPort(0);
        b.socketMemoryForTests = memory;
        b.descriptorsForTests = 100_000;
        settings.accept(b);
        return b.start();
    }

    /** A clone shares the first server's limits, which were worked out for that one's sizes: with others it does not start. */
    @Test
    void aCloneThatTheSharedLimitsWereNotMadeForIsRefused() {
        HttpProxyServer plain = server(room(106), b -> { });
        try {
            assertThrows(IllegalStateException.class, () -> plain.clone().withPort(0).withFitMemoryLimit(true).start());
        } finally {
            plain.abort();
        }
        HttpProxyServer fitted = server(room(106), b -> b.withFitMemoryLimit(true).withClientSendBufferSize(512 * 1024));
        try {
            HttpProxyServer same = fitted.clone().withPort(0).start();
            assertEquals(53, ((DefaultHttpProxyServer) same).downstreamLimits.limits().global());
            same.abort();
            // (Each would fit by itself: 512 KB to clients there, and to servers here. Mixed they do not.)
            for (Consumer<HttpProxyServerBootstrap> other : List.<Consumer<HttpProxyServerBootstrap>>of(
                    b -> b.withClientSendBufferSize(131_072).withUpstreamSendBufferSize(512 * 1024),
                    b -> b.withClientSendBufferSize(1 << 20), b -> b.withClientSendBufferSize(65_536),
                    b -> b.withFitMemoryLimit(false), b -> b.withGlobalDownstreamMaxConnections(50))) {
                HttpProxyServerBootstrap b = fitted.clone().withPort(0);
                other.accept(b);
                IllegalStateException e = assertThrows(IllegalStateException.class, b::start);
                assertTrue(e.getMessage().contains("clone"), e.getMessage());
            }
        } finally {
            fitted.abort();
        }
    }

    /** 0 is a choice as well: the kernel's size, which is what then counts. */
    @Test
    void aSizeOfZeroByHandLeavesItToTheKernel() {
        Started s = start(room(1000), b -> b.withFitMemoryLimit(true).withClientSendBufferSize(0));
        assertEquals(List.of(131_072, 131_072, 131_072, 0), s.buffers());
        // (Three of 256 KB and one of 4 MB, and a sixteenth: 198 pairs, of which 186 are handed out.)
        assertEquals(186, s.limits().global());
    }

    /** What the host lets a program ask for counts, and what the kernel makes of very little. */
    @Test
    void sizesCountAsTheKernelMakesThem() {
        SocketMemory limit = room(1000);
        long heap = DefaultHttpProxyServer.maxHeap();
        SocketBuffers large = new SocketBuffers(1 << 20, 1 << 20, 1 << 20, 1 << 20);
        assertEquals(117, limit.fit(heap, large).pairs());
        assertEquals(941, new SocketMemory(limit.limit(), 6 * MB, 4 * MB, 131_072, 131_072).fit(heap, large).pairs());
        // (2,304 and 4,608 bytes at least.)
        assertEquals(71_389, limit.fit(heap, new SocketBuffers(1, 1, 1, 1)).pairs());
    }

    /** The line at the start has what the kernel makes of the sizes, not what was asked for. */
    @Test
    void theLineHasTheSizesThatTheHostAllows() {
        SocketMemory limit = room(500);
        String line = start(new SocketMemory(limit.limit(), 6 * MB, 4 * MB, 212_992, 212_992),
                b -> b.withFitMemoryLimit(true).withClientSendBufferSize(1 << 20)).line(Level.INFO);
        assertTrue(line.contains("buffers of 256 to 416 KB"), line);
    }

    /** The option does nothing about a limit set by hand: with it alone the warning would come again. */
    @Test
    void theAdviceSaysWhatElseIsToChange() {
        String lower = start(room(106), b -> b.withGlobalDownstreamMaxConnections(500)).line(Level.WARNING);
        assertTrue(lower.contains("start it with --fit-memory-limit and lower --global-downstream-max-connections to 93, or set"), lower);
        String leaveOut = start(room(106), b -> b.withGlobalDownstreamMaxConnections(0)).line(Level.WARNING);
        assertTrue(leaveOut.contains("start it with --fit-memory-limit and leave out --global-downstream-max-connections 0, or set"), leaveOut);
        assertNull(start(room(106), b -> b.withFitMemoryLimit(true).withGlobalDownstreamMaxConnections(93)).line(Level.WARNING));
        String still = start(room(106), b -> b.withFitMemoryLimit(true).withGlobalDownstreamMaxConnections(0)).line(Level.WARNING);
        assertTrue(still.contains("leave out --global-downstream-max-connections 0"), still);
    }

    /** Where not even few connections fit it does what it can, and says that memory is missing. */
    @Test
    void whereNothingFitsItSaysSo() {
        Started s = start(room(5), FitMemoryLimitTest::fit);
        assertEquals(FIT, s.buffers());
        assertEquals(16, s.limits().global());
        List<String> warnings = s.said().stream().filter(r -> r.getLevel() == Level.WARNING)
                .map(new java.util.logging.SimpleFormatter()::formatMessage).toList();
        assertEquals(1, warnings.size(), "once: " + warnings);
        assertTrue(warnings.get(0).contains("too little memory for --fit-memory-limit"), warnings.get(0));
        assertNull(s.line(Level.INFO));
    }

    /** With much memory the heap and the files of the process are what counts, as without the option. */
    @Test
    void neverMoreThanWithoutIt() {
        Started plain = start(room(200_000), b -> { });
        Started asked = start(room(200_000), FitMemoryLimitTest::fit);
        assertEquals(plain.limits().global(), asked.limits().global());
    }
}
