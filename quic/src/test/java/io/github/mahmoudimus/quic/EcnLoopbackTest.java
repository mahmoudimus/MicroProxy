package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.EndpointConfig;
import io.github.mahmoudimus.quic.connection.ServerConfig;
import io.github.mahmoudimus.quic.connection.SpaceId;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import java.io.IOException;
import java.net.BindException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.IntUnaryOperator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * End-to-end tests of the FFM {@link EcnDatagramSocket} and live QUIC ECN behavior over real OS
 * UDP sockets on IPv4, IPv6, and dual-stack loopback.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class EcnLoopbackTest {

    private static boolean hasIpv6Loopback() {
        try {
            InetAddress v6 = InetAddress.getByName("::1");
            if (!(v6 instanceof Inet6Address)) {
                return false;
            }
            for (NetworkInterface nif : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (nif.isUp() && Collections.list(nif.getInetAddresses()).stream()
                        .anyMatch(a -> a instanceof Inet6Address && a.isLoopbackAddress())) {
                    return true;
                }
            }
            return false;
        } catch (IOException e) {
            return false;
        }
    }

    @Test
    void ffmSocketRoundTripsAllCodepointsAcrossIpv4Ipv6AndDualStack() throws Exception {
        assertTrue(EcnDatagramSocket.isAvailable(), "FFM EcnDatagramSocket must be available on 64-bit Linux/macOS");
        boolean[] df4 = new boolean[1];
        try (EcnDatagramSocket s4a = EcnDatagramSocket.open(new InetSocketAddress("127.0.0.1", 0), 1 << 20, df4);
             EcnDatagramSocket s4b = EcnDatagramSocket.open(new InetSocketAddress("127.0.0.1", 0), 1 << 20, new boolean[1])) {
            assertTrue(df4[0], "Don't Fragment socket option applied on IPv4");
            assertTrue(s4a.allFdsCloseOnExec(), "socket and wake-pipe FDs have FD_CLOEXEC set");
            for (int ecn = 0; ecn <= 3; ecn++) {
                byte[] msg = ("ipv4-" + ecn).getBytes(StandardCharsets.US_ASCII);
                ByteBuffer buf = (ecn & 1) == 0
                        ? ByteBuffer.wrap(msg)
                        : ByteBuffer.allocateDirect(msg.length).put(msg).flip();
                s4a.send(buf, s4b.localAddress(), ecn);
                EcnDatagramSocket.Received got = s4b.receive();
                assertEquals(ecn, got.ecn(), "IPv4 ECN codepoint");
                assertEquals(s4a.localAddress().getPort(), got.sender().getPort());
                byte[] actual = new byte[got.payload().remaining()];
                got.payload().get(actual);
                assertArrayEquals(msg, actual);
            }

            if (hasIpv6Loopback()) {
                boolean[] df6 = new boolean[1];
                try (EcnDatagramSocket s6a = EcnDatagramSocket.open(new InetSocketAddress("::1", 0), 1 << 20, df6);
                     EcnDatagramSocket s6dual = EcnDatagramSocket.open(new InetSocketAddress("::", 0), 1 << 20, new boolean[1])) {
                    assertTrue(df6[0], "Don't Fragment socket option applied on IPv6");
                    InetSocketAddress dst6 = new InetSocketAddress(InetAddress.getByName("::1"),
                            s6dual.localAddress().getPort());
                    for (int ecn = 0; ecn <= 3; ecn++) {
                        byte[] msg = ("ipv6-" + ecn).getBytes(StandardCharsets.US_ASCII);
                        s6a.send(ByteBuffer.wrap(msg), dst6, ecn);
                        EcnDatagramSocket.Received got = s6dual.receive();
                        assertEquals(ecn, got.ecn(), "IPv6 ECN codepoint");
                        assertEquals(s6a.localAddress().getPort(), got.sender().getPort());
                    }

                    // Dual-stack AF_INET6 <-> IPv4 in both directions
                    InetSocketAddress dualViaV4 = new InetSocketAddress("127.0.0.1", s6dual.localAddress().getPort());
                    for (int ecn = 0; ecn <= 3; ecn++) {
                        s4a.send(ByteBuffer.wrap(("v4to6-" + ecn).getBytes(StandardCharsets.US_ASCII)), dualViaV4, ecn);
                        EcnDatagramSocket.Received got1 = s6dual.receive();
                        assertEquals(ecn, got1.ecn(), "IPv4 -> dual-stack IPv6 ECN codepoint");

                        s6dual.send(ByteBuffer.wrap(("v6to4-" + ecn).getBytes(StandardCharsets.US_ASCII)),
                                got1.sender(), ecn);
                        EcnDatagramSocket.Received got2 = s4a.receive();
                        assertEquals(ecn, got2.ecn(), "dual-stack IPv6 -> IPv4 ECN codepoint");
                    }

                    // Explicit IPv4-mapped Inet6Address (::ffff:127.0.0.1) target on dual-stack AF_INET6
                    byte[] mappedBytes = new byte[16];
                    mappedBytes[10] = (byte) 0xff;
                    mappedBytes[11] = (byte) 0xff;
                    mappedBytes[12] = 127;
                    mappedBytes[15] = 1;
                    Inet6Address explicitMapped = Inet6Address.getByAddress("mapped", mappedBytes, 0);
                    s6dual.send(ByteBuffer.wrap("mapped-ect0".getBytes(StandardCharsets.US_ASCII)),
                            new InetSocketAddress(explicitMapped, s4a.localAddress().getPort()), 2);
                    EcnDatagramSocket.Received gotMapped = s4a.receive();
                    assertEquals(2, gotMapped.ecn(), "explicit IPv4-mapped Inet6Address ECN codepoint");
                }
            }
        }
    }

    @Test
    void ffmSocketBindConflictThrowsBindExceptionAndCloseWakesBlockedReceiver() throws Exception {
        try (EcnDatagramSocket first = EcnDatagramSocket.open(new InetSocketAddress("127.0.0.1", 0), 1 << 20, new boolean[1])) {
            assertThrows(BindException.class, () -> EcnDatagramSocket.open(
                    new InetSocketAddress("127.0.0.1", first.localAddress().getPort()), 1 << 20, new boolean[1]));
        }

        EcnDatagramSocket closing = EcnDatagramSocket.open(new InetSocketAddress("127.0.0.1", 0), 1 << 20, new boolean[1]);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch exited = new CountDownLatch(1);
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        Thread.ofPlatform().daemon().start(() -> {
            entered.countDown();
            try {
                closing.receive();
            } catch (Throwable t) {
                thrown.set(t);
            } finally {
                exited.countDown();
            }
        });
        assertTrue(entered.await(2, TimeUnit.SECONDS));
        Thread.sleep(25);
        long t0 = System.nanoTime();
        closing.close();
        assertTrue(exited.await(2, TimeUnit.SECONDS), "close() must wake blocked receive() promptly");
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0) < 1000);
        assertTrue(thrown.get() instanceof ClosedChannelException, "expected ClosedChannelException, got " + thrown.get());
    }

    @Test
    void liveQuicLoopbackMarksEct0AndValidatesAckEcnOverIpv4AndIpv6() throws Exception {
        verifyLiveLoopbackEcn(new InetSocketAddress("127.0.0.1", 0), new InetSocketAddress("127.0.0.1", 0));
        if (hasIpv6Loopback()) {
            verifyLiveLoopbackEcn(new InetSocketAddress("::1", 0), new InetSocketAddress("::1", 0));
            // Dual-stack server bound to :: talking to IPv4 client on 127.0.0.1 (matches InteropEndpoint!)
            verifyLiveLoopbackEcn(new InetSocketAddress("::", 0), new InetSocketAddress("127.0.0.1", 0));
        }
    }

    private static void verifyLiveLoopbackEcn(InetSocketAddress serverBind, InetSocketAddress clientBind)
            throws Exception {
        TransportConfig transport = LoopbackTest.fastTransport();
        ServerConfig serverCfg = LoopbackTest.serverConfig(transport);
        ClientConfig clientCfg = LoopbackTest.clientConfig(transport);
        try (EchoServer echo = new EchoServer(QuicServer.bind(serverBind, serverCfg));
             QuicClient client = QuicClient.create(clientCfg, clientBind, EndpointConfig.defaults())) {
            InetSocketAddress connectAddr = serverBind.getAddress().isAnyLocalAddress()
                    ? new InetSocketAddress("127.0.0.1", echo.address().getPort())
                    : echo.address();
            QuicConnection c = client.connect(connectAddr, "localhost", Duration.ofSeconds(10));
            QuicConnection s = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(s);

            assertTrue(c.driver().endpoint().isEcnSocketActive());
            assertTrue(s.driver().endpoint().isEcnSocketActive());

            byte[] payload = LoopbackTest.data(11, 256 * 1024);
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
            assertTrue(echo.errors().isEmpty());

            assertTrue(c.connection().recovery().sendingEcn(), "client kept ECN active");
            assertTrue(s.connection().recovery().sendingEcn(), "server kept ECN active");
            assertTrue(c.connection().recovery().space(SpaceId.DATA).ecnCounters().ect0() > 0,
                    "client received ECT(0) packets from server");
            assertTrue(s.connection().recovery().space(SpaceId.DATA).ecnCounters().ect0() > 0,
                    "server received ECT(0) packets from client");
        }
    }

    /** Real FFM UDP relay between client and server that inspects/mutates ECN codepoints on the wire. */
    private static final class EcnUdpRelay implements AutoCloseable {
        final EcnDatagramSocket sock;
        final AtomicLong clientEct0Seen = new AtomicLong();
        final AtomicLong serverEct0Seen = new AtomicLong();
        volatile IntUnaryOperator clientToServerEcn;
        volatile IntUnaryOperator serverToClientEcn;
        private final Thread thread;

        EcnUdpRelay(InetSocketAddress serverAddr, IntUnaryOperator c2s, IntUnaryOperator s2c) throws IOException {
            this.sock = EcnDatagramSocket.open(new InetSocketAddress("127.0.0.1", 0), 2 << 20, new boolean[1]);
            this.clientToServerEcn = c2s;
            this.serverToClientEcn = s2c;
            this.thread = Thread.ofPlatform().daemon().name("ecn-udp-relay").start(() -> {
                InetSocketAddress clientAddr = null;
                while (sock.isOpen()) {
                    try {
                        EcnDatagramSocket.Received got = sock.receive();
                        if (got.sender().equals(serverAddr)) {
                            if (got.ecn() == 2) {
                                serverEct0Seen.incrementAndGet();
                            }
                            if (clientAddr != null) {
                                int outEcn = serverToClientEcn.applyAsInt(got.ecn());
                                if (outEcn >= 0) {
                                    sock.send(got.payload(), clientAddr, outEcn);
                                }
                            }
                        } else {
                            clientAddr = got.sender();
                            if (got.ecn() == 2) {
                                clientEct0Seen.incrementAndGet();
                            }
                            int outEcn = clientToServerEcn.applyAsInt(got.ecn());
                            if (outEcn >= 0) {
                                sock.send(got.payload(), serverAddr, outEcn);
                            }
                        }
                    } catch (IOException closed) {
                        break;
                    }
                }
            });
        }

        InetSocketAddress address() {
            return sock.localAddress();
        }

        @Override
        public void close() {
            sock.close();
            try {
                thread.join(2_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Test
    void liveUdpRelayInjectingCeTriggersCongestionEventWithoutLoss() throws Exception {
        TransportConfig transport = LoopbackTest.fastTransport();
        AtomicInteger ceCount = new AtomicInteger();
        try (EchoServer echo = new EchoServer(QuicServer.bind(
                     new InetSocketAddress("127.0.0.1", 0), LoopbackTest.serverConfig(transport)));
             EcnUdpRelay relay = new EcnUdpRelay(echo.address(), ecn -> ecn, ecn -> ecn);
             QuicClient client = QuicClient.create(
                     LoopbackTest.clientConfig(transport), new InetSocketAddress("127.0.0.1", 0), EndpointConfig.defaults())) {
            QuicConnection c = client.connect(relay.address(), "localhost", Duration.ofSeconds(10));
            QuicConnection s = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(s);
            assertTrue(relay.clientEct0Seen.get() > 0, "relay observed real ECT(0) bits from client socket");
            assertTrue(relay.serverEct0Seen.get() > 0, "relay observed real ECT(0) bits from server socket");

            // Remark up to 3 client -> server ECT(0) packets to CE (3) on the live UDP path.
            relay.clientToServerEcn = ecn -> (ecn == 2 && ceCount.incrementAndGet() <= 3) ? 3 : ecn;

            byte[] payload = LoopbackTest.data(22, 128 * 1024);
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
            LoopbackTest.pollUntil(() -> c.stats().congestionEvents() >= 1, Duration.ofSeconds(5));
            assertEquals(0, c.stats().lostPackets(), "CE reduced window without packet loss");
            assertTrue(s.connection().recovery().space(SpaceId.DATA).ecnCounters().ce() >= 1);
            assertTrue(c.connection().recovery().sendingEcn());
        }
    }

    @Test
    void liveUdpRelayBleachingDisablesPerConnectionEcnWithoutAffectingSiblingConnection() throws Exception {
        TransportConfig transport = LoopbackTest.fastTransport();
        try (EchoServer echo = new EchoServer(QuicServer.bind(
                     new InetSocketAddress("127.0.0.1", 0), LoopbackTest.serverConfig(transport)));
             EcnUdpRelay bleachingRelay = new EcnUdpRelay(echo.address(), ecn -> 0, ecn -> 0);
             QuicClient bleachedClient = QuicClient.create(
                     LoopbackTest.clientConfig(transport), new InetSocketAddress("127.0.0.1", 0), EndpointConfig.defaults());
             QuicClient cleanClient = QuicClient.create(
                     LoopbackTest.clientConfig(transport), new InetSocketAddress("127.0.0.1", 0), EndpointConfig.defaults())) {
            QuicConnection cBleached = bleachedClient.connect(
                    bleachingRelay.address(), "localhost", Duration.ofSeconds(10));
            QuicConnection sBleached = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(sBleached);

            QuicConnection cClean = cleanClient.connect(echo.address(), "localhost", Duration.ofSeconds(10));
            QuicConnection sClean = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(sClean);

            byte[] payload = LoopbackTest.data(33, 64 * 1024);
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(cBleached, payload));
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(cClean, payload));

            assertFalse(cBleached.connection().recovery().sendingEcn(), "bleached client disabled ECN");
            assertFalse(sBleached.connection().recovery().sendingEcn(), "bleached server connection disabled ECN");
            assertTrue(cClean.connection().recovery().sendingEcn(), "sibling clean client kept ECN enabled");
            assertTrue(sClean.connection().recovery().sendingEcn(),
                    "sibling clean connection on shared server socket kept ECN enabled");
        }
    }

    @Test
    void liveUdpRelayEcnBlackholeRecoversViaPtoFallback() throws Exception {
        // Short initial RTT so 2 handshake PTOs resolve in ~150 ms on real wall clock.
        TransportConfig fastPto = TransportConfig.builder()
                .initialRtt(Duration.ofMillis(25))
                .build();
        try (EchoServer echo = new EchoServer(QuicServer.bind(
                     new InetSocketAddress("127.0.0.1", 0), LoopbackTest.serverConfig(fastPto)));
             EcnUdpRelay blackhole = new EcnUdpRelay(
                     echo.address(),
                     ecn -> ecn != 0 ? -1 : 0,
                     ecn -> ecn != 0 ? -1 : 0);
             QuicClient client = QuicClient.create(
                     LoopbackTest.clientConfig(fastPto), new InetSocketAddress("127.0.0.1", 0), EndpointConfig.defaults())) {
            QuicConnection c = client.connect(blackhole.address(), "localhost", Duration.ofSeconds(10));
            QuicConnection s = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(s);

            assertTrue(blackhole.clientEct0Seen.get() >= 2, "initial ECT(0) attempts hit the relay before fallback");
            assertFalse(c.connection().recovery().sendingEcn(), "client fell back to Not-ECT");
            assertFalse(s.connection().recovery().sendingEcn(), "server fell back to Not-ECT");

            byte[] payload = LoopbackTest.data(44, 32 * 1024);
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
        }
    }

    @Test
    void liveClientMigrationRevalidatesEcnAndAdoptedDatagramChannelDisablesEcn() throws Exception {
        TransportConfig transport = LoopbackTest.fastTransport();
        try (EchoServer echo = new EchoServer(QuicServer.bind(
                     new InetSocketAddress("127.0.0.1", 0), LoopbackTest.serverConfig(transport)));
             EcnUdpRelay relay = new EcnUdpRelay(echo.address(), ecn -> 0, ecn -> ecn);
             QuicClient client = QuicClient.create(
                     LoopbackTest.clientConfig(transport), new InetSocketAddress("127.0.0.1", 0), EndpointConfig.defaults())) {
            QuicConnection c = client.connect(relay.address(), "localhost", Duration.ofSeconds(10));
            QuicConnection s = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(s);
            assertFalse(c.connection().recovery().sendingEcn(), "bleaching disabled client ECN on initial path");

            // Network path clears up and client migrates to a fresh FFM ECN socket -> ECN re-arms and validates!
            relay.clientToServerEcn = ecn -> ecn;
            c.migrate(new InetSocketAddress("127.0.0.1", 0));
            byte[] payload = LoopbackTest.data(55, 64 * 1024);
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
            assertTrue(c.connection().recovery().sendingEcn(), "client migration re-enabled and validated ECN");

            // Migrating onto an caller-adopted pure-Java DatagramChannel disables outbound ECN marking cleanly.
            DatagramChannel adopted = DatagramChannel.open();
            adopted.bind(new InetSocketAddress("127.0.0.1", 0));
            c.migrate(adopted);
            assertFalse(c.connection().recovery().sendingEcn(),
                    "migrating to adopted DatagramChannel disables outbound ECN");
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
        }
    }

    @Test
    void endpointConfigEcnSocketFalseFallsBackToPureJavaDatagramChannel() throws Exception {
        assumeTrue(EcnDatagramSocket.isAvailable());
        TransportConfig transport = LoopbackTest.fastTransport();
        EndpointConfig noEcnSocket = EndpointConfig.builder().ecnSocket(false).build();
        try (EchoServer echo = new EchoServer(
                     QuicServer.bind(new InetSocketAddress("127.0.0.1", 0), LoopbackTest.serverConfig(transport)));
             QuicClient client = QuicClient.create(
                     LoopbackTest.clientConfig(transport), new InetSocketAddress("127.0.0.1", 0), noEcnSocket)) {
            QuicConnection c = client.connect(echo.address(), "localhost", Duration.ofSeconds(10));
            QuicConnection s = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(s);

            assertFalse(c.driver().endpoint().isEcnSocketActive(), "client forced onto DatagramChannel");
            assertTrue(s.driver().endpoint().isEcnSocketActive(), "server uses FFM EcnDatagramSocket");
            assertFalse(c.connection().recovery().sendingEcn(), "DatagramChannel client never marks ECN");

            byte[] payload = LoopbackTest.data(66, 64 * 1024);
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
        }
    }

    @Test
    void datagramFilterHoldAndInjectPreservesClientToServerEcn() throws Exception {
        TransportConfig transport = LoopbackTest.fastTransport();
        ServerConfig serverCfg = LoopbackTest.serverConfig(transport);
        AtomicReference<QuicServer> serverRef = new AtomicReference<>();
        QuicServer.DatagramFilter filter = (from, datagram) -> {
            Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(15);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                QuicServer srv = serverRef.get();
                if (srv != null) {
                    srv.inject(from, datagram);
                }
            });
            return true;
        };
        QuicServer bound = QuicServer.bind(new InetSocketAddress("127.0.0.1", 0), serverCfg,
                EndpointConfig.defaults(), filter);
        serverRef.set(bound);
        try (EchoServer echo = new EchoServer(bound);
             QuicClient client = QuicClient.create(
                     LoopbackTest.clientConfig(transport), new InetSocketAddress("127.0.0.1", 0),
                     EndpointConfig.defaults())) {
            QuicConnection c = client.connect(echo.address(), "localhost", Duration.ofSeconds(10));
            QuicConnection s = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(s);

            byte[] payload = LoopbackTest.data(77, 32 * 1024);
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
            assertTrue(s.connection().recovery().space(SpaceId.INITIAL).ecnCounters().ect0() >= 1,
                    "filtered + injected Initial datagram retained its ECT(0) codepoint");
            assertTrue(c.connection().recovery().sendingEcn(),
                    "client -> server ECN remained active across DatagramFilter + inject");
        }
    }

    @Test
    void rejectedRebindToAdoptedChannelPreservesOriginalSocketEcn() throws Exception {
        TransportConfig transport = LoopbackTest.fastTransport();
        ServerConfig noMigration = LoopbackTest.serverConfig(transport).toBuilder().migration(false).build();
        try (EchoServer echo = new EchoServer(QuicServer.bind(new InetSocketAddress("127.0.0.1", 0), noMigration));
             QuicClient client = QuicClient.create(
                     LoopbackTest.clientConfig(transport), new InetSocketAddress("127.0.0.1", 0),
                     EndpointConfig.defaults());
             DatagramChannel adopted = DatagramChannel.open()) {
            adopted.bind(new InetSocketAddress("127.0.0.1", 0));
            QuicConnection c = client.connect(echo.address(), "localhost", Duration.ofSeconds(10));
            QuicConnection s = echo.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(s);
            assertTrue(c.connection().recovery().sendingEcn());

            EndpointDriver.Socket adoptedSock = c.driver().endpoint().adopt(adopted);
            c.driver().lock.lock();
            try {
                assertThrows(IllegalStateException.class, () -> c.driver().startMigration(adoptedSock, false));
            } finally {
                c.driver().lock.unlock();
                c.driver().endpoint().release(adoptedSock, null);
            }

            assertTrue(c.connection().recovery().sendingEcn(),
                    "rejected rebind must not disable ECN on the active FFM socket");
            byte[] payload = LoopbackTest.data(88, 32 * 1024);
            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
            assertTrue(c.connection().recovery().sendingEcn());
        }
    }

    @Test
    void manyConcurrentEcnEndpointsDoNotPinVirtualThreadCarriers() throws Exception {
        // 16 simultaneous EcnDatagramSocket receivers (4 servers + 12 clients) exceed a 4-vCPU
        // virtual-thread carrier pool by 4x; all connections must handshake and echo without starvation.
        TransportConfig transport = LoopbackTest.fastTransport();
        List<EchoServer> servers = new ArrayList<>();
        List<QuicClient> clients = new ArrayList<>();
        try {
            for (int i = 0; i < 4; i++) {
                servers.add(new EchoServer(
                        QuicServer.bind(new InetSocketAddress("127.0.0.1", 0), LoopbackTest.serverConfig(transport))));
            }
            for (int i = 0; i < 12; i++) {
                clients.add(QuicClient.create(
                        LoopbackTest.clientConfig(transport),
                        new InetSocketAddress("127.0.0.1", 0),
                        EndpointConfig.defaults()));
            }
            try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
                List<Future<?>> futures = new ArrayList<>();
                for (int i = 0; i < clients.size(); i++) {
                    int idx = i;
                    EchoServer target = servers.get(idx % servers.size());
                    QuicClient client = clients.get(idx);
                    futures.add(pool.submit(() -> {
                        try (QuicConnection c = client.connect(target.address(), "localhost", Duration.ofSeconds(10))) {
                            assertTrue(c.driver().endpoint().isEcnSocketActive());
                            byte[] payload = LoopbackTest.data(100L + idx, 16 * 1024);
                            assertArrayEquals(LoopbackTest.sha256().digest(payload), LoopbackTest.echo(c, payload));
                            assertTrue(c.connection().recovery().sendingEcn());
                        }
                        return null;
                    }));
                }
                for (Future<?> f : futures) {
                    f.get(30, TimeUnit.SECONDS);
                }
            }
            for (EchoServer srv : servers) {
                assertTrue(srv.errors().isEmpty(), "server errors: " + srv.errors());
            }
        } finally {
            for (QuicClient cl : clients) {
                cl.close();
            }
            for (EchoServer srv : servers) {
                srv.close();
            }
        }
    }
}
