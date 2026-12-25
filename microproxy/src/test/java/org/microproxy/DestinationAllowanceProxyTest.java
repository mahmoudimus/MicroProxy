package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.microproxy.MetricsAssertions.awaitAtLeast;
import static org.microproxy.MetricsAssertions.value;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.DestinationPolicy.Allowance;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * End-to-end tests of per-exchange {@link DestinationPolicy.Allowance} through running proxies:
 * opening a private address, refusing metadata/loopback/self/denylist, isolating pooled and reused
 * upstream connections (HTTP/1.1 keep-alive, shared pool, HTTP/2 upstream, HTTP/2 chained proxy,
 * intercepted MITM sessions), covering {@link ChainedProxyManager}-returned addresses and IP
 * literals handed to chained proxies, and logging/counting with {@code allowed_by_exchange}.
 */
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class DestinationAllowanceProxyTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Allowance Origin CA");
    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Allowance Proxy CA");

    private final List<AutoCloseable> closeables = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    private static volatile boolean privateAddressResolved;
    private static volatile InetAddress cachedPrivateAddress;

    /**
     * Finds a real, bindable, non-loopback internal address on this host (preferring RFC 1918
     * private IPv4, falling back to CGNAT/ULA) that {@link DestinationPolicy#denyInternal()} denies
     * and a per-exchange allowance opens with {@link Reason#ALLOWED_BY_EXCHANGE}.
     */
    static InetAddress findPrivateAddress() throws IOException {
        if (privateAddressResolved) return cachedPrivateAddress;
        Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
        if (ifaces == null) {
            privateAddressResolved = true;
            return null;
        }
        InetAddress fallback = null;
        // The default route's interface first: others (a container bridge) can go away while the tests run.
        List<NetworkInterface> all = new java.util.ArrayList<>(Collections.list(ifaces));
        InetAddress routed = defaultRouteAddress();
        if (routed != null) all.sort(java.util.Comparator.comparing(n -> Collections.list(n.getInetAddresses()).contains(routed) ? 0 : 1));
        for (NetworkInterface nif : all) {
            if (!nif.isUp() || nif.isLoopback()) continue;
            for (InetAddress addr : Collections.list(nif.getInetAddresses())) {
                if (addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isAnyLocalAddress()) continue;
                String host = addr.getHostAddress();
                int pct = host.indexOf('%');
                if (pct >= 0) continue;
                DestinationPolicy.Verdict baseline = DestinationPolicy.denyInternal().check(addr);
                if (!baseline.denied()) continue;
                DestinationPolicy.Verdict opened = DestinationPolicy.denyInternal().check(addr, Allowance.of(host));
                if (opened.reason() != Reason.ALLOWED_BY_EXCHANGE) continue;
                if (!canBindAndConnect(addr)) continue;
                if (addr instanceof Inet4Address && baseline.reason() == Reason.PRIVATE_NETWORK) {
                    cachedPrivateAddress = addr;
                    privateAddressResolved = true;
                    return addr;
                }
                if (fallback == null) fallback = addr;
            }
        }
        cachedPrivateAddress = fallback;
        privateAddressResolved = true;
        return fallback;
    }

    /** The address packets to the internet leave from, or null; connecting a datagram socket sends nothing. */
    private static InetAddress defaultRouteAddress() {
        try (java.net.DatagramSocket s = new java.net.DatagramSocket()) {
            s.connect(InetAddress.getByAddress(new byte[] {(byte) 192, 0, 2, 1}), 9);
            return s.getLocalAddress();
        } catch (IOException | java.io.UncheckedIOException e) {
            return null;
        }
    }

    private static String deniedReasonStat(InetAddress addr) {
        return "destination.denied." + DestinationPolicy.denyInternal().check(addr).reason().code();
    }

    private static boolean canBindAndConnect(InetAddress addr) {
        try (ServerSocket s = new ServerSocket(0, 1, addr)) {
            s.setSoTimeout(2_000);
            int port = s.getLocalPort();
            Thread accepter = Thread.ofVirtual().start(() -> {
                try {
                    s.accept().close();
                } catch (IOException ignored) {
                    // probe failed
                }
            });
            try (Socket client = new Socket()) {
                client.connect(new InetSocketAddress(addr, port), 2_000);
                accepter.join(2_000);
                return true;
            }
        } catch (IOException | InterruptedException e) {
            return false;
        }
    }

    private static HostResolver resolverFor(Map<String, InetAddress> names) {
        return (host, port) -> {
            InetAddress mapped = names.get(host);
            if (mapped != null) return new InetSocketAddress(mapped, port);
            InetAddress literal = DestinationPolicy.parseLiteral(host);
            if (literal != null) return new InetSocketAddress(literal, port);
            throw new UnknownHostException(host);
        };
    }

    private static String cidrFor(InetAddress addr) {
        return addr.getHostAddress() + (addr instanceof Inet4Address ? "/32" : "/128");
    }

    private static String authority(InetAddress addr, int port) {
        String h = addr.getHostAddress();
        return h.indexOf(':') >= 0 ? "[" + h + "]:" + port : h + ":" + port;
    }

    /** A keep-alive HTTP/1.1 origin counting both TCP accepts and HTTP requests served. */
    private final class CountingHttpOrigin implements AutoCloseable {
        final ServerSocket server;
        final AtomicInteger accepts = new AtomicInteger();
        final AtomicInteger requests = new AtomicInteger();
        final List<String> requestLines = new CopyOnWriteArrayList<>();
        private final List<java.net.SocketAddress> peers = new CopyOnWriteArrayList<>();
        /** The connections {@link #connections} made. */
        private int ours;

        CountingHttpOrigin(InetAddress bind) throws IOException {
            this.server = bind.equals(TestSupport.LOOPBACK) ? new ServerSocket(0, 50, bind) : TestSupport.atLocalAddress(bind,
                    closeables::add, at -> new ServerSocket(at.getPort(), 50, at.getAddress()));
            closeables.add(this);
            Thread.ofVirtual().name("allowance-origin").start(() -> {
                try {
                    while (!server.isClosed()) {
                        Socket s = server.accept();
                        accepts.incrementAndGet();
                        peers.add(s.getRemoteSocketAddress());
                        Thread.ofVirtual().start(() -> serve(s));
                    }
                } catch (IOException ignored) {
                    // closed
                }
            });
        }

        private void serve(Socket s) {
            try (s) {
                s.setSoTimeout(15_000);
                BufferedInputStream in = new BufferedInputStream(s.getInputStream());
                OutputStream out = s.getOutputStream();
                while (true) {
                    String line = readLine(in);
                    if (line == null || line.isEmpty()) return;
                    requestLines.add(line);
                    boolean close = false;
                    while (true) {
                        String hdr = readLine(in);
                        if (hdr == null || hdr.isEmpty()) break;
                        if (hdr.equalsIgnoreCase("Connection: close")) close = true;
                    }
                    int n = requests.incrementAndGet();
                    String body = "ok-" + n;
                    String resp = "HTTP/1.1 200 OK\r\nContent-Length: " + body.length()
                            + (close ? "\r\nConnection: close" : "\r\nConnection: keep-alive")
                            + "\r\n\r\n" + body;
                    out.write(resp.getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    if (close) return;
                }
            } catch (IOException ignored) {
                // peer closed
            }
        }

        int port() {
            return server.getLocalPort();
        }

        InetSocketAddress address() {
            return new InetSocketAddress(server.getInetAddress(), server.getLocalPort());
        }

        /**
         * How many connections had been made by now, for a test that says none was: a connection may be made
         * and not accepted yet. One of the test's own comes after them, and is accepted after them.
         */
        synchronized int connections() throws IOException {
            try (Socket last = new Socket()) {
                last.bind(new InetSocketAddress(server.getInetAddress(), 0));
                // (Its port may have been an earlier connection's.)
                peers.removeIf(last.getLocalSocketAddress()::equals);
                last.connect(server.getLocalSocketAddress());
                TestSupport.eventually("the test's own connection accepted",
                        () -> peers.contains(last.getLocalSocketAddress()));
            }
            return accepts.get() - ++ours;
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }

    private H2TestOrigin h2OriginAt(InetAddress address, String name, H2TestOrigin.Handler handler) throws IOException {
        return TestSupport.atLocalAddress(address, closeables::add, at -> {
            H2TestOrigin.Options options = new H2TestOrigin.Options();
            options.bindAddress = at.getAddress();
            options.port = at.getPort();
            return new H2TestOrigin(ORIGIN_CA.serverContext(name), options, handler);
        });
    }

    /** An origin on the IPv6 loopback address, or null on a machine without one. */
    private CountingHttpOrigin ipv6LoopbackOrigin() throws IOException {
        try {
            return new CountingHttpOrigin(InetAddress.getByName("::1"));
        } catch (java.net.BindException e) {
            return null;
        }
    }

    private static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int prev = -1;
        while (true) {
            int b = in.read();
            if (b == -1) return sb.isEmpty() ? null : sb.toString();
            if (b == '\n') {
                if (prev == '\r' && !sb.isEmpty()) sb.setLength(sb.length() - 1);
                return sb.toString();
            }
            sb.append((char) b);
            prev = b;
        }
    }

    /** Sends one request on an open HTTP/1.1 socket and reads status line + headers + Content-Length body. */
    private static String roundTrip(Socket socket, InputStream in, String request) throws IOException {
        OutputStream out = socket.getOutputStream();
        out.write(request.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String statusLine = readLine(in);
        if (statusLine == null) return "";
        StringBuilder sb = new StringBuilder(statusLine).append("\r\n");
        int contentLength = 0;
        while (true) {
            String h = readLine(in);
            if (h == null || h.isEmpty()) break;
            sb.append(h).append("\r\n");
            if (h.toLowerCase(java.util.Locale.ROOT).startsWith("content-length:")) {
                contentLength = Integer.parseInt(h.substring(h.indexOf(':') + 1).strip());
            }
        }
        sb.append("\r\n");
        if (contentLength > 0) {
            byte[] body = in.readNBytes(contentLength);
            sb.append(new String(body, StandardCharsets.US_ASCII));
        }
        return sb.toString();
    }

    private static String status(String response) {
        int sp = response.indexOf(' ');
        return sp < 0 ? "" : response.substring(sp + 1, Math.min(response.length(), sp + 4));
    }

    private static String getClose(String url, String host) {
        return "GET " + url + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
    }

    private static String getKeepAlive(String url, String host) {
        return "GET " + url + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: keep-alive\r\n\r\n";
    }

    private static String connectClose(String target) {
        return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nConnection: close\r\n\r\n";
    }

    private String exchange(String request) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), request);
    }

    /** Application-supplied allowance filter controlled by an AtomicReference (never parsed from the request). */
    private static HttpFiltersSource allowanceFilter(AtomicReference<Allowance> current) {
        return (original, ctx) -> new HttpFiltersAdapter(original, ctx) {
            @Override
            public Allowance destinationAllowance() {
                return current.get();
            }
        };
    }

    // ---------------------------------------------------------------------------------------
    // 1. Opens private address across resolver, literal, filter resolution, and CONNECT
    // ---------------------------------------------------------------------------------------

    @Test
    void allowanceOpensPrivateAddressAcrossResolverLiteralFilterResolutionAndConnect() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        CountingHttpOrigin origin = new CountingHttpOrigin(priv);
        AtomicReference<Allowance> granted = new AtomicReference<>(Allowance.NONE);
        AtomicReference<InetSocketAddress> filterResolve = new AtomicReference<>();

        HttpFiltersSource filters = (original, ctx) -> new HttpFiltersAdapter(original, ctx) {
            @Override
            public Allowance destinationAllowance() {
                return granted.get();
            }

            @Override
            public InetSocketAddress proxyToServerResolutionStarted(String hostAndPort) {
                return filterResolve.get();
            }
        };

        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder().connectPort(origin.port()).build())
                .withServerResolver(resolverFor(Map.of("private.example", priv)))
                .withFiltersSource(filters)
                .start();

        String privAuth = authority(priv, origin.port());

        // Without allowance: literal (403), resolved hostname (502), filter-resolved (502), CONNECT literal (403)
        assertEquals("403", status(exchange(getClose("http://" + privAuth + "/a", privAuth))));
        assertEquals("502", status(exchange(getClose("http://private.example:" + origin.port() + "/b", "private.example:" + origin.port()))));
        filterResolve.set(origin.address());
        assertEquals("502", status(exchange(getClose("http://other.example:" + origin.port() + "/c", "other.example:" + origin.port()))));
        filterResolve.set(null);
        assertEquals("403", status(exchange(connectClose(privAuth))));
        assertEquals(0, origin.requests.get(), "no request reached the private origin without allowance");

        // With the allowance: every path opens the private address and logs/counts allowed_by_exchange
        granted.set(Allowance.of(cidrFor(priv)));
        try (PolicyLines lines = new PolicyLines(true)) {
            assertEquals("200", status(exchange(getClose("http://" + privAuth + "/d", privAuth))));
            assertEquals("200", status(exchange(getClose("http://private.example:" + origin.port() + "/e", "private.example:" + origin.port()))));
            filterResolve.set(origin.address());
            assertEquals("200", status(exchange(getClose("http://other.example:" + origin.port() + "/f", "other.example:" + origin.port()))));
            filterResolve.set(null);
            try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
                assertEquals(200, RawProxyClient.connect(s, privAuth).status());
            }

            awaitAtLeast(proxy.getStats(), "destination.allowed_by_operator", 4);
            List<String> allowed = lines.with("decision=allowed", "kind=destination", "reason=allowed_by_exchange");
            assertEquals(4, allowed.size(), lines.all().toString());
        }
        assertEquals(3, origin.requests.get());
        // (The tunnel's connection is counted as the origin's accept thread takes it, which may be
        // after the proxy answered the CONNECT: the handshake completes before the accept returns.)
        TestSupport.eventually("the tunnel's connection accepted", () -> origin.accepts.get() == 4);
    }

    // ---------------------------------------------------------------------------------------
    // 2. Never opens 169.254.169.254, loopback, proxy's own port, or a denylisted block
    // ---------------------------------------------------------------------------------------

    @Test
    void allowanceNeverOpensMetadataLoopbackProxyOwnPortOrDenylistedBlock() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        CountingHttpOrigin loopbackOrigin = new CountingHttpOrigin(TestSupport.LOOPBACK);
        CountingHttpOrigin loopback6Origin = ipv6LoopbackOrigin();
        CountingHttpOrigin privateOrigin = new CountingHttpOrigin(priv);

        // Broad allowance attempting to open everything including metadata, loopback, and priv
        Allowance overlyBroad = Allowance.of("0.0.0.0/0", "::/0", "169.254.169.254/32", "127.0.0.0/8", "::1/128", cidrFor(priv));
        AtomicReference<Allowance> granted = new AtomicReference<>(overlyBroad);

        // Part A: metadata, loopback, and proxy's own listener/admin ports (without denylist on priv)
        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0))
                .withDestinationPolicy(DestinationPolicy.builder().connectAnyPort(true).connectIpLiterals(true).build())
                .withServerResolver(resolverFor(Map.of(
                        "meta.example", InetAddress.getByName("169.254.169.254"),
                        "loop.example", TestSupport.LOOPBACK,
                        "self.example", priv)))
                .withFiltersSource(allowanceFilter(granted))
                .start();

        // Sanity: privateOrigin on a non-proxy port IS reachable under this allowance
        String okAuth = authority(priv, privateOrigin.port());
        assertEquals("200", status(exchange(getClose("http://" + okAuth + "/", okAuth))));

        // Instance metadata and link-local
        for (String target : List.of("169.254.169.254:80", "168.63.129.16:80", "[fd00:ec2::254]:80", "[fe80::1]:80")) {
            assertEquals("403", status(exchange(getClose("http://" + target + "/", target))), target);
        }
        assertEquals("502", status(exchange(getClose("http://meta.example:80/", "meta.example:80"))));

        // Loopback (literal and resolved)
        String loopAuth = "127.0.0.1:" + loopbackOrigin.port();
        assertEquals("403", status(exchange(getClose("http://" + loopAuth + "/", loopAuth))));
        assertEquals("403", status(exchange(getClose("http://[::ffff:127.0.0.1]:" + loopbackOrigin.port() + "/", "[::ffff:127.0.0.1]:" + loopbackOrigin.port()))));
        String loop6Auth = "[::1]:" + (loopback6Origin != null ? loopback6Origin : loopbackOrigin).port();
        assertEquals("403", status(exchange(getClose("http://" + loop6Auth + "/", loop6Auth))));
        assertEquals("502", status(exchange(getClose("http://loop.example:" + loopbackOrigin.port() + "/", "loop.example:" + loopbackOrigin.port()))));
        assertEquals("403", status(exchange(connectClose(loopAuth))));
        assertEquals(0, loopbackOrigin.connections(), "loopback must never be opened by per-exchange allowance");
        if (loopback6Origin != null) {
            assertEquals(0, loopback6Origin.connections(), "nor IPv6 loopback");
        }

        // Proxy's own listen port and admin port, reached at the allowed private IP (and by name resolving to it)
        for (int ownPort : List.of(proxy.getListenAddress().getPort(), proxy.getAdminAddress().getPort())) {
            String selfLit = authority(priv, ownPort);
            assertEquals("403", status(exchange(getClose("http://" + selfLit + "/live", selfLit))), "literal own port " + ownPort);
            assertEquals("403", status(exchange(connectClose(selfLit))), "CONNECT own port " + ownPort);
            assertEquals("502", status(exchange(getClose("http://self.example:" + ownPort + "/live", "self.example:" + ownPort))), "named own port " + ownPort);
        }
        assertTrue(value(proxy.getStats(), "destination.denied.self_destination") >= 4);
        assertTrue(value(proxy.getStats(), "destination.denied.loopback") >= 4);
        assertTrue(value(proxy.getStats(), "destination.denied.link_local") >= 2);
        proxy.abort();

        // Part B: denylisted block and host beat the per-exchange allowance
        int before = privateOrigin.connections();
        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withDestinationPolicy(DestinationPolicy.builder()
                        .deny(cidrFor(priv))
                        .denyHost("platform.example")
                        .connectAnyPort(true)
                        .connectIpLiterals(true)
                        .build())
                .withServerResolver((host, port) -> new InetSocketAddress(priv, port))
                .withFiltersSource(allowanceFilter(granted))
                .start();

        assertEquals("403", status(exchange(getClose("http://" + okAuth + "/", okAuth))));
        assertEquals("403", status(exchange(connectClose(okAuth))));
        assertEquals("403", status(exchange(getClose("http://platform.example:" + privateOrigin.port() + "/", "platform.example:" + privateOrigin.port()))));
        assertEquals("502", status(exchange(getClose("http://unlisted.example:" + privateOrigin.port() + "/", "unlisted.example:" + privateOrigin.port()))));
        assertEquals(before, privateOrigin.connections(), "denylisted block must never be connected");
        assertEquals(4, value(proxy.getStats(), "destination.denied.own_platform"));
    }

    // ---------------------------------------------------------------------------------------
    // 3. Does not leak across reused connections (keep-alive, shared pool, HTTP/2, MITM)
    // ---------------------------------------------------------------------------------------

    @Test
    void allowanceDoesNotLeakToNextExchangeOnKeepAliveClientConnection() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        CountingHttpOrigin origin = new CountingHttpOrigin(priv);
        AtomicReference<Allowance> granted = new AtomicReference<>(Allowance.of(cidrFor(priv)));

        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withServerResolver(resolverFor(Map.of("private.example", priv)))
                .withFiltersSource(allowanceFilter(granted))
                .start();

        String host = "private.example:" + origin.port();
        try (Socket client = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            client.setSoTimeout(15_000);
            BufferedInputStream in = new BufferedInputStream(client.getInputStream());

            // Exchange 1: has allowance -> opens upstream connection and keeps it in serverConnections
            String r1 = roundTrip(client, in, getKeepAlive("http://" + host + "/one", host));
            assertEquals("200", status(r1), r1);
            assertEquals(1, origin.requests.get());
            assertEquals(1, origin.accepts.get());

            // Exchange 2 on the SAME client connection: lacks allowance -> must NOT reuse Exchange 1's upstream connection
            granted.set(Allowance.NONE);
            String r2 = roundTrip(client, in, getKeepAlive("http://" + host + "/two", host));
            assertEquals("502", status(r2), "exchange without allowance must not reuse connection: " + r2);
            assertEquals(1, origin.requests.get(), "origin must not have received request 2");
            assertEquals(1, value(proxy.getStats(), deniedReasonStat(priv)));

            // Exchange 3 on the SAME client connection: has the same allowance -> reuses Exchange 1's upstream connection
            granted.set(Allowance.of(cidrFor(priv)));
            String r3 = roundTrip(client, in, getClose("http://" + host + "/three", host));
            assertEquals("200", status(r3), r3);
            assertEquals(2, origin.requests.get());
            assertEquals(1, origin.accepts.get(), "matching allowance should still reuse its own connection");
        }
    }

    @Test
    void allowanceDoesNotLeakThroughSharedConnectionPool() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        CountingHttpOrigin origin = new CountingHttpOrigin(priv);
        AtomicReference<Allowance> granted = new AtomicReference<>(Allowance.of(cidrFor(priv)));

        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withSharedServerConnectionPool(true)
                .withServerResolver(resolverFor(Map.of("private.example", priv)))
                .withFiltersSource(allowanceFilter(granted))
                .start();

        String host = "private.example:" + origin.port();
        // Client 1: opens and returns an upstream connection to the shared pool
        assertEquals("200", status(exchange(getClose("http://" + host + "/one", host))));
        TestSupport.eventually("pooled connection becomes idle", () -> {
            PoolMetrics m = proxy.getServerConnectionPoolMetrics();
            return m.activeConnections() == 0 && m.idleConnections() >= 1;
        });
        assertEquals(1, origin.accepts.get());
        assertEquals(1, origin.requests.get());

        // Client 2: no allowance -> must NOT acquire Client 1's pooled connection
        granted.set(Allowance.NONE);
        assertEquals("502", status(exchange(getClose("http://" + host + "/two", host))));
        assertEquals(1, origin.requests.get());
        assertEquals(1, value(proxy.getStats(), deniedReasonStat(priv)));

        // Client 3: a different allowance that does not cover priv -> must NOT acquire Client 1's pooled connection
        String otherCidr = priv.getHostAddress().startsWith("198.18.") ? "198.19.0.0/24" : "198.18.0.0/15";
        granted.set(Allowance.of(otherCidr));
        assertEquals("502", status(exchange(getClose("http://" + host + "/three", host))));
        assertEquals(1, origin.requests.get());
        assertEquals(2, value(proxy.getStats(), deniedReasonStat(priv)));

        // Client 4: same allowance -> reuses Client 1's pooled connection
        granted.set(Allowance.of(cidrFor(priv)));
        assertEquals("200", status(exchange(getClose("http://" + host + "/four", host))));
        assertEquals(2, origin.requests.get());
        assertEquals(1, origin.accepts.get(), "matching allowance should reuse the pooled connection");
    }

    @Test
    void allowanceDoesNotLeakAcrossSharedHttp2UpstreamConnections() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        H2TestOrigin h2 = h2OriginAt(priv, "private.example", Http2UpstreamTest::echo);
        closeables.add(h2);

        AtomicReference<Allowance> granted = new AtomicReference<>(Allowance.of(cidrFor(priv)));
        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withSharedServerConnectionPool(true)
                .withHttp2Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withServerResolver(resolverFor(Map.of("private.example", priv)))
                .withFiltersSource(allowanceFilter(granted))
                .start();

        String url = "https://private.example:" + h2.port() + "/";
        try (TlsOriginationTest.Http1 client = new TlsOriginationTest.Http1(proxy)) {
            assertEquals(200, client.send("GET", url, null).status());
            assertEquals(1, h2.accepts.get());

            // Without allowance: must NOT get a stream on the open HTTP/2 upstream connection
            granted.set(Allowance.NONE);
            assertEquals(502, client.send("GET", url, null).status());
            assertEquals(1, value(proxy.getStats(), deniedReasonStat(priv)));

            // Same allowance: reuses the open HTTP/2 upstream connection
            granted.set(Allowance.of(cidrFor(priv)));
            assertEquals(200, client.send("GET", url, null).status());
            assertEquals(1, h2.accepts.get());
        }
    }

    @Test
    void allowanceDoesNotLeakFromInterceptedConnectToInnerSessionRequests() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        H2TestOrigin origin = h2OriginAt(priv, "private.example", Http2UpstreamTest::echo);
        closeables.add(origin);

        AtomicReference<Allowance> connectAllowance = new AtomicReference<>(Allowance.of(cidrFor(priv)));
        AtomicReference<Allowance> requestAllowance = new AtomicReference<>(Allowance.NONE);

        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withHttp2Upstream(true)
                .withDestinationPolicy(DestinationPolicy.builder().connectPort(origin.port()).build())
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA, ORIGIN_CA.clientContext()))
                .withServerResolver(resolverFor(Map.of("private.example", priv)))
                .withFiltersSource((req, ctx) -> new HttpFiltersAdapter(req, ctx) {
                    @Override
                    public Allowance destinationAllowance() {
                        return "CONNECT".equals(req.method().name()) ? connectAllowance.get() : requestAllowance.get();
                    }
                })
                .start();

        String target = "private.example:" + origin.port();
        try (Socket raw = RawProxyClient.open(proxy.getListenAddress())) {
            raw.setSoTimeout(15_000);
            assertEquals(200, RawProxyClient.connect(raw, target).status());
            try (SSLSocket tls = (SSLSocket) PROXY_CA.clientContext().getSocketFactory()
                    .createSocket(raw, "private.example", origin.port(), true)) {
                tls.startHandshake();
                BufferedInputStream in = new BufferedInputStream(tls.getInputStream());

                // Inner request without allowance: must NOT inherit CONNECT's allowance or reuse CONNECT's connection
                String r1 = roundTrip(tls, in, getKeepAlive("/denied", target));
                assertEquals("502", status(r1), "inner request without allowance must be denied: " + r1);
                assertEquals(1, value(proxy.getStats(), deniedReasonStat(priv)));

                // Inner request WITH allowance: succeeds
                requestAllowance.set(Allowance.of(cidrFor(priv)));
                String r2 = roundTrip(tls, in, getClose("/allowed", target));
                assertEquals("200", status(r2), r2);
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // 4. ChainedProxyManager-returned address and IP literal handed to a chained proxy
    // ---------------------------------------------------------------------------------------

    @Test
    void allowanceCoversChainedProxyManagerAddressAndDoesNotLeakOnReuse() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        CountingHttpOrigin chained = new CountingHttpOrigin(priv);
        AtomicReference<Allowance> granted = new AtomicReference<>(Allowance.NONE);
        AtomicReference<InetSocketAddress> returnedAddr = new AtomicReference<>(chained.address());

        ChainedProxyManager manager = (HttpRequest req, java.util.Queue<ChainedProxy> proxies, ClientDetails details) ->
                proxies.add(ChainTestSupport.http(returnedAddr.get()));

        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withSharedServerConnectionPool(true)
                .withChainProxyManager(manager)
                .withServerResolver(resolverFor(Map.of("chain.example", priv)))
                .withFiltersSource(allowanceFilter(granted))
                .start();

        // Resolved private address from ChainedProxyManager: denied without allowance
        assertEquals("403", status(exchange(getClose("http://public.example:80/a", "public.example:80"))));
        assertEquals(0, chained.connections());

        // With allowance: succeeds and logs/counts allowed_by_exchange
        granted.set(Allowance.of(cidrFor(priv)));
        try (PolicyLines lines = new PolicyLines(true)) {
            assertEquals("200", status(exchange(getClose("http://public.example:80/b", "public.example:80"))));
            assertEquals(1, chained.requests.get());
            awaitAtLeast(proxy.getStats(), "destination.allowed_by_operator", 1);
            assertFalse(lines.with("decision=allowed", "kind=destination", "reason=allowed_by_exchange").isEmpty(),
                    lines.all().toString());
        }
        TestSupport.eventually("pooled chained-proxy connection becomes idle", () -> {
            PoolMetrics m = proxy.getServerConnectionPoolMetrics();
            return m.activeConnections() == 0 && m.idleConnections() >= 1;
        });

        // Next exchange without allowance: must NOT reuse the pooled connection to the private chained proxy
        granted.set(Allowance.NONE);
        assertEquals("403", status(exchange(getClose("http://public.example:80/c", "public.example:80"))));
        assertEquals(1, chained.requests.get());

        // Unresolved hostname returned by ChainedProxyManager that resolves to priv
        returnedAddr.set(InetSocketAddress.createUnresolved("chain.example", chained.port()));
        assertEquals("403", status(exchange(getClose("http://public.example:80/d", "public.example:80"))));
        assertEquals(1, chained.requests.get());

        granted.set(Allowance.of(cidrFor(priv)));
        assertEquals("200", status(exchange(getClose("http://public.example:80/e", "public.example:80"))));
        assertEquals(2, chained.requests.get());
    }

    @Test
    void allowanceDoesNotLeakOnSharedHttp2ChainedProxyConnection() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        H2TestOrigin h2Proxy = h2OriginAt(priv, priv.getHostAddress(), stream -> stream.respond(200, true));
        closeables.add(h2Proxy);

        javax.net.ssl.SSLContext clientCtx = ORIGIN_CA.clientContext();
        AtomicReference<Allowance> granted = new AtomicReference<>(Allowance.of(cidrFor(priv)));
        ChainedProxy h2Chained = new ChainedProxyAdapter() {
            @Override
            public InetSocketAddress getChainedProxyAddress() {
                return new InetSocketAddress(priv, h2Proxy.port());
            }

            @Override
            public boolean requiresEncryption() {
                return true;
            }

            @Override
            public boolean http2() {
                return true;
            }

            @Override
            public javax.net.ssl.SSLContext getSslContext() {
                return clientCtx;
            }
        };

        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withChainProxyManager(ChainTestSupport.always(h2Chained))
                .withFiltersSource(allowanceFilter(granted))
                .start();

        // Exchange 1 with allowance: opens shared HTTP/2 connection to private chained proxy
        String r1 = exchange(getClose("http://public.example:80/one", "public.example:80"));
        assertEquals("200", status(r1), r1);
        assertEquals(1, h2Proxy.accepts.get());

        // Exchange 2 without allowance: must NOT reuse Exchange 1's HTTP/2 chained-proxy connection
        granted.set(Allowance.NONE);
        String r2 = exchange(getClose("http://public.example:80/two", "public.example:80"));
        assertEquals("403", status(r2), "exchange without allowance must not reuse HTTP/2 chained proxy connection: " + r2);
        assertEquals(1, value(proxy.getStats(), deniedReasonStat(priv)));

        // Exchange 3 with same allowance: reuses the open HTTP/2 chained-proxy connection
        granted.set(Allowance.of(cidrFor(priv)));
        String r3 = exchange(getClose("http://public.example:80/three", "public.example:80"));
        assertEquals("200", status(r3), r3);
        assertEquals(1, h2Proxy.accepts.get());
    }

    @Test
    void allowanceCoversIpLiteralHandedToChainedProxyAndRefusesForbiddenLiterals() throws Exception {
        // Operator-configured chained proxy on loopback (always allowed as configured)
        CountingHttpOrigin chained = new CountingHttpOrigin(TestSupport.LOOPBACK);
        AtomicReference<Allowance> granted = new AtomicReference<>(Allowance.NONE);

        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withChainProxyManager(new UpstreamProxyManager("http://127.0.0.1:" + chained.port(), null, null))
                .withFiltersSource(allowanceFilter(granted))
                .start();

        // Private IP literal handed to chained proxy: denied without allowance
        assertEquals("403", status(exchange(getClose("http://10.20.30.40:80/a", "10.20.30.40:80"))));
        assertEquals(0, chained.requests.get());

        // With IPv4 allowance: forwarded to chained proxy (both IPv4 and IPv4-mapped IPv6 form)
        granted.set(Allowance.of("10.20.0.0/16"));
        try (PolicyLines lines = new PolicyLines(true)) {
            assertEquals("200", status(exchange(getClose("http://10.20.30.40:80/b", "10.20.30.40:80"))));
            assertEquals("200", status(exchange(getClose("http://[::ffff:10.20.30.40]:80/c", "[::ffff:10.20.30.40]:80"))));
            awaitAtLeast(proxy.getStats(), "destination.allowed_by_operator", 2);
            assertEquals(2, lines.with("decision=allowed", "kind=destination", "reason=allowed_by_exchange").size(),
                    lines.all().toString());
        }
        assertEquals(2, chained.requests.get());

        // IPv6 allowance never opens embedded-IPv4 literal handed to chained proxy
        granted.set(Allowance.of("::/0"));
        assertEquals("403", status(exchange(getClose("http://[::ffff:10.20.30.40]:80/d", "[::ffff:10.20.30.40]:80"))));
        assertEquals(2, chained.requests.get());

        // Forbidden literals (metadata, loopback) never handed to chained proxy even with 0.0.0.0/0
        granted.set(Allowance.of("0.0.0.0/0", "::/0"));
        for (String bad : List.of("169.254.169.254:80", "127.0.0.1:80", "[::1]:80", "[fd00:ec2::254]:80")) {
            assertEquals("403", status(exchange(getClose("http://" + bad + "/e", bad))), bad);
        }
        assertEquals(2, chained.requests.get(), "forbidden literals must never reach the chained proxy");
    }

    @Test
    void throwingDestinationAllowanceHookFailsClosed() throws Exception {
        InetAddress priv = findPrivateAddress();
        assumeTrue(priv != null, "no bindable private network interface on this host");
        CountingHttpOrigin origin = new CountingHttpOrigin(priv);

        proxy = MicroProxy.bootstrap()
                .withPort(0)
                .withMetrics(true)
                .withServerResolver(resolverFor(Map.of("private.example", priv)))
                .withFiltersSource((req, ctx) -> new HttpFiltersAdapter(req, ctx) {
                    @Override
                    public Allowance destinationAllowance() {
                        throw new IllegalStateException("boom");
                    }
                })
                .start();

        String host = "private.example:" + origin.port();
        assertEquals("502", status(exchange(getClose("http://" + host + "/", host))));
        assertEquals(0, origin.connections());
        assertEquals(1, value(proxy.getStats(), deniedReasonStat(priv)));
    }
}
