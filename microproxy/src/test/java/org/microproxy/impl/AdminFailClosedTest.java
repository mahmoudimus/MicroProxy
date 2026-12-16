package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/**
 * The admin listener fails closed: one that can stop the proxy and is not on a loopback address
 * needs a token, or the explicit override, and starting refuses it before anything binds. The
 * read-only stats listener is exempt.
 */
class AdminFailClosedTest {

    private static final Logger SERVER_LOG = Logger.getLogger(DefaultHttpProxyServer.class.getName());
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final List<String> warnings = new ArrayList<>();
    private final Handler capture = new Handler() {
        @Override
        public void publish(LogRecord record) {
            if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
                warnings.add(new SimpleFormatter().formatMessage(record));
            }
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };
    private HttpProxyServer proxy;

    @BeforeEach
    void captureLog() {
        SERVER_LOG.addHandler(capture);
    }

    @AfterEach
    void tearDown() {
        SERVER_LOG.removeHandler(capture);
        if (proxy != null) proxy.abort();
    }

    private static HttpProxyServerBootstrap bootstrap(InetSocketAddress admin) {
        return TestBootstrap.bootstrap().withPort(0).withAdmin(admin);
    }

    /** A real address of this host that is not loopback, not a wildcard and not link-local; null if there is none. */
    private static InetAddress interfaceAddress() throws IOException {
        for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
            if (!nic.isUp() || nic.isLoopback()) continue;
            for (InetAddress a : Collections.list(nic.getInetAddresses())) {
                if (a instanceof Inet4Address && !a.isLoopbackAddress() && !a.isLinkLocalAddress() && !a.isAnyLocalAddress()) {
                    return a;
                }
            }
        }
        return null;
    }

    private static List<String> notLoopbackWarnings(List<String> all) {
        return all.stream().filter(m -> m.contains("is not loopback")).toList();
    }

    private void assertRefused(InetSocketAddress admin, String shown) throws IOException {
        int free;
        try (ServerSocket s = new ServerSocket(0)) {
            free = s.getLocalPort();
        }
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> TestBootstrap.bootstrap().withPort(free).withAdmin(admin).start());
        String m = e.getMessage();
        assertTrue(m.contains(shown), m);
        assertTrue(m.contains("--admin-token"), m);
        assertTrue(m.contains("--admin-token-file"), m);
        assertTrue(m.contains("--admin-insecure"), m);
        // Nothing bound: the proxy's own port is still free.
        try (ServerSocket s = new ServerSocket(free)) {
            assertEquals(free, s.getLocalPort());
        }
        assertEquals(List.of(), notLoopbackWarnings(warnings));
    }

    @Test
    void aWildcardAddressWithoutATokenIsRefused() throws Exception {
        assertRefused(new InetSocketAddress("0.0.0.0", 0), "0.0.0.0:0");
        assertRefused(new InetSocketAddress("::", 0), "[0:0:0:0:0:0:0:0]:0");
    }

    @Test
    void anInterfaceAddressWithoutATokenIsRefused() throws Exception {
        InetAddress nic = interfaceAddress();
        Assumptions.assumeTrue(nic != null, "this host has no non-loopback, non-link-local IPv4 interface address");
        assertRefused(new InetSocketAddress(nic, 0), nic.getHostAddress() + ":0");
    }

    @Test
    void aNameThatResolvesToANonLoopbackAddressIsRefused() throws Exception {
        // A resolved name: the host name is kept, the address is what binds.
        InetAddress named = InetAddress.getByAddress("admin.example.test", new byte[] {(byte) 192, 0, 2, 7});
        assertRefused(new InetSocketAddress(named, 0), "192.0.2.7:0");
        // An unresolved one is resolved here: a literal, and a name that does not resolve (refused, not guessed at).
        assertThrows(IllegalStateException.class,
                () -> AdminServer.requireTokenOffLoopback(InetSocketAddress.createUnresolved("192.0.2.7", 9901), null, false));
        assertThrows(IllegalStateException.class,
                () -> AdminServer.requireTokenOffLoopback(InetSocketAddress.createUnresolved("no-such-host.invalid", 9901), null, false));
        // A name of loopback addresses only is loopback.
        AdminServer.requireTokenOffLoopback(InetSocketAddress.createUnresolved("localhost", 9901), null, false);
    }

    @Test
    void loopbackWithoutATokenStarts() throws Exception {
        for (InetAddress a : List.of(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("127.8.9.10"),
                InetAddress.getByName("::1"))) {
            proxy = bootstrap(new InetSocketAddress(a, 0)).start();
            assertEquals(a, proxy.getAdminAddress().getAddress());
            proxy.abort();
        }
        assertEquals(List.of(), notLoopbackWarnings(warnings));
    }

    @Test
    void nonLoopbackWithATokenStartsWithoutAWarning() throws Exception {
        proxy = bootstrap(new InetSocketAddress("0.0.0.0", 0)).withAdminToken("s3cret").start();
        assertTrue(proxy.getAdminAddress().getAddress().isAnyLocalAddress());
        assertEquals(List.of(), notLoopbackWarnings(warnings));
        proxy.abort();
        InetAddress nic = interfaceAddress();
        if (nic != null) {
            proxy = bootstrap(new InetSocketAddress(nic, 0)).withAdminToken("s3cret").start();
            assertEquals(nic, proxy.getAdminAddress().getAddress());
        }
        assertEquals(List.of(), notLoopbackWarnings(warnings));
    }

    @Test
    void theOverrideStartsAndWarnsOnceNamingTheAddress() throws Exception {
        proxy = bootstrap(new InetSocketAddress("0.0.0.0", 0)).withAdminInsecure(true).start();
        int port = proxy.getAdminAddress().getPort();
        List<String> found = notLoopbackWarnings(warnings);
        assertEquals(1, found.size(), warnings.toString());
        assertTrue(found.get(0).contains("]:" + port + " is not loopback") || found.get(0).contains("0.0.0.0:" + port + " is not"),
                found.get(0));
        assertTrue(found.get(0).contains("--admin-insecure"), found.get(0));
        // It really is unauthenticated, and the drain endpoints answer.
        HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/server_info")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, r.statusCode());
    }

    @Test
    void theOverrideOnLoopbackOrWithATokenDoesNotWarn() throws Exception {
        proxy = bootstrap(new InetSocketAddress(TestSupport.LOOPBACK, 0)).withAdminInsecure(true).start();
        proxy.abort();
        proxy = bootstrap(new InetSocketAddress("0.0.0.0", 0)).withAdminInsecure(true).withAdminToken("t").start();
        assertEquals(List.of(), notLoopbackWarnings(warnings));
    }

    @Test
    void theConfigDumpShowsTheSetting() throws Exception {
        proxy = bootstrap(new InetSocketAddress("0.0.0.0", 0)).withAdminInsecure(true).start();
        int port = proxy.getAdminAddress().getPort();
        String dump = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/config_dump")).build(),
                HttpResponse.BodyHandlers.ofString()).body();
        assertTrue(dump.contains("\"insecure\": true"), dump);
        proxy.abort();
        proxy = bootstrap(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        String off = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort() + "/config_dump"))
                .build(), HttpResponse.BodyHandlers.ofString()).body();
        assertTrue(off.contains("\"insecure\": false"), off);
    }

    @Test
    void thePropertiesFileHasTheOverrideToo(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("p.properties");
        Files.writeString(file, "port = 0\nadmin_address = 0.0.0.0:0\n");
        assertThrows(IllegalStateException.class, () -> TestBootstrap.bootstrapFromFile(file).start());
        Files.writeString(file, "port = 0\nadmin_address = 0.0.0.0:0\nadmin_insecure = true\n");
        proxy = TestBootstrap.bootstrapFromFile(file).start();
        assertNotNull(proxy.getAdminAddress());
        assertEquals(1, notLoopbackWarnings(warnings).size());
    }

    @Test
    void theStatsListenerServesNoMutatingPathAndNeedsNoToken() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withStatsListener(new InetSocketAddress("0.0.0.0", 0)).start();
        int port = proxy.getStatsListenerAddress().getPort();
        for (String path : List.of("/quitquitquit", "/drain_listeners", "/healthcheck/fail", "/logging?level=debug")) {
            HttpResponse<String> r = HTTP.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                    .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(404, r.statusCode(), path);
        }
        assertFalse(proxy.state().toString().equals("STOPPED"));
        assertEquals(List.of(), notLoopbackWarnings(warnings));
    }

    @Test
    void theStatsListenerBesideARefusedAdminDoesNotStart() throws Exception {
        int free;
        try (ServerSocket s = new ServerSocket(0)) {
            free = s.getLocalPort();
        }
        assertThrows(IllegalStateException.class, () -> MicroProxy.bootstrap().withPort(0)
                .withAdmin(new InetSocketAddress("0.0.0.0", 0)).withStatsListener(new InetSocketAddress(free)).start());
        try (ServerSocket s = new ServerSocket(free)) {
            assertEquals(free, s.getLocalPort());
        }
    }
}
