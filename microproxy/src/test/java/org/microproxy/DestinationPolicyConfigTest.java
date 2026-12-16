package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The destination policy's settings: the command line, the properties file, the config dump, and WebSockets. */
class DestinationPolicyConfigTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closeables) c.close();
    }

    private HttpServer origin() {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "internal service"));
        closeables.add(() -> origin.stop(0));
        return origin;
    }

    private HttpProxyServer launch(String... args) throws IOException {
        HttpProxyServer proxy = Launcher.start(args, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        closeables.add(proxy::abort);
        return proxy;
    }

    private static String get(HttpProxyServer proxy, HttpServer origin, String host) throws IOException {
        String authority = host + ":" + origin.getAddress().getPort();
        return TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority
                + "\r\nConnection: close\r\n\r\n");
    }

    private static String configDump(HttpProxyServer proxy) throws IOException {
        return TestSupport.rawExchange(proxy.getAdminAddress(), "GET /config_dump HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }

    @Test
    void withoutFlagsInternalDestinationsAreDenied() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = launch("--port", "0", "--admin-port", "0");
        assertTrue(get(proxy, origin, "127.0.0.1").startsWith("HTTP/1.1 403"));
        String dump = configDump(proxy);
        assertTrue(dump.contains("\"destination_policy\""), dump);
        assertTrue(dump.contains("\"permit_all\":false") || dump.contains("\"permit_all\": false"), dump);
    }

    @Test
    void allowInternalTakesAddressesBlocksAndHostsAndIsRepeatable() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = launch("--port", "0", "--admin-port", "0", "--allow-internal", "127.0.0.0/8",
                "--allow-internal", "api.internal", "--allow-internal", "fd00::/8");
        assertTrue(get(proxy, origin, "127.0.0.1").contains("internal service"));
        assertTrue(get(proxy, origin, "localhost").startsWith("HTTP/1.1 403"), "a reserved name is not an address");
        String dump = configDump(proxy);
        assertTrue(dump.contains("127.0.0.0/8") && dump.contains("api.internal") && dump.contains("fd00:0:0:0:0:0:0:0/8"), dump);
    }

    @Test
    void allowAllDestinationsRestoresTheOldBehaviour() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = launch("--port", "0", "--admin-port", "0", "--allow-all-destinations");
        assertTrue(get(proxy, origin, "127.0.0.1").contains("internal service"));
        assertTrue(get(proxy, origin, "localhost").contains("internal service"));
        assertTrue(configDump(proxy).replace(" ", "").contains("\"permit_all\":true"));
    }

    private static String connect(HttpProxyServer proxy, String authority) throws IOException {
        return TestSupport.rawExchange(proxy.getListenAddress(), "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority
                + "\r\nConnection: close\r\n\r\n");
    }

    @Test
    void denyDestinationAndTheConnectFlagsAreRepeatableAndShownInTheConfigDump() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = launch("--port", "0", "--admin-port", "0", "--allow-all-destinations", "--deny-destination", "127.0.0.2",
                "--deny-destination", "Auth.Example.", "--deny-destination", ".api.example", "--connect-port", "8443",
                "--connect-port", "9000-9010", "--connect-udp-port", "3478", "--connect-ip-literals");
        // the denylist beats --allow-all-destinations; what is not listed is still reached
        assertTrue(get(proxy, origin, "127.0.0.1").contains("internal service"));
        assertTrue(get(proxy, origin, "127.0.0.2").startsWith("HTTP/1.1 403"));
        assertTrue(get(proxy, origin, "auth.example").startsWith("HTTP/1.1 403"));
        assertTrue(get(proxy, origin, "x.api.example").startsWith("HTTP/1.1 403"));
        assertTrue(get(proxy, origin, "api.example").startsWith("HTTP/1.1 403"));
        assertTrue(connect(proxy, "127.0.0.1:80").startsWith("HTTP/1.1 403"), "port 80 is no CONNECT port");
        String dump = configDump(proxy).replaceAll("\\s", "");
        assertTrue(dump.contains("\"denied_cidrs\":[\"127.0.0.2/32\"]"), dump);
        assertTrue(dump.contains("\"denied_hosts\":[\"auth.example\",\"*.api.example\"]"), dump);
        assertTrue(dump.contains("\"connect_ports\":[\"443\",\"8443\",\"9000-9010\"]"), dump);
        assertTrue(dump.contains("\"connect_udp_ports\":[\"443\",\"3478\"]"), dump);
        assertTrue(dump.contains("\"connect_ip_literals\":true"), dump);
    }

    @Test
    void connectAnyPortAndTheDefaultsAreShownToo() throws Exception {
        HttpProxyServer any = launch("--port", "0", "--admin-port", "0", "--connect-any-port", "--connect-udp-any-port");
        String dump = configDump(any).replaceAll("\\s", "");
        assertTrue(dump.contains("\"connect_ports\":[\"*\"]") && dump.contains("\"connect_udp_ports\":[\"*\"]"), dump);
        HttpProxyServer defaults = launch("--port", "0", "--admin-port", "0");
        dump = configDump(defaults).replaceAll("\\s", "");
        assertTrue(dump.contains("\"connect_ports\":[\"443\"]") && dump.contains("\"connect_ip_literals\":false"), dump);
        assertTrue(dump.contains("\"denied_cidrs\":[]") && dump.contains("\"denied_hosts\":[]"), dump);
    }

    @Test
    void theFlagsAddToWhatAConfigFileSetAndNeverRemoveIt(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("proxy.properties");
        Files.writeString(file, "allow_all_destinations=true\ndeny_destination=auth.example, 10.9.0.0/16\nconnect_port=8443\n");
        HttpProxyServer proxy = launch("--config", file.toString(), "--port", "0", "--admin-port", "0", "--deny-destination", "*.corp.example",
                "--connect-port", "8444");
        String dump = configDump(proxy).replaceAll("\\s", "");
        assertTrue(dump.contains("\"permit_all\":true"), dump);
        assertTrue(dump.contains("\"denied_cidrs\":[\"10.9.0.0/16\"]"), dump);
        assertTrue(dump.contains("\"denied_hosts\":[\"auth.example\",\"*.corp.example\"]"), dump);
        assertTrue(dump.contains("\"connect_ports\":[\"443\",\"8443\",\"8444\"]"), dump);
    }

    @Test
    void thePropertiesFileHasTheDenylistAndTheConnectSettings(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("proxy.properties");
        Files.writeString(file, "deny_destination=auth.example,.api.example,198.51.100.0/24\nconnect_port=8443, 9000-9010\n"
                + "connect_udp_port=3478\nconnect_any_port=false\nconnect_ip_literals=true\n");
        DestinationPolicy policy = ((org.microproxy.impl.DefaultHttpProxyServerBootstrap) MicroProxy.bootstrapFromFile(file)).destinationPolicy();
        assertEquals(List.of("auth.example", "*.api.example"), policy.deniedHosts());
        assertEquals(List.of("198.51.100.0/24"), policy.deniedCidrs());
        assertEquals(List.of("443", "8443", "9000-9010"), policy.connectPorts());
        assertEquals(List.of("443", "3478"), policy.connectUdpPorts());
        assertTrue(policy.connectsToIpLiterals() && !policy.permitsAll());
        Files.writeString(file, "connect_any_port=true\n");
        assertEquals(List.of("*"), ((org.microproxy.impl.DefaultHttpProxyServerBootstrap) MicroProxy.bootstrapFromFile(file)).destinationPolicy()
                .connectPorts());
        Files.writeString(file, "connect_port=70000\n");
        assertThrows(IllegalArgumentException.class, () -> MicroProxy.bootstrapFromFile(file));
        Files.writeString(file, "deny_destination=a b\n");
        assertThrows(IllegalArgumentException.class, () -> MicroProxy.bootstrapFromFile(file));
    }

    @Test
    void badDenyAndConnectFlagsFailAtStartup() {
        PrintStream out = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
        for (String[] bad : new String[][] {{"--deny-destination", "10.0.0.0/33"}, {"--deny-destination", "a b"}, {"--deny-destination", "127.1"},
                {"--deny-destination"}, {"--connect-port", "0"}, {"--connect-port", "http"}, {"--connect-port", "90-80"}, {"--connect-port"},
                {"--connect-udp-port", "70000"}}) {
            assertThrows(IllegalArgumentException.class, () -> Launcher.parse(bad, out), String.join(" ", bad));
        }
    }

    @Test
    void badAllowancesFailAtStartup() {
        for (String bad : List.of("10.0.0.0/33", "127.1", "0x7f.1", "a b", "[::1]")) {
            assertThrows(IllegalArgumentException.class, () -> Launcher.parse(new String[] {"--allow-internal", bad},
                    new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8)), bad);
        }
        assertThrows(IllegalArgumentException.class, () -> Launcher.parse(new String[] {"--allow-internal"},
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8)));
    }

    @Test
    void thePropertiesFileHasTheSameSettings(@TempDir Path dir) throws Exception {
        HttpServer origin = origin();
        Path file = dir.resolve("proxy.properties");
        Files.writeString(file, "allow_internal=127.0.0.0/8, api.internal\n");
        HttpProxyServer proxy = MicroProxy.bootstrapFromFile(file).withPort(0).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        closeables.add(proxy::abort);
        assertTrue(get(proxy, origin, "127.0.0.1").contains("internal service"));
        assertTrue(configDump(proxy).contains("api.internal"));
        proxy.abort();

        Files.writeString(file, "allow_all_destinations=true\n");
        proxy = MicroProxy.bootstrapFromFile(file).withPort(0).start();
        closeables.add(proxy::abort);
        assertTrue(get(proxy, origin, "localhost").contains("internal service"));
        proxy.abort();

        Files.writeString(file, "port=0\n");
        proxy = MicroProxy.bootstrapFromFile(file).start();
        closeables.add(proxy::abort);
        assertTrue(get(proxy, origin, "127.0.0.1").startsWith("HTTP/1.1 403"));

        Files.writeString(file, "allow_internal=10.0.0.0/40\n");
        assertThrows(IllegalArgumentException.class, () -> MicroProxy.bootstrapFromFile(file));
    }

    @Test
    void aWebSocketUpgradeToAnInternalAddressIsForbidden() throws Exception {
        HttpServer origin = origin();
        HttpProxyServer proxy = MicroProxy.bootstrap().withPort(0).start();
        closeables.add(proxy::abort);
        for (String host : List.of("127.0.0.1", "localhost", "169.254.169.254", "[::1]")) {
            String authority = host + ":" + origin.getAddress().getPort();
            try (java.net.Socket s = new java.net.Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
                s.setSoTimeout(10_000);
                TestSupport.write(s.getOutputStream(), "GET ws://" + authority + "/socket HTTP/1.1\r\nHost: "
                        + authority + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                        + "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
                String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                assertTrue(head.startsWith("HTTP/1.1 403"), host + ": " + head);
            }
        }
    }
}
