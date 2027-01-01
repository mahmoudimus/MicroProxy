package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The settings of the attempts at a name's addresses, in Java, as flags and as properties. */
class HappyEyeballsSettingsTest {

    /** What {@code /config_dump} says of them. */
    private static void assertInEffect(HttpProxyServerBootstrap bootstrap, boolean enabled, String delay) throws IOException {
        HttpProxyServer proxy = bootstrap.withPort(0).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        try {
            String dump = TestSupport.rawExchange(proxy.getAdminAddress(),
                    "GET /config_dump HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").replaceAll("\\s", "");
            int at = dump.indexOf("\"happy_eyeballs\":{");
            assertTrue(at >= 0, dump);
            String shown = dump.substring(at, dump.indexOf('}', at));
            assertTrue(shown.contains("\"enabled\":" + enabled), shown);
            assertTrue(shown.contains("\"delay\":\"" + delay + "\""), shown);
        } finally {
            proxy.abort();
        }
    }

    private static HttpProxyServerBootstrap flags(String... args) throws IOException {
        return Launcher.parse(args, new PrintStream(new ByteArrayOutputStream())).bootstrap();
    }

    @Test
    void onByDefaultAndSetEachWay(@TempDir Path dir) throws Exception {
        assertInEffect(MicroProxy.bootstrap(), true, "PT0.25S");
        assertInEffect(MicroProxy.bootstrap().withHappyEyeballs(false), false, "PT0.25S");
        assertInEffect(flags("--no-happy-eyeballs"), false, "PT0.25S");
        assertInEffect(flags("--happy-eyeballs-delay", "100"), true, "PT0.1S");
        Path file = Files.writeString(dir.resolve("a.properties"), "happy_eyeballs=false\nhappy_eyeballs_delay=10\n");
        assertInEffect(MicroProxy.bootstrapFromFile(file), false, "PT0.01S");
    }

    @Test
    void aDelayUnderTenMillisecondsIsRefused() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> MicroProxy.bootstrap().withHappyEyeballsDelay(Duration.ofMillis(9)));
        assertEquals("the Happy Eyeballs delay is 10 ms to an hour, got: 9 ms", e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> MicroProxy.bootstrap().withHappyEyeballsDelay(Duration.ofHours(2)));
    }

    /** Off, a resolver is asked for one address, and only that one is tried. */
    @Test
    void offOnlyTheFirstAddressIsTried() throws Exception {
        List<AutoCloseable> closing = new java.util.ArrayList<>();
        try {
            TestSupport.RawServer server = TestSupport.onFreePorts(() -> {
                TestSupport.RawServer started = TestSupport.rawServer(s ->
                        TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
                closing.add(started);
                TestSupport.hold(java.net.InetAddress.getByName("::1"), started.port(), closing);
                return started;
            });
            HostResolver resolver = new HostResolver() {
                @Override
                public InetSocketAddress resolve(String host, int port) {
                    return new InetSocketAddress("::1", port);
                }

                @Override
                public List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
                    return List.of(resolve(host, port), new InetSocketAddress(TestSupport.LOOPBACK, port));
                }
            };
            for (boolean on : new boolean[] {true, false}) {
                HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withServerResolver(resolver).withHappyEyeballs(on).start();
                try {
                    String response = TestSupport.rawExchange(proxy.getListenAddress(), "GET http://two.test:" + server.port()
                            + "/ HTTP/1.1\r\nHost: two.test\r\nConnection: close\r\n\r\n");
                    assertTrue(response.startsWith(on ? "HTTP/1.1 200" : "HTTP/1.1 502"), response);
                } finally {
                    proxy.abort();
                }
            }
        } finally {
            for (AutoCloseable c : closing) c.close();
        }
    }
}
