package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.impl.BootstrapView;

/** {@code --trusted-proxies} and {@code --proxy-auth-file}: the command line, a properties file and the admin's config dump. */
class ObservabilityConfigTest {

    private static final PrintStream QUIET = new PrintStream(OutputStream.nullOutputStream());

    @TempDir
    Path dir;

    private Path write(String name, String... lines) throws Exception {
        return Files.write(dir.resolve(name), List.of(lines));
    }

    @Test
    void theCommandLineSetsTheTrustedHopsAndTheCredentialsFile() throws Exception {
        Path file = write("credentials.txt", "# team", "alice:s3cret source=10.0.0.0/8 upstream=api.example.com ports=443", "bob:pw");
        HttpProxyServerBootstrap b = Launcher.parse(new String[] {"--port", "0", "--trusted-proxies", "10.0.0.0/8,192.0.2.1",
            "--proxy-auth-file", file.toString()}, QUIET).bootstrap();
        assertEquals(List.of("10.0.0.0/8", "192.0.2.1"), BootstrapView.trustedProxies(b));
        BasicCredentials credentials = assertInstanceOf(BasicCredentials.class, BootstrapView.proxyAuthenticator(b));
        assertEquals(List.of("alice", "bob"), List.copyOf(credentials.credentials().keySet()));
        assertEquals(List.of("10.0.0.0/8"), credentials.credentials().get("alice").sources());
        assertTrue(credentials.authenticate("alice", "s3cret"));
        assertEquals("x-forwarded-for", BootstrapView.trustedProxyHeader(b));
        b = Launcher.parse(new String[] {"--port", "0", "--trusted-proxies", "10.0.0.0/8", "--trusted-proxy-header", "Forwarded"}, QUIET).bootstrap();
        assertEquals("forwarded", BootstrapView.trustedProxyHeader(b));
        assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--port", "0", "--trusted-proxy-header", "x-real-ip"}, QUIET));
        b = Launcher.parse(new String[] {"--port", "0"}, QUIET).bootstrap();
        assertEquals(List.of(), BootstrapView.trustedProxies(b));
        assertEquals(null, BootstrapView.proxyAuthenticator(b));
    }

    @Test
    void aBadValueIsRefusedBeforeAnythingStarts() throws Exception {
        for (String bad : new String[] {"example.com", "10.0.0.0/33", "300.1.1.1"}) {
            assertThrows(IllegalArgumentException.class,
                    () -> Launcher.parse(new String[] {"--port", "0", "--trusted-proxies", bad}, QUIET), bad);
        }
        Path file = write("bad.txt", "alice:pw", "bob:pw upstream=not a host!", "carol");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--port", "0", "--proxy-auth-file", file.toString()}, QUIET));
        assertTrue(e.getMessage().contains("line 3") && e.getMessage().contains("bad.txt"), e.getMessage());
        assertThrows(IllegalArgumentException.class,
                () -> Launcher.parse(new String[] {"--port", "0", "--proxy-auth-file", dir.resolve("missing").toString()}, QUIET));
    }

    @Test
    void aPropertiesFileSetsThemToo() throws Exception {
        Path credentials = write("credentials.txt", "alice:pw source=10.0.0.0/8");
        Path properties = write("proxy.properties", "port=0", "trusted_proxies=10.0.0.0/8, 192.0.2.1", "trusted_proxy_header=forwarded",
                "proxy_auth_file=" + credentials);
        HttpProxyServerBootstrap b = MicroProxy.bootstrapFromFile(properties);
        assertEquals(List.of("10.0.0.0/8", "192.0.2.1"), BootstrapView.trustedProxies(b));
        assertEquals(List.of("alice"), List.copyOf(BootstrapView.proxyAuthenticator(b).credentials().keySet()));
        assertEquals("forwarded", BootstrapView.trustedProxyHeader(b));
    }

    @Test
    void theAdminShowsWhoIsTrustedAndWhatEachCredentialIsBoundToButNoPassword() throws Exception {
        BasicCredentials credentials = BasicCredentials.parse("t", List.of("alice:hunter2 source=10.0.0.0/8 upstream=api.example.com ports=443", "bob:pw"));
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withTrustedProxies("10.0.0.0/8")
                .withProxyAuthenticator(credentials).withAdmin(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        try {
            String dump = HttpClient.newHttpClient().send(HttpRequest.newBuilder(
                    java.net.URI.create("http://127.0.0.1:" + proxy.getAdminAddress().getPort() + "/config_dump")).build(),
                    HttpResponse.BodyHandlers.ofString()).body();
            assertFalse(dump.contains("hunter2"), "no password");
            Map<?, ?> bootstrap = (Map<?, ?>) ((Map<?, ?>) ((List<?>) ((Map<?, ?>) AdminTest.Json.parse(dump)).get("configs")).get(0))
                    .get("bootstrap");
            assertEquals(List.of("10.0.0.0/8"), bootstrap.get("trusted_proxies"));
            assertEquals("x-forwarded-for", bootstrap.get("trusted_proxy_header"));
            Map<?, ?> auth = (Map<?, ?>) bootstrap.get("proxy_authentication");
            Map<?, ?> bound = (Map<?, ?>) ((Map<?, ?>) auth.get("configured_credentials")).get("alice");
            assertEquals(List.of("10.0.0.0/8"), bound.get("source"));
            assertEquals(List.of("api.example.com"), bound.get("upstream"));
            assertEquals(List.of("443"), bound.get("ports"));
            assertEquals(List.of(), ((Map<?, ?>) ((Map<?, ?>) auth.get("configured_credentials")).get("bob")).get("source"));
        } finally {
            proxy.abort();
        }
    }
}
