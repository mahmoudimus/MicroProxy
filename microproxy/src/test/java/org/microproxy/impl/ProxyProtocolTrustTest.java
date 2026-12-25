package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.ProxyProtocolMode;
import org.microproxy.TestBootstrap;

/** A PROXY header says who the client is: a proxy that accepts one must know from whom, or it does not start. */
class ProxyProtocolTrustTest {

    @TempDir
    Path dir;

    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
    }

    private static HttpProxyServerBootstrap on(String address, ProxyProtocolMode mode) {
        return TestBootstrap.bootstrap().withAddress(new InetSocketAddress(address, 0)).withAcceptProxyProtocol(mode);
    }

    private static void refused(HttpProxyServerBootstrap b) {
        String message = assertThrows(IllegalStateException.class, b::start).getMessage();
        for (String how : List.of("--proxy-protocol-trusted-sources", "proxy_protocol_trusted_sources",
                "withProxyProtocolTrustedSources", "any")) {
            assertTrue(message.contains(how), how + " in " + message);
        }
    }

    @ParameterizedTest
    @CsvSource({"0.0.0.0,REQUIRED", "0.0.0.0,OPTIONAL", "127.0.0.1,REQUIRED", "127.0.0.1,OPTIONAL"})
    void withoutTrustedSourcesItDoesNotStart(String address, ProxyProtocolMode mode) {
        refused(on(address, mode));
        refused(on(address, mode).withProxyProtocolTrustedSources(" ", ""));
        refused(on(address, mode).withLittleProxyCompatibility(true));
    }

    @Test
    void neitherDoesOneFromAPropertiesFile() throws IOException {
        refused(MicroProxy.bootstrapFromFile(Files.writeString(dir.resolve("p"), "port=0\nallow_proxy_protocol=true\n")));
    }

    @ParameterizedTest
    @EnumSource(value = ProxyProtocolMode.class, names = "OFF", mode = EnumSource.Mode.EXCLUDE)
    void anyIsEveryPeerAndWarnedOf(ProxyProtocolMode mode) {
        proxy = on("127.0.0.1", mode).withProxyProtocolTrustedSources(" Any ").start();
        assertEquals(List.of("proxy_protocol_trusted_sources"), warned());
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.0.0.0/0", "::/0", "0.0.0.0/1,128.0.0.0/1", "2000::/3"})
    void soAreBlocksOfAboutEveryAddress(String all) {
        proxy = on("127.0.0.1", ProxyProtocolMode.REQUIRED).withProxyProtocolTrustedSources(all.split(",")).start();
        assertEquals(List.of("proxy_protocol_trusted_sources"), warned());
    }

    @Test
    void anyStandsAloneAndIsNoTrustedProxy() {
        assertThrows(IllegalArgumentException.class,
                () -> TestBootstrap.bootstrap().withProxyProtocolTrustedSources("any", "10.0.0.0/8"));
        assertThrows(IllegalArgumentException.class, () -> TestBootstrap.bootstrap().withTrustedProxies("any"));
    }

    @Test
    void namedSourcesOrNoProxyProtocolStartWithoutAWarning() {
        proxy = on("0.0.0.0", ProxyProtocolMode.OPTIONAL).withProxyProtocolTrustedSources("10.0.0.0/8").start();
        assertEquals(List.of(), warned());
        proxy.abort();
        proxy = on("0.0.0.0", ProxyProtocolMode.OFF).start();
        assertEquals(List.of(), warned());
    }

    /** The settings warned of, but for those of {@link TestBootstrap}. */
    private List<String> warned() {
        return SecurityWarnings.of((DefaultHttpProxyServer) proxy).stream().map(SecurityWarnings.Warning::setting)
                .filter(s -> s.startsWith("proxy_protocol")).toList();
    }
}
