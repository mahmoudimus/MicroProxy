package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.ProxyProtocolMode;
import org.microproxy.TestBootstrap;

/** A listener off loopback whose PROXY protocol headers count from every peer warns as it starts. */
class ProxyProtocolTrustWarningTest {

    private static final Logger SERVER_LOG = Logger.getLogger(DefaultHttpProxyServer.class.getName());

    private final List<String> warnings = new CopyOnWriteArrayList<>();
    private final Handler capture = new Handler() {
        @Override
        public void publish(LogRecord record) {
            String message = new SimpleFormatter().formatMessage(record);
            if (record.getLevel().intValue() >= Level.WARNING.intValue() && message.contains("PROXY protocol")) {
                warnings.add(message);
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

    private static HttpProxyServerBootstrap on(String address, ProxyProtocolMode mode) {
        return TestBootstrap.bootstrap().withAddress(new InetSocketAddress(address, 0)).withAcceptProxyProtocol(mode);
    }

    @ParameterizedTest
    @EnumSource(value = ProxyProtocolMode.class, names = "OFF", mode = EnumSource.Mode.EXCLUDE)
    void everyPeerTrustedOffLoopbackWarnsOnce(ProxyProtocolMode mode) {
        proxy = on("0.0.0.0", mode).start();
        assertEquals(1, warnings.size(), warnings.toString());
        String warning = warnings.getFirst();
        assertTrue(warning.contains(":" + proxy.getListenAddress().getPort() + " "), warning);
        for (String how : List.of("--proxy-protocol-trusted-sources", "proxy_protocol_trusted_sources",
                "withProxyProtocolTrustedSources")) {
            assertTrue(warning.contains(how), how + " in " + warning);
        }
    }

    @Test
    void noSourceNamedIsEveryPeerTrusted() {
        proxy = on("0.0.0.0", ProxyProtocolMode.REQUIRED).withProxyProtocolTrustedSources(" ").start();
        assertEquals(1, warnings.size(), warnings.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "::1"})
    void onLoopbackItDoesNotWarn(String loopback) throws IOException {
        try (ServerSocket probe = new ServerSocket()) {
            probe.bind(new InetSocketAddress(loopback, 0));
        } catch (BindException e) {
            assumeTrue(false, "no " + loopback + ": " + e);
        }
        proxy = on(loopback, ProxyProtocolMode.REQUIRED).start();
        assertEquals(List.of(), warnings);
    }

    @Test
    void withTrustedSourcesOrWithoutProxyProtocolItDoesNotWarn() {
        proxy = on("0.0.0.0", ProxyProtocolMode.OPTIONAL).withProxyProtocolTrustedSources("10.0.0.0/8").start();
        proxy.abort();
        proxy = on("0.0.0.0", ProxyProtocolMode.OFF).start();
        assertEquals(List.of(), warnings);
    }
}
