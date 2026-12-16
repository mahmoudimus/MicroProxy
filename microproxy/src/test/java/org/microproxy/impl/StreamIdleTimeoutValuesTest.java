package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MicroProxy;
import org.microproxy.TestBootstrap;

/**
 * The read timeouts that client streams start with: an HTTP/2 stream's and an HTTP/3 request
 * stream's come from {@code stream_idle_timeout}, which unset leaves at the idle connection
 * timeout, as before; an HTTP/3 stream to a server keeps the connection's idle timeout whatever
 * the policy says. Values, not waits.
 */
class StreamIdleTimeoutValuesTest {

    private DefaultHttpProxyServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.abort();
    }

    private DefaultHttpProxyServer start(HttpProxyServerBootstrap bootstrap) {
        server = (DefaultHttpProxyServer) bootstrap.withPort(0).withIdleConnectionTimeout(Duration.ofSeconds(42)).start();
        return server;
    }

    private static int http2(DefaultHttpProxyServer server) {
        return Http2StreamChannel.readTimeoutMillis(server.policy(2).streamIdleTimeout(), server.idleTimeoutMillis());
    }

    private static int http3Client(DefaultHttpProxyServer server) {
        return Http3StreamReader.initialReadTimeout(false, server.policy(3).streamIdleTimeout());
    }

    @Test
    void unsetLeavesAnHttp2StreamAtTheIdleConnectionTimeout() {
        DefaultHttpProxyServer s = start(TestBootstrap.bootstrap());
        assertEquals(42_000, http2(s));
        // -1: the HTTP/3 endpoint's own idle timeout, as before.
        assertEquals(-1, http3Client(s));
    }

    @Test
    void theStreamIdleTimeoutSetsTheStreamsReadTimeout() {
        DefaultHttpProxyServer s = start(TestBootstrap.bootstrap().withStreamIdleTimeout(Duration.ofMillis(1500)));
        assertEquals(1500, http2(s));
        assertEquals(1500, http3Client(s));
    }

    @Test
    void aProtocolPolicyChoosesForItsProtocolOnly() {
        DefaultHttpProxyServer s = start(TestBootstrap.bootstrap()
                .onHttp2(p -> p.streamIdleTimeout(Duration.ofMillis(700))));
        assertEquals(700, http2(s));
        assertEquals(-1, http3Client(s));
    }

    @Test
    void anUpstreamHttp3ReaderKeepsTheIdleConnectionTimeout() {
        assertEquals(-1, Http3StreamReader.initialReadTimeout(true, Duration.ofMillis(1500)));
        assertEquals(-1, Http3StreamReader.initialReadTimeout(true, Duration.ZERO));
    }

    @Test
    void zeroMeansForEverAndValuesAreRoundedUpAndCapped() {
        assertEquals(0, Http2StreamChannel.readTimeoutMillis(Duration.ZERO, 42_000));
        assertEquals(1, Http2StreamChannel.readTimeoutMillis(Duration.ofNanos(1), 42_000));
        assertEquals(2, Http2StreamChannel.readTimeoutMillis(Duration.ofNanos(1_000_001), 42_000));
        assertEquals(Integer.MAX_VALUE, Http2StreamChannel.readTimeoutMillis(Duration.ofDays(365), 42_000));
        assertEquals(0, Http2StreamChannel.readTimeoutMillis(null, 0), "no idle timeout either");
        assertEquals(0, Http3StreamReader.initialReadTimeout(false, Duration.ZERO));
    }

    @Test
    void anHttp1OnlyPolicyDoesNotReachStreams() {
        DefaultHttpProxyServer s = start(TestBootstrap.bootstrap()
                .onHttp1(p -> p.streamIdleTimeout(Duration.ofMillis(700))));
        assertEquals(42_000, http2(s));
        assertEquals(-1, http3Client(s));
    }
}
