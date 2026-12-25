package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.microproxy.cache.HttpCache;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.extras.StickyCookie;
import org.microproxy.impl.ReloadProbe;
import org.microproxy.tls.SelfSignedSslContextSource;

/** A reload that cannot be done whole is not done at all, and says why, without values. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadRefusedTest {

    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
    }

    private static BasicCredentials login(String user) {
        return BasicCredentials.builder().add(user, "s3cret").build();
    }

    private void start(Consumer<HttpProxyServerBootstrap> with) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withProxyAuthenticator(login("alice"));
        with.accept(b);
        proxy = b.start();
    }

    /** What changes with a restart only, and how the refusal calls it. */
    static Stream<Arguments> restarts() {
        return Stream.of(
                restart("port, requestedAddress", b -> b.withAddress(new InetSocketAddress("127.0.0.1", 9))),
                restart("sslContextSource", b -> b.withSslContextSource(new SelfSignedSslContextSource())),
                restart("http2Cleartext", b -> b.withHttp2Cleartext(true)),
                restart("maxConnections", b -> b.withMaxConnections(7)),
                restart("adminToken", b -> b.withAdminToken("t0ken-s3cret-0123456789")),
                restart("activityTrackers", b -> b.plusActivityTracker(new ActivityTracker() {})),
                restart("connectUdp", b -> b.withConnectUdp(true)),
                restart("relay", b -> b.withRelay(RelayOptions.builder().authenticator(hello -> null).defaultBackend("s3cret").build())),
                restart("http2Cleartext, maxConnections", b -> b.withMaxConnections(7).withHttp2Cleartext(true)));
    }

    private static Arguments restart(String named, Consumer<HttpProxyServerBootstrap> change) {
        return Arguments.of(named, change);
    }

    @ParameterizedTest
    @MethodSource("restarts")
    void aChangeThatNeedsARestartIsRefusedWithAllThatComesWithIt(String named, Consumer<HttpProxyServerBootstrap> change) {
        start(b -> { });
        long before = ReloadProbe.version(proxy);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> proxy.reload(b -> {
            b.withProxyAuthenticator(login("bob"));
            change.accept(b);
        }));
        for (String name : named.split(", ")) assertTrue(e.getMessage().contains(name), e.getMessage());
        assertFalse(e.getMessage().contains("s3cret"), e.getMessage());
        assertFalse(e.getMessage().contains("proxyAuthenticator"), "that alone would do: " + e.getMessage());
        assertEquals(before, ReloadProbe.version(proxy));
        assertEquals(login("alice"), ReloadProbe.authenticator(proxy));
    }

    @Test
    void aChangeThatThrowsChangesNothing() {
        start(b -> { });
        RuntimeException thrown = new IllegalStateException("not this");
        assertEquals(thrown, assertThrows(RuntimeException.class, () -> proxy.reload(b -> {
            b.withProxyAuthenticator(login("bob"));
            throw thrown;
        })));
        assertEquals(login("alice"), ReloadProbe.authenticator(proxy));
    }

    private static final InetSocketAddress ANYWHERE = new InetSocketAddress("0.0.0.0", 0);

    private static BasicCredentials two() {
        return BasicCredentials.builder().add("alice", "s3cret").add("bob", "s3cret").build();
    }

    /** What a start would refuse, a reload refuses: settings that give one user's pages or logins to others. */
    static Stream<Arguments> together() {
        Consumer<HttpProxyServerBootstrap> cache = b -> b.withHttpCache(HttpCache.builder().shared(false).build());
        Consumer<HttpProxyServerBootstrap> sticky = b -> b.withAddress(ANYWHERE).withFiltersSource(StickyCookie.of("~all"));
        return Stream.of(
                Arguments.of("a second user of a cache for one", cache, login("alice"), two(), "cache"),
                Arguments.of("another user of a cache for one", cache, login("alice"), login("bob"), "cache"),
                Arguments.of("no login for sticky cookies", sticky, login("alice"), null, "sticky"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("together")
    void theChecksOfAStartHoldForAReload(String what, Consumer<HttpProxyServerBootstrap> with, ProxyAuthenticator before,
            ProxyAuthenticator after, String says) {
        start(with.andThen(b -> b.withProxyAuthenticator(before)));
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> proxy.reload(b -> b.withProxyAuthenticator(after)));
        assertTrue(e.getMessage().contains(says), e.getMessage());
        assertEquals(before, ReloadProbe.authenticator(proxy));
    }

    /** A clone is one of the proxy as it is now: a user who was removed does not come back with it. */
    @Test
    void aCloneHasTheSettingsInUse() {
        start(b -> { });
        proxy.reload(b -> b.withProxyAuthenticator(login("bob")));
        HttpProxyServer clone = proxy.clone().start();
        try {
            assertEquals(login("bob"), ReloadProbe.authenticator(clone));
        } finally {
            clone.abort();
        }
    }

    /** A setting of the policies that decides what a request is: taken as the others are. */
    @Test
    void aRequestWithTwoLengthsIsJudgedByThePolicyInUse() throws Exception {
        start(b -> b.withProxyAuthenticator(null).withAllowChunkedLength(false));
        assertTrue(twoLengths().startsWith("HTTP/1.1 400"));
        proxy.reload(b -> b.onHttp1(p -> p.allowChunkedLength(true)));
        assertFalse(twoLengths().startsWith("HTTP/1.1 400"));
        proxy.reload(b -> b.onHttp1(p -> p.allowChunkedLength(false)));
        assertTrue(twoLengths().startsWith("HTTP/1.1 400"));
    }

    private String twoLengths() throws Exception {
        try (java.net.Socket s = new java.net.Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            TestSupport.write(s.getOutputStream(), "POST http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n"
                    + "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n");
            return TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
        }
    }

    /** Who made the change keeps the bootstrap, and changes it later: that is no reload. */
    @Test
    void theBootstrapIsNotTheProxysAfterwards() {
        start(b -> { });
        AtomicReference<HttpProxyServerBootstrap> kept = new AtomicReference<>();
        proxy.reload(b -> kept.set(b.withProxyAuthenticator(login("bob"))));
        kept.get().withProxyAuthenticator(null).withMaxConnections(3);
        proxy.reload(b -> b.withAllowTrace(true));
        assertEquals(login("bob"), ReloadProbe.authenticator(proxy));
    }

    @Test
    void aStoppedProxyIsNotReloaded() {
        start(b -> { });
        proxy.abort();
        long before = ReloadProbe.version(proxy);
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> proxy.reload(b -> b.withProxyAuthenticator(login("bob"))));
        assertTrue(e.getMessage().contains("stop"), e.getMessage());
        assertEquals(before, ReloadProbe.version(proxy));
    }

    /** Two at a time: the second begins with what the first made, so neither is lost. */
    @Test
    void ofTwoReloadsNoneIsLost() throws Exception {
        start(b -> { });
        CountDownLatch changing = new CountDownLatch(1);
        CountDownLatch goOn = new CountDownLatch(1);
        var first = CompletableFuture.supplyAsync(() -> proxy.reload(b -> {
            changing.countDown();
            try {
                assertTrue(goOn.await(20, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
            b.withProxyAuthenticator(login("bob"));
        }));
        assertTrue(changing.await(20, TimeUnit.SECONDS));
        var second = CompletableFuture.supplyAsync(() -> proxy.reload(b -> b.withAllowTrace(true)));
        goOn.countDown();
        assertEquals(List.of(2L, 3L), List.of(first.get(20, TimeUnit.SECONDS).version(), second.get(20, TimeUnit.SECONDS).version()));
        assertEquals(login("bob"), ReloadProbe.authenticator(proxy));
        assertTrue(ReloadProbe.allowsTrace(proxy));
    }
}
