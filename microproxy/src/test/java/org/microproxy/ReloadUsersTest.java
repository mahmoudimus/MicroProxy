package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.extras.BasicCredentials;
import org.microproxy.extras.ConcurrencyLimiter;
import org.microproxy.extras.ExternalAuthorization;
import org.microproxy.extras.StickyCookie;
import org.microproxy.http.HttpRequest;

/** What the proxy keeps for a user goes with the user's login: the next one of that name begins with nothing. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadUsersTest {

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final List<String> cookies = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;
    private HttpServer origin;

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private static BasicCredentials logins(String... users) {
        BasicCredentials.Builder b = BasicCredentials.builder();
        for (String u : users) b.add(u.split(":")[0], u.split(":")[1]);
        return b.build();
    }

    private void start(HttpFiltersSource filters, String... users) {
        origin = TestSupport.origin(exchange -> {
            String cookie = exchange.getRequestHeaders().getFirst("Cookie");
            cookies.add(exchange.getRequestURI().getPath() + " " + cookie);
            if (exchange.getRequestURI().getPath().equals("/login")) exchange.getResponseHeaders().add("Set-Cookie", "session=of-the-first; Path=/");
            TestSupport.fixed(200, "ok").handle(exchange);
        });
        closing.add(() -> origin.stop(0));
        proxy = TestBootstrap.bootstrap().withPort(0).withProxyAuthenticator(logins(users)).withFiltersSource(filters).start();
        closing.add(proxy::abort);
    }

    private static String authorization(String login) {
        return "Proxy-Authorization: Basic " + Base64.getEncoder().encodeToString(login.getBytes(StandardCharsets.UTF_8)) + "\r\n";
    }

    private int get(String login, String path) throws IOException {
        String at = "127.0.0.1:" + origin.getAddress().getPort();
        return Integer.parseInt(TestSupport.rawExchange(proxy.getListenAddress(), "GET http://" + at + path + " HTTP/1.1\r\nHost: " + at
                + "\r\n" + authorization(login) + "Connection: close\r\n\r\n").substring(9, 12));
    }

    private void reload(String... users) {
        proxy.reload(b -> b.withProxyAuthenticator(logins(users)));
    }

    /** The jar of remembered cookies, which are logins at servers: removed and made anew, or given another password. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void theNextUserOfTheNameHasNoCookiesOfTheFirst(boolean removed) throws Exception {
        start(StickyCookie.of("~all"), "alice:one", "bob:pw");
        assertEquals(200, get("alice:one", "/login"));
        assertEquals(200, get("bob:pw", "/login"));
        assertEquals(200, get("alice:one", "/a"));
        assertEquals("/a session=of-the-first", cookies.getLast());
        if (removed) reload("bob:pw");
        reload("alice:two", "bob:pw");
        assertEquals(200, get("alice:two", "/b"));
        assertEquals("/b null", cookies.getLast());
        // Who logs in as before keeps what was remembered.
        assertEquals(200, get("bob:pw", "/c"));
        assertEquals("/c session=of-the-first", cookies.getLast());
    }

    /** A user whom a filter names, and no list of logins: the login that the request came with is what the reload may change. */
    @Test
    void aUserWhomAFilterNamesKeepsTheCookies() throws Exception {
        start(HttpFiltersChain.of((request, flow) -> HttpFilters.builder().onRequest(r -> {
            flow.getClientDetails().setUserName("carol");
            return null;
        }).build(), StickyCookie.of("~all")), "gate:pw", "bob:pw");
        assertEquals(200, get("gate:pw", "/login"));
        reload("gate:pw");
        assertEquals(200, get("gate:pw", "/a"));
        assertEquals("/a session=of-the-first", cookies.getLast());
        // One of that name that logs in is somebody, as one who does not any more was.
        for (String[] users : new String[][] {{"gate:pw", "carol:pw"}, {"gate:pw"}}) {
            assertEquals(200, get("gate:pw", "/login"));
            reload(users);
            assertEquals(200, get("gate:pw", "/b"));
            assertEquals("/b null", cookies.getLast());
        }
    }

    /** The places a user takes in a limit are given back with what is ended: the next one is not kept out by them. */
    @Test
    void thePlacesOfARemovedUserAreGivenBack() throws Exception {
        start(ConcurrencyLimiter.builder().permits(1).key(ConcurrencyLimiter.byUser()).build(), "alice:one");
        String at = "127.0.0.1:" + origin.getAddress().getPort();
        try (Socket tunnel = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort())) {
            tunnel.setSoTimeout(20_000);
            TestSupport.write(tunnel.getOutputStream(), "CONNECT " + at + " HTTP/1.1\r\nHost: " + at + "\r\n" + authorization("alice:one") + "\r\n");
            assertTrue(TestSupport.readUntil(tunnel.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
            assertEquals(429, get("alice:one", "/"));
            reload("alice:two");
            assertEquals(-1, tunnel.getInputStream().read());
            TestSupport.eventually("the place is free", () -> {
                try {
                    return get("alice:two", "/") == 200;
                } catch (IOException e) {
                    return false;
                }
            });
        }
    }

    /**
     * What an authorization service answered under other logins or destinations is asked again, an answer included that
     * was on its way; not for a change of something else.
     */
    @Test
    void cachedAuthorizationsEndWithTheSettingsTheyWereGivenUnder() throws Exception {
        AtomicInteger asked = new AtomicInteger();
        AtomicReference<CountDownLatch> hold = new AtomicReference<>();
        CountDownLatch holding = new CountDownLatch(1);
        HttpServer service = TestSupport.origin(exchange -> {
            asked.incrementAndGet();
            CountDownLatch until = hold.getAndSet(null);
            if (until != null) {
                holding.countDown();
                try {
                    TestSupport.await(until, 20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            TestSupport.fixed(200, "").handle(exchange);
        });
        closing.add(() -> service.stop(0));
        start(ExternalAuthorization.builder().service(URI.create("http://127.0.0.1:" + service.getAddress().getPort() + "/check"))
                .cacheKeyHeaders("x-key").cacheTtl(Duration.ofMinutes(10)).timeout(Duration.ofSeconds(20)).build(), "alice:one");
        for (int i = 0; i < 2; i++) assertEquals(200, get("alice:one", "/"));
        assertEquals(1, asked.get());
        proxy.reload(b -> b.withAllowTrace(true));
        assertEquals(200, get("alice:one", "/"));
        assertEquals(1, asked.get());
        reload("alice:one", "bob:pw");
        for (int i = 0; i < 2; i++) assertEquals(200, get("alice:one", "/"));
        assertEquals(2, asked.get());
        proxy.reload(b -> b.withDestinationPolicy(DestinationPolicy.builder().permitAll(true).deny("10.0.0.0/8").build()));
        CountDownLatch until = new CountDownLatch(1);
        hold.set(until);
        CompletableFuture<Integer> waiting = TestSupport.supplyAsync(() -> {
            try {
                return get("alice:one", "/");
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        assertTrue(holding.await(20, TimeUnit.SECONDS));
        proxy.reload(b -> b.withDestinationPolicy(DestinationPolicy.builder().permitAll(true).deny("10.1.0.0/16").build()));
        until.countDown();
        assertEquals(200, waiting.get(20, TimeUnit.SECONDS));
        assertEquals(3, asked.get());
        assertEquals(200, get("alice:one", "/"));
        assertEquals(4, asked.get());
    }

    /** Every filter is told, who still logs in as before; one that fails keeps none of the others from it, and is named. */
    @Test
    void everyFilterIsTold() throws Exception {
        List<String> told = new CopyOnWriteArrayList<>();
        class Told implements HttpFiltersSource {
            @Override
            public HttpFilters filterRequest(HttpRequest request, FlowContext flow) {
                return null;
            }

            @Override
            public void reloaded(Predicate<String> sameLogin) {
                told.add(sameLogin.test("alice") + " " + sameLogin.test("bob") + " " + sameLogin.test("nobody"));
            }
        }
        class Failing extends Told {
            @Override
            public void reloaded(Predicate<String> sameLogin) {
                throw new IllegalStateException("s3cret");
            }
        }
        start(HttpFiltersChain.of(new Failing(), new Told()), "alice:one", "bob:pw");
        HttpProxyServer.Reloaded reloaded = proxy.reload(b -> b.withProxyAuthenticator(logins("alice:two", "bob:pw")));
        assertEquals(List.of("false true true"), told);
        assertEquals(1, reloaded.notEnded().size(), reloaded.toString());
        assertTrue(reloaded.notEnded().getFirst().contains(Failing.class.getName()) && !reloaded.toString().contains("s3cret"),
                reloaded.toString());
        proxy.reload(b -> b.withAllowTrace(true));
        assertEquals(1, told.size());
        // Another authenticator than a list of logins says of nobody that the login is the same.
        proxy.reload(b -> b.withProxyAuthenticator((user, password) -> true));
        assertEquals("false false false", told.getLast());
    }
}
