package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.JwtTestSupport.claims;
import static org.microproxy.TestSupport.readUntil;
import static org.microproxy.TestSupport.write;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.JwtTestSupport.Signer;
import org.microproxy.impl.ConfigReloadProbe;
import org.microproxy.impl.ReloadProbe;

/**
 * JSON Web Tokens and a reload: what is open by a token is asked about again when its route's rule is another, or the
 * rule's provider is, whatever its name; and a provider that did not change goes on with its keys.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReloadTokensTest {

    private static final Signer OLD = new Signer("old", "ES256");
    private static final Signer NEW = new Signer("new", "ES256");
    private static final String ROUTE = "prefix:/open -> api jwt:none";

    @TempDir
    Path dir;

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private HttpProxyServer proxy;
    private TestSupport.RawServer server;
    private Path keys;

    @BeforeEach
    void server() throws Exception {
        keys = Files.writeString(dir.resolve("keys.json"), OLD.jwks());
        // (Answers /now, and has any other response last.)
        server = TestSupport.rawServer(s -> {
            String head = readUntil(s.getInputStream(), "\r\n\r\n");
            if (head.contains("/now ")) {
                write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                return;
            }
            write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nbegun");
            s.getInputStream().read();
        });
        closing.add(server);
    }

    @AfterEach
    void tearDown() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private JwtProvider provider(String audience, Path file) {
        return JwtProvider.parse("id=issuer:https://id.test audiences:" + audience + " local_jwks:\"" + file + "\"");
    }

    private ReverseRoutes routes(String... routes) {
        List<UpstreamCluster> clusters = List.of(UpstreamCluster.parse("api=http://127.0.0.1:" + server.port()));
        return ReverseRoutes.of(Stream.of(routes).map(r -> ReverseRoutes.Route.parse(r, clusters)).toList());
    }

    private void start(Consumer<HttpProxyServerBootstrap> settings) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0);
        settings.accept(b);
        proxy = b.start();
        closing.add(proxy::abort);
    }

    private static String token(Signer by, String audience) {
        return "Authorization: Bearer " + by.token(claims("https://id.test", "ann", audience, "")) + "\r\n";
    }

    private Socket open(String path, String header) throws IOException {
        Socket s = new Socket(proxy.getListenAddress().getAddress(), proxy.getListenAddress().getPort());
        closing.add(s);
        s.setSoTimeout(20_000);
        write(s.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: h.test\r\n" + header + "\r\n");
        String begun = readUntil(s.getInputStream(), "begun");
        assertTrue(begun.endsWith("begun"), begun);
        return s;
    }

    private int now(String header) throws Exception {
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET /now HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n" + header + "\r\n");
        return Integer.parseInt(answer.substring(9, 12));
    }

    private static boolean ended(Socket s) throws Exception {
        return CompletableFuture.supplyAsync(() -> {
            try {
                s.setSoTimeout(1500);
                return s.getInputStream().read() < 0;
            } catch (java.net.SocketTimeoutException e) {
                return false;
            } catch (IOException e) {
                return true;
            }
        }, r -> Thread.ofVirtual().start(r)).get(20, TimeUnit.SECONDS);
    }

    /** What a reload changes about tokens, and whether ann's token for the audience "a" is still good for her download. */
    enum Change {
        ANOTHER_AUDIENCE(false), OTHER_KEYS(false), ONE_MORE_AUDIENCE(true), THE_ROUTE_ASKS_FOR_ANOTHER(false), THE_ROUTE_IS_OPEN(true),
        THE_SAME_AGAIN(true), SOMETHING_ELSE(true), NO_TOKENS(true);

        final boolean stays;

        Change(boolean stays) {
            this.stays = stays;
        }
    }

    @ParameterizedTest
    @EnumSource(Change.class)
    void whatIsOpenByATokenIsAskedAboutAgain(Change change) throws Exception {
        start(b -> b.withJwtProviders(provider("a", keys)).withReverseRoutes(routes(ROUTE, "any -> api jwt:id")));
        Socket anns = open("/slow", token(OLD, "a"));
        Socket nobodys = open("/open/slow", "");
        Path other = Files.writeString(dir.resolve("other.json"), NEW.jwks());
        JwtProvider second = JwtProvider.parse("two=issuer:https://two.test audiences:a local_jwks:\"" + other + "\"");
        proxy.reload(b -> {
            switch (change) {
                case ANOTHER_AUDIENCE -> b.withJwtProviders(provider("b", keys));
                case OTHER_KEYS -> {
                    try {
                        Files.writeString(keys, NEW.jwks());
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                    b.withAllowTrace(true);
                }
                case ONE_MORE_AUDIENCE -> b.withJwtProviders(provider("a,b", keys));
                case THE_ROUTE_ASKS_FOR_ANOTHER -> b.withJwtProviders(provider("a", keys), second)
                        .withReverseRoutes(routes(ROUTE, "any -> api jwt:two"));
                case THE_ROUTE_IS_OPEN -> b.withReverseRoutes(routes(ROUTE, "any -> api jwt:none"));
                case THE_SAME_AGAIN -> b.withJwtProviders(provider("a", keys)).withReverseRoutes(routes(ROUTE, "any -> api jwt:id"));
                case SOMETHING_ELSE -> b.withConnectTimeout(777);
                case NO_TOKENS -> b.withJwtProviders().withReverseRoutes(routes("any -> api"));
            }
        });
        assertEquals(!change.stays, ended(anns));
        assertEquals(false, ended(nobodys), "nobody was asked for a token here");
        assertEquals(change.stays, now(token(OLD, "a")) == 200, "the next request goes by the same rule");
    }

    /** A request that waits for its retry as its server leaves goes to the next with what its token was checked for: by the same rule. */
    @ParameterizedTest
    @EnumSource(value = Change.class, names = {"THE_SAME_AGAIN", "ONE_MORE_AUDIENCE", "THE_ROUTE_IS_OPEN"})
    void aRequestGoesToAnotherServerByTheRuleThatLetItIn(Change change) throws Exception {
        java.util.concurrent.atomic.AtomicInteger busy = new java.util.concurrent.atomic.AtomicInteger();
        java.util.function.BiFunction<Integer, String, ReverseRoutes> routes = (port, rule) -> ReverseRoutes.of(List.of(
                ReverseRoutes.Route.parse("any -> web jwt:" + rule, List.of(UpstreamCluster.parse("web=http://127.0.0.1:" + port)))));
        TestSupport.RawServer leaves = TestSupport.rawServer(s -> {
            while (readUntil(s.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) {
                busy.incrementAndGet();
                proxy.reload(b -> b.withJwtProviders(provider(change == Change.ONE_MORE_AUDIENCE ? "a,b" : "a", keys))
                        .withReverseRoutes(routes.apply(server.port(), change == Change.THE_ROUTE_IS_OPEN ? "none" : "id")));
                write(s.getOutputStream(), "HTTP/1.1 503 x\r\nContent-Length: 0\r\n\r\n");
            }
        });
        closing.add(leaves);
        start(b -> b.withJwtProviders(provider("a", keys)).withReverseRoutes(routes.apply(leaves.port(), "id"))
                .withRetryPolicy(RetryPolicy.builder().retryOn(RetryPolicy.RetryOn.FIVE_XX).numRetries(1).build()));
        String answer = TestSupport.rawExchange(proxy.getListenAddress(), "GET /now HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n"
                + token(OLD, "a") + "\r\n");
        assertEquals(1, busy.get());
        assertEquals(change == Change.THE_SAME_AGAIN ? "HTTP/1.1 200" : "HTTP/1.1 503", answer.substring(0, Math.min(12, answer.length())));
    }

    /** The first provider of a proxy that asked nobody: who is there has shown no token. */
    @Test
    void whatWasOpenBeforeThereWereTokensEnds() throws Exception {
        start(b -> b.withReverseRoutes(routes("any -> api")));
        Socket s = open("/slow", token(OLD, "a"));
        proxy.reload(b -> b.withJwtProviders(provider("a", keys)).withReverseRoutes(routes("any -> api jwt:id")));
        assertTrue(ended(s));
        assertEquals(List.of(401, 200), List.of(now(""), now(token(OLD, "a"))));
    }

    /** A provider whose keys do not come would refuse everybody: the reload is refused, and the one in use goes on. */
    @Test
    void aProviderWithoutKeysChangesNothing() throws Exception {
        start(b -> b.withJwtProviders(provider("a", keys)).withReverseRoutes(routes("any -> api jwt:id")));
        Socket s = open("/slow", token(OLD, "a"));
        long version = ReloadProbe.version(proxy);
        for (String from : List.of("remote_jwks:https://127.0.0.1:1/keys", "local_jwks:/none")) {
            assertThrows(IllegalStateException.class, () -> proxy.reload(b -> b.withJwtProviders(
                    JwtProvider.parse("id=issuer:https://id.test audiences:a " + from))));
        }
        assertEquals(version, ReloadProbe.version(proxy));
        assertEquals(200, now(token(OLD, "a")));
        assertEquals(false, ended(s));
    }

    /** A server of keys, and what it does with whoever asks: nothing but answer, until it is told otherwise. */
    private final class KeyServer {
        final java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        volatile boolean silent;
        final java.util.concurrent.CountDownLatch over = new java.util.concurrent.CountDownLatch(1);
        final String url;
        final Path ca;

        KeyServer() throws Exception {
            org.microproxy.tls.CertificateAuthority authority = org.microproxy.tls.CertificateAuthority.generate("Reload Keys CA");
            var https = TestSupport.httpsOrigin(authority.serverContext("localhost"), x -> {
                asked.incrementAndGet();
                try {
                    if (silent) over.await(30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                TestSupport.fixed(200, OLD.jwks()).handle(x);
            });
            closing.add(() -> https.stop(0));
            closing.add(over::countDown);
            url = "https://localhost:" + https.getAddress().getPort() + "/jwks";
            ca = Files.writeString(Files.createTempFile(dir, "keys-ca", ".pem"), "-----BEGIN CERTIFICATE-----\n"
                    + java.util.Base64.getMimeEncoder().encodeToString(authority.getCertificate().getEncoded()) + "\n-----END CERTIFICATE-----\n");
        }

        JwtProvider provider(String name, String audience) {
            return JwtProvider.parse(name + "=issuer:https://id.test remote_jwks:" + url
                    + " remote_jwks_ca_file:\"" + ca + "\" audiences:" + audience);
        }
    }

    /** Its keys cannot be fetched just now, and need not be: a reload about something else asks for none, and all go on. */
    @Test
    void anUnchangedProviderWhoseServerIsGoneStopsNoReload() throws Exception {
        KeyServer at = new KeyServer();
        start(b -> b.withJwtProviders(at.provider("id", "a")).withReverseRoutes(routes("any -> api jwt:id")));
        assertEquals(200, now(token(OLD, "a")));
        Socket s = open("/slow", token(OLD, "a"));
        at.silent = true;
        int asked = at.asked.get();
        // (The provider made anew, equal, and another one beside it that has its keys in a file.)
        proxy.reload(b -> b.withAllowTrace(true).withJwtProviders(at.provider("id", "a"),
                JwtProvider.parse("two=issuer:https://two.test audiences:a local_jwks:\"" + keys + "\""))
                .withReverseRoutes(routes("prefix:/two -> api jwt:two", "any -> api jwt:id")));
        assertEquals(asked, at.asked.get(), "asked for keys it has");
        assertEquals(200, now(token(OLD, "a")));
        assertEquals(false, ended(s));
    }

    /** The keys of a changed one are waited for, five seconds at most, and requests go on meanwhile by the settings in use. */
    @Test
    void requestsGoOnWhileKeysAreFetched() throws Exception {
        KeyServer at = new KeyServer();
        start(b -> b.withJwtProviders(at.provider("id", "a")).withReverseRoutes(routes("any -> api jwt:id")));
        at.silent = true;
        int asked = at.asked.get();
        long version = ReloadProbe.version(proxy);
        CompletableFuture<String> reload = CompletableFuture.supplyAsync(() -> {
            try {
                proxy.reload(b -> b.withJwtProviders(at.provider("id", "b")));
                return "taken";
            } catch (IllegalStateException e) {
                return e.getMessage();
            }
        }, r -> Thread.ofVirtual().start(r));
        TestSupport.eventually("the fetch", () -> at.asked.get() > asked);
        for (int i = 0; i < 20; i++) assertEquals(200, now(token(OLD, "a")));
        proxy.setConnectTimeout(777);
        proxy.clone();
        assertEquals(false, reload.isDone(), "requests waited for the keys");
        String refused = reload.get(50, TimeUnit.SECONDS);
        assertTrue(refused.contains("id") && refused.contains("could not be fetched"), refused);
        assertEquals(version, ReloadProbe.version(proxy));
        assertEquals(200, now(token(OLD, "a")));
    }

    /**
     * The proxy stops while a reload waits for keys, which come after that: nothing is taken, and nobody asks the server for
     * keys any more.
     */
    @Test
    void aStopWhileKeysAreFetchedIsTheEnd() throws Exception {
        KeyServer at = new KeyServer();
        start(b -> b.withJwtProviders(provider("a", keys)).withReverseRoutes(routes("any -> api jwt:id")));
        at.silent = true;
        CompletableFuture<Throwable> reload = new CompletableFuture<>();
        Thread.ofVirtual().start(() -> {
            try {
                proxy.reload(b -> b.withJwtProviders(at.provider("id", "a")));
                reload.complete(null);
            } catch (Throwable t) {
                reload.complete(t);
            }
        });
        TestSupport.eventually("the fetch", () -> at.asked.get() == 1);
        proxy.abort();
        at.over.countDown();
        assertTrue(reload.get(50, TimeUnit.SECONDS) instanceof IllegalStateException, "" + reload.get());
        assertEquals(1, ReloadProbe.version(proxy));
        assertEquals(0, ReloadProbe.keysFetched(proxy), "it keeps what fetches keys");
    }

    /**
     * A provider in use fetches its keys again while a reload that would do without it waits for others: by the settings in
     * use, which know its server for the operator's own. By the reload's its internal address would be anybody's.
     */
    @Test
    void whoIsInUseFetchesByTheSettingsInUse() throws Exception {
        KeyServer used = new KeyServer();
        KeyServer next = new KeyServer();
        start(b -> b.withDestinationPolicy(DestinationPolicy.denyInternal()).withReverseRoutes(routes("any -> api jwt:id"))
                .withJwtProviders(used.provider("id", "a")));
        next.silent = true;
        CompletableFuture<Boolean> reload = CompletableFuture.supplyAsync(() -> {
            try {
                proxy.reload(b -> b.withReverseRoutes(routes("any -> api jwt:two")).withJwtProviders(next.provider("two", "a")));
                return true;
            } catch (IllegalStateException e) {
                return false;
            }
        }, r -> Thread.ofVirtual().start(r));
        TestSupport.eventually("the fetch", () -> next.asked.get() == 1);
        int before = used.asked.get();
        ReloadProbe.fetchKeys(proxy, "id").get(30, TimeUnit.SECONDS);
        assertEquals(before + 1, used.asked.get());
        assertEquals(false, reload.isDone());
        next.over.countDown();
        reload.get(50, TimeUnit.SECONDS);
    }

    /**
     * The proxy has read the file of the keys by itself, for a reload from Java, and the file is as at the start again: what
     * runs is not what it says, whatever was seen in it before.
     */
    @Test
    void theFileOfTheKeysIsHeldAgainstWhatRuns() throws Exception {
        fromAFile();
        String before = Files.readString(keys);
        Files.writeString(keys, NEW.jwks());
        proxy.reload(b -> b.withAllowTrace(true));
        assertEquals(List.of(401, 200), List.of(now(token(OLD, "a")), now(token(NEW, "a"))));
        Files.writeString(keys, before);
        assertEquals("APPLIED", ConfigReloadProbe.of(proxy).request().get(30, TimeUnit.SECONDS).outcome().toString());
        assertEquals(List.of(200, 401), List.of(now(token(OLD, "a")), now(token(NEW, "a"))));
        assertEquals("UNCHANGED", ConfigReloadProbe.of(proxy).request().get(30, TimeUnit.SECONDS).outcome().toString());
    }

    /** The file of the keys changes after the start has read it, and before the watcher looks for the first time. */
    @Test
    void keysThatChangeDuringTheStartAreSeen() throws Exception {
        java.util.logging.Logger logger = java.util.logging.Logger.getLogger("org.microproxy.impl.SecurityWarnings");
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean();
        // (Said as the proxy starts, which has its keys by then.)
        java.util.logging.Handler changes = new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                if (!once.compareAndSet(false, true)) return;
                try {
                    Files.writeString(keys, NEW.jwks());
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.addHandler(changes);
        try (AutoCloseable often = ConfigReloadProbe.looksEvery(50)) {
            fromAFile("--allow-trace", "--config-watch");
            assertTrue(once.get());
            seen("the new keys", NEW);
            // (So is what changes after a reload.)
            TestSupport.eventually("that reload is over", () -> ConfigReloadProbe.turns(proxy) == 0);
            Files.writeString(keys, OLD.jwks());
            seen("the old ones again", OLD);
        } finally {
            logger.removeHandler(changes);
        }
    }

    private void seen(String what, Signer key) {
        TestSupport.eventually(what, () -> {
            try {
                return now(token(key, "a")) == 200;
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    private void fromAFile(String... flags) throws Exception {
        Path config = dir.resolve("proxy.properties");
        Files.writeString(config, "reverse_cluster.api=http://127.0.0.1:" + server.port() + "\nreverse_route.1=any -> api jwt:id\n"
                + "jwt_provider.id=issuer:https://id.test audiences:a local_jwks:\"" + keys.toString().replace("\\", "\\\\") + "\"\n");
        List<String> args = new java.util.ArrayList<>(List.of("--port", "0", "--config", config.toString()));
        args.addAll(List.of(flags));
        proxy = Launcher.start(args.toArray(String[]::new), new PrintStream(new ByteArrayOutputStream()));
        closing.add(proxy::abort);
    }

    /** The key file of a provider counts by its content, and whoever can write it lets himself in. */
    @Test
    void theFileOfTheKeysIsReadAgain() throws Exception {
        fromAFile();
        assertEquals(200, now(token(OLD, "a")));
        assertEquals("UNCHANGED", ConfigReloadProbe.of(proxy).request().get(30, TimeUnit.SECONDS).outcome().toString());
        // (Of the same size and time, in the same place: only its content tells.)
        var time = Files.getLastModifiedTime(keys);
        assertEquals(OLD.jwks().length(), NEW.jwks().length());
        Files.writeString(keys, NEW.jwks());
        Files.setLastModifiedTime(keys, time);
        if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            var before = Files.getPosixFilePermissions(keys);
            Files.setPosixFilePermissions(keys, java.nio.file.attribute.PosixFilePermissions.fromString("rw-rw-rw-"));
            var refused = ConfigReloadProbe.of(proxy).request().get(30, TimeUnit.SECONDS);
            assertEquals("REFUSED", refused.outcome().toString());
            assertTrue(refused.reason().contains("chmod o-w") && !refused.reason().contains(keys.toString()), refused.reason());
            Files.setPosixFilePermissions(keys, before);
        }
        assertEquals("APPLIED", ConfigReloadProbe.of(proxy).request().get(30, TimeUnit.SECONDS).outcome().toString());
        assertEquals(List.of(401, 200), List.of(now(token(OLD, "a")), now(token(NEW, "a"))));
    }
}
