package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.microproxy.ChainTestSupport.always;
import static org.microproxy.ChainTestSupport.connectStatus;
import static org.microproxy.TestSupport.client;
import static org.microproxy.TestSupport.echo;
import static org.microproxy.TestSupport.get;
import static org.microproxy.TestSupport.url;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.impl.ChainedProxyProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.SslContexts;

/**
 * Whom a TLS connection to a chained proxy is with. The attacker is on the way to the proxy, and has a certificate of an
 * authority that is trusted, for a name of its own: it gets no login, no {@code CONNECT} and no request.
 */
@Timeout(120)
class ChainedProxyNameTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("Public CA");
    private static HttpServer origin;

    private final List<AutoCloseable> closing = new ArrayList<>();
    /** The requests and logins that the chained proxies got. */
    private final List<String> got = new CopyOnWriteArrayList<>();
    private final List<Throwable> failures = new CopyOnWriteArrayList<>();

    @BeforeAll
    static void startOrigin() {
        origin = TestSupport.origin(echo());
    }

    @AfterAll
    static void stopOrigin() {
        origin.stop(0);
    }

    @AfterEach
    void close() throws Exception {
        for (AutoCloseable c : closing.reversed()) c.close();
    }

    private HttpProxyServer start(HttpProxyServerBootstrap b) {
        HttpProxyServer s = b.withPort(0).start();
        closing.add(s::abort);
        return s;
    }

    /** A chained proxy on 127.0.0.1 with a login, whose certificate is for {@code names}. {@return its port} */
    private int upstream(String... names) {
        return start(upstream(got, CA, names)).getListenAddress().getPort();
    }

    private static HttpProxyServerBootstrap upstream(List<String> got, CertificateAuthority ca, String... names) {
        return TestBootstrap.bootstrap().withProxyAlias("upstream").withSslContextSource(() -> ca.serverContext(names))
                .withProxyAuthenticator((user, password) -> {
                    got.add("login " + user);
                    return (user.equals("me") || user.equals("another")) && password.equals("s3cret");
                })
                .withFiltersSource(new HttpFiltersSourceAdapter() {
                    @Override
                    public HttpFilters filterRequest(org.microproxy.http.HttpRequest request, FlowContext flow) {
                        got.add(request.method() + " " + request.protocolVersion());
                        return null;
                    }
                });
    }

    private class Named extends ChainedProxyAdapter {
        final InetSocketAddress address;
        final boolean http2;
        final SSLContext context;

        Named(InetSocketAddress address, boolean http2) {
            this(address, http2, CA.clientContext());
        }

        Named(InetSocketAddress address, boolean http2, SSLContext context) {
            this.address = address;
            this.http2 = http2;
            this.context = context;
        }

        @Override
        public InetSocketAddress getChainedProxyAddress() {
            return address;
        }

        @Override
        public String getUsername() {
            return "me";
        }

        @Override
        public String getPassword() {
            return "s3cret";
        }

        @Override
        public boolean requiresEncryption() {
            return true;
        }

        @Override
        public SSLContext getSslContext() {
            return context;
        }

        @Override
        public boolean http2() {
            return http2;
        }

        @Override
        public void connectionFailed(Throwable cause) {
            failures.add(cause);
        }
    }

    /** One whose certificate may be for any name. */
    private final class AnyName extends Named {
        AnyName(InetSocketAddress address, boolean http2, SSLContext context) {
            super(address, http2, context);
        }

        @Override
        public boolean verifiesHostName() {
            return false;
        }
    }

    private static InetSocketAddress named(String host, int port) {
        return InetSocketAddress.createUnresolved(host, port);
    }

    private HttpProxyServer through(ChainedProxy... proxies) {
        return start(TestBootstrap.bootstrap().withProxyAlias("downstream").withChainProxyManager(always(proxies)));
    }

    private static String target() {
        return "127.0.0.1:" + origin.getAddress().getPort();
    }

    private void passes(HttpProxyServer down, boolean http2) throws Exception {
        got.clear();
        assertEquals(200, get(client(down), url(origin, "/")).statusCode());
        assertEquals(200, connectStatus(down.getListenAddress(), target()));
        String version = http2 ? "HTTP/2.0" : "HTTP/1.1";
        assertTrue(got.containsAll(List.of("GET " + version, "CONNECT " + version, "login me")), got.toString());
        assertEquals(List.of(), failures);
    }

    private void refused(HttpProxyServer down) throws Exception {
        HttpResponse<String> answer = get(client(down), url(origin, "/"));
        assertEquals(List.of(), got);
        assertEquals(502, answer.statusCode());
        String said = answer.headers().map() + answer.body();
        for (String detail : List.of("certificate", "proxy.test", "other.test", "localhost", "s3cret", "SSL")) {
            assertFalse(said.contains(detail), said);
        }
        assertEquals(502, connectStatus(down.getListenAddress(), target()));
        assertEquals(List.of(), got);
        assertEquals(2, failures.size());
        failures.forEach(f -> assertInstanceOf(SSLHandshakeException.class, f));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aNameHasToBeInTheCertificate(boolean http2) throws Exception {
        // (localhost may be ::1 first, where nothing listens: the address that answers is checked alike.)
        passes(through(new Named(named("localhost", upstream("localhost")), http2)), http2);
        passes(through(new Named(named("localhost.", upstream("localhost")), http2)), http2);
        got.clear();
        refused(through(new Named(named("localhost", upstream("other.test")), http2)));
    }

    /** A proxy with several certificates gives the right one: it is told the name, which has no dot at the end there. */
    @Test
    void aNameWithADotAtItsEndIsSent() throws Exception {
        List<Object> sent = new CopyOnWriteArrayList<>();
        passes(through(new Named(named("localhost.", upstream("localhost")), false) {
            @Override
            public void configure(SSLSocket socket, boolean clientMode) {
                sent.addAll(socket.getSSLParameters().getServerNames());
            }
        }), false);
        assertEquals(List.of(new javax.net.ssl.SNIHostName("localhost")), sent.stream().distinct().toList());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void anAddressHasToBeInTheCertificateAsAnAddress(boolean http2) throws Exception {
        passes(through(new Named(new InetSocketAddress("127.0.0.1", upstream("127.0.0.1")), http2)), http2);
        passes(through(new Named(named("127.0.0.1", upstream("127.0.0.1")), http2)), http2);
        got.clear();
        refused(through(new Named(named("127.0.0.1", upstream("other.test", "127.0.0.2")), http2)));
        failures.clear();
        refused(through(new Named(new InetSocketAddress("127.0.0.1", upstream("other.test")), http2)));
    }

    /** What the DNS answers is the attacker's: neither a name nor an address of it counts. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theNameIsTheOneThatWasGivenNotTheLookups(boolean http2) throws Exception {
        HostResolver dns = (host, port) -> {
            if (!host.equals("proxy.test")) return new InetSocketAddress(InetAddress.getByName(host), port);
            return new InetSocketAddress(InetAddress.getByAddress("other.test", new byte[] {127, 0, 0, 1}), port);
        };
        for (String attacker : List.of("other.test", "127.0.0.1")) {
            got.clear();
            failures.clear();
            refused(start(TestBootstrap.bootstrap().withServerResolver(dns).withChainProxyManager(
                    always(new Named(named("proxy.test", upstream(attacker)), http2)))));
        }
        failures.clear();
        passes(start(TestBootstrap.bootstrap().withServerResolver(dns).withChainProxyManager(
                always(new Named(named("proxy.test", upstream("proxy.test")), http2)))), http2);
    }

    /** Nor does {@code configure} turn it off, or move it to the name that it sends. */
    @Test
    void configureCannotChangeWhatIsChecked() throws Exception {
        for (String algorithm : new String[] {"", "LDAPS"}) {
            got.clear();
            failures.clear();
            refused(through(new Named(named("localhost", upstream("other.test")), false) {
                @Override
                public void configure(SSLSocket socket, boolean clientMode) {
                    SSLParameters p = socket.getSSLParameters();
                    p.setEndpointIdentificationAlgorithm(algorithm);
                    p.setServerNames(List.of(new javax.net.ssl.SNIHostName("other.test")));
                    socket.setSSLParameters(p);
                }
            }));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void theNextProxyIsTried(boolean http2) throws Exception {
        List<String> attacker = got;
        int wrong = upstream("other.test");
        List<String> gotByNext = new CopyOnWriteArrayList<>();
        int right = start(upstream(gotByNext, CA, "localhost")).getListenAddress().getPort();
        HttpProxyServer down = through(new Named(named("localhost", wrong), http2), new Named(named("localhost", right), http2));
        assertEquals(200, get(client(down), url(origin, "/")).statusCode());
        assertEquals(200, connectStatus(down.getListenAddress(), target()));
        assertEquals(List.of(), attacker);
        assertEquals(2, gotByNext.stream().filter(s -> !s.startsWith("login")).count());
    }

    /** The failures count for outlier detection as those of any other handshake: the proxy is left out then. */
    @Test
    void outlierDetectionCountsIt() throws Exception {
        int wrong = upstream("other.test");
        HttpProxyServer down = start(TestBootstrap.bootstrap()
                .withOutlierDetection(OutlierDetection.builder().consecutive5xx(2).maxEjectionPercent(50).build())
                .withChainProxyManager(always(new Named(named("localhost", wrong), false),
                        new Named(named("localhost", upstream("localhost")), false))));
        for (int i = 0; i < 6; i++) assertEquals(200, connectStatus(down.getListenAddress(), target()));
        assertEquals(2, failures.size());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void healthChecksAskNoOtherEither(boolean http2) throws Exception {
        ChainedProxy right = new Named(named("localhost", upstream("localhost")), http2);
        ChainedProxy wrong = new Named(named("localhost", upstream("other.test")), http2);
        HttpProxyServer down = through(right);
        assertTrue(ChainedProxyProbe.answers(down, right));
        assertEquals(200, ChainedProxyProbe.get(down, "http://" + target()));
        got.clear();
        assertFalse(ChainedProxyProbe.answers(down, wrong));
        HttpProxyServer other = through(wrong);
        assertInstanceOf(SSLHandshakeException.class, org.junit.jupiter.api.Assertions.assertThrows(java.io.IOException.class,
                () -> ChainedProxyProbe.get(other, "http://" + target())));
        assertEquals(List.of(), got);
    }

    /** The opt-out is the one proxy's: the connections made with it are not those of one that has the name checked. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void withoutTheCheckIsForThatProxyAlone(boolean http2) throws Exception {
        List<String> warned = new CopyOnWriteArrayList<>();
        Logger log = Logger.getLogger("org.microproxy.impl.SecurityWarnings");
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord r) {
                if (r.getMessage().contains("verifiesHostName")) warned.add(r.getLevel() + " " + r.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        log.addHandler(handler);
        try {
            InetSocketAddress address = named("localhost", upstream("other.test"));
            SSLContext context = CA.clientContext();
            ChainedProxy any = new AnyName(address, http2, context);
            ChainedProxy strict = new Named(address, http2, context);
            List<ChainedProxy> now = new CopyOnWriteArrayList<>(List.of(strict));
            HttpProxyServer down = start(TestBootstrap.bootstrap().withSharedServerConnectionPool(true)
                    .withChainProxyManager((request, queue, details) -> queue.addAll(now)));
            java.net.http.HttpClient client = client(down);
            assertEquals(502, get(client, url(origin, "/")).statusCode());
            assertEquals(List.of(), warned);
            now.set(0, any);
            assertEquals(200, get(client, url(origin, "/")).statusCode());
            assertEquals(200, get(client, url(origin, "/")).statusCode());
            assertEquals(1, warned.size(), warned.toString());
            assertTrue(warned.getFirst().startsWith("WARNING") && warned.getFirst().contains("localhost:" + address.getPort()), warned.toString());
            assertFalse(warned.getFirst().contains("s3cret"));
            got.clear();
            now.set(0, strict);
            assertEquals(502, get(client, url(origin, "/")).statusCode());
            assertEquals(502, get(client(down), url(origin, "/")).statusCode());
            assertEquals(502, connectStatus(down.getListenAddress(), target()));
            assertEquals(List.of(), got);
            now.set(0, any);
            assertEquals(200, get(client, url(origin, "/")).statusCode());
            assertEquals(200, connectStatus(down.getListenAddress(), target()));
            assertTrue(ChainedProxyProbe.answers(down, any));
            assertFalse(ChainedProxyProbe.answers(down, strict));
            // (Once, however many connections are made.)
            assertEquals(1, warned.size(), warned.toString());
        } finally {
            log.removeHandler(handler);
        }
    }

    @TempDir
    Path dir;

    /** What a proxy may answer otherwise, one time. */
    private enum Answer { NAME, CONTEXT, LOGIN }

    /**
     * A proxy that answers otherwise once, whichever time it is asked as the first connection is made. What that
     * connection was made with is what it is: it serves no request of the proxy as it is from then on.
     */
    @ParameterizedTest
    @CsvSource({"NAME, false", "LOGIN, false", "NAME, true", "LOGIN, true", "CONTEXT, true"})
    void aConnectionIsSharedAsWhatItWasMadeWith(Answer answer, boolean http2) throws Exception {
        CertificateAuthority ca = answer == Answer.CONTEXT ? CertificateAuthority.generate("Another CA") : CA;
        int port = start(upstream(got, ca, answer == Answer.NAME ? "other.test" : "localhost")).getListenAddress().getPort();
        int otherwise = 0;
        for (int time = 1; ; time++) {
            int when = time;
            java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
            java.util.concurrent.atomic.AtomicBoolean steady = new java.util.concurrent.atomic.AtomicBoolean();
            HttpProxyServer down = start(TestBootstrap.bootstrap().withChainProxyManager(always(
                    new Named(InetSocketAddress.createUnresolved("localhost", port), http2) {
                        private boolean now(Answer a) {
                            return a == answer && !steady.get() && asked.incrementAndGet() == when;
                        }

                        @Override
                        public boolean verifiesHostName() {
                            return !now(Answer.NAME);
                        }

                        @Override
                        public SSLContext getSslContext() {
                            return now(Answer.CONTEXT) ? SslContexts.trustAll() : super.getSslContext();
                        }

                        @Override
                        public String getUsername() {
                            return now(Answer.LOGIN) ? "another" : super.getUsername();
                        }
                    })));
            got.clear();
            get(client(down), url(origin, "/"));
            steady.set(true);
            // (It was not asked as often: all times have been tried.)
            if (asked.get() < when) break;
            if (answer == Answer.LOGIN ? got.contains("login another") : !got.isEmpty()) otherwise++;
            got.clear();
            get(client(down), url(origin, "/"));
            connectStatus(down.getListenAddress(), target());
            get(client(down), url(origin, "/"));
            if (answer == Answer.LOGIN) assertFalse(got.contains("login another"), "time " + when + ": " + got);
            else assertEquals(List.of(), got, "time " + when);
        }
        assertTrue(otherwise > 0, "no connection was made by the other answer");
    }

    /** Proxies given by URL, which trust what the JVM does: in one of its own, whose trust store has the attacker's authority. */
    @Test
    void proxiesGivenByUrl() throws Exception {
        Path store = dir.resolve("trust.p12");
        java.security.KeyStore trust = java.security.KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("ca", CA.getCertificate());
        try (java.io.OutputStream out = java.nio.file.Files.newOutputStream(store)) {
            trust.store(out, "changeit".toCharArray());
        }
        int right = upstream("localhost", "127.0.0.1");
        int wrong = upstream("other.test");
        Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp",
                System.getProperty("java.class.path"), "-Djavax.net.ssl.trustStore=" + store,
                "-Djavax.net.ssl.trustStorePassword=changeit", "-Djavax.net.ssl.trustStoreType=PKCS12", ByUrl.class.getName(),
                "" + right, "" + wrong, url(origin, "/")).redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            String said = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
            assertTrue(p.waitFor(60, TimeUnit.SECONDS));
            StringBuilder expected = new StringBuilder();
            for (String host : List.of("localhost", "127.0.0.1")) {
                for (String scheme : List.of("https", "h2")) {
                    expected.append(scheme).append(' ').append(host).append(" right 200 200 200 200\n");
                    expected.append(scheme).append(' ').append(host).append(" wrong 502 502 502 502\n");
                }
            }
            assertEquals(expected.toString().strip(), said);
            // (Each got its 200 from the right one; the other got nothing.)
            assertEquals(16, got.stream().filter(s -> !s.startsWith("login")).count(), got.toString());
        } finally {
            p.destroyForcibly();
        }
    }

    /** What that JVM runs: a request and a {@code CONNECT} through the proxy as the options and the environment give it. */
    static final class ByUrl {
        public static void main(String[] args) throws Exception {
            for (String host : List.of("localhost", "127.0.0.1")) {
                for (String scheme : List.of("https", "h2")) {
                    for (boolean right : new boolean[] {true, false}) {
                        String url = scheme + "://me:s3cret@" + host + ":" + args[right ? 0 : 1];
                        StringBuilder line = new StringBuilder(scheme + " " + host + (right ? " right" : " wrong"));
                        for (UpstreamProxyManager m : List.of(
                                new UpstreamProxyManager(url, null, null),
                                UpstreamProxyManager.fromEnvironment(Map.of("http_proxy", url, "https_proxy", url)))) {
                            HttpProxyServer down = TestBootstrap.bootstrap().withChainProxyManager(m).withPort(0).start();
                            try {
                                line.append(' ').append(get(client(down), args[2]).statusCode());
                                String target = java.net.URI.create(args[2]).getAuthority();
                                line.append(' ').append(connectStatus(down.getListenAddress(), target));
                            } finally {
                                down.abort();
                            }
                        }
                        System.out.println(line);
                    }
                }
            }
            System.exit(0);
        }
    }

    /** With a context that trusts every certificate nothing is known of the proxy, so its name is not asked for either. */
    @Test
    void aContextThatTrustsEveryCertificateChecksNoName() throws Exception {
        passes(through(new Named(named("localhost", upstream("other.test")), false, SslContexts.trustAll())), false);
    }
}
