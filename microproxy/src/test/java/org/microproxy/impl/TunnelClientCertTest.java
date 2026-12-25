package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.microproxy.AgentOptions;
import org.microproxy.CertificateTunnelAuthenticator;
import org.microproxy.ClientDetails;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.KeyMaterial;
import org.microproxy.MicroProxy;
import org.microproxy.RelayOptions;
import org.microproxy.RetryBackoff;
import org.microproxy.ReverseProxyMode;
import org.microproxy.SslContextSource;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelAuthenticator;
import org.microproxy.TunnelTokens;
import org.microproxy.http.DefaultHttpRequest;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpVersion;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateBuilder;
import org.microproxy.tls.SslContexts;

/**
 * Agents authenticated by TLS client certificate: the relay's tunnel port with {@link
 * RelayOptions#agentTrust()} ({@link TunnelListener}, {@link TunnelTls#relayContext}) and an agent
 * with {@link AgentOptions#clientKeyMaterial()} ({@link TunnelDialer}). Every key is P-384: the
 * CAs', the relay's and the agents'.
 */
class TunnelClientCertTest {

    /** Issues the relay's certificate. */
    private static final CertificateAuthority RELAY_CA = ca("relay CA");
    /** Issues the agents' certificates, and is the relay's agentTrust. */
    private static final CertificateAuthority AGENT_CA = ca("agents CA");
    /** A CA the relay does not trust. */
    private static final CertificateAuthority ROGUE_CA = ca("rogue CA");
    /** Issues users' certificates: the relay's user listener trusts it, its agentTrust does not. */
    private static final CertificateAuthority USERS_CA = ca("users CA");
    private static final KeyMaterial RELAY_KEY = relayKey();
    /** The relay's TLS, which gives its key material. */
    private static final SslContextSource RELAY_TLS = new SslContextSource() {
        private final SSLContext context = SslContexts.withKey(RELAY_KEY.privateKey(),
                RELAY_KEY.chain().toArray(X509Certificate[]::new), null);

        @Override
        public SSLContext getSslContext() {
            return context;
        }

        @Override
        public KeyMaterial getKeyMaterial(String serverName) {
            return RELAY_KEY;
        }
    };
    /** How agents check the relay. */
    private static final X509TrustManager RELAY_TRUST = SslContexts.trustManagerOf(RELAY_CA.clientContext());
    private static final String TOKEN = "n0tebooks-t0ken";
    private static final TunnelTokens TOKENS = TunnelTokens.parse("notebooks=" + TOKEN, "test");
    private static final CertificateTunnelAuthenticator CERTS = CertificateTunnelAuthenticator.create();

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    /** The proxy of the relay {@link #relay} started last. */
    private HttpProxyServer relayServer;

    @AfterEach
    void tearDown() throws Exception {
        for (int i = closing.size() - 1; i >= 0; i--) {
            try {
                closing.get(i).close();
            } catch (Exception e) {
                // next
            }
        }
    }

    // ---- certificates ------------------------------------------------------------------------------

    private static KeyPair p384() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp384r1"));
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static CertificateAuthority ca(String name) {
        KeyPair key = p384();
        try {
            X509Certificate cert = new CertificateBuilder().subject(name, "MicroProxy test").publicKey(key.getPublic())
                    .certificateAuthority(true).sign(key.getPrivate());
            return new CertificateAuthority(key.getPrivate(), cert);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static KeyMaterial relayKey() {
        return relayKey("localhost");
    }

    private static KeyMaterial relayKey(String name) {
        KeyPair key = p384();
        X509Certificate leaf = RELAY_CA.issue(key.getPublic(), List.of(name));
        return new KeyMaterial(List.of(leaf, RELAY_CA.getCertificate()), key.getPrivate());
    }

    /**
     * The relay's TLS giving {@code keys}' key material for each SNI name (null without one), and
     * recording the names it is asked for.
     */
    private static SslContextSource source(Function<String, KeyMaterial> keys, List<String> asked) {
        return new SslContextSource() {
            @Override
            public SSLContext getSslContext() {
                return RELAY_TLS.getSslContext();
            }

            @Override
            public KeyMaterial getKeyMaterial(String serverName) {
                asked.add(String.valueOf(serverName));
                return keys.apply(serverName);
            }
        };
    }

    /** A client certificate of {@code ca} with the common name {@code cn} and what {@code names} adds. */
    private static KeyMaterial agentKey(CertificateAuthority ca, String cn, Consumer<CertificateBuilder> names) {
        KeyPair key = p384();
        CertificateBuilder b = new CertificateBuilder().subject(cn, "MicroProxy test").issuer(ca.getCertificate())
                .publicKey(key.getPublic()).extendedKeyUsage(false, true);
        names.accept(b);
        try {
            return new KeyMaterial(List.of(b.sign(ca.getPrivateKey()), ca.getCertificate()), key.getPrivate());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** An agents-CA certificate for {@code backend} by subject alternative name URI. */
    private static KeyMaterial agentKey(String backend) {
        return agentKey(AGENT_CA, "agent-" + backend, b -> b.addSubjectAltNameUri("urn:microproxy:backend:" + backend));
    }

    // ---- the relay ------------------------------------------------------------------------------------

    private static RelayOptions.Builder options(TunnelAuthenticator authenticator) {
        return RelayOptions.builder().authenticator(authenticator).tunnelPort(0).tls(RELAY_TLS)
                .agentTrust(List.of(AGENT_CA.getCertificate()));
    }

    private TunnelListener relay(RelayOptions.Builder options) {
        return relay(options, TestBootstrap.bootstrap().withPort(0));
    }

    private TunnelListener relay(RelayOptions.Builder options, HttpProxyServerBootstrap bootstrap) {
        RelayOptions built = options.build();
        DefaultHttpProxyServerBootstrap b = (DefaultHttpProxyServerBootstrap) bootstrap.withRelay(built);
        // As in TunnelListenerTest: a relay's tunnel port is started here as the bootstrap will start it.
        b.tunnelServiceForTests = server -> new TunnelListener(server, built);
        HttpProxyServer server = b.start();
        closing.add(server::abort);
        relayServer = server;
        return (TunnelListener) ((DefaultHttpProxyServer) server).tunnel;
    }

    /** TLS to {@code port} presenting {@code key} when asked (none when null), as the agent's dialer does. */
    private Socket dial(int port, KeyMaterial key) throws IOException {
        SSLContext context = key == null ? RELAY_CA.clientContext() : TunnelTls.agentContext(key, RELAY_TRUST);
        return dial(port, context);
    }

    private Socket dial(int port, SSLContext context) throws IOException {
        return dial(port, context, null);
    }

    /**
     * TLS to {@code port} with {@code context}, sending {@code sni} as the server name: the JDK
     * sends none for {@code localhost}, which {@link #dial(int, SSLContext)} names.
     */
    private SSLSocket dial(int port, SSLContext context, String sni) throws IOException {
        Socket plain = new Socket(TestSupport.LOOPBACK, port);
        closing.add(plain);
        SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(plain, "localhost", port, true);
        closing.add(tls);
        tls.setUseClientMode(true);
        if (sni != null) {
            SSLParameters parameters = tls.getSSLParameters();
            parameters.setServerNames(List.of(new SNIHostName(sni)));
            tls.setSSLParameters(parameters);
        }
        tls.setSoTimeout(20_000);
        tls.startHandshake();
        return tls;
    }

    /**
     * Dials the tunnel port with {@code key} and asks to upgrade for {@code backend}: the relay's
     * status, or -1 when TLS failed (in TLS 1.3 the client learns that its certificate was refused
     * from the alert that follows its handshake).
     */
    private int upgrade(TunnelListener relay, KeyMaterial key, String backend, String token) {
        try {
            Socket s = dial(relay.address().getPort(), key);
            TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, backend, token);
            TunnelHandshake.readResponse(s.getInputStream());
            return 101;
        } catch (TunnelHandshake.RefusedException e) {
            return e.status();
        } catch (IOException e) {
            return -1;
        }
    }

    /**
     * Upgrades as {@link #upgrade} does, and serves the tunnel as a fake agent until the relay
     * lists it; the agent ids the relay lists for {@code backend} then.
     */
    private List<String> connect(TunnelListener relay, KeyMaterial key, String backend, String token) throws IOException {
        int before = relay.registry().tunnels(backend).size();
        Socket s = dial(relay.address().getPort(), key);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, backend, token);
        TunnelHandshake.readResponse(s.getInputStream());
        org.microproxy.TunnelTestAgent agent = new org.microproxy.TunnelTestAgent(backend, -1);
        closing.add(agent);
        agent.serve(s);
        await("the tunnel", () -> relay.registry().tunnels(backend).size() == before + 1);
        return relay.registry().snapshot().stream().filter(a -> a.backend().equals(backend))
                .map(TunnelRegistry.Agent::agentId).sorted().toList();
    }

    /** An authenticator that counts the times it is asked. */
    private static TunnelAuthenticator counting(TunnelAuthenticator a, AtomicInteger asked) {
        return hello -> {
            asked.incrementAndGet();
            return a.authenticate(hello);
        };
    }

    private static void await(String what, BooleanSupplier condition) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() - deadline > 0) throw new AssertionError("timed out waiting for " + what);
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted waiting for " + what);
            }
        }
    }

    /** A GET for {@code path} on a stream of {@code backend}'s tunnels: the answer's status and body. */
    private static String get(TunnelRegistry registry, String backend, String path) throws IOException {
        ClientDetails details = new ClientDetails();
        details.setClientAddress(new InetSocketAddress(TestSupport.LOOPBACK, 1));
        ServerConnection stream = registry.stream(backend,
                new ClientFlowContext(1, details::getClientAddress, () -> null, details), "[test] ", false);
        assertNotNull(stream, "a stream for " + backend);
        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, path);
        request.headers().set("Host", backend + ".relay.test");
        stream.writeRequestHead(request, false, false);
        stream.awaitResponseHead();
        HttpResponse response = stream.readResponse(new HttpCodec.Limits(4096, 8192, 8192));
        try (InputStream body = stream.responseBody(null, null).asInputStream()) {
            return response.status().code() + " " + new String(body.readAllBytes(), StandardCharsets.UTF_8);
        } finally {
            stream.close();
        }
    }

    /** A user's GET for {@code path} on the relay's listener, for the default backend: the status. */
    private int userGet(String path) throws IOException {
        try (Socket s = new Socket(TestSupport.LOOPBACK, relayServer.getListenAddress().getPort())) {
            s.setSoTimeout(20_000);
            s.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: notebooks.relay.test\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            String head = TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
            return Integer.parseInt(head.split("\r\n")[0].split(" ")[1]);
        }
    }

    // ---- tests ------------------------------------------------------------------------------------------

    @Test
    void anAgentsClientConnectionLimitsLeaveItsTunnelServingTheRelaysUsers() throws Exception {
        TunnelListener relay = relay(options(CERTS).defaultBackend("notebooks"));
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closing.add(() -> origin.stop(0));
        // A real relay and a real agent whose listener's connections serve one request each, with
        // one tunnel and a backoff long enough that a retired tunnel would leave users with 503.
        HttpProxyServer agent = TestBootstrap.bootstrap().withMaxRequestsPerConnection(1).withAgent(AgentOptions.builder()
                .relay(URI.create("https://localhost:" + relay.address().getPort()))
                .backend("notebooks")
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                .trust(RELAY_CA.clientContext())
                .clientKeyMaterial(agentKey("notebooks"))
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofSeconds(5)))
                .build()).start();
        closing.add(agent::abort);
        await("the agent's tunnel", () -> relay.registry().hasAgents("notebooks"));

        List<Integer> statuses = new java.util.ArrayList<>();
        for (int i = 0; i < 4; i++) statuses.add(userGet("/u/" + i));
        assertEquals(List.of(200, 200, 200, 200), statuses);
        assertEquals(1, relay.registry().tunnels("notebooks").size());
    }

    @Test
    void anAgentWithItsCertificateIsAcceptedAndItsSubjectIsTheAgentId() throws Exception {
        TunnelListener relay = relay(options(CERTS));
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closing.add(() -> origin.stop(0));
        KeyMaterial key = agentKey("notebooks");
        // A real agent: its dialer presents the certificate; it sends no token.
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(AgentOptions.builder()
                .relay(URI.create("https://localhost:" + relay.address().getPort()))
                .backend("notebooks")
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + origin.getAddress().getPort()))
                .trust(RELAY_CA.clientContext())
                .clientKeyMaterial(key)
                .connections(1)
                .backoff(RetryBackoff.fixed(Duration.ofMillis(50)))
                .build()).start();
        closing.add(agent::abort);

        await("the agent's tunnel", () -> relay.registry().hasAgents("notebooks"));
        List<TunnelRegistry.Agent> listed = relay.registry().snapshot();
        assertEquals(1, listed.size());
        assertEquals("CN=agent-notebooks,O=MicroProxy test", listed.getFirst().agentId());
        String answer = get(relay.registry(), "notebooks", "/hello");
        assertTrue(answer.startsWith("200 "), answer);
        assertEquals("/hello", TestSupport.echoedUri(answer.substring(4)));
        assertEquals(0, relay.failedUpgrades(TestSupport.LOOPBACK));
    }

    @Test
    void aCertificateForOneBackendCannotRegisterAsAnother() {
        TunnelListener relay = relay(options(CERTS));
        assertEquals(403, upgrade(relay, agentKey("grafana"), "notebooks", null));
        assertFalse(relay.registry().hasAgents("notebooks"));
        assertFalse(relay.registry().hasAgents("grafana"));
        assertEquals(101, upgrade(relay, agentKey("grafana"), "grafana", null), "for its own backend it is let in");
    }

    @Test
    void aCertificateOfAnUntrustedCaFailsTheTlsHandshake() {
        AtomicInteger asked = new AtomicInteger();
        // Token or certificate, so the relay only asks for a certificate (want): a rogue one is
        // refused by TLS all the same, even with a good token, and the authenticator never hears of it.
        TunnelListener relay = relay(options(TunnelAuthenticator.anyOf(counting(TOKENS, asked), CERTS)));
        KeyMaterial rogue = agentKey(ROGUE_CA, "agent-notebooks", b -> b.addSubjectAltNameUri("urn:microproxy:backend:notebooks"));
        assertEquals(-1, upgrade(relay, rogue, "notebooks", TOKEN));
        assertEquals(0, asked.get());
        await("the failed handshake counted", () -> relay.failedUpgrades(TestSupport.LOOPBACK) == 1);
        assertFalse(relay.registry().hasAgents("notebooks"));
        // The same with only certificates (need).
        TunnelListener certsOnly = relay(options(CERTS));
        assertEquals(-1, upgrade(certsOnly, rogue, "notebooks", null));
        assertFalse(certsOnly.registry().hasAgents("notebooks"));
    }

    @Test
    void noCertificateIsRefusedWhenCertificatesAreTheOnlyWayIn() {
        RelayOptions.Builder options = options(CERTS);
        assertTrue(options.build().agentCertificateRequired());
        TunnelListener relay = relay(options);
        assertEquals(-1, upgrade(relay, null, "notebooks", TOKEN), "the handshake needs a certificate");
        await("the failed handshake counted", () -> relay.failedUpgrades(TestSupport.LOOPBACK) == 1);
        assertFalse(relay.registry().hasAgents("notebooks"));
    }

    @Test
    void aTokenOrACertificateIsAcceptedWithAnyOf() throws Exception {
        RelayOptions.Builder options = options(TunnelAuthenticator.anyOf(TOKENS, CERTS));
        assertFalse(options.build().agentCertificateRequired());
        TunnelListener relay = relay(options);
        assertEquals(List.of("test#1"), connect(relay, null, "notebooks", TOKEN), "a token, no certificate");
        assertEquals(List.of("CN=agent-notebooks,O=MicroProxy test", "test#1"),
                connect(relay, agentKey("notebooks"), "notebooks", null), "a certificate, no token");
        assertEquals(101, upgrade(relay, agentKey("notebooks"), "notebooks", "wr0ng-t0ken"), "a wrong token, a good certificate");
        assertEquals(401, upgrade(relay, null, "notebooks", "wr0ng-t0ken"), "neither");
        assertEquals(403, upgrade(relay, agentKey("grafana"), "notebooks", "wr0ng-t0ken"), "another backend's certificate");
    }

    @Test
    void aCommonNameAloneIsAcceptedOnlyWhenCommonNamesMatch() throws Exception {
        KeyMaterial cnOnly = agentKey(AGENT_CA, "notebooks", b -> {});
        TunnelListener strict = relay(options(CERTS));
        assertEquals(401, upgrade(strict, cnOnly, "notebooks", null));
        TunnelListener byCn = relay(options(CertificateTunnelAuthenticator.builder().matchCommonName(true).build()));
        assertEquals(List.of("CN=notebooks,O=MicroProxy test"), connect(byCn, cnOnly, "notebooks", null));
    }

    @Test
    void aDnsNameUnderTheSuffixIsAccepted() {
        KeyMaterial dns = agentKey(AGENT_CA, "agent", b -> b.addSubjectAltName("notebooks.agents.relay.test"));
        TunnelListener relay = relay(options(CertificateTunnelAuthenticator.builder().dnsSuffix("agents.relay.test").build()));
        assertEquals(101, upgrade(relay, dns, "notebooks", null));
        assertEquals(403, upgrade(relay, dns, "grafana", null));
    }

    @Test
    void theUserListenerAsksForNoCertificateWhenTheTunnelPortSharesItsTls() throws Exception {
        // The tunnel port uses the listener's TLS (no RelayOptions.tls); only the tunnel port asks.
        TunnelListener relay = relay(RelayOptions.builder().authenticator(TunnelAuthenticator.anyOf(TOKENS, CERTS))
                .tunnelPort(0).agentTrust(List.of(AGENT_CA.getCertificate())),
                TestBootstrap.bootstrap().withPort(0).withSslContextSource(RELAY_TLS));
        InetSocketAddress user = relayServer.getListenAddress();

        Recording userKeys = new Recording();
        dial(user.getPort(), recordingContext(userKeys)).close();
        assertEquals(0, userKeys.asked.get(), "the user listener sent no CertificateRequest");

        Recording agentKeys = new Recording();
        Socket s = dial(relay.address().getPort(), recordingContext(agentKeys));
        assertTrue(agentKeys.asked.get() > 0, "the tunnel port did");
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, "notebooks", TOKEN);
        TunnelHandshake.readResponse(s.getInputStream());
    }

    @Test
    void agentTrustNeedsTlsThatGivesItsKeyMaterial() {
        HttpProxyServer plain = TestBootstrap.bootstrap().withPort(0).start();
        closing.add(plain::abort);
        DefaultHttpProxyServer server = (DefaultHttpProxyServer) plain;
        SslContextSource contextOnly = RELAY_TLS::getSslContext;
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> new TunnelListener(server, options(CERTS).tls(contextOnly).build()));
        assertTrue(e.getMessage().contains("getKeyMaterial"), e.getMessage());
        e = assertThrows(IllegalStateException.class,
                () -> new TunnelListener(server, options(CERTS).tls(null).allowPlaintextForTests(true).build()));
        assertTrue(e.getMessage().contains("agentTrust"), e.getMessage());
    }

    @Test
    void withoutAgentTrustTheTunnelPortAsksForNoCertificate() throws Exception {
        TunnelListener relay = relay(RelayOptions.builder().authenticator(TOKENS).tunnelPort(0).tls(RELAY_TLS));
        Recording keys = new Recording();
        dial(relay.address().getPort(), recordingContext(keys)).close();
        assertEquals(0, keys.asked.get());
    }

    @Test
    void anExpiredOrNotYetValidCertificateFailsTheTlsHandshake() {
        AtomicInteger asked = new AtomicInteger();
        TunnelListener relay = relay(options(TunnelAuthenticator.anyOf(counting(TOKENS, asked), CERTS)));
        Instant now = Instant.now();
        KeyMaterial expired = agentKey(AGENT_CA, "agent-notebooks", b -> b
                .addSubjectAltNameUri("urn:microproxy:backend:notebooks")
                .validity(now.minus(Duration.ofDays(30)), now.minus(Duration.ofDays(1))));
        KeyMaterial early = agentKey(AGENT_CA, "agent-notebooks", b -> b
                .addSubjectAltNameUri("urn:microproxy:backend:notebooks")
                .validity(now.plus(Duration.ofDays(1)), now.plus(Duration.ofDays(30))));
        assertEquals(-1, upgrade(relay, expired, "notebooks", TOKEN), "expired, even with a good token");
        assertEquals(-1, upgrade(relay, early, "notebooks", TOKEN), "not yet valid, even with a good token");
        assertEquals(0, asked.get());
        await("the failed handshakes counted", () -> relay.failedUpgrades(TestSupport.LOOPBACK) == 2);
        TunnelListener certsOnly = relay(options(CERTS));
        assertEquals(-1, upgrade(certsOnly, expired, "notebooks", null));
        assertFalse(certsOnly.registry().hasAgents("notebooks"));
        assertEquals(101, upgrade(certsOnly, agentKey("notebooks"), "notebooks", null), "a valid one is let in");
    }

    @Test
    void aCertificateForServersOnlyFailsTheTlsHandshake() {
        AtomicInteger asked = new AtomicInteger();
        TunnelListener relay = relay(options(TunnelAuthenticator.anyOf(counting(TOKENS, asked), CERTS)));
        KeyMaterial serverOnly = agentKey(AGENT_CA, "agent-notebooks", b -> b
                .addSubjectAltNameUri("urn:microproxy:backend:notebooks").extendedKeyUsage(true, false));
        assertEquals(-1, upgrade(relay, serverOnly, "notebooks", TOKEN), "serverAuth only, even with a good token");
        assertEquals(0, asked.get());
        TunnelListener certsOnly = relay(options(CERTS));
        assertEquals(-1, upgrade(certsOnly, serverOnly, "notebooks", null));
        assertFalse(certsOnly.registry().hasAgents("notebooks"));
        KeyMaterial both = agentKey(AGENT_CA, "agent-notebooks", b -> b
                .addSubjectAltNameUri("urn:microproxy:backend:notebooks").extendedKeyUsage(true, true));
        assertEquals(101, upgrade(certsOnly, both, "notebooks", null), "serverAuth and clientAuth is let in");
    }

    @Test
    void anSniNameTheRelaysTlsHasNoCertificateForGetsItsDefaultOne() throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        // As SslContextSource.getKeyMaterial allows: key material without SNI, none for other names.
        SslContextSource defaultOnly = source(name -> name == null ? RELAY_KEY : null, asked);
        TunnelListener relay = relay(options(TunnelAuthenticator.anyOf(TOKENS, CERTS)).tls(defaultOnly));
        SSLSocket s = dial(relay.address().getPort(), TunnelTls.agentContext(agentKey("notebooks"), RELAY_TRUST),
                "relay.example.com");
        assertTrue(asked.contains("relay.example.com"), "the relay was asked for the name: " + asked);
        assertEquals(RELAY_KEY.chain().getFirst(), s.getSession().getPeerCertificates()[0]);
        TunnelHandshake.writeRequest(s.getOutputStream(), "relay.example.com", TunnelHandshake.PATH, "notebooks", null);
        TunnelHandshake.readResponse(s.getInputStream());
        // A token without a certificate, too.
        SSLSocket t = dial(relay.address().getPort(), RELAY_CA.clientContext(), "relay.example.com");
        TunnelHandshake.writeRequest(t.getOutputStream(), "relay.example.com", TunnelHandshake.PATH, "notebooks", TOKEN);
        TunnelHandshake.readResponse(t.getInputStream());
    }

    @Test
    void anSniNameTheRelaysTlsHasACertificateForGetsThatOne() throws Exception {
        List<String> asked = new CopyOnWriteArrayList<>();
        KeyMaterial named = relayKey("relay.example.com");
        SslContextSource byName = source(name -> "relay.example.com".equals(name) ? named : RELAY_KEY, asked);
        TunnelListener relay = relay(options(CERTS).tls(byName));
        KeyMaterial key = agentKey("notebooks");
        // A context for each connection, so none resumes the session of another name.
        SSLSocket s = dial(relay.address().getPort(), TunnelTls.agentContext(key, RELAY_TRUST), "relay.example.com");
        assertEquals(named.chain().getFirst(), s.getSession().getPeerCertificates()[0]);
        TunnelHandshake.writeRequest(s.getOutputStream(), "relay.example.com", TunnelHandshake.PATH, "notebooks", null);
        TunnelHandshake.readResponse(s.getInputStream());
        SSLSocket other = dial(relay.address().getPort(), TunnelTls.agentContext(key, RELAY_TRUST), "other.example.com");
        assertEquals(RELAY_KEY.chain().getFirst(), other.getSession().getPeerCertificates()[0], "another name");
        SSLSocket none = (SSLSocket) dial(relay.address().getPort(), TunnelTls.agentContext(key, RELAY_TRUST));
        assertEquals(RELAY_KEY.chain().getFirst(), none.getSession().getPeerCertificates()[0], "no name");
        assertTrue(asked.containsAll(List.of("relay.example.com", "other.example.com", "null")), asked.toString());
    }

    @Test
    void aJvmDefaultContextTheApplicationSetIsNotTakenForTheSystemTrust() throws Exception {
        AgentOptions options = AgentOptions.builder().relay(URI.create("https://localhost:1")).backend("notebooks")
                .clientKeyMaterial(agentKey("notebooks")).build();
        assertNotNull(new TunnelDialer(options, new HappyEyeballs(250)), "the JDK's own default context: its trust store");
        // A default of the application's, made outside SslContexts, that trusts only the relay's CA.
        KeyStore anchors = KeyStore.getInstance(KeyStore.getDefaultType());
        anchors.load(null, null);
        anchors.setCertificateEntry("relay", RELAY_CA.getCertificate());
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(anchors);
        SSLContext custom = SSLContext.getInstance("TLS");
        custom.init(null, factory.getTrustManagers(), null);
        SSLContext jdk = SSLContext.getDefault();
        SSLContext.setDefault(custom);
        try {
            assertNull(SslContexts.trustManagerOf(custom), "its trust cannot be read");
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> new TunnelDialer(options, new HappyEyeballs(250)));
            assertTrue(e.getMessage().contains("SSLContext.setDefault"), e.getMessage());
            // One SslContexts made can be read, and is used.
            SSLContext known = SslContexts.trusting(RELAY_CA.getCertificate());
            SSLContext.setDefault(known);
            assertNotNull(new TunnelDialer(options, new HappyEyeballs(250)));
        } finally {
            SSLContext.setDefault(jdk);
        }
        assertNotNull(SslContexts.trustManagerOf(SSLContext.getDefault()), "the JDK's own again");
    }

    // ---- a client that records being asked for a certificate --------------------------------------------

    private static SSLContext recordingContext(Recording keys) throws GeneralSecurityException {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] {keys}, new TrustManager[] {RELAY_TRUST}, null);
        return context;
    }

    /** Presents no certificate, and counts the server's requests for one. */
    private static final class Recording extends X509ExtendedKeyManager {
        final AtomicInteger asked = new AtomicInteger();

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
            asked.incrementAndGet();
            return null;
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
            asked.incrementAndGet();
            return null;
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return null;
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return null;
        }
    }

    @Test
    void aUsersCertificateOnTheUserListenerAuthenticatesNoAgent() throws Exception {
        // The user listener asks its clients for certificates of the users' CA; agentTrust is
        // another CA, for the tunnel port. The authenticator takes tokens or certificates.
        List<String> peers = new CopyOnWriteArrayList<>();
        TunnelAuthenticator tokens = hello -> {
            try {
                peers.add(((X509Certificate) hello.sslSession().getPeerCertificates()[0]).getSubjectX500Principal()
                        .getName());
            } catch (SSLPeerUnverifiedException e) {
                peers.add("none");
            }
            return TOKENS.authenticate(hello);
        };
        SSLContext usersListener = SslContexts.withKey(RELAY_KEY.privateKey(),
                RELAY_KEY.chain().toArray(X509Certificate[]::new),
                new TrustManager[] {SslContexts.trustManagerOf(SslContexts.trusting(USERS_CA.getCertificate()))});
        TunnelListener relay = relay(options(TunnelAuthenticator.anyOf(tokens, CERTS)).sameListener(true),
                TestBootstrap.bootstrap().withPort(0).withSslContextSource(() -> usersListener)
                        .withAuthenticateSslClients(true));
        int userPort = relayServer.getListenAddress().getPort();
        // A user's certificate that names the backend, which the listener verifies and takes.
        SSLContext user = TunnelTls.agentContext(agentKey(USERS_CA, "user-notebooks",
                b -> b.addSubjectAltNameUri("urn:microproxy:backend:notebooks")), RELAY_TRUST);

        Socket s = dial(userPort, user);
        TunnelHandshake.writeRequest(s.getOutputStream(), "localhost", TunnelHandshake.PATH, "notebooks", null);
        TunnelHandshake.RefusedException refused = assertThrows(TunnelHandshake.RefusedException.class,
                () -> TunnelHandshake.readResponse(s.getInputStream()));
        assertEquals(401, refused.status(), "the user's certificate is no agent's credential");
        assertEquals(List.of("none"), peers, "the authenticator saw no peer certificate on the user listener");
        assertTrue(relay.registry().tunnels("notebooks").isEmpty());
        assertEquals(1, relay.failedUpgrades(TestSupport.LOOPBACK));

        // The same client with the backend's token is an agent there.
        Socket withToken = dial(userPort, user);
        TunnelHandshake.writeRequest(withToken.getOutputStream(), "localhost", TunnelHandshake.PATH, "notebooks",
                TOKEN);
        TunnelHandshake.readResponse(withToken.getInputStream());
        // And on the tunnel port an agents' CA certificate is one: its peer is the agent's.
        assertEquals(101, upgrade(relay, agentKey("notebooks"), "notebooks", null));
        assertEquals(List.of("none", "none", "CN=agent-notebooks,O=MicroProxy test"), peers);
    }
}
