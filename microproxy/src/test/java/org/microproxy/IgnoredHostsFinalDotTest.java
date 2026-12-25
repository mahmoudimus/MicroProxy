package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.sun.net.httpserver.HttpsServer;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/** Ignore and allow rules take {@code name.} for {@code name}: one server, with or without its final dot. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class IgnoredHostsFinalDotTest {

    private static final CertificateAuthority serverCa = CertificateAuthority.generate("Final Dot Server CA");
    private static final CertificateAuthority proxyCa = CertificateAuthority.generate("Final Dot Proxy CA");
    private static final String TUNNELLED = issuer(serverCa);
    private static final String INTERCEPTED = issuer(proxyCa);

    private final ChainTestSupport.Proxies proxies = new ChainTestSupport.Proxies();
    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final List<String> resolved = new CopyOnWriteArrayList<>();
    private final HttpsServer server = TestSupport.httpsOrigin(serverCa.serverContext("name.example"), TestSupport.echo());
    private final int port = server.getAddress().getPort();

    @AfterEach
    void tearDown() throws Exception {
        proxies.close();
        for (AutoCloseable c : closeables.reversed()) c.close();
        server.stop(0);
    }

    private static String issuer(CertificateAuthority ca) {
        return ca.getCertificate().getSubjectX500Principal().getName();
    }

    private <T extends AutoCloseable> T closing(T c) {
        closeables.add(c);
        return c;
    }

    /** How the {@code CONNECT} comes. */
    enum Way {
        HTTP1, HTTP2, HTTP3,
        /** Inside a session, for the server the client takes for its proxy: no rule leaves that closed. */
        FORWARDED
    }

    private HttpProxyServerBootstrap bootstrap() {
        return TestBootstrap.bootstrap().withServerResolver((host, p) -> {
            resolved.add(host);
            return new InetSocketAddress(TestSupport.LOOPBACK, p);
        });
    }

    /** Whose certificate a client that sends no SNI sees behind a {@code CONNECT} to {@code host}. */
    private String issuer(Way way, HttpProxyServerBootstrap rules, String host) throws Exception {
        String target = host + ":" + port;
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
        rules.withManInTheMiddle(new CertificateAuthorityMitmManager(proxyCa, serverCa.clientContext()));
        if (way == Way.HTTP2) rules.withHttp2Cleartext(true);
        if (way == Way.HTTP3) rules.withSslContextSource(listener).withHttp3(true);
        HttpProxyServer proxy = proxies.start(rules);
        Socket tunnel = switch (way) {
            case HTTP1 -> connected(closing(ChainTestSupport.open(proxy.getListenAddress())), target);
            case FORWARDED -> {
                HttpProxyServer corp = proxies.start(bootstrap());
                Socket s = closing(ChainTestSupport.open(proxy.getListenAddress()));
                yield connected(connected(s, "127.0.0.1:" + corp.getListenAddress().getPort()), target);
            }
            case HTTP2 -> {
                H2StreamClient c = closing(H2StreamClient.cleartext(proxy.getListenAddress(), "unused:1"));
                H2StreamClient.Stream stream = c.open(H2StreamClient.connect(target), false);
                assertEquals(200, stream.status());
                yield stream.asSocket();
            }
            case HTTP3 -> {
                H3TestClient c = closing(H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                        proxy.getListenAddress().getPort()), "localhost", listener.getCertificate()));
                H3TestClient.Tunnel stream = c.open(H3TestClient.connect(target));
                assertEquals(200, stream.status);
                yield stream.asSocket();
            }
        };
        try (SSLSocket tls = (SSLSocket) trustingBoth().getSocketFactory()
                .createSocket(tunnel, "127.0.0.1", port, true)) {
            tls.startHandshake();
            return TlsHellos.issuer(tls);
        }
    }

    /** Trusts either CA, to see who answered. */
    private static SSLContext trustingBoth() throws Exception {
        KeyStore anchors = KeyStore.getInstance("PKCS12");
        anchors.load(null, null);
        anchors.setCertificateEntry("proxy", proxyCa.getCertificate());
        anchors.setCertificateEntry("server", serverCa.getCertificate());
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(anchors);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        return context;
    }

    private static Socket connected(Socket s, String target) throws Exception {
        assertEquals(200, ChainTestSupport.status(ChainTestSupport.connect(s, target)));
        return s;
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void anIgnoredNameIsTunnelledWithItsDotToo(Way way) throws Exception {
        String closed = way == Way.FORWARDED ? INTERCEPTED : TUNNELLED;
        String rule = "^name\\.example:" + port + "$";
        assertEquals(closed, issuer(way, bootstrap().withIgnoreHosts(rule), "name.example"));
        resolved.clear();
        assertEquals(closed, issuer(way, bootstrap().withIgnoreHosts(rule), "NAME.example."));
        // (The connection is to the name as it was given.)
        assertEquals(List.of("NAME.example."), resolved.stream().filter(h -> h.startsWith("NAME")).distinct().toList());
        assertEquals(INTERCEPTED, issuer(way, bootstrap().withIgnoreHosts(rule), "other.example."));
        // A rule for every name but one.
        String others = "^(?!name\\.example:)(?!127\\.)";
        assertEquals(INTERCEPTED, issuer(way, bootstrap().withIgnoreHosts(others), "name.example"));
        assertEquals(INTERCEPTED, issuer(way, bootstrap().withIgnoreHosts(others), "name.example."));
    }

    @ParameterizedTest
    @EnumSource(Way.class)
    void anAllowedNameIsInterceptedWithItsDotToo(Way way) throws Exception {
        String[] rules = {"^name\\.example:", "^127\\."};
        assertEquals(INTERCEPTED, issuer(way, bootstrap().withAllowHosts(rules), "name.example"));
        assertEquals(INTERCEPTED, issuer(way, bootstrap().withAllowHosts(rules), "name.example."));
        assertEquals(way == Way.FORWARDED ? INTERCEPTED : TUNNELLED, issuer(way, bootstrap().withAllowHosts(rules), "other.example."));
    }
}
