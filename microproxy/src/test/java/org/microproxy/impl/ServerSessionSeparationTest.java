package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.AuthResult;
import org.microproxy.ChainedProxyAdapter;
import org.microproxy.ClientHello;
import org.microproxy.FlowContext;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;
import org.microproxy.MitmManager;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.TestBootstrap;
import org.microproxy.http.HttpRequest;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SslContexts;

/**
 * Whether a server can tell from resumed TLS sessions that two clients come through one proxy: it
 * can when they share a context, and not with a context per user, as docs/guides/mitm.md has it.
 */
class ServerSessionSeparationTest {

    private static final int PRE_SHARED_KEY = 41;

    private static CertificateAuthority proxyCa;
    private static CertificateAuthority originCa;

    /** Each connection's ClientHello, as the server got it. */
    private final List<ClientHello> hellos = new CopyOnWriteArrayList<>();
    private ServerSocket origin;
    /** The user of the connections made now (the JDK's client sends no Basic credentials with a CONNECT). */
    private volatile String user;
    private HttpProxyServer proxy;
    private HttpProxyServer chained;

    @BeforeAll
    static void authorities() {
        proxyCa = CertificateAuthority.generate("Separation Proxy CA");
        originCa = CertificateAuthority.generate("Separation Origin CA");
    }

    /** An HTTPS server that closes each connection after an answer, so that each request has its own. */
    @BeforeEach
    void startOrigin() throws IOException {
        origin = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        SSLContext tls = originCa.serverContext("localhost", "127.0.0.1");
        Thread.ofVirtual().start(() -> {
            while (!origin.isClosed()) {
                try {
                    Socket socket = origin.accept();
                    Thread.ofVirtual().start(() -> serve(socket, tls));
                } catch (IOException e) {
                    return;
                }
            }
        });
    }

    @AfterEach
    void stop() throws IOException {
        if (proxy != null) proxy.abort();
        if (chained != null) chained.abort();
        origin.close();
    }

    private void serve(Socket socket, SSLContext tls) {
        try (socket) {
            DataInputStream in = new DataInputStream(socket.getInputStream());
            byte[] header = in.readNBytes(5);
            byte[] hello = in.readNBytes((header[3] & 0xff) << 8 | header[4] & 0xff);
            hellos.add(TlsClientHello.parse(hello));
            ByteArrayOutputStream read = new ByteArrayOutputStream();
            read.write(header);
            read.write(hello);
            SSLSocket s = (SSLSocket) tls.getSocketFactory().createSocket(socket,
                    new ByteArrayInputStream(read.toByteArray()), true);
            s.setUseClientMode(false);
            InputStream request = s.getInputStream();
            StringBuilder head = new StringBuilder();
            while (head.indexOf("\r\n\r\n") < 0) {
                int b = request.read();
                if (b < 0) return;
                head.append((char) b);
            }
            s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().flush();
        } catch (IOException | TlsClientHello.Malformed e) {
            // the test misses the ClientHello or the answer
        }
    }

    /** Whether {@code hello} offers to resume a session: with a PSK, or before TLS 1.3 with a session ID. */
    private static boolean resumes(ClientHello hello) {
        // (The message's header, the version and the random come before the session ID's length.)
        return hello.extensionTypes().contains(PRE_SHARED_KEY)
                || !hello.versionNames().contains("TLSv1.3") && hello.raw()[4 + 2 + 32] != 0;
    }

    private void start(MitmManager manager, String version, boolean viaProxy) {
        HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withTlsProtocols(version)
                .withManInTheMiddle(manager).withProxyAuthenticator(new ProxyAuthenticator() {
                    @Override
                    public AuthResult authenticate(HttpRequest request, FlowContext flow) {
                        return AuthResult.accept(user);
                    }

                    @Override
                    public boolean authenticate(String name, String password) {
                        return false;
                    }
                });
        if (viaProxy) {
            chained = TestBootstrap.bootstrap().withPort(0).start();
            b.withChainProxyManager((request, chain, flow) -> chain.add(new ChainedProxyAdapter() {
                @Override
                public InetSocketAddress getChainedProxyAddress() {
                    return chained.getListenAddress();
                }
            }));
        }
        proxy = b.start();
    }

    /** Whether each user's connection to the server, one after the other, offered to resume a session. */
    private List<Boolean> resumed(boolean http2, String... users) throws Exception {
        List<Boolean> resumed = new ArrayList<>();
        for (String next : users) {
            user = next;
            try (HttpClient client = HttpClient.newBuilder().proxy(ProxySelector.of(proxy.getListenAddress()))
                    .version(http2 ? HttpClient.Version.HTTP_2 : HttpClient.Version.HTTP_1_1)
                    .sslContext(proxyCa.clientContext()).build()) {
                HttpResponse<String> response = client.send(java.net.http.HttpRequest.newBuilder(
                        URI.create("https://localhost:" + origin.getLocalPort() + "/")).timeout(Duration.ofSeconds(20)).build(),
                        HttpResponse.BodyHandlers.ofString());
                assertEquals("ok", response.body());
                assertEquals(http2 ? HttpClient.Version.HTTP_2 : HttpClient.Version.HTTP_1_1, response.version());
            }
            assertEquals(resumed.size() + 1, hellos.size(), "a connection per request");
            resumed.add(resumes(hellos.getLast()));
        }
        return resumed;
    }

    @ParameterizedTest
    @CsvSource({"TLSv1.3, false, false", "TLSv1.3, true, false", "TLSv1.3, false, true", "TLSv1.2, false, false"})
    void clientsThatShareAContextResumeEachOthersSessions(String version, boolean http2, boolean viaProxy) throws Exception {
        start(new CertificateAuthorityMitmManager(proxyCa, SslContexts.trusting(originCa.getCertificate())), version, viaProxy);
        assertEquals(List.of(false, true), resumed(http2, "alice", "bob"));
    }

    @ParameterizedTest
    @CsvSource({"TLSv1.3, false, false", "TLSv1.3, true, false", "TLSv1.3, false, true", "TLSv1.2, false, false"})
    void aContextPerUserKeepsTheirSessionsApart(String version, boolean http2, boolean viaProxy) throws Exception {
        start(new SessionsPerUser(proxyCa), version, viaProxy);
        assertEquals(List.of(false, false, true, true), resumed(http2, "alice", "bob", "alice", "bob"));
    }

    /** The manager of docs/guides/mitm.md, but for the servers it trusts. */
    private static final class SessionsPerUser extends CertificateAuthorityMitmManager {
        private final Map<String, SSLContext> contexts = new ConcurrentHashMap<>();

        SessionsPerUser(CertificateAuthority ca) {
            super(ca);
        }

        @Override
        public SSLContext serverSslContext(String host, int port, FlowContext flow) {
            String user = String.valueOf(flow.getClientDetails().getUserName());
            return contexts.computeIfAbsent(user, u -> SslContexts.trusting(originCa.getCertificate()));
        }
    }
}
