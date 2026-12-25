package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.mahmoudimus.quic.tls.BrowserProfiles;
import io.github.mahmoudimus.quic.tls.ClientSessionMemoryCache;
import io.github.mahmoudimus.quic.tls.FingerprintSslContext;
import java.io.IOException;
import java.math.BigInteger;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509KeyManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.microproxy.TestSupport;
import org.microproxy.tls.BrowserProfile;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.SslContexts;

/**
 * A TLS session with a server over TCP that is resumed is checked as a new one is: by the trust and
 * the name of the connection that resumes it. A resumed session shows no certificate. With the JDK's
 * TLS client and with the one of browser profiles; the server's authority is one that only LAX takes.
 */
@Timeout(60)
class TlsSessionTrustTest {

    private static final CertificateAuthority ORIGIN_CA = CertificateAuthority.generate("Sessions Origin CA");
    private static final CertificateAuthority OTHER_CA = CertificateAuthority.generate("Sessions Other CA");

    private enum Client { JDK, BROWSER }

    /**
     * How often the server's key was read to sign with, which a handshake that resumes a session does
     * not do. (That the server asks its key manager for the key says nothing: from JDK 25 on it does
     * so for a ticket too.)
     */
    private final AtomicInteger signed = new AtomicInteger();
    private final AtomicInteger answered = new AtomicInteger();
    private volatile String version;
    private TestSupport.RawServer server;

    @BeforeEach
    void start() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keys = g.generateKeyPair();
        X509Certificate leaf = ORIGIN_CA.issue(keys.getPublic(), List.of("bank.test"));
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] {new X509KeyManager() {
            @Override
            public String[] getClientAliases(String type, Principal[] issuers) {
                return null;
            }

            @Override
            public String chooseClientAlias(String[] types, Principal[] issuers, Socket socket) {
                return null;
            }

            @Override
            public String[] getServerAliases(String type, Principal[] issuers) {
                return new String[] {"key"};
            }

            @Override
            public String chooseServerAlias(String type, Principal[] issuers, Socket socket) {
                return type.startsWith("EC") ? "key" : null;
            }

            @Override
            public X509Certificate[] getCertificateChain(String alias) {
                return new X509Certificate[] {leaf, ORIGIN_CA.getCertificate()};
            }

            @Override
            public PrivateKey getPrivateKey(String alias) {
                return new Counted((ECPrivateKey) keys.getPrivate(), signed);
            }
        }}, null, null);
        server = TestSupport.rawServer(s -> {
            SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(s, null, s.getPort(), true);
            tls.setUseClientMode(false);
            tls.setEnabledProtocols(new String[] {version});
            // (One whose client went away after the handshake sent no request.)
            if (!TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n").endsWith("\r\n\r\n")) return;
            answered.incrementAndGet();
            TestSupport.write(tls.getOutputStream(), "ok\r\n\r\n");
            tls.getInputStream().readAllBytes();
        });
    }

    @AfterEach
    void stop() throws IOException {
        server.close();
    }

    private static SSLContext context(Client client, SSLContext trust) {
        return client == Client.JDK ? trust
                : BrowserProfile.chrome156().sslContext(SslContexts.trustManagerOf(trust));
    }

    /** One exchange on a connection of its own. */
    private void exchange(SSLContext context, String host, String serverName, Consumer<SSLSocket> configurer)
            throws IOException {
        try (Socket plain = new Socket(server.address().getAddress(), server.port())) {
            SSLSocket tls = Tls.clientHandshake(context, plain, host, server.port(), serverName, true, null, configurer,
                    Duration.ofSeconds(20), new TlsLog.Peer("", "server", host));
            TestSupport.write(tls.getOutputStream(), "GET\r\n\r\n");
            assertEquals("ok\r\n\r\n", TestSupport.readUntil(tls.getInputStream(), "\r\n\r\n"));
            tls.close();
        }
    }

    private void exchange(SSLContext context) throws IOException {
        exchange(context, "bank.test", "bank.test", null);
    }

    private void assertRefused(SSLContext context, String host, String serverName) {
        int before = answered.get();
        IOException e = assertThrows(IOException.class, () -> exchange(context, host, serverName, null));
        assertInstanceOf(SSLException.class, e, "refused for something else");
        assertEquals(before, answered.get(), "a request went to a server that is not trusted");
    }

    /** A key that counts how often it is read. */
    private record Counted(ECPrivateKey key, AtomicInteger reads) implements ECPrivateKey {
        @Override
        public BigInteger getS() {
            reads.incrementAndGet();
            return key.getS();
        }

        @Override
        public byte[] getEncoded() {
            reads.incrementAndGet();
            return key.getEncoded();
        }

        @Override
        public ECParameterSpec getParams() {
            return key.getParams();
        }

        @Override
        public String getAlgorithm() {
            return key.getAlgorithm();
        }

        @Override
        public String getFormat() {
            return key.getFormat();
        }
    }

    /** An exchange of its own whose handshake resumes a session, or not. */
    private void assertResumes(boolean resumes, SSLContext context, String serverName) throws IOException {
        int before = signed.get();
        exchange(context, "bank.test", serverName, null);
        assertEquals(resumes, signed.get() == before, "resumed a session");
    }

    /** So that the other tests say something: a connection with the same context does resume. */
    @ParameterizedTest
    @CsvSource({"JDK,TLSv1.3", "JDK,TLSv1.2", "BROWSER,TLSv1.3", "BROWSER,TLSv1.2"})
    void theSameTrustResumes(Client client, String version) throws Exception {
        this.version = version;
        SSLContext context = context(client, SslContexts.trusting(ORIGIN_CA.getCertificate()));
        assertResumes(false, context, "bank.test");
        assertResumes(true, context, "bank.test");
        // Another trust gets none of it, though it takes the server too.
        assertResumes(false, context(client, SslContexts.trusting(ORIGIN_CA.getCertificate())), "bank.test");
    }

    @ParameterizedTest
    @CsvSource({"JDK,TLSv1.3", "JDK,TLSv1.2", "BROWSER,TLSv1.3", "BROWSER,TLSv1.2"})
    void aStrictClientAfterALaxOne(Client client, String version) throws Exception {
        this.version = version;
        exchange(context(client, SslContexts.trustAll()));
        assertRefused(context(client, SslContexts.trusting(OTHER_CA.getCertificate())), "bank.test", "bank.test");
        assertEquals(1, answered.get());
    }

    /** One context, one server name sent: the certificate is not for the other name it is checked for. */
    @ParameterizedTest
    @CsvSource({"JDK,TLSv1.3", "JDK,TLSv1.2", "BROWSER,TLSv1.3", "BROWSER,TLSv1.2"})
    void anotherVerificationName(Client client, String version) throws Exception {
        this.version = version;
        SSLContext context = context(client, SslContexts.trusting(ORIGIN_CA.getCertificate()));
        exchange(context);
        assertRefused(context, "other.test", "bank.test");
    }

    /** The name sent may be another than the one checked, which alone the certificate is for: on a new session and a resumed one. */
    @ParameterizedTest
    @CsvSource({"JDK,TLSv1.3", "JDK,TLSv1.2", "BROWSER,TLSv1.3", "BROWSER,TLSv1.2"})
    void anotherServerNameThanTheOneChecked(Client client, String version) throws Exception {
        this.version = version;
        SSLContext context = context(client, SslContexts.trusting(ORIGIN_CA.getCertificate()));
        assertResumes(false, context, "front.test");
        assertResumes(true, context, "front.test");
    }

    /** One context, whose first connection checked no name (a manager may turn that off for a socket). */
    @ParameterizedTest
    @CsvSource({"JDK,TLSv1.3", "JDK,TLSv1.2", "BROWSER,TLSv1.3", "BROWSER,TLSv1.2"})
    void aCheckedNameAfterAnUncheckedOne(Client client, String version) throws Exception {
        this.version = version;
        SSLContext context = context(client, SslContexts.trusting(ORIGIN_CA.getCertificate()));
        exchange(context, "other.test", "other.test", socket -> {
            SSLParameters params = socket.getSSLParameters();
            // (The JDK's sockets take null for no change.)
            params.setEndpointIdentificationAlgorithm(client == Client.JDK ? "" : null);
            socket.setSSLParameters(params);
        });
        assertRefused(context, "other.test", "other.test");
    }

    /** Even with one store of tickets for both: a ticket is used only if its certificate passes now. */
    @ParameterizedTest
    @CsvSource("TLSv1.3")
    void aTicketFromACommonStore(String version) throws Exception {
        this.version = version;
        ClientSessionMemoryCache common = new ClientSessionMemoryCache();
        SSLContext lax = FingerprintSslContext.builder(BrowserProfiles.chrome156()).sessions(common)
                .trustManager(SslContexts.trustManagerOf(SslContexts.trustAll())).build();
        SSLContext strict = FingerprintSslContext.builder(BrowserProfiles.chrome156()).sessions(common)
                .trustManager(SslContexts.trustManagerOf(SslContexts.trusting(OTHER_CA.getCertificate()))).build();
        exchange(lax);
        assertEquals(true, common.size("bank.test:" + server.port()) > 0);
        assertRefused(strict, "bank.test", "bank.test");
    }
}
