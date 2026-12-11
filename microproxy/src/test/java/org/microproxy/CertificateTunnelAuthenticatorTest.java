package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import org.junit.jupiter.api.Test;
import org.microproxy.tls.CertificateBuilder;
import org.microproxy.tls.SslContexts;

/**
 * {@link CertificateTunnelAuthenticator}'s name rules, {@link TunnelAuthenticator#anyOf}, and the
 * options that turn client certificates on ({@link RelayOptions.Builder#agentTrust}, {@link
 * AgentOptions.Builder#clientKeyMaterial}). The TLS itself is {@code impl.TunnelClientCertTest}'s.
 */
class CertificateTunnelAuthenticatorTest {

    private static final KeyPair CA_KEY = p384();
    private static final X509Certificate CA = sign(new CertificateBuilder().subject("agents CA", "MicroProxy test")
            .publicKey(CA_KEY.getPublic()).certificateAuthority(true), CA_KEY);
    private static final TunnelTokens TOKENS = TunnelTokens.parse("notebooks=n0tebooks-t0ken", "test");

    private static KeyPair p384() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp384r1"));
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static X509Certificate sign(CertificateBuilder b, KeyPair signer) {
        try {
            return b.sign(signer.getPrivate());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** An agent certificate with the common name {@code cn} (none when null) and what {@code names} adds. */
    private static X509Certificate cert(String cn, Consumer<CertificateBuilder> names) {
        CertificateBuilder b = new CertificateBuilder().subject(cn == null ? "agent" : cn, "MicroProxy test")
                .issuer(CA).publicKey(p384().getPublic()).extendedKeyUsage(false, true);
        names.accept(b);
        return sign(b, CA_KEY);
    }

    private static X509Certificate uri(String backend) {
        return cert("agent-1", b -> b.addSubjectAltNameUri(CertificateTunnelAuthenticator.URI_PREFIX + backend));
    }

    /** A TLS session whose verified peer is {@code certificate}, or with no peer when null. */
    private static SSLSession session(X509Certificate certificate) {
        return (SSLSession) Proxy.newProxyInstance(SSLSession.class.getClassLoader(), new Class<?>[] {SSLSession.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getPeerCertificates" -> {
                        if (certificate == null) throw new SSLPeerUnverifiedException("no peer certificate");
                        yield new Certificate[] {certificate, CA};
                    }
                    case "toString" -> "session";
                    case "hashCode" -> 0;
                    case "equals" -> proxy == args[0];
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }

    private static TunnelHello hello(String backend, X509Certificate certificate) {
        return hello(backend, null, certificate);
    }

    private static TunnelHello hello(String backend, String token, X509Certificate certificate) {
        return new TunnelHello(backend, token == null ? null : "Bearer " + token, new InetSocketAddress("127.0.0.1", 1),
                session(certificate));
    }

    // ---- name rules ---------------------------------------------------------------------------------

    @Test
    void aSanUriNamesTheBackendAndTheSubjectIsTheAgentId() {
        X509Certificate c = uri("notebooks");
        TunnelPrincipal p = CertificateTunnelAuthenticator.create().authenticate(hello("notebooks", c));
        assertEquals(new TunnelPrincipal("notebooks", "CN=agent-1,O=MicroProxy test"), p);
        // The URN's scheme and namespace are compared without regard to case, the name exactly.
        X509Certificate upper = cert("x", b -> b.addSubjectAltNameUri("URN:MicroProxy:Backend:notebooks"));
        assertEquals("notebooks", CertificateTunnelAuthenticator.create().authenticate(hello("notebooks", upper)).backend());
        X509Certificate upperName = cert("x", b -> b.addSubjectAltNameUri("urn:microproxy:backend:Notebooks"));
        assertNull(CertificateTunnelAuthenticator.create().authenticate(hello("notebooks", upperName)));
    }

    @Test
    void aCertificateForAnotherBackendIsThatBackendsAgentSoTheRelayAnswers403() {
        TunnelPrincipal p = CertificateTunnelAuthenticator.create().authenticate(hello("notebooks", uri("grafana")));
        assertEquals("grafana", p.backend());
        // A certificate naming several backends serves any of them.
        X509Certificate both = cert("x", b -> b.addSubjectAltNameUri("urn:microproxy:backend:grafana")
                .addSubjectAltNameUri("urn:microproxy:backend:notebooks"));
        assertEquals("notebooks", CertificateTunnelAuthenticator.create().authenticate(hello("notebooks", both)).backend());
        assertEquals("grafana", CertificateTunnelAuthenticator.create().authenticate(hello("grafana", both)).backend());
    }

    @Test
    void noCertificateNoBackendOrNoNameIsRefused() {
        CertificateTunnelAuthenticator a = CertificateTunnelAuthenticator.create();
        assertNull(a.authenticate(hello("notebooks", null)), "no peer certificate");
        assertNull(a.authenticate(new TunnelHello("notebooks", null, null, null)), "plaintext");
        assertNull(a.authenticate(hello(null, uri("notebooks"))), "no MicroProxy-Backend");
        assertNull(a.authenticate(hello("notebooks", cert("notebooks", b -> b.addSubjectAltName("notebooks")))),
                "a CN and a DNS name, neither of which counts by default");
        assertNull(a.authenticate(hello("notebooks", cert("x", b -> b.addSubjectAltNameUri("https://notebooks/")))));
        assertNull(a.authenticate(hello("notebooks", cert("x", b -> b.addSubjectAltNameUri("urn:microproxy:backend:")))));
        assertNull(a.authenticate(hello("notebooks", cert("x", b -> b.addSubjectAltNameUri("urn:microproxy:backend:a/b")))));
    }

    @Test
    void aDnsNameUnderTheSuffixNamesOneBackend() {
        CertificateTunnelAuthenticator a = CertificateTunnelAuthenticator.builder().dnsSuffix(".Agents.Example.com").build();
        assertEquals("agents.example.com", a.dnsSuffix());
        X509Certificate c = cert("x", b -> b.addSubjectAltName("NoteBooks.agents.example.COM"));
        assertEquals("notebooks", a.authenticate(hello("notebooks", c)).backend());
        assertEquals("notebooks", a.authenticate(hello("grafana", c)).backend(), "403 for another backend");
        assertNull(a.authenticate(hello("notebooks", cert("x", b -> b.addSubjectAltName("*.agents.example.com")))),
                "a wildcard names no backend");
        assertNull(a.authenticate(hello("notebooks", cert("x", b -> b.addSubjectAltName("x.notebooks.agents.example.com")))),
                "only one label counts");
        assertNull(a.authenticate(hello("notebooks", cert("x", b -> b.addSubjectAltName("notebooks.evil-agents.example.com")))));
        assertNull(a.authenticate(hello("notebooks", cert("x", b -> b.addSubjectAltName("agents.example.com")))));
        assertNull(a.authenticate(hello("notebooks", cert("x", b -> b.addSubjectAltName("notebooksagents.example.com")))));
        // Without a suffix no DNS name counts.
        assertNull(CertificateTunnelAuthenticator.create().authenticate(hello("notebooks", c)));
        assertThrows(IllegalArgumentException.class, () -> CertificateTunnelAuthenticator.builder().dnsSuffix("a..b"));
        assertThrows(IllegalArgumentException.class, () -> CertificateTunnelAuthenticator.builder().dnsSuffix("*.b"));
        assertThrows(IllegalArgumentException.class, () -> CertificateTunnelAuthenticator.builder().dnsSuffix(""));
    }

    @Test
    void aCommonNameCountsOnlyWhenEnabled() {
        X509Certificate cnOnly = cert("notebooks", b -> {});
        assertNull(CertificateTunnelAuthenticator.create().authenticate(hello("notebooks", cnOnly)));
        CertificateTunnelAuthenticator cn = CertificateTunnelAuthenticator.builder().matchCommonName(true).build();
        assertEquals(new TunnelPrincipal("notebooks", "CN=notebooks,O=MicroProxy test"),
                cn.authenticate(hello("notebooks", cnOnly)));
        assertEquals("notebooks", cn.authenticate(hello("grafana", cnOnly)).backend());
        assertNull(cn.authenticate(hello("notebooks", cert("NoteBooks", b -> {}))), "compared exactly");
        assertEquals(Set.of("notebooks"), cn.backends(cnOnly));
    }

    @Test
    void namesAreFoundInOrderUriThenDnsThenCommonName() {
        CertificateTunnelAuthenticator all = CertificateTunnelAuthenticator.builder().dnsSuffix("agents.test")
                .matchCommonName(true).build();
        X509Certificate c = cert("c", b -> b.addSubjectAltName("b.agents.test").addSubjectAltNameUri("urn:microproxy:backend:a"));
        assertEquals(List.of("a", "b", "c"), new ArrayList<>(all.backends(c)));
        assertEquals("a", all.authenticate(hello("zzz", c)).backend(), "the first one for another backend");
        assertTrue(all.toString().contains("agents.test"));
    }

    // ---- anyOf ------------------------------------------------------------------------------------------

    @Test
    void anyOfAcceptsATokenOrACertificate() {
        TunnelAuthenticator any = TunnelAuthenticator.anyOf(TOKENS, CertificateTunnelAuthenticator.create());
        assertEquals("test#1", any.authenticate(hello("notebooks", "n0tebooks-t0ken", null)).agentId());
        assertEquals("CN=agent-1,O=MicroProxy test", any.authenticate(hello("notebooks", uri("notebooks"))).agentId());
        assertEquals("CN=agent-1,O=MicroProxy test",
                any.authenticate(hello("notebooks", "wr0ng", uri("notebooks"))).agentId(), "a wrong token, a good certificate");
        assertNull(any.authenticate(hello("notebooks", "wr0ng", null)));
    }

    @Test
    void anyOfPrefersAPrincipalForTheBackendAskedForAndStopsThere() {
        AtomicInteger asked = new AtomicInteger();
        TunnelAuthenticator other = h -> new TunnelPrincipal("grafana", "o");
        TunnelAuthenticator right = h -> new TunnelPrincipal(h.backend(), "r");
        TunnelAuthenticator counting = h -> {
            asked.incrementAndGet();
            return null;
        };
        assertEquals("r", TunnelAuthenticator.anyOf(other, right, counting).authenticate(hello("notebooks", null)).agentId());
        assertEquals(0, asked.get());
        assertEquals("o", TunnelAuthenticator.anyOf(counting, other, h -> null).authenticate(hello("notebooks", null)).agentId());
        assertEquals(1, asked.get());
    }

    @Test
    void anyOfThrowsTheFirstFailureOnlyWhenNoneAccepts() {
        RuntimeException first = new IllegalStateException("first");
        RuntimeException second = new IllegalStateException("second");
        TunnelAuthenticator fails1 = h -> {
            throw first;
        };
        TunnelAuthenticator fails2 = h -> {
            throw second;
        };
        TunnelAuthenticator ok = h -> new TunnelPrincipal(h.backend(), "ok");
        assertEquals("ok", TunnelAuthenticator.anyOf(fails1, ok).authenticate(hello("notebooks", null)).agentId());
        RuntimeException thrown = assertThrows(RuntimeException.class,
                () -> TunnelAuthenticator.anyOf(fails1, h -> null, fails2, fails1).authenticate(hello("notebooks", null)));
        assertSame(first, thrown);
        assertEquals(List.of(second), List.of(thrown.getSuppressed()));
        assertEquals("grafana", TunnelAuthenticator.anyOf(fails1, h -> new TunnelPrincipal("grafana", "g"))
                .authenticate(hello("notebooks", null)).backend());
        assertThrows(IllegalArgumentException.class, TunnelAuthenticator::anyOf);
        assertThrows(NullPointerException.class, () -> TunnelAuthenticator.anyOf(TOKENS, null));
    }

    // ---- options ------------------------------------------------------------------------------------------

    @Test
    void agentTrustNeedsATunnelPortAndACertificateAuthenticatorNeedsAgentTrust() {
        RelayOptions.Builder certs = RelayOptions.builder().authenticator(CertificateTunnelAuthenticator.create());
        IllegalStateException e = assertThrows(IllegalStateException.class, certs::build);
        assertTrue(e.getMessage().contains("agentTrust"), e.getMessage());
        assertThrows(IllegalStateException.class, () -> RelayOptions.builder()
                .authenticator(TunnelAuthenticator.anyOf(TOKENS, CertificateTunnelAuthenticator.create())).tunnelPort(0).build());
        e = assertThrows(IllegalStateException.class, () -> certs.agentTrust(List.of(CA)).build());
        assertTrue(e.getMessage().contains("tunnelPort"), e.getMessage());

        RelayOptions only = certs.agentTrust(List.of(CA)).tunnelPort(0).build();
        assertEquals(List.of(CA), only.agentTrust());
        assertTrue(only.agentCertificateRequired());
        assertTrue(only.toString().contains("agentTrust=[CN=agents CA"), only.toString());
        assertEquals(List.of(CA), only.toBuilder().build().agentTrust());
        assertTrue(only.toBuilder().authenticator(TunnelAuthenticator.anyOf(CertificateTunnelAuthenticator.create(),
                CertificateTunnelAuthenticator.builder().matchCommonName(true).build())).build().agentCertificateRequired());
        assertFalse(only.toBuilder().authenticator(TunnelAuthenticator.anyOf(TOKENS, CertificateTunnelAuthenticator.create()))
                .build().agentCertificateRequired(), "a token is another way in");
        assertFalse(only.toBuilder().authenticator(TOKENS).build().agentCertificateRequired());

        RelayOptions none = RelayOptions.builder().authenticator(TOKENS).build();
        assertEquals(List.of(), none.agentTrust());
        assertFalse(none.agentCertificateRequired());
        assertFalse(none.toString().contains("agentTrust"));
        assertThrows(NullPointerException.class, () -> RelayOptions.builder().agentTrust(null));
    }

    @Test
    void anAgentsClientCertificateNeedsTrustThatCanBeRead() throws Exception {
        KeyPair key = p384();
        X509Certificate leaf = sign(new CertificateBuilder().subject("agent", null).issuer(CA).publicKey(key.getPublic())
                .extendedKeyUsage(false, true).addSubjectAltNameUri("urn:microproxy:backend:notebooks"), CA_KEY);
        KeyMaterial material = new KeyMaterial(List.of(leaf, CA), key.getPrivate());
        AgentOptions.Builder b = AgentOptions.builder().relay(URI.create("https://relay.test")).backend("notebooks")
                .clientKeyMaterial(material);
        assertSame(material, b.build().clientKeyMaterial(), "the JVM's default trust");
        assertSame(material, b.trust(SslContexts.trusting(CA)).build().clientKeyMaterial());
        assertSame(material, b.build().toBuilder().build().clientKeyMaterial());
        assertTrue(b.build().toString().contains("clientCertificate=CN=agent"), b.build().toString());
        SSLContext unknown = SSLContext.getInstance("TLS");
        unknown.init(null, null, null);
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> b.trust(unknown).build());
        assertTrue(e.getMessage().contains("clientKeyMaterial"), e.getMessage());
        // Without a client certificate, any context will do, as before.
        assertSame(unknown, b.clientKeyMaterial(null).trust(unknown).build().trust());
    }

    @Test
    void theCertificateBuilderWritesUriNamesAndClientAuth() throws Exception {
        X509Certificate c = uri("notebooks");
        assertEquals(List.of("1.3.6.1.5.5.7.3.2"), c.getExtendedKeyUsage());
        assertTrue(c.getSubjectAlternativeNames().contains(List.of(6, "urn:microproxy:backend:notebooks")));
        X509Certificate server = sign(new CertificateBuilder().issuer(CA).publicKey(p384().getPublic()), CA_KEY);
        assertEquals(List.of("1.3.6.1.5.5.7.3.1"), server.getExtendedKeyUsage(), "serverAuth by default, as before");
        assertThrows(IllegalArgumentException.class, () -> new CertificateBuilder().extendedKeyUsage(false, false));
        assertThrows(IllegalArgumentException.class, () -> new CertificateBuilder().addSubjectAltNameUri("urn:é"));
    }
}
