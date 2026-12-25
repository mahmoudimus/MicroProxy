package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.quic.tls.SignatureScheme;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateBuilder;
import org.microproxy.tls.CertificateFiles;
import org.microproxy.tls.SelfSignedSslContextSource;
import org.microproxy.tls.SslContexts;

/**
 * The certificates of the TLS listener and of HTTP/3 as files, from the command line and a
 * properties file: PEM and key stores, several by server name, renewed while the proxy runs, and
 * the CA that clients' certificates must come from.
 */
class ListenerCertificatesTest {

    private static final CertificateAuthority CA = CertificateAuthority.generate("servers CA");
    private static final CertificateAuthority CLIENTS = CertificateAuthority.generate("clients CA");

    @TempDir
    private Path dir;
    private HttpServer origin;
    private HttpProxyServer proxy;

    /** A certificate and its key, and the same as PEM. */
    private record Leaf(X509Certificate certificate, KeyPair key, CertificateAuthority issuer) {
        BigInteger serial() {
            return certificate.getSerialNumber();
        }

        String chainPem() throws Exception {
            return pem("CERTIFICATE", certificate.getEncoded()) + pem("CERTIFICATE", issuer.getCertificate().getEncoded());
        }

        String keyPem() {
            return pem("PRIVATE KEY", key.getPrivate().getEncoded());
        }
    }

    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
                + "\n-----END " + label + "-----\n";
    }

    private static Leaf leaf(CertificateAuthority ca, String algorithm, int days, String... names) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(algorithm);
        g.initialize(algorithm.equals("RSA") ? 2048 : 256);
        KeyPair key = g.generateKeyPair();
        // (An hour more than whole days, so that the days left stay the same while the test runs.)
        CertificateBuilder b = new CertificateBuilder().subject(names[0], "MicroProxy test").issuer(ca.getCertificate())
                .publicKey(key.getPublic()).extendedKeyUsage(true, true)
                .validity(Instant.now().minus(Duration.ofDays(400)), Instant.now().plus(Duration.ofDays(days)).plus(Duration.ofHours(1)));
        for (String name : names) b.addSubjectAltName(name);
        return new Leaf(b.sign(ca.getPrivateKey()), key, ca);
    }

    private static Leaf leaf(String... names) throws Exception {
        return leaf(CA, "EC", 90, names);
    }

    /** Writes {@code leaf} as {@code name.pem} and {@code name.key}, and gives the flags that name them. */
    private List<String> files(String name, Leaf leaf) throws Exception {
        write(name, leaf);
        return List.of("--listener-cert", dir.resolve(name + ".pem").toString(), "--listener-key", dir.resolve(name + ".key").toString());
    }

    private void write(String name, Leaf leaf) throws Exception {
        replace(name + ".key", leaf.keyPem());
        replace(name + ".pem", leaf.chainPem());
    }

    /** Puts {@code text} in place of a file by an atomic rename. */
    private void replace(String name, String text) throws IOException {
        Path next = Files.writeString(dir.resolve(name + ".next"), text);
        Files.move(next, dir.resolve(name), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    @BeforeEach
    void setUp() {
        origin = TestSupport.origin(TestSupport.fixed(200, "served"));
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
        origin.stop(0);
    }

    /** A reverse proxy with an admin listener and HTTP/3, started with these options too. */
    @SafeVarargs
    private void start(List<String>... options) throws IOException {
        List<String> args = new ArrayList<>(List.of("--port", "0", "--admin-port", "0", "--http3",
                "--reverse", "http://127.0.0.1:" + origin.getAddress().getPort()));
        Stream.of(options).forEach(args::addAll);
        launch(args);
    }

    private void launch(List<String> args) throws IOException {
        proxy = Launcher.start(TestBootstrap.permissive(args.toArray(String[]::new)),
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
    }

    /** A TLS connection to the listener asking for {@code name}, or for none when it is null. */
    private SSLSocket connect(SSLContext context, String name, String... suites) throws IOException {
        Socket plain = RawProxyClient.open(proxy.getListenAddress());
        try {
            SSLSocket tls = (SSLSocket) context.getSocketFactory().createSocket(plain, "127.0.0.1",
                    proxy.getListenAddress().getPort(), true);
            SSLParameters params = tls.getSSLParameters();
            if (name != null) params.setServerNames(List.of(new SNIHostName(name)));
            if (suites.length > 0) {
                params.setProtocols(new String[] {"TLSv1.2"});
                params.setCipherSuites(suites);
            }
            tls.setSSLParameters(params);
            tls.startHandshake();
            return tls;
        } catch (IOException | RuntimeException e) {
            plain.close();
            throw e;
        }
    }

    private static BigInteger serial(SSLSocket tls) throws IOException {
        return ((X509Certificate) tls.getSession().getPeerCertificates()[0]).getSerialNumber();
    }

    /** The serial number of the certificate that a client over TCP gets for {@code name}. */
    private BigInteger overTcp(String name, String... suites) throws IOException {
        try (SSLSocket tls = connect(SslContexts.trustAll(), name, suites)) {
            assertEquals("served", get(tls));
            return serial(tls);
        }
    }

    private static String get(SSLSocket tls) throws IOException {
        return get(tls, "x");
    }

    private static String get(SSLSocket tls, String host) throws IOException {
        return RawProxyClient.exchange(tls, "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n").body();
    }

    private H3TestClient http3(String name) throws IOException {
        return H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort()), name, null);
    }

    private static void assumePosix() {
        assumeTrue(java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"), "POSIX modes");
    }

    private void assumeLinks() throws IOException {
        Path link = dir.resolve("a link");
        try {
            Files.deleteIfExists(link);
            Files.createSymbolicLink(link, Path.of("nowhere"));
        } catch (IOException | UnsupportedOperationException e) {
            assumeTrue(false, "symbolic links: " + e);
        }
        Files.delete(link);
    }

    private HttpResponse<String> admin(String method, String path) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"
                + proxy.getAdminAddress().getPort() + path)).method(method, HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    /** The stat whose name ends in {@code name}. */
    private long stat(String name) throws Exception {
        return admin("GET", "/stats").body().lines().filter(l -> l.contains(name + ": ")).findFirst()
                .map(l -> Long.parseLong(l.substring(l.lastIndexOf(' ') + 1))).orElseThrow(() -> new AssertionError("no stat " + name));
    }

    private void eventuallyOverTcp(Leaf leaf) {
        TestSupport.eventually("the renewed certificate", () -> {
            try {
                return overTcp("a.test").equals(leaf.serial());
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        });
    }

    @Test
    void theServerNameChoosesTheCertificateMoreExactFirst() throws Exception {
        Leaf first = leaf("first.test");
        Leaf wildcard = leaf("*.w.test");
        Leaf exact = leaf("exact.w.test", "Other.test");
        start(files("first", first), files("wildcard", wildcard), files("exact", exact));
        for (Object[] c : new Object[][] {{"first.test", first}, {"any.w.test", wildcard}, {"exact.w.test", exact},
            {"EXACT.w.test", exact}, {"other.test", exact}, {"two.labels.w.test", first}, {"w.test", first}, {"none.test", first}}) {
            assertEquals(((Leaf) c[1]).serial(), overTcp((String) c[0]), "TLS for " + c[0]);
            assertEquals(((Leaf) c[1]).serial(), overHttp3((String) c[0]), "HTTP/3 for " + c[0]);
        }
        assertEquals(first.serial(), overTcp(null), "without a server name");
    }

    @Test
    void withoutACertificateForTheNameTheHandshakeIsRefusedWhenAsked() throws Exception {
        Leaf a = leaf("a.test");
        start(files("a", a), List.of("--listener-require-sni-match"));
        assertEquals(a.serial(), overTcp("a.test"));
        assertEquals(a.serial(), overHttp3("a.test"));
        assertThrows(IOException.class, () -> overTcp("b.test"));
        assertThrows(IOException.class, () -> overTcp(null));
        IOException e = assertThrows(IOException.class, () -> overHttp3("b.test"));
        assertTrue(e.toString().contains("unrecognized_name"), e.toString());
    }

    @Test
    void theKeyTypeIsChosenAmongTheCertificatesOfTheNameOnly() throws Exception {
        Leaf ec = leaf("both.test");
        Leaf rsa = leaf(CA, "RSA", 90, "both.test");
        Leaf onlyRsa = leaf(CA, "RSA", 90, "rsa.test");
        start(files("ec", ec), files("rsa", rsa), files("onlyrsa", onlyRsa));
        assertEquals(ec.serial(), overTcp("both.test", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"));
        assertEquals(rsa.serial(), overTcp("both.test", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        assertEquals(rsa.serial(), overTcp(null, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), "the default has both too");
        assertEquals(onlyRsa.serial(), overTcp("rsa.test"), "the first certificate's EC key is another name's");
        assertEquals(onlyRsa.serial(), overHttp3("rsa.test"));
        assertThrows(IOException.class, () -> overTcp("rsa.test", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"));
    }

    /** Over HTTP/3 too, whichever of the two is given first. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void anHttp3ClientGetsTheCertificateItCanCheck(boolean ecFirst) throws Exception {
        Leaf ec = leaf("both.test");
        Leaf rsa = leaf(CA, "RSA", 90, "both.test");
        Leaf other = leaf("ec.test");
        if (ecFirst) start(files("ec", ec), files("rsa", rsa), files("other", other));
        else start(files("rsa", rsa), files("ec", ec), files("other", other));
        assertEquals(rsa.serial(), overHttp3("both.test", SignatureScheme.RSA_PSS_RSAE_SHA256));
        assertEquals(ec.serial(), overHttp3("both.test", SignatureScheme.ECDSA_SECP256R1_SHA256));
        assertEquals((ecFirst ? ec : rsa).serial(), overHttp3("both.test"));
        // None that it can check, not one of another name.
        IOException e = assertThrows(IOException.class, () -> overHttp3("ec.test", SignatureScheme.RSA_PSS_RSAE_SHA256));
        assertTrue(e.toString().contains("handshake_failure"), e.toString());
    }

    private BigInteger overHttp3(String name, SignatureScheme... signatures) throws Exception {
        H3TestClient.Options options = new H3TestClient.Options();
        if (signatures.length > 0) options.signatures = signatures;
        try (H3TestClient client = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), name, null, options)) {
            assertEquals("served", client.get("/").text());
            return client.quic.peerCertificates().getFirst().getSerialNumber();
        }
    }

    /** The requests in a tunnel that is a stream are those of the client whose connection it is on. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void filtersSeeTheClientsCertificateInsideAConnectStream(boolean http3) throws Exception {
        write("a", leaf("localhost"));
        Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
        List<String> seen = new CopyOnWriteArrayList<>();
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp3(true).withSslContextSource(CertificateFiles.builder()
                        .pem(dir.resolve("a.pem"), dir.resolve("a.key")).clientCa(dir.resolve("clients.pem")).build())
                .withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(CA, SslContexts.trustAll()))
                .withFiltersSource((request, flow) -> {
                    X509Certificate c = flow.getClientCertificate();
                    seen.add(request.method() + " " + (c == null ? "-" : c.getSerialNumber()));
                    return new HttpFiltersAdapter(request, flow);
                }).start();
        com.sun.net.httpserver.HttpsServer secure = TestSupport.httpsOrigin(new SelfSignedSslContextSource().getSslContext(),
                TestSupport.fixed(200, "secret"));
        int port = secure.getAddress().getPort();
        List<String> expected = new ArrayList<>();
        try {
            // Two clients, one after the other.
            for (Leaf client : List.of(leaf(CLIENTS, "EC", 90, "one.test"), leaf(CLIENTS, "EC", 90, "two.test"))) {
                KeyMaterial key = new KeyMaterial(List.of(client.certificate()), client.key().getPrivate());
                H3TestClient.Options options = new H3TestClient.Options();
                options.certificate = key;
                InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
                if (http3) {
                    try (H3TestClient h3 = H3TestClient.connect(address, "localhost", null, options)) {
                        H3TestClient.Tunnel tunnel = h3.open(H3TestClient.connect("localhost:" + port));
                        assertEquals(200, tunnel.status);
                        assertEquals("secret", get(RawProxyClient.tls(tunnel.asSocket(), SslContexts.trustAll(), "localhost", port),
                                "localhost:" + port));
                    }
                } else {
                    try (H2StreamClient h2 = H2StreamClient.tls(address, client(client), "localhost:" + port)) {
                        H2StreamClient.Stream tunnel = h2.open(H2StreamClient.connect("localhost:" + port), false);
                        assertEquals(200, tunnel.status());
                        assertEquals("secret", get(RawProxyClient.tls(tunnel.asSocket(), SslContexts.trustAll(), "localhost", port),
                                "localhost:" + port));
                    }
                }
                expected.addAll(List.of("CONNECT " + client.serial(), "GET " + client.serial()));
            }
        } finally {
            secure.stop(0);
        }
        assertEquals(expected, seen);
    }

    /**
     * What a client showed the listener stays there: a chained proxy that asks for a certificate gets
     * none, and neither it nor the server behind it a header that names one.
     */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aChainedProxyAndTheServerLearnNothingOfTheClientsCertificate(boolean reverse) throws Exception {
        origin.stop(0);
        origin = TestSupport.origin(TestSupport.echo());
        SelfSignedSslContextSource own = new SelfSignedSslContextSource(true);
        List<String> shown = new CopyOnWriteArrayList<>();
        HttpProxyServer chained = TestBootstrap.bootstrap().withPort(0).withSslContextSource(new SslContextSource() {
            @Override
            public SSLContext getSslContext() {
                return own.getSslContext();
            }

            @Override
            public void configure(SSLSocket socket, boolean clientMode) {
                socket.setWantClientAuth(true);
            }
        }).withFiltersSource((request, flow) -> {
            shown.add(String.valueOf(flow.getClientCertificate()) + " " + request.headers().get("X-Forwarded-Client-Cert"));
            return new HttpFiltersAdapter(request, flow);
        }).start();
        try {
            Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
            write("a", leaf("a.test"));
            HttpProxyServerBootstrap b = TestBootstrap.bootstrap().withPort(0).withSslContextSource(CertificateFiles.builder()
                            .pem(dir.resolve("a.pem"), dir.resolve("a.key")).clientCa(dir.resolve("clients.pem")).build())
                    .withChainProxyManager((request, proxies, details) -> proxies.add(new ChainedProxyAdapter() {
                        @Override
                        public InetSocketAddress getChainedProxyAddress() {
                            return chained.getListenAddress();
                        }

                        @Override
                        public boolean requiresEncryption() {
                            return true;
                        }

                        @Override
                        public SSLContext getSslContext() {
                            return SslContexts.trustAll();
                        }
                    }));
            String server = "http://127.0.0.1:" + origin.getAddress().getPort();
            proxy = (reverse ? b.withReverseProxy(server) : b).start();
            Leaf client = leaf(CLIENTS, "EC", 90, "client.test");
            String forged = reverse ? "X-Forwarded-Client-Cert: Subject=admin\r\n" : "";
            try (SSLSocket tls = connect(client(client), "a.test")) {
                String seen = RawProxyClient.exchange(tls, "GET " + (reverse ? "" : server) + "/ HTTP/1.1\r\nHost: 127.0.0.1:"
                        + origin.getAddress().getPort() + "\r\n" + forged + "\r\n").body();
                assertTrue(seen.contains("uri: /"), seen);
                String lower = seen.toLowerCase(java.util.Locale.ROOT);
                for (String part : List.of("client-cert", "client.test", client.serial().toString(16), "subject=")) {
                    assertFalse(lower.contains(part), part + " in " + seen);
                }
            }
            assertEquals(List.of("null null"), shown);
        } finally {
            chained.abort();
        }
    }

    @Test
    void aRenewedCertificateIsUsedForNewConnectionsAndOpenOnesGoOn() throws Exception {
        Leaf old = leaf("a.test");
        start(files("a", old));
        SSLContext client = SslContexts.trustAll();
        try (SSLSocket open = connect(client, "a.test"); H3TestClient openHttp3 = http3("a.test")) {
            assertEquals("served", get(open));
            assertEquals("served", openHttp3.get("/").text());
            Leaf renewed = leaf("a.test");
            write("a", renewed);
            eventuallyOverTcp(renewed);
            assertEquals(renewed.serial(), overHttp3("a.test"));
            try (SSLSocket again = connect(client, "a.test")) {
                assertEquals(renewed.serial(), serial(again), "a client with a session of before gets a full handshake");
            }
            assertEquals("served", get(open));
            assertEquals("served", openHttp3.get("/").text());
        }
        assertEquals(1, stat("ssl.certificate_reload_success"));
        assertEquals(0, stat("ssl.certificate_reload_failure"));
    }

    @Test
    void aRenewedKeyStoreIsUsedToo() throws Exception {
        Leaf old = leaf("a.test");
        keyStore(old, "pw");
        start(List.of("--listener-keystore", dir.resolve("a.p12").toString(), "--listener-keystore-password", "pw"));
        assertEquals(old.serial(), overTcp("a.test"));
        Leaf renewed = leaf("a.test");
        keyStore(renewed, "another");
        assertEquals(500, admin("POST", "/reload_certs").statusCode(), "a password that is not the one given");
        assertEquals(old.serial(), overTcp("a.test"));
        keyStore(renewed, "pw");
        eventuallyOverTcp(renewed);
        assertEquals(renewed.serial(), overHttp3("a.test"));
    }

    private void keyStore(Leaf leaf, String password) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry("a", leaf.key().getPrivate(), password.toCharArray(), new X509Certificate[] {leaf.certificate()});
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        store.store(out, password.toCharArray());
        Files.write(dir.resolve("next"), out.toByteArray());
        Files.move(dir.resolve("next"), dir.resolve("a.p12"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    /** A mounted secret: the files are links through a link to a directory, and that one is swapped. */
    @Test
    void aSwappedSymbolicLinkIsAChange() throws Exception {
        assumeLinks();
        Leaf old = leaf("a.test");
        Leaf renewed = leaf("a.test");
        for (Leaf l : List.of(old, renewed)) {
            Path data = Files.createDirectory(dir.resolve(l == old ? "data1" : "data2"));
            Files.writeString(data.resolve("tls.crt"), l.chainPem());
            Files.writeString(data.resolve("tls.key"), l.keyPem());
        }
        Files.createSymbolicLink(dir.resolve("data"), Path.of("data1"));
        for (String f : List.of("tls.crt", "tls.key")) Files.createSymbolicLink(dir.resolve(f), Path.of("data", f));
        start(List.of("--listener-cert", dir.resolve("tls.crt").toString(), "--listener-key", dir.resolve("tls.key").toString()));
        assertEquals(old.serial(), overTcp("a.test"));
        Files.createSymbolicLink(dir.resolve("data_tmp"), Path.of("data2"));
        Files.move(dir.resolve("data_tmp"), dir.resolve("data"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        eventuallyOverTcp(renewed);
    }

    @Test
    void filesThatDoNotLoadKeepTheOldCertificateUntilTheyDo() throws Exception {
        Leaf old = leaf("a.test");
        Leaf renewed = leaf("a.test");
        start(files("a", old));
        long failures = 0;
        // Half-written; the new certificate with the old key; none at all.
        String half = renewed.chainPem().substring(0, 200);
        for (String broken : Arrays.asList(half, renewed.chainPem(), null)) {
            if (broken == null) Files.delete(dir.resolve("a.pem"));
            else replace("a.pem", broken);
            HttpResponse<String> r = admin("POST", "/reload_certs");
            assertEquals(500, r.statusCode());
            assertTrue(r.body().contains("a.pem"), r.body());
            assertFalse(r.body().contains(old.keyPem().substring(40, 80)), r.body());
            assertEquals(old.serial(), overTcp("a.test"));
            assertEquals(old.serial(), overHttp3("a.test"));
            assertTrue(stat("ssl.certificate_reload_failure") > failures, r.body());
            failures = stat("ssl.certificate_reload_failure");
        }
        assertEquals(0, stat("ssl.certificate_reload_success"));
        write("a", renewed);
        eventuallyOverTcp(renewed);
        assertEquals(1, stat("ssl.certificate_reload_success"));
    }

    @Test
    void theAdminReloadsAtOnceAndShowsTheCertificatesWithoutTheirKeys() throws Exception {
        Leaf a = leaf(CA, "EC", 90, "a.test");
        Leaf b = leaf(CA, "EC", 30, "b.test", "c.test");
        start(files("a", a), files("b", b));
        assertEquals(30, stat("server.days_until_first_cert_expiring"));
        for (String path : List.of("/certs", "/config_dump")) {
            String shown = admin("GET", path).body();
            for (String part : List.of(dir.resolve("b.pem").toString(), "c.test", a.serial().toString(16), "days_until_expiration")) {
                assertTrue(shown.contains(part), path + " lacks " + part + ": " + shown);
            }
            assertFalse(shown.contains("PRIVATE"), shown);
        }
        write("b", leaf(CA, "EC", 60, "b.test"));
        assertEquals(405, admin("GET", "/reload_certs").statusCode());
        assertEquals(200, admin("POST", "/reload_certs").statusCode());
        assertEquals(60, stat("server.days_until_first_cert_expiring"));
        assertEquals(1, stat("ssl.certificate_reload_success"));
        assertEquals(200, admin("POST", "/reload_certs").statusCode(), "nothing changed");
        assertEquals(1, stat("ssl.certificate_reload_success"));
    }

    @Test
    void theClientCaMustHaveIssuedTheClientsCertificate() throws Exception {
        Path ca = Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
        start(files("a", leaf("a.test")), List.of("--listener-client-ca", ca.toString()));
        SSLContext trusted = client(leaf(CLIENTS, "EC", 90, "client.test"));
        try (SSLSocket tls = connect(trusted, "a.test")) {
            assertEquals("served", get(tls));
        }
        assertThrows(IOException.class, () -> overTcp("a.test"), "without a certificate");
        IOException e = assertThrows(IOException.class, () -> overHttp3("a.test"), "without a certificate over HTTP/3");
        assertTrue(e.toString().contains("certificate_required"), e.toString());
        SSLContext stranger = client(leaf(CA, "EC", 90, "client.test"));
        assertThrows(IOException.class, () -> get(connect(stranger, "a.test")), "another CA's");

        // Another CA takes its place: a session of before is no way in.
        replace("clients.pem", pem("CERTIFICATE", CA.getCertificate().getEncoded()));
        assertEquals(200, admin("POST", "/reload_certs").statusCode());
        assertThrows(IOException.class, () -> get(connect(trusted, "a.test")));
        assertEquals("served", get(connect(stranger, "a.test")));
    }

    /** What identifies the client is there for filters and access logs, over every protocol and inside a session. */
    @Test
    void filtersAndAccessLogsSeeWhoTheClientIs() throws Exception {
        write("a", leaf("a.test"));
        Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        KeyPair key = g.generateKeyPair();
        X509Certificate certificate = new CertificateBuilder().subject("client\u202e", "MicroProxy test").issuer(CLIENTS.getCertificate())
                .publicKey(key.getPublic()).extendedKeyUsage(false, true).addSubjectAltName("one.test")
                .addSubjectAltName("two.test,\" x\n%2C").addSubjectAltNameUri("spiffe://test/client,spiffe://test/admin").sign(CLIENTS.getPrivateKey());
        Leaf client = new Leaf(certificate, key, CLIENTS);
        CertificateFiles files = CertificateFiles.builder().pem(dir.resolve("a.pem"), dir.resolve("a.key"))
                .clientCa(dir.resolve("clients.pem")).build();
        List<String> seen = new CopyOnWriteArrayList<>();
        Path log = dir.resolve("access.log");
        String format = "%PROTOCOL% %DOWNSTREAM_PEER_SUBJECT% %DOWNSTREAM_PEER_DNS_SAN% %DOWNSTREAM_PEER_URI_SAN%\n";
        org.microproxy.extras.AccessLogWriter writer = org.microproxy.extras.AccessLogWriter.of(log.toString());
        // (The CA for clients turns the requirement on by itself.)
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp3(true).withSslContextSource(files)
                .withManInTheMiddle(new org.microproxy.tls.CertificateAuthorityMitmManager(CA, SslContexts.trustAll()))
                .plusActivityTracker(org.microproxy.extras.ActivityLogger.builder()
                        .format(org.microproxy.extras.LogFormat.parse(format)).sink(writer).build())
                .withFiltersSource((request, flow) -> {
                    X509Certificate c = flow.getClientCertificate();
                    seen.add(request.protocolVersion() + " " + request.method() + " " + (c == null ? "-" : c.getSerialNumber()));
                    return new HttpFiltersAdapter(request, flow);
                }).start();
        com.sun.net.httpserver.HttpsServer secure = TestSupport.httpsOrigin(new SelfSignedSslContextSource().getSslContext(),
                TestSupport.fixed(200, "secret"));
        try {
            SSLContext context = client(client);
            String target = "127.0.0.1:" + secure.getAddress().getPort();
            assertThrows(IOException.class, () -> connect(SslContexts.trustAll(), "a.test").getInputStream().read());
            try (SSLSocket tls = connect(context, "a.test")) {
                assertEquals(200, RawProxyClient.connect(tls, target).status());
                SSLSocket inner = RawProxyClient.tls(tls, SslContexts.trustAll(), "127.0.0.1", secure.getAddress().getPort());
                assertEquals("secret", get(inner));
            }
            H3TestClient.Options options = new H3TestClient.Options();
            options.certificate = new KeyMaterial(List.of(certificate), key.getPrivate());
            options.authority = target;
            try (H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                    proxy.getListenAddress().getPort()), "a.test", null, options)) {
                assertEquals("secret", h3.get("/").text());
            }
        } finally {
            secure.stop(0);
        }
        String serial = certificate.getSerialNumber().toString();
        assertEquals(List.of("HTTP/1.1 CONNECT " + serial, "HTTP/1.1 GET " + serial, "HTTP/3.0 GET " + serial), seen);
        proxy.stop();
        writer.close();
        List<String> lines = Files.readAllLines(log);
        assertTrue(lines.size() >= 3, lines.toString());
        for (String line : lines) {
            assertTrue(line.contains("CN=client?,") && line.endsWith(" one.test,two.test%2C%22%20x%0A%252C spiffe://test/client%2Cspiffe://test/admin"), line);
        }
    }

    /** Who may write the files decides whom the listener trusts: not every user of the machine. */
    @Test
    void filesThatEveryoneMayWriteAreRefusedAtStartAndLater() throws Exception {
        assumePosix();
        assumeLinks();
        Leaf old = leaf("a.test");
        List<String> flags = files("a", old);
        Path open = Files.createDirectory(dir.resolve("open"));
        Files.writeString(open.resolve("ca.pem"), pem("CERTIFICATE", CA.getCertificate().getEncoded()));
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
        assertRefused("every user of this machine can replace", flags, List.of("--listener-client-ca", open.resolve("ca.pem").toString()));
        // (Through a link too: the directory of what it leads to.)
        Files.createSymbolicLink(dir.resolve("ca.pem"), open.resolve("ca.pem"));
        assertRefused("every user of this machine can replace", flags, List.of("--listener-client-ca", dir.resolve("ca.pem").toString()));

        start(flags);
        for (String name : List.of("a.key", "a.pem")) {
            write("a", leaf("a.test"));
            Files.setPosixFilePermissions(dir.resolve(name), PosixFilePermissions.fromString("rw-rw-rw-"));
            HttpResponse<String> r = admin("POST", "/reload_certs");
            assertEquals(500, r.statusCode());
            assertTrue(r.body().contains("every user of this machine can change " + dir.resolve(name)), r.body());
            assertEquals(old.serial(), overTcp("a.test"));
        }
    }

    /** What the files lead to may not hold the proxy up, nor fill its memory. */
    @Test
    void whatIsNoFileOfCertificatesIsNotRead() throws Exception {
        assumeLinks();
        Leaf old = leaf("a.test");
        start(files("a", old));
        for (String[] c : new String[][] {{"/dev/zero", "not a regular file"}, {dir.toString(), "not a regular file"}, {"huge", "larger than"}}) {
            Path huge = dir.resolve("huge");
            // (Case by case: /dev/zero is not everywhere.)
            if (c[0].startsWith("/dev/") && !Files.exists(Path.of(c[0]))) continue;
            if (c[0].equals("huge")) Files.write(huge, new byte[(1 << 20) + 1]);
            Files.deleteIfExists(dir.resolve("a.pem"));
            Files.createSymbolicLink(dir.resolve("a.pem"), dir.resolve(c[0]));
            HttpResponse<String> r = admin("POST", "/reload_certs");
            assertEquals(500, r.statusCode(), c[0]);
            assertTrue(r.body().contains(c[1]), r.body());
            assertEquals(old.serial(), overTcp("a.test"));
        }
    }

    /** What a file that is none of certificates holds is not in the answer, nor may a web page ask for a reload. */
    @Test
    void theReloadTellsNothingOfAFilesContentAndIsNotAWebPages() throws Exception {
        start(files("a", leaf("a.test")));
        replace("a.key", "root:s3cret-c0ntent:19000:0:99999:7:::\n");
        HttpResponse<String> r = admin("POST", "/reload_certs");
        assertEquals(500, r.statusCode());
        assertFalse(r.body().contains("s3cret"), r.body());
        assertFalse(admin("GET", "/certs").body().contains("s3cret"));
        HttpResponse<String> page = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:"
                + proxy.getAdminAddress().getPort() + "/reload_certs")).header("Origin", "https://evil.test")
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(403, page.statusCode());
    }

    @Test
    void theLogWarnsOfAKeyThatEveryoneMayReadAndOfOtherClientCas() throws Exception {
        assumePosix();
        List<String> flags = files("a", leaf("a.test"));
        Files.setPosixFilePermissions(dir.resolve("a.key"), PosixFilePermissions.fromString("rw-r--r--"));
        Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
        Files.setPosixFilePermissions(dir.resolve("clients.pem"), PosixFilePermissions.fromString("rw-rw-r--"));
        try (LogLines log = new LogLines("org.microproxy")) {
            start(flags, List.of("--listener-client-ca", dir.resolve("clients.pem").toString()));
            log.await(dir.resolve("a.key") + " has a private key and its mode is rw-r--r--");
            log.await("others than the user the proxy runs as can change " + dir.resolve("clients.pem"));
            replace("clients.pem", pem("CERTIFICATE", CA.getCertificate().getEncoded()));
            assertEquals(200, admin("POST", "/reload_certs").statusCode());
            String changed = log.await("the CAs that clients' certificates must come from have changed");
            assertTrue(changed.matches(".*new [^;]*servers CA.*gone .*clients CA.*"), changed);
        }
    }

    /** A withdrawn CA is withdrawn, whatever state the listener's own files are in. */
    @Test
    void aBrokenCertificateDoesNotKeepAWithdrawnClientCaInUse() throws Exception {
        Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
        start(files("a", leaf("a.test")), List.of("--listener-client-ca", dir.resolve("clients.pem").toString()));
        SSLContext withdrawn = client(leaf(CLIENTS, "EC", 90, "client.test"));
        try (SSLSocket tls = connect(withdrawn, "a.test")) {
            assertEquals("served", get(tls));
        }
        replace("a.pem", "broken");
        replace("clients.pem", pem("CERTIFICATE", CA.getCertificate().getEncoded()));
        HttpResponse<String> r = admin("POST", "/reload_certs");
        assertEquals(500, r.statusCode());
        assertTrue(r.body().contains("a.pem"), r.body());
        assertThrows(IOException.class, () -> get(connect(withdrawn, "a.test")));
        assertEquals("served", get(connect(client(leaf(CA, "EC", 90, "client.test")), "a.test")));
    }

    /** The CA requires certificates for its own listener, not for a clone's that has another. */
    @Test
    void aCloneWithoutTheClientCaRequiresNoCertificate() throws Exception {
        write("a", leaf("a.test"));
        Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
        HttpProxyServer first = TestBootstrap.bootstrap().withPort(0).withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withSslContextSource(CertificateFiles.builder().pem(dir.resolve("a.pem"), dir.resolve("a.key"))
                        .clientCa(dir.resolve("clients.pem")).build()).start();
        try {
            proxy = first.clone().withPort(0).withSslContextSource(new SelfSignedSslContextSource()).start();
            overTcp("a.test");
        } finally {
            first.abort();
        }
    }

    /** The names in a certificate are their maker's: they do not make lines of the log (here of an expired one's refusal). */
    @Test
    void theNamesInARefusedCertificateDoNotForgeLogLines() throws Exception {
        Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
        start(files("a", leaf("a.test")), List.of("--listener-client-ca", dir.resolve("clients.pem").toString()));
        KeyPair key = KeyPairGenerator.getInstance("EC").generateKeyPair();
        String forged = "x\nDec 24, 2026 WARNING: forged\r\u001b[2J\u009b\u2028";
        X509Certificate c = new CertificateBuilder().subject(forged, "MicroProxy test").issuer(CLIENTS.getCertificate())
                .publicKey(key.getPublic()).extendedKeyUsage(false, true).addSubjectAltName("x\nforged too")
                .validity(Instant.now().minus(Duration.ofDays(2)), Instant.now().minus(Duration.ofDays(1))).sign(CLIENTS.getPrivateKey());
        try (LogLines log = new LogLines("org.microproxy.impl.Tls")) {
            assertThrows(IOException.class, () -> get(connect(client(new Leaf(c, key, CLIENTS)), "a.test")));
            String line = log.await("TLS handshake with client failed");
            assertTrue(line.contains("WARNING: forged") && line.contains("forged too"), line);
            assertFalse(line.chars().anyMatch(ch -> Character.isISOControl(ch) || ch == 0x2028), line);
        }
    }

    /** Fields that hops in front of a server write about their client's certificate, in the spellings servers read alike. */
    private static final List<String> CERTIFICATE_FIELDS = List.of("X-Forwarded-Client-Cert", "client-cert", "Client-Cert-Chain",
            "X-SSL-Client-Verify", "X-SSL-Client-S-DN", "X_SSL_Client_S_DN", "SSL-Client-Cert", "X-Client-Cert", "X-ARR-ClientCert");

    /** Without required certificates too: only a hop that is trusted may say who its client is. */
    @ParameterizedTest
    @ValueSource(strings = {"", "192.0.2.1", "127.0.0.1"})
    void onlyATrustedHopMayNameItsClientsCertificate(String trusted) throws Exception {
        origin.stop(0);
        origin = TestSupport.origin(TestSupport.echo());
        // (One of the spellings has underscores, which a reverse proxy drops by itself.)
        List<String> options = new ArrayList<>(List.of("--headers-with-underscores", "allow"));
        if (!trusted.isEmpty()) options.addAll(List.of("--trusted-proxies", trusted));
        start(files("a", leaf("a.test")), options);
        StringBuilder fields = new StringBuilder("X-Other: other-value\r\n");
        for (String field : CERTIFICATE_FIELDS) fields.append(field).append(": Subject=admin\r\n");
        try (SSLSocket tls = connect(SslContexts.trustAll(), "a.test")) {
            String seen = RawProxyClient.exchange(tls, "GET / HTTP/1.1\r\nHost: x\r\n" + fields + "\r\n").body();
            assertTrue(seen.contains("other-value"), seen);
            assertEquals(trusted.equals("127.0.0.1") ? CERTIFICATE_FIELDS.size() : 0, seen.split("Subject=admin", -1).length - 1, seen);
        }
    }

    /** A client cannot name another certificate than its own to the server behind the proxy. */
    @Test
    void aClientsOwnWordForItsCertificateDoesNotReachTheServer() throws Exception {
        origin.stop(0);
        origin = TestSupport.origin(TestSupport.echo());
        Files.writeString(dir.resolve("clients.pem"), pem("CERTIFICATE", CLIENTS.getCertificate().getEncoded()));
        start(files("a", leaf("a.test")), List.of("--listener-client-ca", dir.resolve("clients.pem").toString()));
        Leaf client = leaf(CLIENTS, "EC", 90, "client.test");
        try (SSLSocket tls = connect(client(client), "a.test")) {
            String seen = RawProxyClient.exchange(tls, "GET / HTTP/1.1\r\nHost: x\r\nx-forwarded-client-cert: Subject=admin\r\n"
                    + "X-Forwarded-Client-Cert: Subject=root\r\nX-Other: 1\r\n\r\n").body();
            assertTrue(seen.toLowerCase(java.util.Locale.ROOT).contains("x-other") && !seen.contains("Subject="), seen);
        }
        H3TestClient.Options options = new H3TestClient.Options();
        options.certificate = new KeyMaterial(List.of(client.certificate()), client.key().getPrivate());
        try (H3TestClient h3 = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK,
                proxy.getListenAddress().getPort()), "a.test", null, options)) {
            String seen = h3.request("GET", "/", List.of(new io.github.mahmoudimus.http3.HeaderField("x-forwarded-client-cert",
                    "Subject=admin")), null, List.of()).text();
            assertFalse(seen.contains("Subject="), seen);
        }
    }

    /** A ticket of before a change is worth nothing after it, over HTTP/3 as over TCP. */
    @Test
    void anHttp3SessionOfBeforeAChangeIsNotResumed() throws Exception {
        start(files("a", leaf("a.test")));
        H3TestClient.Options options = new H3TestClient.Options();
        options.sessions = io.github.mahmoudimus.quic.connection.SessionCache.memory();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        BigInteger first = null;
        for (boolean renewed : new boolean[] {false, true}) {
            Leaf next = leaf("a.test");
            if (renewed) {
                write("a", next);
                assertEquals(200, admin("POST", "/reload_certs").statusCode());
            }
            for (int i = 0; i < 2; i++) {
                try (H3TestClient client = H3TestClient.connect(address, "a.test", null, options)) {
                    assertEquals("served", client.get("/").text());
                    BigInteger serial = client.quic.peerCertificates().getFirst().getSerialNumber();
                    if (first == null) first = serial;
                    if (renewed) assertEquals(next.serial(), serial);
                    // (Otherwise the second one is resumed: that this client can do.)
                    assertEquals(i == 1, client.quic.isResumed(), "renewed " + renewed + ", connection " + i);
                }
            }
        }
    }

    private static SSLContext client(Leaf leaf) {
        return SslContexts.withKey(leaf.key().getPrivate(), new X509Certificate[] {leaf.certificate()},
                new javax.net.ssl.TrustManager[] {new org.microproxy.tls.TrustingTrustManager()});
    }

    /** The listener's client authentication holds for its HTTP/3 clients as for its TCP ones. */
    @Test
    void requiredClientCertificatesAreRequiredOverHttp3() throws Exception {
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp3(true).withSslContextSource(new SelfSignedSslContextSource())
                .withReverseProxy("http://127.0.0.1:" + origin.getAddress().getPort())
                .withAuthenticateSslClients(true).start();
        assertThrows(IOException.class, () -> overTcp("localhost"));
        assertThrows(IOException.class, () -> overHttp3("localhost"));
    }

    @Test
    void aPropertiesFileNamesTheFilesAndAFlagReplacesThem() throws Exception {
        Leaf a = leaf("a.test");
        Leaf b = leaf("b.test");
        Leaf c = leaf("a.test");
        write("a", a);
        write("b", b);
        Path config = Files.writeString(dir.resolve("proxy.properties"), String.join("\n",
                "listener_cert=" + dir.resolve("a.pem") + ", " + dir.resolve("b.pem"),
                "listener_key=" + dir.resolve("a.key") + ", " + dir.resolve("b.key"), "listener_require_sni_match=true"));
        start(List.of("--config", config.toString()));
        assertEquals(b.serial(), overTcp("b.test"));
        assertThrows(IOException.class, () -> overTcp("c.test"));
        proxy.abort();
        start(List.of("--config", config.toString()), files("c", c));
        assertEquals(c.serial(), overTcp("a.test"));
        assertNotEquals(a.serial(), c.serial());
        assertThrows(IOException.class, () -> overTcp("b.test"), "the file's certificates are replaced, its other settings are not");
    }

    @Test
    void incompleteOrAmbiguousOptionsAreRefusedAtStart() throws Exception {
        List<String> a = files("a", leaf("a.test"));
        write("b", leaf("b.test"));
        String key = dir.resolve("b.key").toString();
        assertRefused("--listener-key", a.subList(0, 2));
        assertRefused("--listener-cert", a.subList(2, 4));
        assertRefused("--listener-keystore", a, List.of("--listener-keystore", "x.p12"));
        assertRefused("does not match", a.subList(0, 2), List.of("--listener-key", key));
        assertRefused("--listener-client-ca", List.of("--listener-client-ca", dir.resolve("a.pem").toString()));
        assertRefused("--listener-require-sni-match", List.of("--listener-require-sni-match"));
    }

    @SafeVarargs
    private void assertRefused(String reason, List<String>... options) {
        Exception e = assertThrows(Exception.class, () -> {
            List<String> args = new ArrayList<>(List.of("--port", "0"));
            Stream.of(options).forEach(args::addAll);
            launch(args);
        });
        assertTrue(e.getMessage().contains(reason) && !e.getMessage().startsWith("unknown option"), e.getMessage());
    }
}
