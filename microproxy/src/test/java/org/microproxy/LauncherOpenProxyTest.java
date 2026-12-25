package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.List;
import java.util.Properties;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.SslContexts;

/**
 * The launcher starts no proxy that anyone on the network could use without a login, unless {@code
 * --allow-open-proxy} says that this is meant.
 */
class LauncherOpenProxyTest {
    private static final String AGENT = "--mode agent:https://127.0.0.1:9 --tunnel-backend notebooks"
            + " --tunnel-to http://127.0.0.1:9 --tunnel-token 0123456789abcdef0123456789abcdef";

    @TempDir
    Path dir;

    /** Who signed the certificate of the key store SITE. */
    private CertificateAuthority site;

    /** Every way to listen beyond loopback, with every listener that serves clients who name the server. */
    static Stream<String> open() throws IOException {
        Stream<String> settings = Stream.of(
                "--server --port 0",
                "--port 0 --server --littleproxy-compat",
                "--address 0.0.0.0:0",
                "--address [::]:0",
                "--address [::ffff:0.0.0.0]:0",
                "--config allow_local_only=false port=0",
                "--config address=0.0.0.0:0",
                "--config address=[::]:0",
                "--address 127.0.0.1:0 --config address=127.0.0.1:0 --address 0.0.0.0:0",
                "--config allow_local_only=true port=0 --server",
                "--server --port 0 --socks",
                "--server --port 0 --mode socks5",
                "--server --port 0 --transparent",
                "--server --port 0 --mode transparent",
                "--server --port 0 --transparent --mitm --mitm-ca DIR/ca.p12 --transparent-quic-port 0",
                "--server --port 0 --masque --http2-cleartext",
                "--server --port 0 --listener-keystore SITE --listener-keystore-password secret",
                "--server --port 0 --listener-keystore SITE --listener-keystore-password secret --http3",
                // Anybody can get a certificate from a public CA
                "--server --port 0 --listener-keystore SITE --listener-keystore-password secret --listener-client-ca PUBLIC",
                // Lets requests through when the service does not answer
                "--server --port 0 --ext-authz http://127.0.0.1:9/ --ext-authz-failure-mode-allow",
                "--config allow_local_only=false port=0 ext_authz=http://127.0.0.1:9/ ext_authz_failure_mode_allow=true",
                "--config allow_local_only=false port=0 allow_open_proxy=false",
                // Its listener would go round the relay's login
                "--server --port 0 " + AGENT,
                "--address 0.0.0.0:0 " + AGENT,
                "--server --port 0 " + AGENT + " --reverse http://127.0.0.1:9");
        InetAddress own = ownAddress();
        return own == null ? settings : Stream.concat(settings, Stream.of("--address " + own.getHostAddress() + ":0"));
    }

    @ParameterizedTest
    @MethodSource("open")
    void anOpenProxyIsRefused(String settings) throws IOException {
        String message = assertThrows(IllegalStateException.class, () -> judge(settings)).getMessage();
        assertTrue(message.contains("--allow-open-proxy"), message);
        assertTrue(message.contains(settings.contains("agent:") ? "leave out --port" : "--proxy-auth-file"), message);
        assertTrue(settings.contains("agent:") || message.contains("--listener-cert") && message.contains("loopback"), message);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "--port 0",
        "--address 127.0.0.2:0",
        "--address [::1]:0",
        "--address localhost:0",
        "--server --port 0 --proxy-auth-file USERS",
        "--config allow_local_only=false port=0 proxy_auth_file=USERS",
        "--config proxy_auth_file=USERS --server --port 0 --socks",
        "--server --port 0 --ext-authz http://127.0.0.1:9/",
        "--server --port 0 --listener-keystore SITE --listener-keystore-password secret --listener-client-ca CLIENTS",
        "--server --port 0 --listener-client-ca CLIENTS --http3 --config listener_keystore=SITE listener_keystore_password=secret",
        // These reach the servers of their configuration only
        "--server --port 0 --reverse http://127.0.0.1:9",
        "--server --port 0 --reverse-cluster a=http://127.0.0.1:9 --reverse-route prefix:/_->_a",
        "--server --port 0 --mode reverse:tcp://127.0.0.1:9",
        "--server --port 0 --mode relay --tunnel-port 0 --tunnel-tokens TOKENS --listener-keystore SITE"
                + " --listener-keystore-password secret",
        // Without a port an agent listens on loopback
        "--server " + AGENT,
        "--port 0 " + AGENT,
        "--config allow_local_only=false port=0 allow_open_proxy=true",
        "--config allow_local_only=false port=0 allow_open_proxy=false --allow-open-proxy",
        "--server --port 0 --allow-open-proxy",
        "--server --port 0 --transparent --allow-open-proxy"
    })
    void aProxyThatIsNotOpenOrIsMeantToBeIsNotRefused(String settings) throws IOException {
        judge(settings);
    }

    /**
     * What the check lets start asks for the login on every listener: a TCP one with HTTP/1.1 and SOCKS, a TLS one, and
     * HTTP/3 with CONNECT and CONNECT-UDP. ({@code Http2MasqueTest}, {@code Http3ForwardProxyTest}, {@code Http3ConnectTest},
     * {@code Http3MasqueTest} and {@code SocksServerTest} have the rest of proxy authentication.)
     */
    @ParameterizedTest
    @ValueSource(strings = {"--proxy-auth-file USERS", "--ext-authz SERVICE", "--allow-open-proxy"})
    void aProxyThatStartsAsksForTheLoginOnEveryListener(String login) throws Exception {
        boolean open = login.equals("--allow-open-proxy");
        String anywhere = "--server --port 0 --allow-all-destinations --connect-any-port --connect-ip-literals"
                + " --connect-udp-any-port ";
        var service = TestSupport.origin(TestSupport.fixed(403, "no"));
        try (var server = new java.net.ServerSocket(0, 50, TestSupport.LOOPBACK);
                var udp = new java.net.DatagramSocket(0, TestSupport.LOOPBACK)) {
            login = login.replace("SERVICE", TestSupport.url(service, "/"));
            String target = "127.0.0.1:" + server.getLocalPort();
            HttpProxyServer proxy = start(anywhere + "--socks " + login);
            try {
                InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
                try (var socket = new java.net.Socket(address.getAddress(), address.getPort())) {
                    socket.setSoTimeout(20_000);
                    TestSupport.write(socket.getOutputStream(), "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n");
                    assertEquals(open, TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n").startsWith("HTTP/1.1 200"));
                }
                try (SocksClient socks = new SocksClient(address)) {
                    boolean served = socks.greet(SocksClient.NO_AUTHENTICATION) == SocksClient.NO_AUTHENTICATION
                            && socks.connect("127.0.0.1", server.getLocalPort()) == 0;
                    assertEquals(open, served, "SOCKS5");
                }
            } finally {
                proxy.abort();
            }
            proxy = start(anywhere + "--listener-keystore SITE --listener-keystore-password secret --http3 " + login);
            try {
                InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
                H3TestClient.Options options = new H3TestClient.Options();
                options.datagrams = true;
                try (H3TestClient client = H3TestClient.connect(address, "localhost", site.getCertificate(), options)) {
                    assertEquals(open, client.open(H3TestClient.connect(target)).status == 200, "CONNECT over HTTP/3");
                    assertEquals(open, client.open(H3TestClient.extendedConnect("connect-udp", "https", "localhost:" + address.getPort(),
                            "/.well-known/masque/udp/127.0.0.1/" + udp.getLocalPort() + "/",
                            new HeaderField("capsule-protocol", "?1"))).status == 200, "CONNECT-UDP over HTTP/3");
                }
            } finally {
                proxy.abort();
            }
            server.setSoTimeout(open ? 20_000 : 1);
            if (open) server.accept().close();
            else assertThrows(java.net.SocketTimeoutException.class, server::accept, "nothing may reach the server");
        } finally {
            service.stop(0);
        }
    }

    @Test
    void settingsThatCannotBeJudgedAreRefused() {
        var other = (HttpProxyServerBootstrap) java.lang.reflect.Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {HttpProxyServerBootstrap.class}, (self, method, args) -> null);
        assertThrows(IllegalStateException.class, () -> Launcher.judged(other));
    }

    @Test
    void theRefusalNamesTheAddressAndBindsNothing() throws IOException {
        try (var taken = new java.net.ServerSocket(0)) {
            // Had it bound first, it would have failed for the port in use
            IllegalStateException e = assertThrows(IllegalStateException.class,
                    () -> start("--server --port " + taken.getLocalPort()));
            assertEquals("anyone who can reach 0.0.0.0:" + taken.getLocalPort() + " could use this proxy without a"
                    + " login: add --proxy-auth-file <file>, with --listener-cert and --listener-key so that no password"
                    + " crosses the network in clear text, or leave out --server and --address to listen on loopback, or add"
                    + " --allow-open-proxy (allow_open_proxy=true) if that is meant", e.getMessage());
        }
    }

    @Test
    void anOpenProxyThatIsMeantIsLoggedOnce() throws IOException {
        assertEquals(1, logged("--server --port 0 --allow-open-proxy", "--allow-open-proxy").size());
        assertEquals(List.of(), logged("--port 0 --allow-open-proxy", "--allow-open-proxy"), "nothing is open on loopback");
    }

    @Test
    void aRelaysBackendsWithoutAnAccessRuleAreNamed() throws IOException {
        String relay = "--port 0 --mode relay --tunnel-port 0 --tunnel-tokens TOKENS --listener-keystore SITE"
                + " --listener-keystore-password secret";
        String warning = "setting=tunnel_user_auth";
        List<String> records = logged(relay + " --tunnel-backends wiki --tunnel-backend-access wiki=public", warning);
        assertEquals(1, records.size(), records.toString());
        assertTrue(records.getFirst().contains("the backends notebooks without"), records.toString());
        assertEquals(List.of(), logged(relay + " --tunnel-user-auth USERS", warning));
    }

    /** What the launcher logs, while it starts a proxy with these settings, that contains {@code text}. */
    private List<String> logged(String settings, String text) throws IOException {
        List<String> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getMessage().contains(text)) records.add(record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger("org.microproxy");
        logger.addHandler(handler);
        try {
            start(settings).abort();
            return records;
        } finally {
            logger.removeHandler(handler);
        }
    }

    private HttpProxyServer start(String settings) throws IOException {
        return Launcher.start(arguments(settings), new PrintStream(OutputStream.nullOutputStream()));
    }

    /** Whether the launcher would start with these settings, without a listener: not every machine has every address. */
    private void judge(String settings) throws IOException {
        var parsed = Launcher.parse(arguments(settings), new PrintStream(OutputStream.nullOutputStream()));
        Launcher.judged(parsed.bootstrap()).refuseOpenProxy();
    }

    /** The launcher's arguments for these flags; what follows {@code --config} up to the next flag is the file's lines. */
    private String[] arguments(String settings) throws IOException {
        List<String> args = new java.util.ArrayList<>();
        Properties file = null;
        for (String word : settings.split(" ")) {
            word = word.replace("USERS", dir.resolve("users").toString()).replace("TOKENS", dir.resolve("tokens").toString())
                    .replace("CLIENTS", dir.resolve("clients.pem").toString())
                    .replace("PUBLIC", dir.resolve("public.pem").toString()).replace("SITE", dir.resolve("site.p12").toString()).replace("DIR", dir.toString())
                    .replace("_->_", " -> ");
            boolean config = word.equals("--config");
            if (config || word.startsWith("--")) {
                if (!config) args.add(word);
                file = config ? new Properties() : null;
            } else if (file == null) {
                args.add(word);
            } else {
                file.setProperty(word.substring(0, word.indexOf('=')), word.substring(word.indexOf('=') + 1));
                try (var out = Files.newOutputStream(dir.resolve("proxy.properties"))) {
                    file.store(out, null); // escapes a Windows path
                }
            }
        }
        if (settings.contains("--config")) args.addAll(0, List.of("--config", dir.resolve("proxy.properties").toString()));
        Files.writeString(dir.resolve("users"), "me:secret\n");
        Files.writeString(dir.resolve("tokens"), "notebooks=0123456789abcdef0123456789abcdef\n");
        CertificateAuthority.generate("clients").writeCertificatePem(dir.resolve("clients.pem"));
        if (settings.contains("PUBLIC")) {
            // The first CA that the JDK trusts
            new CertificateAuthority(null, SslContexts.trustManagerOf(SslContexts.systemDefault()).getAcceptedIssuers()[0])
                    .writeCertificatePem(dir.resolve("public.pem"));
        }
        if (settings.contains("SITE")) {
            try {
                KeyPairGenerator keys = KeyPairGenerator.getInstance("EC");
                KeyPair pair = keys.generateKeyPair();
                site = CertificateAuthority.generate("site");
                KeyStore store = KeyStore.getInstance("PKCS12");
                store.load(null, null);
                store.setKeyEntry("site", pair.getPrivate(), "secret".toCharArray(),
                        new Certificate[] {site.issue(pair.getPublic(), List.of("localhost")), site.getCertificate()});
                try (var out = Files.newOutputStream(dir.resolve("site.p12"))) {
                    store.store(out, "secret".toCharArray());
                }
            } catch (java.security.GeneralSecurityException e) {
                throw new IOException(e);
            }
        }
        return args.toArray(String[]::new);
    }

    private static InetAddress ownAddress() throws IOException {
        return NetworkInterface.networkInterfaces().flatMap(NetworkInterface::inetAddresses)
                .filter(a -> a instanceof Inet4Address && !a.isLoopbackAddress()).findFirst().orElse(null);
    }
}
