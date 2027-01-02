package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.impl.GroupDir;
import org.microproxy.impl.GroupRulesProbe;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.CertificateFiles;
import org.microproxy.tls.SslContexts;

/** A proxy with groups, their servers and clients, for tests. */
abstract class InboundGroupsSetup {

    static final CertificateAuthority CA = CertificateAuthority.generate("groups CA");
    static final Group RED = new Group("red");
    static final Group BLUE = new Group("blue");

    @TempDir
    Path temp;
    GroupDir files;
    final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    HttpProxyServer proxy;

    /** A server that says its name, and counts who asks. */
    record Server(String name, HttpServer http, AtomicInteger asked) {
        int port() {
            return http.getAddress().getPort();
        }

        String at() {
            return "127.0.0.1:" + port();
        }
    }

    /** Groups that a program keeps itself: they change without a reload, and may fail to answer. */
    static class Changing implements Groups {
        volatile Groups now;
        /** Run as something is asked about a group. */
        volatile java.util.function.Consumer<Group> asked = g -> { };
        /** Run as a server's address is judged, before a connection to it is made. */
        volatile java.util.function.BiConsumer<InetAddress, Integer> to = (address, port) -> { };

        Changing(Groups now) {
            this.now = now;
        }

        @Override
        public Optional<Group> byServerName(String serverName) {
            return now.byServerName(serverName);
        }

        @Override
        public Optional<Login> byLogin(String user, String password) {
            return now.byLogin(user, password);
        }

        @Override
        public Optional<GroupSettings> current(Group group) {
            asked.accept(group);
            return now.current(group);
        }

        @Override
        public Optional<Group> ownerOf(String host, int port) {
            return now.ownerOf(host, port);
        }

        @Override
        public Set<Owner> ownersOf(InetAddress address, int port) {
            to.accept(address, port);
            return now.ownersOf(address, port);
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        files = new GroupDir(temp);
        // (A machine that stands still for a moment is no group that gives no answer. A test of that time sets it back, before it serves.)
        GroupRulesProbe.answers(Duration.ofSeconds(30));
        for (String name : List.of("red", "blue", "gone")) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(256);
            KeyPair key = g.generateKeyPair();
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            store.setKeyEntry(name, key.getPrivate(), "pa55".toCharArray(),
                    new Certificate[] {CA.issue(key.getPublic(), List.of(name + ".test", "*." + name + ".test")), CA.getCertificate()});
            try (OutputStream out = Files.newOutputStream(files.dir.resolve(name + ".p12"))) {
                store.store(out, "pa55".toCharArray());
            }
        }
    }

    @AfterEach
    void tearDown() throws Exception {
        try {
            for (AutoCloseable c : closing.reversed()) c.close();
        } finally {
            files.close();
        }
    }

    Server server(String name) {
        AtomicInteger asked = new AtomicInteger();
        HttpServer http = TestSupport.origin(ex -> {
            asked.incrementAndGet();
            ex.getRequestBody().readAllBytes();
            byte[] body = name.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        closing.add(() -> http.stop(0));
        return new Server(name, http, asked);
    }

    /** The same file for each group, but for its servers: a cluster {@code app} that all requests go to. */
    static ReverseRoutes app(String... servers) {
        return app("", "http://" + String.join(",", servers));
    }

    /** As {@link #app(String...)}, with options of the route and the servers as a cluster's text has them. */
    static ReverseRoutes app(String options, String servers) {
        UpstreamCluster app = UpstreamCluster.parse("app=" + servers);
        return ReverseRoutes.of(List.of(ReverseRoutes.Route.parse("any -> app" + options, List.of(app))));
    }

    static GroupSettings.Builder group(Group group, String... servers) {
        return GroupSettings.builder(group).serverNames(group.name() + ".test", "*." + group.name() + ".test").servers(servers)
                .routes(app(java.util.Arrays.stream(servers).map(s -> s.split(" ")[0]).toArray(String[]::new)));
    }

    static Groups groups(GroupSettings.Builder... groups) {
        return Groups.of(java.util.Arrays.stream(groups).map(GroupSettings.Builder::build).toList(), Map.of());
    }

    void serve(Groups groups) throws Exception {
        serve(groups, false);
    }

    void serve(Groups groups, boolean http3) throws Exception {
        serve(groups, b -> b.withHttp3(http3));
    }

    void serve(Groups groups, java.util.function.UnaryOperator<HttpProxyServerBootstrap> more) throws Exception {
        proxy = more.apply(MicroProxy.bootstrap().withPort(0).withSslContextSource(certificates()).withGroups(groups, GroupDirection.INBOUND)).start();
        closing.add(proxy::abort);
    }

    CertificateFiles certificates() throws IOException {
        CertificateFiles.Builder b = CertificateFiles.builder();
        for (String name : List.of("blue", "gone", "red")) b.keyStore(files.dir.resolve(name + ".p12"), "pa55".toCharArray());
        return b.build();
    }

    InetSocketAddress at() {
        return new InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.getListenAddress().getPort());
    }

    SSLSocket connect(String name, String... alpn) throws IOException {
        SSLSocket s = (SSLSocket) SslContexts.trusting(CA.getCertificate()).getSocketFactory()
                .createSocket(new Socket(at().getAddress(), at().getPort()), name, at().getPort(), true);
        closing.add(s);
        s.setSoTimeout(20_000);
        SSLParameters p = s.getSSLParameters();
        if (alpn.length > 0) p.setApplicationProtocols(alpn);
        p.setServerNames(List.of(new SNIHostName(name)));
        p.setEndpointIdentificationAlgorithm("HTTPS");
        s.setSSLParameters(p);
        s.startHandshake();
        return s;
    }

    String get(String name) throws IOException {
        try (SSLSocket s = connect(name)) {
            return TlsHellos.get(s, name, "/");
        }
    }

    static String body(String answer) {
        return answer.substring(answer.indexOf("\r\n\r\n") + 4);
    }

    /** All that the proxy says to {@code sent}, to the end of the connection. */
    byte[] said(byte[] sent) throws IOException {
        try (Socket s = new Socket(at().getAddress(), at().getPort())) {
            s.setSoTimeout(20_000);
            s.getOutputStream().write(sent);
            s.getOutputStream().flush();
            return s.getInputStream().readAllBytes();
        }
    }

    /** One request on a connection that stays open. */
    static String ask(SSLSocket s, String host) throws IOException {
        TestSupport.write(s.getOutputStream(), "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n");
        InputStream in = s.getInputStream();
        String head = TestSupport.readUntil(in, "\r\n\r\n");
        assertTrue(head.startsWith("HTTP/1.1 200"), head);
        int length = Integer.parseInt(head.toLowerCase(java.util.Locale.ROOT).split("content-length: ")[1].split("\r\n")[0]);
        return new String(in.readNBytes(length), StandardCharsets.UTF_8);
    }

    /** A server that begins an answer of 1000 bytes with one and sends no more; where it is. */
    String slow() throws IOException {
        ServerSocket slow = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        closing.add(slow);
        Thread.ofVirtual().start(() -> {
            try {
                while (true) {
                    Socket s = slow.accept();
                    closing.add(s);
                    TestSupport.readUntil(s.getInputStream(), "\r\n\r\n");
                    TestSupport.write(s.getOutputStream(), "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nx");
                }
            } catch (IOException over) {
                // closed
            }
        });
        return "127.0.0.1:" + slow.getLocalPort();
    }

    /** The Sec-WebSocket-Accept that answers {@code key}. */
    static String accept(String key) {
        try {
            return java.util.Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-1")
                    .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").getBytes(StandardCharsets.US_ASCII)));
        } catch (java.security.GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    static final CertificateAuthority SERVERS = CertificateAuthority.generate("servers CA");

    final Map<String, List<InetSocketAddress>> dns = new ConcurrentHashMap<>();

    /** A server over HTTP/2 that says which of its connections a request came on. */
    H2TestOrigin http2() throws IOException {
        H2TestOrigin[] self = new H2TestOrigin[1];
        H2TestOrigin made = new H2TestOrigin(SERVERS.serverContext("app.test", "a.test", "b.test"), s -> {
            byte[] said = String.valueOf(self[0].connections.indexOf(s.conn)).getBytes(StandardCharsets.UTF_8);
            s.respond(200, false, "content-length", "" + said.length);
            s.data(said, true);
        });
        self[0] = made;
        closing.add(made);
        return made;
    }

    UnaryOperator<HttpProxyServerBootstrap> sharing(boolean coalescing) {
        GroupRulesProbe.anySettings();
        return b -> b.withManInTheMiddle(new CertificateAuthorityMitmManager(CA, SERVERS.clientContext())).withHttp2Upstream(true)
                .withHttp2Options(Http2Options.builder().coalesceConnections(coalescing).build())
                .withSharedServerConnectionPool(true).withPoolSharedMitmConnections(true).withServerResolver(resolver());
    }

    HostResolver resolver() {
        return new HostResolver() {
            @Override
            public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
                return resolveAll(host, port).getFirst();
            }

            @Override
            public List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
                if (Character.isDigit(host.charAt(0))) return List.of(new InetSocketAddress(InetAddress.getByName(host), port));
                List<InetSocketAddress> all = dns.get(host);
                if (all == null) throw new UnknownHostException(host);
                return all.stream().map(a -> new InetSocketAddress(a.getAddress(), port)).toList();
            }
        };
    }

    static GroupSettings.Builder at(Group group, String scheme, String server) {
        return group(group, server).routes(app("", scheme + "://" + server.split(" ")[0]));
    }

    /** A program's own groups, which may have the same server by the same name: files may not. */
    static Groups apart(GroupSettings.Builder red, GroupSettings.Builder blue) {
        Groups reds = groups(red);
        Groups blues = groups(blue);
        return new Groups() {
            @Override
            public Optional<Group> byServerName(String serverName) {
                return reds.byServerName(serverName).or(() -> blues.byServerName(serverName));
            }

            @Override
            public Optional<Login> byLogin(String user, String password) {
                return Optional.empty();
            }

            @Override
            public Optional<GroupSettings> current(Group group) {
                return reds.current(group).or(() -> blues.current(group));
            }

            @Override
            public Optional<Group> ownerOf(String host, int port) {
                return reds.ownerOf(host, port).or(() -> blues.ownerOf(host, port));
            }

            @Override
            public Set<Owner> ownersOf(InetAddress address, int port) {
                Set<Owner> both = new HashSet<>(reds.ownersOf(address, port));
                both.addAll(blues.ownersOf(address, port));
                return both;
            }
        };
    }

    String asked(Group group) throws Exception {
        return body(get(group.name() + ".test"));
    }

    interface Run {
        void run() throws Exception;
    }

    /** Has {@code heard} take what the class {@code by} logs meanwhile. */
    static void whileLogging(String by, java.util.function.Consumer<LogRecord> heard, Run run) throws Exception {
        Logger logger = Logger.getLogger("org.microproxy.impl." + by);
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                heard.accept(record);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        logger.addHandler(handler);
        try {
            run.run();
        } finally {
            logger.removeHandler(handler);
        }
    }

    /** What the proxy logs meanwhile, at any level. */
    static List<String> logged(Run run) throws Exception {
        Logger logger = Logger.getLogger("org.microproxy");
        Level level = logger.getLevel();
        List<String> lines = new CopyOnWriteArrayList<>();
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                lines.add(record.getLoggerName().substring(record.getLoggerName().lastIndexOf('.') + 1) + " " + record.getMessage());
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        handler.setLevel(Level.ALL);
        logger.setLevel(Level.ALL);
        logger.addHandler(handler);
        try {
            run.run();
        } finally {
            logger.removeHandler(handler);
            logger.setLevel(level);
        }
        return lines;
    }
}
