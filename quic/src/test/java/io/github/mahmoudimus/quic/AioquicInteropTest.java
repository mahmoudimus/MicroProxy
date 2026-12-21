package io.github.mahmoudimus.quic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.ConnectionError;
import io.github.mahmoudimus.quic.connection.EndpointConfig;
import io.github.mahmoudimus.quic.connection.ServerConfig;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import io.github.mahmoudimus.quic.params.VersionInformation;
import io.github.mahmoudimus.quic.tls.CertifiedKey;
import io.github.mahmoudimus.quic.tls.NamedGroup;
import io.github.mahmoudimus.quic.tls.ClientSessionMemoryCache;
import io.github.mahmoudimus.quic.tls.TestCerts;
import io.github.mahmoudimus.quic.tls.Ticketer;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Interoperability with aioquic, an independent QUIC implementation, used only as an external peer:
 * its echo client against the Java server and its echo server against the Java client, over every
 * cipher suite and key exchange group, with large transfers, many streams, datagrams, key updates,
 * Retry, QUIC version 2, closes from either side, session resumption with 0-RTT data each way,
 * connection migration each way, RESET_STREAM_AT each way, and aioquic's HTTP/3 connection against an HTTP/3 server on
 * http3-codec. The peer scripts are test resources.
 *
 * <p>Skipped unless Python 3 with aioquic is available: the interpreter is {@code
 * -Dquic.interop.python}, else {@code $QUIC_INTEROP_PYTHON}, else {@code python3}. To run:
 * {@code python3 -m venv target/aioquic && target/aioquic/bin/pip install aioquic==1.9.3}, then
 * {@code mvn -pl quic -am test -Dtest=AioquicInteropTest -Dsurefire.failIfNoSpecifiedTests=false
 * -Dquic.interop.python=$PWD/target/aioquic/bin/python}.
 */
@Timeout(value = 180, unit = TimeUnit.SECONDS)
class AioquicInteropTest {

    private static final Pattern RESULT = Pattern.compile("^RESULT (\\{.*})$");

    private static String python;
    private static Path script;
    private static Path certFile;
    private static Path keyFile;
    private static Path caFile;
    private static CertifiedKey certified;

    @TempDir
    static Path dir;

    @BeforeAll
    static void findPython() throws Exception {
        python = System.getProperty("quic.interop.python", System.getenv().getOrDefault("QUIC_INTEROP_PYTHON",
                "python3"));
        boolean available = hasAioquic(python);
        if (Boolean.getBoolean("quic.interop.required")) {
            assertTrue(available, python + " with aioquic is required but not available");
        }
        Assumptions.assumeTrue(available, python + " with aioquic is not available");
        script = Path.of(AioquicInteropTest.class.getResource("/interop/echo_server.py").toURI()).getParent();
        certified = TestCerts.CA.issue(TestCerts.KeyType.P256, "localhost");
        certFile = dir.resolve("cert.pem");
        keyFile = dir.resolve("key.pem");
        caFile = dir.resolve("ca.pem");
        StringBuilder chain = new StringBuilder();
        for (X509Certificate c : certified.chain()) {
            chain.append(pem("CERTIFICATE", c.getEncoded()));
        }
        Files.writeString(certFile, chain);
        Files.writeString(keyFile, pem("PRIVATE KEY", certified.privateKey().getEncoded()));
        Files.writeString(caFile, pem("CERTIFICATE", TestCerts.CA.certificate.getEncoded()));
    }

    private static boolean hasAioquic(String python) {
        try {
            Process p = new ProcessBuilder(python, "-c", "import aioquic").redirectErrorStream(true).start();
            p.getInputStream().transferTo(OutputStream.nullOutputStream());
            return p.waitFor(60, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
                + "\n-----END " + type + "-----\n";
    }

    // ---------------------------------------------------------------------------------------
    // Peers

    /** A running aioquic echo server. */
    private static final class PythonServer implements AutoCloseable {
        final Process process;
        final LinkedBlockingQueue<String> lines = new LinkedBlockingQueue<>();
        final int port;

        PythonServer(String... extra) throws Exception {
            this(echoServer(extra));
        }

        /** Runs {@code cmd}, a server that prints "LISTENING <port>" first. */
        PythonServer(List<String> cmd) throws Exception {
            process = new ProcessBuilder(cmd).redirectError(ProcessBuilder.Redirect.INHERIT).start();
            Thread.ofVirtual().start(() -> {
                try (BufferedReader r = new BufferedReader(new InputStreamReader(process.getInputStream(),
                        StandardCharsets.UTF_8))) {
                    for (String line; (line = r.readLine()) != null; ) {
                        lines.add(line);
                    }
                } catch (IOException e) {
                    // the process ended
                }
            });
            String first = lines.poll(30, TimeUnit.SECONDS);
            assertNotNull(first, "the aioquic server did not start");
            assertTrue(first.startsWith("LISTENING "), first);
            port = Integer.parseInt(first.substring("LISTENING ".length()).trim());
        }

        private static List<String> echoServer(String... extra) {
            List<String> cmd = new ArrayList<>(List.of(python, script.resolve("echo_server.py").toString(),
                    "--certificate", certFile.toString(), "--private-key", keyFile.toString()));
            cmd.addAll(List.of(extra));
            return cmd;
        }

        InetSocketAddress address() {
            return new InetSocketAddress(InetAddress.getLoopbackAddress(), port);
        }

        /** The next line starting with a prefix, skipping others. */
        String await(String prefix) throws InterruptedException {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            while (System.nanoTime() < deadline) {
                String line = lines.poll(100, TimeUnit.MILLISECONDS);
                if (line != null && line.startsWith(prefix)) {
                    return line;
                }
            }
            throw new AssertionError("no '" + prefix + "' from the aioquic server");
        }

        @Override
        public void close() throws IOException {
            process.getOutputStream().close(); // the server exits when stdin closes
            try {
                if (!process.waitFor(10, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException e) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
            }
        }
    }

    /** Runs the aioquic echo client to completion and returns its result line. */
    private static String runClient(InetSocketAddress server, String... extra) throws Exception {
        List<String> cmd = new ArrayList<>(List.of(python, script.resolve("echo_client.py").toString(), "127.0.0.1",
                Integer.toString(server.getPort()), "--ca", caFile.toString()));
        cmd.addAll(List.of(extra));
        return run(cmd);
    }

    /** Runs an aioquic peer script to completion and returns its result line. */
    private static String run(List<String> cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        StringBuilder output = new StringBuilder();
        Thread reader = Thread.ofVirtual().start(() -> {
            try (InputStream in = p.getInputStream()) {
                output.append(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            } catch (IOException e) {
                // ended
            }
        });
        if (!p.waitFor(150, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new AssertionError("the aioquic client hung");
        }
        reader.join();
        for (String line : output.toString().split("\n")) {
            Matcher m = RESULT.matcher(line.trim());
            if (m.matches()) {
                String json = m.group(1);
                assertTrue(json.contains("\"ok\": true"), "aioquic client failed: " + output);
                assertEquals(0, p.exitValue(), output.toString());
                return json;
            }
        }
        throw new AssertionError("no result from the aioquic client: " + output);
    }

    private static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\": (\"[^\"]*\"|[0-9.a-z]+)").matcher(json);
        assertTrue(m.find(), name + " in " + json);
        String v = m.group(1);
        return v.startsWith("\"") ? v.substring(1, v.length() - 1) : v;
    }

    // ---------------------------------------------------------------------------------------
    // Java configurations

    private static TransportConfig transport() {
        return TransportConfig.builder().receiveWindow(64 << 20).sendWindow(32 << 20).streamReceiveWindow(8 << 20)
                .build();
    }

    private static ServerConfig javaServer(CipherSuite suite, NamedGroup group, boolean retry) {
        TlsConfig.Builder tls = TlsConfig.builder().certificate(certified).alpnProtocols("microproxy-test");
        if (suite != null) {
            tls.cipherSuites(suite);
        }
        if (group != null) {
            tls.groups(group);
        }
        return ServerConfig.builder(tls.build()).transport(transport()).retry(retry).build();
    }

    private static ClientConfig javaClient(CipherSuite suite, NamedGroup group, QuicVersion version) {
        TlsConfig.Builder tls = TlsConfig.builder().serverName("localhost").trustManager(TestCerts.CA.trustManager())
                .alpnProtocols("microproxy-test");
        if (suite != null) {
            tls.cipherSuites(suite);
        }
        if (group != null) {
            tls.groups(group);
        }
        return ClientConfig.builder(tls.build()).transport(transport()).version(version).build();
    }

    static Stream<Arguments> suitesAndGroups() {
        List<Arguments> out = new ArrayList<>();
        for (CipherSuite s : CipherSuite.values()) {
            for (NamedGroup g : List.of(NamedGroup.X25519, NamedGroup.SECP256R1, NamedGroup.SECP384R1)) {
                out.add(Arguments.of(s, g));
            }
        }
        return out.stream();
    }

    // ---------------------------------------------------------------------------------------
    // Java server, aioquic client

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("suitesAndGroups")
    void javaServerChoosesSuiteAndGroup(CipherSuite suite, NamedGroup group) throws Exception {
        try (EchoServer server = new EchoServer(javaServer(suite, group, false))) {
            String result = runClient(server.address(), "--streams", "2", "--size", "20000", "--close-code", "7",
                    "--close-reason", "done");
            assertEquals(suite.name(), field(result, "cipher_suite"));
            QuicConnection c = server.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(c);
            assertEquals(suite, c.cipherSuite());
            assertEquals(group, c.keyExchangeGroup());
            ConnectionError reason = c.awaitClosed(Duration.ofSeconds(10));
            assertEquals(new ConnectionError(ConnectionError.Kind.APPLICATION_CLOSED, 7, 0, "done"), reason);
            assertTrue(server.errors().isEmpty(), server.errors().toString());
        }
    }

    @Test
    void javaServerLargeTransferManyStreamsDatagramsAndKeyUpdates() throws Exception {
        try (EchoServer server = new EchoServer(javaServer(null, null, false))) {
            String result = runClient(server.address(), "--streams", "8", "--size", "2000000", "--uni-size",
                    "3000000", "--datagrams", "5", "--key-updates", "3");
            assertEquals(Long.toString(8 * 2_000_000L + 3_000_000L), field(result, "bytes"));
            assertEquals("3", field(result, "key_updates"), "started by aioquic: " + result);
            QuicConnection c = server.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(c);
            System.out.println("aioquic client -> Java server: " + result + " " + c.stats());
            assertTrue(c.stats().keyUpdates() >= 3, c.stats().toString());
            assertTrue(server.errors().isEmpty(), server.errors().toString());
        }
    }

    @Test
    void javaServerWithRetry() throws Exception {
        try (EchoServer server = new EchoServer(javaServer(null, null, true))) {
            runClient(server.address(), "--streams", "3", "--size", "100000");
        }
    }

    @Test
    void javaServerSpeaksQuicVersion2() throws Exception {
        try (EchoServer server = new EchoServer(javaServer(null, null, false))) {
            String result = runClient(server.address(), "--version", "2", "--streams", "2", "--size", "50000");
            assertEquals(Integer.toString(QuicVersion.V2.wireValue()), field(result, "version"));
            QuicConnection c = server.accepted.poll(10, TimeUnit.SECONDS);
            assertEquals(QuicVersion.V2, c.version());
        }
    }

    /** Key updates in version 2, started by aioquic's client in the middle of a transfer. */
    @Test
    void aioquicClientUpdatesKeysInVersion2() throws Exception {
        try (EchoServer server = new EchoServer(javaServer(null, null, false))) {
            String result = runClient(server.address(), "--version", "2", "--streams", "4", "--size", "1000000",
                    "--key-updates", "3");
            assertEquals(Integer.toString(QuicVersion.V2.wireValue()), field(result, "version"));
            assertEquals(Long.toString(4 * 1_000_000L), field(result, "bytes"));
            assertEquals("3", field(result, "key_updates"), "started by aioquic: " + result);
            QuicConnection c = server.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(c);
            assertEquals(QuicVersion.V2, c.version());
            assertTrue(c.stats().keyUpdates() >= 3, c.stats().toString());
            assertTrue(server.errors().isEmpty(), server.errors().toString());
        }
    }

    /** A Java server with compatible version negotiation on, preferring version 2. */
    private static EchoServer negotiatingServer(boolean retry) throws IOException {
        return new EchoServer(javaServer(null, null, retry).toBuilder().compatibleVersionNegotiation(true).build(),
                EndpointConfig.builder().supportedVersions(QuicVersion.V2, QuicVersion.V1).build());
    }

    @ParameterizedTest(name = "retry {0}")
    @ValueSource(booleans = {false, true})
    void javaServerMovesAnAioquicClientToVersion2(boolean retry) throws Exception {
        // aioquic's client starts in version 1 and lists versions 1 and 2 as available; the Java
        // server prefers version 2 and moves it there (RFC 9368 compatible version negotiation),
        // after a Retry in version 1 when Retry is on. aioquic checks the server's
        // version_information against the version of the packets that carried it.
        try (EchoServer server = negotiatingServer(retry)) {
            String result = runClient(server.address(), "--streams", "2", "--size", "50000");
            assertEquals(Integer.toString(QuicVersion.V2.wireValue()), field(result, "version"));
            QuicConnection c = server.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(c);
            assertEquals(QuicVersion.V2, c.version());
            assertEquals(QuicVersion.V1, c.withLock(() -> c.connection().originalVersion()));
            assertEquals(new VersionInformation(QuicVersion.V1.wireValue(),
                    List.of(QuicVersion.V1.wireValue(), QuicVersion.V2.wireValue())),
                    c.withLock(() -> c.connection().peerParams().versionInformation()), "aioquic offered version 2");
            // A Retry for each Initial datagram without a token: aioquic's ClientHello, with its
            // X25519MLKEM768 key share, takes two
            long retries = server.server.endpointStats().retriesSent();
            assertTrue(retry ? retries >= 1 : retries == 0, "Retries sent: " + retries);
            assertTrue(server.errors().isEmpty(), server.errors().toString());
        }
    }

    @Test
    void javaServerKeepsAnAioquicClientThatListsOnlyVersion1() throws Exception {
        try (EchoServer server = negotiatingServer(false)) {
            String result = runClient(server.address(), "--available-version", "1", "--size", "20000");
            assertEquals(Integer.toString(QuicVersion.V1.wireValue()), field(result, "version"));
            QuicConnection c = server.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(c);
            assertEquals(QuicVersion.V1, c.version());
            assertEquals(new VersionInformation(QuicVersion.V1.wireValue(), List.of(QuicVersion.V1.wireValue())),
                    c.withLock(() -> c.connection().peerParams().versionInformation()));
        }
    }

    @Test
    void javaServerClosesTheConnection() throws Exception {
        try (EchoServer server = new EchoServer(javaServer(null, null, false))) {
            String result = runClient(server.address(), "--expect-server-close", "close-me");
            assertEquals("42", field(result, "close_code"));
            assertEquals("bye", field(result, "close_reason"));
        }
    }

    @Test
    void aioquicHttp3ClientAgainstJavaHttp3Server() throws Exception {
        TlsConfig tls = TlsConfig.builder().certificate(certified).alpnProtocols("h3").build();
        try (Http3TestServer h3 = new Http3TestServer(ServerConfig.builder(tls).transport(transport()).build())) {
            List<String> cmd = List.of(python, script.resolve("h3_client.py").toString(), "127.0.0.1",
                    Integer.toString(h3.server.localAddress().getPort()), "--ca", caFile.toString());
            String result = run(cmd);
            assertEquals("2000000", field(result, "downloaded"));
            assertEquals("1000000", field(result, "echoed"));
            assertEquals("microproxy-quic", field(result, "server"));
            assertTrue(h3.errors().isEmpty(), h3.errors().toString());
        }
    }

    @Test
    void aioquicClientResumesWithZeroRttAgainstJavaServer() throws Exception {
        TlsConfig tls = TlsConfig.builder().certificate(certified).alpnProtocols("microproxy-test")
                .sessionTickets(Ticketer.create()).earlyData(true).build();
        try (QuicServer server = QuicServer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
                ServerConfig.builder(tls).transport(transport()).build())) {
            LinkedBlockingQueue<QuicConnection> accepted = new LinkedBlockingQueue<>();
            Thread.ofVirtual().start(() -> serveTagged(server, accepted));
            List<String> cmd = List.of(python, script.resolve("resume_client.py").toString(), "127.0.0.1",
                    Integer.toString(server.localAddress().getPort()), "--ca", caFile.toString());
            String result = run(cmd);
            assertEquals("late:hello", field(result, "first"));
            assertEquals("false", field(result, "first_resumed"));
            assertEquals("true", field(result, "ticket_allows_early_data"));
            assertEquals("true", field(result, "resumed"));
            assertEquals("true", field(result, "early_data_accepted"));
            assertEquals("early:GET /", field(result, "second"), "served from 0-RTT data");
            accepted.poll(10, TimeUnit.SECONDS);
            QuicConnection resumed = accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(resumed);
            assertTrue(resumed.isResumed());
            assertTrue(resumed.earlyDataAccepted());
        }
    }

    /** Answers each stream with "early:" or "late:" (whether it carried 0-RTT data) and its data. */
    private static void serveTagged(QuicServer server, LinkedBlockingQueue<QuicConnection> accepted) {
        while (true) {
            QuicConnection c;
            try {
                c = server.accept();
            } catch (IOException e) {
                return;
            }
            accepted.add(c);
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        QuicStream s = c.acceptStream();
                        Thread.ofVirtual().start(() -> {
                            try (InputStream in = s.getInputStream(); OutputStream out = s.getOutputStream()) {
                                byte[] request = in.readAllBytes();
                                out.write((s.receivedEarlyData() ? "early:" : "late:").getBytes(StandardCharsets.US_ASCII));
                                out.write(request);
                            } catch (IOException e) {
                                // reset
                            }
                        });
                    }
                } catch (IOException e) {
                    // the connection ended
                }
            });
        }
    }

    // ---------------------------------------------------------------------------------------
    // aioquic server, Java client

    @Test
    void javaClientResumesWithZeroRttAgainstAioquicServer() throws Exception {
        TlsConfig tls = TlsConfig.builder().serverName("localhost").trustManager(TestCerts.CA.trustManager())
                .alpnProtocols("microproxy-test").earlyData(true).build();
        try (PythonServer py = new PythonServer("--tickets");
                QuicClient client = QuicClient.create(ClientConfig.builder(tls).transport(transport()).build())) {
            QuicConnection first = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            assertFalse(first.isResumed());
            assertArrayEquals(EchoServer.sha256().digest("hello".getBytes(StandardCharsets.US_ASCII)),
                    LoopbackTest.echo(first, "hello".getBytes(StandardCharsets.US_ASCII)));
            assertEquals("RESUMED False False", py.await("RESUMED "));
            ClientSessionMemoryCache tickets = (ClientSessionMemoryCache) client.sessionCache().tickets();
            LoopbackTest.pollUntil(() -> tickets.size("localhost") > 0, Duration.ofSeconds(10));
            first.close();

            // Returns at once: the aioquic ticket allows 0-RTT
            QuicConnection c = client.connectEarly(py.address(), "localhost", Duration.ofSeconds(20));
            byte[] d = LoopbackTest.data(9, 5_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            assertTrue(c.awaitHandshake(Duration.ofSeconds(20)));
            assertTrue(c.isResumed());
            assertTrue(c.earlyDataAccepted());
            assertEquals("RESUMED True True", py.await("RESUMED "));
            c.close();
        }
    }

    @Test
    void firefoxsProfileFollowsAnAioquicServerToVersion2() throws Exception {
        // Firefox lists QUIC version 2 among its available versions, and aioquic's server moves such
        // a connection to the first it supports (RFC 9368 compatible version negotiation)
        QuicClientProfile firefox = QuicClientProfile.firefox159();
        TlsConfig.Builder tls = TlsConfig.builder().serverName("localhost").trustManager(TestCerts.CA.trustManager())
                .alpnProtocols("microproxy-test");
        firefox.applyTo(tls, io.github.mahmoudimus.quic.tls.CertificateDecompressor.ZLIB);
        ClientConfig config = firefox.applyTo(ClientConfig.builder(tls.build())
                .transport(firefox.applyTo(TransportConfig.builder()).build())).build();
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(config, new InetSocketAddress(0), firefox.endpointConfig())) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            assertEquals(QuicVersion.V2, c.version());
            byte[] d = LoopbackTest.data(3, 50_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            c.close();
        }
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("suitesAndGroups")
    void aioquicServerChoosesSuite(CipherSuite suite, NamedGroup group) throws Exception {
        // aioquic takes the client's first key share, so the Java client's group is the one used
        try (PythonServer py = new PythonServer("--cipher-suite", suite.name());
                QuicClient client = QuicClient.create(javaClient(null, group, QuicVersion.V1))) {
            assertTrue(py.address().getPort() > 0);
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            assertEquals(suite, c.cipherSuite());
            assertEquals(group, c.keyExchangeGroup());
            byte[] d = LoopbackTest.data(1, 30_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            assertTrue(py.await("CONNECTED ").endsWith(suite.name()));
            c.close(9, "bye from java");
            assertEquals("TERMINATED 9 bye from java", py.await("TERMINATED"));
        }
    }

    @Test
    void javaClientLargeTransferManyStreamsDatagramsAndKeyUpdates() throws Exception {
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V1))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            long start = System.nanoTime();
            try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
                List<Future<byte[]>> echoes = new ArrayList<>();
                List<byte[]> expected = new ArrayList<>();
                for (int i = 0; i < 8; i++) {
                    byte[] d = LoopbackTest.data(i, 2_000_000);
                    expected.add(EchoServer.sha256().digest(d));
                    echoes.add(pool.submit(() -> LoopbackTest.echo(c, d)));
                }
                for (int i = 0; i < 8; i++) {
                    assertArrayEquals(expected.get(i), echoes.get(i).get(), "stream " + i);
                }
            }
            // A unidirectional stream; the digest comes back on one the server opens
            byte[] upload = LoopbackTest.data(77, 3_000_000);
            QuicStream s = c.openUnidirectionalStream();
            try (OutputStream out = s.getOutputStream()) {
                out.write(upload);
            }
            QuicStream reply = c.acceptStream();
            assertArrayEquals(EchoServer.sha256().digest(upload), reply.getInputStream().readAllBytes());
            double seconds = (System.nanoTime() - start) / 1e9;
            System.out.printf("Java client -> aioquic server: 35 MB in %.2f s, %s%n", seconds, c.stats());
            for (int i = 0; i < 3; i++) {
                // Updates started here, each once the previous is confirmed, with data crossing them
                LoopbackTest.pollUntil(c::updateKeys, Duration.ofSeconds(10));
                byte[] d = LoopbackTest.data(100 + i, 300_000);
                assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            }
            assertTrue(c.stats().keyUpdates() >= 3, c.stats().toString());
            // Datagrams
            byte[] got = null;
            for (int i = 0; i < 20 && got == null; i++) {
                c.sendDatagram(("dgram " + i).getBytes(StandardCharsets.US_ASCII));
                got = c.receiveDatagram(Duration.ofMillis(300));
            }
            assertNotNull(got, "no datagram echoed");
            c.close(77, "java-bye");
            assertEquals("TERMINATED 77 java-bye", py.await("TERMINATED"));
        }
    }

    @Test
    void aioquicServerClosesTheConnection() throws Exception {
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V1))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            QuicStream s = c.openBidirectionalStream();
            try (OutputStream out = s.getOutputStream()) {
                out.write("close-me".getBytes(StandardCharsets.US_ASCII));
            }
            ConnectionError reason = c.awaitClosed(Duration.ofSeconds(10));
            assertEquals(new ConnectionError(ConnectionError.Kind.APPLICATION_CLOSED, 42, 0, "bye"), reason);
        }
    }

    @Test
    void aioquicServerStartsKeyUpdate() throws Exception {
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V1))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            long before = c.stats().keyUpdates();
            for (int i = 0; i < 3; i++) {
                requestKeyUpdate(c);
                byte[] d = LoopbackTest.data(i, 200_000);
                assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            }
            assertTrue(c.stats().keyUpdates() >= before + 3, c.stats().toString());
            c.close();
        }
    }

    /**
     * The request for the server's key update is the first packet of the client's own. aioquic changes
     * its keys on receiving it, and must send a packet with them before it updates again (RFC 9001
     * section 6.1).
     */
    @Test
    void aioquicServerStartsAKeyUpdateRightAfterTheClients() throws Exception {
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V1))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            long before = c.stats().keyUpdates();
            for (int i = 0; i < 3; i++) {
                LoopbackTest.pollUntil(c::updateKeys, Duration.ofSeconds(10));
                requestKeyUpdate(c);
                byte[] d = LoopbackTest.data(i, 200_000);
                assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            }
            assertTrue(c.stats().keyUpdates() >= before + 6, c.stats().toString());
            c.close();
        }
    }

    /** Has the aioquic server start a key update, and waits for its answer, sent with the new keys. */
    private static void requestKeyUpdate(QuicConnection c) throws Exception {
        QuicStream s = c.openBidirectionalStream();
        try (OutputStream out = s.getOutputStream()) {
            out.write("key-update".getBytes(StandardCharsets.US_ASCII));
        }
        assertEquals("ok", new String(s.getInputStream().readAllBytes(), StandardCharsets.US_ASCII));
    }

    @Test
    void aioquicServerWithRetry() throws Exception {
        try (PythonServer py = new PythonServer("--retry");
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V1))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            byte[] d = LoopbackTest.data(5, 100_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            c.close();
        }
    }

    @Test
    void javaClientWithCompatibleVersion2FollowsAnAioquicServerToIt() throws Exception {
        // No profile: the client's own version_information offers version 2 first, and aioquic's
        // server moves the connection there (RFC 9368 compatible version negotiation)
        ClientConfig config = ClientConfig.builder(javaClient(null, null, QuicVersion.V1).tls())
                .transport(transport()).compatibleVersions(QuicVersion.V2).build();
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(config)) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            assertEquals(QuicVersion.V2, c.version());
            byte[] d = LoopbackTest.data(7, 50_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            c.close();
        }
    }

    @Test
    void javaClientRestartsAfterAioquicsVersionNegotiation() throws Exception {
        // A version 2 client and a server of version 1 only: the Version Negotiation packet leads
        // to one new attempt in version 1, whose version_information aioquic authenticates
        ClientConfig config = ClientConfig.builder(javaClient(null, null, QuicVersion.V2).tls())
                .transport(transport()).version(QuicVersion.V2).versionNegotiationRestart(true).build();
        try (PythonServer py = new PythonServer("--version", "1");
                QuicClient client = QuicClient.create(config)) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            assertEquals(QuicVersion.V1, c.version());
            byte[] d = LoopbackTest.data(8, 50_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            c.close();
        }
    }

    @Test
    void javaClientWithoutRestartFailsOnAioquicsVersionNegotiation() throws Exception {
        try (PythonServer py = new PythonServer("--version", "1");
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V2))) {
            QuicConnectionException e = org.junit.jupiter.api.Assertions.assertThrows(QuicConnectionException.class,
                    () -> client.connect(py.address(), "localhost", Duration.ofSeconds(20)));
            assertEquals(ConnectionError.Kind.VERSION_MISMATCH, e.error().kind());
        }
    }

    @Test
    void javaClientSpeaksQuicVersion2() throws Exception {
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V2))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            assertEquals(QuicVersion.V2, c.version());
            byte[] d = LoopbackTest.data(6, 100_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d));
            c.close();
        }
    }

    /**
     * Key updates in version 2, started by the Java client, each followed by an echo: both sides
     * derive the next keys with "quicv2 ku" (RFC 9369 section 3.3.2), as aioquic has since 1.7.1.
     */
    @Test
    void javaClientUpdatesKeysInVersion2() throws Exception {
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V2))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            assertEquals(QuicVersion.V2, c.version());
            long before = c.stats().keyUpdates();
            for (int i = 0; i < 3; i++) {
                LoopbackTest.pollUntil(c::updateKeys, Duration.ofSeconds(10));
                byte[] d = LoopbackTest.data(200 + i, 300_000);
                assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d), "after update " + (i + 1));
            }
            assertTrue(c.stats().keyUpdates() >= before + 3, c.stats().toString());
            c.close();
        }
    }

    // ---------------------------------------------------------------------------------------
    // Migration

    /**
     * aioquic's client moves to a new port with the Java server's next connection ID while four
     * streams of 4 MB are echoed: the server follows it, validating the new path.
     */
    @Test
    void aioquicClientMovesToANewPortMidTransfer() throws Exception {
        try (EchoServer server = new EchoServer(javaServer(null, null, false))) {
            String result = runClient(server.address(), "--streams", "4", "--size", "4000000", "--migrate-after", "0.15");
            assertEquals(Long.toString(4 * 4_000_000L), field(result, "bytes"));
            assertEquals("true", field(result, "migrated_while_busy"), result);
            int port = Integer.parseInt(field(result, "migrated_port"));
            QuicConnection c = server.accepted.poll(10, TimeUnit.SECONDS);
            assertNotNull(c);
            assertEquals(port, c.remoteAddress().getPort(), "the server followed the client");
            System.out.println("aioquic client moved to port " + port + ": " + result + " " + c.stats());
            assertTrue(server.errors().isEmpty(), server.errors().toString());
        }
    }

    /** The Java client rebinds to a new port in the middle of an echo; aioquic's server follows. */
    @Test
    void javaClientRebindsAgainstAioquic() throws Exception {
        try (PythonServer py = new PythonServer();
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V1))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            byte[] d = LoopbackTest.data(31, 8_000_000);
            java.util.concurrent.CompletableFuture<byte[]> echoed = new java.util.concurrent.CompletableFuture<>();
            Thread.ofVirtual().start(() -> {
                try {
                    echoed.complete(LoopbackTest.echo(c, d));
                } catch (Throwable t) {
                    echoed.completeExceptionally(t);
                }
            });
            LoopbackTest.pollUntil(() -> c.stats().sentPackets() > 500, Duration.ofSeconds(20));
            int before = c.localAddress().getPort();
            InetSocketAddress after = c.rebind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            assertTrue(after.getPort() != before);
            assertArrayEquals(EchoServer.sha256().digest(d), echoed.get(60, TimeUnit.SECONDS));
            byte[] more = LoopbackTest.data(32, 500_000);
            assertArrayEquals(EchoServer.sha256().digest(more), LoopbackTest.echo(c, more), "on the new path");
            assertEquals(after.getPort(), client.localAddress().getPort(), "the old socket is gone");
            c.close(5, "moved");
            assertEquals("TERMINATED 5 moved", py.await("TERMINATED"));
        }
    }

    /**
     * The Java client probes a new path (PATH_CHALLENGE from a new port) and aioquic's server
     * answers it there, so the migration completes and the connection carries on from the new
     * port. Its qlog shows the challenge received and a PATH_RESPONSE sent.
     */
    @Test
    void javaClientMigratesAndAioquicAnswersTheProbe() throws Exception {
        Path qlog = Files.createTempDirectory(dir, "qlog");
        try (PythonServer py = new PythonServer("--qlog", qlog.toString());
                QuicClient client = QuicClient.create(javaClient(null, null, QuicVersion.V1))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            InetSocketAddress before = c.localAddress();
            InetSocketAddress after = c.migrate(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            assertTrue(after.getPort() != before.getPort(), before + " -> " + after);
            assertEquals(after, c.localAddress());
            byte[] d = LoopbackTest.data(33, 300_000);
            assertArrayEquals(EchoServer.sha256().digest(d), LoopbackTest.echo(c, d), "on the new path");
            c.close();
            py.await("TERMINATED"); // the qlog is written as the connection ends
        }
        String trace;
        try (Stream<Path> files = Files.list(qlog)) {
            List<Path> all = files.toList();
            assertEquals(1, all.size(), all.toString());
            trace = Files.readString(all.get(0));
        }
        assertTrue(count(trace, "\"frame_type\": \"path_challenge\"") > 0, "aioquic received the probe");
        assertTrue(count(trace, "\"frame_type\": \"path_response\"") > 0, "and answered it");
    }

    private static int count(String text, String what) {
        int n = 0;
        for (int i = text.indexOf(what); i >= 0; i = text.indexOf(what, i + 1)) {
            n++;
        }
        return n;
    }

    /** A Java server that advertises a preferred address: aioquic's client, which does not use it, is unaffected. */
    @Test
    void aioquicClientIgnoresThePreferredAddress() throws Exception {
        ServerConfig config = javaServer(null, null, false).toBuilder()
                .preferredAddress(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), null).build();
        try (EchoServer server = new EchoServer(config)) {
            String result = runClient(server.address(), "--streams", "2", "--size", "200000");
            assertEquals(Long.toString(400_000L), field(result, "bytes"));
        }
    }

    // ---------------------------------------------------------------------------------------
    // RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11), with aioquic's implementation
    // (1.8.0 and later): reset_at_peer.py, which counts the frames from its qlog. Each side writes
    // SIZE pattern bytes and resets the stream at RELIABLE with CODE; aioquic resets before it
    // sends any of them, so exactly RELIABLE bytes leave it.

    private static final int SIZE = 300_000;
    private static final int RELIABLE = 123_457;
    private static final long CODE = 77;

    /** The bytes both sides write: (7i + 3) mod 251. */
    private static byte[] pattern(int length) {
        byte[] b = new byte[length];
        for (int i = 0; i < length; i++) {
            b[i] = (byte) ((7 * i + 3) % 251);
        }
        return b;
    }

    private static boolean isPattern(byte[] b) {
        return java.util.Arrays.equals(b, pattern(b.length));
    }

    private static TransportConfig resetStreamAt(boolean advertise) {
        return transport().toBuilder().resetStreamAt(advertise).build();
    }

    private static ClientConfig resetStreamAtClient(boolean advertise) {
        TlsConfig tls = TlsConfig.builder().serverName("localhost").trustManager(TestCerts.CA.trustManager())
                .alpnProtocols("microproxy-test").build();
        return ClientConfig.builder(tls).transport(resetStreamAt(advertise)).version(QuicVersion.V1).build();
    }

    /** What a reader got before the reset: the bytes, and the reset's error code (-1 for none). */
    private record Prefix(byte[] data, long code) {
    }

    /** Reads until the stream ends or is reset. */
    private static Prefix readUntilReset(QuicStream s) throws IOException {
        java.io.ByteArrayOutputStream got = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        try (InputStream in = s.getInputStream()) {
            for (int n; (n = in.read(buf)) >= 0; ) {
                got.write(buf, 0, n);
            }
        } catch (QuicStreamException e) {
            assertEquals(QuicStreamException.Kind.RESET, e.kind(), e.toString());
            return new Prefix(got.toByteArray(), e.errorCode());
        }
        return new Prefix(got.toByteArray(), -1);
    }

    private static PythonServer resetAtServer(String... global) throws Exception {
        List<String> cmd = new ArrayList<>(List.of(python, script.resolve("reset_at_peer.py").toString()));
        cmd.addAll(List.of(global));
        cmd.addAll(List.of("server", "--certificate", certFile.toString(), "--private-key", keyFile.toString()));
        return new PythonServer(cmd);
    }

    private static String runResetAtClient(InetSocketAddress server, String... extra) throws Exception {
        List<String> cmd = new ArrayList<>(List.of(python, script.resolve("reset_at_peer.py").toString(), "client",
                "127.0.0.1", Integer.toString(server.getPort()), "--ca", caFile.toString()));
        cmd.addAll(List.of(extra));
        return run(cmd);
    }

    /** Asks reset_at_peer.py's server for its counts: "peer=<0|1> sent=<n> received=<n>". */
    private static String stats(QuicConnection c) throws IOException {
        QuicStream s = c.openBidirectionalStream();
        try (OutputStream out = s.getOutputStream()) {
            out.write("stats".getBytes(StandardCharsets.US_ASCII));
        }
        return new String(s.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);
    }

    /** A Java server answering each stream as reset_at_peer.py's server does. */
    private static QuicServer resetAtJavaServer(LinkedBlockingQueue<Prefix> received) throws IOException {
        ServerConfig config = javaServer(null, null, false).toBuilder().transport(resetStreamAt(true)).build();
        QuicServer server = QuicServer.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), config);
        Thread.ofVirtual().start(() -> {
            while (true) {
                QuicConnection c;
                try {
                    c = server.accept();
                } catch (IOException e) {
                    return;
                }
                Thread.ofVirtual().start(() -> {
                    try {
                        while (true) {
                            QuicStream s = c.acceptStream();
                            Thread.ofVirtual().start(() -> answer(s, received));
                        }
                    } catch (IOException e) {
                        // the connection ended
                    }
                });
            }
        });
        return server;
    }

    /** "send SIZE RELIABLE CODE": write and reset at RELIABLE; otherwise read to the reset and say what came. */
    private static void answer(QuicStream s, LinkedBlockingQueue<Prefix> received) {
        try {
            Prefix p = readUntilReset(s);
            String text = new String(p.data(), StandardCharsets.US_ASCII);
            OutputStream out = s.getOutputStream();
            if (p.code() < 0 && text.startsWith("send ")) {
                String[] f = text.split(" ");
                out.write(pattern(Integer.parseInt(f[1])));
                out.flush();
                s.resetAt(Long.parseLong(f[3]), Long.parseLong(f[2]));
                return;
            }
            received.add(p);
            out.write((p.code() + " " + p.data().length + " " + (isPattern(p.data()) ? 1 : 0))
                    .getBytes(StandardCharsets.US_ASCII));
            out.close();
        } catch (IOException e) {
            // the connection ended
        }
    }

    @Test
    void aioquicClientResetsAtAReliableSizeAndTheJavaServerReadsThePrefix() throws Exception {
        LinkedBlockingQueue<Prefix> received = new LinkedBlockingQueue<>();
        try (QuicServer server = resetAtJavaServer(received)) {
            String result = runResetAtClient(server.localAddress(), "--send", Integer.toString(SIZE),
                    Integer.toString(RELIABLE), Long.toString(CODE));
            assertEquals("true", field(result, "peer_reset_stream_at"), "the Java server advertised it");
            assertTrue(Integer.parseInt(field(result, "reset_stream_at_sent")) >= 1, result);
            Prefix p = received.poll(10, TimeUnit.SECONDS);
            assertNotNull(p);
            assertEquals(CODE, p.code());
            assertEquals(RELIABLE, p.data().length, "aioquic sent exactly the reliable prefix");
            assertTrue(isPattern(p.data()));
            assertTrue(result.contains("\"server_saw\": {\"code\": " + CODE + ", \"bytes\": " + RELIABLE
                    + ", \"pattern\": true}"), result);
        }
    }

    @Test
    void javaServerResetsAtAReliableSizeAndTheAioquicClientReadsThePrefix() throws Exception {
        try (QuicServer server = resetAtJavaServer(new LinkedBlockingQueue<>())) {
            String result = runResetAtClient(server.localAddress(), "--receive", Integer.toString(SIZE),
                    Integer.toString(RELIABLE), Long.toString(CODE));
            assertTrue(Integer.parseInt(field(result, "reset_stream_at_received")) >= 1, result);
            Matcher m = Pattern.compile("\"received\": \\{\"code\": (\\d+), \"bytes\": (\\d+), \"pattern\": true}")
                    .matcher(result);
            assertTrue(m.find(), result);
            assertEquals(CODE, Long.parseLong(m.group(1)));
            int bytes = Integer.parseInt(m.group(2));
            assertTrue(bytes >= RELIABLE && bytes <= SIZE, "aioquic delivered " + bytes + " bytes");
        }
    }

    @Test
    void javaClientResetsAtAReliableSizeAndTheAioquicServerReadsThePrefix() throws Exception {
        try (PythonServer py = resetAtServer();
                QuicClient client = QuicClient.create(resetStreamAtClient(true))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            QuicStream s = c.openBidirectionalStream();
            OutputStream out = s.getOutputStream();
            out.write(pattern(SIZE));
            out.flush();
            s.resetAt(CODE, RELIABLE);
            String[] seen = py.await("RESET ").split(" ");
            assertEquals(Long.toString(CODE), seen[2]);
            int bytes = Integer.parseInt(seen[3]);
            assertTrue(bytes >= RELIABLE && bytes <= SIZE, "aioquic delivered " + bytes + " bytes");
            assertEquals("1", seen[4], "the bytes are the pattern");
            assertEquals(CODE + " " + bytes + " 1", new String(s.getInputStream().readAllBytes(),
                    StandardCharsets.US_ASCII), "its answer on the stream");
            String stats = stats(c);
            assertTrue(stats.startsWith("peer=1 "), stats);
            assertTrue(Integer.parseInt(stats.replaceAll(".*received=(\\d+).*", "$1")) >= 1, stats);
            c.close();
        }
    }

    @Test
    void aioquicServerResetsAtAReliableSizeAndTheJavaClientReadsThePrefix() throws Exception {
        try (PythonServer py = resetAtServer();
                QuicClient client = QuicClient.create(resetStreamAtClient(true))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            QuicStream s = c.openBidirectionalStream();
            try (OutputStream out = s.getOutputStream()) {
                out.write(("send " + SIZE + " " + RELIABLE + " " + CODE).getBytes(StandardCharsets.US_ASCII));
            }
            Prefix p = readUntilReset(s);
            assertEquals(CODE, p.code());
            assertEquals(RELIABLE, p.data().length, "aioquic sent exactly the reliable prefix");
            assertTrue(isPattern(p.data()));
            String stats = stats(c);
            assertTrue(Integer.parseInt(stats.replaceAll(".*sent=(\\d+).*", "$1")) >= 1, stats);
            c.close();
        }
    }

    /**
     * When aioquic does not advertise reset_stream_at, the Java client may not send RESET_STREAM_AT
     * (draft-11 section 3), so its resetAt sends RESET_STREAM; aioquic still sees the client's
     * parameter.
     */
    @Test
    void javaClientSendsResetStreamToAnAioquicServerThatDoesNotAdvertiseIt() throws Exception {
        try (PythonServer py = resetAtServer("--no-reset-stream-at");
                QuicClient client = QuicClient.create(resetStreamAtClient(true))) {
            QuicConnection c = client.connect(py.address(), "localhost", Duration.ofSeconds(20));
            QuicStream s = c.openBidirectionalStream();
            OutputStream out = s.getOutputStream();
            out.write(pattern(SIZE));
            out.flush();
            s.resetAt(CODE, RELIABLE);
            assertEquals(Long.toString(CODE), py.await("RESET ").split(" ")[2]);
            assertEquals("peer=1 sent=0 received=0", stats(c));
            c.close();
        }
    }
}
