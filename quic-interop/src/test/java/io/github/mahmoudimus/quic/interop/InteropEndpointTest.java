package io.github.mahmoudimus.quic.interop;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.interfaces.ECPrivateKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.CopyOnWriteArrayList;
import io.github.mahmoudimus.quic.CipherSuite;
import io.github.mahmoudimus.quic.ConnectionId;
import io.github.mahmoudimus.quic.QuicConnection;
import io.github.mahmoudimus.quic.QuicVersion;
import io.github.mahmoudimus.quic.connection.ClientConfig;
import io.github.mahmoudimus.quic.connection.ConnectionEvent;
import io.github.mahmoudimus.quic.connection.TransportConfig;
import io.github.mahmoudimus.quic.packet.PacketType;
import io.github.mahmoudimus.quic.params.PreferredAddress;
import io.github.mahmoudimus.quic.tls.TlsConfig;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class InteropEndpointTest {
    @TempDir static Path certificates;
    @TempDir Path temporary;

    @BeforeAll
    static void certificates() throws Exception {
        Path store = certificates.resolve("identity.p12");
        Process keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=localhost",
                "-ext", "SAN=DNS:localhost", "-validity", "2", "-keystore", store.toString(),
                "-storetype", "PKCS12", "-storepass", "interop-password", "-keypass", "interop-password", "-noprompt")
                .redirectErrorStream(true).start();
        String output = new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(keytool.waitFor(15, java.util.concurrent.TimeUnit.SECONDS), output);
        assertEquals(0, keytool.exitValue(), output);
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(store)) { keys.load(input, "interop-password".toCharArray()); }
        byte[] certificate = keys.getCertificate("server").getEncoded();
        Files.writeString(certificates.resolve("cert.pem"), pem("CERTIFICATE", certificate));
        Files.writeString(certificates.resolve("ca.pem"), pem("CERTIFICATE", certificate));
        ECPrivateKey key = (ECPrivateKey) keys.getKey("server", "interop-password".toCharArray());
        // Exercise the exact SEC1 + EC PARAMETERS format from the runner's certs.sh.
        byte[] scalar = key.getS().toByteArray();
        byte[] sec1 = new byte[51];
        byte[] prefix = {0x30, 0x31, 2, 1, 1, 4, 0x20};
        System.arraycopy(prefix, 0, sec1, 0, prefix.length);
        int copy = Math.min(32, scalar.length);
        System.arraycopy(scalar, scalar.length - copy, sec1, 7 + 32 - copy, copy);
        byte[] parameters = {6, 8, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 3, 1, 7};
        sec1[39] = (byte) 0xa0;
        sec1[40] = 10;
        System.arraycopy(parameters, 0, sec1, 41, parameters.length);
        Files.writeString(certificates.resolve("priv.key"), pem("EC PARAMETERS", parameters) + pem("EC PRIVATE KEY", sec1));
        Files.writeString(certificates.resolve("pkcs8.key"), pem("PRIVATE KEY", key.getEncoded()));
        Files.writeString(certificates.resolve("sec1-only.key"), pem("EC PRIVATE KEY", sec1));
    }

    @Test
    void readsRunnerSec1AndPkcs8Keys() throws Exception {
        var expected = ((ECPrivateKey) EndpointCertificates.key(certificates.resolve("pkcs8.key"))).getS();
        assertEquals(expected, ((ECPrivateKey) EndpointCertificates.key(certificates.resolve("priv.key"))).getS());
        assertEquals(expected, ((ECPrivateKey) EndpointCertificates.key(certificates.resolve("sec1-only.key"))).getS());
    }

    @ParameterizedTest
    @ValueSource(strings = {"handshake", "transfer", "retry", "chacha20", "keyupdate", "multiconnect", "resumption", "zerortt", "http3"})
    @Timeout(90)
    @SuppressWarnings("try") // Close explicitly to assert that the accept loop has stopped.
    void endpointTransfersParallelFilesOverRealUdp(String testcase) throws Exception {
        Path www = Files.createDirectory(temporary.resolve("www"));
        Path nested = Files.createDirectory(www.resolve("nested"));
        byte[] first = data(42, 1_200_123);
        byte[] second = data(43, 500_123);
        Files.write(www.resolve("first"), first);
        Files.write(nested.resolve("second file"), second);
        Map<String, String> serverEnv = environment(testcase.equals("keyupdate") ? "transfer" : testcase, www);
        InteropEndpoint.Options serverOptions = InteropEndpoint.Options.from(serverEnv);
        try (var server = InteropEndpoint.startServer(serverOptions, new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))) {
            var completed = new CopyOnWriteArrayList<QuicConnection>();
            server.server.observe(new QuicConnection.Observer() {
                @Override public void handshakeCompleted(QuicConnection connection, java.time.Duration elapsed) {
                    completed.add(connection);
                }
            });
            Thread acceptor = accept(server);
            Map<String, String> clientEnv = environment(testcase, www);
            int port = server.server.localAddress().getPort();
            clientEnv.put("REQUESTS", "https://localhost:" + port + "/first https://localhost:" + port + "/nested/second%20file");
            assertEquals(0, InteropEndpoint.execute(clientEnv), testcase);
            Path downloads = Path.of(clientEnv.get("DOWNLOADS"));
            assertArrayEquals(first, Files.readAllBytes(downloads.resolve("first")));
            assertArrayEquals(second, Files.readAllBytes(downloads.resolve("nested/second file")));
            assertEquals(testcase.equals("multiconnect") || testcase.equals("resumption") || testcase.equals("zerortt") ? 2 : 1,
                    server.connections.get());
            if (testcase.equals("retry")) assertTrue(server.server.endpointStats().retriesSent() >= 1);
            if (testcase.equals("chacha20")) {
                assertFalse(completed.isEmpty());
                for (QuicConnection connection : completed) assertEquals(CipherSuite.TLS_CHACHA20_POLY1305_SHA256, connection.cipherSuite());
            }
            if (testcase.equals("resumption") || testcase.equals("zerortt")) {
                assertEquals(2, completed.size());
                assertFalse(completed.getFirst().isResumed());
                assertTrue(completed.getLast().isResumed());
                assertEquals(testcase.equals("zerortt"), completed.getLast().earlyDataAccepted());
            }
            if (testcase.equals("keyupdate")) {
                assertTrue(completed.getFirst().stats().keyUpdates() >= 1);
            }
            assertTrue(Files.size(Path.of(clientEnv.get("SSLKEYLOGFILE"))) > 0);
            try (var logs = Files.list(Path.of(clientEnv.get("QLOGDIR")))) {
                Path log = logs.findFirst().orElseThrow();
                assertTrue(Files.readString(log).startsWith("\u001e{\"qlog_version\":\"0.3\""));
            }
            server.close();
            acceptor.join(5000);
            assertFalse(acceptor.isAlive());
        }
    }

    @Test
    @Timeout(30)
    void zeroRttDownloadsTheRunnersFortyLongFilenameRequests() throws Exception {
        Path www = Files.createDirectory(temporary.resolve("www"));
        Map<String, String> env = environment("zerortt", www);
        try (var server = InteropEndpoint.startServer(InteropEndpoint.Options.from(env), new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                var capture = new DatagramCapture(server.server.localAddress())) {
            accept(server);
            AtomicReference<CipherSuite> cipher = new AtomicReference<>();
            server.server.observe(new QuicConnection.Observer() {
                @Override public void handshakeCompleted(QuicConnection connection, java.time.Duration elapsed) {
                    cipher.set(connection.cipherSuite());
                }
            });
            StringBuilder requests = new StringBuilder();
            for (int i = 0; i < 40; i++) {
                String name = "a".repeat(247) + String.format("%03d", i);
                Files.write(www.resolve(name), data(i, 32));
                if (!requests.isEmpty()) requests.append(' ');
                requests.append("https://localhost:").append(capture.port()).append('/').append(name);
            }
            env.put("REQUESTS", requests.toString());
            assertEquals(0, InteropEndpoint.execute(env));
            assertEquals(2, server.connections.get());
            for (int i = 0; i < 40; i++) {
                String name = "a".repeat(247) + String.format("%03d", i);
                assertArrayEquals(data(i, 32), Files.readAllBytes(Path.of(env.get("DOWNLOADS")).resolve(name)));
            }
            String earlySecret = Files.readAllLines(Path.of(env.get("SSLKEYLOGFILE"))).stream()
                    .filter(line -> line.startsWith("CLIENT_EARLY_TRAFFIC_SECRET ")).findFirst().orElseThrow().split(" ")[2];
            DatagramCapture.Bytes bytes = capture.bytes(cipher.get(), HexFormat.of().parseHex(earlySecret));
            // Count unique STREAM octets decrypted from actual 0-RTT packets, not merely TLS
            // early-data acceptance. The runner permits under 5 KB of client 1-RTT payload.
            assertTrue(bytes.zeroRttStream() >= 39L * 257 * 4 / 5, "early GET bytes: " + bytes);
            assertTrue(bytes.oneRttPackets() <= 5000, "client 1-RTT packet bytes: " + bytes);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"handshake", "http3"})
    @Timeout(30)
    void missingFileFailsAndDoesNotPublishDownload(String testcase) throws Exception {
        Path www = Files.createDirectory(temporary.resolve("www"));
        Map<String, String> env = environment(testcase, www);
        try (var server = InteropEndpoint.startServer(InteropEndpoint.Options.from(env), new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))) {
            accept(server);
            env.put("REQUESTS", "https://localhost:" + server.server.localAddress().getPort() + "/missing");
            assertEquals(1, InteropEndpoint.execute(env));
            assertFalse(Files.exists(Path.of(env.get("DOWNLOADS")).resolve("missing")));
        }
    }

    @Test
    @Timeout(30)
    void unknownCertificateAuthorityIsRejected() throws Exception {
        Path www = Files.createDirectory(temporary.resolve("www"));
        Files.writeString(www.resolve("file"), "content");
        Map<String, String> env = environment("handshake", www);
        // Without the mounted CA, the JDK's default trust store rejects this certificate.
        Path untrusted = Files.createDirectory(temporary.resolve("untrusted"));
        env.put("CERTS", untrusted.toString());
        Map<String, String> serverEnv = environment("handshake", www);
        try (var server = InteropEndpoint.startServer(InteropEndpoint.Options.from(serverEnv), new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))) {
            accept(server);
            env.put("REQUESTS", "https://localhost:" + server.server.localAddress().getPort() + "/file");
            assertEquals(1, InteropEndpoint.execute(env));
            assertFalse(Files.exists(Path.of(env.get("DOWNLOADS")).resolve("file")));
        }
    }

    @Test
    @Timeout(30)
    void certificateHostnameMismatchIsRejected() throws Exception {
        Path www = Files.createDirectory(temporary.resolve("www"));
        Files.writeString(www.resolve("file"), "content");
        Map<String, String> env = environment("handshake", www);
        try (var server = InteropEndpoint.startServer(InteropEndpoint.Options.from(env), new InetSocketAddress("127.0.0.1", 0))) {
            accept(server);
            env.put("REQUESTS", "https://127.0.0.1:" + server.server.localAddress().getPort() + "/file");
            assertEquals(1, InteropEndpoint.execute(env));
            assertFalse(Files.exists(Path.of(env.get("DOWNLOADS")).resolve("file")));
        }
    }

    @Test
    void onlyTheClientSupportsConnectionMigration() {
        // The server's case waits for the library to validate its preferred path (RFC 9000 section 9.6.3).
        assertFalse(InteropEndpoint.supports("server", "connectionmigration"));
        assertTrue(InteropEndpoint.supports("client", "connectionmigration"));
        assertFalse(InteropEndpoint.supports("server", "keyupdate"));
    }

    @Test
    void bothRolesSupportV2() {
        assertTrue(InteropEndpoint.supports("client", "v2"));
        assertTrue(InteropEndpoint.supports("server", "v2"));
    }

    /**
     * The runner's v2 case through both adapter roles, as the wire shows it (RFC 9368, RFC 9369):
     * the client's first Initial is in version 1, the server answers in version 2 from its first
     * Initial on, and every Handshake packet of either side is in version 2, which is what the
     * runner checks in its traces. A client that starts in version 2 or a server that stays in
     * version 1 fails here. Without both halves, as when either side runs another case, every long
     * header stays in version 1, which the runner's other cases require.
     */
    @ParameterizedTest(name = "client {0}, server {1}")
    @CsvSource({"v2, v2, V2", "handshake, v2, V1", "v2, handshake, V1", "handshake, handshake, V1"})
    @Timeout(60)
    void v2CaseMovesFromVersionOneToVersionTwoOnTheWire(String clientTestcase, String serverTestcase,
            QuicVersion negotiated) throws Exception {
        Path www = Files.createDirectory(temporary.resolve("www"));
        byte[] file = data(55, 1024);
        Files.write(www.resolve("file"), file);
        try (var server = InteropEndpoint.startServer(InteropEndpoint.Options.from(environment(serverTestcase, www)),
                        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                var capture = new DatagramCapture(server.server.localAddress())) {
            var served = new CopyOnWriteArrayList<QuicConnection>();
            server.server.observe(new QuicConnection.Observer() {
                @Override public void handshakeCompleted(QuicConnection connection, java.time.Duration elapsed) {
                    served.add(connection);
                }
            });
            accept(server);
            Map<String, String> env = environment(clientTestcase, www);
            env.put("REQUESTS", "https://localhost:" + capture.port() + "/file");
            assertEquals(0, InteropEndpoint.execute(env));
            assertArrayEquals(file, Files.readAllBytes(Path.of(env.get("DOWNLOADS")).resolve("file")));
            assertEquals(1, served.size());
            assertEquals(negotiated, served.getFirst().version());

            List<DatagramCapture.LongHeader> client = capture.longHeaders(true);
            List<DatagramCapture.LongHeader> answers = capture.longHeaders(false);
            assertEquals(new DatagramCapture.LongHeader(PacketType.INITIAL, QuicVersion.V1), client.getFirst(),
                    "the client's first packet: " + client);
            assertEquals(new DatagramCapture.LongHeader(PacketType.INITIAL, negotiated), answers.getFirst(),
                    "the server's first packet: " + answers);
            for (List<DatagramCapture.LongHeader> side : List.of(client, answers)) {
                List<DatagramCapture.LongHeader> handshake = side.stream()
                        .filter(h -> h.type() == PacketType.HANDSHAKE).toList();
                assertFalse(handshake.isEmpty(), "Handshake packets: " + side);
                for (DatagramCapture.LongHeader h : handshake) assertEquals(negotiated, h.version(), "Handshake: " + side);
            }
            // The server never sends a version-1 Initial once it chose version 2 (it chooses before its first).
            for (DatagramCapture.LongHeader h : answers) assertEquals(negotiated, h.version(), "server: " + answers);
            if (negotiated == QuicVersion.V1) {
                for (DatagramCapture.LongHeader h : client) assertEquals(QuicVersion.V1, h.version(), "client: " + client);
            }
        }
    }

    @Test
    void preferredAddressIsTheServersOwnHostOnAnotherPort() throws Exception {
        InetAddress v4 = InetAddress.getByName("193.167.100.100");
        InetAddress v6 = InetAddress.getByName("fd00:cafe:cafe:100::100");
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        InetAddress linkLocal = InetAddress.getByName("fe80::1");
        List<InetAddress> interfaces = List.of(loopback, InetAddress.getByName("::1"), linkLocal, v6, v4,
                InetAddress.getByName("193.167.100.101"));
        // The runner's server binds the wildcard: it prefers its first usable interface address of each family.
        assertArrayEquals(new InetSocketAddress[] {new InetSocketAddress(v4, 0), new InetSocketAddress(v6, 0)},
                InteropEndpoint.preferredAddresses(InetAddress.getByName("::"), interfaces));
        assertArrayEquals(new InetSocketAddress[] {new InetSocketAddress(v4, 0), null},
                InteropEndpoint.preferredAddresses(InetAddress.getByName("0.0.0.0"), List.of(loopback, v4)));
        // A server bound to one address prefers that address, whatever its interfaces hold.
        assertArrayEquals(new InetSocketAddress[] {new InetSocketAddress(loopback, 0), null},
                InteropEndpoint.preferredAddresses(loopback, interfaces));
        assertArrayEquals(new InetSocketAddress[] {null, new InetSocketAddress(v6, 0)},
                InteropEndpoint.preferredAddresses(v6, List.of()));
        // Loopback, link-local, wildcard and multicast addresses are no use to a client elsewhere.
        IOException none = assertThrows(IOException.class, () -> InteropEndpoint.preferredAddresses(
                InetAddress.getByName("::"), List.of(loopback, linkLocal, InetAddress.getByName("0.0.0.0"),
                        InetAddress.getByName("ff02::1"))));
        assertTrue(none.getMessage().contains("preferred address"), none.getMessage());
    }

    /**
     * Both roles of the runner's connectionmigration case through the adapter: the client follows
     * the preferred address the server advertises, and the transfer completes there. The runner
     * starts its client with {@code transfer} for this case, so both client testcases follow it.
     */
    @ParameterizedTest
    @ValueSource(strings = {"connectionmigration", "transfer"})
    @Timeout(60)
    void connectionMigrationClientMovesToTheServersPreferredAddress(String clientTestcase) throws Exception {
        Path www = Files.createDirectory(temporary.resolve("www"));
        byte[] file = data(44, 2_000_123);
        Files.write(www.resolve("file"), file);
        Map<String, String> serverEnv = environment("connectionmigration", www);
        Path serverQlog = temporary.resolve("server-qlog");
        serverEnv.put("QLOGDIR", serverQlog.toString());
        try (var server = InteropEndpoint.startServer(InteropEndpoint.Options.from(serverEnv), new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))) {
            var served = new CopyOnWriteArrayList<QuicConnection>();
            server.server.observe(new QuicConnection.Observer() {
                @Override public void handshakeCompleted(QuicConnection connection, java.time.Duration elapsed) {
                    served.add(connection);
                }
            });
            accept(server);
            int port = server.server.localAddress().getPort();
            Map<String, String> clientEnv = environment(clientTestcase, www);
            clientEnv.put("REQUESTS", "https://localhost:" + port + "/file");
            assertEquals(0, InteropEndpoint.execute(clientEnv));
            assertArrayEquals(file, Files.readAllBytes(Path.of(clientEnv.get("DOWNLOADS")).resolve("file")));
            assertEquals(1, served.size());
            int preferred = served.getFirst().localAddress().getPort();
            assertNotEquals(port, preferred, "the server answers from its preferred address");
            // PATH_CHALLENGE and PATH_RESPONSE are encrypted: the client's qlog records the probe of
            // the preferred path and the switch, which only a matching PATH_RESPONSE causes.
            Path clientQlog = Path.of(clientEnv.get("QLOGDIR"));
            String to = "127.0.0.1:" + preferred + "\"";
            assertTrue(qlog(clientQlog, "client", "connectivity:path_probe").stream().anyMatch(e -> e.contains(to)),
                    "probe of the preferred path");
            assertTrue(qlog(clientQlog, "client", "connectivity:path_updated").stream()
                    .anyMatch(e -> e.contains(to) && e.contains("\"validated\":true")), "switch to the validated path");
            assertTrue(qlog(serverQlog, "server", "connectivity:path_updated").stream()
                    .anyMatch(e -> e.contains("\"local\":\"/127.0.0.1:" + preferred + "\"")), "server moved");
        }
    }

    /**
     * The adapter server's preferred address as the wire shows it: every client datagram to the
     * preferred address follows handshake confirmation and carries the connection ID the server
     * issued in preferred_address, which the handshake path never used.
     */
    @Test
    @Timeout(60)
    void preferredAddressDatagramsCarryTheAdvertisedConnectionId() throws Exception {
        byte[] file = data(45, 2_000_123);
        byte[] second = data(46, 300_123);
        try (var fixture = new MigrationFixture("connectionmigration", file, second);
                var client = fixture.client()) {
            assertArrayEquals(file, client.get("/file", java.time.Duration.ofSeconds(30)));
            client.drive(() -> client.sawEvent(ConnectionEvent.PathUpdated.class), java.time.Duration.ofSeconds(10));
            PreferredAddress advertised = client.connection.peerParams().preferredAddress();
            assertNotNull(advertised);
            InetSocketAddress preferred = advertised.ipv4();
            assertEquals(fixture.primary.getAddress(), preferred.getAddress());
            assertNotEquals(fixture.primary.getPort(), preferred.getPort());
            assertNull(advertised.ipv6(), "a server bound to one IPv4 address prefers only that");
            assertEquals(preferred, client.connection.remoteAddress());
            ConnectionId cid = advertised.connectionId();
            List<CapturingClient.Sent> toPreferred = client.sent.stream().filter(s -> s.to().equals(preferred)).toList();
            assertFalse(toPreferred.isEmpty());
            for (CapturingClient.Sent s : toPreferred) {
                assertTrue(s.afterConfirmation(), "no datagram to the preferred address before confirmation");
                assertTrue(s.shortHeader());
                assertEquals(cid, s.dcid(cid.length()));
            }
            CapturingClient.Sent handshakePath = client.sent.stream()
                    .filter(s -> s.to().equals(fixture.primary) && s.shortHeader()).findFirst().orElseThrow();
            assertNotEquals(cid, handshakePath.dcid(cid.length()), "a new connection ID on the new path");
            // After the move every datagram goes to the preferred address with its connection ID.
            int before = client.sent.size();
            assertArrayEquals(second, client.get("/second", java.time.Duration.ofSeconds(30)));
            List<CapturingClient.Sent> later = client.sent.subList(before, client.sent.size());
            assertFalse(later.isEmpty());
            for (CapturingClient.Sent s : later) {
                assertEquals(preferred, s.to());
                assertEquals(cid, s.dcid(cid.length()));
            }
            assertEquals(preferred.getPort(), fixture.served().localAddress().getPort());
            String to = "127.0.0.1:" + preferred.getPort() + "\"";
            assertTrue(qlog(fixture.clientQlog, "client", "connectivity:path_probe").stream().anyMatch(e -> e.contains(to)));
            assertTrue(qlog(fixture.clientQlog, "client", "connectivity:path_updated").stream()
                    .anyMatch(e -> e.contains(to) && e.contains("\"validated\":true")));
        }
    }

    /**
     * Reproduces a core gap, kept here for the separate core task: RFC 9000 section 9.6.3 has the
     * server validate the new path before it sends non-probing packets from its preferred address,
     * and the upstream runner fails a server whose first packet on a new path has no PATH_CHALLENGE.
     * The library's server treats the client's unchanged address as validated, so it never
     * challenges the preferred path: this client receives no PATH_CHALLENGE at all.
     */
    @Test
    @Disabled("core defect: the server sends no PATH_CHALLENGE on its preferred-address path (RFC 9000 section 9.6.3); "
            + "the server connectionmigration case stays unsupported until it is fixed")
    @Timeout(60)
    void serverChallengesItsPreferredPath() throws Exception {
        byte[] file = data(54, 300_123);
        try (var fixture = new MigrationFixture("connectionmigration", file, file); var client = fixture.client()) {
            assertArrayEquals(file, client.get("/file", java.time.Duration.ofSeconds(30)));
            client.drive(() -> client.sawEvent(ConnectionEvent.PathUpdated.class), java.time.Duration.ofSeconds(10));
            assertArrayEquals(file, client.get("/second", java.time.Duration.ofSeconds(30)));
            assertTrue(client.connection.pathChallengesReceived() >= 1, "the server never challenged its preferred path");
        }
    }

    /** The ordinary transfer case advertises no preferred address, so its client stays put. */
    @Test
    @Timeout(30)
    void transferServerAdvertisesNoPreferredAddress() throws Exception {
        byte[] file = data(47, 100_123);
        try (var fixture = new MigrationFixture("transfer", file, file); var client = fixture.client()) {
            assertArrayEquals(file, client.get("/file", java.time.Duration.ofSeconds(30)));
            assertNull(client.connection.peerParams().preferredAddress());
            assertTrue(client.sent.stream().allMatch(s -> s.to().equals(fixture.primary)));
            assertTrue(qlog(fixture.clientQlog, "client", "connectivity:path_probe").isEmpty());
        }
    }

    /** RFC 9000 section 9.6: a client that cannot validate the preferred path keeps the original one. */
    @Test
    @Timeout(60)
    void unreachablePreferredAddressLeavesTheClientOnTheOriginalPath() throws Exception {
        byte[] file = data(48, 2_000_123);
        byte[] second = data(49, 300_123);
        try (var fixture = new MigrationFixture("connectionmigration", file, second);
                var client = fixture.client()) {
            client.dropTo(address -> !address.equals(fixture.primary));
            assertArrayEquals(file, client.get("/file", java.time.Duration.ofSeconds(30)));
            client.drive(() -> client.sawEvent(ConnectionEvent.PathProbeFailed.class), java.time.Duration.ofSeconds(20));
            InetSocketAddress preferred = client.connection.peerParams().preferredAddress().ipv4();
            assertTrue(client.sent.stream().anyMatch(s -> s.to().equals(preferred) && s.dropped()), "it probed");
            assertFalse(client.sawEvent(ConnectionEvent.PathUpdated.class));
            assertEquals(fixture.primary, client.connection.remoteAddress());
            int before = client.sent.size();
            assertArrayEquals(second, client.get("/second", java.time.Duration.ofSeconds(30)));
            assertTrue(client.sent.subList(before, client.sent.size()).stream().allMatch(s -> s.to().equals(fixture.primary)));
            assertEquals(fixture.primary.getPort(), fixture.served().localAddress().getPort());
            assertFalse(qlog(fixture.clientQlog, "client", "connectivity:path_probe_failed").isEmpty());
        }
    }

    /**
     * The server's PATH_RESPONSE arrives after the client gave up on the preferred path: the client
     * ignores it and the connection carries on where it was.
     */
    @Test
    @Timeout(60)
    void validationAfterTheProbeDeadlineIsIgnored() throws Exception {
        byte[] file = data(50, 2_000_123);
        byte[] second = data(51, 300_123);
        try (var fixture = new MigrationFixture("connectionmigration", file, second);
                var client = fixture.client()) {
            client.holdFrom(address -> !address.equals(fixture.primary),
                    () -> client.sawEvent(ConnectionEvent.PathProbeFailed.class));
            assertArrayEquals(file, client.get("/file", java.time.Duration.ofSeconds(30)));
            client.drive(() -> client.sawEvent(ConnectionEvent.PathProbeFailed.class) && !client.holding(),
                    java.time.Duration.ofSeconds(20));
            assertTrue(client.heldCount() >= 1, "the server answered, late");
            int before = client.sent.size();
            assertArrayEquals(second, client.get("/second", java.time.Duration.ofSeconds(30)));
            assertFalse(client.sawEvent(ConnectionEvent.PathUpdated.class));
            assertEquals(fixture.primary, client.connection.remoteAddress());
            assertTrue(client.sent.subList(before, client.sent.size()).stream().allMatch(s -> s.to().equals(fixture.primary)));
        }
    }

    /**
     * The server's PATH_RESPONSE arrives late but before the probe's deadline: the transfer runs on
     * the original path meanwhile, then moves to the preferred one and completes there.
     */
    @Test
    @Timeout(60)
    void lateValidationBeforeTheDeadlineStillMoves() throws Exception {
        byte[] file = data(52, 2_000_123);
        byte[] second = data(53, 300_123);
        try (var fixture = new MigrationFixture("connectionmigration", file, second);
                var client = fixture.client()) {
            int late = 8;
            client.holdFrom(address -> !address.equals(fixture.primary), () -> client.deliveredSinceHold() >= late);
            assertArrayEquals(file, client.get("/file", java.time.Duration.ofSeconds(30)));
            client.drive(() -> client.sawEvent(ConnectionEvent.PathUpdated.class), java.time.Duration.ofSeconds(10));
            assertTrue(client.heldCount() >= 1);
            assertTrue(client.deliveredSinceHold() >= late, "the original path kept working meanwhile");
            assertFalse(client.sawEvent(ConnectionEvent.PathProbeFailed.class));
            InetSocketAddress preferred = client.connection.peerParams().preferredAddress().ipv4();
            assertEquals(preferred, client.connection.remoteAddress());
            assertArrayEquals(second, client.get("/second", java.time.Duration.ofSeconds(30)));
            assertEquals(preferred.getPort(), fixture.served().localAddress().getPort());
        }
    }

    /** An adapter server for one testcase with two files, and capturing clients that trust it. */
    private final class MigrationFixture implements AutoCloseable {
        final InteropEndpoint.EndpointServer server;
        final InetSocketAddress primary;
        final Path clientQlog = temporary.resolve("capture-qlog");
        private final CopyOnWriteArrayList<QuicConnection> served = new CopyOnWriteArrayList<>();

        MigrationFixture(String testcase, byte[] file, byte[] second) throws Exception {
            Path www = Files.createDirectory(temporary.resolve("www"));
            Files.write(www.resolve("file"), file);
            Files.write(www.resolve("second"), second);
            Map<String, String> env = environment(testcase, www);
            env.put("QLOGDIR", temporary.resolve("server-qlog").toString());
            server = InteropEndpoint.startServer(InteropEndpoint.Options.from(env),
                    new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            server.server.observe(new QuicConnection.Observer() {
                @Override public void handshakeCompleted(QuicConnection connection, java.time.Duration elapsed) {
                    served.add(connection);
                }
            });
            accept(server);
            primary = server.server.localAddress();
        }

        CapturingClient client() throws Exception {
            TlsConfig tls = TlsConfig.builder().alpnProtocols("hq-interop").serverName("localhost")
                    .trustManager(EndpointCertificates.trust(certificates.resolve("ca.pem"))).build();
            ClientConfig config = ClientConfig.builder(tls).preferredAddress(true)
                    .transport(TransportConfig.builder().qlog(new JsonQlogSink(clientQlog, "client")).build()).build();
            return new CapturingClient(primary, config);
        }

        QuicConnection served() {
            assertEquals(1, served.size());
            return served.getFirst();
        }

        @Override public void close() { server.close(); }
    }

    /** The qlog records of events named {@code name} in a role's files under {@code directory}. */
    private static List<String> qlog(Path directory, String role, String name) throws IOException {
        List<String> events = new ArrayList<>();
        try (var files = Files.list(directory)) {
            for (Path file : files.filter(f -> f.getFileName().toString().startsWith(role + "-")).toList()) {
                for (String record : Files.readString(file).split("\u001e")) {
                    if (record.contains("\"name\":\"" + name + "\"")) events.add(record.strip());
                }
            }
        }
        return events;
    }

    private Map<String, String> environment(String testcase, Path www) {
        Map<String, String> env = new HashMap<>();
        env.put("TESTCASE", testcase);
        env.put("ROLE", "client");
        env.put("CERTS", certificates.toString());
        env.put("WWW", www.toString());
        env.put("DOWNLOADS", temporary.resolve("downloads").toString());
        env.put("SSLKEYLOGFILE", temporary.resolve(testcase + "-keys.log").toString());
        env.put("QLOGDIR", temporary.resolve(testcase + "-qlog").toString());
        return env;
    }

    private static Thread accept(InteropEndpoint.EndpointServer server) {
        return Thread.ofVirtual().start(() -> {
            try { server.acceptLoop(); }
            catch (IOException expected) { /* server closed by the test */ }
        });
    }

    private static byte[] data(long seed, int size) {
        byte[] bytes = new byte[size];
        new Random(seed).nextBytes(bytes);
        return bytes;
    }

    private static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
                + "\n-----END " + type + "-----\n";
    }
}
