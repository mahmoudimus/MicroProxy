package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.tls.CertificateAuthority;

/**
 * The launcher as a program of its own, for a native image of it: what a missing class, resource or setting would break
 * there. Runs only when it is told which program: {@code -Dmicroproxy.native.binary=<file>}.
 */
@EnabledIfSystemProperty(named = "microproxy.native.binary", matches = ".+")
class NativeBinaryTest {
    private static final String BINARY = System.getProperty("microproxy.native.binary");
    private static final Path EXAMPLES = DocsDriftTest.docsDir().resolve("../examples/starlark").toAbsolutePath().normalize();
    private static final Pattern LISTENING = Pattern.compile("MicroProxy listening on \\S*?:(\\d+)\\n");
    private static final Pattern STATS = Pattern.compile("stats listening on \\S*?:(\\d+)\\n");
    private static final Pattern ADMIN = Pattern.compile("Admin listening on \\S*?:(\\d+)\\n");
    private static final String[] ANYWHERE = {"--allow-all-destinations", "--connect-any-port", "--connect-ip-literals",
        "--connect-udp-any-port", "--port", "0"};

    @TempDir
    Path dir;

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private Path output;

    @AfterEach
    void close() throws Exception {
        for (AutoCloseable c : closeables) c.close();
    }

    static Stream<Path> scripts() throws IOException {
        return Files.list(EXAMPLES).filter(p -> p.toString().endsWith(".star")).sorted();
    }

    /** The interpreter finds what scripts can use by reflection. */
    @ParameterizedTest
    @MethodSource("scripts")
    void everyExampleScriptLoads(Path script) throws Exception {
        List<String> args = new ArrayList<>(List.of(ANYWHERE));
        args.addAll(List.of("--script", script.toString()));
        // As the example's Run line gives them
        Matcher variable = Pattern.compile("--script-var (\\S+)").matcher(Files.readString(script));
        while (variable.find()) args.addAll(List.of("--script-var", variable.group(1)));
        start(args.toArray(String[]::new));
    }

    @Test
    void aScriptUsesTheStandardLibrary() throws Exception {
        Path script = Files.writeString(dir.resolve("lib.star"), """
                load("@stdlib//base64", "base64")
                load("@stdlib//hashlib", "hashlib")
                load("@stdlib//json", "json")
                load("@stdlib//re", "re")

                def on_request(req, ctx):
                    found = re.search("a(.)c", req.path)
                    return response(200, json.encode({
                        "found": found.group(1),
                        "sha256": hashlib.sha256(b"x").hexdigest(),
                        "b64": base64.b64encode(b"native").decode("ascii"),
                        "ip": ctx.client_ip,
                    }))
                """);
        int port = start(with(ANYWHERE, "--script", script.toString()));
        String body = TestSupport.get(client(port, null), "http://example.com/abc").body();
        for (String part : List.of("\"found\":\"b\"", "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
                "bmF0aXZl", "127.0.0.1")) {
            assertTrue(body.contains(part), body);
        }
    }

    @Test
    void interceptsHttpsAndCompressesInEveryCoding() throws Exception {
        HttpsServer origin = TestSupport.httpsOrigin(CertificateAuthority.generate("Site CA").serverContext("localhost"),
                TestSupport.fixed(200, "text ".repeat(400)));
        closeables.add(() -> origin.stop(0));
        Path script = Files.writeString(dir.resolve("s.star"),
                "def on_response(req, res, ctx):\n    res.headers[\"content-type\"] = \"text/plain\"\n");
        for (String coding : List.of("gzip", "br", "zstd", "deflate")) {
            Path ca = dir.resolve(coding + ".p12");
            int port = start(with(ANYWHERE, "--mitm", "--mitm-ca", ca.toString(), "--mitm-trust-all", "--script", script.toString(),
                    "--compress-responses", "1", "--compress-responses-codings", coding));
            HttpResponse<String> response = TestSupport.send(client(port, dir.resolve(coding + ".pem")),
                    java.net.http.HttpRequest.newBuilder(java.net.URI.create("https://localhost:" + origin.getAddress().getPort() + "/"))
                            .header("Accept-Encoding", coding).build());
            assertEquals(200, response.statusCode(), output());
            assertEquals(coding, response.headers().firstValue("content-encoding").orElse(""));
        }
    }

    /** Certificates are judged as on a JVM: one of nobody's is refused. */
    @Test
    void aServerWithoutATrustedCertificateIsRefused() throws Exception {
        HttpsServer origin = TestSupport.httpsOrigin(CertificateAuthority.generate("Site CA").serverContext("localhost"),
                TestSupport.fixed(200, "no"));
        closeables.add(() -> origin.stop(0));
        int port = start(with(ANYWHERE, "--mitm", "--mitm-ca", dir.resolve("ca.p12").toString()));
        assertEquals(502, TestSupport.get(client(port, dir.resolve("ca.pem")),
                "https://localhost:" + origin.getAddress().getPort() + "/").statusCode());
    }

    @Test
    void servesHttp3AndUdpWithALogin() throws Exception {
        X509Certificate anchor = keyStore(dir.resolve("site.p12"));
        Files.writeString(dir.resolve("users"), "me:secret\n");
        int port = start(with(ANYWHERE, "--listener-keystore", dir.resolve("site.p12").toString(), "--listener-keystore-password",
                "secret", "--http3", "--proxy-auth-file", dir.resolve("users").toString()));
        DatagramSocket echo = new DatagramSocket(0, TestSupport.LOOPBACK);
        closeables.add(echo);
        Thread.ofVirtual().start(() -> {
            try {
                DatagramPacket packet = new DatagramPacket(new byte[1500], 1500);
                echo.receive(packet);
                echo.send(packet);
            } catch (IOException e) {
                // closed
            }
        });
        H3TestClient.Options options = new H3TestClient.Options();
        options.datagrams = true;
        try (H3TestClient client = H3TestClient.connect(new InetSocketAddress(TestSupport.LOOPBACK, port), "localhost", anchor, options)) {
            String path = "/.well-known/masque/udp/127.0.0.1/" + echo.getLocalPort() + "/";
            HeaderField capsules = new HeaderField("capsule-protocol", "?1");
            assertEquals(407, client.open(H3TestClient.extendedConnect("connect-udp", "https", "localhost:" + port, path, capsules)).status);
            H3TestClient.Tunnel flow = client.open(H3TestClient.extendedConnect("connect-udp", "https", "localhost:" + port, path,
                    capsules, new HeaderField("proxy-authorization", "Basic bWU6c2VjcmV0")));
            assertEquals(200, flow.status, output());
            flow.sendDatagram("ping".getBytes(StandardCharsets.UTF_8));
            assertTrue(new String(flow.receiveDatagram(java.time.Duration.ofSeconds(10)), StandardCharsets.UTF_8).endsWith("ping"));
        }
    }

    @Test
    void socksAndTheAdminApi() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "origin"));
        closeables.add(() -> origin.stop(0));
        Process process = run(with(ANYWHERE, "--socks", "--admin-port", "0"));
        int port = awaitPort(process, LISTENING);
        int admin = awaitPort(process, ADMIN);
        try (SocksClient socks = new SocksClient(new InetSocketAddress(TestSupport.LOOPBACK, port))) {
            assertEquals(0, socks.greet(SocksClient.NO_AUTHENTICATION));
            assertEquals(0, socks.connect("127.0.0.1", origin.getAddress().getPort()));
        }
        HttpClient http = HttpClient.newHttpClient();
        for (String path : List.of("ready", "stats", "stats/prometheus", "config_dump", "server_info", "logging", "clusters")) {
            var response = TestSupport.get(http, "http://127.0.0.1:" + admin + "/" + path);
            assertEquals(200, response.statusCode(), path);
            assertFalse(response.body().isBlank(), path);
        }
    }

    /** One proxy with an option of each area, and requests that meet them. */
    @Test
    void theOptionsOfAForwardProxyTogether() throws Exception {
        List<String> exported = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer collector = TestSupport.origin(exchange -> {
            exported.add(exchange.getRequestURI().getPath() + " " + exchange.getRequestHeaders().getFirst("Content-Type"));
            TestSupport.fixed(200, "").handle(exchange);
        });
        closeables.add(() -> collector.stop(0));
        HttpServer origin = TestSupport.origin(exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.getResponseHeaders().set("Cache-Control", "max-age=60");
            exchange.getResponseHeaders().set("Set-Cookie", "a=b");
            TestSupport.fixed(200, "{\"text\": \"" + "word ".repeat(300) + "\"}").handle(exchange);
        });
        closeables.add(() -> origin.stop(0));
        DatagramSocket statsd = new DatagramSocket(0, TestSupport.LOOPBACK);
        closeables.add(statsd);
        Process process = run(with(ANYWHERE, "--save-har", "flows.har", "--warc-dir", "warc", "--cache-dir", "cache",
                "--access-log", "access.log", "--access-log-json", "{\"m\": \"%REQ(:METHOD)%\", \"c\": \"%RESPONSE_CODE%\"}",
                "--activity-log-format", "JSON", "--log-http", "body", "--log-http-view", "auto", "--stats-address", "127.0.0.1:0",
                "--statsd", "127.0.0.1:" + statsd.getLocalPort(), "--otel", "--otel-endpoint", TestSupport.url(collector, ""),
                "--otel-metric-interval", "200", "--compress-responses", "1", "--decompress-requests",
                "--circuit-breakers", "max_connections=10", "--retry-on", "connect-failure", "--outlier-detection", "consecutive_5xx=5",
                "--local-rate-limit", "1000/1s,headers", "--max-concurrent-per-client", "50", "--fault-delay", "1:1",
                "--overload-heap-max", "100%", "--overload-action", "reduce_timeouts=0.9:0.99", "--stickycookie", "~all",
                "--modify-body", "/word/term", "--modify-headers", "/~q/X-Set/yes", "--strip-tracing-headers",
                "--health-check-path", "/healthz", "--http2-cleartext"));
        int port = awaitPort(process, LISTENING);
        HttpClient client = client(port, null);
        for (String coding : List.of("gzip", "br", "zstd", "identity")) {
            var response = TestSupport.send(client, java.net.http.HttpRequest.newBuilder(java.net.URI.create(TestSupport.url(origin, "/" + coding)))
                    .header("Accept-Encoding", coding).build());
            assertEquals(200, response.statusCode(), output());
            assertTrue(response.headers().firstValue("x-ratelimit-limit").isPresent(), response.headers().toString());
        }
        HttpClient direct = HttpClient.newHttpClient();
        String base = "http://127.0.0.1:" + awaitPort(process, STATS);
        TestSupport.eventually("the figures of the heap's collections", () -> TestSupport.get(direct, base + "/stats?filter=overload").body()
                .contains("overload"));
        TestSupport.eventually("traces, metrics and logs exported", () -> List.of("/v1/traces", "/v1/metrics", "/v1/logs").stream()
                .allMatch(p -> exported.stream().anyMatch(e -> e.startsWith(p))));
        stop(process);
        assertTrue(Files.readString(dir.resolve("flows.har")).contains("/gzip"));
        assertTrue(Files.readString(dir.resolve("access.log")).contains("\"m\":\"GET\"") || Files.readString(dir.resolve("access.log")).contains("\"m\": \"GET\""),
                Files.readString(dir.resolve("access.log")));
        assertTrue(output().contains("word word"), "the logged bodies");
        assertFalse(output().contains("Exception"), output());

        // What was recorded is sent again, after which the program ends
        Process sending = run(with(ANYWHERE, "--client-replay", "flows.har", "--client-replay-concurrency", "2"));
        assertTrue(sending.waitFor(60, TimeUnit.SECONDS), output());
        assertEquals(0, sending.exitValue(), output());
        assertTrue(output().contains("Client replay done: 4 sent, 0 failed"), output());

        // And it answers again, without the server
        origin.stop(0);
        int replay = start(with(ANYWHERE, "--server-replay", "flows.har", "--server-replay-extra", "404"));
        assertEquals(200, TestSupport.get(client(replay, null), TestSupport.url(origin, "/identity")).statusCode(), output());
    }

    /**
     * More options, many at a time: a start with them, and a request where one can be made. What only a value of an option
     * reaches is not covered; scripts/ci/native_image.py lists the options that no case gives.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        // Clients, limits and headers
        "--server --allow-open-proxy --name native --idle-timeout 30 --connect-timeout 5000 --request-head-timeout 5000"
                + " --request-timeout 60000 --stream-idle-timeout 60000 --max-stream-duration 60000 --max-headers-count 200"
                + " --max-request-headers-kb 64 --max-requests-per-connection 100 --max-connection-duration 60000 --drain-timeout 1000"
                + " --drain-time 1 --drain-strategy immediate --global-downstream-max-connections 100 --max-connections-per-client 50 --shared-client-addresses 10.0.0.0/8"
                + " --headers-with-underscores drop --protected-headers X-Account --strip-request-headers X-Gone --allow-trace"
                + " --allow-chunked-length --half-closed-clients --tls-handshake-timeout 5000 --tls-protocols TLSv1.3"
                + " --socket-client-send-buffer 65536 --socket-client-receive-buffer 65536 --socket-upstream-send-buffer 65536"
                + " --socket-upstream-receive-buffer 65536 --throttle 10000000 10000000 --http2-max-streams 50 --http2-coalesce"
                + " --tls-retry-without-sni --policy preset=microproxy --http1-policy allow_chunked_length=true --no-alt-svc-h3"
                + " --path-with-escaped-slashes keep --overload-connections --overload-max-active-requests 100"
                + " --overload-action stop_accepting_requests=0.99 --overload-refresh-interval 100 --overload-fail-readiness"
                + " --overload-timer-minimum idle_connection=1000 --proxy-alias native --health-check-path /healthz --health-check-pass-through",
        // Servers, chained proxies and what goes on between them
        "--shared-pool --upstream-max-requests-per-connection 10 --upstream-max-connection-duration 60000 --upstream-drain-timeout 1000"
                + " --circuit-breakers-for ORIGIN=max_connections=5 --retry-on 5xx,reset --num-retries 2 --per-try-timeout 5000"
                + " --retriable-status-codes 503 --retry-backoff 10,20 --retry-budget 20,3 --retry-non-idempotent"
                + " --retry-max-replay-bytes 1000 --deny-destination 198.51.100.0/24 --mirror http://ORIGIN,50 --env-proxy"
                + " --no-proxy 127.0.0.1 --http3-upstream --http3-upstream-hosts nowhere:443 --no-http3-upstream-0rtt"
                + " --fault-header-control --fault-abort 0:500 --local-rate-limit-shadow --local-rate-limit 100/1s --anticache"
                + " --trusted-proxies 10.0.0.0/8 --trusted-proxy-header forwarded --chained-proxy-backoff 10:20",
        "--ext-authz http://ORIGIN/ --ext-authz-timeout 5000 --ext-authz-allowed-headers x-a --ext-authz-allowed-upstream-headers x-b"
                + " --ext-authz-cache-key-headers x-a --ext-authz-cache-ttl 1000 --ext-authz-cache-max-entries 10",
        // What is written down
        "--metrics --stats-port 0 --stats-paths /metrics=/stats/prometheus --stats-prefix mp --stats-max-clusters 5 --stats-cluster-lru"
                + " --stats-per-host --dogstatsd 127.0.0.1:9 --access-log - --access-log-format %PROTOCOL% --access-log-filter status>=100"
                + " --log-http headers --log-http-json --save-har b.har --save-har-stream --save-har-max-body 100 --save-har-filter ~all"
                + " --otel --otel-endpoint http://ORIGIN --otel-protocol http/json --otel-compression gzip --otel-header a=b"
                + " --otel-service-name n --otel-resource k=v --otel-sampler traceidratio:0.5 --otel-propagators b3,jaeger,baggage"
                + " --otel-force-trace-header X-Trace --otel-request-id replace --otel-ignore-incoming --otel-redact-query"
                + " --otel-redact-query-params token --otel-redact-user-agent --otel-signals traces,logs --otel-log-format clf"
                + " --admin-address 127.0.0.1:0 --admin-token secret",
        // Content
        "--map-remote |http://nowhere.test/|http://ORIGIN/ --map-local |http://files.test/|. --block-list |never.test|404"
                + " --cache-memory 8 --cache-harmless-headers X-Request-Id --stickycookie-shared --stickycookie ~all"
                + " --decompress-requests --decompress-requests-max-bytes 1000 --decompress-requests-max-ratio 10"
                + " --script s.star --script-no-reload --script-name native --script-max-steps 100000 --script-max-time 5s"
                + " --script-max-alloc 1m --script-allow-ambiguous-paths --script-var-file vars.properties",
        // Inside TLS and QUIC
        "--mitm --mitm-ca m.p12 --mitm-ca-password-file password --ignore-hosts ^never --allow-hosts .* --tcp-hosts ^never"
                + " --hook-failure-mode-allow --keep-alt-svc-h3 --masque --http2-cleartext --masque-intercept-quic --masque-quic-ports any"
                + " --masque-max-udp-flows 10 --masque-max-udp-flows-per-connection 5 --masque-udp-idle-timeout 5 --masque-release-wait 0"
                + " --quic-hosts ^never --quic-framing doq=u16 --quic-max-message-size 1000 --quic-message-error-code 3 --qlog-dir qlog"
                + " --qlog-max-files 5 --quic-congestion bbr --dnssec --dnssec-resolver 127.0.0.1"})
    void moreOptionsManyAtATime(String options) throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "text"));
        closeables.add(() -> origin.stop(0));
        Files.writeString(dir.resolve("s.star"), "def on_response(req, res, ctx):\n    res.headers[\"x-star\"] = \"yes\"\n");
        Files.writeString(dir.resolve("vars.properties"), "NAME=value\n");
        Files.writeString(dir.resolve("password"), "a password\n");
        int port = start(with(ANYWHERE, options.replace("ORIGIN", "127.0.0.1:" + origin.getAddress().getPort()).split(" ")));
        assertEquals(200, TestSupport.get(client(port, null), TestSupport.url(origin, "/a?token=b")).statusCode(), output());
        assertFalse(output().contains("Missing"), output());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "--listener-keystore site.p12 --listener-keystore-password-file password --http3 --http3-retry --http3-0rtt --http3-max-streams 10"
                + " --no-http3-alt-svc --http3-policy preset=microproxy --http2-policy preset=microproxy --listener-client-ca ca.pem"
                + " --allow-internal 127.0.0.0/8 --masque-udp-template /udp/{target_host}/{target_port}/",
        "--transparent --mitm --mitm-ca m.p12 --transparent-quic-port 0 --transparent-tls-port 8443 --allow-requests-to-origin-server"
                + " --transparent-quic-relay-idle-timeout 5 --script s.star",
        "--accept-proxy-protocol --proxy-protocol-trusted-sources 127.0.0.1 --send-proxy-protocol --no-http2 --no-http2-upstream",
        "--upstream-proxy http://me:secret@127.0.0.1:9 --upstream-https-proxy socks5://127.0.0.1:9 --littleproxy-compat"
                + " --circuit-breakers-for-proxy 127.0.0.1:9=max_connections=5 --chained-proxy-backoff-deterministic 10",
        "--config proxy.properties",
        "--reverse http://127.0.0.1:9 --keep-host-header --http2-cleartext-only --offline --cache-memory 1 --cache-single-user"
                + " --log-http body --log-http-view protobuf --proto-descriptors a.pb",
        "--mode relay --listener-cert site.pem --listener-key site.key --listener-require-sni-match --tunnel-same-listener --tunnel-tokens tokens",
        "--mode agent:https://127.0.0.1:9 --tunnel-backend web --tunnel-to http://127.0.0.1:9 --tunnel-client-cert site.pem"
                + " --tunnel-client-key site.key",
        "--mode relay --listener-keystore site.p12 --listener-keystore-password-file password --tunnel-port 0 --tunnel-path /t"
                + " --tunnel-agent-ca ca.pem --tunnel-user-auth users --tunnel-backend-access web=users:me --tunnel-backends web,docs"
                + " --tunnel-routes path:/w=web --tunnel-hash-policy web=header=x-user --tunnel-max-tunnels 5 --tunnel-max-tunnels-per-agent 2"
                + " --tunnel-tokens tokens --tunnel-inverting-proxy-port 0 --tunnel-inverting-proxy-backends docs"
                + " --tunnel-inverting-proxy-path /i",
        "--mode agent:https://127.0.0.1:9 --tunnel-backend web --tunnel-to http://127.0.0.1:9 --tunnel-token-file token"
                + " --tunnel-instance a --tunnel-connections 1 --tunnel-health-check /h --tunnel-http2 --tunnel-forward-user"
                + " --tunnel-strip-authorization --tunnel-tcp-ports 22 --tunnel-via off --tunnel-no-proxy localhost"})
    void aStartInOtherModes(String options) throws Exception {
        pem(dir.resolve("ca.pem"), "CERTIFICATE", keyStore(dir.resolve("site.p12")).getEncoded());
        pemFiles();
        // A FileDescriptorSet with one empty file, a.proto
        Files.write(dir.resolve("a.pb"), new byte[] {10, 9, 10, 7, 'a', '.', 'p', 'r', 'o', 't', 'o'});
        Files.writeString(dir.resolve("s.star"), "def on_quic_datagram(msg, ctx):\n    pass\n");
        Files.writeString(dir.resolve("password"), "secret\n");
        Files.writeString(dir.resolve("users"), "me:secret\n");
        Files.writeString(dir.resolve("token"), "0123456789abcdef0123456789abcdef\n");
        Files.writeString(dir.resolve("tokens"), "web=0123456789abcdef0123456789abcdef\ndocs=1123456789abcdef0123456789abcdef\n");
        Files.writeString(dir.resolve("proxy.properties"), "metrics=true\ncache_memory_mb=1\nreverse_cluster.a=http://127.0.0.1:9\n"
                + "reverse_route.1=prefix:/ -> a\n");
        start(with(new String[] {"--port", "0"}, options.split(" ")));
        assertFalse(output().contains("Missing"), output());
    }

    @Test
    void aRelayAndItsAgentWithCertificateFiles() throws Exception {
        X509Certificate anchor = keyStore(dir.resolve("site.p12"));
        pemFiles();
        Files.writeString(dir.resolve("tokens"), "web=0123456789abcdef0123456789abcdef\n");
        Files.writeString(dir.resolve("token"), "0123456789abcdef0123456789abcdef\n");
        HttpServer origin = TestSupport.origin(TestSupport.fixed(200, "behind the agent"));
        closeables.add(() -> origin.stop(0));
        int tunnel = freePort();
        int port = start("--port", "0", "--mode", "relay", "--tunnel-port", String.valueOf(tunnel), "--tunnel-tokens", "tokens",
                "--tunnel-default-backend", "web", "--listener-cert", "site.pem", "--listener-key", "site.key");
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("ca", anchor);
        try (var out = Files.newOutputStream(dir.resolve("trust.p12"))) {
            trust.store(out, "trusts".toCharArray());
        }
        start("-Djavax.net.ssl.trustStore=" + dir.resolve("trust.p12"), "-Djavax.net.ssl.trustStorePassword=trusts",
                "--mode", "agent:https://localhost:" + tunnel, "--tunnel-backend", "web",
                "--tunnel-to", TestSupport.url(origin, ""), "--tunnel-token-file", "token");
        pem(dir.resolve("ca.pem"), "CERTIFICATE", anchor.getEncoded());
        HttpClient user = HttpClient.newBuilder().sslContext(trusting(dir.resolve("ca.pem"))).build();
        TestSupport.eventually("the relay reaches the agent", () -> {
            var response = TestSupport.get(user, "https://localhost:" + port + "/");
            return response.statusCode() == 200 && response.body().equals("behind the agent");
        });
    }

    @Test
    void aReverseProxyWithRoutes() throws Exception {
        HttpServer origin = TestSupport.origin(TestSupport.echo());
        closeables.add(() -> origin.stop(0));
        String to = "127.0.0.1:" + origin.getAddress().getPort();
        int port = start("--port", "0", "--normalize-path", "--merge-slashes", "--reverse-cluster", "a=http://" + to + "," + to.replace("127.0.0.1", "localhost") + " balance:maglev",
                "--reverse-route", "prefix:/ -> a");
        for (int i = 0; i < 3; i++) {
            assertEquals(200, TestSupport.get(HttpClient.newHttpClient(), "http://127.0.0.1:" + port + "/x/../y" + i).statusCode(), output());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"-Djava.security.properties=x", "-Dcom.sun.net.ssl.checkRevocation=true", "-Djdk.tls.namedGroups=x25519"})
    void aSecuritySettingItCannotFollowIsRefused(String property) throws Exception {
        Process process = run(property, "--port", "0");
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        assertEquals(2, process.exitValue(), output());
        assertTrue(output().contains(property.substring(0, property.indexOf('='))), output());
    }

    @Test
    void theLoggingConfigurationIsFollowed() throws Exception {
        Path config = Files.writeString(dir.resolve("log.properties"), "handlers=java.util.logging.FileHandler\n.level=FINE\n"
                + "java.util.logging.FileHandler.pattern=" + dir.resolve("log.txt") + "\n"
                + "java.util.logging.FileHandler.formatter=java.util.logging.SimpleFormatter\n"
                + "java.util.logging.SimpleFormatter.format=<%4$s> %5$s%n\n");
        start(with(new String[] {"-Djava.util.logging.config.file=" + config}, ANYWHERE));
        assertTrue(Files.readString(dir.resolve("log.txt")).contains("<INFO> MicroProxy listening on "), output());
        assertFalse(output().contains("INFO"), output());
    }

    /** What is random must not be fixed when the image is built. */
    @Test
    void keysAndNamesDifferFromRunToRun() throws Exception {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 4; i++) {
            Path pem = dir.resolve("random" + i + ".pem");
            start(with(ANYWHERE, "--mitm", "--mitm-ca", dir.resolve("random" + i + ".p12").toString()));
            X509Certificate ca = certificate(pem);
            assertTrue(seen.add("key " + ca.getPublicKey()), "the CA's key");
            assertTrue(seen.add("serial " + ca.getSerialNumber()), "its serial number");
        }
        assertEquals(8, seen.size());
    }

    // -------------------------------------------------------------------------------------------

    private Process run(String... args) throws IOException {
        output = Files.createTempFile(dir, "output", ".txt");
        List<String> command = new ArrayList<>(List.of(BINARY));
        command.addAll(List.of(args));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile())
                .directory(dir.toFile()).start();
        closeables.addFirst(() -> stop(process));
        return process;
    }

    /** As a service manager does: asks, and kills only what does not go. */
    private static void stop(Process process) throws InterruptedException {
        process.destroy();
        if (!process.waitFor(30, TimeUnit.SECONDS)) process.destroyForcibly().waitFor();
    }

    /** Starts the program, and returns its port once it says it listens. */
    private int start(String... args) throws Exception {
        return awaitPort(run(args), LISTENING);
    }

    private int awaitPort(Process process, Pattern line) throws Exception {
        while (true) {
            Matcher listening = line.matcher(output());
            if (listening.find()) return Integer.parseInt(listening.group(1));
            assertTrue(process.isAlive(), () -> {
                try {
                    return output();
                } catch (IOException e) {
                    return e.toString();
                }
            });
            Thread.sleep(5);
        }
    }

    private String output() throws IOException {
        return Files.readString(output);
    }

    private static String[] with(String[] first, String... more) {
        return Stream.concat(Stream.of(first), Stream.of(more)).toArray(String[]::new);
    }

    private static HttpClient client(int port, Path trusted) throws Exception {
        HttpClient.Builder builder = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .proxy(java.net.ProxySelector.of(new InetSocketAddress(TestSupport.LOOPBACK, port)));
        if (trusted != null) builder.sslContext(trusting(trusted));
        return builder.build();
    }

    private static javax.net.ssl.SSLContext trusting(Path pem) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("ca", certificate(pem));
        var trust = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        var context = javax.net.ssl.SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        return context;
    }

    /** The key store's entry as site.pem and site.key. */
    private void pemFiles() throws Exception {
        KeyStore store = KeyStore.getInstance(dir.resolve("site.p12").toFile(), "secret".toCharArray());
        pem(dir.resolve("site.pem"), "CERTIFICATE", store.getCertificateChain("site")[0].getEncoded());
        pem(dir.resolve("site.key"), "PRIVATE KEY", store.getKey("site", "secret".toCharArray()).getEncoded());
    }

    private static void pem(Path file, String label, byte[] der) throws IOException {
        Files.writeString(file, "-----BEGIN " + label + "-----\n" + java.util.Base64.getMimeEncoder().encodeToString(der)
                + "\n-----END " + label + "-----\n");
    }

    private static X509Certificate certificate(Path pem) throws Exception {
        try (var in = Files.newInputStream(pem)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    /** Writes a key store for localhost, and returns the CA's certificate. */
    private static X509Certificate keyStore(Path file) throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("EC").generateKeyPair();
        CertificateAuthority ca = CertificateAuthority.generate("site");
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry("site", pair.getPrivate(), "secret".toCharArray(),
                new Certificate[] {ca.issue(pair.getPublic(), List.of("localhost")), ca.getCertificate()});
        try (var out = Files.newOutputStream(file)) {
            store.store(out, "secret".toCharArray());
        }
        return ca.getCertificate();
    }

    private static int freePort() throws IOException {
        try (var socket = new java.net.ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }
}
