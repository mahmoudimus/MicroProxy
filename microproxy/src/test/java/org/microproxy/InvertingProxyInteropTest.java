package org.microproxy;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.microproxy.impl.RelayProbe;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * The unmodified agent of google/inverting-proxy on a relay ({@link InvertingProxyOptions}), built by
 * {@code scripts/ci/inverting_proxy.py}. It takes its token from the file where Google's command line
 * keeps its credentials, in a home of its own, and trusts the relay's certificate by {@code
 * SSL_CERT_FILE}.
 *
 * <p>{@code -Dinverting.proxy.agent} names the agent; skipped without it, unless {@code
 * -Dinverting.proxy.required=true}.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class InvertingProxyInteropTest {

    @TempDir
    Path home;
    private HttpServer origin;
    private HttpProxyServer relay;
    private Process agent;
    private final AtomicReference<String> user = new AtomicReference<>();

    @BeforeEach
    void start() throws Exception {
        String binary = System.getProperty("inverting.proxy.agent");
        String missing = "no inverting-proxy agent: build it with scripts/ci/inverting_proxy.py and name it by"
                + " -Dinverting.proxy.agent";
        if (Boolean.getBoolean("inverting.proxy.required")) assertTrue(binary != null, missing);
        else assumeTrue(binary != null, missing);
        origin = TestSupport.origin(exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            user.set(exchange.getRequestHeaders().getFirst("X-Inverting-Proxy-User-ID"));
            exchange.getResponseHeaders().set("X-Path", exchange.getRequestURI().toString());
            if (exchange.getRequestURI().getPath().equals("/none")) {
                exchange.sendResponseHeaders(204, -1);
            } else {
                exchange.sendResponseHeaders(200, body.length == 0 ? 0 : body.length);
                exchange.getResponseBody().write(body);
            }
            exchange.close();
        });
        SelfSignedSslContextSource tls = new SelfSignedSslContextSource(false, true, "localhost");
        relay = TestBootstrap.bootstrap().withPort(0).withRelay(RelayOptions.builder()
                .tls(tls)
                .authenticator(TunnelTokens.parse("docs=t0ken", "test")).defaultBackend("docs")
                .invertingProxy(InvertingProxyOptions.builder().port(0).path("/ip").backends(List.of("docs")).build())
                .build()).start();
        Path gcloud = Files.createDirectories(home.resolve(".config/gcloud"));
        Files.writeString(gcloud.resolve("properties"), "[core]\naccount = agent@example.com\n");
        Files.writeString(gcloud.resolve("credentials"), """
                {"data": [{"credential": {"client_id": "x", "client_secret": "x", "access_token": "t0ken",
                 "refresh_token": "x"}, "key": {"account": "agent@example.com", "clientId": "x", "scope": "x",
                 "type": "google-cloud-sdk"}}], "file_version": 1}
                """);
        Path trusted = Files.writeString(home.resolve("ca.pem"), "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(tls.getCertificate().getEncoded())
                + "\n-----END CERTIFICATE-----\n");
        ProcessBuilder b = new ProcessBuilder(binary, "-proxy=https://localhost:"
                + RelayProbe.invertingProxyAddress(relay).getPort() + "/ip/", "-backend=docs",
                "-host=127.0.0.1:" + origin.getAddress().getPort(), "-forward-user-id")
                .redirectErrorStream(true).redirectOutput(home.resolve("agent.log").toFile());
        b.environment().clear();
        b.environment().put("HOME", home.toString());
        b.environment().put("SSL_CERT_FILE", trusted.toString());
        b.environment().put("GCE_METADATA_HOST", "127.0.0.1:1");
        agent = b.start();
        TestSupport.eventually("the agent polls", () -> RelayProbe.invertingProxyPolls(relay, "docs") > 0);
    }

    @AfterEach
    void stop() throws Exception {
        if (agent != null) {
            agent.destroyForcibly().waitFor();
            System.out.println(Files.readString(home.resolve("agent.log")));
        }
        if (relay != null) relay.abort();
        if (origin != null) origin.stop(0);
    }

    @Test
    void theAgentServesABackend() throws Exception {
        String base = "http://127.0.0.1:" + relay.getListenAddress().getPort();
        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpResponse<String> none = client.send(HttpRequest.newBuilder(URI.create(base + "/none"))
                    .header("X-Inverting-Proxy-User-ID", "root").build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(204, none.statusCode());
            assertEquals("/none", none.headers().firstValue("X-Path").orElse(null));
            assertFalse(String.valueOf(user.get()).contains("root"), "the user's own claim: " + user.get());

            byte[] big = new byte[2_000_000];
            new Random(5).nextBytes(big);
            HttpResponse<byte[]> echoed = client.send(HttpRequest.newBuilder(URI.create(base + "/echo?a=b"))
                    .POST(HttpRequest.BodyPublishers.ofByteArray(big)).build(), HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, echoed.statusCode());
            assertEquals("/echo?a=b", echoed.headers().firstValue("X-Path").orElse(null));
            assertArrayEquals(big, echoed.body());

            List<CompletableFuture<String>> many = IntStream.range(0, 40).mapToObj(i -> client.sendAsync(
                    HttpRequest.newBuilder(URI.create(base + "/" + i))
                            .POST(HttpRequest.BodyPublishers.ofString("n" + i)).build(),
                    HttpResponse.BodyHandlers.ofString(UTF_8)).thenApply(r -> r.statusCode() + r.body())).toList();
            for (int i = 0; i < many.size(); i++) assertEquals("200n" + i, many.get(i).get(60, TimeUnit.SECONDS));
        }
        assertTrue(agent.isAlive());
    }
}
