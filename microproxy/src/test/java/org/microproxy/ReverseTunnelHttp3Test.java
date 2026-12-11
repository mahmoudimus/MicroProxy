package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.SelfSignedSslContextSource;

/**
 * HTTP/3 users of a relay: the relay serves HTTP/3 next to its TLS listener ({@code withHttp3}), and
 * each request a user sends over QUIC goes down the tunnel to the agent like any other: with its
 * body, and with the origin's trailers on the way back.
 */
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReverseTunnelHttp3Test {

    private final List<AutoCloseable> closing = new CopyOnWriteArrayList<>();
    private final SelfSignedSslContextSource tls = new SelfSignedSslContextSource();
    private ReverseTunnelHarness tunnel;

    @AfterEach
    void tearDown() throws Exception {
        if (tunnel != null) tunnel.close();
        for (int i = closing.size() - 1; i >= 0; i--) closing.get(i).close();
    }

    private ReverseTunnelHarness start(String target) {
        return ReverseTunnelHarness.builder(target).relay(b -> b.withSslContextSource(tls).withHttp3(true)).start();
    }

    private H3TestClient h3() throws Exception {
        H3TestClient client = H3TestClient.connect(tunnel.userAddress(), "localhost", tls.getCertificate());
        closing.add(client);
        return client;
    }

    @Test
    void anHttp3UsersRequestsCrossTheTunnelWithTheirBodies() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        com.sun.net.httpserver.HttpServer origin = TestSupport.origin(exchange -> {
            hits.incrementAndGet();
            TestSupport.echo().handle(exchange);
        });
        closing.add(() -> origin.stop(0));
        tunnel = start("http://127.0.0.1:" + origin.getAddress().getPort());

        H3TestClient client = h3();
        H3TestClient.Response get = client.get("/h3/get");
        assertEquals(200, get.status());
        assertEquals("/h3/get", TestSupport.echoedUri(get.text()));
        // The user's authority goes down the tunnel; the agent puts its target's in its place.
        assertEquals(List.of("127.0.0.1:" + origin.getAddress().getPort()), TestSupport.echoedHeader(get.text(), "host"));

        // A body of several QUIC and HTTP/2 flow-control windows.
        String body = "0123456789abcdef".repeat(64 * 1024);
        H3TestClient.Response post = client.post("/h3/post", body.getBytes(StandardCharsets.UTF_8));
        assertEquals(200, post.status());
        assertTrue(post.text().startsWith("method: POST\n"), post.text().substring(0, 40));
        assertEquals(body, TestSupport.echoedBody(post.text()));
        assertEquals(2, hits.get());
    }

    @Test
    void anHttp3UserGetsTheOriginsTrailers() throws Exception {
        TestSupport.RawServer origin = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            OutputStream out = socket.getOutputStream();
            TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n"
                    + "Trailer: x-checksum\r\nConnection: close\r\n\r\n");
            ReverseTunnelEndToEndTest.writeChunk(out, "over quic".getBytes(StandardCharsets.UTF_8));
            TestSupport.write(out, "0\r\nx-checksum: "
                    + ReverseTunnelEndToEndTest.sha256("over quic".getBytes(StandardCharsets.UTF_8)) + "\r\n\r\n");
            out.flush();
        });
        closing.add(origin);
        tunnel = start("http://127.0.0.1:" + origin.port());

        H3TestClient.Response r = h3().request("GET", "/h3/trailers", List.of(new HeaderField("te", "trailers")), null,
                List.of());
        assertEquals(200, r.status());
        assertEquals("over quic", r.text());
        assertEquals(ReverseTunnelEndToEndTest.sha256("over quic".getBytes(StandardCharsets.UTF_8)), r.trailer("x-checksum"));
    }
}
