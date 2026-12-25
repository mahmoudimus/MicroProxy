package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;
import org.microproxy.tls.SelfSignedSslContextSource;

/** A server's interim responses reach the client, up to a hundred for a request; one that sends more is given up. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class InterimResponsesTest {

    private static final String HINT = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private HttpProxyServer proxy;

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) proxy.abort();
        for (AutoCloseable c : closeables) c.close();
    }

    /** A server that sends {@code n} hints, -1 for no end of them, then its answer. */
    private TestSupport.RawServer server(int n, CompletableFuture<Integer> sent) {
        TestSupport.RawServer s = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            int i = 0;
            try {
                for (; i != n; i++) TestSupport.write(socket.getOutputStream(), HINT);
                TestSupport.write(socket.getOutputStream(), OK);
            } finally {
                sent.complete(i);
            }
        });
        closeables.add(s);
        return s;
    }

    /** What a raw client reads until the proxy closes. */
    private String get(int port) throws IOException {
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(s.getOutputStream(), "GET http://127.0.0.1:" + port + "/ HTTP/1.1\r\nHost: 127.0.0.1:" + port
                    + "\r\nConnection: close\r\n\r\n");
            InputStream in = s.getInputStream();
            return new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
        }
    }

    private static int hints(String answer) {
        return answer.split("HTTP/1.1 103 ", -1).length - 1;
    }

    @Test
    void aHundredReachTheClient() throws Exception {
        TestSupport.RawServer server = server(100, new CompletableFuture<>());
        proxy = TestBootstrap.bootstrap().withPort(0).start();
        String answer = get(server.port());
        assertEquals(100, hints(answer));
        assertTrue(answer.contains("HTTP/1.1 200 ") && answer.endsWith("ok"), answer);
    }

    @Test
    void oneThatSendsThemWithoutEndIsGivenUp() throws Exception {
        CompletableFuture<Integer> sent = new CompletableFuture<>();
        TestSupport.RawServer server = server(-1, sent);
        proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Cleartext(true).start();
        String answer = get(server.port());
        assertEquals(100, hints(answer));
        assertTrue(answer.contains("HTTP/1.1 502 "), answer.substring(answer.length() - 300));
        sent.get(30, TimeUnit.SECONDS); // its connection was closed
        try (H2TestClient c = H2TestClient.cleartext(proxy.getListenAddress(), "127.0.0.1:" + server.port()).handshake()) {
            c.get(1, "/");
            assertEquals(502, c.response(1).status());
        }
    }

    /** All of them together have the bytes that one head may have. */
    @Test
    void aFewLargeOnesAreGivenUpToo() throws Exception {
        String large = HINT.replace("</a>", "<" + "a".repeat(6000) + ">");
        TestSupport.RawServer server = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            for (int i = 0; i < 10; i++) TestSupport.write(socket.getOutputStream(), large);
            TestSupport.write(socket.getOutputStream(), OK);
        });
        closeables.add(server);
        proxy = TestBootstrap.bootstrap().withPort(0).start();
        String answer = get(server.port());
        assertTrue(answer.contains("HTTP/1.1 502 "), answer.substring(answer.length() - 300));
        assertTrue(hints(answer) >= 1 && hints(answer) < 10, hints(answer) + " reached the client");
    }

    /** A 100 counts as the others do, also while the proxy waits for one. */
    @Test
    void aHundredContinuesCount() throws Exception {
        TestSupport.RawServer server = TestSupport.rawServer(socket -> {
            TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
            for (int i = 0; i < 101; i++) TestSupport.write(socket.getOutputStream(), "HTTP/1.1 100 Continue\r\n\r\n");
            TestSupport.write(socket.getOutputStream(), OK);
        });
        closeables.add(server);
        proxy = TestBootstrap.bootstrap().withPort(0).start();
        try (Socket s = RawProxyClient.open(proxy.getListenAddress())) {
            TestSupport.write(s.getOutputStream(), "POST http://127.0.0.1:" + server.port() + "/ HTTP/1.1\r\nHost: 127.0.0.1:"
                    + server.port() + "\r\nExpect: 100-continue\r\nContent-Length: 2\r\nConnection: close\r\n\r\n");
            InputStream in = s.getInputStream();
            TestSupport.readUntil(in, "HTTP/1.1 100 Continue\r\n\r\n");
            TestSupport.write(s.getOutputStream(), "ok");
            String rest = new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
            assertTrue(rest.contains("HTTP/1.1 502 "), rest);
        }
    }

    /** Over HTTP/2 nothing holds a server's heads back: they are counted as they come, whether or not the client reads. */
    @Test
    void oneThatSendsThemOverHttp2WithoutEndIsGivenUp() throws Exception {
        CompletableFuture<Integer> sent = new CompletableFuture<>();
        H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), s -> {
            int n = 0;
            boolean endless = !"/hundred".equals(s.header(":path"));
            String link = "/large".equals(s.header(":path")) ? "a".repeat(6000) : "</a>";
            try {
                for (; endless || n < 100; n++) s.respond(103, false, "link", link);
                s.respond(200, true);
            } finally {
                if (endless) sent.obtrudeValue(n);
            }
        });
        closeables.add(origin);
        proxy = Http2UpstreamTest.mitm().withHttp2(true).start();
        try (H2TestClient c = H2TestClient.connect(proxy.getListenAddress(), "localhost:" + origin.port(),
                Http2UpstreamTest.proxyCa.clientContext()).handshake()) {
            c.get(1, "/hundred");
            assertEquals(200, c.response(1).status());
            c.get(3, "/endless");
            sent.get(30, TimeUnit.SECONDS); // before anything of it is read: its stream was reset
            assertEquals(502, c.response(3).status());
            assertTrue(sent.get() >= 100);
            c.get(7, "/large");
            assertEquals(502, c.response(7).status());
            c.get(9, "/hundred");
            assertEquals(200, c.response(9).status(), "the connection goes on");
        }
    }

    /** Has a request for {@code /held} wait, as it was sent, until {@code stopped}: nobody takes its response's heads meanwhile. */
    private static HttpFiltersSource holding(java.util.function.BooleanSupplier stopped, java.util.concurrent.atomic.AtomicBoolean seen) {
        return (request, flow) -> new HttpFiltersAdapter(request, flow) {
            @Override
            public void proxyToServerRequestSent() {
                if (!request.uri().endsWith("/held")) return;
                long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (!stopped.getAsBoolean() && System.nanoTime() < end) java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
                seen.set(stopped.getAsBoolean());
            }
        };
    }

    /** They are counted as they come also while the exchange does something else. */
    @Test
    void nobodyKeepsThemOverHttp2WhileTheExchangeIsBusy() throws Exception {
        CompletableFuture<Integer> stopped = new CompletableFuture<>();
        H2TestOrigin origin = new H2TestOrigin(Http2UpstreamTest.originContext(), s -> {
            int n = 0;
            try {
                for (; n < 100_000; n++) s.respond(103, false, "link", "</a>");
                s.respond(200, true);
            } catch (IOException e) {
                stopped.complete(n);
                throw e;
            }
        });
        closeables.add(origin);
        java.util.concurrent.atomic.AtomicBoolean seen = new java.util.concurrent.atomic.AtomicBoolean();
        proxy = Http2UpstreamTest.mitm().withHttp2(true).withFiltersSource(holding(stopped::isDone, seen)).start();
        try (H2TestClient c = H2TestClient.connect(proxy.getListenAddress(), "localhost:" + origin.port(),
                Http2UpstreamTest.proxyCa.clientContext()).handshake()) {
            c.get(1, "/held");
            assertEquals(502, c.response(1).status());
            assertTrue(seen.get(), "the server was stopped meanwhile");
        }
    }

    @Test
    void oneThatSendsThemOverHttp3WithoutEndIsGivenUp() throws Exception {
        CertificateAuthority originCa = CertificateAuthority.generate("Interim Origin CA");
        var origin = TestSupport.onSamePort(() -> TestSupport.httpsOrigin(originCa.serverContext("localhost", "127.0.0.1"),
                exchange -> {
                    exchange.getResponseHeaders().set("Alt-Svc", "h3=\":" + exchange.getLocalAddress().getPort() + "\"");
                    exchange.sendResponseHeaders(204, -1);
                    exchange.close();
                }), port -> new H3TestOrigin(originCa, port));
        HttpsServer tcp = origin.tcp();
        H3TestOrigin h3 = origin.udp();
        closeables.add(h3);
        closeables.add(() -> tcp.stop(0));
        SelfSignedSslContextSource listener = new SelfSignedSslContextSource();
        java.util.concurrent.atomic.AtomicBoolean seen = new java.util.concurrent.atomic.AtomicBoolean();
        proxy = TestBootstrap.bootstrap().withPort(0).withFiltersSource(holding(() -> h3.hintsStopped.get() > 0, seen))
                .withReverseProxy("https://localhost:" + tcp.getAddress().getPort())
                .withSslContextSource(listener).withHttp3(true).withHttp3Upstream(true)
                .withManInTheMiddle(new CertificateAuthorityMitmManager(CertificateAuthority.generate("Interim Proxy CA"),
                        originCa.clientContext()))
                .start();
        InetSocketAddress address = new InetSocketAddress(TestSupport.LOOPBACK, proxy.getListenAddress().getPort());
        try (H3TestClient c = H3TestClient.connect(address, "localhost", listener.getCertificate())) {
            c.get("/learn"); // the proxy learns of HTTP/3
            h3.hints = 100;
            TestSupport.eventually("a request over HTTP/3", () -> {
                try {
                    return c.get("/hello").status() == 200 && h3.requests.get() > 0;
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            h3.hints = 100_000;
            h3.hintsStopped.set(0);
            assertEquals(502, c.get("/held").status());
            assertTrue(seen.get(), "the server was stopped while the exchange was busy");
            assertEquals(502, c.get("/hello").status());
            h3.hint = new io.github.mahmoudimus.http3.HeaderField("link", "a".repeat(6000));
            h3.hints = 10;
            assertEquals(502, c.get("/hello").status());
            h3.hints = 0;
            assertEquals(200, c.get("/hello").status());
        }
    }
}
