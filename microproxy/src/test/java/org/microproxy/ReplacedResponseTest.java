package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.DrainProbe;

/**
 * A filter that replaces a response whose body is still coming in: the client gets the replacement
 * without waiting for that body to end, and the server's connection is kept only when little was left.
 */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class ReplacedResponseTest {

    private final List<AutoCloseable> closeables = new ArrayList<>();
    private final AtomicInteger connections = new AtomicInteger();
    /** Counted down when the server finds its connection closed. */
    private final CountDownLatch closed = new CountDownLatch(1);

    @AfterEach
    void tearDown() throws Exception {
        DrainProbe.patient(false);
        for (AutoCloseable c : closeables.reversed()) c.close();
    }

    private interface Body {
        /** Writes the response, and returns whether the connection takes another request. */
        boolean write(OutputStream out) throws Exception;
    }

    private String server(Body body) {
        TestSupport.RawServer server = TestSupport.rawServer(s -> {
            connections.incrementAndGet();
            try {
                while (!TestSupport.readUntil(s.getInputStream(), "\r\n\r\n").isEmpty()) {
                    if (!body.write(s.getOutputStream())) break;
                }
                if (s.getInputStream().read() < 0) closed.countDown();
            } catch (java.io.IOException e) {
                closed.countDown();
            }
        });
        closeables.add(server);
        return "http://127.0.0.1:" + server.port() + "/";
    }

    /** A client of a proxy that replaces every response, in the first hook that sees it or the last. */
    private Socket client(boolean last) throws Exception {
        return client(last, TestBootstrap.bootstrap());
    }

    private Socket client(boolean last, HttpProxyServerBootstrap bootstrap) throws Exception {
        HttpProxyServer proxy = bootstrap.withPort(0).withFiltersSource((request, flow) -> new HttpFilters() {
            private HttpObject replaced(HttpObject o) {
                return o instanceof HttpResponse
                        ? new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.FORBIDDEN, "replaced") : o;
            }

            @Override
            public HttpObject serverToProxyResponse(HttpObject o) {
                return last ? o : replaced(o);
            }

            @Override
            public HttpObject proxyToClientResponse(HttpObject o) {
                return last ? replaced(o) : o;
            }
        }).start();
        closeables.add(proxy::abort);
        Socket client = ChainTestSupport.open(proxy.getListenAddress());
        closeables.add(client);
        // Far less than the idle timeout, for which a body that stalls would be waited for.
        client.setSoTimeout(15_000);
        return client;
    }

    private static void assertReplaced(Socket client, String url) throws Exception {
        TestSupport.write(client.getOutputStream(), "GET " + url + " HTTP/1.1\r\nHost: x\r\n\r\n");
        String head = TestSupport.readUntil(client.getInputStream(), "\r\n\r\n");
        assertTrue(head.startsWith("HTTP/1.1 403"), head);
        assertEquals("replaced", new String(client.getInputStream().readNBytes(8), StandardCharsets.US_ASCII));
    }

    /** Pieces for as long as the server can write them, so slowly that no buffer fills up. */
    private static boolean endless(OutputStream out, String piece) throws Exception {
        while (true) {
            TestSupport.write(out, piece);
            Thread.sleep(20);
        }
    }

    @ParameterizedTest
    @CsvSource({"false, chunked", "true, chunked", "false, close", "true, close", "false, length", "true, length"})
    void aBodyThatDoesNotEndIsNotWaitedFor(boolean last, String framing) throws Exception {
        String url = server(out -> {
            TestSupport.write(out, "HTTP/1.1 200 OK\r\n" + switch (framing) {
                case "chunked" -> "Transfer-Encoding: chunked\r\n\r\n";
                case "length" -> "Content-Length: 1000000000000\r\n\r\n";
                default -> "\r\n";
            });
            return endless(out, framing.equals("chunked") ? "1\r\nx\r\n" : "x");
        });
        Socket client = client(last);
        assertReplaced(client, url);
        assertTrue(closed.await(15, TimeUnit.SECONDS), "the server is still sending");
        // The client's connection goes on, with another to the server.
        assertReplaced(client, url);
        assertEquals(2, connections.get());
    }

    /** A short body that has stalled is not waited for either. */
    @ParameterizedTest
    @ValueSource(strings = {"Content-Length: 5\r\n\r\nab", "Transfer-Encoding: chunked\r\n\r\n5\r\nab"})
    void aShortBodyThatStalls(String rest) throws Exception {
        String url = server(out -> {
            TestSupport.write(out, "HTTP/1.1 200 OK\r\n" + rest);
            return false;
        });
        assertReplaced(client(false), url);
        assertTrue(closed.await(15, TimeUnit.SECONDS), "the server's connection was kept");
    }

    /** Nor is a throttled one, whose bytes are there, but wait for their turn. */
    @Test
    void aThrottledBody() throws Exception {
        String url = server(out -> {
            TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: 60000\r\n\r\n" + "x".repeat(60_000));
            return true;
        });
        // (All of it would take a minute.)
        Socket client = client(false, TestBootstrap.bootstrap().withThrottling(1_000, 0));
        assertReplaced(client, url);
        assertTrue(closed.await(15, TimeUnit.SECONDS), "the server's connection was kept");
    }

    /** What has come already is read, and the connection kept: only up to a bound. */
    @ParameterizedTest
    @CsvSource({"false, 10, 1", "true, 10, 1", "false, 65536, 1", "false, 65537, 2", "false, 1000000, 2"})
    void theConnectionIsKeptAfterAShortBody(boolean last, int length, int expected) throws Exception {
        DrainProbe.patient(true);
        String url = server(out -> {
            TestSupport.write(out, "HTTP/1.1 200 OK\r\nContent-Length: " + length + "\r\n\r\n" + "x".repeat(length));
            return true;
        });
        Socket client = client(last);
        assertReplaced(client, url);
        assertReplaced(client, url);
        assertEquals(expected, connections.get());
    }

    @ParameterizedTest
    @CsvSource({"5, 1", "65536, 1", "65537, 2", "1000000, 2"})
    void theConnectionIsKeptAfterAShortChunkedBody(int length, int expected) throws Exception {
        DrainProbe.patient(true);
        String url = server(out -> {
            TestSupport.write(out, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + Integer.toHexString(length) + "\r\n"
                    + "x".repeat(length) + "\r\n0\r\n\r\n");
            return true;
        });
        Socket client = client(false);
        assertReplaced(client, url);
        assertReplaced(client, url);
        assertEquals(expected, connections.get());
    }
}
