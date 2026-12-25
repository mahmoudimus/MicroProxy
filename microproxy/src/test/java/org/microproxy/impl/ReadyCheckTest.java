package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.microproxy.HttpProxyServer;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

class ReadyCheckTest {
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    private int check(String address, Map<String, String> environment, int timeout) {
        out.reset();
        return ReadyCheck.run(address, environment, timeout, new PrintStream(out, true, StandardCharsets.UTF_8));
    }

    @Test
    void aRunningProxyIsReadyUntilItsHealthCheckFails() {
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0)
                .withStatsListener(new InetSocketAddress(TestSupport.LOOPBACK, 0)).start();
        try {
            String stats = "127.0.0.1:" + proxy.getStatsListenerAddress().getPort();
            assertEquals(0, check(stats, Map.of(), 20_000), out::toString);
            assertEquals("LIVE", out.toString(StandardCharsets.UTF_8).strip());
            assertEquals(0, check(null, Map.of("MICROPROXY_READY", stats), 20_000), "the environment's, if none is given");
            assertEquals("LIVE (" + stats + ")", out.toString(StandardCharsets.UTF_8).strip());
            assertEquals(0, check(stats, Map.of("MICROPROXY_READY", "127.0.0.1:1"), 20_000), "the one given wins");
            proxy.setHealthCheckFailed(true);
            assertEquals(1, check(stats, Map.of(), 20_000));
            assertEquals("HEALTH_CHECK_FAILED", out.toString(StandardCharsets.UTF_8).strip());
        } finally {
            proxy.abort();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"HTTP/1.1 503 Service Unavailable\r\n\r\nLIVE", "HTTP/1.1 2000 OK\r\n\r\nLIVE", "200 LIVE", "", "HTTP/1.1 200 OK"})
    void anythingButA200IsNot(String answer) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            Thread.ofVirtual().start(() -> {
                try (Socket socket = server.accept()) {
                    TestSupport.readUntil(socket.getInputStream(), "\r\n\r\n");
                    socket.getOutputStream().write(answer.getBytes(StandardCharsets.US_ASCII));
                } catch (Exception e) {
                    // the check fails
                }
            });
            assertEquals(1, check("127.0.0.1:" + server.getLocalPort(), Map.of(), 20_000), answer);
        }
    }

    /** Neither a server that says nothing nor one that never ends keeps the check. */
    @Test
    void anAnswerIsBoundedInTimeAndSize() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 2, TestSupport.LOOPBACK)) {
            assertEquals(1, check("127.0.0.1:" + server.getLocalPort(), Map.of(), 50));
            server.accept().close();
            Thread.ofVirtual().start(() -> {
                try (Socket socket = server.accept()) {
                    socket.getOutputStream().write("HTTP/1.1 503 No\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    while (true) socket.getOutputStream().write(new byte[1024]);
                } catch (Exception e) {
                    // the check has gone
                }
            });
            assertEquals(1, check("127.0.0.1:" + server.getLocalPort(), Map.of(), 20_000));
            assertTrue(out.size() < 10_000);
        }
    }

    /** The time is for the whole check: a server that keeps sending a little does not get more of it. */
    @Test
    void anAnswerThatTricklesInIsNotWaitedFor() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            var gone = new java.util.concurrent.CompletableFuture<Integer>();
            Thread.ofVirtual().start(() -> {
                int sent = 0;
                try (Socket socket = server.accept()) {
                    socket.getOutputStream().write("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    for (; sent < 5000; sent++) { // never a pause as long as the limit
                        socket.getOutputStream().write('x');
                        Thread.sleep(20);
                    }
                } catch (Exception e) {
                    // the check has gone
                }
                gone.complete(sent);
            });
            assertEquals(1, check("127.0.0.1:" + server.getLocalPort(), Map.of(), 500));
            assertTrue(gone.get() < 5000, "it waited for the whole answer");
        }
    }

    @Test
    void withNoAddressAtAllItAsksTheImagesStatsListener() {
        for (Map<String, String> environment : java.util.List.of(Map.<String, String>of(), Map.of("MICROPROXY_READY", ""),
                Map.of("MICROPROXY_READY", " "))) {
            check(null, environment, 50);
            assertTrue(out.toString(StandardCharsets.UTF_8).contains("127.0.0.1:9902"), out::toString);
        }
    }

    /** What the answer's length says is there is the answer, though the server keeps the connection. */
    @ParameterizedTest
    @ValueSource(strings = {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nLIVE\n", "HTTP/1.1 200 OK\r\nx: y\r\ncontent-length:5 \r\n\r\nLIVE\n"})
    void aConnectionThatStaysOpenIsNoReasonToWait(String answer) throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, TestSupport.LOOPBACK)) {
            Thread.ofVirtual().start(() -> {
                try (Socket socket = server.accept()) {
                    for (byte b : answer.getBytes(StandardCharsets.US_ASCII)) socket.getOutputStream().write(b);
                    while (socket.getInputStream().read() >= 0) { } // until the check closes it
                } catch (Exception e) {
                    // the check has gone
                }
            });
            assertEquals(0, check("127.0.0.1:" + server.getLocalPort(), Map.of(), 20_000), out::toString);
            assertEquals("LIVE", out.toString(StandardCharsets.UTF_8).strip());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "", ":9902", "127.0.0.1:0", "127.0.0.1:99999", "[::1"})
    void anAddressItCannotReadIsNoSuccess(String address) {
        assertEquals(1, check(address, Map.of(), 50));
    }
}
