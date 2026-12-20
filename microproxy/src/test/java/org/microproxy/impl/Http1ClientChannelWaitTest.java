package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;

/** {@link Http1ClientChannel#awaitUnlessClientLeaves}: the wait before a retry, over HTTP/1. */
@Timeout(value = 30, unit = TimeUnit.SECONDS)
class Http1ClientChannelWaitTest {

    private DefaultHttpProxyServer proxy;

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.abort();
    }

    /**
     * With the client's next bytes already read, there is nothing to watch: the wait still lasts
     * until its deadline, to the nanosecond, not to the whole millisecond before it.
     */
    @Test
    void aWaitWithTheClientsNextBytesReadLastsUntilItsDeadline() throws Exception {
        proxy = (DefaultHttpProxyServer) TestBootstrap.bootstrap().withPort(0).start();
        try (ServerSocket listener = new ServerSocket(0, 1, TestSupport.LOOPBACK);
                Socket client = new Socket(TestSupport.LOOPBACK, listener.getLocalPort());
                Socket accepted = listener.accept()) {
            Http1ClientChannel channel = new Http1ClientChannel(proxy, accepted, null, "", () -> {});
            channel.attach(accepted);
            OutputStream out = client.getOutputStream();
            out.write("GET /next HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            assertTrue(channel.input().awaitData(), "the client's bytes");
            assertTrue(channel.input().buffered() > 0, "read ahead");
            // Most of a millisecond past a whole number of them: what a wait cut to milliseconds loses.
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(20) + 999_000;
            channel.awaitUnlessClientLeaves(deadline);
            long early = deadline - System.nanoTime();
            assertTrue(early <= 0, "returned " + early + " ns before its deadline");
        }
    }
}
