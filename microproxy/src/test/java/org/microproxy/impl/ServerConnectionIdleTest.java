package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.microproxy.TestSupport;

/** A server connection between exchanges: its age closes it whenever it is idle past it. */
class ServerConnectionIdleTest {

    /** The look before a request leaves the read timeout as it was, and nothing read. */
    @Test
    void aLookAtAnOpenConnectionLeavesItsTimeout() throws Exception {
        IdleLookProbe.always(true);
        try (ServerSocket listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
                Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort());
                Socket accepted = listener.accept()) {
            client.setSoTimeout(7_000);
            ServerConnection c = new ServerConnection("k", "a.test:80", null, false, client,
                    new ByteReader(client.getInputStream(), 1024), client.getOutputStream(),
                    (InetSocketAddress) client.getRemoteSocketAddress(), null, new Trackers());
            c.used = true;
            c.checkStillOpen();
            assertEquals(7_000, client.getSoTimeout());
            accepted.getOutputStream().write('x');
            assertTrue(c.awaitResponse(5_000));
            assertEquals(1, c.in.buffered());
            accepted.close();
        } finally {
            IdleLookProbe.always(false);
        }
    }

    /** Its age passes while an exchange has it: kept again, it is closed then, as its timer has run. */
    @Test
    void aConnectionKeptAgainPastItsAgeCloses() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
                Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort());
                Socket accepted = listener.accept()) {
            ServerConnection c = new ServerConnection("k", "a.test:80", null, false, client,
                    new ByteReader(client.getInputStream(), 1024), client.getOutputStream(),
                    (InetSocketAddress) client.getRemoteSocketAddress(), null, new Trackers());
            UpstreamConnectionLimits limits = UpstreamConnectionLimits.of(0, Duration.ofMillis(100), Duration.ZERO);
            c.kept(limits);
            assertTrue(c.take(limits));
            // The timer runs while the exchange has the connection, and leaves it to the exchange.
            java.lang.reflect.Field expiry = ServerConnection.class.getDeclaredField("expiry");
            expiry.setAccessible(true);
            TestSupport.eventually("the timer ran", () -> {
                try {
                    return ((Future<?>) expiry.get(c)).isDone();
                } catch (IllegalAccessException e) {
                    throw new AssertionError(e);
                }
            });
            assertTrue(c.isOpen());
            c.kept(limits);
            TestSupport.eventually("closed at its age", () -> !c.isOpen());
        }
    }
}
