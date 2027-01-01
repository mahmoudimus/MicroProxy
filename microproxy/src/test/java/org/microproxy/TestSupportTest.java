package org.microproxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpsServer;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.microproxy.tls.CertificateAuthority;

/** The test fixtures themselves. */
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class TestSupportTest {

    /**
     * A proxy may keep idle TLS connections to several HTTPS origins, one per port it was asked to
     * reach. The JDK server would wait on each under a monitor, pinning a virtual thread's carrier:
     * with as many as there are carriers, no virtual thread would run, and a test would hang until
     * its timeout.
     */
    @Test
    void idleConnectionsToHttpsOriginsLeaveVirtualThreadsRunning() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("Fixture CA");
        int carriers = Runtime.getRuntime().availableProcessors() + 1;
        List<HttpsServer> servers = new ArrayList<>();
        List<SSLSocket> sockets = new ArrayList<>();
        try {
            for (int i = 0; i < carriers; i++) {
                HttpsServer server = TestSupport.httpsOrigin(ca.serverContext("127.0.0.1"), TestSupport.fixed(200, "ok"));
                servers.add(server);
                SSLSocket socket = (SSLSocket) ca.clientContext().getSocketFactory()
                        .createSocket(TestSupport.LOOPBACK, server.getAddress().getPort());
                socket.startHandshake(); // and no request
                sockets.add(socket);
            }
            CountDownLatch ran = new CountDownLatch(1);
            Thread.ofVirtual().start(ran::countDown);
            assertTrue(ran.await(10, TimeUnit.SECONDS), "a virtual thread ran");
        } finally {
            for (SSLSocket s : sockets) s.close();
            for (HttpsServer s : servers) s.stop(0);
        }
    }

    /**
     * A test that closes its server to see what the proxy does without one must not find it there still.
     * (Another program on the machine may take a port that has just become free: a few are let pass.)
     */
    @Test
    void aClosedRawServerRefusesConnectionsAtOnce() throws Exception {
        List<Integer> letIn = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            TestSupport.RawServer server = TestSupport.rawServer(s -> { });
            InetSocketAddress address = server.address();
            try (Socket s = new Socket()) {
                s.connect(address);
            }
            server.close();
            try (Socket s = new Socket()) {
                s.connect(address, 1000);
                // (A free port may be given to the client itself, which then finds itself there.)
                if (s.getLocalPort() != address.getPort()) letIn.add(i);
            } catch (ConnectException e) {
                // as it should be
            }
        }
        assertTrue(letIn.size() <= 3, "let in after closing: " + letIn);
    }

    /** What a proxy started on any free port at 127.0.0.1 is given is not the port of a server at another local address. */
    @Test
    void aServerAtAnotherLocalAddressHoldsItsPortAtLoopback() throws Exception {
        List<AutoCloseable> closing = new ArrayList<>();
        try {
            java.net.ServerSocket server;
            try {
                server = TestSupport.atLocalAddress(java.net.InetAddress.getByName("::1"), closing::add,
                        at -> new java.net.ServerSocket(at.getPort(), 1, at.getAddress()));
            } catch (java.net.BindException e) {
                org.junit.jupiter.api.Assumptions.abort("no IPv6 loopback: " + e);
                return;
            }
            closing.add(server);
            assertThrows(java.net.BindException.class,
                    () -> new java.net.ServerSocket(server.getLocalPort(), 1, TestSupport.LOOPBACK).close());
            assertThrows(java.net.BindException.class,
                    () -> new java.net.DatagramSocket(server.getLocalPort(), TestSupport.LOOPBACK).close());
            assertEquals(2, closing.size());
        } finally {
            for (AutoCloseable c : closing) c.close();
        }
    }

    /** A port that another process has at the other address is not kept: the test gets one that is free at both. */
    @Test
    void aPortTakenAtTheOtherAddressIsGivenUp() throws Exception {
        List<AutoCloseable> closing = new ArrayList<>();
        java.net.InetAddress other = java.net.InetAddress.getByName("::1");
        org.junit.jupiter.api.Assumptions.assumeTrue(TestSupport.isLocal(other), "no IPv6 loopback");
        List<Integer> given = new ArrayList<>();
        try {
            java.net.ServerSocket server = TestSupport.onFreePorts(() -> {
                java.net.ServerSocket s = new java.net.ServerSocket(0, 1, TestSupport.LOOPBACK);
                closing.add(s);
                // (Another process was there first, twice.)
                if (given.size() < 2) closing.add(new java.net.ServerSocket(s.getLocalPort(), 1, other));
                given.add(s.getLocalPort());
                TestSupport.hold(other, s.getLocalPort(), closing);
                return s;
            });
            assertTrue(given.size() >= 3, given.toString());
            assertEquals(given.getLast(), server.getLocalPort());
            assertThrows(java.net.ConnectException.class, () -> new java.net.Socket(other, server.getLocalPort()).close());
        } finally {
            for (AutoCloseable c : closing) c.close();
        }
    }

    /** A refusing port refuses at each address of localhost, and is nobody else's at any until it is closed. */
    @Test
    void aRefusingPortRefusesAtEveryLoopbackAddress() throws Exception {
        List<java.net.InetAddress> all = new ArrayList<>(List.of(java.net.InetAddress.getAllByName("localhost")));
        all.add(TestSupport.LOOPBACK);
        if (TestSupport.isLocal(java.net.InetAddress.getByName("::1"))) all.add(java.net.InetAddress.getByName("::1"));
        int port;
        try (Socket refusing = TestSupport.refusingPort()) {
            port = refusing.getLocalPort();
            for (java.net.InetAddress a : all) {
                assertThrows(ConnectException.class, () -> new Socket(a, port).close(), a.toString());
                if (refusing.isBound()) assertThrows(java.net.BindException.class, () -> new java.net.ServerSocket(port, 1, a).close(), a.toString());
            }
        }
        List<AutoCloseable> closing = new ArrayList<>();
        try {
            for (java.net.InetAddress a : new java.util.LinkedHashSet<>(all)) TestSupport.reserve(a, port, closing);
        } finally {
            for (AutoCloseable c : closing) c.close();
        }
    }

    /** Nobody gets a reserved port until it is to refuse connections, whatever the system does for a port that is held. */
    @Test
    void aReservedPortIsKeptUntilItIsToRefuse() throws Exception {
        List<AutoCloseable> closing = new ArrayList<>();
        try {
            Socket reserved = TestSupport.reservedPort(closing);
            int port = reserved.getLocalPort();
            assertThrows(java.net.BindException.class, () -> new java.net.ServerSocket(port, 1, TestSupport.LOOPBACK).close());
            TestSupport.refuse(reserved);
            assertThrows(ConnectException.class, () -> new Socket(TestSupport.LOOPBACK, port).close());
            assertEquals(List.of(reserved), closing);
        } finally {
            for (AutoCloseable c : closing) c.close();
        }
    }

    /** Only a taken port is tried again, and an address the host lacks needs no holding. */
    @Test
    void whatElseFailsIsNotTriedAgain() throws Exception {
        List<Integer> tries = new ArrayList<>();
        java.io.IOException fault = new java.io.IOException("a fault of its own");
        assertSame(fault, assertThrows(java.io.IOException.class, () -> TestSupport.onFreePorts(() -> {
            tries.add(1);
            throw fault;
        })));
        assertEquals(1, tries.size());
        List<AutoCloseable> closing = new ArrayList<>();
        TestSupport.hold(java.net.InetAddress.getByName("192.0.2.1"), 1, closing);
        assertEquals(List.of(), closing);
    }

    /** A server that does not start leaves no port held, and only an address the host lacks is a BindException. */
    @Test
    void aServerThatDoesNotStartAtAnotherLocalAddressHoldsNothing() throws Exception {
        List<AutoCloseable> closing = new ArrayList<>();
        java.net.InetAddress local = java.net.InetAddress.getByName("::1");
        try (java.net.ServerSocket probe = new java.net.ServerSocket(0, 1, local)) {
            // The host has it.
        } catch (java.io.IOException e) {
            org.junit.jupiter.api.Assumptions.abort("no IPv6 loopback: " + e);
        }
        List<Integer> tried = new ArrayList<>();
        java.io.IOException fault = new java.io.IOException("a fault of its own");
        assertSame(fault, assertThrows(java.io.IOException.class, () -> TestSupport.atLocalAddress(local, closing::add, at -> {
            tried.add(at.getPort());
            throw fault;
        })));
        assertEquals(1, tried.size());
        new java.net.ServerSocket(tried.get(0), 1, TestSupport.LOOPBACK).close();
        new java.net.DatagramSocket(tried.get(0), TestSupport.LOOPBACK).close();
        assertThrows(IllegalStateException.class, () -> TestSupport.atLocalAddress(local, closing::add, at -> {
            throw new java.io.UncheckedIOException(new java.net.BindException("taken"));
        }));
        assertThrows(java.net.BindException.class, () -> TestSupport.atLocalAddress(
                java.net.InetAddress.getByName("192.0.2.1"), closing::add, at -> tried));
        assertEquals(List.of(), closing);
    }

    /** A request is read with its body, however it is framed: what follows on the connection is the next one. */
    @Test
    void aRequestIsReadWithItsBody() throws Exception {
        String chunked = "POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        String counted = "PUT /b HTTP/1.1\r\ncontent-length: 4\r\n\r\n";
        String none = "GET /c HTTP/1.1\r\n\r\n";
        java.io.InputStream in = new java.io.ByteArrayInputStream((chunked + "0\r\n\r\n" + chunked + "3;x=y\r\nabc\r\nA\r\n0123\r\n\r\n89\r\n0\r\nT: 1\r\n\r\n"
                + counted + "\r\n\r\n" + none + chunked + "5\r\nab").getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        for (String head : List.of(chunked, chunked, counted, none, chunked, "")) assertEquals(head, TestSupport.readRequest(in));
        java.io.InputStream body = new java.io.ByteArrayInputStream("3\r\nabc\r\n2\r\nde\r\n0\r\n\r\nGET".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        assertEquals("abcde", new String(TestSupport.readBody(body, chunked), java.nio.charset.StandardCharsets.ISO_8859_1));
        assertEquals("GET", new String(body.readAllBytes(), java.nio.charset.StandardCharsets.ISO_8859_1));
    }
}
