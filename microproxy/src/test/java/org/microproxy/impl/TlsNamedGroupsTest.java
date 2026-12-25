package org.microproxy.impl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.TestPki;

/** The proxy's own TCP TLS (non-fingerprint) lists secp256r1 last and still talks to P-256-only peers. */
class TlsNamedGroupsTest {

    private static final Duration DEADLINE = Duration.ofSeconds(10);
    private static final TlsLog.Peer PEER = new TlsLog.Peer("test", "peer", "localhost");

    /** The supported_groups names of a ClientHello record, in order, as the JDK names them (code points). */
    private static List<Integer> supportedGroups(byte[] record) {
        int p = 5 + 4 + 2 + 32;
        p += 1 + (record[p] & 0xff);
        p += 2 + (((record[p] & 0xff) << 8) | (record[p + 1] & 0xff));
        p += 1 + (record[p] & 0xff);
        int end = p + 2 + (((record[p] & 0xff) << 8) | (record[p + 1] & 0xff));
        p += 2;
        while (p < end) {
            int type = ((record[p] & 0xff) << 8) | (record[p + 1] & 0xff);
            int len = ((record[p + 2] & 0xff) << 8) | (record[p + 3] & 0xff);
            if (type == 10) {
                int q = p + 4 + 2;
                List<Integer> groups = new ArrayList<>();
                for (; q < p + 4 + len; q += 2) groups.add(((record[q] & 0xff) << 8) | (record[q + 1] & 0xff));
                return groups;
            }
            p += 4 + len;
        }
        throw new AssertionError("no supported_groups");
    }

    private static byte[] firstRecord(InputStream in) throws IOException {
        byte[] header = in.readNBytes(5);
        int length = ((header[3] & 0xff) << 8) | (header[4] & 0xff);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(header);
        out.write(in.readNBytes(length));
        return out.toByteArray();
    }

    @Test
    void upstreamClientHelloListsP256LastOverTheGroupsTheJdkOffers() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("CA");
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<byte[]> hello = org.microproxy.TestSupport.supplyAsync(() -> {
                try (Socket s = listener.accept()) {
                    return firstRecord(s.getInputStream());
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            Socket plain = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
            try {
                Tls.clientHandshake(ca.clientContext(), plain, "localhost", listener.getLocalPort(), "localhost", true,
                        null, null, Duration.ofSeconds(2), PEER);
            } catch (IOException expected) {
                // the listener never answers
            }
            List<Integer> groups = supportedGroups(hello.get());
            assertEquals(0x0017, groups.get(groups.size() - 1), "secp256r1 last: " + groups);
            assertTrue(groups.size() > 1);
            // the JDK's default groups all stay, only the order differs
            SSLParameters defaults = ca.clientContext().getDefaultSSLParameters();
            assertTrue(groups.size() >= defaults.getNamedGroups().length - 3, groups.toString());
        }
    }

    @Test
    void upstreamClientTalksToAP256OnlyServer() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("CA");
        SSLContext serverContext = TestPki.server(ca, "localhost").context();
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<Void> server = org.microproxy.TestSupport.runAsync(() -> {
                try (Socket s = listener.accept();
                        SSLSocket tls = (SSLSocket) serverContext.getSocketFactory().createSocket(s, null, true)) {
                    tls.setUseClientMode(false);
                    SSLParameters params = tls.getSSLParameters();
                    params.setNamedGroups(new String[] {"secp256r1"});
                    tls.setSSLParameters(params);
                    tls.startHandshake();
                    tls.getOutputStream().write(1);
                    tls.getOutputStream().flush();
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            Socket plain = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
            try (SSLSocket tls = Tls.clientHandshake(ca.clientContext(), plain, "localhost", listener.getLocalPort(),
                    "localhost", true, null, null, DEADLINE, PEER)) {
                assertEquals(1, tls.getInputStream().read());
            }
            server.get();
        }
    }

    @Test
    void mitmServerSideListsP256LastAndTalksToAP256OnlyClient() throws Exception {
        CertificateAuthority ca = CertificateAuthority.generate("CA");
        SSLContext serverContext = TestPki.server(ca, "localhost").context();
        SSLContext clientContext = ca.clientContext();
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            CompletableFuture<String[]> server = org.microproxy.TestSupport.supplyAsync(() -> {
                try (Socket s = listener.accept();
                        SSLSocket tls = Tls.serverHandshake(serverContext, s, new byte[0], false, null, null, DEADLINE, PEER)) {
                    tls.getOutputStream().write(1);
                    tls.getOutputStream().flush();
                    return tls.getSSLParameters().getNamedGroups();
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            try (Socket plain = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
                    SSLSocket tls = (SSLSocket) clientContext.getSocketFactory().createSocket(plain, "localhost", listener.getLocalPort(), true)) {
                SSLParameters params = tls.getSSLParameters();
                params.setNamedGroups(new String[] {"secp256r1"});
                tls.setSSLParameters(params);
                tls.startHandshake();
                assertEquals(1, tls.getInputStream().read());
            }
            String[] groups = server.get();
            assertEquals("secp256r1", groups[groups.length - 1], String.join(",", groups));
            assertTrue(groups.length > 1);
        }
    }
}
