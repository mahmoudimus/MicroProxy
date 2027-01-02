package org.microproxy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * ClientHellos for tests: real ones from the JDK's TLS client, hand-built ones, and TLS clients
 * that send them through a proxy.
 */
public final class TlsHellos {

    private TlsHellos() {}

    /**
     * Starts TLS over {@code socket}, as a client sending {@code sni} (none when null) and {@code
     * alpn} (no extension when empty), trusting {@code trust}.
     */
    public static SSLSocket startTls(Socket socket, String sni, SSLContext trust, String... alpn) throws IOException {
        SSLSocket tls = (SSLSocket) trust.getSocketFactory().createSocket(socket,
                sni == null ? socket.getInetAddress().getHostAddress() : sni, socket.getPort(), true);
        SSLParameters params = tls.getSSLParameters();
        params.setServerNames(sni == null ? List.of() : List.of(new SNIHostName(sni)));
        if (alpn.length > 0) params.setApplicationProtocols(alpn);
        tls.setSSLParameters(params);
        tls.startHandshake();
        return tls;
    }

    /** CONNECTs to {@code target} through {@code proxy}, then starts TLS as {@link #startTls} does. */
    public static SSLSocket throughConnect(HttpProxyServer proxy, String target, String sni, SSLContext trust,
            String... alpn) throws IOException {
        Socket raw = ChainTestSupport.open(proxy.getListenAddress());
        String head = ChainTestSupport.connect(raw, target);
        if (ChainTestSupport.status(head) != 200) {
            raw.close();
            throw new IOException("CONNECT refused: " + head);
        }
        return startTls(raw, sni, trust, alpn);
    }

    /** The common name of the certificate's issuer that {@code tls}'s peer presented. */
    public static String issuer(SSLSocket tls) throws IOException {
        X509Certificate leaf = (X509Certificate) tls.getSession().getPeerCertificates()[0];
        return leaf.getIssuerX500Principal().getName();
    }

    /** Sends {@code GET path} with {@code host} on {@code s}, closing after the answer, and returns all of it. */
    public static String get(Socket s, String host, String path) throws IOException {
        TestSupport.write(s.getOutputStream(), "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
        return new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
    }

    /**
     * The TLS records a JDK client sends first, with {@code sni} (or none when null) and {@code
     * alpn} (or no ALPN extension when empty). The client's handshake is abandoned afterwards.
     */
    public static byte[] fromJdkClient(String sni, String... alpn) throws Exception {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        try (ServerSocket listener = new ServerSocket(0, 1, loopback)) {
            Thread client = Thread.ofVirtual().start(() -> {
                try (SSLSocket s = (SSLSocket) SSLContext.getDefault().getSocketFactory()
                        .createSocket(loopback, listener.getLocalPort())) {
                    SSLParameters params = s.getSSLParameters();
                    if (sni != null) params.setServerNames(List.of(new SNIHostName(sni)));
                    if (alpn.length > 0) params.setApplicationProtocols(alpn);
                    s.setSSLParameters(params);
                    s.setSoTimeout(10_000);
                    s.startHandshake();
                } catch (Exception expected) {
                    // the "server" hangs up after the ClientHello
                }
            });
            try (Socket accepted = listener.accept()) {
                accepted.setSoTimeout(10_000);
                byte[] records = readRecords(accepted.getInputStream());
                accepted.close();
                client.join();
                return records;
            }
        }
    }

    /** Reads whole TLS records until the first handshake message is complete. */
    private static byte[] readRecords(InputStream in) throws IOException {
        ByteArrayOutputStream records = new ByteArrayOutputStream();
        ByteArrayOutputStream handshake = new ByteArrayOutputStream();
        while (true) {
            byte[] header = in.readNBytes(5);
            if (header.length < 5) throw new IOException("closed before a ClientHello");
            int length = (header[3] & 0xff) << 8 | (header[4] & 0xff);
            byte[] body = in.readNBytes(length);
            records.write(header);
            records.write(body);
            handshake.write(body);
            byte[] h = handshake.toByteArray();
            if (h.length >= 4 && h.length >= ((h[1] & 0xff) << 16 | (h[2] & 0xff) << 8 | (h[3] & 0xff)) + 4) {
                return records.toByteArray();
            }
        }
    }

    /** The handshake message carried by {@code records}, without record headers. */
    public static byte[] message(byte[] records) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int at = 0; at + 5 <= records.length; ) {
            int length = (records[at + 3] & 0xff) << 8 | (records[at + 4] & 0xff);
            out.write(records, at + 5, length);
            at += 5 + length;
        }
        return out.toByteArray();
    }

    /** {@code message} re-split into TLS handshake records of at most {@code size} bytes. */
    public static byte[] records(byte[] message, int size) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int at = 0; at < message.length; at += size) {
            int n = Math.min(size, message.length - at);
            out.write(0x16);
            out.write(0x03);
            out.write(0x01);
            out.write(n >> 8);
            out.write(n);
            out.write(message, at, n);
        }
        return out.toByteArray();
    }

    /**
     * A hand-built ClientHello message (handshake header included) with these server names (none
     * when empty), ALPN protocols (no extension when null) and supported versions (no extension
     * when empty).
     */
    public static byte[] build(List<String> serverNames, List<String> alpn, int... versions) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x03);
        body.write(0x03);
        body.writeBytes(new byte[32]);
        body.write(0);
        u16(body, 6);
        u16(body, 0x1301);
        u16(body, 0xc02f);
        u16(body, 0x0a0a);
        body.write(1);
        body.write(0);
        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        if (!serverNames.isEmpty()) {
            ByteArrayOutputStream list = new ByteArrayOutputStream();
            for (String name : serverNames) {
                byte[] b = name.getBytes(StandardCharsets.ISO_8859_1);
                list.write(0);
                u16(list, b.length);
                list.writeBytes(b);
            }
            extension(extensions, 0, withU16Length(list.toByteArray()));
        }
        if (alpn != null) {
            ByteArrayOutputStream list = new ByteArrayOutputStream();
            for (String protocol : alpn) {
                byte[] b = protocol.getBytes(StandardCharsets.ISO_8859_1);
                list.write(b.length);
                list.writeBytes(b);
            }
            extension(extensions, 16, withU16Length(list.toByteArray()));
        }
        if (versions.length > 0) {
            ByteArrayOutputStream list = new ByteArrayOutputStream();
            list.write(versions.length * 2);
            for (int v : versions) u16(list, v);
            extension(extensions, 43, list.toByteArray());
        }
        byte[] ext = extensions.toByteArray();
        u16(body, ext.length);
        body.writeBytes(ext);
        byte[] b = body.toByteArray();
        byte[] message = new byte[b.length + 4];
        message[0] = 1;
        message[1] = (byte) (b.length >> 16);
        message[2] = (byte) (b.length >> 8);
        message[3] = (byte) b.length;
        System.arraycopy(b, 0, message, 4, b.length);
        return message;
    }

    /**
     * A hand-built ClientHello message of TLS 1.3, for secp256r1. The first one has no key share, which a server asks for with a
     * HelloRetryRequest; the second has one, and the cookie of that.
     *
     * @param retry the record of the HelloRetryRequest that this answers; null for none
     */
    public static byte[] tls13(List<String> serverNames, byte[] retry) throws Exception {
        ByteArrayOutputStream more = new ByteArrayOutputStream();
        extension(more, 10, new byte[] {0, 2, 0, 0x17});
        extension(more, 13, new byte[] {0, 6, 4, 3, 8, 4, 4, 1});
        ByteArrayOutputStream shares = new ByteArrayOutputStream();
        if (retry != null) {
            java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("EC");
            g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
            byte[] encoded = g.generateKeyPair().getPublic().getEncoded();
            u16(shares, 0x17);
            shares.writeBytes(withU16Length(Arrays.copyOfRange(encoded, encoded.length - 65, encoded.length)));
            byte[] cookie = cookie(message(retry));
            if (cookie != null) extension(more, 44, cookie);
        }
        extension(more, 51, withU16Length(shares.toByteArray()));
        return with(build(serverNames, null, 0x0304), more.toByteArray());
    }

    /**
     * A hand-built ClientHello message of TLS 1.2, for TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, that offers the session of
     * {@code ticket} ({@link #ticket}) whatever name that is for.
     */
    public static byte[] tls12(List<String> serverNames, byte[] ticket) {
        ByteArrayOutputStream more = new ByteArrayOutputStream();
        extension(more, 10, new byte[] {0, 2, 0, 0x17});
        extension(more, 11, new byte[] {1, 0});
        extension(more, 13, new byte[] {0, 6, 4, 3, 8, 4, 4, 1});
        extension(more, 23, new byte[0]);
        extension(more, 35, ticket);
        byte[] hello = with(build(serverNames, null), more.toByteArray());
        hello[4 + 2 + 32 + 1 + 2 + 2 + 1] = 0x2b;
        return hello;
    }

    /** As {@link #tls12} without a ticket, with two lists of server names: an extension for each. */
    public static byte[] twoLists(List<String> first, List<String> second) {
        ByteArrayOutputStream list = new ByteArrayOutputStream();
        for (String name : second) {
            byte[] b = name.getBytes(StandardCharsets.ISO_8859_1);
            list.write(0);
            u16(list, b.length);
            list.writeBytes(b);
        }
        ByteArrayOutputStream more = new ByteArrayOutputStream();
        extension(more, 0, withU16Length(list.toByteArray()));
        return with(tls12(first, new byte[0]), more.toByteArray());
    }

    /** The ticket that a server gave in the handshake of TLS 1.2 whose records, as it sent them, {@code sent} begins with. */
    public static byte[] ticket(byte[] sent) {
        for (int at = 0; at + 5 <= sent.length; ) {
            int length = (sent[at + 3] & 0xff) << 8 | sent[at + 4] & 0xff;
            // (A record may have several messages; the ticket's own is the last before the cipher is changed.)
            for (int m = at + 5; sent[at] == 0x16 && m + 4 <= at + 5 + length; ) {
                int size = (sent[m + 1] & 0xff) << 16 | (sent[m + 2] & 0xff) << 8 | sent[m + 3] & 0xff;
                if (sent[m] == 4) return Arrays.copyOfRange(sent, m + 4 + 4 + 2, m + 4 + size);
                m += 4 + size;
            }
            at += 5 + length;
        }
        throw new AssertionError("no ticket");
    }

    /** {@code hello} with {@code more} extensions. */
    private static byte[] with(byte[] hello, byte[] more) {
        // (Its extensions end it, and follow what has the same length in each: version, random, session, 3 ciphers, compression.)
        int at = 4 + 2 + 32 + 1 + 8 + 2;
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        all.write(hello, 0, at);
        u16(all, hello.length - at - 2 + more.length);
        all.write(hello, at + 2, hello.length - at - 2);
        all.writeBytes(more);
        byte[] message = all.toByteArray();
        message[2] = (byte) (message.length - 4 >> 8);
        message[3] = (byte) (message.length - 4);
        return message;
    }

    /** The cookie extension of a HelloRetryRequest; null for none. */
    private static byte[] cookie(byte[] retry) {
        int at = 4 + 2 + 32;
        at += 1 + retry[at] + 2 + 1 + 2;
        while (at + 4 <= retry.length) {
            int type = (retry[at] & 0xff) << 8 | retry[at + 1] & 0xff;
            int length = (retry[at + 2] & 0xff) << 8 | retry[at + 3] & 0xff;
            if (type == 44) return Arrays.copyOfRange(retry, at + 4, at + 4 + length);
            at += 4 + length;
        }
        return null;
    }

    private static void extension(ByteArrayOutputStream out, int type, byte[] body) {
        u16(out, type);
        u16(out, body.length);
        out.writeBytes(body);
    }

    private static byte[] withU16Length(byte[] b) {
        byte[] out = Arrays.copyOf(new byte[] {(byte) (b.length >> 8), (byte) b.length}, b.length + 2);
        System.arraycopy(b, 0, out, 2, b.length);
        return out;
    }

    private static void u16(ByteArrayOutputStream out, int v) {
        out.write(v >> 8);
        out.write(v);
    }
}
