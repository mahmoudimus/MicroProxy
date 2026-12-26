package org.microproxy;

import io.github.mahmoudimus.http3.HeaderField;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.security.KeyStore;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import org.microproxy.tls.SelfSignedSslContextSource;

/** Clients of a proxy that has one self-signed certificate for all protocols. */
final class H3TestClients {

    private H3TestClients() {}

    static SSLContext trust(SelfSignedSslContextSource server) throws Exception {
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);
        store.setCertificateEntry("proxy", server.getCertificate());
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        return context;
    }

    static Socket tls(Socket plain, SelfSignedSslContextSource server) throws Exception {
        SSLSocket s = (SSLSocket) trust(server).getSocketFactory().createSocket(plain, "localhost", plain.getPort(), true);
        s.setSoTimeout(30_000);
        s.startHandshake();
        return s;
    }

    /** An upload over HTTP/3 that waits for no answer: what is written is its body. */
    static final class Upload extends OutputStream {
        private final io.github.mahmoudimus.quic.QuicStream stream;

        Upload(H3TestClient client, String path) throws IOException {
            stream = client.send(client.head("POST", path, List.<HeaderField>of()), false);
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (len == 0) return;
            OutputStream out = stream.getOutputStream();
            // A DATA frame of fewer than 64 bytes.
            out.write(new byte[] {0, (byte) len});
            out.write(b, off, len);
            out.flush();
        }

        @Override
        public void close() throws IOException {
            stream.getOutputStream().close();
        }
    }
}
