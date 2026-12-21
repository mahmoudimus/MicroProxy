package org.microproxy.impl;

import com.sun.net.httpserver.HttpServer;
import io.github.mahmoudimus.quic.tls.BrowserProfiles;
import io.github.mahmoudimus.quic.tls.FingerprintSslContext;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import org.microproxy.AgentOptions;
import org.microproxy.HttpProxyServer;
import org.microproxy.RelayOptions;
import org.microproxy.ReverseProxyMode;
import org.microproxy.TestBootstrap;
import org.microproxy.TestSupport;
import org.microproxy.TunnelTokens;
import org.microproxy.tls.CertificateAuthority;
import org.microproxy.tls.CertificateAuthorityMitmManager;

/**
 * What {@link CarriersTest} runs in a JVM of its own, whose virtual threads have few carriers: a proxy with a browser
 * profile, one more connection than carriers to a server that keeps each waiting, and other requests, which must be
 * answered all the same, or an agent whose tunnels wait for their relay. Its own threads are platform threads. It
 * prints {@code answered} and exits with 0, or fails.
 */
final class CarrierScenario {

    private static final CertificateAuthority PROXY_CA = CertificateAuthority.generate("Carriers Proxy CA");
    private static final CertificateAuthority SERVER_CA = CertificateAuthority.generate("Carriers Server CA");

    /** The slow server's connections. */
    private static final Queue<Socket> ACCEPTED = new ConcurrentLinkedQueue<>();
    /** What ended a thread that should have waited on. */
    private static final Queue<Throwable> FAILED = new ConcurrentLinkedQueue<>();

    private CarrierScenario() {}

    public static void main(String[] args) {
        try {
            run(args[0]);
            System.out.println("answered");
            System.exit(0);
        } catch (Throwable e) {
            e.printStackTrace();
            System.exit(1);
        }
    }

    private static void run(String scenario) throws Exception {
        int carriers = Integer.getInteger("jdk.virtualThreadScheduler.parallelism");
        TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX");
        KeyStore authorities = KeyStore.getInstance("PKCS12");
        authorities.load(null, null);
        authorities.setCertificateEntry("ca", SERVER_CA.getCertificate());
        trust.init(authorities);
        HttpProxyServer proxy = TestBootstrap.bootstrap().withPort(0).withHttp2Upstream(false)
                .withTlsHandshakeTimeout(Duration.ofMinutes(5))
                .withManInTheMiddle(new CertificateAuthorityMitmManager(PROXY_CA,
                        FingerprintSslContext.builder(BrowserProfiles.chrome156())
                                .trustManager((X509TrustManager) trust.getTrustManagers()[0]).build()))
                .start();
        HttpServer other = TestSupport.origin(TestSupport.fixed(200, "ok"));
        ServerSocket slow = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        try {
            switch (scenario) {
                case "handshakes" -> handshakes(proxy, other, slow, carriers);
                case "uploads" -> uploads(proxy, other, slow, carriers);
                case "limits" -> limits(proxy, other, carriers);
                default -> throw new IllegalArgumentException(scenario);
            }
        } finally {
            // Ends the waits, which are recorded once over, if they are.
            for (Socket socket : ACCEPTED) socket.close();
            proxy.abort();
        }
    }

    /** Other requests are answered, with none of the connections that wait over. */
    private static void answered(HttpProxyServer proxy, HttpServer other) throws IOException {
        get(proxy, other);
        if (FAILED.isEmpty()) return;
        AssertionError ended = new AssertionError("some did not wait");
        FAILED.forEach(ended::addSuppressed);
        throw ended;
    }

    /** The server reads each ClientHello, and answers none. */
    private static void handshakes(HttpProxyServer proxy, HttpServer other, ServerSocket slow, int carriers) throws Exception {
        CountDownLatch waiting = new CountDownLatch(carriers);
        CountDownLatch all = new CountDownLatch(carriers + 1);
        serve(slow, socket -> {
            DataInputStream in = new DataInputStream(socket.getInputStream());
            byte[] header = new byte[5];
            in.readFully(header);
            in.readFully(new byte[(header[3] & 0xff) << 8 | header[4] & 0xff]);
            waiting.countDown();
            all.countDown();
            throw new IOException("the handshake was given up: " + in.read());
        });
        for (int i = 0; i <= carriers; i++) platform(() -> connect(proxy, slow));
        if (!waiting.await(30, TimeUnit.SECONDS)) throw new AssertionError("no handshakes under way");
        answered(proxy, other);
        if (!all.await(30, TimeUnit.SECONDS)) throw new AssertionError("not every handshake under way");
        answered(proxy, other);
    }

    /** The server reads the start of each upload, and no more of it. */
    private static void uploads(HttpProxyServer proxy, HttpServer other, ServerSocket slow, int carriers) throws Exception {
        CountDownLatch began = new CountDownLatch(carriers);
        CountDownLatch all = new CountDownLatch(carriers + 1);
        serve(slow, socket -> {
            SSLSocket tls = (SSLSocket) SERVER_CA.serverContext("localhost").getSocketFactory()
                    .createSocket(socket, null, socket.getPort(), true);
            tls.setUseClientMode(false);
            if (tls.getInputStream().read() < 0) throw new IOException("the upload ended");
            began.countDown();
            all.countDown();
        });
        AtomicLong sent = new AtomicLong();
        for (int i = 0; i <= carriers; i++) {
            platform(() -> {
                OutputStream out = connect(proxy, slow).getOutputStream();
                out.write(("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: " + (1L << 40) + "\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                byte[] some = new byte[16_384];
                while (true) {
                    out.write(some);
                    sent.addAndGet(some.length);
                }
            });
        }
        if (!began.await(30, TimeUnit.SECONDS)) throw new AssertionError("no uploads under way");
        answered(proxy, other);
        if (!all.await(30, TimeUnit.SECONDS)) throw new AssertionError("not every upload under way");
        // Until every buffer on the way is full, and each upload waits for the server.
        long before = -1;
        for (int still = 0; still < 20; ) {
            answered(proxy, other);
            long now = sent.get();
            still = now == before ? still + 1 : 0;
            before = now;
        }
    }

    /** An agent whose target's health changes tells the relay, which reads nothing, on each of its tunnels. */
    private static void limits(HttpProxyServer proxy, HttpServer other, int carriers) throws Exception {
        HttpProxyServer relay = TestBootstrap.bootstrap().withPort(0).withRelay(RelayOptions.builder().tunnelPort(0)
                .authenticator(TunnelTokens.parse("nb=t0ken", "test")).defaultBackend("nb").allowPlaintextForTests(true)
                .build()).start();
        HttpProxyServer agent = TestBootstrap.bootstrap().withAgent(AgentOptions.builder()
                .relay(URI.create("http://localhost:" + TunnelProbe.tunnelPort(relay))).allowPlaintextForTests(true)
                .backend("nb").token(() -> "t0ken").connections(carriers)
                .target(ReverseProxyMode.parse("http://127.0.0.1:" + other.getAddress().getPort())).build()).start();
        try {
            TestSupport.eventually("the tunnels", () -> TunnelProbe.agents(relay, "nb") == carriers);
            List<ClientConnection> tunnels = List.copyOf(((TunnelAgent) ((DefaultHttpProxyServer) agent).tunnel).tunnels);
            // (As a write that waits for the relay does.)
            tunnels.forEach(t -> t.http2.writeLock.lock());
            Map<ClientConnection, Thread> telling = new HashMap<>();
            try {
                for (ClientConnection t : tunnels) {
                    telling.put(t, Thread.ofVirtual().uncaughtExceptionHandler((thread, e) -> FAILED.add(e))
                            .start(() -> t.limitTunnelStreams(0)));
                }
                TestSupport.eventually("each waits to write",
                        () -> tunnels.stream().allMatch(t -> t.http2.writeLock.hasQueuedThread(telling.get(t))));
                answered(proxy, other);
            } finally {
                tunnels.forEach(t -> t.http2.writeLock.unlock());
            }
            for (Thread t : telling.values()) {
                if (!t.join(Duration.ofSeconds(30))) throw new AssertionError("still waits to write");
            }
            answered(proxy, other);
            for (ClientConnection t : tunnels) {
                if (t.http2.streamLimit() != 0) throw new AssertionError("no new limit");
            }
        } finally {
            agent.abort();
            relay.abort();
        }
    }

    private interface Task {
        void run() throws Exception;
    }

    private interface Handler {
        void handle(Socket socket) throws Exception;
    }

    private static void platform(Task task) {
        Thread.ofPlatform().daemon().start(() -> {
            try {
                task.run();
            } catch (Exception e) {
                FAILED.add(e);
            }
        });
    }

    private static void serve(ServerSocket listener, Handler handler) {
        platform(() -> {
            while (true) {
                Socket socket = listener.accept();
                ACCEPTED.add(socket);
                platform(() -> handler.handle(socket));
            }
        });
    }

    /** TLS with the proxy, through a CONNECT to {@code server}. */
    private static SSLSocket connect(HttpProxyServer proxy, ServerSocket server) throws Exception {
        Socket socket = new Socket(InetAddress.getLoopbackAddress(), proxy.getListenAddress().getPort());
        String target = "localhost:" + server.getLocalPort();
        socket.getOutputStream().write(("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        StringBuilder head = new StringBuilder();
        InputStream in = socket.getInputStream();
        while (head.indexOf("\r\n\r\n") < 0) {
            int b = in.read();
            if (b < 0) throw new IOException("closed after: " + head);
            head.append((char) b);
        }
        SSLSocket tls = (SSLSocket) PROXY_CA.clientContext().getSocketFactory()
                .createSocket(socket, "localhost", server.getLocalPort(), true);
        tls.startHandshake();
        return tls;
    }

    /** Another client's request, to another server. */
    private static void get(HttpProxyServer proxy, HttpServer origin) throws IOException {
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), proxy.getListenAddress().getPort())) {
            socket.setSoTimeout(10_000);
            String host = "127.0.0.1:" + origin.getAddress().getPort();
            socket.getOutputStream().write(("GET http://" + host + "/ HTTP/1.1\r\nHost: " + host
                    + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            String answer = new String(socket.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);
            if (!answer.startsWith("HTTP/1.1 200") || !answer.endsWith("ok")) throw new AssertionError(answer);
        }
    }
}
