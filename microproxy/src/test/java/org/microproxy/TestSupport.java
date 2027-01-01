package org.microproxy;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.function.Supplier;
import javax.net.ssl.SSLContext;

/** Origin servers, clients and helpers shared by the tests. */
public final class TestSupport {

    public static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    private TestSupport() {}

    /**
     * The threads for the exchanges of a JDK {@link HttpServer}: a platform thread each, which ends with its
     * exchange, so there is nothing to shut down. They must not be virtual. That server reads a request's body,
     * and TLS, under a monitor, and until JDK 24 a virtual thread that blocks under one keeps its carrier. As many
     * exchanges waiting for their client as there are processors would then stop every virtual thread in the JVM,
     * those of the proxy that is to send the rest included.
     */
    public static Executor exchangeThreads() {
        return Executors.newThreadPerTaskExecutor(Thread.ofPlatform().daemon().name("origin-exchange-", 0).factory());
    }

    /**
     * {@link CompletableFuture#supplyAsync(Supplier)} with a virtual thread for {@code task} alone. Without an executor the
     * tasks share the common pool, which has one thread on a machine with two processors (JDK 25; before, each had a thread of
     * its own there). A request that waits for what the next one does then never sees that one start.
     */
    public static <T> CompletableFuture<T> supplyAsync(Supplier<T> task) {
        return CompletableFuture.supplyAsync(task, Thread::startVirtualThread);
    }

    /** {@link CompletableFuture#runAsync(Runnable)}, as {@link #supplyAsync}. */
    public static CompletableFuture<Void> runAsync(Runnable task) {
        return CompletableFuture.runAsync(task, Thread::startVirtualThread);
    }

    /** Starts an HTTP origin on an ephemeral loopback port. */
    public static HttpServer origin(HttpHandler handler) {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(LOOPBACK, 0), 0);
            server.createContext("/", handler);
            server.setExecutor(exchangeThreads());
            server.start();
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A TCP server and a UDP endpoint on one port number, as an origin serving HTTPS and HTTP/3 together is. */
    public record SamePort<U>(HttpsServer tcp, U udp) {
    }

    /** Binds a UDP endpoint on {@code port}. */
    @FunctionalInterface
    public interface UdpBinder<U> {
        U bind(int port) throws Exception;
    }

    /**
     * Starts {@code tcp} on an ephemeral port and binds {@code udp} on the same number. The OS hands out the TCP port
     * without looking at UDP, so that UDP port may already be in use: on a {@link BindException} the TCP server is
     * stopped and both start again on a fresh port.
     */
    public static <U> SamePort<U> onSamePort(Supplier<HttpsServer> tcp, UdpBinder<U> udp) throws Exception {
        BindException last = null;
        for (int attempt = 0; attempt < 20; attempt++) {
            HttpsServer server = tcp.get();
            try {
                return new SamePort<>(server, udp.bind(server.getAddress().getPort()));
            } catch (BindException e) {
                server.stop(0);
                last = e;
            }
        }
        throw last;
    }

    /** Starts an HTTPS origin presenting the certificate in {@code context}, on an ephemeral loopback port. */
    public static HttpsServer httpsOrigin(SSLContext context, HttpHandler handler) {
        try {
            HttpsServer server = HttpsServer.create(new InetSocketAddress(LOOPBACK, 0), 0);
            server.setHttpsConfigurator(new HttpsConfigurator(context));
            server.createContext("/", handler);
            server.setExecutor(exchangeThreads());
            server.start();
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * A handler that answers with the request's method, URI, headers (lower-cased names) and body,
     * one item per line: {@code method: GET}, {@code uri: /x}, {@code h:via: 1.1 alias}, then a blank
     * line and the body.
     */
    public static HttpHandler echo() {
        return exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            StringBuilder sb = new StringBuilder();
            sb.append("method: ").append(exchange.getRequestMethod()).append('\n');
            sb.append("uri: ").append(exchange.getRequestURI()).append('\n');
            Map<String, List<String>> sorted = new TreeMap<>();
            exchange.getRequestHeaders().forEach((k, v) -> sorted.put(k.toLowerCase(), v));
            sorted.forEach((k, v) -> v.forEach(value -> sb.append("h:").append(k).append(": ").append(value).append('\n')));
            sb.append('\n').append(new String(body, StandardCharsets.UTF_8));
            byte[] out = sb.toString().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        };
    }

    /** A handler that answers with a fixed status and body. */
    public static HttpHandler fixed(int status, String body) {
        return exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] out = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, out.length == 0 ? -1 : out.length);
            if (out.length > 0) exchange.getResponseBody().write(out);
            exchange.close();
        };
    }

    public static String url(HttpServer server, String path) {
        String scheme = server instanceof HttpsServer ? "https" : "http";
        return scheme + "://127.0.0.1:" + server.getAddress().getPort() + path;
    }

    public static String localhostUrl(HttpServer server, String path) {
        String scheme = server instanceof HttpsServer ? "https" : "http";
        return scheme + "://localhost:" + server.getAddress().getPort() + path;
    }

    public static HttpClient client(HttpProxyServer proxy) {
        return client(proxy, null);
    }

    public static HttpClient client(HttpProxyServer proxy, SSLContext sslContext) {
        HttpClient.Builder b = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(10))
                .proxy(ProxySelector.of(proxy.getListenAddress()));
        if (sslContext != null) b.sslContext(sslContext);
        return b.build();
    }

    public static HttpResponse<String> get(HttpClient client, String url) {
        return send(client, HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(20)).build());
    }

    public static HttpResponse<String> send(HttpClient client, HttpRequest request) {
        try {
            return client.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /** Lines of an {@link #echo()} response that start with {@code h:name:}. */
    public static List<String> echoedHeader(String echoBody, String name) {
        String prefix = "h:" + name.toLowerCase() + ": ";
        return echoBody.lines().takeWhile(l -> !l.isEmpty())
                .filter(l -> l.startsWith(prefix)).map(l -> l.substring(prefix.length())).toList();
    }

    public static String echoedBody(String echoBody) {
        int i = echoBody.indexOf("\n\n");
        return i < 0 ? "" : echoBody.substring(i + 2);
    }

    public static String echoedUri(String echoBody) {
        return echoBody.lines().filter(l -> l.startsWith("uri: ")).findFirst().orElseThrow().substring(5);
    }

    /** Copies {@code headers} for assertions. */
    public static Map<String, List<String>> copy(Headers headers) {
        return new TreeMap<>(headers);
    }

    /** Sends raw bytes to {@code address} and returns everything read until the peer closes. */
    public static String rawExchange(InetSocketAddress address, String request) throws IOException {
        try (Socket s = new Socket(address.getAddress(), address.getPort())) {
            s.setSoTimeout(20_000);
            s.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            return new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
        }
    }

    /**
     * Waits for {@code latch}. If it is not there in time the test fails, on whatever thread this is and whoever catches what
     * this throws: a test that goes on then tests something else than it says.
     */
    public static void await(java.util.concurrent.CountDownLatch latch, long time, java.util.concurrent.TimeUnit unit)
            throws InterruptedException {
        if (latch.await(time, unit)) return;
        AssertionError e = new org.opentest4j.AssertionFailedError("not there after " + time + " "
                + unit.name().toLowerCase(java.util.Locale.ROOT));
        UnseenAssertions.helperFailed("a wait", e);
        throw e;
    }

    /** Reads from {@code in} until {@code marker} has been seen (inclusive). */
    public static String readUntil(InputStream in, String marker) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        while (true) {
            int b = in.read();
            if (b < 0) break;
            buf.write(b);
            if (buf.toString(StandardCharsets.ISO_8859_1).endsWith(marker)) break;
        }
        return buf.toString(StandardCharsets.ISO_8859_1);
    }

    /**
     * Reads the next request of a connection with its body, however that is framed: the head, or what there was of
     * it when the connection ended. For a server that goes on to the next request, or records them: a request without a
     * body that came over HTTP/3 goes on as a chunked one if its stream's end came later than its head by more than the
     * proxy waits for it, and its last chunk is no request.
     */
    static String readRequest(InputStream in) throws IOException {
        String head = readUntil(in, "\r\n\r\n");
        if (head.endsWith("\r\n\r\n")) readBody(in, head);
        return head;
    }

    /** Reads the body of the request with this {@code head}, or what there is of it when the connection ends. */
    static byte[] readBody(InputStream in, String head) throws IOException {
        int length = 0;
        boolean chunked = false;
        for (String line : head.split("\r\n")) {
            if (line.regionMatches(true, 0, "Content-Length:", 0, 15)) length = Integer.parseInt(line.substring(15).strip());
            if (line.regionMatches(true, 0, "Transfer-Encoding:", 0, 18)) chunked = line.substring(18).strip().equalsIgnoreCase("chunked");
        }
        if (!chunked) return in.readNBytes(length);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        while (true) {
            String size = readUntil(in, "\r\n");
            if (!size.endsWith("\r\n")) return body.toByteArray();
            int n = Integer.parseInt(size.strip().split(";")[0].strip(), 16);
            if (n == 0) break;
            body.write(in.readNBytes(n));
            in.readNBytes(2);
        }
        // (Its trailers, up to an empty line.)
        for (String line = "-"; !line.equals("\r\n") && !line.isEmpty(); ) line = readUntil(in, "\r\n");
        return body.toByteArray();
    }

    /** A single-connection raw origin: runs {@code handler} for each accepted socket. */
    public static RawServer rawServer(RawHandler handler) {
        return new RawServer(handler);
    }

    @FunctionalInterface
    public interface RawHandler {
        void handle(Socket socket) throws Exception;
    }

    /** A tiny socket server for wire-level origin behaviour. */
    public static final class RawServer implements AutoCloseable {
        private final ServerSocket serverSocket;
        private final Thread acceptor;
        private volatile boolean closed;
        private volatile boolean mayFail;

        RawServer(RawHandler handler) {
            try {
                serverSocket = new ServerSocket(0, 1024, LOOPBACK);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            // (No virtual thread: when one waits in accept, the JDK may leave the closed port open for good.)
            acceptor = Thread.ofPlatform().daemon().name("raw-server").start(() -> {
                while (!serverSocket.isClosed()) {
                    try {
                        Socket s = serverSocket.accept();
                        Thread.ofVirtual().start(() -> {
                            try (s) {
                                try {
                                    handler.handle(s);
                                } catch (Exception e) {
                                    if (!closed && !mayFail && !peersDoing(s, e)) UnseenAssertions.helperFailed("raw server", e);
                                }
                            } catch (IOException e) {
                                // it did not close cleanly
                            }
                        });
                    } catch (IOException e) {
                        return;
                    }
                }
            });
        }

        /** Has this server's handler fail as it may: a test says so whose handler does, for what the test is about. */
        public RawServer mayFail() {
            mayFail = true;
            return this;
        }

        public int port() {
            return serverSocket.getLocalPort();
        }

        public InetSocketAddress address() {
            return new InetSocketAddress(LOOPBACK, port());
        }

        /**
         * Closes the server. Connections are refused once this returns: the JDK leaves the port open
         * until the thread in {@code accept} has woken up, and lets connections in for that long.
         */
        @Override
        public void close() throws IOException {
            closed = true;
            serverSocket.close();
            try {
                if (!acceptor.join(java.time.Duration.ofSeconds(20))) throw new IOException("the server still accepts");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * Whether {@code e}, thrown by a test server's handler, is only what comes of a connection that is over: reading or
     * writing {@code s} failed (nothing else: no timeout, and none of the handler's own exceptions), and the peer's end of it
     * is there to be read, or the test closed it.
     */
    static boolean peersDoing(Socket s, Throwable e) {
        if (e instanceof UncheckedIOException unchecked) e = unchecked.getCause();
        if (!(e instanceof IOException) || e instanceof java.net.SocketTimeoutException) return false;
        if (s.isClosed()) return true;
        try {
            // (What it sent before its end comes first.)
            s.setSoTimeout(1000);
            byte[] rest = new byte[8192];
            long until = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (System.nanoTime() - until < 0) {
                if (s.getInputStream().read(rest) < 0) return true;
            }
            return false;
        } catch (java.net.SocketTimeoutException open) {
            return false;
        } catch (IOException reset) {
            return true;
        }
    }

    /**
     * Reserves a loopback port nothing listens on, so that connecting to it is refused at once: at 127.0.0.1,
     * and at the other addresses that {@code localhost} or a test's name may have, {@code ::1} among them.
     *
     * <p>Where the system refuses connections to a socket that is bound but not listening (Linux
     * answers the SYN with a reset), the returned socket is exactly that: it holds the port, so
     * no server (such as a proxy started on port 0 afterwards) can take it until it is closed.
     * Other systems (macOS among them) leave such a SYN unanswered, so a connection would hang
     * until its timeout instead of being refused; there the port is one a closed server socket
     * left free, which the system refuses at once but could, in principle, hand out again. Which
     * of the two applies is probed once per JVM. Either way, use the socket's {@code
     * getLocalPort()} or {@code getLocalSocketAddress()} and close it when done.
     */
    public static Socket refusingPort() {
        try {
            return onFreePorts(() -> {
                List<AutoCloseable> held = new java.util.ArrayList<>();
                try {
                    int port;
                    if (BOUND_SOCKETS_REFUSE.get()) {
                        Socket bound = boundUnlistened();
                        held.add(bound);
                        port = bound.getLocalPort();
                    } else {
                        port = freeLoopbackPort();
                    }
                    for (InetAddress other : OTHER_LOOPBACKS.get()) hold(other, port, held);
                    return new RefusingPort(port, held);
                } catch (Exception e) {
                    for (AutoCloseable c : held) c.close();
                    throw e;
                }
            });
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("no port refuses connections at every loopback address", e);
        }
    }

    /** What {@code localhost} may be besides 127.0.0.1. */
    private static final java.util.function.Supplier<java.util.Set<InetAddress>> OTHER_LOOPBACKS = memoize(() -> {
        try {
            java.util.Set<InetAddress> all = new java.util.LinkedHashSet<>(List.of(InetAddress.getAllByName("localhost")));
            all.add(InetAddress.getByName("::1"));
            all.remove(LOOPBACK);
            return all;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    });

    /**
     * Whether this system refuses a connection to a bound, non-listening socket at once. {@code
     * -Dmicroproxy.test.freePorts=true} forces the free-port way, to test it on systems that do.
     */
    private static final java.util.function.Supplier<Boolean> BOUND_SOCKETS_REFUSE = memoize(() -> {
        if (Boolean.getBoolean("microproxy.test.freePorts")) return false;
        try (Socket bound = boundUnlistened()) {
            return refusesAtOnce(bound.getLocalPort());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    });

    /** Starts what a test needs, as often as it is run. */
    @FunctionalInterface
    public interface Starter<T> {
        T start() throws Exception;
    }

    /**
     * What {@code start} gives, for a test that needs the port it was given at one address at another one too. A port
     * that is free at one address is not free at another: any process may have it there, and a proxy that the test
     * starts later may get it. So {@code start} takes it there as well, with {@link #reserve}, {@link #hold} or a
     * server of its own. If somebody has it, that fails with a {@link BindException}, and {@code start} is run
     * again, which gives it other ports. What it started is to be closed after the test, each time.
     *
     * <p>{@link #refusingPort} and {@link #atLocalAddress} do so themselves.
     */
    public static <T> T onFreePorts(Starter<T> start) throws Exception {
        for (int tries = 0; ; tries++) {
            try {
                return start.start();
            } catch (IOException | UncheckedIOException e) {
                if (!isPortTaken(e) || tries == 50) throw e;
            }
        }
    }

    /**
     * Keeps {@code port} of {@code address} from everybody until {@code closing} is closed. Connections there are
     * refused or, on some systems, hang ({@link #refusingPort}): for a test that connects elsewhere, or tries
     * another address beside this one. Nothing is done for an address this host does not have: nobody listens there.
     *
     * @throws BindException if somebody has the port there ({@link #onFreePorts})
     */
    public static void reserve(InetAddress address, int port, java.util.Collection<AutoCloseable> closing) throws IOException {
        if (isLocal(address)) closing.add(bound(address, port));
    }

    /** As {@link #reserve}, of a UDP port: what is sent there is not answered. */
    public static void reserveUdp(InetAddress address, int port, java.util.Collection<AutoCloseable> closing) throws IOException {
        if (isLocal(address)) closing.add(new java.net.DatagramSocket(port, address));
    }

    /**
     * As {@link #reserve}, for a test that needs connections there refused at once. Where the system does not do so
     * for a port that is held (macOS), it is only seen to be free now, and another process, or a proxy started
     * later, may still be given it: use {@link #reserve} wherever that will do.
     */
    public static void hold(InetAddress address, int port, java.util.Collection<AutoCloseable> closing) throws IOException {
        if (BOUND_SOCKETS_REFUSE.get()) reserve(address, port, closing);
        else if (isLocal(address)) bound(address, port).close();
    }

    private static Socket bound(InetAddress address, int port) throws IOException {
        Socket s = new Socket();
        try {
            s.bind(new InetSocketAddress(address, port));
            return s;
        } catch (IOException e) {
            s.close();
            throw e;
        }
    }

    /** Whether this host has {@code address}. */
    static boolean isLocal(InetAddress address) {
        try (ServerSocket any = new ServerSocket(0, 1, address)) {
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /** Starts a server at an address. */
    @FunctionalInterface
    public interface AddressBinder<T> {
        T bind(InetSocketAddress address) throws IOException;
    }

    /**
     * Starts a server at {@code address}, a local one other than 127.0.0.1, on a port that no proxy
     * started later gets at 127.0.0.1, for TCP or UDP. A proxy connects to its own port at no address
     * of this host, and the system may well give a socket at 127.0.0.1 the number of one at another
     * address: such a proxy would refuse this server.
     *
     * @param closing given what holds the port at 127.0.0.1, to close it when done
     * @throws BindException if this host does not have the address, and for no other reason: a test may
     *         be skipped for it
     */
    public static <T> T atLocalAddress(InetAddress address, java.util.function.Consumer<? super AutoCloseable> closing,
            AddressBinder<T> server) throws IOException {
        try (ServerSocket any = new ServerSocket(0, 1, address)) {
            // The host has it.
        } catch (IOException e) {
            BindException absent = new BindException("no local address " + address.getHostAddress());
            absent.initCause(e);
            throw absent;
        }
        Exception last = null;
        for (int attempt = 0; attempt < 20; attempt++) {
            Socket held = boundUnlistened();
            java.net.DatagramSocket heldUdp = null;
            boolean handedOver = false;
            try {
                java.net.DatagramSocket udp = heldUdp = new java.net.DatagramSocket(held.getLocalPort(), LOOPBACK);
                T started = server.bind(new InetSocketAddress(address, held.getLocalPort()));
                closing.accept((AutoCloseable) () -> {
                    try (held; udp) {
                        // Closes both.
                    }
                });
                handedOver = true;
                return started;
            } catch (IOException | UncheckedIOException e) {
                if (!isPortTaken(e)) throw e;
                last = e;
            } finally {
                if (!handedOver) {
                    held.close();
                    if (heldUdp != null) heldUdp.close();
                }
            }
        }
        throw new IllegalStateException("no port free at both " + address.getHostAddress() + " and 127.0.0.1", last);
    }

    /** (A proxy's {@code start} wraps the exception.) */
    private static boolean isPortTaken(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof BindException) return true;
        }
        return false;
    }

    private static Socket boundUnlistened() {
        Socket s = new Socket();
        try {
            s.bind(new InetSocketAddress(LOOPBACK, 0));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return s;
    }

    private static int freeLoopbackPort() {
        try (ServerSocket server = new ServerSocket(0, 1, LOOPBACK)) {
            return server.getLocalPort();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Whether connecting to {@code port} fails within a second (refused), rather than hanging. */
    private static boolean refusesAtOnce(int port) {
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress(LOOPBACK, port), 1_000);
            return false; // something answered: not a refusing port
        } catch (java.net.SocketTimeoutException e) {
            return false;
        } catch (IOException e) {
            return true;
        }
    }

    private static <T> java.util.function.Supplier<T> memoize(java.util.function.Supplier<T> s) {
        return new java.util.function.Supplier<>() {
            private volatile T value;

            @Override
            public T get() {
                T v = value;
                if (v == null) {
                    v = s.get();
                    value = v;
                }
                return v;
            }
        };
    }

    /**
     * A loopback port that refuses connections, as the socket that is bound to it: closing it closes what holds the
     * port. Nothing does where bound, non-listening sockets do not refuse connections.
     */
    private static final class RefusingPort extends Socket {
        private final int port;
        private final List<AutoCloseable> held;

        RefusingPort(int port, List<AutoCloseable> held) {
            this.port = port;
            this.held = held;
        }

        @Override
        public boolean isBound() {
            return !held.isEmpty();
        }

        @Override
        public int getLocalPort() {
            return port;
        }

        @Override
        public java.net.SocketAddress getLocalSocketAddress() {
            return new InetSocketAddress(LOOPBACK, port);
        }

        @Override
        public InetAddress getLocalAddress() {
            return LOOPBACK;
        }

        @Override
        public void close() throws IOException {
            super.close();
            for (AutoCloseable c : held) ((Socket) c).close();
        }
    }

    /**
     * Waits until {@code condition} holds, checking every 10 ms for up to 10 seconds; fails with
     * {@code what} otherwise. For state the proxy updates on its own threads.
     */
    /**
     * A listener at {@code address}, whose port nobody gets at 127.0.0.1 either, until {@code closing} is closed: a proxy there would
     * take the listener for itself, as the same port at another loopback address may be its own.
     */
    static java.net.ServerSocket listener(String address, java.util.Collection<AutoCloseable> closing) throws IOException {
        InetAddress at = InetAddress.getByName(address);
        if (at.equals(LOOPBACK)) {
            ServerSocket listener = new ServerSocket(0, 50, at);
            closing.add(listener);
            return listener;
        }
        return atLocalAddress(at, closing::add, free -> {
            ServerSocket listener = new ServerSocket(free.getPort(), 50, free.getAddress());
            closing.add(listener);
            return listener;
        });
    }

    /**
     * A port at 127.0.0.1 that nobody gets, such as a proxy started later, until {@code closing} is closed or {@link
     * #refuse} lets go of it: for a test that needs connections to it refused only once its proxy has started.
     */
    static Socket reservedPort(java.util.Collection<AutoCloseable> closing) throws IOException {
        Socket reserved = boundUnlistened();
        closing.add(reserved);
        return reserved;
    }

    /**
     * Has connections to {@code reserved} refused at once from now on. Where the system does not do so for a port that
     * is held ({@link #refusingPort}), it is let go.
     */
    static void refuse(Socket reserved) throws IOException {
        if (!BOUND_SOCKETS_REFUSE.get()) reserved.close();
    }

    public static void eventually(String what, java.util.function.BooleanSupplier condition) {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() - deadline > 0) throw new AssertionError("timed out waiting for " + what);
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted waiting for " + what);
            }
        }
    }

    public static void write(OutputStream out, String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }
}
