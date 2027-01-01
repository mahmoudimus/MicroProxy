package org.microproxy.impl;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.System.Logger.Level;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import org.microproxy.InvertingProxyOptions;
import org.microproxy.TunnelHello;
import org.microproxy.TunnelPrincipal;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.DefaultHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.HttpVersion;
import org.microproxy.impl.InvertingProxyExchanges.Exchange;

/**
 * The port where agents of google/inverting-proxy take a relay's requests ({@link
 * InvertingProxyOptions}). Its three calls, under the options' path:
 *
 * <ul>
 *   <li>{@code GET agent/pending}: the IDs of the requests that wait, as a JSON array, once there
 *       are any or the poll's time is up;
 *   <li>{@code GET agent/request}: one of them, serialized as HTTP/1.1, to the first agent of the
 *       backend that asks;
 *   <li>{@code POST agent/response}: that agent's answer, serialized the same way.
 * </ul>
 *
 * <p>The relay's authenticator is asked on every call, before a byte of its body is read and before
 * an ID is looked up. Failures count per address with those of the tunnels' upgrades. Neither the
 * proxy's filters nor its trackers see the calls.
 *
 * <p>A relay's {@link TunnelListener} has one, and starts and stops it.
 */
final class InvertingProxyListener {

    private static final System.Logger LOG = System.getLogger(InvertingProxyListener.class.getName());

    static final String BACKEND = "X-Inverting-Proxy-Backend-ID";
    static final String REQUEST = "X-Inverting-Proxy-Request-ID";
    static final String USER = "X-Inverting-Proxy-User-ID";
    static final String START_TIME = "X-Inverting-Proxy-Request-Start-Time";

    /** The most bytes an agent may send after its answer's end before its call is ended. */
    static final int MAX_DROPPED = 64 * 1024;

    private static final AtomicInteger IDS = new AtomicInteger();

    /** The TLS handshake of the tunnels' port, which this one shares. */
    interface Handshake {
        /** {@return {@code plain}, or TLS over it} */
        Socket open(Socket plain, String logPrefix) throws IOException;
    }

    private final DefaultHttpProxyServer server;
    private final InvertingProxyOptions options;
    private final org.microproxy.RelayOptions relay;
    private final TunnelListener.Attempts attempts;
    private final Handshake handshake;
    private final InvertingProxyExchanges exchanges;
    private final Set<Connection> connections = ConcurrentHashMap.newKeySet();
    private volatile ServerSocket serverSocket;
    private volatile InetSocketAddress address;
    private volatile boolean accepting;
    private final AcceptLoop<Socket> accepts;

    /** How long {@link #close} waits for the calls whose answers have ended, at most; for tests to change. */
    volatile long closeMillis = 500;
    /** Test hooks: run as a connection is past its handshake, and once {@link #close} has closed those past theirs. */
    volatile Runnable handshaken = () -> { };
    volatile Runnable closedAll = () -> { };
    /** {@link #close} waits for them now (for tests). */
    volatile boolean closing;

    InvertingProxyListener(DefaultHttpProxyServer server, org.microproxy.RelayOptions relay,
            TunnelListener.Attempts attempts, Handshake handshake) {
        this.server = server;
        this.accepts = new AcceptLoop<>(server.name + " inverting-proxy port", () -> accepting,
                server::acceptFailed);
        this.relay = relay;
        this.options = relay.invertingProxy();
        this.attempts = attempts;
        this.handshake = handshake;
        this.exchanges = new InvertingProxyExchanges(options.backends(),
                new InvertingProxyExchanges.Limits(options.maxWaitingRequests(), options.maxPolls(), options.maxPollsPerAgent(),
                        InvertingProxyExchanges.Limits.RELIST_NANOS, InvertingProxyExchanges.Limits.ABSENT_NANOS),
                System::nanoTime);
        exchanges.count(server.stats.registry);
    }

    InvertingProxyExchanges exchanges() {
        return exchanges;
    }

    /** {@return the port's address, once started; null before} */
    InetSocketAddress address() {
        return address;
    }

    /** Whether every connection has gone past its handshake, or ended (for tests). */
    boolean noneHandshaking() {
        return connections.stream().allMatch(c -> c.client != null);
    }

    boolean accepting() {
        return accepting;
    }

    /** {@return the thread that accepts (for tests); null before it does} */
    Thread acceptThread() {
        return accepts.thread();
    }

    /** Whether the port accepts, and its last accept worked. */
    boolean portAccepts() {
        return accepting && !accepts.failing();
    }

    void start() {
        InetSocketAddress listener = server.getListenAddress();
        InetAddress host = listener != null ? listener.getAddress() : null;
        ServerSocket socket = null;
        try {
            socket = server.newServerSocket("inverting-proxy");
            socket.setReuseAddress(true);
            server.socketBuffers.listener(socket);
            socket.bind(new InetSocketAddress(host, options.port()), 1024);
        } catch (IOException e) {
            Tls.closeQuietly(socket);
            throw new UncheckedIOException("unable to bind the relay's inverting-proxy port " + options.port(), e);
        }
        serverSocket = socket;
        address = new InetSocketAddress(socket.getInetAddress(), socket.getLocalPort());
        accepting = true;
        ServerSocket accepted = socket;
        // (No virtual one: its interrupt would close the port, and closing the port could leave it open. See AcceptLoop.)
        Thread.ofPlatform().daemon().name(server.name + "-inverting-proxy-acceptor").start(() -> acceptLoop(accepted));
        LOG.log(Level.INFO, "{0} accepting inverting-proxy agents on {1}{2}", server.name, address, options.path());
    }

    /**
     * Closes the port and every connection. A relay that stops comes here only once its users'
     * requests are done, or its drain time is up: until then it takes its agents' calls as ever, on
     * new connections too, since an agent may need one for each. An answer whose user has all of it
     * still gets its {@code 200}, if its call ends within {@link #closeMillis}; one that is not
     * whole fails.
     */
    void close() {
        accepting = false;
        if (serverSocket != null) Tls.closeQuietly(serverSocket);
        accepts.awaitEnd();
        exchanges.close();
        awaitAnswers();
        ClientConnection.closeAll(connections.stream().map(c -> c.client).filter(c -> c != null).toList());
        if (Tls.TEST_HOOKS) closedAll.run();
        // (Those not past their TLS handshake have no client yet.)
        connections.forEach(c -> {
            if (c.client == null) Tls.cut(c.plain);
        });
    }

    private final ReentrantLock answersLock = new ReentrantLock();
    private final Condition answersDone = answersLock.newCondition();
    /** The answers being read, or answered themselves; guarded by answersLock. */
    private int answers;

    private void answers(int more) {
        answersLock.lock();
        try {
            answers += more;
            if (answers == 0) answersDone.signalAll();
        } finally {
            answersLock.unlock();
        }
    }

    /**
     * Waits for the answers in progress: their users have all of them, or never will, but an agent
     * whose call is cut takes its answer for lost.
     */
    private void awaitAnswers() {
        boolean interrupted = false;
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(closeMillis);
        answersLock.lock();
        try {
            closing = true;
            while (answers > 0) {
                long left = end - System.nanoTime();
                if (left <= 0) return;
                try {
                    answersDone.awaitNanos(left);
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
        } finally {
            closing = false;
            answersLock.unlock();
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private void acceptLoop(ServerSocket socket) {
        AcceptLoop.run(accepts, socket, this::accepted);
    }

    private void accepted(Socket s) {
        if (!server.admitAgent(s)) return;
        InetSocketAddress remote = s.getRemoteSocketAddress() instanceof InetSocketAddress a ? a : null;
        TunnelListener.Attempts.Attempt attempt = attempts.admit(remote);
        if (attempt == null) {
            Tls.closeQuietly(s);
            return;
        }
        try {
            Connection c = new Connection(s, remote, attempt);
            Thread.ofVirtual().name(server.name + "-inverting-proxy-" + IDS.incrementAndGet()).start(c::serve);
        } catch (RuntimeException | Error e) {
            attempt.done();
            throw e;
        }
    }

    /**
     * An agent's connection. Until a call on it is authenticated it is an attempt in progress of its
     * address, and must have such a call within the request head timeout. After as many refused calls
     * as an address may have failed attempts it closes.
     */
    final class Connection {
        private final Socket plain;
        private final InetSocketAddress remote;
        private final TunnelListener.Attempts.Attempt attempt;
        private final AtomicInteger refusals = new AtomicInteger();
        private volatile ClientConnection client;
        private volatile SSLSession session;
        /** Held while the authenticator is asked before the first call it accepts. */
        private final ReentrantLock first = new ReentrantLock();
        private volatile boolean authenticated;
        private volatile ScheduledFuture<?> deadline;

        private Connection(Socket plain, InetSocketAddress remote, TunnelListener.Attempts.Attempt attempt) {
            this.plain = plain;
            this.remote = remote;
            this.attempt = attempt;
        }

        private void serve() {
            connections.add(this);
            try {
                if (!accepting) return;
                long head = server.policy(1).requestHeadTimeout().toMillis();
                if (head > 0) deadline = Http2Endpoint.TIMERS.schedule(this::late, head, TimeUnit.MILLISECONDS);
                server.socketBuffers.client(plain);
                plain.setTcpNoDelay(true);
                Socket socket;
                try {
                    socket = handshake.open(plain, "[inverting-proxy " + remote + "] ");
                } catch (IOException e) {
                    if (accepting) attempt.failed();
                    throw e;
                }
                if (socket instanceof SSLSocket tls) session = tls.getSession();
                ClientConnection c = new ClientConnection(server, socket);
                if (Tls.TEST_HOOKS) handshaken.run();
                client = c;
                if (!accepting) { // (close() may have looked before this was a client's)
                    c.close();
                    return;
                }
                c.serveInvertingProxy(this, socket, remote);
            } catch (IOException e) {
                LOG.log(Level.DEBUG, "[inverting-proxy " + remote + "] connection failed: " + e);
            } finally {
                connections.remove(this);
                if (deadline != null) deadline.cancel(false);
                attempt.done();
                Tls.closeQuietly(plain);
            }
        }

        /** The time for a first authenticated call is up. */
        private void late() {
            if (authenticated) return;
            Tls.cut(plain);
        }

        /** Whether no more calls are taken: as many were refused as may be. */
        boolean refusedTooOften() {
            return refusals.get() >= relay.maxUpgradeAttemptsPerAddress();
        }

        /**
         * Serves one call.
         *
         * @return whether the connection may carry another
         */
        boolean serve(ClientChannel channel, HttpRequest request) throws IOException {
            MessageBody body;
            try {
                body = channel.requestBody(request);
            } catch (HttpParseException e) {
                channel.reject(e.status());
                return false;
            }
            Call call = new Call(this, channel, request, body);
            String name = name(request.uri());
            String method = request.method().name();
            if (name == null) return call.answer(404);
            if (!method.equals(name.equals("agent/response") ? "POST" : "GET")) return call.answer(405);
            List<String> backends = request.headers().getAll(BACKEND);
            if (backends.size() != 1) return call.answer(400);
            String backend = backends.getFirst().strip();
            Asked asked = ask(backend, request.headers().getAll(HttpHeaderNames.AUTHORIZATION));
            int refusal = asked.refusal();
            if (refusal != 0) {
                LOG.log(Level.DEBUG, "[inverting-proxy {0}] {1} refused ({2})", remote, name, refusal);
                refusals.incrementAndGet();
                return call.answer(refusal) && !refusedTooOften();
            }
            String agent = asked.agentId();
            if (name.equals("agent/pending")) return call.pending(backend, agent);
            List<String> ids = request.headers().getAll(REQUEST);
            if (ids.size() != 1) return call.answer(400);
            return name.equals("agent/request") ? call.request(backend, agent, ids.getFirst().strip())
                    : call.response(backend, agent, ids.getFirst().strip());
        }

        /** The authenticator's word on a call: its agent, or a status that refuses it. */
        private record Asked(int refusal, String agentId) {}

        /**
         * Asks for a call. Before the connection's first that is accepted, each takes one of its
         * address's attempts for as long as the authenticator takes, one at a time; after, it counts
         * only if it is refused, so that an agent may have any number of calls in progress.
         */
        private Asked ask(String backend, List<String> authorization) {
            if (authenticated) return asked(backend, authorization);
            first.lock();
            try {
                if (authenticated) return asked(backend, authorization);
                if (!attempt.charge()) return new Asked(429, null);
                Asked asked = answer(backend, authorization);
                if (asked.refusal == 0) {
                    attempt.refund();
                    authenticated = true;
                    attempt.done();
                    PlaceSocket.agent(plain);
                }
                return asked;
            } finally {
                first.unlock();
            }
        }

        private Asked asked(String backend, List<String> authorization) {
            Asked asked = answer(backend, authorization);
            if (asked.refusal != 0) attempts.failed(remote);
            return asked;
        }

        private Asked answer(String backend, List<String> authorization) {
            TunnelPrincipal principal = authenticate(backend, authorization);
            if (principal == null) return new Asked(401, null);
            return principal.backend().equals(backend) && exchanges.serves(backend) ? new Asked(0, principal.agentId())
                    : new Asked(403, null);
        }

        private TunnelPrincipal authenticate(String backend, List<String> authorization) {
            if (authorization.size() > 1) return null;
            TunnelHello hello = new TunnelHello(backend, authorization.isEmpty() ? null : authorization.getFirst(), remote,
                    session);
            try {
                return relay.authenticator().authenticate(hello);
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "the tunnel authenticator failed for " + hello, e);
                return null;
            }
        }
    }

    /** The call that {@code uri} names, or null. */
    private String name(String uri) {
        String path = uri;
        int scheme = uri.indexOf("://");
        if (!uri.startsWith("/") && scheme > 0) {
            int slash = uri.indexOf('/', scheme + 3);
            path = slash < 0 ? "/" : uri.substring(slash);
        }
        if (!path.startsWith(options.path())) return null;
        String name = path.substring(options.path().length());
        return switch (name) {
            case "agent/pending", "agent/request", "agent/response" -> name;
            default -> null;
        };
    }

    /** One call of an agent's: its request, and the answer to it. */
    private final class Call {
        private final Connection connection;
        private final ClientChannel channel;
        private final HttpRequest request;
        private final MessageBody body;

        Call(Connection connection, ClientChannel channel, HttpRequest request, MessageBody body) {
            this.connection = connection;
            this.channel = channel;
            this.request = request;
            this.body = body;
        }

        /** Answers with {@code status} alone. */
        boolean answer(int status) throws IOException {
            return answer(status, null, new byte[0]);
        }

        private boolean answer(int status, String type, byte[] content) throws IOException {
            HttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                    HttpResponseStatus.valueOf(status), content);
            if (type != null) response.headers().set(HttpHeaderNames.CONTENT_TYPE, type);
            response.headers().set("Cache-Control", "no-store");
            if (status == 401) response.headers().set(HttpHeaderNames.WWW_AUTHENTICATE, "Bearer");
            boolean keep = keep();
            channel.setKeepAlive(response, keep);
            channel.writeComplete(response, true);
            if (!keep) channel.closeAfterResponse();
            return keep;
        }

        /** Whether the connection may carry another call: this one has been read whole. */
        private boolean keep() {
            return channel.clientKeepAlive(request) && (!body.hasBody() || body.isDone());
        }

        boolean pending(String backend, String agent) throws IOException {
            List<String> ids;
            try {
                ids = exchanges.poll(backend, agent, connection.remote, options.pollTimeout().toNanos());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
            if (ids == null) return answer(429);
            // (The port closes: the agent would poll again at once.)
            boolean last = ids.isEmpty() && exchanges.closed();
            boolean written = false;
            try {
                boolean keep = answer(200, "application/json", ids.stream().collect(Collectors.joining("\",\"",
                        ids.isEmpty() ? "[" : "[\"", ids.isEmpty() ? "]" : "\"]")).getBytes(StandardCharsets.US_ASCII));
                written = true;
                if (last) connection.client.stopAgentCalls();
                return keep && !last;
            } finally {
                if (!written) exchanges.unlisted(backend, ids);
            }
        }

        boolean request(String backend, String agent, String id) throws IOException {
            Exchange x = exchanges.fetch(backend, agent, id, connection.remote);
            if (x == null) return answer(404);
            exchanges.counters(backend).fetched().inc();
            x.onCut(true, this::cut);
            byte[] buffer = new byte[16 * 1024];
            int n;
            try {
                n = x.request.read(buffer, 0, buffer.length, 0);
            } catch (IOException e) {
                x.cutDone(true);
                x.request.close(true);
                return answer(404); // (its user has left)
            }
            boolean whole = false;
            try {
                HttpResponse head = new DefaultHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK);
                HttpHeaders fields = head.headers();
                fields.set(HttpHeaderNames.CONTENT_TYPE, "application/octet-stream");
                fields.set("Cache-Control", "no-store");
                fields.set(BACKEND, backend);
                fields.set(REQUEST, id);
                fields.set(START_TIME, DateTimeFormatter.ISO_INSTANT.format(x.started));
                if (x.user != null) fields.set(USER, x.user);
                boolean keep = !channel.adaptFraming(head, true) && keep();
                channel.setKeepAlive(head, keep);
                channel.writeHead(head, true, true);
                while (n >= 0) {
                    channel.writeData(buffer, 0, n);
                    if (x.request.available() == 0) channel.flush();
                    n = x.request.read(buffer, 0, buffer.length, 0);
                }
                // (Nobody has read an HTTP/1 agent's connection meanwhile. One that has ended it has nothing of what was
                // written after that, though its socket took it: the request is not the agent's, and no answer comes.)
                if (channel instanceof Http1ClientChannel h1) {
                    IOException left = h1.watch().leftByNow();
                    if (left != null) throw left;
                }
                x.cutDone(true);
                channel.writeEnd(new HttpHeaders());
                whole = true;
                if (!keep) channel.closeAfterResponse();
                return keep;
            } finally {
                if (!whole) {
                    // The agent has not all of the request, so it answers it never.
                    x.cutDone(true);
                    x.fetchCut();
                    channel.close();
                }
            }
        }

        boolean response(String backend, String agent, String id) throws IOException {
            answers(1);
            try {
                return takeResponse(backend, agent, id);
            } finally {
                answers(-1);
            }
        }

        private boolean takeResponse(String backend, String agent, String id) throws IOException {
            InvertingProxyExchanges.Answered answered = exchanges.answer(backend, agent, id);
            if (answered.exchange() == null) exchanges.counters(backend).refusedAnswers().inc();
            switch (answered.answer()) {
                case UNKNOWN -> {
                    return answer(404);
                }
                case RUNNING -> {
                    return answer(409);
                }
                case TAKEN -> { }
            }
            Exchange x = answered.exchange();
            x.onCut(false, this::cut);
            boolean whole = false;
            try {
                if (HttpUtil.is100ContinueExpected(request)) channel.writeContinue();
                byte[] buffer = new byte[16 * 1024];
                long dropped = 0;
                int n;
                while (dropped <= MAX_DROPPED && (n = body.read(buffer, 0, buffer.length)) >= 0) {
                    if (!x.response.write(buffer, 0, n)) dropped += n;
                }
                if (dropped > 0) {
                    LOG.log(Level.DEBUG, "[inverting-proxy {0}] dropped {1} bytes after the answer to {2}", agent, dropped, id);
                }
                whole = true;
                x.response.end();
            } finally {
                x.cutDone(false);
                if (!whole) x.response.fail(new IOException("the agent's answer was cut short"));
            }
            return answer(200);
        }

        /** Ends the call from another thread: nobody waits for it any more. Never waits for the agent. */
        private void cut() {
            if (channel instanceof Http2StreamChannel stream) stream.cutTunnel();
            else Tls.cut(connection.plain);
        }
    }
}
