package org.microproxy.impl;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import org.microproxy.CredentialBinding;
import org.microproxy.impl.ScopedState.Within;

/**
 * The proxy's one log of policy decisions: every refusal the destination policy, the {@code CONNECT}
 * policy, host consistency, loop detection, authentication and credential bindings make, and the
 * connections the policy let through, in one {@code key=value} line:
 *
 * <pre>
 * policy decision=denied kind=destination reason=loopback client=203.0.113.9:51234 user=alice host=localhost upstream=127.0.0.1:80
 * </pre>
 *
 * <p>{@code decision} is {@code denied} (INFO) or {@code allowed} (DEBUG, or INFO when a per-exchange
 * allowance is what let the connection through); {@code kind} is {@code
 * destination}, {@code host}, {@code loop}, {@code trace}, {@code auth}, {@code credential} or {@code group};
 * {@code reason} is the code the counters use ({@code destination.denied.<reason>}, {@code
 * host.mismatch.<where>}, {@code auth.failures.<reason>}); {@code client} is {@link
 * org.microproxy.FlowContext#getClientAddress()} (the address a PROXY header or a trusted hop gave,
 * else the peer), {@code direct} the TCP peer when that differs, {@code user} the credential the client
 * authenticated with, {@code host} the destination as the client named it and {@code upstream} the
 * resolved {@code address:port} when there is one. Values with spaces, quotes or {@code =} are quoted.
 *
 * <p>Denials are limited to {@link #LINES_PER_SECOND} lines a second for each kind, as the
 * destination policy's always were: the counters count all of them, and the next line of a kind says
 * how many were left out ({@code decision=suppressed}).
 *
 * <p>The request being served is known to the log through {@link #enter}, on the thread that serves
 * it, so that the code that judges an address (which does not know the client) can say whose request
 * it was, and apply the credential's binding.
 */
final class DecisionLog {

    private static final System.Logger LOG = System.getLogger(DecisionLog.class.getName());

    /** The longest a value is written: what a client chose (a user name, a method, a host) is cut here, quoted or not. */
    static final int MAX_VALUE = 200;

    /** How many denials of a kind are logged in one second; the rest are counted, and said to be suppressed. */
    static final int LINES_PER_SECOND = 10;

    /** What a decision is about. */
    enum Kind {
        /** An address or name the destination policy judged, including the {@code CONNECT} port and IP-literal rules. */
        DESTINATION,
        /** A request that named another host than its connection reaches. */
        HOST,
        /** A request that would loop through the proxy. */
        LOOP,
        /** A {@code TRACE} refused. */
        TRACE,
        /** A client that did not authenticate. */
        AUTH,
        /** A request a credential's binding refused. */
        CREDENTIAL,
        /** A client connection that asked for no name of a {@link org.microproxy.Group}. */
        GROUP;

        String code() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /** One kind's rate limit window. */
    private static final class Window {
        long start;
        boolean started;
        int lines;
        long suppressed;
        long logged;
        long suppressedTotal;
        /** Whether a task is waiting to say, when the window ends, how many lines it left out. */
        boolean flushScheduled;
    }

    /** Runs a task after a delay: what says how many lines a burst left out when nothing else is denied to say it. */
    interface Timer {
        void after(long delayNanos, Runnable task);
    }

    private static volatile java.util.concurrent.ScheduledExecutorService sharedTimer;

    private static Timer realTimer() {
        return (delay, task) -> {
            java.util.concurrent.ScheduledExecutorService t = sharedTimer;
            if (t == null) {
                synchronized (DecisionLog.class) {
                    t = sharedTimer;
                    if (t == null) {
                        t = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
                            Thread th = new Thread(r, "microproxy-decision-log");
                            th.setDaemon(true);
                            return th;
                        });
                        sharedTimer = t;
                    }
                }
            }
            t.schedule(task, delay, java.util.concurrent.TimeUnit.NANOSECONDS);
        };
    }

    private final LongSupplier clock;
    private final int linesPerSecond;
    private final Timer timer;
    private final Map<Kind, Window> windows = new EnumMap<>(Kind.class);
    private volatile BiFunction<LiveSettings, String, CredentialBinding> bindings = (by, name) -> null;
    /** Told, with the credential's name, of each request its binding refused. */
    private volatile BiConsumer<LiveSettings, String> credentialRefused = (by, name) -> {};
    private volatile boolean closed;

    DecisionLog() {
        this(System::nanoTime, LINES_PER_SECOND);
    }

    DecisionLog(LongSupplier clock, int linesPerSecond) {
        this(clock, linesPerSecond, realTimer());
    }

    DecisionLog(LongSupplier clock, int linesPerSecond, Timer timer) {
        this.timer = timer;
        this.clock = clock;
        this.linesPerSecond = linesPerSecond;
        for (Kind k : Kind.values()) windows.put(k, new Window());
    }

    /** Says how a credential's binding is found by its name (that of the authenticator in the settings the request goes by), or null for none. */
    void bindings(BiFunction<LiveSettings, String, CredentialBinding> lookup) {
        this.bindings = lookup;
    }

    /** Says whom to tell when a credential's binding refuses a request. */
    void credentialRefused(BiConsumer<LiveSettings, String> listener) {
        this.credentialRefused = listener;
    }

    /** {@return how many lines of {@code kind} were written, and how many the rate limit suppressed (for tests)} */
    long[] logLines(Kind kind) {
        Window w = windows.get(kind);
        synchronized (w) {
            return new long[] {w.logged, w.suppressedTotal};
        }
    }

    // ---------------------------------------------------------------------------------------
    // The request being served
    // ---------------------------------------------------------------------------------------

    /**
     * The request a thread is serving: its flow, and so the client and the credential, and the settings it goes by.
     *
     * @param first those that come before {@code live} for as long as this gives any ({@link #enterWith}); null for none
     */
    private record Current(DecisionLog log, ClientFlowContext flow, LiveSettings live, Supplier<LiveSettings> first)
            implements Within {
        /** The settings the request goes by now. */
        LiveSettings by() {
            LiveSettings others = first == null ? null : first.get();
            return others != null ? others : live;
        }

        @Override
        public <R, X extends Throwable> R call(ScopedState.Body<R, X> body) throws X {
            return CURRENT.call(this, body);
        }
    }

    private static final ScopedState<Current> CURRENT = ScopedState.create();

    /** {@return what has {@code flow} be the request the calling thread is serving, by the settings {@code live}} */
    Within enter(ClientFlowContext flow, LiveSettings live) {
        return new Current(this, flow, live, null);
    }

    /**
     * As {@link #enter}, but by the settings that {@code first} gives while it gives any, and else by {@code live}.
     *
     * @param first asked on the calling thread each time; null where there are none
     */
    Within enterWith(ClientFlowContext flow, LiveSettings live, Supplier<LiveSettings> first) {
        return new Current(this, flow, live, first);
    }

    /** {@return what has the calling thread go by the settings {@code live}, which may not be in use yet, for no request} */
    Within by(LiveSettings live) {
        return enter(null, live);
    }

    /** What the calling thread serves; null for no request. */
    private static Current serving() {
        Current c = CURRENT.orNull();
        return c == null || c.flow() == null ? null : c;
    }

    /** The settings the calling thread goes by; null for those in use. */
    LiveSettings live() {
        Current c = CURRENT.orNull();
        return c == null || c.log() != this ? null : c.by();
    }

    /** The request this thread serves was refused a destination. */
    void destinationDenied() {
        Current c = serving();
        if (c != null && c.log() == this) c.flow().destinationDenied();
    }

    /** {@return what has another thread, which serves nothing yet, serve what this one does, by the settings it goes by now} */
    Within carry() {
        Current c = CURRENT.orNull();
        if (c == null) return Within.HERE;
        return c.first() == null ? c : new Current(c.log(), c.flow(), c.by(), null);
    }

    /**
     * {@return the binding of the credential the request this thread serves authenticated with, or null for none} That is
     * also what a thread gets that serves no request: whoever asks takes it for one that nothing is bound for.
     */
    CredentialBinding bindingOrNone() {
        Current c = serving();
        if (c == null || c.log() != this) return null;
        String principal = c.flow().principal();
        if (principal == null) return null;
        CredentialBinding b = bindings.apply(c.by(), principal);
        return b == null || b.isUnrestricted() ? null : b;
    }

    /**
     * {@return whose request this thread serves: the user it logged in as, else the client's address
     * (an IPv6 one's /64, in its /56 and /48), else, for what the proxy does of itself, one value for all}
     */
    TimedLookups.Asker client() {
        Current c = serving();
        if (c == null || c.log() != this) return new TimedLookups.Asker(this, List.of());
        String principal = c.flow().principal();
        if (principal != null) return new TimedLookups.Asker(principal, List.of());
        InetSocketAddress address = c.flow().getClientAddress();
        return address == null || address.getAddress() == null ? new TimedLookups.Asker(this, List.of()) : client(address.getAddress());
    }

    /** An IPv6 network, by its first {@code length} bits. */
    private record Network(long prefix, int length) {}

    /** {@return the client at {@code address}: its /64 for an IPv6 one, which one host usually has to itself} */
    static TimedLookups.Asker client(InetAddress address) {
        if (!(address instanceof Inet6Address)) return new TimedLookups.Asker(address, List.of());
        long network = java.nio.ByteBuffer.wrap(address.getAddress()).getLong();
        return new TimedLookups.Asker(TunnelListener.key(address),
                List.of(new Network(network >>> 8, 56), new Network(network >>> 16, 48)));
    }

    // ---------------------------------------------------------------------------------------
    // Lines
    // ---------------------------------------------------------------------------------------

    /**
     * Logs a refusal, within the kind's rate limit.
     *
     * @param kind what it is about
     * @param reason the reason's code
     * @param host the destination as the client named it, or null
     * @param upstream the resolved {@code address:port}, or null
     */
    void denied(Kind kind, String reason, String host, String upstream) {
        denied(kind, reason, host, upstream, NO_EXTRA);
    }

    private static final String[] NO_EXTRA = {};

    /** As {@link #denied(Kind, String, String, String)}, with more {@code key, value} pairs ({@code extra}, in pairs). */
    void denied(Kind kind, String reason, String host, String upstream, String... extra) {
        if (kind == Kind.CREDENTIAL) {
            Current c = serving();
            if (c != null && c.log() == this && c.flow().principal() != null) credentialRefused.accept(c.by(), c.flow().principal());
        }
        Window w = windows.get(kind);
        long now = clock.getAsLong();
        boolean write;
        long summary = 0;
        long flushIn = -1;
        synchronized (w) {
            if (now - w.start >= 1_000_000_000L || !w.started) {
                w.started = true;
                summary = w.suppressed;
                w.start = now;
                w.lines = 0;
                w.suppressed = 0;
            }
            if (closed || w.lines < linesPerSecond) { // (once closed, nothing would say what was left out)
                w.lines++;
                w.logged++;
                write = true;
            } else {
                w.suppressed++;
                w.suppressedTotal++;
                write = false;
                if (!w.flushScheduled) {
                    w.flushScheduled = true;
                    flushIn = Math.max(0, w.start + 1_000_000_000L - now);
                }
            }
        }
        if (flushIn >= 0) {
            long delay = flushIn;
            timer.after(delay, () -> flush(kind));
        }
        // (The rate limit counts what it would write, whether or not INFO is on.)
        if (!LOG.isLoggable(System.Logger.Level.INFO)) return;
        if (summary > 0) {
            LOG.log(System.Logger.Level.INFO, "policy decision=suppressed kind=" + kind.code() + " count=" + summary
                    + " window=1s");
        }
        if (write) LOG.log(System.Logger.Level.INFO, line("denied", kind, reason, host, upstream, extra));
    }

    /**
     * Says how many lines the kind's burst left out, once its window has ended, so that a burst
     * followed by silence is not left unsaid until the next denial.
     */
    void flush(Kind kind) {
        if (closed) return;
        Window w = windows.get(kind);
        long summary;
        long again = -1;
        synchronized (w) {
            w.flushScheduled = false;
            if (closed || w.suppressed == 0) return;
            long left = w.start + 1_000_000_000L - clock.getAsLong();
            if (left > 0) {
                // (Suppressions of a later window: its own end is the one to wait for.)
                w.flushScheduled = true;
                again = left;
                summary = 0;
            } else {
                summary = w.suppressed;
                w.suppressed = 0;
                w.started = false;
            }
        }
        if (again >= 0) {
            long delay = again;
            timer.after(delay, () -> flush(kind));
            return;
        }
        if (LOG.isLoggable(System.Logger.Level.INFO)) {
            LOG.log(System.Logger.Level.INFO, "policy decision=suppressed kind=" + kind.code() + " count=" + summary
                    + " window=1s");
        }
    }

    /** Flushes any pending suppression summaries and cancels future delayed flushes for this server. */
    void close() {
        closed = true;
        for (Kind k : Kind.values()) {
            Window w = windows.get(k);
            long summary;
            synchronized (w) {
                summary = w.suppressed;
                w.suppressed = 0;
                w.started = false;
                w.flushScheduled = false;
            }
            if (summary > 0 && LOG.isLoggable(System.Logger.Level.INFO)) {
                LOG.log(System.Logger.Level.INFO, "policy decision=suppressed kind=" + k.code() + " count=" + summary
                        + " window=1s");
            }
        }
    }

    /**
     * Logs a connection the policy let through: at INFO when {@code audited}, else at DEBUG. Not
     * rate-limited: one caller's connections must not hide another's.
     */
    void allowed(Kind kind, String reason, String host, String upstream, boolean audited) {
        System.Logger.Level level = audited ? System.Logger.Level.INFO : System.Logger.Level.DEBUG;
        if (!LOG.isLoggable(level)) return;
        LOG.log(level, line("allowed", kind, reason, host, upstream, NO_EXTRA));
    }

    private String line(String decision, Kind kind, String reason, String host, String upstream, String[] extra) {
        StringBuilder b = new StringBuilder(160).append("policy decision=").append(decision).append(" kind=")
                .append(kind.code()).append(" reason=").append(reason);
        Current c = serving();
        if (c != null && c.log() == this) {
            ClientFlowContext flow = c.flow();
            InetSocketAddress client = flow.getClientAddress();
            InetSocketAddress direct = flow.getDirectClientAddress();
            field(b, "client", address(client));
            if (direct != null && !direct.equals(client)) field(b, "direct", address(direct));
            String user = flow.principal();
            if (user != null) field(b, "user", user);
            LiveSettings by = c.by();
            if (by != null && by.group != null) field(b, "group", by.group.group().name());
        }
        if (host != null) field(b, "host", host);
        if (upstream != null) field(b, "upstream", upstream);
        for (int i = 0; i + 1 < extra.length; i += 2) {
            if (extra[i + 1] != null) field(b, extra[i], extra[i + 1]);
        }
        return b.toString();
    }

    /** {@code ip:port}, {@code [ipv6]:port}; null for none. A port of 0 (a header gave none) is left out. */
    static String address(InetSocketAddress a) {
        if (a == null) return null;
        String host = a.getAddress() != null ? a.getAddress().getHostAddress() : a.getHostString();
        int percent = host.indexOf('%');
        if (percent >= 0) host = host.substring(0, percent);
        boolean v6 = host.indexOf(':') >= 0;
        String h = v6 ? "[" + host + "]" : host;
        return a.getPort() == 0 ? (v6 ? h : host) : h + ":" + a.getPort();
    }

    private static void field(StringBuilder b, String key, String value) {
        b.append(' ').append(key).append('=');
        if (value == null || value.isEmpty()) {
            b.append('-');
            return;
        }
        boolean plain = value.length() <= MAX_VALUE;
        for (int i = 0; i < value.length() && plain; i++) {
            char c = value.charAt(i);
            plain = c > ' ' && c < 0x7f && c != '"' && c != '=' && c != '\\';
        }
        if (plain) {
            b.append(value);
            return;
        }
        b.append('"');
        int limit = Math.min(value.length(), MAX_VALUE);
        for (int i = 0; i < limit; i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else b.append(c < ' ' || c >= 0x7f ? '?' : c);
        }
        b.append('"');
    }
}
