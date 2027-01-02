package org.microproxy.impl;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import org.microproxy.DestinationPolicy;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.DestinationPolicy.Verdict;
import org.microproxy.CredentialBinding;
import org.microproxy.HostResolver;
import org.microproxy.impl.ScopedState.Within;

/**
 * Enforces a {@link DestinationPolicy} where the proxy opens connections: it canonicalizes
 * destinations ({@link DestinationHost}), judges the address a connection is about to be made to,
 * and logs and counts what it denies and what operator allowances let through.
 *
 * <p>Three kinds of checks, so that no path depends on another:
 *
 * <ul>
 *   <li>{@link #around(HostResolver)} wraps the proxy's resolver: the host is canonicalized and
 *       judged before it is looked up, and the answer is judged <em>every time</em>, so a name
 *       that answers differently on a later lookup (DNS rebinding) is judged again;
 *   <li>{@link #checkConnect} judges the very {@link InetSocketAddress} that is about to be
 *       connected, right before the connect, whoever made it (the resolver, a filter's {@code
 *       proxyToServerResolutionStarted}, an address resolved ahead): what was judged is what is
 *       connected to;
 *   <li>{@link #checkDestination} judges a destination that is handed to a chained proxy, which
 *       resolves it itself.
 * </ul>
 *
 * <p>With {@link DestinationPolicy#permitAll()} and no denylist nothing here judges an address. The
 * {@code CONNECT} port and IP-literal rules ({@link #checkConnectTarget}) apply either way.
 */
final class DestinationGuard {

    private static final System.Logger LOG = System.getLogger(DestinationGuard.class.getName());

    /** The policy where there are no settings that may change (in tests). */
    private final DestinationPolicy fixed;
    /** The settings in use; null for {@link #fixed}. */
    private volatile Supplier<LiveSettings> inUse;
    private final ProtocolStats.DestinationStats stats;
    /** The TCP and UDP addresses the proxy itself listens on, asked when judging a connection (they are bound after the guard is made). */
    private volatile Supplier<java.util.List<InetSocketAddress>> ownTcp = java.util.List::of;
    private volatile Supplier<java.util.List<InetSocketAddress>> ownUdp = java.util.List::of;
    /** What a final check is of: a TCP connection, also a {@code CONNECT}'s, or UDP datagrams (the proxy's own ports differ), or only the policy. */
    private enum Transport { NONE, TCP, CONNECT, UDP }
    private volatile LocalAddresses locals = new LocalAddresses(0, java.util.Set.of());

    /** The destinations the operator configured: allowed as the policy says, by exact {@code host:port}. */
    private volatile java.util.List<Configured> configured = java.util.List.of();
    /** Where decisions are logged (one line each, rate-limited), and which request this thread is serving. */
    private final DecisionLog log;
    /** The proxy's resolver, which {@link #around} wrapped: for looking up a name a credential's binding has to judge by address. */
    private volatile HostResolver delegate;

    private record LocalAddresses(long takenNanos, java.util.Set<InetAddress> addresses) {}

    /** An operator-configured destination: a canonical name or an address, and a port. */
    /**
     * A destination the operator configured: a name, or a literal, on a port. {@code looked} for an
     * address a strict DNS cluster's name was looked up to ({@link #member}): judged as configured,
     * but the denylist applies to it.
     */
    record Configured(String name, InetAddress literal, int port, boolean looked) {}

    /** How many denials are logged in one second; the rest are counted, and said to be suppressed. */
    static final int DENIAL_LINES_PER_SECOND = DecisionLog.LINES_PER_SECOND;

    DestinationGuard(DestinationPolicy policy, ProtocolStats.DestinationStats stats) {
        this(policy, stats, new DecisionLog());
    }

    DestinationGuard(DestinationPolicy policy, ProtocolStats.DestinationStats stats, java.util.function.LongSupplier clock,
            int denialLinesPerSecond) {
        this(policy, stats, new DecisionLog(clock, denialLinesPerSecond, (d, t) -> {}));
    }

    DestinationGuard(DestinationPolicy policy, ProtocolStats.DestinationStats stats, DecisionLog log) {
        this.fixed = policy;
        this.stats = stats;
        this.log = log;
    }

    /**
     * What the calling thread connects for. Read as one, so that a call which changes one part of it for what it
     * runs has said what becomes of the others.
     *
     * @param own the operator's destination it connects to, if any
     * @param hop whether it resolves the address of a chained proxy: the operator's route, which no client's binding is about
     * @param asked whether it only asks ({@link #admits})
     * @param allowance the CIDR blocks granted to its exchange ({@link org.microproxy.HttpFilters#destinationAllowance()}); null for none
     * @param moving what gives the operator's destination that comes before {@code own}, as a request may move to
     *     another ({@link #operators}); null for none
     */
    private record Standing(Own own, boolean hop, boolean asked, DestinationPolicy.Allowance allowance, Supplier<Own> moving) {
        /** A thread that connects for nobody: all is judged by the whole policy. */
        static final Standing NOBODY = new Standing(Own.NONE, false, false, null, null);
        private static final Standing NOBODY_ASKING = new Standing(Own.NONE, false, true, null, null);

        /** The operator's destination now. */
        Own now() {
            return moving == null ? own : own.then(moving.get());
        }

        Standing to(Own next) {
            return new Standing(now().then(next), hop, asked, allowance, null);
        }

        Standing with(DestinationPolicy.Allowance other) {
            return other == allowance ? this : new Standing(own, hop, asked, other, moving);
        }

        Standing nobodys() {
            if (this == NOBODY || this == NOBODY_ASKING) return this;
            return new Standing(new Own(null, now().asWritten), false, asked, null, null);
        }

        Standing asking() {
            if (this == NOBODY) return NOBODY_ASKING;
            return new Standing(now(), hop, true, allowance, null);
        }
    }

    /**
     * A destination of the operator's.
     *
     * @param exempt what is judged as configured; null for nothing
     * @param asWritten the destination as the configuration has it, whatever the policy: whose name is the
     *     configuration's own; null for none
     */
    record Own(Configured exempt, Configured asWritten) {
        /** None: nothing is exempt. */
        static final Own NONE = new Own(null, null);

        /** {@code inner}, where it says something, and else this. */
        private Own then(Own inner) {
            if (inner == NONE) return this;
            if (this == NONE) return inner;
            return new Own(inner.exempt != null ? inner.exempt : exempt, inner.asWritten != null ? inner.asWritten : asWritten);
        }
    }

    private final ScopedState<Standing> standing = ScopedState.create();
    private final Within nobodys = with(Standing::nobodys);
    private final Within asking = with(Standing::asking);
    private final Within noAllowance = with(s -> s.with(null));
    private final java.util.Set<Configured> warned = new java.util.HashSet<>();

    /** What the calling thread connects for; without a word on that, nobody. */
    private Standing standing() {
        return standing.orElse(Standing.NOBODY);
    }

    /** {@return what has a thread connect for {@code change} of whom it connects for as that begins} */
    private Within with(UnaryOperator<Standing> change) {
        return new Within() {
            @Override
            public <R, X extends Throwable> R call(ScopedState.Body<R, X> body) throws X {
                Standing before = standing();
                Standing next = change.apply(before);
                // (Most requests change nothing: no work and no garbage for them.)
                return next == before ? body.call() : standing.call(next, body);
            }
        };
    }

    /**
     * {@return what gives the calling thread's exchange {@code extra} CIDR blocks beyond the
     * policy's bootstrap allowances} {@code null} or {@link DestinationPolicy.Allowance#NONE}
     * clears any enclosing allowance for what is run so, so an exchange inside an
     * intercepted session never inherits the outer {@code CONNECT}'s allowance.
     */
    Within allowance(DestinationPolicy.Allowance extra) {
        DestinationPolicy.Allowance next = extra == null || extra.isEmpty() ? null : extra;
        return next == null ? noAllowance : with(s -> s.with(next));
    }

    /** {@return what has the calling thread connect for nobody in particular: with no allowance, and to nothing of the operator's} */
    Within nobodys() {
        return nobodys;
    }

    private DestinationPolicy.Allowance currentAllowance() {
        return standing().allowance();
    }

    /**
     * {@return what has the calling thread resolve and judge the address of a chained proxy, the
     * operator's choice of route} The policy applies, but a credential's binding, which is about the
     * destination the client asked for, does not.
     */
    Within chainedProxyHop() {
        return with(s -> new Standing(s.own(), true, s.asked(), s.allowance(), s.moving()));
    }

    static Configured entryFor(String host, int port) {
        InetAddress literal = DestinationPolicy.parseLiteral(host);
        String name = null;
        if (literal == null) {
            try {
                DestinationHost.Target target = DestinationHost.canonicalize(host);
                if (target.literal()) return null; // an unusual spelling of an address: not implied, spell it plainly
                name = target.host();
            } catch (DestinationDeniedException e) {
                return null;
            }
        }
        return new Configured(name, literal, port, false);
    }

    /**
     * Says that the operator configured a connection to {@code host:port} (a reverse proxy's
     * upstream, an agent's target, a mirror's target): it is known to the proxy for the start-up
     * checks, and a warning is logged when it is also on the denylist. It exempts nothing by
     * itself: only the code that connects to the operator's own destination does, run
     * with {@link #operator}. A destination that a client, a filter or a script chooses is never
     * exempt, whether or not it equals a configured one.
     */
    void operatorConfigured(String host, int port) {
        Configured entry = entryFor(host, port);
        if (entry == null) return;
        warnIfListed(entry, host);
        synchronized (this) {
            if (configured.contains(entry)) return;
            java.util.List<Configured> next = new java.util.ArrayList<>(configured);
            next.add(entry);
            configured = java.util.List.copyOf(next);
        }
    }

    /** Whether the operator configured {@code entry}: for good, or in the routes the calling thread goes by. */
    private boolean isConfigured(Configured entry) {
        LiveSettings by = settings();
        // (A group's request has the group's servers only, by their names and addresses as they are written for it.)
        // (Where its clients name the servers, none is exempt, not even one of its own.)
        if (by != null && by.group != null) return !by.outbound() && !entry.looked() && by.group.hasServer(host(entry), entry.port());
        if (configured.contains(entry)) return true;
        return by != null && by.servers.contains(entry);
    }

    /** The servers of {@code routes}' clusters, and those of the keys of {@code providers}, as the operator's own destinations; none for null. */
    static java.util.Set<Configured> servers(org.microproxy.ReverseRoutes routes, java.util.List<org.microproxy.JwtProvider> providers) {
        if (routes == null) return java.util.Set.of();
        java.util.Set<Configured> servers = new java.util.LinkedHashSet<>();
        // (Exempt for the fetch alone, not for a request that some filter sends there.)
        for (org.microproxy.JwtProvider p : providers) {
            p.remoteJwks().ifPresent(u -> {
                Configured entry = entryFor(u.getHost(), u.getPort() < 0 ? 443 : u.getPort());
                if (entry != null) servers.add(entry);
            });
        }
        for (org.microproxy.UpstreamCluster cluster : routes.clusters()) {
            for (org.microproxy.UpstreamCluster.Endpoint e : cluster.endpoints()) {
                Configured entry = entryFor(e.host(), e.port());
                if (entry != null) servers.add(entry);
            }
        }
        return servers;
    }

    /** Warns of those of {@code routes}' servers that are on the denylist, as {@link #operatorConfigured} does. */
    void warnOfServers(org.microproxy.ReverseRoutes routes) {
        for (org.microproxy.UpstreamCluster cluster : routes.clusters()) {
            for (org.microproxy.UpstreamCluster.Endpoint e : cluster.endpoints()) {
                Configured entry = entryFor(e.host(), e.port());
                if (entry != null) warnIfListed(entry, e.host());
            }
        }
    }

    private void warnIfListed(Configured entry, String host) {
        if (!policy().hasDenylist()) return;
        if (!(entry.name() != null ? policy().checkName(entry.name()).reason() == Reason.OWN_PLATFORM
                : policy().check(null, entry.literal()).reason() == Reason.OWN_PLATFORM)) {
            return;
        }
        synchronized (warned) {
            if (!warned.add(entry)) return;
        }
        LOG.log(System.Logger.Level.WARNING, "the configured destination " + printable(host) + ":" + entry.port()
                + " is on the own-platform denylist: it is exempt as the operator's explicit configuration, for the"
                + " operator's own connections to exactly this host and port only (never for a destination a client chooses)");
    }

    /**
     * {@return what has the calling thread connect to {@code address:port}, an address that
     * {@code name}, a strict DNS cluster's endpoint, was looked up to, for the operator} For a name
     * that was not {@linkplain #operatorConfigured registered} on that port it changes nothing. With it
     * exactly that address and port are judged as the operator's own destination ({@link
     * DestinationPolicy#checkConfigured}: no allowance needed, instance metadata stays refused),
     * except that the denylist applies: the operator named the name, not what it answers.
     *
     * @param address an IP literal
     */
    Within member(String name, String address, int port) {
        return to(ownMember(name, address, port));
    }

    /** {@return the destination of {@link #member}} */
    Own ownMember(String name, String address, int port) {
        Configured entry = entryFor(name, port);
        InetAddress literal = DestinationPolicy.parseLiteral(address);
        if (entry == null || literal == null || !active() || !isConfigured(entry)) return Own.NONE;
        return new Own(new Configured(null, literal, port, true), null);
    }

    private Within to(Own own) {
        return own == Own.NONE ? Within.HERE : with(s -> s.to(own));
    }

    /**
     * {@return what has the calling thread connect to the operator's destination that {@code moving} gives,
     * whichever that is each time it is judged} For a request that may move from one server to another while it is
     * run, as {@link #ownOperator} and {@link #ownMember} have them. What is run within it with an {@link #allowance}, or
     * for a {@link #chainedProxyHop}, moves along; {@link #operator}, {@link #member}, {@link #nobodys} and {@link
     * #admits} go by where it is as they begin.
     *
     * @param moving asked on the calling thread; {@link Own#NONE} while there is none
     */
    Within operators(Supplier<Own> moving) {
        return with(s -> new Standing(s.now(), s.hop(), s.asked(), s.allowance(), moving));
    }

    /**
     * Judges {@code remote}, an address that {@code name}, a strict DNS cluster's endpoint, was
     * looked up to, as a connection to it would be ({@link #member}): when the name is looked up,
     * so that a member the connection would be refused is never one. Denials are counted and
     * logged.
     *
     * @throws DestinationDeniedException if it is refused
     */
    void admitMember(String name, InetSocketAddress remote) throws DestinationDeniedException {
        member(name, remote.getAddress().getHostAddress(), remote.getPort()).call(() -> judge(remote, null, false, Transport.TCP));
    }

    private static String host(Configured c) {
        return c.name() != null ? c.name() : c.literal().getHostAddress();
    }

    /**
     * The verdict on {@code address} for the group whose request the calling thread serves, as the server {@code c} of its:
     * what the operator wrote is allowed, a literal or one of the blocks after a name, else what the policy allows anybody. But not
     * what is written for another group too, unless both share it. Null for {@code c} is no server of the group's.
     */
    private Verdict groupVerdict(LiveSettings by, Configured c, InetAddress address, int port) {
        Verdict v = policy().check(null, address);
        Verdict others = new Verdict(false, Reason.ANOTHER_GROUP, address, v.judged());
        if (c == null || !by.group.hasServer(host(c), c.port())) return others;
        // (An address in a block is what a name was looked up to: the denylist is for that.)
        if (v.denied() && (c.literal() != null || v.reason() != Reason.OWN_PLATFORM && by.group.hasAddress(c.name(), c.port(), address))) {
            v = policy().checkConfigured(address);
        }
        return v.denied() ? v : ofOthers(by, null, address, port, v);
    }

    /**
     * The verdict on a destination that the client of a group chose, which logged in: whether the group's list has it, and then whether the
     * policy allows it to anybody, and then whether it is written for another group, which alone is asked about. So nothing but a
     * refusal for that depends on the other groups, and that is answered as a name that does not resolve.
     *
     * @param name the name it is reached by; null for an address as the client wrote it
     * @param address the address; null while the name is not looked up, and it may be one of the list for its address then
     * @param connect whether it is for a {@code CONNECT}, whose ports and IP literals have rules of their own
     */
    private Verdict outboundVerdict(LiveSettings by, String name, InetAddress address, int port, boolean connect) {
        DestinationPolicy.Scope list = by.group.destinations().orElse(null);
        boolean listed = list != null && list.permits(name, address, port);
        if (!listed && (list == null || address != null || !list.hasAddresses() || !list.permitsPort(port))) {
            return new Verdict(false, Reason.NOT_LISTED, address, address);
        }
        if (connect && !policy().allowsConnectPort(port, false)) return new Verdict(false, Reason.CONNECT_PORT, address, address);
        if (connect && name == null && !policy().allowsConnectLiteral(address)) {
            return new Verdict(false, Reason.CONNECT_IP_LITERAL, address, address);
        }
        Verdict v = address == null ? policy().checkName(name) : policy().check(name, address);
        // (While only its address could be listed, that is looked up first: nobody is asked about what is not.)
        return v.denied() || !listed ? v : ofOthers(by, name != null ? name : address.getHostAddress(), address, port, v);
    }

    /**
     * {@code v}, or a refusal if the destination is written for another group than the one that {@code by} is of, or nobody knows.
     *
     * @param host what the client calls it; null if the operator chose it
     * @param address its address; null while that is not known
     */
    private Verdict ofOthers(LiveSettings by, String host, InetAddress address, int port, Verdict v) {
        try {
            return by.groups.mayReach(by.group.group(), host, address, port) ? v : new Verdict(false, Reason.ANOTHER_GROUP, address, v.judged());
        } catch (RuntimeException e) {
            // (Who only asks says it, once all else is done.)
            if (!standing().asked()) {
                try {
                    LOG.log(System.Logger.Level.WARNING, "no answer about whose an address of the group " + by.group.group() + " is: refused", e);
                } catch (Throwable ignored) {
                    // (A log that fails changes nothing.)
                }
            }
            return new Verdict(false, Reason.NO_ANSWER, address, v.judged());
        }
    }

    /**
     * Whether what is open to {@code hostAndPort} at {@code remote}, a server of the group whose settings the calling thread goes
     * by, might be opened now: null if so, else why not, which may be that there was no answer ({@link Reason#NO_ANSWER}). Neither
     * counted nor logged. Null for {@code remote} is through a chained proxy, which resolves it.
     *
     * @param connect whether it is a {@code CONNECT}'s
     */
    Reason notGroups(String hostAndPort, InetSocketAddress remote, boolean connect) {
        HostAndPort to = HostAndPort.parse(hostAndPort, 80);
        Own own = outbound() == null ? ownOperator(to.host(), to.port()) : null;
        if (own == Own.NONE) return Reason.ANOTHER_GROUP;
        // (No client's own choice goes through a chained proxy: nobody would know its address.)
        if (own == null && remote == null) return Reason.ANOTHER_GROUP;
        if (remote == null) return to(own).call(() -> admits(hostAndPort, null, false, false)) ? null : Reason.ANOTHER_GROUP;
        try {
            // (Its address is all there is to judge: the name is the operator's, and no client's binding is about it.)
            asking.run(() -> verifyGroups(hostAndPort, remote, connect));
            return null;
        } catch (DestinationDeniedException e) {
            return e.verdict().reason();
        }
    }

    /**
     * As {@link #verifyConnect}, of a server of the group whose settings the calling thread goes by, and refused if it is none; or, where
     * the group's clients name the servers, of one that they may reach.
     *
     * @param connect whether it is a {@code CONNECT}'s
     */
    void verifyGroups(String hostAndPort, InetSocketAddress remote, boolean connect) throws DestinationDeniedException {
        HostAndPort to = HostAndPort.parse(hostAndPort, 80);
        if (outbound() != null) {
            judge(remote, to.host(), false, connect ? Transport.CONNECT : Transport.TCP);
            return;
        }
        to(ownOperator(to.host(), to.port())).call(() -> verifyConnect(remote, to.host()));
    }

    /** The refusal of {@code remote}, which {@link #verifyGroups} allowed, for the reason {@code why} that another has found since. */
    DestinationDeniedException noMoreTheGroups(String hostAndPort, InetSocketAddress remote, Reason why) {
        String host = HostAndPort.parse(hostAndPort, 80).host();
        Verdict v = new Verdict(false, why, remote.getAddress(), remote.getAddress());
        return denied(v, host, remote.getAddress(), remote.getPort(), canonicalName(host) != null);
    }

    /** The verdict on {@code address} of the configured destination {@code c}. */
    private Verdict configuredVerdict(Configured c, InetAddress address) {
        LiveSettings by = settings();
        if (by != null && by.group != null) return groupVerdict(by, c, address, c.port());
        Verdict v = policy().checkConfigured(address);
        if (c.looked() && v.allowed() && policy().hasDenylist()) {
            Verdict listed = policy().check(null, address);
            if (listed.reason() == Reason.OWN_PLATFORM) return listed;
        }
        return v;
    }

    /**
     * {@return what has the calling thread connect to {@code host:port}, a destination the
     * operator configured, for the operator} That is the reverse proxy's upstream, an agent's target, the
     * mirror's own copy, a chained proxy of an {@code UpstreamProxyManager}, a health check; for one
     * that was not {@linkplain #operatorConfigured registered} it changes nothing. With it
     * exactly that host and port are judged as configured ({@link DestinationPolicy#checkConfigured}:
     * no allowance needed, the denylist does not apply, instance metadata stays refused). Nothing
     * else is exempt, on this thread or any other.
     */
    Within operator(String host, int port) {
        return to(ownOperator(host, port));
    }

    /** {@return the destination of {@link #operator}} */
    Own ownOperator(String host, int port) {
        Configured entry = entryFor(host, port);
        // (Only a destination the operator configured can be one: the health check or the mirror's copy of any other is judged.)
        if (entry == null || !isConfigured(entry)) return Own.NONE;
        if (!active()) return new Own(null, entry);
        warnIfListed(entry, host);
        return new Own(entry, entry);
    }

    /**
     * Fails at startup when a configured destination is the proxy itself: one of {@code requested}
     * (the addresses the proxy is asked to listen on, with their ports).
     *
     * @throws IllegalStateException naming the destination
     */
    void refuseConfiguredSelf(java.util.List<InetSocketAddress> requested) {
        java.util.List<Configured> all = new java.util.ArrayList<>(configured);
        LiveSettings by = settings();
        if (by != null) all.addAll(by.servers);
        for (Configured c : all) {
            for (InetSocketAddress mine : requested) {
                if (mine == null || mine.getPort() == 0 || mine.getPort() != c.port()) continue;
                InetAddress bound = mine.getAddress();
                boolean same = c.literal() != null
                        ? bound.isAnyLocalAddress() ? isLocal(c.literal()) : bound.equals(c.literal())
                        : "localhost".equals(c.name()) && (bound.isAnyLocalAddress() || bound.isLoopbackAddress());
                if (same) {
                    throw new IllegalStateException("the upstream " + (c.literal() != null ? c.literal().getHostAddress() : c.name())
                            + ":" + c.port() + " is this proxy's own listener or admin address: it would forward to itself");
                }
            }
        }
    }

    /** The configured destination the calling thread is connecting to for the operator, if it is {@code name} or {@code address} on {@code port}. */
    /**
     * Whether {@code name}, which the calling thread is about to look up for {@code port}, is one of the
     * configuration as it is written there (a reverse proxy's server, a mirror's, an upstream proxy's),
     * and looked up as such: not because a client, a filter or a {@link
     * org.microproxy.ChainedProxyManager} of the user's own named it.
     */
    boolean ofConfiguration(String name, int port) {
        Configured c = standing().now().asWritten();
        return c != null && c.port() == port && c.name() != null && c.name().equalsIgnoreCase(name);
    }

    /** Whether the calling thread serves a request of a group's, which goes to the group's servers only. */
    private boolean ofGroup() {
        LiveSettings by = settings();
        return by != null && by.group != null;
    }

    /** The settings of the group whose request the calling thread serves, if its client chose the destination; else null. */
    private LiveSettings outbound() {
        LiveSettings by = settings();
        return by != null && by.outbound() ? by : null;
    }

    private Configured configuredFor(String name, InetAddress address, int port) {
        Configured c = standing().now().exempt();
        if (c == null || c.port() != port) return null;
        return (c.name() != null ? c.name().equals(name) : address != null && c.literal().equals(address)) ? c : null;
    }

    /** {@return how many denials were written to the log, and how many were suppressed by the rate limit (for tests)} */
    long[] logLines() {
        return log.logLines(DecisionLog.Kind.DESTINATION);
    }

    /**
     * Says where the proxy itself listens (its listeners, the admin and stats ports): a connection
     * to one of them is refused whatever the policy allows, so that a forward proxy cannot be
     * pointed at its own control surface or loop back into itself.
     */
    void listensOn(Supplier<java.util.List<InetSocketAddress>> tcp) {
        this.ownTcp = tcp;
    }

    /** As {@link #listensOn(Supplier)}, with the UDP addresses (HTTP/3, transparent QUIC) too. */
    void listensOn(Supplier<java.util.List<InetSocketAddress>> tcp,
            Supplier<java.util.List<InetSocketAddress>> udp) {
        this.ownTcp = tcp;
        this.ownUdp = udp;
    }

    /** Has the policy be that of the settings the calling thread's request goes by, or else of those in use. */
    void follow(Supplier<LiveSettings> inUse) {
        this.inUse = inUse;
    }

    /** {@return the policy enforced: that of the calling thread's request, if it serves one} */
    DestinationPolicy policy() {
        LiveSettings by = settings();
        return by == null ? fixed : by.destinations;
    }

    /** The settings the calling thread goes by; null before the proxy has any. */
    private LiveSettings settings() {
        Supplier<LiveSettings> now = inUse;
        if (now == null) return null;
        LiveSettings by = log.live();
        return by != null ? by : now.get();
    }

    /** {@return whether anything is judged: false for a policy that permits all} */
    boolean active() {
        DestinationPolicy policy = policy();
        // (A denylist is judged even when everything else is permitted, and so is a group's list.)
        return !policy.permitsAll() || policy.hasDenylist() || outbound() != null || ofNoGroup();
    }

    /** Whether the proxy has groups, and the calling thread serves none of them. */
    private boolean ofNoGroup() {
        LiveSettings by = settings();
        return by != null && by.groups != null && by.group == null;
    }

    /** Refuses a destination that is asked for on behalf of no group, where there are groups: the proxy's own settings are nobody's. */
    private void someones(String host, InetAddress address, int port) throws DestinationDeniedException {
        if (ofNoGroup()) throw denied(new Verdict(false, Reason.NO_ANSWER, address, address), host, address, port);
    }

    /** {@return {@code delegate}, with its host canonicalized and judged before, and its answers after} */
    HostResolver around(HostResolver delegate) {
        this.delegate = delegate;
        return new HostResolver() {
            @Override
            public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
                return DestinationGuard.this.resolve(delegate, host, port);
            }

            @Override
            public java.util.List<InetSocketAddress> resolveAll(String host, int port) throws UnknownHostException {
                return DestinationGuard.this.resolveAll(delegate, host, port);
            }
        };
    }

    /**
     * As {@link #resolve}, for all addresses of the name: the first is judged, and if it is refused
     * so is the name, whatever the others are. Of those, each must be judged ({@link #checkConnect},
     * {@link #verifyConnect}) before it is connected to.
     */
    private java.util.List<InetSocketAddress> resolveAll(HostResolver delegate, String host, int port)
            throws UnknownHostException {
        String name = active() ? admit(host, port).host() : host;
        bindingAdmit(host, port);
        java.util.List<InetSocketAddress> all = delegate.resolveAll(name, port);
        if (all == null || all.isEmpty()) throw new UnknownHostException(name);
        checkConnect(all.getFirst(), name);
        return java.util.List.copyOf(all);
    }

    /**
     * {@return what has a new thread connect for whom the calling one does now (its exchange's allowance,
     * the operator's destination, the credential's binding), so that addresses are judged there as here}
     */
    Within carry() {
        Standing s = standing();
        // (Whether this one only asks, and what it looks up as configured, is its own.)
        Within whom = standing.with(new Standing(new Own(s.now().exempt(), null), s.hop(), false, s.allowance(), null));
        Within request = log.carry();
        return whom.and(() -> request);
    }

    private InetSocketAddress resolve(HostResolver delegate, String host, int port) throws UnknownHostException {
        if (!active()) {
            bindingAdmit(host, port);
            return checkConnect(delegate.resolve(host, port), host);
        }
        DestinationHost.Target target = admit(host, port);
        bindingAdmit(host, port);
        InetSocketAddress remote = delegate.resolve(target.host(), port);
        return checkConnect(remote, target.host());
    }

    /**
     * Canonicalizes {@code host} and judges what can be judged without an address: a literal by
     * its address (by every address it reads as), a name by whether it is reserved for local use.
     *
     * @throws DestinationDeniedException if the destination is denied (counted and logged)
     */
    DestinationHost.Target admit(String host, int port) throws DestinationDeniedException {
        someones(host, null, port);
        DestinationHost.Target target;
        try {
            target = DestinationHost.canonicalize(host);
        } catch (DestinationDeniedException e) {
            throw denied(e, host);
        }
        LiveSettings outbound = outbound();
        if (target.literal()) {
            DestinationPolicy.Allowance allowance = currentAllowance();
            for (InetAddress address : target.addresses()) {
                Configured match = target.ambiguous() ? null : configuredFor(null, address, port);
                // (Whoever asks this judges the address next: whose it is need not be asked twice.)
                if (match != null && ofGroup() || outbound != null) continue;
                Verdict verdict = match != null ? configuredVerdict(match, address) : policy().check(null, address, allowance);
                if (verdict.denied()) throw denied(verdict, target.host(), address, port);
            }
            if (target.ambiguous()) {
                Verdict verdict = new Verdict(false, Reason.NON_CANONICAL_ADDRESS, target.addresses().getFirst(),
                        target.addresses().getFirst());
                throw denied(verdict, host, target.addresses().getFirst(), port);
            }
        } else if (outbound != null) {
            judgeName(outbound, target.host(), port, false);
        } else if (configuredFor(target.host(), null, port) == null) {
            Verdict verdict = policy().checkName(target.host());
            if (verdict.denied()) throw denied(verdict, target.host(), null, port);
        }
        return target;
    }

    /** Judges {@code name}, which a group's client asks for, before it is looked up. */
    private void judgeName(LiveSettings outbound, String name, int port, boolean connect) throws DestinationDeniedException {
        Verdict verdict = outboundVerdict(outbound, name, null, port, connect);
        // (That it is another group's is not for the client to know.)
        if (verdict.denied()) throw denied(verdict, name, null, port, verdict.reason() == Reason.ANOTHER_GROUP);
    }

    /**
     * Judges the address that a connection to {@code host} is about to be made to, right before
     * the connect. An address that is unresolved is returned as it is: nothing can connect to it.
     *
     * @param remote the address the connection goes to
     * @param host the host it was reached by (any spelling; allowed host names match it), or null
     * @return {@code remote}
     * @throws DestinationDeniedException if the address is denied (counted and logged)
     */
    InetSocketAddress checkConnect(InetSocketAddress remote, String host) throws DestinationDeniedException {
        return judge(remote, host, true, Transport.NONE);
    }

    /**
     * As {@link #checkConnect}, without logging or counting an operator allowance again: for the
     * connect that follows an address already judged and counted. The address connected to is
     * judged here, whoever chose it.
     */
    InetSocketAddress verifyConnect(InetSocketAddress remote, String host) throws DestinationDeniedException {
        return judge(remote, host, false, Transport.TCP);
    }

    /** As {@link #verifyConnect(InetSocketAddress, String)} for UDP datagrams (QUIC, CONNECT-UDP): the proxy's UDP ports are its own. */
    InetSocketAddress verifyDatagrams(InetSocketAddress remote, String host) throws DestinationDeniedException {
        return judge(remote, host, false, Transport.UDP);
    }



    private InetSocketAddress judge(InetSocketAddress remote, String host, boolean logAllowance, Transport transport)
            throws DestinationDeniedException {
        InetAddress address = remote.getAddress();
        if (address == null) return remote;
        someones(host, address, remote.getPort());
        String name = canonicalName(host);
        // The unspecified address (0.0.0.0/8, ::) is "this host" to the system: refused whatever the policy says.
        if (unspecified(address)) {
            Verdict v = new Verdict(false, isZero(address.getAddress()) ? Reason.UNSPECIFIED : Reason.THIS_NETWORK, address, address);
            throw denied(v, host, address, remote.getPort(), name != null);
        }
        // (A configured literal is that address on that port; a configured name, any address it resolves to; both by
        // the TCP port or, for datagrams, the port of the same number.)
        Configured match = active() ? configuredFor(name, address, remote.getPort()) : null;
        Verdict verdict;
        if (!active()) {
            verdict = new Verdict(true, Reason.PERMIT_ALL, address, address);
        } else if (match != null) {
            verdict = configuredVerdict(match, address);
        } else if (outbound() != null) {
            verdict = outboundVerdict(outbound(), name, address, remote.getPort(), transport == Transport.CONNECT);
        } else if (ofGroup()) {
            verdict = groupVerdict(settings(), null, address, remote.getPort());
        } else {
            verdict = policy().check(name, address, currentAllowance());
        }
        if (verdict.denied()) {
            // (A name the denylist lists is answered as a listed name is, whichever way the lookup got here.)
            boolean listedName = verdict.reason() == Reason.OWN_PLATFORM && name != null && policy().checkName(name).denied();
            throw denied(verdict, host, address, remote.getPort(), name != null && !listedName);
        }
        if (transport != Transport.NONE && listensOn(verdict, remote.getPort(), transport == Transport.UDP)) {
            throw denied(new Verdict(false, Reason.SELF_DESTINATION, address, verdict.judged()), host, address,
                    remote.getPort(), name != null);
        }
        // A credential's binding narrows what the policy allowed (it is judged after it, so it can never allow
        // more), except for a connection the operator configured for itself, which no client's binding is about.
        if (match == null && !standing().hop()) {
            CredentialBinding binding = log.bindingOrNone();
            if (binding != null && !binding.upstream().permits(name, address, remote.getPort())) {
                throw bindingDenied(host, address, remote.getPort(), name != null);
            }
        }
        if (logAllowance) {
            if (verdict.byAllowance()) stats.allowed(verdict.reason());
            log.allowed(DecisionLog.Kind.DESTINATION, verdict.reason().code(), printable(host),
                    upstream(address, remote.getPort()), verdict.reason() == Reason.ALLOWED_BY_EXCHANGE);
        }
        return remote;
    }

    /**
     * Judges, for the request this thread serves, the part of a credential's upstream list that
     * needs no address: the port, an IP literal's address and a name. A name the list does not
     * name, which it may still reach by address (a CIDR entry), is looked up once and judged by
     * the address it resolves to, so that a connection already open to it (pooled, HTTP/2) is not
     * what lets it through. Does nothing for a request whose credential is bound to nothing.
     *
     * @throws DestinationDeniedException if the binding refuses the destination (counted and logged)
     */
    private void bindingAdmit(String host, int port) throws DestinationDeniedException {
        bindingAdmit(host, port, false);
    }

    /**
     * As {@link #bindingAdmit(String, int)}; {@code viaProxy} when a chained proxy is among the routes: it
     * resolves the name itself, so a name that cannot be looked up here is refused (its address cannot be
     * judged), where a direct route's would fail as an unresolved name anyway.
     */
    private void bindingAdmit(String host, int port, boolean viaProxy) throws DestinationDeniedException {
        CredentialBinding binding = log.bindingOrNone();
        if (binding == null) return;
        DestinationPolicy.Scope upstream = binding.upstream();
        if (upstream.isAny()) return;
        // (Where the operator chose the destination, no client's binding applies: see judge.)
        Standing s = standing();
        if (s.hop() || s.now().exempt() != null) return;
        DestinationHost.Target target;
        try {
            target = DestinationHost.canonicalize(host);
        } catch (DestinationDeniedException e) {
            throw denied(e, host);
        }
        if (!upstream.permitsPort(port)) throw bindingDenied(host, null, port, false);
        if (target.literal()) {
            for (InetAddress address : target.addresses()) {
                if (!upstream.permits(null, address, port)) throw bindingDenied(host, address, port, false);
            }
            return;
        }
        if (upstream.permitsName(target.host())) return;
        if (!upstream.hasAddresses()) throw bindingDenied(host, null, port, false);
        HostResolver lookup = delegate;
        if (lookup == null) {
            if (viaProxy) throw bindingDenied(host, null, port, true);
            return;
        }
        try {
            // Judged as the connect will be, but not counted as an allowance: the connect that follows is the one that counts.
            judge(lookup.resolve(target.host(), port), target.host(), false, Transport.NONE);
        } catch (DestinationDeniedException e) {
            throw e;
        } catch (UnknownHostException e) {
            // Unresolved: a direct request fails as any other does, where it is resolved; one a chained proxy would
            // resolve cannot be judged, and is refused.
            if (viaProxy) throw bindingDenied(host, null, port, true);
        }
    }

    /** The refusal of a destination outside the upstream list of the credential the request authenticated with. */
    private DestinationDeniedException bindingDenied(String host, InetAddress address, int port, boolean byName) {
        Verdict verdict = new Verdict(false, Reason.CREDENTIAL_UPSTREAM, address, address);
        return denied(verdict, host, address, port, byName);
    }

    /**
     * Refuses a request whose client address is not one of the source blocks of the credential it
     * authenticated with: counted in {@code destination.denied.credential_source} and logged.
     *
     * @param host the destination the request named, for the log
     * @param port its port, or -1
     */
    void sourceDenied(String host, int port) {
        record(Verdict.denied(Reason.CREDENTIAL_SOURCE), host, null, port);
    }

    /** {@return the binding of the credential the request this thread serves authenticated with, or null} */
    CredentialBinding bindingOrNone() {
        return log.bindingOrNone();
    }

    private static boolean unspecified(InetAddress address) {
        byte[] b = address.getAddress();
        return b.length == 4 ? b[0] == 0 : isZero(b);
    }

    private static boolean isZero(byte[] b) {
        for (byte x : b) {
            if (x != 0) return false;
        }
        return true;
    }

    /**
     * Whether the address and port are where the proxy itself listens: a port it listens on (TCP
     * or UDP, as the connection is), at any address of this host, whatever it is bound to. A
     * proxy bound to one address is still reached at the others by "this host" names, so a
     * connection to its port at any local address is refused.
     */
    private boolean listensOn(Verdict verdict, int port, boolean udp) {
        for (InetSocketAddress mine : (udp ? ownUdp : ownTcp).get()) {
            if (mine == null || mine.getAddress() == null || mine.getPort() != port) continue;
            InetAddress bound = mine.getAddress();
            if (isLocal(verdict.address()) || isLocal(verdict.judged()) || bound.equals(verdict.address())
                    || bound.equals(verdict.judged())) {
                return true;
            }
        }
        return false;
    }

    /** The addresses of this host's own name. Replaceable by tests. */
    volatile OwnName ownName = OwnName.HOST;

    /** Whether {@code address} is the wildcard, a loopback address, or one of this host's interfaces' or own name's. */
    private boolean isLocal(InetAddress address) {
        if (address == null) return false;
        if (address.isAnyLocalAddress() || address.isLoopbackAddress()) return true;
        LocalAddresses current = locals;
        long now = System.nanoTime();
        if (current.addresses().isEmpty() || now - current.takenNanos() > 5_000_000_000L) {
            // (The system lists the interfaces at once; the host's name is looked up elsewhere.)
            java.util.Set<InetAddress> found = new java.util.HashSet<>();
            try {
                java.util.Enumeration<java.net.NetworkInterface> interfaces = java.net.NetworkInterface.getNetworkInterfaces();
                while (interfaces != null && interfaces.hasMoreElements()) {
                    interfaces.nextElement().getInetAddresses().asIterator().forEachRemaining(found::add);
                }
            } catch (java.net.SocketException e) {
                // No list: only the wildcard and loopback are known to be this host's.
            }
            current = new LocalAddresses(now, java.util.Set.copyOf(found));
            locals = current;
        }
        return current.addresses().contains(address) || ownName.addresses().contains(address);
    }

    /**
     * Whether a request may go to {@code hostAndPort} as far as {@link #checkDestination} tells: its
     * name, port and an IP literal. Nothing is connected to for it, so a refusal is neither counted nor
     * logged; the request's own is, if it goes on.
     */
    boolean admits(String hostAndPort) {
        try {
            asking.run(() -> checkDestination(hostAndPort, false));
            return true;
        } catch (DestinationDeniedException e) {
            return false;
        }
    }

    /**
     * Whether what is open to {@code hostAndPort} at {@code remote} (null through a chained proxy, which resolves
     * it) might be opened now, by the settings the calling thread goes by. Neither counted nor logged.
     *
     * @param connect whether it is a {@code CONNECT}'s, whose ports and IP literals have rules of their own
     */
    boolean admits(String hostAndPort, InetSocketAddress remote, boolean connect, boolean udp) {
        try {
            asking.run(() -> {
                if (connect) checkConnectTarget(hostAndPort, udp);
                checkDestination(hostAndPort, remote == null, udp);
                String host = HostAndPort.parse(hostAndPort, 443).host();
                if (remote != null && udp) verifyDatagrams(remote, host);
                else if (remote != null) verifyConnect(remote, host);
            });
            return true;
        } catch (DestinationDeniedException | IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Judges the destination {@code hostAndPort} of a connection that may be handed to a chained
     * proxy, which resolves it itself: its name and, for an IP literal, its address.
     *
     * @param hostAndPort the destination, {@code host:port}
     * @param viaProxy whether a chained proxy is among the routes: an operator allowance is then
     *     logged here, as no address is judged later
     * @throws DestinationDeniedException if the destination is denied (counted and logged)
     */
    void checkDestination(String hostAndPort, boolean viaProxy) throws DestinationDeniedException {
        checkDestination(hostAndPort, viaProxy, false);
    }

    /** As {@link #checkDestination(String, boolean)}; {@code udp} for a destination that datagrams go to (CONNECT-UDP). */
    void checkDestination(String hostAndPort, boolean viaProxy, boolean udp) throws DestinationDeniedException {
        HostAndPort target;
        try {
            target = HostAndPort.parse(hostAndPort, 80);
        } catch (IllegalArgumentException e) {
            if (!active()) return;
            throw denied(new DestinationDeniedException(Verdict.denied(Reason.MALFORMED_HOST), "malformed destination"),
                    hostAndPort);
        }
        if (!active()) {
            // Nothing is judged but the proxy itself, by an address literal; then the credential's binding.
            InetAddress literal = DestinationPolicy.parseLiteral(target.host());
            if (literal != null) {
                InetSocketAddress at = new InetSocketAddress(literal, target.port());
                if (udp) verifyDatagrams(at, null);
                else verifyConnect(at, null);
            }
            bindingAdmit(target.host(), target.port(), viaProxy);
            return;
        }
        DestinationHost.Target admitted = admit(target.host(), target.port());
        for (InetAddress address : admitted.addresses()) {
            InetSocketAddress at = new InetSocketAddress(address, target.port());
            if (udp) verifyDatagrams(at, null);
            else verifyConnect(at, null);
        }
        // The credential's binding after the policy, so that it only narrows it (and the reason of a destination
        // that both refuse is the policy's); a route (a chained proxy that resolves the name itself) is no way round it.
        bindingAdmit(target.host(), target.port(), viaProxy);
        if (!viaProxy) return;
        if (admitted.literal() ? configuredFor(null, admitted.addresses().getFirst(), target.port()) != null
                : configuredFor(admitted.host(), null, target.port()) != null) {
            return;
        }
        Verdict verdict = admitted.literal()
                ? policy().check(null, admitted.addresses().getFirst(), currentAllowance())
                : policy().checkName(admitted.host());
        if (verdict.byAllowance()) allowedByAllowance(verdict, target.host(), target.port());
    }

    /**
     * Judges what a {@code CONNECT} (or, with {@code udp}, CONNECT-UDP) asks for before anything
     * is resolved: its port must be one the policy allows, and an IP literal is accepted only if
     * the policy allows IP literals or an allowance covers the address. Independent of whether
     * addresses are judged. Not for requests in absolute form, nor for the destinations the
     * operator configured.
     *
     * @param hostAndPort the target, {@code host:port}
     * @throws DestinationDeniedException if the target is refused (counted and logged); the client
     *     is answered {@code 403}
     */
    void checkConnectTarget(String hostAndPort, boolean udp) throws DestinationDeniedException {
        checkConnectTarget(hostAndPort, udp, true);
    }

    /**
     * As {@link #checkConnectTarget(String, boolean)}; {@code checkPort} false for a connection
     * whose port the operator chose (the transparent listener's) and whose host the client did:
     * only the IP-literal rule applies, to the SNI.
     */
    void checkConnectTarget(String hostAndPort, boolean udp, boolean checkPort) throws DestinationDeniedException {
        HostAndPort target;
        try {
            target = HostAndPort.parse(hostAndPort, 443);
        } catch (IllegalArgumentException e) {
            return; // not a target: the destination check refuses it
        }
        someones(target.host(), null, target.port());
        LiveSettings outbound = outbound();
        if (outbound != null && !udp) {
            DestinationHost.Target its;
            try {
                its = DestinationHost.canonicalize(target.host());
            } catch (DestinationDeniedException e) {
                return; // refused, and counted, by the destination check
            }
            if (its.ambiguous()) return; // (as well)
            if (!its.literal()) judgeName(outbound, its.host(), target.port(), true);
            for (InetAddress a : its.addresses()) judge(new InetSocketAddress(a, target.port()), null, false, Transport.CONNECT);
            return;
        }
        if (checkPort && !policy().allowsConnectPort(target.port(), udp)) {
            throw denied(Verdict.denied(Reason.CONNECT_PORT), target.host(), null, target.port());
        }
        DestinationHost.Target canonical;
        try {
            canonical = DestinationHost.canonicalize(target.host());
        } catch (DestinationDeniedException e) {
            return; // refused, and counted, by the destination check
        }
        if (!canonical.literal()) return;
        DestinationPolicy.Allowance allowance = currentAllowance();
        for (InetAddress address : canonical.addresses()) {
            if (!policy().allowsConnectLiteral(address, allowance)) {
                throw denied(Verdict.denied(Reason.CONNECT_IP_LITERAL), target.host(), null, target.port());
            }
        }
    }

    /** The failure of a request whose authority has user information (counted and logged). */
    org.microproxy.ProxyFailure userInfoFailure() {
        Verdict verdict = Verdict.denied(Reason.USERINFO);
        record(verdict, null, null, -1);
        return new org.microproxy.ProxyFailure.DestinationDenied(null, verdict);
    }

    /** The canonical name of {@code host}, or null when it is null, a literal or refused. */
    private static String canonicalName(String host) {
        if (host == null) return null;
        try {
            DestinationHost.Target target = DestinationHost.canonicalize(host);
            return target.literal() ? null : target.host();
        } catch (DestinationDeniedException e) {
            return null;
        }
    }

    // ---------------------------------------------------------------------------------------
    // Counting and logging
    // ---------------------------------------------------------------------------------------

    private DestinationDeniedException denied(DestinationDeniedException e, String host) {
        record(e.verdict(), host, null, -1);
        return e;
    }

    private DestinationDeniedException denied(Verdict verdict, String host, InetAddress address, int port) {
        return denied(verdict, host, address, port, false);
    }

    /**
     * A refusal. {@code byName}: the destination was a host name that resolved to the denied
     * address, so the client is answered as if the name had not resolved (the log and the stats
     * keep the real reason): it cannot tell internal names from unknown ones.
     */
    private DestinationDeniedException denied(Verdict verdict, String host, InetAddress address, int port, boolean byName) {
        String detail = "destination denied: " + verdict.reason().code();
        record(verdict, host, address, port);
        return new DestinationDeniedException(verdict, detail, byName);
    }

    /** Counts a refusal and logs it, in the request's own terms (the client, the credential) when one is being served. */
    private void record(Verdict verdict, String host, InetAddress address, int port) {
        if (standing().asked()) return;
        log.destinationDenied();
        stats.denied(verdict.reason());
        boolean credential = verdict.reason() == Reason.CREDENTIAL_SOURCE || verdict.reason() == Reason.CREDENTIAL_UPSTREAM;
        InetAddress shown = address != null ? address : verdict.address();
        String judged = verdict.address() != null && verdict.judged() != null && !verdict.judged().equals(verdict.address())
                ? verdict.judged().getHostAddress() : null;
        log.denied(credential ? DecisionLog.Kind.CREDENTIAL : DecisionLog.Kind.DESTINATION, verdict.reason().code(),
                host == null ? null : printable(host), shown == null ? null : upstream(shown, port), "judged_as", judged,
                "port", shown == null && port > 0 ? Integer.toString(port) : null);
    }

    private void allowedByAllowance(Verdict verdict, String host, int port) {
        stats.allowed(verdict.reason());
        log.allowed(DecisionLog.Kind.DESTINATION, verdict.reason().code(), printable(host),
                verdict.address() == null ? null : upstream(verdict.address(), port),
                verdict.reason() == Reason.ALLOWED_BY_EXCHANGE);
    }

    /** {@code address:port} ({@code [address]:port} for IPv6), or just the address when the port is not known. */
    static String upstream(InetAddress address, int port) {
        return DecisionLog.address(new InetSocketAddress(address, Math.max(port, 0)));
    }

    /** {@code host} as a client sent it, safe to log: no control characters, and no user information. */
    static String printable(String host) {
        if (host == null) return "-";
        int at = host.lastIndexOf('@');
        String s = at >= 0 ? host.substring(at + 1) : host;
        StringBuilder b = new StringBuilder(Math.min(s.length(), 128));
        for (int i = 0; i < s.length() && b.length() < 128; i++) {
            char c = s.charAt(i);
            b.append(c < ' ' || c == 0x7f ? '?' : c);
        }
        return b.toString().toLowerCase(Locale.ROOT);
    }
}
