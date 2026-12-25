package org.microproxy.impl;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import org.microproxy.DestinationPolicy;
import org.microproxy.DestinationPolicy.Reason;
import org.microproxy.DestinationPolicy.Verdict;
import org.microproxy.CredentialBinding;
import org.microproxy.HostResolver;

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
    private volatile java.util.function.Supplier<LiveSettings> inUse;
    private final ProtocolStats.DestinationStats stats;
    /** The TCP and UDP addresses the proxy itself listens on, asked when judging a connection (they are bound after the guard is made). */
    private volatile java.util.function.Supplier<java.util.List<InetSocketAddress>> ownTcp = java.util.List::of;
    private volatile java.util.function.Supplier<java.util.List<InetSocketAddress>> ownUdp = java.util.List::of;
    /** What a final check is of: a TCP connection or UDP datagrams (the proxy's own ports differ), or only the policy. */
    private enum Transport { NONE, TCP, UDP }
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

    /** A scope in which the calling thread connects to a destination the operator configured; close it to leave. */
    interface Scope extends AutoCloseable {
        /** No scope: nothing is exempt. */
        Scope NONE = () -> {};

        @Override
        void close();
    }

    /** The configured destination the calling thread is connecting to for the operator, if any (see {@link #operator}). */
    private final ThreadLocal<Configured> operatorScope = new ThreadLocal<>();
    private final java.util.Set<Configured> warned = new java.util.HashSet<>();
    /** Set while the calling thread resolves the address of a chained proxy: the operator's route, which no client's binding is about. */
    private final ThreadLocal<Boolean> routeHop = new ThreadLocal<>();
    /** The destination of an {@link #operator} scope, whatever the policy: whose name is the configuration's own. */
    private final ThreadLocal<Configured> asWritten = new ThreadLocal<>();
    /** Set while the calling thread only asks ({@link #admits}). */
    private final ThreadLocal<Boolean> asked = new ThreadLocal<>();
    /** Extra CIDR blocks granted to the calling thread's exchange ({@link org.microproxy.HttpFilters#destinationAllowance()}). */
    private final ThreadLocal<DestinationPolicy.Allowance> exchangeAllowance = new ThreadLocal<>();

    /**
     * Opens a scope in which the calling thread's exchange has {@code extra} CIDR blocks beyond the
     * policy's bootstrap allowances. {@code null} or {@link DestinationPolicy.Allowance#NONE}
     * clears any enclosing allowance for the duration of the scope, so an exchange inside an
     * intercepted session never inherits the outer {@code CONNECT}'s allowance.
     */
    Scope allowance(DestinationPolicy.Allowance extra) {
        DestinationPolicy.Allowance next = extra == null || extra.isEmpty() ? null : extra;
        DestinationPolicy.Allowance previous = exchangeAllowance.get();
        if (next == null && previous == null) return Scope.NONE;
        if (next == null) exchangeAllowance.remove();
        else exchangeAllowance.set(next);
        return () -> {
            if (previous == null) exchangeAllowance.remove();
            else exchangeAllowance.set(previous);
        };
    }

    /** Until it is closed the calling thread connects for nobody in particular: with no allowance, and to nothing of the operator's. */
    Scope nobodys() {
        DestinationPolicy.Allowance allowance = exchangeAllowance.get();
        Configured operator = operatorScope.get();
        Boolean hop = routeHop.get();
        exchangeAllowance.remove();
        operatorScope.remove();
        routeHop.remove();
        return () -> {
            if (allowance != null) exchangeAllowance.set(allowance);
            if (operator != null) operatorScope.set(operator);
            if (hop != null) routeHop.set(hop);
        };
    }

    private DestinationPolicy.Allowance currentAllowance() {
        return exchangeAllowance.get();
    }

    /**
     * A scope in which the calling thread resolves and judges the address of a chained proxy, the
     * operator's choice of route: the policy applies, but a credential's binding, which is about the
     * destination the client asked for, does not.
     */
    Scope chainedProxyHop() {
        Boolean previous = routeHop.get();
        routeHop.set(Boolean.TRUE);
        return () -> {
            if (previous == null) routeHop.remove();
            else routeHop.set(previous);
        };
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
     * itself: only the code that connects to the operator's own destination does, inside an
     * {@link #operator} scope. A destination that a client, a filter or a script chooses is never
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
        if (configured.contains(entry)) return true;
        LiveSettings by = settings();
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
     * Opens a scope in which the calling thread connects to {@code address:port}, an address that
     * {@code name}, a strict DNS cluster's endpoint, was looked up to, for the operator; a name
     * that was not {@linkplain #operatorConfigured registered} on that port gets no scope. In it
     * exactly that address and port are judged as the operator's own destination ({@link
     * DestinationPolicy#checkConfigured}: no allowance needed, instance metadata stays refused),
     * except that the denylist applies: the operator named the name, not what it answers.
     *
     * @param address an IP literal
     */
    Scope member(String name, String address, int port) {
        Configured entry = entryFor(name, port);
        InetAddress literal = DestinationPolicy.parseLiteral(address);
        if (entry == null || literal == null || !active() || !isConfigured(entry)) return Scope.NONE;
        Configured previous = operatorScope.get();
        operatorScope.set(new Configured(null, literal, port, true));
        return () -> {
            if (previous == null) operatorScope.remove();
            else operatorScope.set(previous);
        };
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
        try (Scope own = member(name, remote.getAddress().getHostAddress(), remote.getPort())) {
            judge(remote, null, false, Transport.TCP);
        }
    }

    /** The verdict on {@code address} of the configured destination {@code c}. */
    private Verdict configuredVerdict(Configured c, InetAddress address) {
        Verdict v = policy().checkConfigured(address);
        if (c.looked() && v.allowed() && policy().hasDenylist()) {
            Verdict listed = policy().check(null, address);
            if (listed.reason() == Reason.OWN_PLATFORM) return listed;
        }
        return v;
    }

    /**
     * Opens a scope in which the calling thread connects to {@code host:port}, a destination the
     * operator configured, for the operator: the reverse proxy's upstream, an agent's target, the
     * mirror's own copy, a chained proxy of an {@code UpstreamProxyManager}, a health check; one
     * that was not {@linkplain #operatorConfigured registered} gets no scope. In it
     * exactly that host and port are judged as configured ({@link DestinationPolicy#checkConfigured}:
     * no allowance needed, the denylist does not apply, instance metadata stays refused). Nothing
     * else is exempt, on this thread or any other.
     */
    Scope operator(String host, int port) {
        Configured entry = entryFor(host, port);
        // (Only a destination the operator configured can be one: the health check or the mirror's copy of any other is judged.)
        if (entry == null || !isConfigured(entry)) return Scope.NONE;
        Configured before = asWritten.get();
        asWritten.set(entry);
        Scope written = () -> {
            if (before == null) asWritten.remove();
            else asWritten.set(before);
        };
        if (!active()) return written;
        warnIfListed(entry, host);
        Configured previous = operatorScope.get();
        operatorScope.set(entry);
        return () -> {
            if (previous == null) operatorScope.remove();
            else operatorScope.set(previous);
            written.close();
        };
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
        Configured c = asWritten.get();
        return c != null && c.port() == port && c.name() != null && c.name().equalsIgnoreCase(name);
    }

    private Configured configuredFor(String name, InetAddress address, int port) {
        Configured c = operatorScope.get();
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
    void listensOn(java.util.function.Supplier<java.util.List<InetSocketAddress>> tcp) {
        this.ownTcp = tcp;
    }

    /** As {@link #listensOn(java.util.function.Supplier)}, with the UDP addresses (HTTP/3, transparent QUIC) too. */
    void listensOn(java.util.function.Supplier<java.util.List<InetSocketAddress>> tcp,
            java.util.function.Supplier<java.util.List<InetSocketAddress>> udp) {
        this.ownTcp = tcp;
        this.ownUdp = udp;
    }

    /** Has the policy be that of the settings the calling thread's request goes by, or else of those in use. */
    void follow(java.util.function.Supplier<LiveSettings> inUse) {
        this.inUse = inUse;
    }

    /** {@return the policy enforced: that of the calling thread's request, if it serves one} */
    DestinationPolicy policy() {
        LiveSettings by = settings();
        return by == null ? fixed : by.destinations;
    }

    /** The settings the calling thread goes by; null before the proxy has any. */
    private LiveSettings settings() {
        java.util.function.Supplier<LiveSettings> now = inUse;
        if (now == null) return null;
        LiveSettings by = log.live();
        return by != null ? by : now.get();
    }

    /** {@return whether anything is judged: false for a policy that permits all} */
    boolean active() {
        DestinationPolicy policy = policy();
        // (A denylist is judged even when everything else is permitted.)
        return !policy.permitsAll() || policy.hasDenylist();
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
     * {@return opens, on a new thread, the scopes the calling thread is in (its exchange's allowance,
     * the operator's destination, the credential's binding), so that addresses are judged there as here}
     */
    java.util.function.Supplier<Scope> carry() {
        Configured operator = operatorScope.get();
        Boolean hop = routeHop.get();
        DestinationPolicy.Allowance allowance = exchangeAllowance.get();
        java.util.function.Supplier<DecisionLog.Scope> request = log.carry();
        return () -> {
            if (operator != null) operatorScope.set(operator);
            if (hop != null) routeHop.set(hop);
            if (allowance != null) exchangeAllowance.set(allowance);
            DecisionLog.Scope serving = request.get();
            return () -> {
                serving.close();
                exchangeAllowance.remove();
                routeHop.remove();
                operatorScope.remove();
            };
        };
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
        DestinationHost.Target target;
        try {
            target = DestinationHost.canonicalize(host);
        } catch (DestinationDeniedException e) {
            throw denied(e, host);
        }
        if (target.literal()) {
            DestinationPolicy.Allowance allowance = currentAllowance();
            for (InetAddress address : target.addresses()) {
                Configured match = target.ambiguous() ? null : configuredFor(null, address, port);
                Verdict verdict = match != null ? configuredVerdict(match, address) : policy().check(null, address, allowance);
                if (verdict.denied()) throw denied(verdict, target.host(), address, port);
            }
            if (target.ambiguous()) {
                Verdict verdict = new Verdict(false, Reason.NON_CANONICAL_ADDRESS, target.addresses().getFirst(),
                        target.addresses().getFirst());
                throw denied(verdict, host, target.addresses().getFirst(), port);
            }
        } else if (configuredFor(target.host(), null, port) == null) {
            Verdict verdict = policy().checkName(target.host());
            if (verdict.denied()) throw denied(verdict, target.host(), null, port);
        }
        return target;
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
        if (match == null && routeHop.get() == null) {
            CredentialBinding binding = log.binding();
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
        CredentialBinding binding = log.binding();
        if (binding == null) return;
        DestinationPolicy.Scope upstream = binding.upstream();
        if (upstream.isAny()) return;
        // (Where the operator chose the destination, no client's binding applies: see judge.)
        if (operatorScope.get() != null || routeHop.get() != null) return;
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
    CredentialBinding binding() {
        return log.binding();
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
        asked.set(Boolean.TRUE);
        try {
            checkDestination(hostAndPort, false);
            return true;
        } catch (DestinationDeniedException e) {
            return false;
        } finally {
            asked.remove();
        }
    }

    /**
     * Whether what is open to {@code hostAndPort} at {@code remote} (null through a chained proxy, which resolves
     * it) might be opened now, by the settings of the calling thread's scope. Neither counted nor logged.
     *
     * @param connect whether it is a {@code CONNECT}'s, whose ports and IP literals have rules of their own
     */
    boolean admits(String hostAndPort, InetSocketAddress remote, boolean connect, boolean udp) {
        asked.set(Boolean.TRUE);
        try {
            if (connect) checkConnectTarget(hostAndPort, udp);
            checkDestination(hostAndPort, remote == null, udp);
            String host = HostAndPort.parse(hostAndPort, 443).host();
            if (remote != null && udp) verifyDatagrams(remote, host);
            else if (remote != null) verifyConnect(remote, host);
            return true;
        } catch (DestinationDeniedException | IllegalArgumentException e) {
            return false;
        } finally {
            asked.remove();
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
        if (asked.get() != null) return;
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
