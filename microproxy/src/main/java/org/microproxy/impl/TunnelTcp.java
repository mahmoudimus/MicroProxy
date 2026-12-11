package org.microproxy.impl;

import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import org.microproxy.AgentOptions;
import org.microproxy.ReverseProxyMode;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpRequest;

/**
 * The TCP an agent's tunnels carry ({@link AgentOptions#tcpPorts()}): a {@code CONNECT} stream
 * from the relay reaches one of {@link #ports} of {@link #host}, and nothing else.
 *
 * <p>The relay does not know the agent's host, so it names the backend instead: {@code CONNECT
 * <backend>:<port>}. {@link #resolve} turns that into {@code <host>:<port>} before the agent's
 * authentication and filters see the request, as a reverse proxy points its requests at its
 * upstream ({@code reverseProxyTarget}). {@link #allows} then decides on the target the request
 * names after its filters: the host compared as text, ignoring case (no name is resolved, so
 * {@code 127.0.0.1} is not {@code localhost}, nor is {@code localhost.}), and a port that must be
 * given and listed.
 *
 * <p>Immutable and thread-safe.
 */
final class TunnelTcp {

    private final String backend;
    private final String host;
    private final Set<Integer> ports;

    /**
     * @param backend the agent's backend, the host the relay names
     * @param host the host the ports are opened on, an IPv6 literal without brackets
     * @param ports the ports allowed; empty for none
     */
    TunnelTcp(String backend, String host, Set<Integer> ports) {
        this.backend = Objects.requireNonNull(backend, "backend");
        this.host = Objects.requireNonNull(host, "host");
        this.ports = Set.copyOf(ports);
    }

    /**
     * An agent's TCP: its {@link AgentOptions#tcpHost()}, else the host of {@code target}, the
     * agent's server's reverse proxy upstream.
     */
    static TunnelTcp of(AgentOptions options, ReverseProxyMode target) {
        // (Starting checks that an agent has a target.)
        String host = options.tcpHost() != null ? options.tcpHost()
                : Objects.requireNonNull(target, "the agent's target").host();
        return new TunnelTcp(options.backend(), host, options.tcpPorts());
    }

    /** {@return the host the ports are opened on} */
    String host() {
        return host;
    }

    /**
     * Points a {@code CONNECT} that names the backend ({@code <backend>:<port>}, as the relay
     * sends it) at {@code <host>:<port>}, its {@code Host} too; leaves any other as it is, for
     * {@link #allows} to judge.
     */
    void resolve(HttpRequest connect) {
        HostAndPort named = parse(connect.uri());
        if (named == null || !named.host().toLowerCase(Locale.ROOT).equals(backend)) return;
        String target = new HostAndPort(host, named.port()).toString();
        connect.setUri(target);
        connect.headers().set(HttpHeaderNames.HOST, target);
    }

    /**
     * Whether a {@code CONNECT} to {@code authority} may leave the agent: {@code host:port} with
     * the agent's host (as text, ignoring case; an IPv6 literal in brackets) and a listed port.
     */
    boolean allows(String authority) {
        HostAndPort target = parse(authority);
        return target != null && target.host().equalsIgnoreCase(host) && ports.contains(target.port());
    }

    /** {@code authority} as {@code host:port}, or null when it is malformed or has no port. */
    private static HostAndPort parse(String authority) {
        try {
            // (No default port: one must be given.)
            return HostAndPort.parse(authority, 0);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    @Override
    public String toString() {
        return "TunnelTcp[backend=" + backend + ", host=" + host + ", ports=" + ports + "]";
    }
}
