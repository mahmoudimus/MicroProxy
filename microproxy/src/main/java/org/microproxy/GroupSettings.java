package org.microproxy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.microproxy.impl.GroupNames;

/**
 * What a {@link Group} has: the names and servers that the operator assigned to it, and where its requests go. Checked as
 * it is built, so whatever a group itself has a say in stays within what is assigned to it.
 *
 * <p><b>This may change</b> until a release serves both directions: no proxy starts with {@link GroupDirection#OUTBOUND} yet.
 *
 * <p>Immutable. {@link #toString()} has no value but the names.
 */
public final class GroupSettings {

    /** Whether a group is served. */
    public enum State {
        /** Its requests are served. */
        ACTIVE,
        /** Its requests are refused, its connections ended. What is assigned to it stays its own. */
        SEALED
    }

    private final Group group;
    private final State state;
    private final Set<String> serverNames;
    private final Map<String, List<String>> servers;
    private final Set<String> shared;
    private final ReverseRoutes routes;
    private final DestinationPolicy.Scope destinations;

    private GroupSettings(Builder b) {
        this.group = b.group;
        this.state = b.state;
        this.serverNames = java.util.Collections.unmodifiableSet(new LinkedHashSet<>(b.serverNames));
        this.servers = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(b.servers));
        this.shared = Set.copyOf(b.shared);
        this.routes = b.routes;
        this.destinations = b.destinations;
        GroupSettings from = b.from;
        boolean checked = from != null && routes == from.routes && serverNames.equals(from.serverNames)
                && servers.keySet().equals(from.servers.keySet());
        if (routes != null && !checked) GroupNames.checkRoutes(this, routes);
    }

    /**
     * Starts the settings of a group, which is active and has nothing yet.
     *
     * @param group the group
     * @return a builder
     */
    public static Builder builder(Group group) {
        return new Builder(group);
    }

    /** {@return whose settings these are} */
    public Group group() {
        return group;
    }

    /** {@return whether the group is served} */
    public State state() {
        return state;
    }

    /**
     * {@return the server names assigned to the group, as they are compared: in lower-case ASCII, without a final dot;
     * {@code *.example.com} is all names under {@code example.com}, but not that one}
     */
    public Set<String> serverNames() {
        return serverNames;
    }

    /** {@return the servers assigned to the group, as {@code host:port} the way they are compared; an IPv6 address is in brackets} */
    public Set<String> servers() {
        return servers.keySet();
    }

    /**
     * {@return the internal addresses that each of {@link #servers} may have when its name is looked up, as CIDR blocks; an
     * empty list for none. Whoever answers for a name in DNS could else lead the proxy to any server inside. The addresses of
     * instance metadata services stay refused, those within a block too}
     */
    public Map<String, List<String>> serverRanges() {
        return servers;
    }

    /**
     * {@return those of {@link #servers} whose addresses the group shares: another group's server that is shared too may have
     * the same. What is written for one is refused to all others else}
     */
    public Set<String> sharedServers() {
        return shared;
    }

    /** {@return a builder with these settings, to change some of them} */
    public Builder toBuilder() {
        Builder b = new Builder(group);
        b.from = this;
        b.state = state;
        b.serverNames.addAll(serverNames);
        b.servers.putAll(servers);
        b.shared.addAll(shared);
        b.routes = routes;
        b.destinations = destinations;
        return b;
    }

    /** {@return where requests to the group's names go: to its own servers only; empty for nowhere} */
    public Optional<ReverseRoutes> routes() {
        return Optional.ofNullable(routes);
    }

    /**
     * {@return what the group's clients may reach outside; empty for nothing. It only narrows what the proxy's {@link
     * DestinationPolicy} allows}
     */
    public Optional<DestinationPolicy.Scope> destinations() {
        return Optional.ofNullable(destinations);
    }

    /**
     * Whether a server name is assigned to the group.
     *
     * @param name the name, in any case, perhaps with a final dot; an international one as its A-label
     *     ({@code xn--...}), as TLS has it
     * @return whether it is; false for what is no name
     */
    public boolean hasServerName(String name) {
        String asked = GroupNames.asked(name);
        return asked != null && serverNames.stream().anyMatch(n -> GroupNames.covers(n, asked));
    }

    /**
     * Whether a server is assigned to the group, by its name or address as written: nothing is looked up.
     *
     * @param host the host, an IPv6 address without brackets
     * @param port the port
     * @return whether it is
     */
    public boolean hasServer(String host, int port) {
        String asked = GroupNames.serverOrNull(host, port);
        return asked != null && servers.containsKey(asked);
    }

    /**
     * Whether an address is written for a server of the group: it is the server, or in one of the blocks after its name.
     *
     * @param host the server's host, an IPv6 address without brackets
     * @param port its port
     * @param address the address; an IPv6 one that stands for an IPv4 address ({@code ::ffff:10.0.0.5}) is that one
     * @return whether it is; false for a server that is not assigned to the group
     */
    public boolean hasAddress(String host, int port, java.net.InetAddress address) {
        String asked = GroupNames.serverOrNull(host, port);
        List<String> ranges = asked == null ? null : servers.get(asked);
        if (ranges == null) return false;
        byte[] judged = DestinationPolicy.permitAll().check(address).judged().getAddress();
        java.net.InetAddress literal = DestinationPolicy.parseLiteral(host);
        if (literal != null) return java.util.Arrays.equals(DestinationPolicy.permitAll().check(literal).judged().getAddress(), judged);
        return DestinationPolicy.Allowance.of(ranges).containsBytes(judged);
    }

    @Override
    public String toString() {
        return "GroupSettings[" + group + ", " + state + "]";
    }

    /** Builds {@link GroupSettings}. */
    public static final class Builder {
        private final Group group;
        /** Whose routes need no second check if nothing that it depends on is another. */
        private GroupSettings from;
        private State state = State.ACTIVE;
        private final Set<String> serverNames = new LinkedHashSet<>();
        private final Map<String, List<String>> servers = new LinkedHashMap<>();
        private final Set<String> shared = new LinkedHashSet<>();
        private ReverseRoutes routes;
        private DestinationPolicy.Scope destinations;

        private Builder(Group group) {
            this.group = Objects.requireNonNull(group, "group");
        }

        /**
         * Sets whether the group is served.
         *
         * @param state active, unless given
         * @return this builder
         */
        public Builder state(State state) {
            this.state = Objects.requireNonNull(state, "state");
            return this;
        }

        /**
         * Assigns server names to the group.
         *
         * @param names names, or {@code *.example.com} for all names under one; one that is not ASCII is taken as its
         *     A-label
         * @return this builder
         * @throws IllegalArgumentException if one is not a name, or is there already
         */
        public Builder serverNames(String... names) {
            Set<String> all = new LinkedHashSet<>(serverNames);
            for (int i = 0; i < names.length; i++) {
                if (!all.add(GroupNames.serverName(names[i], "server name " + (i + 1)))) {
                    throw new IllegalArgumentException("server name " + (i + 1) + " is there twice");
                }
            }
            serverNames.addAll(all);
            return this;
        }

        /**
         * Assigns servers to the group. No other group reaches them through the proxy.
         *
         * <p>A server with an internal address is written with that address, or its name is followed by the internal
         * addresses it may have: {@code app.internal:8080 10.0.0.0/16 fd12::/16}. That goes for {@code localhost} as for any
         * other name. An address of an instance metadata service or the proxy's own is refused within a range too.
         *
         * <p>Two groups have no address on the same port in common, or {@link Groups#of} refuses them: who answers for a name in
         * DNS could lead it to the other's server. If that is meant, as both are behind one ingress, both end with {@code
         * shared}: {@code app.internal:8080 10.0.0.0/16 shared}.
         *
         * @param servers servers as {@code host:port}, an IPv6 address in brackets; after a name, addresses and CIDR blocks
         *     with white space before each, and {@code shared} at the end if it is
         * @return this builder
         * @throws IllegalArgumentException if one is not a server, is there already, or shares no address
         */
        public Builder servers(String... servers) {
            Map<String, List<String>> all = new LinkedHashMap<>(this.servers);
            Set<String> both = new LinkedHashSet<>(this.shared);
            for (int i = 0; i < servers.length; i++) {
                String what = "server " + (i + 1);
                String[] words = servers[i].strip().split("\\s+");
                String server = GroupNames.server(words[0], what);
                java.net.InetAddress address = DestinationPolicy.parseLiteral(
                        server.substring(0, server.lastIndexOf(':')).replaceAll("[\\[\\]]", ""));
                String problem = address == null ? null : DestinationPolicy.serverProblem(address);
                if (problem != null) throw new IllegalArgumentException(what + " is " + problem);
                List<String> ranges = new ArrayList<>();
                boolean isShared = words.length > 1 && words[words.length - 1].equalsIgnoreCase("shared");
                for (int k = 1; k < words.length - (isShared ? 1 : 0); k++) {
                    String range = DestinationPolicy.internalRange(words[k]);
                    if (range == null) {
                        throw new IllegalArgumentException(what + " is followed by something that is not a block of internal"
                                + " addresses (10.1.0.0/16, fd12::/16; no public address in it, nor a bit set after the prefix)");
                    }
                    if (!ranges.contains(range)) ranges.add(range);
                }
                if (!ranges.isEmpty() && address != null) {
                    throw new IllegalArgumentException(what + " is an address, which has no others after it");
                }
                if (isShared && address == null && ranges.isEmpty()) {
                    throw new IllegalArgumentException(what + " is a name without internal addresses, which has nothing to share");
                }
                if (isShared) both.add(server);
                if (all.putIfAbsent(server, List.copyOf(ranges)) != null) {
                    throw new IllegalArgumentException(what + " is there twice");
                }
            }
            this.servers.putAll(all);
            this.shared.addAll(both);
            return this;
        }

        /**
         * Sets where requests to the group's names go. Not every option of a route or a cluster is there for a group:
         * {@link #build} says which one it does not take.
         *
         * @param routes the routes, or null for none
         * @return this builder
         */
        public Builder routes(ReverseRoutes routes) {
            this.routes = routes;
            return this;
        }

        /**
         * Sets what the group's clients may reach outside. The proxy's own {@link DestinationPolicy} judges each of
         * them too, and nothing here allows what that denies.
         *
         * @param hosts host names, {@code *.example.com} for all names under one, addresses and CIDR blocks; none for
         *     nothing
         * @param ports ports and ranges ({@code 8000-8100}); 443 if there are none
         * @return this builder
         * @throws IllegalArgumentException if one is none of these
         */
        public Builder destinations(List<String> hosts, List<String> ports) {
            List<String> named = new ArrayList<>();
            for (int i = 0; i < hosts.size(); i++) {
                String h = hosts.get(i);
                if (h.isBlank()) continue;
                named.add(h);
                // (Each alone, to say which one it is, and not what it says: that may be a URL with a password.)
                if (!valid(List.of(h), List.of())) {
                    throw new IllegalArgumentException("destination " + (i + 1) + " is not a host name (*.example.com for all under"
                            + " one), an address or a CIDR block, IPv6 without brackets");
                }
            }
            List<String> on = new ArrayList<>();
            for (int i = 0; i < ports.size(); i++) {
                String p = ports.get(i);
                if (p.isBlank()) continue;
                on.add(p);
                if (!valid(List.of(), List.of(p))) {
                    throw new IllegalArgumentException("destination port " + (i + 1) + " is not a port or a range (8000-8100)");
                }
            }
            // (A scope without hosts is one for all hosts.)
            this.destinations = named.isEmpty() ? null
                    : DestinationPolicy.Scope.of(named, on.isEmpty() ? List.of("443") : on);
            return this;
        }

        private static boolean valid(List<String> hosts, List<String> ports) {
            try {
                DestinationPolicy.Scope.of(hosts, ports);
                return true;
            } catch (IllegalArgumentException e) {
                return false;
            }
        }

        /**
         * Sets what the group's clients may reach outside, as another group's settings have it.
         *
         * @param destinations the destinations, or null for nothing
         * @return this builder
         * @throws IllegalArgumentException if they are every host
         */
        public Builder destinations(DestinationPolicy.Scope destinations) {
            if (destinations != null && !destinations.hasHosts() && !destinations.hasAddresses()) {
                throw new IllegalArgumentException("a group's destinations name hosts or addresses");
            }
            this.destinations = destinations;
            return this;
        }

        /**
         * Builds the settings.
         *
         * @return the settings
         * @throws IllegalArgumentException if a route goes to a server, or is for a name, that is not assigned to the
         *     group, or has an option that groups do not have
         */
        public GroupSettings build() {
            return new GroupSettings(this);
        }
    }
}
