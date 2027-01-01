package org.microproxy.impl;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.microproxy.DestinationPolicy;
import org.microproxy.Group;
import org.microproxy.GroupSettings;
import org.microproxy.Groups;

/**
 * The addresses that the operator wrote for the groups' servers, by port. Nothing is looked up: whoever answers for a name in
 * DNS has no say in whose an address is.
 */
final class GroupPlaces {

    /** A block of addresses, or a single one, on a port; what is not in the block is zero. */
    private record Block(int port, int bits, String network) {
        static Block of(byte[] address, int port, int bits) {
            byte[] network = address.clone();
            for (int i = 0; i < network.length; i++) {
                int kept = Math.max(0, Math.min(8, bits - 8 * i));
                network[i] &= (byte) (0xff00 >> kept);
            }
            return new Block(port, bits, java.util.HexFormat.of().formatHex(network));
        }
    }

    /** One that the operator wrote: for which server of which group. */
    private record Written(byte[] address, int bits, int port, Group group, String server, boolean shared) {

        /** IPv4 before IPv6, by port, and each block before those within it. */
        static int compare(Written a, Written b) {
            int c = Integer.compare(a.address.length, b.address.length);
            if (c == 0) c = Integer.compare(a.port, b.port);
            if (c == 0) c = Arrays.compareUnsigned(a.address, b.address);
            return c != 0 ? c : Integer.compare(a.bits, b.bits);
        }

        boolean holds(Written other) {
            return address.length == other.address.length && port == other.port && bits <= other.bits
                    && Block.of(other.address, port, bits).equals(Block.of(address, port, bits));
        }
    }

    /** A block with those around it: of which groups, as far as that matters to one within. */
    private record Around(Written block, Written one, Written ofAnother, Written alone) {

        /** @param outer what is around {@code w}; null for nothing */
        static Around of(Around outer, Written w) {
            if (outer == null) return new Around(w, w, null, w.shared() ? null : w);
            return new Around(w, outer.one, outer.ofAnother != null ? outer.ofAnother
                    : w.group().equals(outer.one.group()) ? null : w, outer.alone != null ? outer.alone : w.shared() ? null : w);
        }

        /** One of another group around {@code w}, or that is the same, which is not shared, or which {@code w} does not share; else null. */
        Written against(Written w) {
            // (All that is not shared is one group's, or it would have been refused.)
            if (alone != null && !alone.group().equals(w.group())) return alone;
            if (w.shared()) return null;
            return one.group().equals(w.group()) ? ofAnother : one;
        }
    }

    private final Map<Block, Map<Group, Boolean>> blocks = new HashMap<>();
    /** The lengths of the prefixes there are, for IPv4 and for IPv6. */
    private final Set<Integer> bits4 = new TreeSet<>();
    private final Set<Integer> bits6 = new TreeSet<>();

    /**
     * @param groups the groups
     * @throws IllegalArgumentException if an address and port that is written for one of them is for another too, and not both
     *     say that it is shared
     */
    GroupPlaces(Collection<GroupSettings> groups) {
        List<Written> all = new ArrayList<>();
        for (GroupSettings g : groups) {
            g.serverRanges().forEach((server, ranges) -> {
                int colon = server.lastIndexOf(':');
                int port = Integer.parseInt(server.substring(colon + 1));
                boolean shared = g.sharedServers().contains(server);
                InetAddress its = DestinationPolicy.parseLiteral(server.substring(0, colon).replaceAll("[\\[\\]]", ""));
                if (its != null) {
                    byte[] address = judged(its);
                    all.add(new Written(address, 8 * address.length, port, g.group(), server, shared));
                }
                for (String range : ranges) {
                    int slash = range.indexOf('/');
                    all.add(new Written(DestinationPolicy.parseLiteral(range.substring(0, slash)).getAddress(),
                            Integer.parseInt(range.substring(slash + 1)), port, g.group(), server, shared));
                }
            });
        }
        check(all);
        for (Written w : all) {
            (w.address().length == 4 ? bits4 : bits6).add(w.bits());
            // (A group shares an address if all that it has there say so.)
            blocks.computeIfAbsent(Block.of(w.address(), w.port(), w.bits()), b -> new HashMap<>()).merge(w.group(), w.shared(), Boolean::logicalAnd);
        }
    }

    /** Two blocks are apart, or one is within the other: sorted, those around each are the ones before it that are still open. */
    private static void check(List<Written> all) {
        all.sort(Written::compare);
        java.util.ArrayDeque<Around> open = new java.util.ArrayDeque<>();
        for (Written w : all) {
            while (!open.isEmpty() && !open.peek().block().holds(w)) open.pop();
            Written other = open.isEmpty() ? null : open.peek().against(w);
            if (other != null) {
                throw new IllegalArgumentException("group." + other.group() + ".servers has " + other.server() + " and group." + w.group()
                        + ".servers has " + w.server() + " with an address in common: if that is meant, both say shared after it");
            }
            open.push(Around.of(open.peek(), w));
        }
    }

    /** As the policy for destinations judges it: an IPv6 form of an IPv4 address is that one. */
    private static byte[] judged(InetAddress address) {
        return DestinationPolicy.permitAll().check(address).judged().getAddress();
    }

    /** Whom the operator wrote {@code address} for. */
    Set<Groups.Owner> owners(InetAddress address, int port) {
        byte[] at = judged(address);
        Map<Group, Boolean> owners = new LinkedHashMap<>();
        for (int bits : at.length == 4 ? bits4 : bits6) {
            Map<Group, Boolean> its = blocks.get(Block.of(at, port, bits));
            if (its != null) its.forEach((group, shared) -> owners.merge(group, shared, Boolean::logicalAnd));
        }
        Set<Groups.Owner> all = new java.util.LinkedHashSet<>();
        owners.forEach((group, shared) -> all.add(new Groups.Owner(group, shared)));
        return java.util.Collections.unmodifiableSet(all);
    }
}
