package org.microproxy.impl;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

/**
 * The tests' JVM resolver: the built-in one, which notes every name it is asked for while a test records
 * ({@link #record}), so that a test can say that nothing was looked up.
 */
public final class RecordingResolverProvider extends InetAddressResolverProvider {

    private static volatile List<String> sink;

    /** Starts noting lookups, returning the list they go to; call {@link #stop} when done. */
    public static List<String> record() {
        List<String> l = new CopyOnWriteArrayList<>();
        sink = l;
        return l;
    }

    /** Stops noting lookups. */
    public static void stop() {
        sink = null;
    }

    @Override
    public InetAddressResolver get(Configuration configuration) {
        InetAddressResolver builtin = configuration.builtinResolver();
        return new InetAddressResolver() {
            @Override
            public Stream<InetAddress> lookupByName(String host, LookupPolicy policy) throws UnknownHostException {
                List<String> l = sink;
                if (l != null) l.add(host);
                return builtin.lookupByName(host, policy);
            }

            @Override
            public String lookupByAddress(byte[] addr) throws UnknownHostException {
                return builtin.lookupByAddress(addr);
            }
        };
    }

    @Override
    public String name() {
        return "recording";
    }
}
