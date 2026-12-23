package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.LongSupplier;
import org.microproxy.DefaultHostResolver;
import org.microproxy.DestinationPolicy;
import org.microproxy.HostResolver;

/**
 * The proxy's resolver, whose lookups for an exchange end at its duration limit ({@link #within}).
 * The JDK's lookup cannot be cut short, so one under a limit runs on a thread of its own, which the
 * exchange stops waiting for: interrupted then, it ends at once if its resolver heeds that, else
 * when the lookup does. Without a limit a lookup runs on the caller's thread.
 *
 * <p>Only the JDK's own resolver is known to look nothing up for an address: any other is asked on
 * that thread for one too.
 *
 * <p>It is behind the destination guard, whose scopes are the calling thread's: only the lookup
 * itself runs elsewhere.
 */
final class TimedLookups implements HostResolver {

    private final HostResolver resolver;
    /** How long the calling thread's lookups may take, in nanoseconds, asked as each begins; unset for no limit. */
    private final ThreadLocal<LongSupplier> limit = new ThreadLocal<>();

    TimedLookups(HostResolver resolver) {
        this.resolver = resolver;
    }

    /** A scope of {@link #within}. */
    interface Scope extends AutoCloseable {
        @Override
        void close();
    }

    /**
     * Bounds this thread's lookups by {@code left} until the returned scope closes.
     *
     * @param left the nanoseconds left, {@link Long#MAX_VALUE} for no limit
     */
    Scope within(LongSupplier left) {
        LongSupplier previous = limit.get();
        limit.set(left);
        return () -> {
            if (previous == null) limit.remove();
            else limit.set(previous);
        };
    }

    @Override
    public InetSocketAddress resolve(String host, int port) throws UnknownHostException {
        LongSupplier left = limit.get();
        long nanos = left == null ? Long.MAX_VALUE : left.getAsLong();
        if (nanos == Long.MAX_VALUE || resolver.getClass() == DefaultHostResolver.class && DestinationPolicy.parseLiteral(host) != null) return resolver.resolve(host, port);
        CompletableFuture<InetSocketAddress> found = new CompletableFuture<>();
        Thread lookup = Thread.ofVirtual().name("microproxy-lookup").start(() -> {
            try {
                found.complete(resolver.resolve(host, port));
            } catch (Throwable e) {
                found.completeExceptionally(e);
            }
        });
        try {
            return found.get(nanos, TimeUnit.NANOSECONDS);
        } catch (ExecutionException e) {
            switch (e.getCause()) {
                case UnknownHostException x -> throw x;
                case RuntimeException x -> throw x;
                case Error x -> throw x;
                default -> throw new IllegalStateException(e.getCause());
            }
        } catch (TimeoutException e) {
            lookup.interrupt();
            throw new UnknownHostException(host + ": not looked up within the request's duration limit");
        } catch (InterruptedException e) {
            lookup.interrupt();
            Thread.currentThread().interrupt();
            throw new UnknownHostException(host + ": interrupted during its lookup");
        }
    }
}
