package org.microproxy.impl;

import java.net.UnknownHostException;
import org.microproxy.DestinationPolicy;

/**
 * A destination the {@link DestinationPolicy} refuses. It is an {@link UnknownHostException}, so
 * that every place that gives up on a destination before connecting to it (as it does for a name
 * that does not resolve) gives up on this one too, and is answered {@code 403} rather than {@code
 * 502} ({@link org.microproxy.ProxyFailure.DestinationDenied}).
 */
final class DestinationDeniedException extends UnknownHostException {

    private static final long serialVersionUID = 1L;

    private final transient DestinationPolicy.Verdict verdict;

    private final boolean byName;

    DestinationDeniedException(DestinationPolicy.Verdict verdict, String detail) {
        this(verdict, detail, false);
    }

    DestinationDeniedException(DestinationPolicy.Verdict verdict, String detail, boolean byName) {
        super(detail);
        this.verdict = verdict;
        this.byName = byName;
    }

    /**
     * {@return whether a host name was refused for the address it resolved to}: the client is then
     * answered as for a name that did not resolve, so that it cannot map which names are internal
     */
    boolean byName() {
        return byName;
    }

    /** {@return what the policy said} */
    DestinationPolicy.Verdict verdict() {
        return verdict;
    }

    @Override
    public synchronized Throwable fillInStackTrace() {
        // A refusal is an answer, not a fault: no stack to build for each one.
        return this;
    }
}
