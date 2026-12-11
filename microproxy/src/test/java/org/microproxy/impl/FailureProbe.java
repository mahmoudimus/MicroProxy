package org.microproxy.impl;

import java.util.Set;
import org.microproxy.ClientDetails;
import org.microproxy.ProxyFailure;
import org.microproxy.ResponseFlag;

/**
 * What the proxy records for a {@link ProxyFailure}, without provoking it: the response flags and
 * details an exchange's context gets, and the SOCKS reply code, so tests outside this package can
 * check failures no server can produce yet.
 */
public final class FailureProbe {

    /** The flags and details a fresh exchange context records for a failure. */
    public record Recorded(Set<ResponseFlag> flags, String details) {}

    private FailureProbe() {}

    /**
     * Records {@code failure} on a fresh client context, as the proxy does when it answers it.
     *
     * @param failure the failure
     * @return the context's response flags and response code details afterwards
     */
    public static Recorded record(ProxyFailure failure) {
        ClientFlowContext ctx = new ClientFlowContext(1, () -> null, () -> null, new ClientDetails());
        ctx.failure(failure);
        return new Recorded(Set.copyOf(ctx.responseFlags()), ctx.responseCodeDetails().orElse(null));
    }

    /**
     * {@return the SOCKS5 reply code a SOCKS client gets for {@code failure}}
     *
     * @param failure the failure
     */
    public static int socksReply(ProxyFailure failure) {
        return SocksHandshake.replyCode(failure);
    }
}
