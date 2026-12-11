package org.microproxy.impl;

import java.time.Duration;
import org.microproxy.ProtocolPolicy;
import org.microproxy.ProxyProtocolDestination;

/**
 * A {@link ProtocolPolicy} with every field resolved, as plain fields: what the exchanges of one
 * client protocol read, resolved once per server. The fields the presets leave unset are null
 * ({@link #streamIdleTimeout}: the connection's idle timeout applies) or zero ({@link
 * #maxRequestHeadersKb}: the protocols' own header size limits apply).
 */
record EffectivePolicy(
        ProtocolPolicy policy,
        boolean resolveBeforeProxyToServerRequest,
        boolean filterConnectAnswer,
        boolean servePlainHttpAfterConnect,
        ProxyProtocolDestination proxyProtocolDestination,
        boolean tlsRetryWithoutSni,
        Duration requestHeadTimeout,
        boolean allowChunkedLength,
        org.microproxy.GeneratedResponses generatedResponses,
        org.microproxy.MitmServerHandshake mitmServerHandshake,
        int maxRequestsPerConnection,
        Duration maxConnectionDuration,
        Duration drainTimeout,
        Duration requestTimeout,
        Duration streamIdleTimeout,
        Duration maxStreamDuration,
        int maxHeadersCount,
        int maxRequestHeadersKb,
        org.microproxy.HeadersWithUnderscoresAction headersWithUnderscoresAction) {

    /** Resolves {@code policy}, which sets every field (but HTTP/1's for other protocols). */
    static EffectivePolicy of(ProtocolPolicy policy) {
        return new EffectivePolicy(policy,
                policy.resolveBeforeProxyToServerRequest().orElseThrow(),
                policy.filterConnectAnswer().orElseThrow(),
                policy.servePlainHttpAfterConnect().orElseThrow(),
                policy.proxyProtocolDestination().orElseThrow(),
                policy.tlsRetryWithoutSni().orElseThrow(),
                policy.requestHeadTimeout().orElseThrow(),
                policy.allowChunkedLength().orElse(false),
                policy.generatedResponses().orElseThrow(),
                policy.mitmServerHandshake().orElseThrow(),
                policy.maxRequestsPerConnection().orElseThrow(),
                policy.maxConnectionDuration().orElseThrow(),
                policy.drainTimeout().orElseThrow(),
                policy.requestTimeout().orElseThrow(),
                policy.streamIdleTimeout().orElse(null),
                policy.maxStreamDuration().orElseThrow(),
                policy.maxHeadersCount().orElseThrow(),
                policy.maxRequestHeadersKb().orElse(0),
                policy.headersWithUnderscoresAction().orElseThrow());
    }
}
