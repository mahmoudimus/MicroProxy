package org.microproxy.impl;

import io.github.mahmoudimus.quic.tls.ClientSessionMemoryCache;
import java.io.IOException;
import javax.net.ssl.X509TrustManager;
import org.microproxy.HttpProxyServer;

/** What a running proxy keeps of HTTP/3 servers, for the tests of {@code org.microproxy}. */
public final class Http3TrustProbe {

    private Http3TrustProbe() {}

    /** How many of {@code name}'s session tickets are kept, whatever trust they came under. */
    public static int tickets(HttpProxyServer proxy, String name) {
        return ((DefaultHttpProxyServer) proxy).http3Origins.sessions().stream()
                .mapToInt(s -> ((ClientSessionMemoryCache) s.tickets()).size(name)).sum();
    }

    private static Http3Origins origins(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3Origins;
    }

    /** How many trust managers there is anything for. */
    public static int trusts(HttpProxyServer proxy) {
        return origins(proxy).trusts();
    }

    /** How many connections to servers exchanges can find. */
    public static int openConnections(HttpProxyServer proxy) {
        return origins(proxy).connections().size();
    }

    /** How many requests are about to have a stream, on the connections that exchanges can find. */
    public static int waiting(HttpProxyServer proxy) {
        return origins(proxy).connections().stream().mapToInt(Http3UpstreamConnection::opening).sum();
    }

    /** Has {@code trust} looked for, as an exchange does for a server that speaks HTTP/3. */
    public static void look(HttpProxyServer proxy, X509TrustManager trust) throws IOException {
        origins(proxy).trust(trust, false);
    }

    /** {@link #look} for a client that has left, which fails. */
    public static void lookForNobody(HttpProxyServer proxy, X509TrustManager trust) throws IOException {
        ClientWaits waits = new ClientWaits();
        waits.leaving();
        try (ClientWaits.Scope own = waits.enter()) {
            look(proxy, trust);
        }
    }

    /** On which UDP port others' requests go to {@code server} over HTTP/3; -1 for none. */
    public static int http3Port(HttpProxyServer proxy, String server) {
        return origins(proxy).http3Port(server);
    }

    /** As if a client had completed a handshake for {@code server}. */
    public static void spoke(HttpProxyServer proxy, String server) {
        origins(proxy).spoke(server);
    }

    /** Lets time pass for what is known of servers. */
    public static void later(HttpProxyServer proxy, java.time.Duration by) {
        java.util.function.LongSupplier before = origins(proxy).clock;
        origins(proxy).clock = () -> before.getAsLong() + by.toNanos();
    }
}
