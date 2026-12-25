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
}
