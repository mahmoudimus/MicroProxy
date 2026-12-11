package org.microproxy;

import java.net.InetSocketAddress;
import java.util.Locale;
import java.util.Set;
import javax.net.ssl.SSLSession;

/**
 * An agent's request to open a tunnel, as the relay received it, for a {@link TunnelAuthenticator}
 * to decide on. The agent sends:
 *
 * <pre>
 * GET /.well-known/microproxy-tunnel HTTP/1.1
 * Host: relay.example.com
 * Connection: Upgrade
 * Upgrade: microproxy-tunnel/1
 * Authorization: Bearer &lt;token&gt;
 * MicroProxy-Backend: notebooks
 * </pre>
 *
 * <p>The values are the agent's, unchecked: an authenticator must not trust {@code backend} beyond
 * what the credentials prove. {@link #toString()} shows the authorization's scheme only, never its
 * credentials, so a hello may be logged.
 *
 * @param backend the {@code MicroProxy-Backend} field, stripped of surrounding whitespace, or null
 *     when the request has none
 * @param authorization the {@code Authorization} field as sent, or null when the request has none
 * @param remoteAddress the agent's address as the relay sees it: the TCP peer, or the client a
 *     trusted PROXY header named
 * @param sslSession the TLS session the request came in, whose peer certificates are the agent's
 *     client certificate when it presented one; null on a plaintext connection, which only {@link
 *     RelayOptions.Builder#allowPlaintextForTests} lets through. On the user listener ({@link
 *     RelayOptions.Builder#sameListener}) it has no peer certificates, whatever the client
 *     presented: the listener checks its clients' certificates against the users' trust, not
 *     {@link RelayOptions#agentTrust()}
 */
public record TunnelHello(String backend, String authorization, InetSocketAddress remoteAddress, SSLSession sslSession) {

    /**
     * The token of a {@code Bearer} authorization (RFC 6750 section 2.1): the scheme is matched
     * without regard to case, and the token is what follows it and its spaces, stripped.
     *
     * @return the bearer token, or null when the authorization is absent, of another scheme, or
     *     has an empty token
     */
    public String bearerToken() {
        if (authorization == null) return null;
        String value = authorization.strip();
        if (value.length() <= 7 || !value.substring(0, 7).toLowerCase(Locale.ROOT).equals("bearer ")) return null;
        String token = value.substring(7).strip();
        return token.isEmpty() ? null : token;
    }

    /**
     * {@return the fields, with the authorization's credentials hidden: {@code Bearer <hidden>} for
     * a registered scheme (RFC 9110 section 16.4.1), {@code <hidden>} for anything else, since a
     * value without a known scheme may be all credentials}
     */
    @Override
    public String toString() {
        return "TunnelHello[backend=" + backend + ", authorization=" + hidden(authorization)
                + ", remoteAddress=" + remoteAddress + ", sslSession=" + sslSession + "]";
    }

    private static String hidden(String authorization) {
        if (authorization == null) return "null";
        String value = authorization.strip();
        int space = value.indexOf(' ');
        if (space < 0) return "<hidden>";
        String scheme = value.substring(0, space);
        return SCHEMES.contains(scheme.toLowerCase(Locale.ROOT)) ? scheme + " <hidden>" : "<hidden>";
    }

    /** The IANA HTTP Authentication Schemes, in lower case: the schemes a hello may show. */
    private static final Set<String> SCHEMES = Set.of("basic", "bearer", "concealed", "digest", "dpop",
            "gnap", "hoba", "mutual", "negotiate", "oauth", "privatetoken", "scram-sha-1", "scram-sha-256", "vapid");
}
