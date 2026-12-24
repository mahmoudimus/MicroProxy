// Ported from mitmproxy (MIT License, see META-INF/LICENSE-mitmproxy.txt):
// - mitmproxy/proxy/mode_specs.py: ReverseMode, the "reverse:" mode specification;
// - mitmproxy/net/server_spec.py: parse, the syntax of the upstream server.
// Changes: only the http, https, h2c (MicroProxy's own) and tcp schemes, and the "regular",
// "transparent" and "socks5" mode names, without a listen address.
package org.microproxy;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.microproxy.impl.ProxyUtils;

/**
 * Reverse proxy mode: every request on the listener goes to one fixed upstream server, whatever
 * its target, as a server of its own rather than a forward proxy. Origin-form requests ({@code GET
 * /path}) are accepted, and the {@code Host} field is set to the upstream's unless {@link
 * HttpProxyServerBootstrap#withKeepHostHeader} keeps the client's. Filters, scripts, the cache and
 * logging apply as to any request.
 *
 * <p>The specification follows mitmproxy's {@code reverse:} mode: {@code [scheme://]host[:port]}
 * with an optional trailing slash and no path.
 *
 * <ul>
 *   <li>{@code https://host[:port]} (the default scheme): TLS to the upstream, validated with the
 *       {@link MitmManager}'s server context when one is configured ({@link
 *       MitmManager#serverSslContext(String, int, FlowContext)}), else the JVM's default trust.
 *       HTTP/2 to the upstream when it offers it ({@link
 *       HttpProxyServerBootstrap#withHttp2Upstream}, on by default).
 *   <li>{@code http://host[:port]}: plain HTTP to the upstream.
 *   <li>{@code h2c://host[:port]}: HTTP/2 with prior knowledge ({@code h2c}, RFC 9113 section
 *       3.3) over plain TCP, as a cleartext gRPC server expects: no negotiation, and no HTTP/1.1
 *       if the upstream does not speak HTTP/2 (the request fails with {@code 502}). WebSockets go
 *       as extended {@code CONNECT} streams (RFC 8441), which the upstream must enable. Needs
 *       HTTP/2 to servers ({@link HttpProxyServerBootstrap#withHttp2Upstream}, on by default).
 *   <li>{@code tcp://host:port}: each client connection is relayed to the upstream as raw bytes,
 *       without parsing.
 * </ul>
 *
 * <p>The listener may itself speak TLS ({@link HttpProxyServerBootstrap#withSslContextSource}),
 * which terminates TLS for the upstream, with HTTP/2 to clients that offer it unless {@link
 * HttpProxyServerBootstrap#withHttp2} is turned off.
 *
 * @param scheme {@code http}, {@code https}, {@code h2c} or {@code tcp}
 * @param host the upstream host name or IP address (IPv6 without brackets)
 * @param port the upstream port
 */
public record ReverseProxyMode(String scheme, String host, int port) {

    /** {@code [scheme://]host[:port][/]}, as mitmproxy's server specifications. */
    private static final Pattern SPEC = Pattern.compile(
            "^(?:(?<scheme>\\w+)://)?(?<host>[^:/]+|\\[.+])(?::(?<port>\\d+))?/?$");

    /** Labels of letters, digits, {@code -} and {@code _}, or anything that is not ASCII, and a final dot or none. */
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_\\-[^\\x00-\\x7f]]+(\\.[A-Za-z0-9_\\-[^\\x00-\\x7f]]+)*\\.?");
    private static final Pattern ADDRESS = Pattern.compile("\\[([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)(?:%[A-Za-z0-9._~-]+)?]");

    /**
     * Checks the components.
     *
     * @param scheme {@code http}, {@code https}, {@code h2c} or {@code tcp}
     * @param host the upstream host
     * @param port the upstream port, 1 to 65535
     * @throws IllegalArgumentException if a component is invalid
     */
    public ReverseProxyMode {
        scheme = scheme.toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https") && !scheme.equals("h2c") && !scheme.equals("tcp")) {
            throw new IllegalArgumentException("unsupported reverse proxy scheme: " + scheme
                    + " (expected http, https, h2c or tcp)");
        }
        if (host.isEmpty()) throw new IllegalArgumentException("reverse proxy host missing");
        if (port < 1 || port > 65535) throw new IllegalArgumentException("invalid reverse proxy port: " + port);
    }

    /**
     * Parses an upstream server specification, {@code [scheme://]host[:port]}: the scheme defaults
     * to {@code https}, the port to 443 for {@code https} and 80 for {@code http} and {@code h2c};
     * {@code tcp} needs a port.
     *
     * @param spec the upstream, such as {@code https://example.com}, {@code http://10.0.0.1:8080} or
     *     {@code h2c://grpc.internal:50051}
     * @return the reverse proxy mode
     * @throws IllegalArgumentException if the specification is invalid, also for anything besides those
     *     (user information, a path other than {@code /}, a query)
     */
    public static ReverseProxyMode parse(String spec) {
        Matcher m = SPEC.matcher(spec.strip());
        if (!m.matches() || !isHost(m.group("host"))) {
            throw new IllegalArgumentException("invalid server specification: " + ProxyUtils.withoutSecrets(spec)
                    + " (expected [scheme://]host[:port], without user information, a path, a query or white space)");
        }
        String scheme = m.group("scheme") == null ? "https" : m.group("scheme").toLowerCase(Locale.ROOT);
        String host = m.group("host");
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        int port;
        if (m.group("port") != null) {
            try {
                port = Integer.parseInt(m.group("port"));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("invalid port in " + ProxyUtils.withoutSecrets(spec));
            }
        } else {
            port = switch (scheme) {
                case "https" -> 443;
                case "http", "h2c" -> 80;
                default -> throw new IllegalArgumentException("port specification missing: "
                        + ProxyUtils.withoutSecrets(spec));
            };
        }
        return new ReverseProxyMode(scheme, host, port);
    }

    /**
     * Whether {@code host} is a name, which may be an internationalized one or have a {@code _}, an IPv4
     * address, or an IPv6 one in brackets, with a zone or without.
     */
    private static boolean isHost(String host) {
        if (!host.startsWith("[")) {
            return NAME.matcher(host).matches()
                    && host.codePoints().noneMatch(c -> Character.isSpaceChar(c) || Character.isISOControl(c));
        }
        Matcher address = ADDRESS.matcher(host);
        return address.matches() && DestinationPolicy.parseLiteral(address.group(1)) != null;
    }

    /**
     * Parses a mitmproxy-style mode: {@code reverse:<spec>} (see {@link #parse}); {@code regular},
     * {@code transparent} and {@code socks5} (see {@link HttpProxyServerBootstrap#withSocksServer}),
     * the modes without a fixed upstream, give {@code null}.
     *
     * @param mode the mode, such as {@code reverse:https://example.com}
     * @return the reverse proxy mode, or {@code null} for {@code regular}, {@code transparent} and
     *     {@code socks5}
     * @throws IllegalArgumentException for other modes, {@code relay} and {@code agent:} too: the
     *     reverse-tunnel modes, which the launcher and properties files turn into {@link
     *     HttpProxyServerBootstrap#withRelay} and {@link HttpProxyServerBootstrap#withAgent}
     */
    public static ReverseProxyMode parseMode(String mode) {
        String m = mode.strip();
        if (m.equals("regular") || m.equals("transparent") || m.equals("socks5")) return null;
        if (m.startsWith("reverse:")) return parse(m.substring("reverse:".length()));
        throw new IllegalArgumentException("unsupported mode: " + ProxyUtils.withoutSecrets(mode)
                + " (expected regular, transparent, socks5, reverse:<scheme>://<host>[:<port>], relay or"
                + " agent:<uri>[,<uri>...])");
    }

    /** {@return whether the upstream is reached over TLS ({@code https})} */
    public boolean tls() {
        return scheme.equals("https");
    }

    /**
     * {@return whether the upstream is spoken to in HTTP/2 with prior knowledge over plain TCP
     * ({@code h2c})}
     */
    public boolean h2c() {
        return scheme.equals("h2c");
    }

    /** {@return whether client connections are relayed as raw bytes ({@code tcp})} */
    public boolean rawTcp() {
        return scheme.equals("tcp");
    }

    /** {@return the upstream as {@code host:port}, with IPv6 addresses in brackets} */
    public String hostAndPort() {
        return (host.indexOf(':') >= 0 ? "[" + host + "]" : host) + ":" + port;
    }

    /**
     * The {@code Host} field requests get: the host, with the port unless it is the scheme's
     * default, as mitmproxy's {@code url.hostport} writes it.
     *
     * @return the authority for the {@code Host} field
     */
    public String hostHeader() {
        String h = host.indexOf(':') >= 0 ? "[" + host + "]" : host;
        boolean defaultPort = (scheme.equals("https") && port == 443) || ((scheme.equals("http") || scheme.equals("h2c")) && port == 80);
        return defaultPort ? h : h + ":" + port;
    }

    @Override
    public String toString() {
        return "reverse:" + scheme + "://" + hostHeader();
    }
}
