package org.microproxy;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Queue;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.impl.ProxyUtils;
import org.microproxy.tls.SslContexts;

/**
 * A {@link ChainedProxyManager} configured like command-line HTTP clients: an upstream proxy URL
 * for plain HTTP, one for HTTPS (CONNECT), and {@link NoProxyRules} for hosts reached directly. Or
 * several for each ({@link #of}), tried in their order until one works.
 *
 * <p>Proxy URLs take the forms {@code http://[user:password@]host[:port]}, {@code https://...}
 * (TLS to the proxy itself), {@code h2://...} (TLS, offering HTTP/2 with ALPN), {@code h2c://...}
 * (HTTP/2 with prior knowledge over plain TCP), {@code socks4://...}, {@code socks4a://...},
 * {@code socks5://...} and {@code socks5h://...}. An HTTP/2 proxy carries tunnels and plain-HTTP
 * requests as streams of shared connections ({@link ChainedProxy#http2()}); an {@code h2://} proxy
 * that chooses HTTP/1.1 is spoken to in HTTP/1.1. SOCKS proxies always receive host names, so the
 * {@code a}/{@code h} variants behave like the plain ones. Default ports are 80 (http, h2c), 443
 * (https, h2) and 1080 (SOCKS).
 *
 * <pre>{@code
 * bootstrap.withChainProxyManager(UpstreamProxyManager.fromEnvironment(System.getenv()));
 * bootstrap.withChainProxyManager(new UpstreamProxyManager(
 *         "http://user:secret@proxy.corp:3128", null, NoProxyRules.parse("localhost,.corp,10.0.0.0/8")));
 * }</pre>
 */
public final class UpstreamProxyManager implements ChainedProxyManager {

    /** In the order they are tried; empty for a direct connection. */
    private final List<ChainedProxy> httpProxies;
    private final List<ChainedProxy> httpsProxies;
    private final NoProxyRules noProxy;
    private volatile boolean fallbackToDirect;

    /**
     * Creates upstream routing with protocol-specific proxies and bypass rules.
     *
     * @param httpProxyUrl proxy for plain HTTP requests, or {@code null} for direct
     * @param httpsProxyUrl proxy for CONNECT / HTTPS, or {@code null} to use {@code httpProxyUrl}
     *
     * @param noProxy the rules identifying destinations that bypass upstream proxies
     */
    public UpstreamProxyManager(String httpProxyUrl, String httpsProxyUrl, NoProxyRules noProxy) {
        this(one(httpProxyUrl), one(httpsProxyUrl), noProxy);
    }

    private UpstreamProxyManager(List<String> httpProxyUrls, List<String> httpsProxyUrls, NoProxyRules noProxy) {
        httpProxies = proxies(httpProxyUrls, List.of());
        httpsProxies = httpsProxyUrls.isEmpty() ? httpProxies : proxies(httpsProxyUrls, httpProxies);
        this.noProxy = noProxy == null ? NoProxyRules.none() : noProxy;
    }

    /**
     * Creates upstream routing with several proxies: each request tries them in their order, and goes
     * to the next only if one fails. An empty list is what {@code null} is to the constructor.
     *
     * @param httpProxyUrls proxies for plain HTTP requests, or an empty list for direct
     * @param httpsProxyUrls proxies for CONNECT / HTTPS, or an empty list to use {@code httpProxyUrls}
     * @param noProxy the rules identifying destinations that bypass upstream proxies
     * @return the manager
     * @throws IllegalArgumentException if a list has a proxy twice
     */
    public static UpstreamProxyManager of(List<String> httpProxyUrls, List<String> httpsProxyUrls, NoProxyRules noProxy) {
        return new UpstreamProxyManager(httpProxyUrls, httpsProxyUrls, noProxy);
    }

    private static List<String> one(String url) {
        return url == null || url.isBlank() ? List.of() : List.of(url);
    }

    /** (A URL of {@code known} too is one proxy, whose HTTP/2 connections both kinds of request share.) */
    private static List<ChainedProxy> proxies(List<String> urls, List<ChainedProxy> known) {
        List<ChainedProxy> proxies = new ArrayList<>();
        for (String url : urls) {
            ChainedProxy proxy = proxy(url);
            if (proxies.contains(proxy)) {
                throw new IllegalArgumentException("a proxy is listed twice" + (proxy.getUsername() == null ? ": " + proxy : ", with the same login"));
            }
            int at = known.indexOf(proxy);
            proxies.add(at < 0 ? proxy : known.get(at));
        }
        return List.copyOf(proxies);
    }

    /**
     * Whether {@code o} sends the same requests to the same proxies, in the same order and with the same
     * credentials. A {@linkplain HttpProxyServer#reload reload} with an equal one keeps the connections
     * through them.
     */
    @Override
    public boolean equals(Object o) {
        return o instanceof UpstreamProxyManager m && httpProxies.equals(m.httpProxies)
                && httpsProxies.equals(m.httpsProxies) && noProxy.equals(m.noProxy) && fallbackToDirect == m.fallbackToDirect;
    }

    @Override
    public int hashCode() {
        return java.util.Objects.hash(httpProxies, httpsProxies, noProxy);
    }

    /**
     * Reads {@code http_proxy}, {@code https_proxy}/{@code HTTPS_PROXY}, {@code all_proxy}/{@code
     * ALL_PROXY} and {@code no_proxy}/{@code NO_PROXY}, like curl. Upper-case {@code HTTP_PROXY} is
     * ignored, as curl does, because CGI servers set it from the request's {@code Proxy} header.
     *
     * @return the manager, or {@code null} when no proxy variable is set
     *
     * @param env the environment variable map
     */
    public static UpstreamProxyManager fromEnvironment(Map<String, String> env) {
        String http = proxyUrl(env, "http_proxy", "all_proxy", "ALL_PROXY");
        String https = proxyUrl(env, "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY");
        if (http == null && https == null) return null;
        return new UpstreamProxyManager(http, https, NoProxyRules.parse(first(env, "no_proxy", "NO_PROXY")));
    }

    /**
     * Also try a direct connection when no upstream proxy can be reached.
     *
     * @param fallbackToDirect whether to try connecting directly after upstream proxy failure
     * @return this manager
     */
    public UpstreamProxyManager withFallbackToDirect(boolean fallbackToDirect) {
        this.fallbackToDirect = fallbackToDirect;
        return this;
    }

    @Override
    public void lookupChainedProxies(HttpRequest request, Queue<ChainedProxy> chainedProxies, ClientDetails clientDetails) {
        Target target = target(request);
        List<ChainedProxy> proxies = target.secure() ? httpsProxies : httpProxies;
        if (proxies.isEmpty() || noProxy.matches(target.host(), target.port())) {
            chainedProxies.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
            return;
        }
        chainedProxies.addAll(proxies);
        if (fallbackToDirect) {
            chainedProxies.add(ChainedProxyAdapter.FALLBACK_TO_DIRECT_CONNECTION);
        }
    }

    /** {@return the upstream proxies, those for plain HTTP first, each once} */
    public List<ChainedProxy> proxies() {
        List<ChainedProxy> all = new ArrayList<>(httpProxies);
        for (ChainedProxy proxy : httpsProxies) if (!all.contains(proxy)) all.add(proxy);
        return List.copyOf(all);
    }

    /** {@return whether any of the upstream proxies is spoken to in HTTP/2 ({@code h2://} or {@code h2c://})} */
    public boolean usesHttp2() {
        return httpProxies.stream().anyMatch(ChainedProxy::http2) || httpsProxies.stream().anyMatch(ChainedProxy::http2);
    }

    /** {@return the upstream proxies, their credentials masked ({@code http://***@host:port}), and whether direct is a fallback} */
    @Override
    public String toString() {
        return "UpstreamProxyManager[http=" + shown(httpProxies) + ", https=" + shown(httpsProxies) + ", fallbackToDirect="
                + fallbackToDirect + "]";
    }

    private static Object shown(List<ChainedProxy> proxies) {
        return proxies.isEmpty() ? null : proxies.size() == 1 ? proxies.getFirst() : proxies;
    }

    private record Target(String host, int port, boolean secure) {}

    /**
     * The request's destination. CONNECT and {@code https://} targets are secure; origin-form
     * requests only reach a chained proxy from inside an intercepted TLS session, so they count as
     * secure too.
     */
    private static Target target(HttpRequest request) {
        String uri = request.uri();
        if (HttpMethod.CONNECT.equals(request.method())) {
            return authority(uri, 443, true);
        }
        String lower = uri.toLowerCase(Locale.ROOT);
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
            boolean secure = lower.startsWith("https://");
            try {
                URI parsed = URI.create(uri);
                if (parsed.getHost() != null) {
                    int port = parsed.getPort() >= 0 ? parsed.getPort() : secure ? 443 : 80;
                    return new Target(parsed.getHost(), port, secure);
                }
            } catch (IllegalArgumentException ignored) {
                // fall back to the Host header
            }
        }
        String host = request.headers().get(HttpHeaderNames.HOST);
        return authority(host == null ? "" : host, 443, true);
    }

    private static Target authority(String authority, int defaultPort, boolean secure) {
        String host = authority;
        int port = defaultPort;
        int colon = authority.lastIndexOf(':');
        if (colon > 0 && (authority.indexOf(':') == colon || authority.startsWith("["))
                && !authority.endsWith("]")) {
            host = authority.substring(0, colon);
            try {
                port = Integer.parseInt(authority.substring(colon + 1));
            } catch (NumberFormatException ignored) {
                // keep the default
            }
        }
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        return new Target(host, port, secure);
    }

    /** The first of the variables {@code names} that is set, which an error names. */
    private static String proxyUrl(Map<String, String> env, String... names) {
        for (String name : names) {
            String v = first(env, name);
            if (v != null) return ProxyUtils.chainedProxyUrl(name, v);
        }
        return null;
    }

    private static String first(Map<String, String> env, String... names) {
        for (String name : names) {
            String v = env.get(name);
            if (v != null && !v.isBlank()) return v.strip();
        }
        return null;
    }

    /**
     * Parses a proxy URL into a {@link ChainedProxy}. Two of the same scheme, host, port and login are equal; {@code
     * socks4a} is {@code socks4}, and {@code socks5h} and {@code socks} are {@code socks5}. In the login, a {@code /}, {@code ?} or {@code #} has to be percent-encoded.
     *
     * @param url the upstream proxy URL
     * @return the parsed upstream proxy
     */
    public static ChainedProxy proxy(String url) {
        String text = url.strip();
        if (!SCHEME.matcher(text).lookingAt()) text = "http://" + text;
        // (http://user:12/34@host would be the host "user", and the rest of the password its path.)
        if (LOGIN_IN_PATH.matcher(text).matches()) {
            throw new IllegalArgumentException("the proxy's URL has an @ behind its host: in a login, / is %2F, ? is %3F and # is %23");
        }
        // (A URL with a login that is refused is not in the message, nor is any part of it: any may be the login's.)
        boolean login = text.indexOf('@') >= 0;
        URI uri;
        try {
            uri = new URI(text);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("the proxy's URL is invalid: " + e.getReason()
                    + (login ? "" : ": " + ProxyUtils.withoutSecrets(text)));
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        ChainedProxyType type = switch (scheme) {
            case "http", "https", "h2", "h2c" -> ChainedProxyType.HTTP;
            case "socks4", "socks4a" -> ChainedProxyType.SOCKS4;
            case "socks5", "socks5h", "socks" -> ChainedProxyType.SOCKS5;
            default -> throw new IllegalArgumentException("unsupported proxy scheme" + (login ? "" : ": " + scheme));
        };
        if (uri.getHost() == null || uri.getPort() > 65535) {
            throw new IllegalArgumentException("the proxy's URL has no host, or an invalid port"
                    + (login ? "" : ": " + ProxyUtils.withoutSecrets(text)));
        }
        boolean tls = scheme.equals("https") || scheme.equals("h2");
        int defaultPort = scheme.equals("http") || scheme.equals("h2c") ? 80 : tls ? 443 : 1080;
        int port = uri.getPort() >= 0 ? uri.getPort() : defaultPort;
        String user = null;
        String password = null;
        if (uri.getRawUserInfo() != null) {
            String info = uri.getRawUserInfo();
            int colon = info.indexOf(':');
            user = decode(colon >= 0 ? info.substring(0, colon) : info);
            password = colon >= 0 ? decode(info.substring(colon + 1)) : "";
        }
        String host = uri.getHost().startsWith("[") ? uri.getHost().substring(1, uri.getHost().length() - 1) : uri.getHost();
        String place = "://" + (user == null ? "" : "***@") + lowerCased(uri.getHost()) + (port == defaultPort ? "" : ":" + port);
        // (Several names of one scheme are one proxy.)
        String one = (type == ChainedProxyType.HTTP ? scheme : type.toString()) + place;
        return new UrlProxy(InetSocketAddress.createUnresolved(host, port), type, user, password, tls,
                scheme.startsWith("h2"), scheme + place, one);
    }

    private static final Pattern SCHEME = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*://");
    private static final Pattern LOGIN_IN_PATH = Pattern.compile("[^/?#]*//[^/?#]*[/?#].*@.*", Pattern.DOTALL);

    /** (The zone of an IPv6 address is the name of an interface, whose case counts.) */
    private static String lowerCased(String host) {
        int zone = host.indexOf('%');
        return zone < 0 ? host.toLowerCase(Locale.ROOT) : host.substring(0, zone).toLowerCase(Locale.ROOT) + host.substring(zone);
    }

    private static String decode(String s) {
        return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
    }

    /**
     * The JVM's default trust for TLS to proxies, made once for every URL: HTTP/2 connections are
     * shared only by proxies with the same TLS context.
     */
    private static final class SystemTls {
        static final SSLContext CONTEXT = SslContexts.systemDefault();
    }

    /** A chained proxy described by a URL. */
    private static final class UrlProxy extends ChainedProxyAdapter {
        private final InetSocketAddress address;
        private final ChainedProxyType type;
        private final String user;
        private final String password;
        private final byte[] userBytes;
        private final byte[] passwordBytes;
        private final boolean tls;
        private final boolean http2;
        /** Its scheme, host and port, and whether it has a login: nothing else of its URL. */
        private final String display;
        /** The same, in one spelling: what it is compared by. */
        private final String one;

        UrlProxy(InetSocketAddress address, ChainedProxyType type, String user, String password, boolean tls,
                boolean http2, String display, String one) {
            this.address = address;
            this.type = type;
            this.user = user;
            this.password = password;
            this.userBytes = user == null ? null : user.getBytes(StandardCharsets.UTF_8);
            this.passwordBytes = password == null ? null : password.getBytes(StandardCharsets.UTF_8);
            this.tls = tls;
            this.http2 = http2;
            this.display = display;
            this.one = one;
        }

        @Override
        public InetSocketAddress getChainedProxyAddress() {
            return address;
        }

        @Override
        public ChainedProxyType getChainedProxyType() {
            return type;
        }

        @Override
        public String getUsername() {
            return user;
        }

        @Override
        public String getPassword() {
            return password;
        }

        @Override
        public boolean requiresEncryption() {
            return tls;
        }

        @Override
        public boolean http2() {
            return http2;
        }

        @Override
        public SSLContext getSslContext() {
            return tls ? SystemTls.CONTEXT : null;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof UrlProxy p) || !one.equals(p.one)) return false;
            // The redacted display omits the account. Compare both credentials, without a
            // content-dependent String.equals or skipping the password on a username mismatch.
            return MessageDigest.isEqual(userBytes, p.userBytes) & MessageDigest.isEqual(passwordBytes, p.passwordBytes);
        }

        @Override
        public int hashCode() {
            return one.hashCode();
        }

        @Override
        public String toString() {
            return display;
        }
    }
}
