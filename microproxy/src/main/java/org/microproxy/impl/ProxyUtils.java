package org.microproxy.impl;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.microproxy.DestinationPolicy;
import org.microproxy.UpstreamProxyManager;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMessage;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpUtil;
import org.microproxy.http.HttpVersion;

/** Header rewriting and URI helpers shared by the proxy implementation. */
public final class ProxyUtils {

    /**
     * Hop-by-hop headers (RFC 9110 7.6.1) removed when forwarding. Transfer-Encoding is kept
     * because the proxy re-emits the same framing it received.
     */
    private static final String[] HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "proxy-connection", "te", "trailer", "upgrade"};

    /** Whether {@code uri} starts with {@code http://}, {@code https://}, {@code ws://} or {@code wss://}. */
    static boolean hasHttpScheme(String uri) {
        return uri.regionMatches(true, 0, "http://", 0, 7) || uri.regionMatches(true, 0, "https://", 0, 8)
                || uri.regionMatches(true, 0, "ws://", 0, 5) || uri.regionMatches(true, 0, "wss://", 0, 6);
    }

    private static final DateTimeFormatter HTTP_DATE =
            DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", Locale.US);

    private ProxyUtils() {}

    /**
     * Whether {@code request} has at most one {@code Host} field, holding one value, not a list
     * ({@code h, h}): RFC 9112 section 3.2 makes any other a {@code 400}, equal values included. Any
     * comma is refused, though a reg-name may hold one: no host a client reaches through a proxy
     * does. (An HTTP/1.1 request without one is left as before.)
     */
    static boolean oneHost(HttpHeaders headers) {
        List<String> hosts = headers.getAll(HttpHeaderNames.HOST);
        return hosts.size() < 2 && (hosts.isEmpty() || hosts.getFirst().indexOf(',') < 0);
    }

    /**
     * Turns {@code http://host/path?q} into {@code /path?q}; other URIs are returned as is. (No
     * request target has a {@code #}; here it ends the authority, as in any URI.)
     *
     * @param uri the request URI
     * @return the path and query, or the unchanged URI if it is not absolute
     */
    public static String stripHost(String uri) {
        if (!hasHttpScheme(uri)) {
            return uri;
        }
        String noScheme = uri.substring(uri.indexOf("://") + 3);
        int slash = indexOfPathStart(noScheme);
        if (slash < 0) {
            return "/";
        }
        String rest = noScheme.substring(slash);
        return rest.startsWith("/") ? rest : "/" + rest;
    }

    /**
     * Whether {@code uri} begins with {@code scheme://host} as given, scheme and host in any case,
     * followed by a path, a query or nothing.
     */
    static boolean startsWithOrigin(String uri, String scheme, String host) {
        String origin = scheme + "://" + host;
        if (!uri.regionMatches(true, 0, origin, 0, origin.length())) return false;
        return uri.length() == origin.length() || "/?".indexOf(uri.charAt(origin.length())) >= 0;
    }

    /**
     * Whether {@code uri} has the scheme {@code scheme} and the host and port that {@code host} (a
     * {@code Host} value) names, a missing port being the scheme's default; false when either names
     * no server.
     */
    static boolean sameOrigin(String uri, String scheme, String host) {
        int sep = uri.indexOf("://");
        if (sep < 0 || !uri.substring(0, sep).equalsIgnoreCase(scheme)) return false;
        int port = defaultPort(uri);
        String target = parseHostAndPort(uri);
        String given = parseHostAndPort(scheme + "://" + host + "/");
        if (target == null || given == null) return false;
        try {
            HostAndPort a = HostAndPort.parse(target, port);
            HostAndPort b = HostAndPort.parse(given, port);
            return a.host().equalsIgnoreCase(b.host()) && a.port() == b.port();
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * {@code uri} with a path of {@code /*} only, as the filters' URL of {@code OPTIONS *} is
     * ({@code http://host/*}), made the absolute URI of that request: without a path (RFC 9112
     * section 3.2.4). Any other is as it was.
     */
    static String dropAsterisk(String uri) {
        if (!hasHttpScheme(uri)) return uri;
        int start = uri.indexOf("://") + 3;
        int path = indexOfPathStart(uri.substring(start));
        if (path < 0) return uri;
        return uri.substring(start + path).equals("/*") ? uri.substring(0, start + path) : uri;
    }

    /**
     * The target of a request for {@code uri} as the server itself gets it: its path and query ({@link
     * #stripHost}), but {@code *} for an {@code OPTIONS} of an absolute URI with neither, which asks
     * about the server (RFC 9112 section 3.2.4).
     */
    static String serverTarget(HttpMethod method, String uri) {
        boolean server = HttpMethod.OPTIONS.equals(method) && hasHttpScheme(uri)
                && indexOfPathStart(uri.substring(uri.indexOf("://") + 3)) < 0;
        return server ? "*" : stripHost(uri);
    }

    /**
     * Whether a request's {@code path} (an HTTP/2 or HTTP/3 {@code :path}) is one a forward proxy
     * makes an absolute URI of: a path, or {@code *} for {@code OPTIONS}, which asks about the
     * server ({@code OPTIONS http://host}).
     */
    static boolean asksAServer(HttpMethod method, String path) {
        return path.startsWith("/") || path.equals("*") && HttpMethod.OPTIONS.equals(method);
    }

    /**
     * The authority {@code request} is for: an absolute-form URI's (without user information), which
     * a server takes over {@code Host} (RFC 9112 section 3.2.2); else its {@code Host}; null for none.
     */
    static String authority(HttpRequest request) {
        String uri = request.uri();
        if (hasHttpScheme(uri)) {
            String authority = parseHostAndPort(uri);
            if (authority != null && !authority.isEmpty()) return authority;
        }
        return request.headers().get(HttpHeaderNames.HOST);
    }

    /**
     * Makes {@code request}'s {@code Host} its absolute-form URI's authority, without user information
     * (RFC 9112 section 3.2.2); any other request, and one whose URI names no host, is as it was.
     */
    static void hostFromTarget(HttpRequest request) {
        if (isCONNECT(request)) return;
        String authority = parseHostAndPort(request.uri());
        if (authority != null && !authority.isEmpty()) request.headers().set(HttpHeaderNames.HOST, authority);
    }

    /**
     * The {@code Host} for {@code uri}, which a filter gave a request that had {@code host} (or null):
     * the server's that {@code uri} names, without user information. It is {@code host} as it is when
     * that names the same one, or {@code uri} none that the proxy could tell.
     *
     * @param uri the request's URI
     * @param host the {@code Host} it had, or null
     * @return the {@code Host} to go with {@code uri}, or null for none
     */
    public static String hostAfterFilter(String uri, String host) {
        String authority = parseHostAndPort(uri);
        if (authority == null || unbracketedIpv6(authority)) return host;
        try {
            HostAndPort.parse(authority, defaultPort(uri));
        } catch (IllegalArgumentException e) {
            return host;
        }
        return host != null && sameOrigin(uri, uri.substring(0, uri.indexOf("://")), host) ? host : authority;
    }

    private static int indexOfPathStart(String afterScheme) {
        for (int i = 0; i < afterScheme.length(); i++) {
            char c = afterScheme.charAt(i);
            if (c == '/' || c == '?' || c == '#') return i;
        }
        return -1;
    }

    /**
     * Whether {@code uri} starts with a scheme followed by {@code ://}.
     *
     * @param uri the request URI
     * @return whether {@code uri} starts with a scheme followed by {@code ://}
     */
    public static boolean isAbsoluteUri(String uri) {
        if (uri.isEmpty() || !isAsciiLetter(uri.charAt(0))) return false;
        for (int i = 1; i < uri.length(); i++) {
            char c = uri.charAt(i);
            if (c == ':') return uri.startsWith("//", i + 1);
            if (!(isAsciiLetter(c) || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-')) return false;
        }
        return false;
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    /**
     * Extracts {@code host[:port]} from an absolute URI (without user info), or returns {@code
     * null} if the URI is not absolute.
     *
     * @param uri the request URI
     * @return the authority without user information, or {@code null} for a relative URI
     */
    public static String parseHostAndPort(String uri) {
        if (!hasHttpScheme(uri)) {
            return null;
        }
        String noScheme = uri.substring(uri.indexOf("://") + 3);
        int end = indexOfPathStart(noScheme);
        String authority = end < 0 ? noScheme : noScheme.substring(0, end);
        int at = authority.lastIndexOf('@');
        return at >= 0 ? authority.substring(at + 1) : authority;
    }

    /**
     * Whether a {@code /}, {@code ?} or {@code #} may stand in the user information of a URL, which then
     * goes on to an {@code @} behind it: {@code http://user:pa/ss@host/} reads as the host {@code user}. It
     * may when an {@code @} follows and there is a {@code :} or {@code @} before, or when one follows in the path
     * other than at the start of a segment ({@code /@name}). Neither side of that {@code @} can be shown
     * then: the one may be a password, and the other a query ({@code http://host:81/?mail=a@b&token=...}).
     *
     * @param authority what stands for the URL's authority, up to the first of the three
     * @param rest what follows it
     * @return whether it may
     */
    public static boolean hidesUserInformation(String authority, String rest) {
        if (rest.indexOf('@') < 0) return false;
        if (authority.indexOf(':') >= 0 || authority.indexOf('@') >= 0) return true;
        for (int i = 1; rest.startsWith("/") && i < rest.length() && "?#".indexOf(rest.charAt(i)) < 0; i++) {
            if (rest.charAt(i) == '@' && rest.charAt(i - 1) != '/') return true;
        }
        return false;
    }

    /**
     * Whether the authority a request names carries user information ({@code user@host}): that of
     * an absolute URI, or, when the URI is in origin-form, the {@code Host} header's.
     *
     * @param uri the request URI
     * @param host the {@code Host} header, or null
     * @return whether either authority has an {@code @}
     */
    static boolean hasUserInfo(String uri, String host) {
        if (hasHttpScheme(uri)) {
            // (Up to the path or query, through any "#": who knows none there reads on.)
            for (int i = uri.indexOf("://") + 3; i < uri.length() && "/?".indexOf(uri.charAt(i)) < 0; i++) {
                if (uri.charAt(i) == '@') return true;
            }
            return false;
        }
        return host != null && host.indexOf('@') >= 0;
    }

    /**
     * Why the proxy does not take a client's {@code request} for its target, or null when it does:
     * a {@code CONNECT}'s (checked elsewhere), a path, an {@code http}, {@code https}, {@code ws} or
     * {@code wss} URI that names a host, or the {@code *} of {@code OPTIONS}, without a {@code #},
     * which no request target has (RFC 9112 section 3.2). What judges requests by their URL (rules,
     * routes, an authorization service, cache keys) finds no path in {@code ftp://host/admin}, {@code
     * admin} or {@code /admin#x}, or another one than the server that gets it as it is. Nor does it
     * take a host, in either or in {@code Host}, that is not {@linkplain #plainHost plain}.
     */
    static String targetRefusal(HttpRequest request) {
        String named = isCONNECT(request) ? request.uri() : parseHostAndPort(request.uri());
        if (named != null && !plainHost(named)) return "the request target's host is not valid";
        for (String host : request.headers().getAll(HttpHeaderNames.HOST)) {
            if (!plainHost(host)) return "the Host is not valid";
        }
        if (isCONNECT(request)) return null;
        String uri = request.uri();
        if (uri.indexOf('#') >= 0) return "the request target has a fragment";
        if (uri.startsWith("/") || uri.equals("*") && HttpMethod.OPTIONS.equals(request.method())) return null;
        if (hasHttpScheme(uri)) {
            String authority = parseHostAndPort(uri);
            if (namesNoHost(authority)) return "the request target names no host";
            return unbracketedIpv6(authority) ? "the request target's host is not valid" : null;
        }
        return isAbsoluteUri(uri) ? "the request target's scheme is not supported" : "the request target is not a path";
    }

    /**
     * As {@link #targetRefusal}, of a request as the client sent it: its ports, in an absolute URI and in
     * {@code Host}, are {@linkplain #validPort valid} too. Those a filter writes are read as they always were.
     */
    static String clientTargetRefusal(HttpRequest request) {
        String refusal = targetRefusal(request);
        if (refusal != null) return refusal;
        // (A CONNECT's own port is judged elsewhere: namesPort.)
        String authority = isCONNECT(request) ? null : parseHostAndPort(request.uri());
        if (authority != null && !validPort(authority)) return "the request target's port is not valid";
        for (String host : request.headers().getAll(HttpHeaderNames.HOST)) {
            if (!validPort(host)) return "the Host's port is not valid";
        }
        return null;
    }

    /**
     * Whether the host of {@code authority} is written as the name that would be connected to. A
     * percent-escape and a character that is not ASCII are not: whoever looks the name up decodes
     * them, to another name than the rules compare ({@code %78.test} is {@code x.test}; so is one
     * with a soft hyphen). RFC 3986 section 3.2.2 allows escapes, but a name in DNS needs none, and
     * clients write an internationalized one in ASCII ({@code xn--}). Nor are brackets round
     * anything but an IPv6 address, nor a zone on one that is not link-local: it means nothing
     * there, and makes another text of the same address.
     */
    private static boolean plainHost(String authority) {
        int start = 0;
        if (authority.startsWith("[")) {
            start = authority.indexOf(']') + 1;
            // (That "[]" is no host is said elsewhere.)
            if (start == 0 || start > 2 && !ipv6(authority.substring(1, start - 1))) return false;
        }
        for (int i = start; i < authority.length(); i++) {
            char c = authority.charAt(i);
            if (c > 0x7f || c == '%') return false;
        }
        return true;
    }

    /** Whether {@code text} is an IPv6 address, with a zone only if it is link-local. */
    private static boolean ipv6(String text) {
        int zone = text.indexOf('%');
        String address = zone < 0 ? text : text.substring(0, zone);
        InetAddress parsed = address.indexOf(':') < 0 ? null : DestinationPolicy.parseLiteral(address);
        if (parsed == null || zone < 0) return parsed != null;
        return parsed instanceof Inet6Address && parsed.isLinkLocalAddress() && text.chars().allMatch(c -> c <= 0x7f);
    }

    /**
     * Whether a {@code CONNECT}'s target ends in a port from 1 to 65535, in digits: a server rejects one
     * without, or with an empty or invalid one (RFC 9110 section 9.3.6).
     */
    static boolean namesPort(String target) {
        // (User information, which may hold a colon, is refused as such.)
        if (target.indexOf('@') < 0 && unbracketedIpv6(target)) return false;
        int colon = target.lastIndexOf(':');
        return colon >= 0 && isPort(target.substring(colon + 1));
    }

    /** Whether {@code text} is a port from 1 to 65535, in digits. */
    private static boolean isPort(String text) {
        int port = 0;
        for (int i = 0; i < text.length() && port <= 65535; i++) {
            char c = text.charAt(i);
            if (c < '0' || c > '9') return false;
            port = port * 10 + (c - '0');
        }
        return port >= 1 && port <= 65535;
    }

    /**
     * Whether what follows {@code authority}'s host is nothing, a {@code :} alone, which means the
     * scheme's port, or a port from 1 to 65535 in digits (RFC 3986 section 3.2.3). Others read
     * {@code :+80} or {@code :80a} as another port than the proxy, or as none. (An IPv6 address without
     * brackets has no port to tell: it is refused as such.)
     */
    static boolean validPort(String authority) {
        String hostPort = authority.substring(authority.lastIndexOf('@') + 1);
        if (unbracketedIpv6(hostPort) && ipv6(hostPort)) return true;
        int host = hostPort.startsWith("[") ? hostPort.indexOf(']') + 1 : hostPort.indexOf(':');
        String rest = host < 0 ? "" : hostPort.substring(host);
        return rest.isEmpty() || rest.equals(":") || rest.startsWith(":") && isPort(rest.substring(1));
    }

    /**
     * Whether {@code authority} holds an IPv6 address without its brackets: readers split its port
     * differently ({@code ::1:80}).
     */
    static boolean unbracketedIpv6(String authority) {
        return !authority.startsWith("[") && authority.indexOf(':') != authority.lastIndexOf(':');
    }

    /** Whether {@code authority} (of an absolute URI, without user information) has no host: empty, or a port alone. */
    static boolean namesNoHost(String authority) {
        if (authority == null || authority.isEmpty() || authority.startsWith("[]")) return true;
        // A port alone (":80"); an unbracketed IPv6 address ("::1") is a host, if not a valid one.
        return authority.startsWith(":") && authority.indexOf(':', 1) < 0;
    }

    private static final Pattern CONFIGURED_SCHEME = Pattern.compile("(?:(?:reverse|agent):)?[A-Za-z][A-Za-z0-9+.-]*://");
    private static final Pattern CONFIGURED_AUTHORITY = Pattern.compile("(\\[[^\\]]*]|[^:]*)(:.*)?", Pattern.DOTALL);

    /**
     * {@code url}, a value from the configuration that may be malformed, for an error message: its scheme
     * and host. User information is {@code ***}, and so is a port that is not a number: it may be a
     * password whose {@code @} is missing. A path or query is {@code /...}. When the host may be part of a
     * password ({@link #hidesUserInformation}), all but the scheme is {@code ***}.
     *
     * @param url the value
     * @return what of it can be printed
     */
    public static String withoutSecrets(String url) {
        String text = url.strip();
        Matcher scheme = CONFIGURED_SCHEME.matcher(text);
        String shown = scheme.lookingAt() ? scheme.group() : "";
        text = text.substring(shown.length());
        int end = indexOfPathStart(text);
        String authority = end < 0 ? text : text.substring(0, end);
        String rest = end < 0 ? "" : text.substring(end);
        if (hidesUserInformation(authority, rest)) return shown + "***";
        int at = authority.lastIndexOf('@');
        Matcher host = CONFIGURED_AUTHORITY.matcher(authority.substring(at + 1));
        host.matches();
        String port = host.group(2) == null ? "" : host.group(2);
        return shown + (at < 0 ? "" : "***@") + host.group(1) + (port.matches("(:[0-9]*)?") ? port : ":***")
                + (rest.isEmpty() || rest.equals("/") ? "" : "/...");
    }

    /**
     * The URI a setting gives.
     *
     * @param what what it is, for the message
     * @param text the value
     * @return the URI
     * @throws IllegalArgumentException if it is none; the message has it {@linkplain #withoutSecrets without secrets}
     */
    public static URI configuredUri(String what, String text) {
        try {
            return new URI(text);
        } catch (URISyntaxException e) {
            // (Not the exception, whose message repeats the value.)
            throw new IllegalArgumentException(what + " is invalid: " + e.getReason()
                    + (e.getIndex() >= 0 ? " at index " + e.getIndex() : "") + ": " + withoutSecrets(text));
        }
    }

    /**
     * Checks the URL of a chained proxy that a setting gives.
     *
     * @param setting the option, property or environment variable, which the message names
     * @param url its value, or null
     * @return {@code url}
     * @throws IllegalArgumentException if it is no such URL
     */
    public static String chainedProxyUrl(String setting, String url) {
        if (url == null || url.isBlank()) return url;
        try {
            UpstreamProxyManager.proxy(url);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(setting + ": " + e.getMessage(), e);
        }
        return url;
    }

    /**
     * Between two URLs of a list: a comma before a scheme. No URL of a proxy that is one alone has that: a
     * comma may be in its password, but not a slash.
     */
    private static final Pattern NEXT_URL = Pattern.compile("\\s*,\\s*(?=[A-Za-z][A-Za-z0-9+.-]*://)");

    /** {@code urls}, a setting's list of proxies that may be malformed, each {@linkplain #withoutSecrets without secrets}. */
    static String listWithoutSecrets(String urls) {
        return String.join(",", NEXT_URL.splitAsStream(urls.strip()).map(ProxyUtils::withoutSecrets).toList());
    }

    /**
     * The URLs of chained proxies that a setting lists, separated by commas, each checked as {@link
     * #chainedProxyUrl} does. All but the first need their scheme.
     *
     * @param setting the option or property, which the message names
     * @param urls its value, or null
     * @return the URLs, in their order; none for null or a blank value
     * @throws IllegalArgumentException if one is no such URL
     */
    public static List<String> chainedProxyUrls(String setting, String urls) {
        if (urls == null || urls.isBlank()) return List.of();
        List<String> all = List.of(NEXT_URL.split(urls.strip()));
        for (String url : all) {
            try {
                chainedProxyUrl(setting, url);
            } catch (IllegalArgumentException e) {
                // (Where one has a login, any other may be a part of it: nothing of it is said, nor kept as the cause.)
                if (urls.indexOf('@') >= 0 && url.indexOf('@') < 0) {
                    throw new IllegalArgumentException(setting + ": number " + (all.indexOf(url) + 1) + " of the list is no proxy's URL");
                }
                if (url.indexOf(',') < 0) throw e;
                throw new IllegalArgumentException(e.getMessage() + " (in a list, each proxy needs its scheme)", e);
            }
        }
        return all;
    }

    /**
     * Why a reverse proxy refuses {@code request}'s {@code Host} before its filters, or null: two
     * different ones, of which a filter might keep one and the routes judge the other, or one that is no
     * host and port ({@code evil.test/x}), of which the filters' URL would make another.
     */
    static String reverseHostRefusal(HttpRequest request) {
        if (request.headers().getAll(HttpHeaderNames.HOST).stream().map(h -> h.strip().toLowerCase(Locale.ROOT))
                .distinct().count() > 1) {
            return "two different Host fields";
        }
        String host = request.headers().get(HttpHeaderNames.HOST);
        if (host == null || host.isBlank()) return null;
        // (Its last group could be read as a port: refused, as such a target is.)
        if (unbracketedIpv6(host.strip())) return "the Host's IPv6 address needs brackets";
        try {
            HostAndPort.parse(host.strip(), 80);
            return null;
        } catch (IllegalArgumentException e) {
            return "the Host is not a host and port";
        }
    }

    /** {@code uri} with {@code ws://} as {@code http://} and {@code wss://} as {@code https://}; any other as it is. */
    static String httpScheme(String uri) {
        if (uri.regionMatches(true, 0, "ws://", 0, 5)) return "http://" + uri.substring(5);
        if (uri.regionMatches(true, 0, "wss://", 0, 6)) return "https://" + uri.substring(6);
        return uri;
    }

    /**
     * Why a {@code request}'s target, made origin-form and then left to the filters, cannot be judged
     * by routes, or null when it can: it is neither a path nor the {@code *} of {@code OPTIONS}, or has
     * a {@code #}.
     */
    static String pathRefusal(HttpRequest request) {
        return isAbsoluteUri(request.uri()) ? "the request target is not a path" : targetRefusal(request);
    }

    /** The default port for the scheme of an absolute URI (443 for https/wss, else 80). */
    static int defaultPort(String uri) {
        String lower = uri.toLowerCase(Locale.ROOT);
        return lower.startsWith("https://") || lower.startsWith("wss://") ? 443 : 80;
    }

    /**
     * Tests whether the request uses CONNECT.
     *
     * @param request the request being handled
     * @return whether the request method is CONNECT
     */
    public static boolean isCONNECT(HttpRequest request) {
        return HttpMethod.CONNECT.equals(request.method());
    }

    /**
     * Tests whether the request uses HEAD.
     *
     * @param request the request being handled
     * @return whether the request method is HEAD
     */
    public static boolean isHEAD(HttpRequest request) {
        return HttpMethod.HEAD.equals(request.method());
    }

    /**
     * Appends {@code <version> <alias>} to the {@code Via} header (RFC 9110 7.6.3).
     *
     * @param message the HTTP message whose Via header to append to
     * @param alias the name used in Via headers
     */
    public static void addVia(HttpMessage message, String alias) {
        HttpVersion v = message.protocolVersion();
        // HTTP/2 and later have no minor version: "2" (RFC 9110 section 7.6.3).
        String received = v.majorVersion() >= 2 && v.minorVersion() == 0
                ? Integer.toString(v.majorVersion()) : v.majorVersion() + "." + v.minorVersion();
        message.headers().add(HttpHeaderNames.VIA, received + " " + alias);
    }

    /**
     * Tests whether a header is specific to one transport connection.
     *
     * @param name the HTTP header name to test
     * @return whether the header must be removed before forwarding
     */
    public static boolean shouldRemoveHopByHopHeader(String name) {
        for (String h : HOP_BY_HOP) {
            if (h.equalsIgnoreCase(name)) return true;
        }
        return false;
    }

    /**
     * Removes the fixed set of hop-by-hop headers.
     *
     * @param headers the HTTP message headers to modify
     */
    public static void stripHopByHopHeaders(HttpHeaders headers) {
        headers.removeIf(ProxyUtils::shouldRemoveHopByHopHeader);
    }

    /**
     * Removes headers named as connection options in {@code Connection} (RFC 9110 7.6.1) or in the
     * non-standard {@code Proxy-Connection}, except the {@linkplain ProtectedHeaders
     * protected} fields ({@code Transfer-Encoding}, {@code X-Forwarded-For}, {@code Via}, ...),
     * which a token cannot remove.
     *
     * @param headers the HTTP message headers to modify
     */
    public static void stripConnectionTokens(HttpHeaders headers) {
        stripConnectionTokens(headers, ProtectedHeaders.DEFAULT);
    }

    /**
     * Removes the headers named in {@code Connection} and {@code Proxy-Connection}, except those in
     * {@code keep}: a token that names one is ignored, so the field is forwarded. RFC 9110 section
     * 7.6.1 lets an intermediary remove the listed fields; it does not oblige it to, and a client
     * that could list any field would be removing what a hop in front of the proxy, or the proxy,
     * added.
     *
     * @param headers the HTTP message headers to modify
     * @param keep the fields no token removes
     * @return how many tokens named a protected field that the message has, and were ignored
     */
    static int stripConnectionTokens(HttpHeaders headers, ProtectedHeaders keep) {
        if (!headers.contains(HttpHeaderNames.CONNECTION) && !headers.contains(HttpHeaderNames.PROXY_CONNECTION)) {
            return 0;
        }
        List<String> tokens = new ArrayList<>(headers.getAllElements(HttpHeaderNames.CONNECTION));
        tokens.addAll(headers.getAllElements(HttpHeaderNames.PROXY_CONNECTION));
        int ignored = 0;
        for (String token : tokens) {
            if (keep.contains(token)) {
                if (headers.contains(token)) ignored++;
            } else {
                headers.remove(token);
            }
        }
        return ignored;
    }

    /**
     * Does what a message's sender asks for in {@code Connection} and {@code Proxy-Connection}, as
     * the message arrives: the fields named there are removed, except those in {@code keep}, and so
     * are the tokens, which can then name nothing that is added to the message later. What is
     * about the connection itself stays for whoever reads it: {@code close}, {@code keep-alive},
     * {@code Upgrade} and the other {@linkplain #shouldRemoveHopByHopHeader fixed} hop-by-hop fields.
     *
     * @param headers the headers of the message
     * @param keep the fields no token removes
     * @return how many tokens named a protected field that the message has, and were ignored
     */
    static int applyConnectionTokens(HttpHeaders headers, ProtectedHeaders keep) {
        int ignored = 0;
        for (String field : new String[] {HttpHeaderNames.CONNECTION, HttpHeaderNames.PROXY_CONNECTION}) {
            if (!headers.contains(field)) continue;
            List<String> tokens = headers.getAllElements(field);
            List<String> kept = new ArrayList<>(tokens.size());
            for (String token : tokens) {
                if (isConnectionOption(token)) {
                    kept.add(token);
                } else if (keep.contains(token)) {
                    if (headers.contains(token)) ignored++;
                } else {
                    headers.remove(token);
                }
            }
            if (kept.size() == tokens.size()) continue;
            headers.remove(field);
            if (!kept.isEmpty()) headers.set(field, String.join(", ", kept));
        }
        return ignored;
    }

    /** Whether {@code headers} have a {@code Connection} or {@code Proxy-Connection} token that names a field ({@link #applyConnectionTokens}). */
    static boolean namesFields(HttpHeaders headers) {
        for (String field : new String[] {HttpHeaderNames.CONNECTION, HttpHeaderNames.PROXY_CONNECTION}) {
            if (!headers.contains(field)) continue;
            for (String token : headers.getAllElements(field)) {
                if (!isConnectionOption(token)) return true;
            }
        }
        return false;
    }

    private static boolean isConnectionOption(String token) {
        return token.equalsIgnoreCase("close") || token.equalsIgnoreCase("http2-settings")
                || shouldRemoveHopByHopHeader(token) && !token.equalsIgnoreCase(HttpHeaderNames.PROXY_AUTHORIZATION);
    }

    /**
     * Takes back a client's offer to switch to {@code h2c} (RFC 7540 section 3.2): that name in {@code
     * Upgrade}, {@code HTTP2-Settings}, and the {@code Connection} tokens for what is no longer there. The
     * server then answers over HTTP/1.1. Another protocol the client offers, {@code websocket} say, stays.
     *
     * @param headers the HTTP message headers to modify
     */
    static void dropHttp2Offer(HttpHeaders headers) {
        if (!headers.containsValue(HttpHeaderNames.UPGRADE, "h2c", true) && !headers.contains("HTTP2-Settings")) return;
        keepElements(headers, HttpHeaderNames.UPGRADE, protocol -> !protocol.equalsIgnoreCase("h2c"));
        headers.remove("HTTP2-Settings");
        boolean upgrades = headers.contains(HttpHeaderNames.UPGRADE);
        keepElements(headers, HttpHeaderNames.CONNECTION, token -> !token.equalsIgnoreCase("HTTP2-Settings")
                && (upgrades || !token.equalsIgnoreCase(HttpHeaderNames.UPGRADE)));
    }

    /** Leaves the elements of the list {@code field} that {@code keep} accepts, or no such field if none is left. */
    private static void keepElements(HttpHeaders headers, String field, java.util.function.Predicate<String> keep) {
        List<String> all = headers.getAllElements(field);
        List<String> kept = all.stream().filter(keep).toList();
        if (kept.size() == all.size()) return;
        headers.remove(field);
        if (!kept.isEmpty()) headers.set(field, String.join(", ", kept));
    }

    /**
     * For a proxy that leaves headers alone ({@code --transparent}): removes the tokens that name a
     * protected field from {@code Connection} and {@code Proxy-Connection}, and nothing else, so
     * that the next hop, which would act on them, cannot be told to remove those fields either. A
     * field left without tokens is removed.
     *
     * @param headers the HTTP message headers to modify
     * @param keep the protected fields
     * @return how many tokens were removed
     */
    static int dropProtectedConnectionTokens(HttpHeaders headers, ProtectedHeaders keep) {
        int dropped = 0;
        for (String field : new String[] {HttpHeaderNames.CONNECTION, HttpHeaderNames.PROXY_CONNECTION}) {
            if (!headers.contains(field)) continue;
            List<String> kept = new ArrayList<>();
            int before = dropped;
            for (String token : headers.getAllElements(field)) {
                if (keep.contains(token)) dropped++;
                else kept.add(token);
            }
            if (dropped != before) {
                headers.remove(field);
                if (!kept.isEmpty()) headers.set(field, String.join(", ", kept));
            }
        }
        return dropped;
    }

    /**
     * Whether any {@code Via} field of {@code headers} names {@code pseudonym} as the receiving
     * proxy (RFC 9110 section 7.6.3: {@code received-protocol RWS received-by [RWS comment]}), which
     * means the message has been through this proxy already. The comparison ignores case; commas
     * inside a comment or quoted text do not separate elements.
     *
     * @param headers the message's headers
     * @param pseudonym the name this proxy writes into {@code Via}
     * @return whether a {@code Via} element's received-by is {@code pseudonym}
     */
    static boolean viaNames(HttpHeaders headers, String pseudonym) {
        for (String field : headers.getAll(HttpHeaderNames.VIA)) {
            int depth = 0;
            boolean quoted = false;
            int start = 0;
            for (int i = 0; i <= field.length(); i++) {
                char c = i < field.length() ? field.charAt(i) : ',';
                if (quoted) {
                    if (c == '\\') i++;
                    else if (c == '"') quoted = false;
                } else if (c == '"') {
                    quoted = true;
                } else if (c == '(') {
                    depth++;
                } else if (c == ')' && depth > 0) {
                    depth--;
                } else if (c == ',' && depth == 0) {
                    if (viaElementNames(field.substring(start, i), pseudonym)) return true;
                    start = i + 1;
                }
            }
        }
        return false;
    }

    private static boolean viaElementNames(String element, String pseudonym) {
        String e = HttpHeaders.trimOws(element);
        int space = indexOfOws(e, 0);
        if (space < 0) return false;
        int from = space;
        while (from < e.length() && HttpHeaders.isOws(e.charAt(from))) from++;
        int to = indexOfOws(e, from);
        String receivedBy = to < 0 ? e.substring(from) : e.substring(from, to);
        return receivedBy.equalsIgnoreCase(pseudonym);
    }

    private static int indexOfOws(String s, int from) {
        for (int i = from; i < s.length(); i++) {
            if (HttpHeaders.isOws(s.charAt(i))) return i;
        }
        return -1;
    }

    /**
     * A {@code Via} pseudonym for one proxy instance, used when the operator sets none: {@code
     * microproxy-} and eight hex digits, chosen at random when the proxy is made. Two proxies in a
     * chain then never take each other's {@code Via} for a loop, and the name does not reveal the host.
     *
     * @return a new pseudonym
     */
    public static String newPseudonym() {
        byte[] bytes = new byte[4];
        new java.security.SecureRandom().nextBytes(bytes);
        return "microproxy-" + java.util.HexFormat.of().formatHex(bytes);
    }

    /** Removes the {@code sdch} coding, which the proxy cannot decode, from Accept-Encoding. */
    static void removeSdchEncoding(HttpHeaders headers) {
        String first = headers.get(HttpHeaderNames.ACCEPT_ENCODING);
        if (first == null) return;
        boolean sdch = false;
        for (int i = 0; i < headers.size() && !sdch; i++) {
            if (headers.nameAt(i).equalsIgnoreCase(HttpHeaderNames.ACCEPT_ENCODING)) {
                String v = headers.valueAt(i);
                for (int k = 0; k + 4 <= v.length() && !sdch; k++) sdch = v.regionMatches(true, k, "sdch", 0, 4);
            }
        }
        if (!sdch) return;
        List<String> values = headers.getAll(HttpHeaderNames.ACCEPT_ENCODING);
        List<String> kept = new ArrayList<>();
        for (String v : values) {
            for (String coding : HttpHeaders.splitList(v)) {
                if (!coding.toLowerCase(Locale.ROOT).startsWith("sdch")) {
                    kept.add(coding);
                }
            }
        }
        headers.remove(HttpHeaderNames.ACCEPT_ENCODING);
        if (!kept.isEmpty()) {
            headers.set(HttpHeaderNames.ACCEPT_ENCODING, String.join(", ", kept));
        }
    }

    /** Whether the client keeps the connection open, honouring {@code Proxy-Connection} too. */
    static boolean isClientKeepAlive(HttpRequest request) {
        HttpHeaders h = request.headers();
        if (h.containsValue(HttpHeaderNames.CONNECTION, "close", true)
                || h.containsValue(HttpHeaderNames.PROXY_CONNECTION, "close", true)) {
            return false;
        }
        if (request.protocolVersion().isKeepAliveDefault()) {
            return true;
        }
        return h.containsValue(HttpHeaderNames.CONNECTION, "keep-alive", true)
                || h.containsValue(HttpHeaderNames.PROXY_CONNECTION, "keep-alive", true);
    }

    /**
     * Tests whether the message requests or confirms a WebSocket upgrade.
     *
     * @param request the request being handled
     * @return whether the message requests or confirms a WebSocket upgrade
     */
    public static boolean isSwitchingToWebSocketProtocol(HttpRequest request) {
        return request.headers().containsValue(HttpHeaderNames.UPGRADE, "websocket", true)
                && request.headers().containsValue(HttpHeaderNames.CONNECTION, "upgrade", true);
    }

    /**
     * Tests whether the message requests or confirms a WebSocket upgrade.
     *
     * @param response the response being handled
     * @return whether the message requests or confirms a WebSocket upgrade
     */
    public static boolean isSwitchingToWebSocketProtocol(HttpResponse response) {
        return response.status().code() == 101
                && response.headers().containsValue(HttpHeaderNames.UPGRADE, "websocket", true);
    }

    /**
     * Whether a response delimits its own body (rather than by closing the connection). See RFC
     * 9112 6.3.
     *
     * @param response the response being handled
     * @return whether a response delimits its own body (rather than by closing the connection)
     */
    public static boolean isResponseSelfTerminating(HttpResponse response) {
        int code = response.status().code();
        if ((code >= 100 && code < 200) || code == 204 || code == 304) {
            return true;
        }
        if (response.headers().contains(HttpHeaderNames.TRANSFER_ENCODING)) {
            return HttpUtil.isTransferEncodingChunked(response);
        }
        return response.headers().contains(HttpHeaderNames.CONTENT_LENGTH);
    }

    /** {@return the current time as an IMF-fixdate} */
    public static String httpDate() {
        long second = System.currentTimeMillis() / 1000;
        CachedDate cached = lastDate;
        if (cached == null || cached.second() != second) {
            cached = new CachedDate(second, HTTP_DATE.format(
                    Instant.ofEpochSecond(second).atZone(ZoneOffset.UTC)));
            lastDate = cached;
        }
        return cached.text();
    }

    private record CachedDate(long second, String text) {}

    /** The last formatted date: one string per second however many responses need it. */
    private static volatile CachedDate lastDate;

    /**
     * Creates a plain-text response with {@code body}, a Date and an exact Content-Length. The
     * proxy's own error bodies never repeat request input and are marked {@code nosniff}, so a
     * crafted URL cannot become markup in a browser.
     *
     * @param version the HTTP protocol version
     * @param status the response status
     * @param body the plain-text response body
     * @return the framed plain-text response
     */
    public static FullHttpResponse createFullHttpResponse(
            HttpVersion version, HttpResponseStatus status, String body) {
        byte[] bytes = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        FullHttpResponse response = new DefaultFullHttpResponse(version, status, bytes);
        HttpHeaders headers = response.headers();
        headers.set(HttpHeaderNames.DATE, httpDate());
        if (bytes.length > 0) {
            headers.set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
            headers.set("X-Content-Type-Options", "nosniff");
        }
        headers.set(HttpHeaderNames.CONTENT_LENGTH, bytes.length);
        return response;
    }

    /** {@return the local host name, used as the default {@code Via} alias} */
    public static String getHostName() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (UnknownHostException e) {
            return "microproxy";
        }
    }
}
