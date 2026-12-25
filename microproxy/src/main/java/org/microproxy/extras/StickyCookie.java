/*
 * Ported from mitmproxy's mitmproxy/addons/stickycookie.py (https://github.com/mitmproxy/mitmproxy),
 * Copyright (c) 2013, Aldo Cortesi. Licensed under the MIT License; see
 * META-INF/LICENSE-mitmproxy.txt. MicroProxy changes: the jar follows RFC 6265 for Domain, Path,
 * Max-Age, Expires and Secure, keeps the cookies a client sends itself, and is one user's.
 */
package org.microproxy.extras;

import java.net.InetSocketAddress;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;
import org.microproxy.FlowContext;
import org.microproxy.HttpFilters;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpObject;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponse;

/**
 * Remembers the cookies servers set and sends them with later requests, as mitmproxy's {@code
 * stickycookie}, so that a session started in one of a user's clients carries over to the user's
 * others (a browser and a command-line tool, or replayed requests).
 *
 * <pre>{@code
 * bootstrap.plusFiltersSource(StickyCookie.matching(FlowFilter.parse("~d example.com")));
 * }</pre>
 *
 * <p>Each user of the proxy has a jar: cookies are logins, so one user's never go with another's
 * requests. A user is who the client authenticated as ({@link
 * org.microproxy.ClientDetails#getUserName()}). Clients that did not authenticate share a jar if
 * they come from a loopback address, and have none otherwise: an address may be many people's. A
 * proxy that listens beyond loopback, or serves a relay's tunnels as its agent, and has no login of
 * its own does not start with this addon, since it would do nothing for them. ({@link
 * ExternalAuthorization} does not tell it who a user is.) {@link #sharedByAllClients()} has one jar for everybody instead.
 *
 * <p>Every {@code Set-Cookie} from a server goes into the jar, following RFC 6265: a {@code Domain} attribute must cover the server's host (else the cookie is ignored) and
 * makes the cookie apply to its subdomains too, otherwise it applies to that host only; {@code
 * Path} defaults to the directory of the request path; {@code Max-Age} wins over {@code Expires},
 * and a cookie set to expire is removed from the jar; {@code Secure} cookies only go to {@code
 * https} URLs. Requests the filter matches get the jar's unexpired cookies for their host and
 * path, longest paths first, added to their {@code Cookie} header; a cookie the client sends
 * itself is kept rather than overridden. Ports are not told apart, as RFC 6265 says (mitmproxy
 * does). Domains are not checked against the public suffix list, beyond refusing a {@code Domain}
 * with no dot. Reads heads only.
 *
 * <p>A jar holds {@value #MAX_COOKIES} cookies, {@value #MAX_COOKIES_PER_DOMAIN} of a domain, and
 * none whose name and value are over {@value #MAX_COOKIE_LENGTH} characters; expired ones go first,
 * then the oldest. A jar takes {@value #MAX_JAR_BYTES} bytes at most, as counted by its characters,
 * and all of them {@value #MAX_BYTES}: the jars of the users not seen for longest go first, and
 * there are never over {@value #MAX_JARS}.
 */
public final class StickyCookie implements HttpFiltersSource {

    static final int MAX_COOKIES = 1000;
    static final int MAX_COOKIES_PER_DOMAIN = 50;
    static final int MAX_COOKIE_LENGTH = 4096;
    static final int MAX_JARS = 1000;
    static final int MAX_JAR_BYTES = 256 << 10;
    static final int MAX_BYTES = 32 << 20;

    /** Whose jar a request uses: a user's by name, or that of the clients without one. */
    private record Owner(String user) {}

    private static final Owner NAMELESS = new Owner(null);

    private final FlowFilter filter;
    private final Clock clock;
    private final boolean shared;
    private final ServerCheck check = new ServerCheck("stickycookie");
    private final ReentrantLock lock = new ReentrantLock();
    /** Each owner's cookies; the owner seen longest ago first. Guarded by {@link #lock}, and so are the jars. */
    private final Map<Owner, Jar> jars = new LinkedHashMap<>(16, 0.75f, true);
    /** What all jars take. */
    private long bytes;

    /** The time between two reloads that changed logins: a request is of the one it began in. Guarded by {@link #lock}. */
    private static final class Epoch {
        /** Who logged in as before after it, and the one that followed; null while it lasts. */
        Predicate<String> same;
        Epoch next;
    }

    private volatile Epoch epoch = new Epoch();

    /** One owner's cookies by (domain, path, name), in the order they were first set, and what they take. */
    private static final class Jar {
        final Map<Key, Stored> cookies = new LinkedHashMap<>();
        long bytes;
    }

    private StickyCookie(FlowFilter filter, Clock clock, boolean shared) {
        this.filter = Objects.requireNonNull(filter, "filter");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.shared = shared;
    }

    /**
     * The same with one jar for all clients, whoever they are: each acts with the logins of every
     * other. Only for clients that may, such as one person's.
     *
     * @return an addon with an empty jar
     */
    public StickyCookie sharedByAllClients() {
        return new StickyCookie(filter, clock, true);
    }

    /** {@return whether all clients share one jar ({@link #sharedByAllClients()})} */
    public boolean isSharedByAllClients() {
        return shared;
    }

    /** The jars of users who do not log in as before go: the next one of that name begins with an empty one. */
    @Override
    public void reloaded(Predicate<String> sameLogin) {
        lock.lock();
        try {
            for (Iterator<Map.Entry<Owner, Jar>> it = jars.entrySet().iterator(); it.hasNext(); ) {
                Map.Entry<Owner, Jar> e = it.next();
                String user = e.getKey().user;
                if (user == null || sameLogin.test(user)) continue;
                bytes -= e.getValue().bytes;
                it.remove();
            }
            Epoch next = new Epoch();
            epoch.same = sameLogin;
            epoch.next = next;
            epoch = next;
        } finally {
            lock.unlock();
        }
    }

    /** What a request that begins now is of, for {@link #remember(Object, String, String, HttpResponse)} (for tests). */
    Object begin() {
        return epoch;
    }

    /** Whether {@code owner} is who it was when a request of {@code begun} began. Holds the lock. */
    private static boolean same(Epoch begun, Owner owner) {
        if (owner.user == null) return true;
        for (Epoch e = begun; e.next != null; e = e.next) {
            if (!e.same.test(owner.user)) return false;
        }
        return true;
    }

    /** Whose cookies a request of {@code ctx} carries and sets; null for nobody's. */
    private Owner owner(FlowContext ctx) {
        if (shared) return NAMELESS;
        String user = ctx.getClientDetails().getUserName();
        if (user != null) return new Owner(user);
        // (A relay's users come through its tunnel, from wherever that is.)
        if (ctx.tunnelAgent().isPresent()) return null;
        InetSocketAddress client = ctx.getClientAddress();
        return client != null && client.getAddress() != null && client.getAddress().isLoopbackAddress() ? NAMELESS : null;
    }

    /**
     * Sticky cookies for the requests {@code filter} matches (body matchers do not match).
     *
     * @param filter the requests that get remembered cookies
     * @return the addon
     */
    public static StickyCookie matching(FlowFilter filter) {
        return new StickyCookie(filter, Clock.systemUTC(), false);
    }

    /**
     * Sticky cookies for the requests the expression matches, as {@code --stickycookie} takes it.
     *
     * @param filterExpression a flow filter expression
     * @return the addon
     * @throws IllegalArgumentException if the expression is invalid
     */
    public static StickyCookie of(String filterExpression) {
        return matching(FlowFilter.parse(filterExpression));
    }

    /** The requests that get remembered cookies. */
    FlowFilter filter() {
        return filter;
    }

    /** For tests: a jar that reads the time from {@code clock}. */
    static StickyCookie matching(FlowFilter filter, Clock clock) {
        return new StickyCookie(filter, clock, false);
    }

    /** {@return the sticky cookies among {@code filters}, a chain's sources included, or null if there are none} */
    public static StickyCookie find(HttpFiltersSource filters) {
        if (filters instanceof StickyCookie sticky) return sticky;
        if (filters instanceof HttpFiltersChain chain) {
            for (HttpFiltersSource s : chain.sources()) {
                StickyCookie found = find(s);
                if (found != null) return found;
            }
        }
        return null;
    }

    private record Key(String domain, String path, String name) {}

    private record Stored(String value, boolean hostOnly, boolean secure, Instant expiry) {}

    /**
     * The cookies held for clients without a user name, or for all with {@link
     * #sharedByAllClients()}, that have not expired, as {@code name=value} strings by {@code domain
     * path}; for inspection.
     *
     * @return a snapshot of the jar
     */
    public Map<String, List<String>> cookies() {
        return cookies(null);
    }

    /**
     * The cookies held for a user, as {@link #cookies()} has them.
     *
     * @param user the user's name, or null for the clients without one
     * @return a snapshot of the jar
     */
    public Map<String, List<String>> cookies(String user) {
        Instant now = clock.instant();
        Map<String, List<String>> out = new LinkedHashMap<>();
        lock.lock();
        try {
            Jar jar = jars.get(new Owner(user));
            for (Map.Entry<Key, Stored> e : jar == null ? Map.<Key, Stored>of().entrySet() : jar.cookies.entrySet()) {
                if (expired(e.getValue(), now)) continue;
                out.computeIfAbsent(e.getKey().domain + " " + e.getKey().path, k -> new ArrayList<>())
                        .add(e.getKey().name + "=" + e.getValue().value);
            }
        } finally {
            lock.unlock();
        }
        return out;
    }

    private static boolean expired(Stored s, Instant now) {
        return s.expiry != null && !s.expiry.isAfter(now);
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, FlowContext flowContext) {
        if (HttpMethod.CONNECT.equals(originalRequest.method())) return null;
        return new AddonFilters(originalRequest, flowContext) {
            private final Epoch begun = epoch;
            /** Whose the exchange is, judged once: the response's cookies are for whom the request's were. */
            private Owner owner;
            /** Whether the request goes to the server it names: a cookie is that server's alone. */
            private boolean verified;

            @Override
            public HttpResponse clientToProxyRequest(HttpObject httpObject) {
                if (httpObject instanceof HttpRequest r) {
                    request = r;
                    owner = owner(ctx);
                    verified = ServerCheck.verified(r, ctx);
                    if (filter == FlowFilter.ALL || filter.forServer().matches(flow(null))) {
                        if (verified) addCookies(begun, owner, r, Specs.url(r, ctx));
                        else if (owner != null) check.keptBack(r, ctx);
                    }
                }
                return null;
            }

            @Override
            public HttpObject serverToProxyResponse(HttpObject httpObject) {
                if (httpObject instanceof HttpResponse r && verified && ServerCheck.verified(request, ctx)) {
                    remember(begun, owner, Specs.url(request, ctx), r);
                }
                return httpObject;
            }
        };
    }

    /** What {@code user}'s cookies, and all, take by the count that is bounded (for tests). */
    long[] bytes(String user) {
        lock.lock();
        try {
            Jar jar = jars.get(new Owner(user));
            return new long[] {jar == null ? 0 : jar.bytes, bytes, jars.size()};
        } finally {
            lock.unlock();
        }
    }

    /** As the response's cookies are stored for {@code user}, for tests. */
    void remember(String user, String url, HttpResponse response) {
        remember(epoch, new Owner(user), url, response);
    }

    /** As the response to a request of {@code begun} ({@link #begin}), for tests. */
    void remember(Object begun, String user, String url, HttpResponse response) {
        remember((Epoch) begun, new Owner(user), url, response);
    }

    /** Those of {@code url} for the clients without a user name, for tests. */
    void remember(String url, HttpResponse response) {
        remember(epoch, NAMELESS, url, response);
    }

    /** As {@link #remember(String, HttpResponse)}. */
    void addCookies(HttpRequest request, String url) {
        addCookies(epoch, NAMELESS, request, url);
    }

    /** Stores the response's cookies set for {@code url} in {@code owner}'s jar. */
    private void remember(Epoch begun, Owner owner, String url, HttpResponse response) {
        List<String> headers = response.headers().getAll("Set-Cookie");
        if (headers.isEmpty() || owner == null) return;
        String host = FlowFilter.urlHost(url);
        String path = path(url);
        Instant now = clock.instant();
        Map<Key, Stored> set = new LinkedHashMap<>();
        for (String header : headers) {
            Cookies.SetCookie c = Cookies.parseSetCookie(header);
            if (c == null || c.name().length() + c.value().length() > MAX_COOKIE_LENGTH) continue;
            String domainAttr = c.attribute("domain");
            boolean hostOnly = domainAttr == null || domainAttr.isBlank();
            String domain = host;
            if (!hostOnly) {
                domain = domainAttr.strip().toLowerCase(Locale.ROOT);
                if (domain.startsWith(".")) domain = domain.substring(1);
                // The domain must cover the server, and be more than a top-level name.
                if (!Cookies.domainMatches(host, domain) || (domain.indexOf('.') < 0 && !domain.equals(host))) continue;
                if (domain.equals(host)) hostOnly = Cookies.isIpAddress(host);
            }
            String pathAttr = c.attribute("path");
            String cookiePath = pathAttr == null || !pathAttr.startsWith("/") ? Cookies.defaultPath(path) : pathAttr;
            set.put(new Key(domain, cookiePath, c.name()),
                    new Stored(c.value(), hostOnly, c.attributes().containsKey("secure"), Cookies.expiry(c, now)));
        }
        lock.lock();
        try {
            if (!same(begun, owner)) return;
            // (A jar is made for a cookie that goes into it alone: another's goes when there are too many.)
            Jar jar = jars.get(owner);
            for (Map.Entry<Key, Stored> e : set.entrySet()) {
                if (expired(e.getValue(), now)) {
                    if (jar != null) remove(jar, e.getKey());
                    continue;
                }
                if (jar == null) jars.put(owner, jar = new Jar());
                add(jar, e.getKey(), e.getValue(), now);
            }
            if (jar != null && jar.cookies.isEmpty()) jars.remove(owner);
            // (This owner's is the last of them.)
            while (jars.size() > MAX_JARS || bytes > MAX_BYTES) {
                bytes -= jars.remove(jars.keySet().iterator().next()).bytes;
            }
        } finally {
            lock.unlock();
        }
    }

    /** Puts a cookie into {@code jar}, and makes room for it: expired ones go, then the oldest, of its domain or of all. */
    private void add(Jar jar, Key key, Stored cookie, Instant now) {
        Stored before = jar.cookies.put(key, cookie);
        account(jar, size(key, cookie) - (before == null ? 0 : size(key, before)));
        if (jar.cookies.size() <= MAX_COOKIES_PER_DOMAIN && jar.bytes <= MAX_JAR_BYTES) return;
        for (Key k : List.copyOf(jar.cookies.keySet())) {
            if (expired(jar.cookies.get(k), now)) remove(jar, k);
        }
        long ofDomain = jar.cookies.keySet().stream().filter(k -> k.domain.equals(key.domain)).count();
        for (Iterator<Key> it = List.copyOf(jar.cookies.keySet()).iterator(); it.hasNext() && ofDomain > MAX_COOKIES_PER_DOMAIN; ) {
            Key k = it.next();
            if (!k.domain.equals(key.domain)) continue;
            remove(jar, k);
            ofDomain--;
        }
        while (jar.cookies.size() > MAX_COOKIES || jar.bytes > MAX_JAR_BYTES) remove(jar, jar.cookies.keySet().iterator().next());
    }

    private void remove(Jar jar, Key key) {
        Stored gone = jar.cookies.remove(key);
        if (gone != null) account(jar, -size(key, gone));
    }

    private void account(Jar jar, long more) {
        jar.bytes += more;
        bytes += more;
    }

    /** What a cookie takes, about: its characters, and some for the entry. */
    private static long size(Key key, Stored cookie) {
        return 128L + key.domain.length() + key.path.length() + key.name.length() + cookie.value.length();
    }

    /** Adds the cookies for {@code url} in {@code owner}'s jar to {@code request}, keeping the client's own. */
    private void addCookies(Epoch begun, Owner owner, HttpRequest request, String url) {
        if (owner == null) return;
        String host = FlowFilter.urlHost(url);
        String path = path(url);
        boolean secure = Specs.scheme(url).equals("https");
        Instant now = clock.instant();
        // (Copies, as the jar changes once the lock is given back.)
        record Match(String name, String value, int pathLength) {}
        List<Match> matching = new ArrayList<>();
        lock.lock();
        try {
            Jar jar = same(begun, owner) ? jars.get(owner) : null;
            if (jar == null) return;
            for (Map.Entry<Key, Stored> e : List.copyOf(jar.cookies.entrySet())) {
                Key k = e.getKey();
                Stored s = e.getValue();
                if (expired(s, now)) {
                    remove(jar, k);
                    continue;
                }
                boolean domainOk = s.hostOnly ? host.equals(k.domain) : Cookies.domainMatches(host, k.domain);
                if (domainOk && Cookies.pathMatches(path, k.path) && (secure || !s.secure)) {
                    matching.add(new Match(k.name, s.value, k.path.length()));
                }
            }
        } finally {
            lock.unlock();
        }
        if (matching.isEmpty()) return;
        // RFC 6265 5.4: longer paths first; otherwise in the order they were set.
        matching.sort(Comparator.comparingInt((Match m) -> -m.pathLength));
        List<String> existing = request.headers().getAll("Cookie");
        Set<String> sent = new HashSet<>();
        for (String header : existing) {
            for (Map.Entry<String, String> pair : Cookies.parseCookieHeader(header)) sent.add(pair.getKey());
        }
        StringBuilder cookie = new StringBuilder(String.join("; ", existing));
        for (Match m : matching) {
            if (!sent.add(m.name)) continue;
            if (!cookie.isEmpty()) cookie.append("; ");
            cookie.append(m.name).append('=').append(m.value);
        }
        request.headers().set("Cookie", cookie.toString());
    }

    /** The path of an absolute URL, without query or fragment. */
    private static String path(String url) {
        int start = url.indexOf("://");
        start = start < 0 ? 0 : url.indexOf('/', start + 3);
        if (start < 0) return "/";
        int end = start;
        while (end < url.length() && url.charAt(end) != '?' && url.charAt(end) != '#') end++;
        return url.substring(start, end);
    }
}
