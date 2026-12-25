package org.microproxy.impl;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import org.microproxy.JwtProvider;
import org.microproxy.JwtProvider.Location;
import org.microproxy.ReverseRoutes.JwtRule;
import org.microproxy.VerifiedIdentity;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.impl.JwtToken.Refused;
import org.microproxy.impl.JwtToken.Status;

/**
 * The JSON Web Tokens of a reverse proxy's requests: finds them, asks the providers a route's rule
 * names ({@link JwtVerifier}), and changes the request as they say. {@link ClientConnection} calls
 * it as a request arrives ({@link #arrived}), before anything else reads its URL, and for its route's
 * rule ({@link #authorize}), before the filters and again if they send it to a route with another.
 *
 * <p>Thread-safe. Tokens and claims are never logged.
 */
final class JwtAuthentication implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(JwtAuthentication.class.getName());

    /** How many forged tokens one client address may send at once, and how many more each second, before they are checked one at a time. */
    static final int FORGED_BURST = 100;
    static final int FORGED_PER_SECOND = 10;
    /** How many addresses are remembered for that, those that sent one last. */
    static final int MAX_ADDRESSES = 10_000;

    /** How long a token waits for its signature's turn: half the processors check some, the others serve requests. */
    static final long CHECK_WAIT_MILLIS = 1000;

    /** Makes what fetches a provider's keys. */
    @FunctionalInterface
    interface Fetches {
        JwksSource.Fetch of(JwtProvider provider);
    }

    /**
     * The tokens a request arrived with, wherever a provider looks for them; its own to keep.
     *
     * @param tokens the tokens by their place, all where a place has several
     */
    record Tokens(Map<Location, List<String>> tokens) {}

    /**
     * What a rule makes of a request.
     *
     * @param status {@code OK}, or why it is refused
     * @param identity who sent it; null for no one the rule asks about
     */
    record Outcome(Status status, VerifiedIdentity identity) {}

    /** Fields that some servers take another method from. No preflight has them, nor a body. */
    private static final List<String> METHOD_OVERRIDES = List.of("X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override");

    private static final Outcome ANYONE = new Outcome(Status.OK, null);

    private final Map<String, JwtVerifier> verifiers = new LinkedHashMap<>();
    /** A digest of what each file had that a provider's keys are from, or are fetched by: of what was read, not of what is there. */
    private final Map<java.nio.file.Path, String> files = new LinkedHashMap<>();
    private final ScheduledThreadPoolExecutor timer;
    private final ProxyStats.JwtStats stats;
    private final LongSupplier clock;
    private final boolean bypassPreflight;
    /** The signatures that may be checked at once. */
    final Semaphore checks;
    /** The fields providers write, in lower case with {@code -} for {@code _}. */
    private final Set<String> written = new TreeSet<>();
    private final Set<Location> locations = new java.util.LinkedHashSet<>();
    private final Set<String> parameters = new TreeSet<>();
    /** One address: how much of its allowance is used, and the turn its tokens take past it. */
    private static final class Forger {
        /** When its allowance is whole again, in nanoseconds of {@link #clock}. Guarded by {@link #forgers}. */
        private long whole;
        private final Semaphore turn = new Semaphore(1, true);
    }

    /** The addresses that have used some of their allowance. Guarded by itself. */
    private final Map<String, Forger> forgers;

    private static Map<String, Forger> forgers() {
        return new LinkedHashMap<>(16, 0.75f, true) {
            private static final long serialVersionUID = 1L;

            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Forger> eldest) {
                return size() > MAX_ADDRESSES;
            }
        };
    }

    /**
     * @param providers the providers, each with a name of its own
     * @param bypassPreflight whether CORS preflights need no token
     * @param clock nanoseconds, as {@link System#nanoTime}
     * @param millis the time, in milliseconds since 1970
     * @throws IllegalStateException if a file has no keys
     */
    JwtAuthentication(List<JwtProvider> providers, boolean bypassPreflight, Fetches fetches, ProxyStats.JwtStats stats,
            LongSupplier clock, LongSupplier millis) {
        this(providers, bypassPreflight, fetches, stats, clock, millis, null);
    }

    /**
     * @param before the one that this is to replace, or null: a provider that is as it was there keeps its keys and the
     *     tokens known, and clients the allowance they have used. Followed by {@link #replace} or {@link #abandon}
     */
    JwtAuthentication(List<JwtProvider> providers, boolean bypassPreflight, Fetches fetches, ProxyStats.JwtStats stats,
            LongSupplier clock, LongSupplier millis, JwtAuthentication before) {
        this.checks = before != null ? before.checks : new Semaphore(Math.max(1, Runtime.getRuntime().availableProcessors() / 2));
        this.forgers = before != null ? before.forgers : forgers();
        this.bypassPreflight = bypassPreflight;
        this.stats = stats;
        this.clock = clock;
        if (before != null) {
            this.timer = before.timer;
        } else {
            this.timer = new ScheduledThreadPoolExecutor(1, r -> {
                Thread t = new Thread(r, "microproxy-jwks");
                t.setDaemon(true);
                return t;
            });
            timer.setRemoveOnCancelPolicy(true);
        }
        // (Each file once, whoever names it: they have the keys of one reading, and its digest.)
        Map<java.nio.file.Path, JwtKeys> read = new LinkedHashMap<>();
        for (JwtProvider p : providers) {
            java.nio.file.Path jwks = p.localJwks().orElse(null);
            if (jwks != null && !read.containsKey(jwks)) {
                byte[] file = bytes(p);
                read.put(jwks, read(p, file));
                files.put(jwks, digest(file));
            }
            JwtKeys local = jwks == null ? null : read.get(jwks);
            JwtVerifier was = before == null ? null : before.verifiers.get(p.name());
            java.nio.file.Path ca = p.remoteJwksCaFile().orElse(null);
            String trust = ca == null ? null : files.computeIfAbsent(ca, JwtAuthentication::digest);
            if (was != null && was.provider.equals(p) && (ca == null || trust.equals(before.files.get(ca)))
                    && (local == null || local.equals(was.keys.keys()))) {
                verifiers.put(p.name(), was);
            } else {
                JwksSource keys = local != null ? new JwksSource(p.name(), local)
                        : new JwksSource(p.name(), fetches.of(p), p.cacheDuration(), p.maxStale(), timer, clock,
                                stats.jwksFetchSuccess::inc, stats.jwksFetchFailed::inc);
                // (Its certificates were read by themselves: the same before and after.)
                if (ca != null && !trust.equals(digest(ca))) {
                    throw new IllegalStateException("the remote_jwks_ca_file of the JWT provider " + p.name() + " changes as it is read");
                }
                verifiers.put(p.name(), new JwtVerifier(p, keys, millis, stats.cacheHit::inc, stats.cacheMiss::inc));
            }
            for (String h : p.claimToHeaders().keySet()) written.add(plain(h));
            p.forwardPayloadHeader().ifPresent(h -> written.add(plain(h)));
            locations.addAll(p.locations());
            for (Location l : p.locations()) {
                if (l.kind() == Location.Kind.PARAMETER) parameters.add(l.name());
            }
        }
    }

    /** The keys of {@code provider} (for tests). */
    JwtKeys keys(String provider) {
        return verifiers.get(provider).keys.keys();
    }

    /** How many fetches are planned (for tests). */
    int planned() {
        return timer.getQueue().size();
    }

    /** Fetches the keys of {@code provider} now (for tests). */
    CompletableFuture<Void> fetch(String provider) {
        return verifiers.get(provider).keys.refresh();
    }

    /** Whether some keys are fetched. */
    boolean fetches() {
        return verifiers.values().stream().anyMatch(v -> v.provider.remoteJwks().isPresent());
    }

    /** How long ago keys were fetched, those of longest ago. */
    long ageSeconds() {
        return verifiers.values().stream().mapToLong(v -> v.keys.ageNanos()).max().orElse(0) / 1_000_000_000;
    }

    /** Whether {@code rule}'s providers are the same here as in {@code other}: what one let in, the other does. */
    boolean same(JwtRule rule, JwtAuthentication other) {
        return other != null && bypassPreflight == other.bypassPreflight
                && rule.providers().stream().allMatch(p -> verifiers.get(p) != null && verifiers.get(p) == other.verifiers.get(p));
    }

    /** Whether this is the same as {@code other} in all. */
    boolean same(JwtAuthentication other) {
        return bypassPreflight == other.bypassPreflight && files.equals(other.files) && List.copyOf(verifiers.values()).equals(List.copyOf(other.verifiers.values()));
    }

    /**
     * Fetches the keys of the providers that {@code before} does not have so, and waits for them, but not for long.
     *
     * @param by the scope that each of these fetches is made in, and no later one
     * @return the names of those that have none after that
     */
    List<String> startBeside(JwtAuthentication before, java.util.function.Supplier<DecisionLog.Scope> by) {
        List<JwtVerifier> made = notIn(before);
        made.forEach(v -> v.keys.hold());
        JwksSource.await(CompletableFuture.allOf(made.stream().map(v -> v.keys.refresh(by)).toArray(CompletableFuture[]::new)));
        return made.stream().filter(v -> v.keys.keys() == null).map(v -> v.provider.name()).toList();
    }

    private List<JwtVerifier> notIn(JwtAuthentication other) {
        return verifiers.values().stream().filter(v -> other == null || other.verifiers.get(v.provider.name()) != v).toList();
    }

    /** Takes the place of {@code before}, or of none: its own new providers go on fetching by themselves, and those it does not have end. */
    void replace(JwtAuthentication before) {
        notIn(before).forEach(v -> v.keys.go());
        if (before != null) before.notIn(this).forEach(JwtVerifier::end);
    }

    /** As {@link #close}, but waits for no fetch: each is interrupted, and what it brings is used by nobody. */
    void end() {
        verifiers.values().forEach(JwtVerifier::end);
        timer.shutdownNow();
    }

    /** Never takes the place of {@code before}, which goes on. */
    void abandon(JwtAuthentication before) {
        notIn(before).forEach(JwtVerifier::end);
        if (before == null) timer.shutdownNow();
    }

    /** A digest of what {@code file} has now; "none" for one that cannot be read. */
    static String digest(java.nio.file.Path file) {
        try {
            return digest(Files.readAllBytes(file));
        } catch (IOException e) {
            return "none";
        }
    }

    private static String digest(byte[] content) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(content));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java platform has SHA-256", e);
        }
    }

    /** The files that its providers' keys are from, or are fetched by, each with a digest of what it had as it was read. */
    Map<java.nio.file.Path, String> files() {
        return files;
    }

    private static String what(JwtProvider p) {
        return "the keys of the JWT provider " + p.name() + " (local_jwks " + p.localJwks().get() + ")";
    }

    private static byte[] bytes(JwtProvider p) {
        try {
            return Files.readAllBytes(p.localJwks().get());
        } catch (IOException e) {
            throw new IllegalStateException(what(p) + " cannot be read: " + e.getClass().getSimpleName(), e);
        }
    }

    private static JwtKeys read(JwtProvider p, byte[] file) {
        try {
            return JwtKeys.parse(file);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(what(p) + ": " + e.getMessage(), e);
        }
    }

    /** Fetches the keys that are at URLs, and waits for them, but not for long: without its keys, a provider's tokens are refused. */
    void start() {
        CompletableFuture<?>[] first = verifiers.values().stream().map(v -> v.keys.refresh()).toArray(CompletableFuture[]::new);
        JwksSource.await(CompletableFuture.allOf(first));
    }

    private static String plain(String header) {
        return header.toLowerCase(Locale.ROOT).replace('_', '-');
    }

    /** Whether a provider writes the field {@code header}, which no client then does. */
    boolean writes(String header) {
        return written.contains(plain(header));
    }

    /**
     * Takes note of the tokens of a request that has just arrived, and takes out of it what must not be
     * seen: tokens in its URL, and the fields only the providers write.
     */
    Tokens arrived(HttpRequest request) {
        HttpHeaders headers = request.headers();
        headers.removeIf(this::writes);
        Map<Location, List<String>> found = new LinkedHashMap<>();
        for (Location l : locations) {
            List<String> tokens = switch (l.kind()) {
                case HEADER -> inHeader(headers.getAll(l.name()), l.prefix());
                case COOKIE -> inCookies(headers.getAll("Cookie"), l.name());
                case PARAMETER -> List.of();
            };
            if (!tokens.isEmpty()) found.put(l, tokens);
        }
        if (!parameters.isEmpty()) takeParameters(request, found);
        return new Tokens(found);
    }

    /** The tokens in the fields of one name. Another field beside one with a token counts as one too: which a server reads is not known. */
    private static List<String> inHeader(List<String> values, String prefix) {
        if (values.stream().noneMatch(v -> starts(v, prefix))) return List.of();
        return values.stream().map(v -> starts(v, prefix) ? v.substring(prefix.length()).strip() : v).toList();
    }

    private static boolean starts(String value, String prefix) {
        return value.regionMatches(true, 0, prefix, 0, prefix.length());
    }

    private static List<String> inCookies(List<String> values, String name) {
        return values.stream().flatMap(v -> Arrays.stream(v.split(";"))).filter(pair -> isCookie(pair, name))
                .map(pair -> pair.substring(pair.indexOf('=') + 1).strip()).toList();
    }

    private static boolean isCookie(String pair, String name) {
        int equals = pair.indexOf('=');
        return equals > 0 && pair.substring(0, equals).strip().equals(name);
    }

    private void takeParameters(HttpRequest request, Map<Location, List<String>> found) {
        String uri = request.uri();
        int query = uri.indexOf('?');
        if (query < 0) return;
        StringBuilder kept = new StringBuilder();
        boolean taken = false;
        // (Some servers part parameters by a semicolon too. Each keeps the mark before it.)
        for (String marked : uri.substring(query).split("(?=[&;])", -1)) {
            String pair = marked.substring(1);
            int equals = pair.indexOf('=');
            String name = unescaped(equals < 0 ? pair : pair.substring(0, equals));
            if (!parameters.contains(name)) {
                kept.append(marked);
                continue;
            }
            taken = true;
            String token = equals < 0 ? "" : unescaped(pair.substring(equals + 1));
            for (Location l : locations) {
                if (l.kind() == Location.Kind.PARAMETER && l.name().equals(name)) {
                    found.computeIfAbsent(l, k -> new ArrayList<>()).add(token);
                }
            }
        }
        if (taken) request.setUri(uri.substring(0, query) + (kept.isEmpty() ? "" : "?" + kept.substring(1)));
    }

    /** {@code s} without its escapes of ASCII characters: no other is in a parameter's name here, nor in a token. */
    private static String unescaped(String s) {
        if (s.indexOf('%') < 0) return s;
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            int c = s.charAt(i) == '%' && i + 2 < s.length() && Character.digit(s.charAt(i + 1), 16) >= 0
                    && Character.digit(s.charAt(i + 2), 16) >= 0 ? Integer.parseInt(s.substring(i + 1, i + 3), 16) : -1;
            if (c > 0 && c < 128) {
                out.append((char) c);
                i += 2;
            } else {
                out.append(s.charAt(i));
            }
        }
        return out.toString();
    }

    /**
     * Applies {@code rule} to {@code request}: verifies its token, and has the request go on as the
     * token's provider says, without the token unless that forwards it. What an earlier rule had the
     * request carry is taken away first.
     *
     * @param body whether the request has a body, or may have one yet
     * @param client the client's address, which forged tokens are counted by
     */
    Outcome authorize(JwtRule rule, Tokens tokens, HttpRequest request, boolean body, InetSocketAddress client) {
        HttpHeaders headers = request.headers();
        headers.removeIf(this::writes);
        if (rule.providers().isEmpty()) return ANYONE;
        if (bypassPreflight && !body && HttpMethod.OPTIONS.equals(request.method()) && headers.contains("Origin")
                && headers.contains("Access-Control-Request-Method") && METHOD_OVERRIDES.stream().noneMatch(headers::contains)) {
            stats.corsPreflightBypassed.inc();
            // (A token here is not checked, so it goes no further.)
            hide(rule, headers);
            return ANYONE;
        }
        Outcome outcome = decide(rule, tokens, headers, client);
        (outcome.status() == Status.OK ? stats.allowed : stats.denied).inc();
        return outcome;
    }

    private Outcome decide(JwtRule rule, Tokens tokens, HttpHeaders headers, InetSocketAddress client) {
        Status refused = Status.MISSING;
        for (String name : rule.providers()) {
            JwtVerifier verifier = verifiers.get(name);
            List<Location> places = verifier.provider.locations().stream().filter(tokens.tokens()::containsKey).toList();
            List<String> found = places.stream().flatMap(l -> tokens.tokens().get(l).stream()).toList();
            if (found.isEmpty()) continue;
            if (found.size() > 1) return new Outcome(Status.SEVERAL, null);
            try {
                JwtVerifier.Verified verified = verifier.verify(found.getFirst(), gate(client));
                Map<String, String> fields = fields(verifier.provider, verified);
                // (Only this one is checked. The server would take another provider's for checked too.)
                Location own = verifier.provider.forward() ? places.getFirst() : null;
                for (String each : rule.providers()) hide(verifiers.get(each).provider, headers, own);
                fields.forEach(headers::add);
                return new Outcome(Status.OK, verified.identity());
            } catch (Refused e) {
                // (The one that says most: that of the provider whose token it is.)
                if (refused == Status.MISSING || refused == Status.UNKNOWN_ISSUER || e.status == Status.AUDIENCE) {
                    refused = e.status;
                }
            }
        }
        return refused == Status.MISSING && rule.allowMissing() ? ANYONE : new Outcome(refused, null);
    }

    /** Takes what is where {@code p} looks for tokens out of {@code headers}, but for the place {@code but}. */
    private static void hide(JwtProvider p, HttpHeaders headers, Location but) {
        for (Location l : p.locations()) {
            if (but != null && l.kind() == but.kind() && (l.name().equals(but.name())
                    || l.kind() == Location.Kind.HEADER && l.name().equalsIgnoreCase(but.name()))) {
                continue;
            }
            if (l.kind() == Location.Kind.COOKIE) removeCookie(headers, l.name());
            else if (l.kind() == Location.Kind.HEADER && !inHeader(headers.getAll(l.name()), l.prefix()).isEmpty()) {
                headers.remove(l.name());
            }
        }
    }

    /** Takes the tokens {@code rule}'s providers look for out of {@code headers}, whether they count or not. */
    void hide(JwtRule rule, HttpHeaders headers) {
        for (String name : rule.providers()) hide(verifiers.get(name).provider, headers, null);
    }

    private static void removeCookie(HttpHeaders headers, String name) {
        List<String> before = headers.getAll("Cookie");
        if (inCookies(before, name).isEmpty()) return;
        headers.remove("Cookie");
        for (String v : before) {
            List<String> kept = Arrays.stream(v.split(";")).map(String::strip)
                    .filter(pair -> !pair.isEmpty() && !isCookie(pair, name)).toList();
            if (!kept.isEmpty()) headers.add("Cookie", String.join("; ", kept));
        }
    }

    /** The fields a verified token has the request carry. */
    private static Map<String, String> fields(JwtProvider p, JwtVerifier.Verified verified) throws Refused {
        Map<String, String> fields = new LinkedHashMap<>();
        p.forwardPayloadHeader().ifPresent(h -> fields.put(h, verified.token().payload()));
        for (Map.Entry<String, String> e : p.claimToHeaders().entrySet()) {
            Object claim = verified.identity().claim(e.getValue()).orElse(null);
            if (claim == null) continue;
            String text = IdentityText.of(claim);
            byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
            if (claim instanceof Map || claim instanceof List) {
                fields.put(e.getKey(), Base64.getEncoder().encodeToString(utf8));
                continue;
            }
            // (Whole or not at all: a server that strips or cuts it would take the user for another.)
            if (text.isEmpty() || !text.equals(text.strip()) || text.chars().anyMatch(c -> c < ' ' || c == 127)) {
                throw new Refused(Status.BAD_CLAIM);
            }
            fields.put(e.getKey(), new String(utf8, StandardCharsets.ISO_8859_1));
        }
        return fields;
    }

    // --- forged tokens ------------------------------------------------------------------------------------

    private static final long STEP = TimeUnit.SECONDS.toNanos(1) / FORGED_PER_SECOND;

    /**
     * A client's way to have a signature checked. It uses some of its address's allowance, which a
     * genuine one gives back. Without any left its token waits until no other of the address is being
     * checked: others may share it, so they are not refused for one of them. In no case does it wait long.
     */
    JwtVerifier.Gate gate(InetSocketAddress client) {
        return new JwtVerifier.Gate() {
            private final String key = key(client);
            private Forger forger;
            private boolean alone;

            @Override
            public boolean enter() {
                long by = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(CHECK_WAIT_MILLIS);
                synchronized (forgers) {
                    forger = forgers.computeIfAbsent(key, k -> new Forger());
                    long now = clock.getAsLong();
                    if (forger.whole - now < 0) forger.whole = now;
                    alone = forger.whole - now > STEP * (FORGED_BURST - 1L);
                    if (!alone) forger.whole += STEP;
                }
                boolean turn = false;
                try {
                    turn = !alone || forger.turn.tryAcquire(CHECK_WAIT_MILLIS, TimeUnit.MILLISECONDS);
                    if (turn && checks.tryAcquire(Math.max(0, by - System.nanoTime()), TimeUnit.NANOSECONDS)) return true;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                if (turn) done(true);
                stats.rateLimited.inc();
                return false;
            }

            @Override
            public void leave(boolean genuine) {
                checks.release();
                done(genuine);
            }

            private void done(boolean giveBack) {
                if (alone) {
                    forger.turn.release();
                } else if (giveBack) {
                    synchronized (forgers) {
                        forger.whole -= STEP;
                        // (Only addresses with some used are remembered: those of genuine tokens crowd none out.)
                        if (forger.whole - clock.getAsLong() <= 0) forgers.remove(key, forger);
                    }
                }
            }
        };
    }

    /** An address, or for IPv6 the network one client has: its first 64 bits. */
    private static String key(InetSocketAddress client) {
        if (client == null || client.getAddress() == null) return "";
        byte[] a = client.getAddress().getAddress();
        return Base64.getEncoder().encodeToString(a.length == 16 ? Arrays.copyOf(a, 8) : a);
    }

    @Override
    public void close() {
        // (All first, then each waited for.)
        verifiers.values().forEach(v -> v.keys.stop());
        timer.shutdownNow();
        verifiers.values().forEach(JwtVerifier::close);
        LOG.log(Level.DEBUG, "no more keys of JWT providers are fetched");
    }
}
