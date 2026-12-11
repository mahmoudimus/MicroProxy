package org.microproxy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * A {@link TunnelAuthenticator} that accepts an agent whose {@code Authorization: Bearer} token is
 * one of the tokens of the backend it asks for ({@code MicroProxy-Backend}). The tokens come from a
 * file ({@link #fromFile}) or an environment variable ({@link #fromEnv}), one {@code
 * backend=token} entry per line:
 *
 * <pre>
 * # backend=token
 * notebooks=3q2+7w8hY1vX0kQm
 * notebooks=Z9aF0cE4pL2sR7tU   # the next token, while agents move to it
 * grafana=mN5bV8cX1zL4kJ7h
 * </pre>
 *
 * <ul>
 *   <li>Entries are separated by line breaks or commas (an environment variable may hold {@code
 *       a=t1,b=t2}); spaces around an entry and around its {@code =} are ignored.
 *   <li>{@code #} starts a comment that runs to the end of the line; blank lines are skipped. The
 *       last line needs no line break.
 *   <li>A backend may have several tokens, all accepted: add the new one, move the agents to it,
 *       then remove the old one.
 *   <li>A token is a bearer token (RFC 6750 {@code b64token}: letters, digits and {@code
 *       -._~+/}, then any {@code =} padding), and belongs to one backend only.
 * </ul>
 *
 * <p>Error messages name the source and the line, and quote nothing from the entry: an entry
 * that is not a {@code backend=token} pair, such as a bare token whose {@code =} padding looks like
 * the separator, may be all token. Tokens are kept only as their
 * SHA-256 digests, which are compared in constant time ({@link MessageDigest#isEqual}), each
 * presented token with every token of its backend, so neither the time an answer takes nor where
 * a match is tells an attacker anything about the tokens. The {@link TunnelPrincipal#agentId()}
 * of an accepted agent is the source and the entry's number, such as {@code tunnel-tokens#2},
 * which logs may show.
 *
 * <p>Instances are immutable and thread-safe. To pick up a changed file, load it again and
 * restart the relay.
 */
public final class TunnelTokens implements TunnelAuthenticator {

    /** How presented digests are compared with the known ones: in constant time. */
    static final BiPredicate<byte[], byte[]> CONSTANT_TIME = MessageDigest::isEqual;

    /** RFC 6750 section 2.1, {@code b64token}. */
    private static final Pattern B64TOKEN = Pattern.compile("[A-Za-z0-9\\-._~+/]+=*");

    /** A known token: its digest, and the agent identity it grants. */
    private record Token(byte[] digest, String agentId) {}

    /** The entry a token was first seen in, while parsing. */
    private record Owner(String backend, int line) {}

    private final Map<String, List<Token>> byBackend;
    private final String source;
    private final int count;
    /** {@link #CONSTANT_TIME}, except in tests that watch the comparisons. */
    final BiPredicate<byte[], byte[]> equality;

    private TunnelTokens(Map<String, List<Token>> byBackend, String source, int count,
            BiPredicate<byte[], byte[]> equality) {
        this.byBackend = byBackend;
        this.source = source;
        this.count = count;
        this.equality = equality;
    }

    /** These tokens, compared with {@code equality} instead: for tests. */
    TunnelTokens withEquality(BiPredicate<byte[], byte[]> equality) {
        return new TunnelTokens(byBackend, source, count, Objects.requireNonNull(equality));
    }

    /**
     * Reads the tokens from a file (UTF-8).
     *
     * @param file the file of {@code backend=token} lines
     * @return the tokens; agent identities start with the file's name
     * @throws IOException if the file cannot be read
     * @throws IllegalArgumentException if an entry is invalid, or the file has none
     */
    public static TunnelTokens fromFile(Path file) throws IOException {
        String text = Files.readString(file, StandardCharsets.UTF_8);
        Path name = file.getFileName();
        return parse(text, name == null ? file.toString() : name.toString());
    }

    /**
     * Reads the tokens from an environment variable.
     *
     * @param variable the variable's name, such as {@code MICROPROXY_TUNNEL_TOKENS}
     * @return the tokens; agent identities start with {@code $variable}
     * @throws IllegalArgumentException if the variable is not set, an entry is invalid, or it has
     *     none
     */
    public static TunnelTokens fromEnv(String variable) {
        return fromEnv(variable, System::getenv);
    }

    /** {@link #fromEnv(String)}, reading the variable from {@code env}: for tests. */
    static TunnelTokens fromEnv(String variable, Function<String, String> env) {
        Objects.requireNonNull(variable, "variable");
        String text = env.apply(variable);
        if (text == null) throw new IllegalArgumentException("environment variable " + variable + " is not set");
        return parse(text, "$" + variable);
    }

    /**
     * Parses tokens in the file format (see the class description).
     *
     * @param text the {@code backend=token} entries
     * @param source what the text is, for error messages and agent identities, such as a file name
     * @return the tokens
     * @throws IllegalArgumentException if an entry is invalid, or there are none
     */
    public static TunnelTokens parse(String text, String source) {
        Objects.requireNonNull(text, "text");
        Objects.requireNonNull(source, "source");
        if (source.isBlank() || source.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("the source must be a name without control characters");
        }
        Map<String, List<Token>> byBackend = new LinkedHashMap<>();
        Map<String, Owner> owners = new java.util.HashMap<>(); // digest (hex) -> first entry
        int count = 0;
        String[] lines = text.split("\r\n|\r|\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            int hash = line.indexOf('#');
            if (hash >= 0) line = line.substring(0, hash);
            for (String entry : line.split(",", -1)) {
                entry = entry.strip();
                if (entry.isEmpty()) continue;
                String where = source + " line " + (i + 1);
                int eq = entry.indexOf('=');
                if (eq < 0) throw new IllegalArgumentException(where + ": expected backend=token");
                String backend = entry.substring(0, eq).strip();
                String token = entry.substring(eq + 1).strip();
                // The messages quote nothing of the entry: what looks like a backend may be a
                // token, as in a bare base64 token, which splits at its = padding.
                if (!TunnelPrincipal.isValidBackend(backend)) {
                    throw new IllegalArgumentException(where + ": the backend name is not valid (1 to 63 of a-z,"
                            + " 0-9, '-' and '_', starting with a letter or digit), or the line is not backend=token");
                }
                if (!B64TOKEN.matcher(token).matches()) {
                    throw new IllegalArgumentException(where + ": the token is "
                            + (token.isEmpty() ? "empty" : "not a bearer token (letters, digits and -._~+/, then any =)"));
                }
                byte[] digest = sha256(token);
                String key = java.util.HexFormat.of().formatHex(digest);
                Owner owner = owners.putIfAbsent(key, new Owner(backend, i + 1));
                if (owner != null) {
                    if (owner.backend.equals(backend)) continue; // listed twice: once is enough
                    throw new IllegalArgumentException(where + ": the token is also the token of another backend, on line "
                            + owner.line + "; a token belongs to one backend");
                }
                count++;
                byBackend.computeIfAbsent(backend, b -> new ArrayList<>()).add(new Token(digest, source + "#" + count));
            }
        }
        if (count == 0) throw new IllegalArgumentException(source + " has no backend=token entries");
        Map<String, List<Token>> frozen = new LinkedHashMap<>();
        byBackend.forEach((b, tokens) -> frozen.put(b, List.copyOf(tokens)));
        return new TunnelTokens(Collections.unmodifiableMap(frozen), source, count, CONSTANT_TIME);
    }

    /**
     * Accepts the agent when its bearer token is one of its backend's.
     *
     * @param hello the agent's request
     * @return the backend and the token's identity ({@code source#n}), or null when the request
     *     names no backend, has no bearer token, or the token is not one of the backend's
     */
    @Override
    public TunnelPrincipal authenticate(TunnelHello hello) {
        String backend = hello.backend();
        String token = hello.bearerToken();
        if (backend == null || token == null) return null;
        List<Token> tokens = byBackend.get(backend);
        if (tokens == null) return null;
        byte[] presented = sha256(token);
        Token match = null;
        for (Token known : tokens) {
            // Every token is compared, whichever matches.
            if (equality.test(presented, known.digest) && match == null) match = known;
        }
        return match == null ? null : new TunnelPrincipal(backend, match.agentId);
    }

    /** {@return the backends that have tokens, in the order they first appear} */
    public Set<String> backends() {
        return byBackend.keySet();
    }

    /** {@return the source and how many tokens and backends it has; never a token} */
    @Override
    public String toString() {
        return "TunnelTokens[" + source + ": " + count + " token" + (count == 1 ? "" : "s") + " for "
                + byBackend.size() + " backend" + (byBackend.size() == 1 ? "" : "s") + "]";
    }

    private static byte[] sha256(String token) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing", e); // every JDK has it
        }
    }
}
