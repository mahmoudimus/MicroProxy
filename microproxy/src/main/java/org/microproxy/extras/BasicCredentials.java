package org.microproxy.extras;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.microproxy.CredentialBinding;
import org.microproxy.ProxyAuthenticator;

/**
 * A {@link ProxyAuthenticator} for a fixed set of {@code Proxy-Authorization: Basic} credentials,
 * each of which may be bound to the client addresses it may be used from and the upstreams it may
 * reach ({@link CredentialBinding}). It is what {@code --proxy-auth-file} installs.
 *
 * <p>Passwords are kept only as SHA-256 digests and compared in constant time, with a dummy
 * comparison for a user that does not exist, as {@link OriginBasicAuthenticator} does. Each
 * configured credential gets request and byte counters of its own ({@code credential.<name>.*});
 * the user name is the credential's name.
 *
 * <h2>The file</h2>
 *
 * <p>UTF-8, one credential a line; blank lines and lines starting with {@code #} are skipped. A line
 * is {@code user:password}, split at the first {@code :} (the same lines as {@code
 * --tunnel-user-auth}), optionally followed by bindings, each a whitespace-separated {@code key=value}
 * token after the password:
 *
 * <pre>
 * alice:s3cret
 * bob:hunter2   source=10.0.0.0/8,192.0.2.7   upstream=api.example.com,*.cdn.example.com,203.0.113.0/24   ports=443,8000-8100
 * </pre>
 *
 * <ul>
 *   <li>{@code source=} client addresses and CIDR blocks the credential may be used from;
 *   <li>{@code upstream=} host names, {@code *.suffix}es (the names under it, not the suffix
 *       itself), addresses and CIDR blocks it may reach;
 *   <li>{@code ports=} ports and ranges it may reach.
 * </ul>
 *
 * <p>The tokens are taken from the end of the line while they start with one of those keys, and any
 * run of whitespace (spaces, tabs) separates them from each other and from the password, so a line
 * without them is read as it always was. A password may contain spaces and tabs, as {@code
 * two words}: everything from the first {@code :} up to the whitespace before the first binding token
 * is the password. What cannot be written on a line with bindings is a password that ends in
 * whitespace, or one whose last word starts with {@code source=}, {@code upstream=} or {@code ports=}.
 * A user name must not start or end with whitespace. A byte order mark at the start of the file is
 * ignored. Each key may appear once; an IPv6 address is written without brackets ({@code upstream=2001:db8::/32}).
 *
 * <p>Instances are immutable and thread-safe.
 */
public final class BasicCredentials implements ProxyAuthenticator {

    /** The default realm: {@value}. */
    public static final String DEFAULT_REALM = "Restricted Files";
    /** The name that is the metrics series of every credential without one of its own: no credential is called that. */
    public static final String RESERVED_NAME = "other";

    private static final byte[] DUMMY_DIGEST = sha256("");

    private final String realm;
    private final Map<String, byte[]> digests;
    private final Map<String, CredentialBinding> bindings;
    private final boolean bound;

    private BasicCredentials(String realm, Map<String, byte[]> digests, Map<String, CredentialBinding> bindings) {
        this.bound = bindings.values().stream().anyMatch(b -> !b.isUnrestricted());
        this.realm = realm;
        this.digests = Collections.unmodifiableMap(digests);
        this.bindings = Collections.unmodifiableMap(bindings);
    }

    /** {@return a builder} */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Reads the credentials file described in the class documentation.
     *
     * @param file the file
     * @return the authenticator
     * @throws IllegalArgumentException if the file cannot be read or a line is invalid (the message names the line)
     */
    public static BasicCredentials load(Path file) {
        List<String> lines;
        try {
            lines = Files.readAllLines(file, UTF_8);
        } catch (IOException e) {
            throw new IllegalArgumentException("cannot read " + file + ": " + e, e);
        }
        return parse(file.toString(), lines);
    }

    /**
     * Parses the lines of a credentials file.
     *
     * @param name what to call the source in errors
     * @param lines the lines
     * @return the authenticator
     * @throws IllegalArgumentException if a line is invalid (the message names the line) or there is no credential
     */
    public static BasicCredentials parse(String name, List<String> lines) {
        Builder b = builder();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            // (A file saved by an editor that writes a byte order mark starts with one.)
            if (i == 0 && line.startsWith("\uFEFF")) line = line.substring(1);
            if (line.isBlank() || line.stripLeading().startsWith("#")) continue;
            try {
                parseLine(b, line);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(name + " line " + (i + 1) + ": " + e.getMessage(), e);
            }
        }
        if (b.digests.isEmpty()) throw new IllegalArgumentException(name + " has no credentials");
        return b.build();
    }

    private static void parseLine(Builder b, String line) {
        int colon = line.indexOf(':');
        if (colon < 0) throw new IllegalArgumentException("expected user:password");
        String user = line.substring(0, colon);
        String rest = line.substring(colon + 1);
        String source = null;
        String upstream = null;
        String ports = null;
        String body = rest;
        boolean bound = false;
        while (true) {
            String trimmed = body.stripTrailing();
            int ws = trimmed.length() - 1;
            while (ws >= 0 && !Character.isWhitespace(trimmed.charAt(ws))) ws--;
            if (ws < 0) break;
            String token = trimmed.substring(ws + 1);
            if (token.startsWith("source=")) {
                if (source != null) throw new IllegalArgumentException("source= given twice");
                source = token.substring(7);
            } else if (token.startsWith("upstream=")) {
                if (upstream != null) throw new IllegalArgumentException("upstream= given twice");
                upstream = token.substring(9);
            } else if (token.startsWith("ports=")) {
                if (ports != null) throw new IllegalArgumentException("ports= given twice");
                ports = token.substring(6);
            } else {
                break;
            }
            bound = true;
            body = trimmed.substring(0, ws);
        }
        // The whitespace before the first binding token is the separator, however long it is.
        if (bound) body = body.stripTrailing();
        CredentialBinding.Builder binding = CredentialBinding.builder();
        if (source != null) binding.source(entries("source", source));
        if (upstream != null) binding.upstream(entries("upstream", upstream));
        if (ports != null) binding.ports(entries("ports", ports));
        b.add(user, body, binding.build());
    }

    private static String[] entries(String key, String value) {
        String[] entries = value.split(",", -1);
        for (String e : entries) {
            if (e.isBlank()) throw new IllegalArgumentException(key + "= has an empty entry: " + value);
        }
        return entries;
    }

    @Override
    public boolean authenticate(String userName, String password) {
        if (userName == null || password == null) return false;
        byte[] presented = sha256(password);
        byte[] expected = digests.get(userName);
        if (expected == null) {
            MessageDigest.isEqual(presented, DUMMY_DIGEST);
            return false;
        }
        return MessageDigest.isEqual(presented, expected);
    }

    @Override
    public boolean hasBindings() {
        return bound;
    }

    @Override
    public String getRealm() {
        return realm;
    }

    @Override
    public Map<String, CredentialBinding> credentials() {
        return bindings;
    }

    /**
     * {@return whether {@code user} is who it was: one that logs in with the same password here and in {@code other}, or one
     * that neither knows, whose name something else gave it; false for one that only one of them knows}
     *
     * @param other the other credentials
     * @param user the user's name
     */
    public boolean sameLogin(BasicCredentials other, String user) {
        byte[] mine = digests.get(user);
        byte[] others = other.digests.get(user);
        return mine == null || others == null ? mine == others : MessageDigest.isEqual(mine, others);
    }

    /** Whether {@code o} has the same realm, users, passwords and bindings: a file read again is the same if its content is. */
    @Override
    public boolean equals(Object o) {
        if (!(o instanceof BasicCredentials c) || !realm.equals(c.realm) || !bindings.equals(c.bindings)
                || !digests.keySet().equals(c.digests.keySet())) {
            return false;
        }
        boolean same = true;
        for (Map.Entry<String, byte[]> e : digests.entrySet()) same &= MessageDigest.isEqual(e.getValue(), c.digests.get(e.getKey()));
        return same;
    }

    @Override
    public int hashCode() {
        return Objects.hash(realm, bindings);
    }

    @Override
    public String toString() {
        return "BasicCredentials[realm=" + realm + ", credentials=" + bindings.keySet() + "]";
    }

    /** Collects credentials. */
    public static final class Builder {
        private final Map<String, byte[]> digests = new LinkedHashMap<>();
        private final Map<String, CredentialBinding> bindings = new LinkedHashMap<>();
        private String realm = DEFAULT_REALM;

        private Builder() {}

        /**
         * Sets the realm of the {@code Proxy-Authenticate} challenge.
         *
         * @param realm the realm
         * @return this builder
         */
        public Builder realm(String realm) {
            this.realm = Objects.requireNonNull(realm, "realm");
            return this;
        }

        /**
         * Adds a credential bound to nothing.
         *
         * @param user the user name, which is the credential's name
         * @param password the password
         * @return this builder
         * @throws IllegalArgumentException for a blank, repeated or reserved name, a control character, or an empty password
         */
        public Builder add(String user, String password) {
            return add(user, password, CredentialBinding.NONE);
        }

        /**
         * Adds a credential.
         *
         * @param user the user name, which is the credential's name
         * @param password the password
         * @param binding what it is bound to
         * @return this builder
         * @throws IllegalArgumentException for a blank, repeated or reserved name, a control character, or an empty password
         */
        public Builder add(String user, String password, CredentialBinding binding) {
            Objects.requireNonNull(user, "user");
            Objects.requireNonNull(password, "password");
            Objects.requireNonNull(binding, "binding");
            if (user.isBlank()) throw new IllegalArgumentException("user name must not be blank");
            if (!user.equals(user.strip())) {
                throw new IllegalArgumentException("a user name must not start or end with whitespace: [" + user + "]");
            }
            if (user.equals(RESERVED_NAME)) {
                throw new IllegalArgumentException("'" + RESERVED_NAME + "' is the metrics series of the users without"
                        + " a credential of their own: use another user name");
            }
            if (password.isEmpty()) throw new IllegalArgumentException("password must not be empty");
            if (hasControlChar(user) || hasControlChar(password)) {
                throw new IllegalArgumentException("a user name and a password must not contain control characters");
            }
            if (digests.containsKey(user)) throw new IllegalArgumentException("duplicate user " + user);
            digests.put(user, sha256(password));
            bindings.put(user, binding);
            return this;
        }

        /**
         * {@return the authenticator}
         *
         * @throws IllegalArgumentException if no credential was added
         */
        public BasicCredentials build() {
            if (digests.isEmpty()) throw new IllegalArgumentException("no credentials");
            return new BasicCredentials(realm, new LinkedHashMap<>(digests), new LinkedHashMap<>(bindings));
        }
    }

    private static boolean hasControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f) return true;
        }
        return false;
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError("SHA-256 is required by the JDK", e);
        }
    }
}
