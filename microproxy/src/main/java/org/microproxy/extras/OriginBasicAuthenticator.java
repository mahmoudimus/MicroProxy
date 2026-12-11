package org.microproxy.extras;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.BiPredicate;
import org.microproxy.AuthResult;
import org.microproxy.FlowContext;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.http.DefaultFullHttpResponse;
import org.microproxy.http.FullHttpResponse;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpResponseStatus;
import org.microproxy.http.HttpVersion;

/**
 * A {@link ProxyAuthenticator} for origin-style HTTP Basic authentication (RFC 7617), meant for a
 * reverse-tunnel relay's {@link org.microproxy.RelayOptions.Builder#userAuthenticator
 * userAuthenticator}: it reads {@code Authorization: Basic ...} rather than {@code
 * Proxy-Authorization}, rejects credentials containing ASCII control characters ({@code 0x00}-{@code
 * 0x1F}, {@code 0x7F}, per RFC 7617 Section 2) or invalid UTF-8, checks credentials on every
 * request, and answers missing or invalid credentials with {@code 401 Unauthorized} and {@code
 * WWW-Authenticate: Basic realm="...", charset="UTF-8"} rather than {@code 407}.
 *
 * <p>Credentials created with {@link #ofUsers(Map)} or {@link #ofUsers(String, Map)} are stored
 * only as SHA-256 digests and compared in constant time ({@link MessageDigest#isEqual}), including
 * a dummy comparison for unknown user names, so neither {@link #toString()} nor timing exposes
 * passwords.
 *
 * <p>Instances are immutable and thread-safe (assuming any custom {@link BiPredicate} validator is
 * thread-safe).
 */
public final class OriginBasicAuthenticator implements ProxyAuthenticator {

    /** The default authentication realm: {@value}. */
    public static final String DEFAULT_REALM = "Restricted";

    /** Digest compared against when a presented user is not in a static table, to keep timing uniform. */
    private static final byte[] DUMMY_DIGEST = sha256("");

    private final String realm;
    private final String wwwAuthenticate;
    private final BiPredicate<String, String> validator;

    private OriginBasicAuthenticator(String realm, BiPredicate<String, String> validator) {
        this.realm = checkRealm(realm);
        this.wwwAuthenticate = "Basic realm=\"" + escapeQuoted(this.realm) + "\", charset=\"UTF-8\"";
        this.validator = Objects.requireNonNull(validator, "validator");
    }

    /**
     * Authenticates {@code Authorization: Basic} credentials with {@code validator}, advertising
     * {@value #DEFAULT_REALM} as the realm.
     *
     * @param validator decides whether {@code (userName, password)} is valid
     * @return the authenticator
     * @throws NullPointerException if {@code validator} is null
     */
    public static OriginBasicAuthenticator of(BiPredicate<String, String> validator) {
        return new OriginBasicAuthenticator(DEFAULT_REALM, validator);
    }

    /**
     * Authenticates {@code Authorization: Basic} credentials with {@code validator}, advertising
     * {@code realm} in {@code WWW-Authenticate}.
     *
     * @param realm the authentication realm (no control characters)
     * @param validator decides whether {@code (userName, password)} is valid
     * @return the authenticator
     * @throws IllegalArgumentException if {@code realm} contains a control character
     * @throws NullPointerException if {@code realm} or {@code validator} is null
     */
    public static OriginBasicAuthenticator of(String realm, BiPredicate<String, String> validator) {
        return new OriginBasicAuthenticator(realm, validator);
    }

    /**
     * Authenticates {@code Authorization: Basic} credentials against a fixed map of {@code
     * user -> password}, advertising {@value #DEFAULT_REALM} as the realm. Passwords are stored
     * only as SHA-256 digests and compared in constant time.
     *
     * @param users map of user names to passwords (user names must be non-blank and contain no {@code :};
     *     neither user names nor passwords may contain ASCII control characters)
     * @return the authenticator
     * @throws IllegalArgumentException if {@code users} is empty, a user name is blank or contains
     *     {@code :}, or a user name or password contains an ASCII control character
     * @throws NullPointerException if {@code users}, a user name, or a password is null
     */
    public static OriginBasicAuthenticator ofUsers(Map<String, String> users) {
        return ofUsers(DEFAULT_REALM, users);
    }

    /**
     * Authenticates {@code Authorization: Basic} credentials against a fixed map of {@code
     * user -> password}, advertising {@code realm} in {@code WWW-Authenticate}. Passwords are
     * stored only as SHA-256 digests and compared in constant time.
     *
     * @param realm the authentication realm (no control characters)
     * @param users map of user names to passwords (user names must be non-blank and contain no {@code :};
     *     neither user names nor passwords may contain ASCII control characters)
     * @return the authenticator
     * @throws IllegalArgumentException if {@code realm} contains a control character, {@code users}
     *     is empty, a user name is blank or contains {@code :}, or a user name or password contains
     *     an ASCII control character
     * @throws NullPointerException if {@code realm}, {@code users}, a user name, or a password is null
     */
    public static OriginBasicAuthenticator ofUsers(String realm, Map<String, String> users) {
        Objects.requireNonNull(users, "users");
        if (users.isEmpty()) {
            throw new IllegalArgumentException("users must not be empty");
        }
        Map<String, byte[]> digests = new LinkedHashMap<>();
        users.forEach((user, password) -> {
            Objects.requireNonNull(user, "user");
            Objects.requireNonNull(password, "password");
            if (user.isBlank()) {
                throw new IllegalArgumentException("user name must not be blank");
            }
            if (user.indexOf(':') >= 0) {
                throw new IllegalArgumentException("a Basic auth user name cannot contain ':'");
            }
            if (hasControlChar(user)) {
                throw new IllegalArgumentException("a Basic auth user name must not contain control characters");
            }
            if (hasControlChar(password)) {
                throw new IllegalArgumentException("a Basic auth password must not contain control characters");
            }
            digests.put(user, sha256(password));
        });
        Map<String, byte[]> frozen = Collections.unmodifiableMap(digests);
        return new OriginBasicAuthenticator(realm, (user, password) -> {
            if (user == null || password == null) return false;
            byte[] presented = sha256(password);
            byte[] expected = frozen.get(user);
            if (expected == null) {
                MessageDigest.isEqual(presented, DUMMY_DIGEST);
                return false;
            }
            return MessageDigest.isEqual(presented, expected);
        });
    }

    @Override
    public boolean authenticate(String userName, String password) {
        if (userName == null || password == null
                || userName.indexOf(':') >= 0
                || hasControlChar(userName) || hasControlChar(password)) {
            return false;
        }
        return validator.test(userName, password);
    }

    @Override
    public String getRealm() {
        return realm;
    }

    @Override
    public boolean authenticateEveryRequest() {
        return true;
    }

    @Override
    public AuthResult authenticate(HttpRequest request, FlowContext flow) {
        List<String> values = request.headers().getAll(HttpHeaderNames.AUTHORIZATION);
        if (values.size() != 1) {
            return challenge();
        }
        String value = values.getFirst().strip();
        if (!value.regionMatches(true, 0, "Basic ", 0, 6)) {
            return challenge();
        }
        String decoded = decodeUtf8Base64(value.substring(6).strip());
        if (decoded == null) {
            return challenge();
        }
        int colon = decoded.indexOf(':');
        if (colon < 0) {
            return challenge();
        }
        String user = decoded.substring(0, colon);
        String password = decoded.substring(colon + 1);
        if (hasControlChar(user) || hasControlChar(password)) {
            return challenge();
        }
        return authenticate(user, password) ? AuthResult.accept(user) : challenge();
    }

    private AuthResult challenge() {
        FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                HttpResponseStatus.UNAUTHORIZED, "Unauthorized\n");
        response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=UTF-8");
        response.headers().set(HttpHeaderNames.CONTENT_LENGTH, String.valueOf(response.content().length));
        response.headers().set(HttpHeaderNames.WWW_AUTHENTICATE, wwwAuthenticate);
        return AuthResult.reject(response);
    }

    @Override
    public String toString() {
        return "OriginBasicAuthenticator[realm=" + realm + "]";
    }

    /** Decodes Base64 as strict UTF-8; returns {@code null} on malformed Base64 or UTF-8. */
    private static String decodeUtf8Base64(String token) {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(token);
        } catch (IllegalArgumentException e) {
            return null;
        }
        try {
            return UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /** RFC 7617 Section 2: user-id and password MUST NOT contain US-ASCII CTLs ({@code 0x00}-{@code 0x1F}, {@code 0x7F}). */
    private static boolean hasControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c == 0x7f) return true;
        }
        return false;
    }

    private static String checkRealm(String realm) {
        Objects.requireNonNull(realm, "realm");
        for (int i = 0; i < realm.length(); i++) {
            char c = realm.charAt(i);
            if (c < 0x20 || c == 0x7f || c > 0xff) {
                throw new IllegalArgumentException("realm must not contain control or non-ISO-8859-1 characters");
            }
        }
        return realm;
    }

    /** Escapes {@code \} and {@code "} for an RFC 9110 {@code quoted-string}. */
    private static String escapeQuoted(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' || c == '"') sb.append('\\');
            sb.append(c);
        }
        return sb.toString();
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError("SHA-256 is required by the JDK", e);
        }
    }
}
