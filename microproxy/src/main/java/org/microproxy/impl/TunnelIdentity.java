package org.microproxy.impl;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.function.Predicate;
import org.microproxy.AgentOptions;
import org.microproxy.http.HttpContent;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.LastHttpContent;

/**
 * Who a reverse tunnel's request is from, as the relay and the agent pass it on ({@link
 * AgentOptions#USER_HEADER}): the relay removes any {@code MicroProxy-User} a user sent as the
 * request arrives, before its filters and cache see the request, and sets it to the user it
 * authenticated as the request goes down a tunnel ({@link #toTunnel}); the agent removes it as the
 * request arrives unless {@link AgentOptions#forwardUser()} is on and the request came down a
 * tunnel, and, with {@link AgentOptions#stripAuthorization()}, removes {@code Authorization} too.
 *
 * <p>A field is removed under every name a backend may read as it: in any case, and with {@code
 * _} for {@code -} ({@code MicroProxy_User}), which CGI-style servers turn into the same variable
 * ({@code HTTP_MICROPROXY_USER}). Request trailers never carry the identity: the field is removed
 * from them on both sides, whatever {@code forwardUser} says.
 */
final class TunnelIdentity {

    /**
     * The request field in which a relay names those that it set itself to tell of the user ({@link
     * ForwardedHeaders}), and that nobody changed since: an agent's cache takes these at their word, and any
     * other for the user's own. The relay removes it from what users send, the agent from what goes on.
     */
    static final String TOLD_HEADER = "MicroProxy-Forwarded";

    private static final String AUTHORIZATION = "Authorization";

    private TunnelIdentity() {}

    /**
     * Removes what {@code request}, just arrived at a relay or an agent and before its filters,
     * must not carry on, and returns its body, which removes the same from the request's trailers.
     *
     * @param agent the agent's options; null on a relay
     * @param fromTunnel whether the request came down one of the agent's tunnels (from the relay)
     * @return {@code body}, or a body that strips the trailers it ends with
     */
    static MessageBody arrived(HttpRequest request, MessageBody body, AgentOptions agent, boolean fromTunnel) {
        boolean keepUser = agent != null && agent.forwardUser() && fromTunnel;
        boolean stripAuthorization = agent != null && agent.stripAuthorization();
        if (!keepUser) remove(request.headers(), AgentOptions.USER_HEADER);
        remove(request.headers(), TOLD_HEADER);
        if (stripAuthorization) remove(request.headers(), AUTHORIZATION);
        if (body == null || !body.hasBody()) return body;
        return new StrippedTrailers(body, n -> sameField(n, AgentOptions.USER_HEADER) || sameField(n, TOLD_HEADER)
                || stripAuthorization && sameField(n, AUTHORIZATION));
    }

    /**
     * Sets a relay's request's {@code MicroProxy-User} to {@code user} as it goes down a tunnel,
     * after its filters: whatever the request carries under that name now goes, and the field is
     * set only when there is a user. A name outside ASCII goes as its UTF-8 bytes ({@link
     * #fieldValue}).
     *
     * @param user the user the relay authenticated, or null for none
     */
    static void toTunnel(HttpRequest request, String user) {
        remove(request.headers(), AgentOptions.USER_HEADER);
        if (user != null && !user.isEmpty() && isFieldValue(user)) {
            request.headers().set(AgentOptions.USER_HEADER, fieldValue(user));
        }
    }

    /** Names those of {@code told} that {@code request} still has as the relay set them, as it goes down a tunnel. */
    static void toldToTunnel(HttpRequest request, java.util.Map<String, org.microproxy.ForwardedField> told) {
        remove(request.headers(), TOLD_HEADER);
        java.util.List<String> names = told.entrySet().stream().filter(e -> request.headers().getAll(e.getKey()).equals(java.util.List.of(e.getValue().value())))
                .map(java.util.Map.Entry::getKey).toList();
        if (!names.isEmpty()) request.headers().set(TOLD_HEADER, String.join(", ", names));
    }

    /**
     * {@code user} as a field value: as it is in ASCII, else its UTF-8 bytes, one char per byte,
     * which is how fields are sent (HPACK and HTTP/1.1 take a char as the byte of the same value,
     * and refuse one above {@code U+00FF}). A backend decodes the field as UTF-8, as for Go's
     * inverting-proxy, whose {@code --forward-user-id} sends a name's UTF-8 bytes.
     */
    static String fieldValue(String user) {
        for (int i = 0; i < user.length(); i++) {
            if (user.charAt(i) >= 0x80) {
                return new String(user.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
            }
        }
        return user;
    }

    /** Whether {@code value} can be sent as a field value as it is: no control characters (RFC 9110 section 5.5). */
    static boolean isFieldValue(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 && c != '\t' || c == 0x7f) return false;
        }
        return value.equals(value.strip());
    }

    /** Removes every field of {@code headers} a backend may read as {@code name}. */
    static void remove(HttpHeaders headers, String name) {
        if (headers == null || headers.isEmpty()) return;
        headers.removeIf(n -> sameField(n, name));
    }

    /** Whether {@code field} is {@code name} in any case, with {@code _} for {@code -}. */
    static boolean sameField(String field, String name) {
        return field.length() == name.length() && field.replace('_', '-').equalsIgnoreCase(name);
    }

    /** A body whose trailers lose some fields. */
    static final class StrippedTrailers implements MessageBody {

        private final MessageBody body;
        private final Predicate<String> lost;

        StrippedTrailers(MessageBody body, Predicate<String> lost) {
            this.body = body;
            this.lost = lost;
        }

        /** Whether {@code trailers} have a field to remove. */
        private boolean needsStripping(HttpHeaders trailers) {
            return trailers != null && trailers.names().stream().anyMatch(lost);
        }

        /** Removes the fields from {@code trailers}. */
        private void strip(HttpHeaders trailers) {
            trailers.removeIf(lost);
        }

        @Override
        public boolean hasBody() {
            return body.hasBody();
        }

        @Override
        public long declaredLength() {
            return body.declaredLength();
        }

        @Override
        public boolean isDone() {
            return body.isDone();
        }

        @Override
        public HttpContent next() throws IOException {
            HttpContent content = body.next();
            if (content instanceof LastHttpContent last && needsStripping(last.trailingHeaders())) {
                strip(last.trailingHeaders());
            }
            return content;
        }

        @Override
        public int read(byte[] dst, int off, int len) throws IOException {
            return body.read(dst, off, len);
        }

        @Override
        public void awaitInput() throws IOException {
            body.awaitInput();
        }

        @Override
        public HttpHeaders trailers() {
            HttpHeaders trailers = body.trailers();
            if (!needsStripping(trailers)) return trailers;
            // A copy: the body's own may be read again (a replayed request's).
            HttpHeaders copy = trailers.copy();
            strip(copy);
            return copy;
        }

        @Override
        public boolean hasBufferedInput() {
            return body.hasBufferedInput();
        }
    }
}
