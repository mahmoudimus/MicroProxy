package org.microproxy.impl;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.microproxy.http.FullHttpRequest;
import org.microproxy.http.HttpHeaders;
import org.microproxy.http.HttpMethod;
import org.microproxy.http.HttpRequest;
import org.microproxy.http.HttpVersion;

/**
 * What the proxy did to a request to send it to one chained proxy: the proxy's credentials, what its
 * {@link org.microproxy.ChainedProxy#filterRequest} changed, and the framing and other fields put on
 * the head as it was written. A request that goes again may go another way, straight to the server or
 * through another proxy, which must not see them: they are {@linkplain #undo undone} first.
 *
 * <p>Only they are. What filters do to the request in between stays, also to something changed here:
 * each thing goes back to what it was only while it still is what the change made it, and of a header
 * field with several values, or a trailer's, what the change put in is taken out of what followed.
 * Header fields go back to their very places and spellings when none was changed in between, else
 * name by name. A value is the change's when it is still a field of its own: one that a later filter
 * wrote into a list with others ({@code a, hop, b}) stays, as that filter's. (The bytes of a body's
 * array that the change itself altered in place are not restored; a content that was set is.)
 */
final class HopChanges {

    /** A request as it was at one moment; {@code content} and {@code trailers} are null if it has none of its own. */
    private record State(HttpMethod method, String uri, HttpVersion version, byte[] content, HttpHeaders headers,
            HttpHeaders trailers) {

        static State of(HttpRequest request) {
            FullHttpRequest full = request instanceof FullHttpRequest f ? f : null;
            return new State(request.method(), request.uri(), request.protocolVersion(),
                    full != null ? full.content() : null, request.headers().copy(),
                    full != null ? full.trailingHeaders().copy() : null);
        }
    }

    /** {@code content} is a copy of the content the change set, null if it set none. */
    private record Change(State before, State after, byte[] content) {}

    /** The changes, the last one first. */
    private final Deque<Change> changes = new ArrayDeque<>();

    /** Runs {@code change}, which changes {@code request} for the hop, and remembers what it did. */
    void make(HttpRequest request, Runnable change) {
        State before = State.of(request);
        change.run();
        State after = State.of(request);
        // (A copy: what is done to its bytes later is not the change's.)
        changes.push(new Change(before, after, after.content == before.content ? null : after.content.clone()));
    }

    /** Takes what was done for the hop out of {@code request}: the one it was done to, or a copy of it. */
    void undo(HttpRequest request) {
        for (Change change : changes) undo(request, change.before, change.after, change.content);
    }

    private static void undo(HttpRequest request, State before, State after, byte[] content) {
        if (request.method().equals(after.method)) request.setMethod(before.method);
        if (request.uri().equals(after.uri)) request.setUri(before.uri);
        if (request.protocolVersion().equals(after.version)) request.setProtocolVersion(before.version);
        restore(request.headers(), before.headers, after.headers);
        if (request instanceof FullHttpRequest full) {
            if (content != null && Arrays.equals(full.content(), content)) full.setContent(before.content);
            restore(full.trailingHeaders(), before.trailers, after.trailers);
        }
    }

    private static void restore(HttpHeaders headers, HttpHeaders before, HttpHeaders after) {
        if (before.entries().equals(after.entries())) return;
        if (headers.entries().equals(after.entries())) {
            headers.set(before);
            return;
        }
        Set<String> names = new LinkedHashSet<>();
        for (String name : before.names()) names.add(name.toLowerCase(Locale.ROOT));
        for (String name : after.names()) names.add(name.toLowerCase(Locale.ROOT));
        for (String name : names) {
            List<Map.Entry<String, String>> was = fields(before, name);
            List<Map.Entry<String, String>> made = fields(after, name);
            if (was.equals(made)) continue;
            List<Map.Entry<String, String>> now = fields(headers, name);
            List<Map.Entry<String, String>> without = without(now, was, made);
            if (without.equals(now)) continue;
            headers.remove(name);
            for (Map.Entry<String, String> field : without) headers.add(field.getKey(), field.getValue());
        }
    }

    /**
     * {@code now}, the fields of a name that were {@code was} and that the change made {@code made},
     * without the change: where all it made is still there, however spelled, {@code was} instead, with
     * what was added since. Else (some of it was removed or set anew since) what is there but for the
     * values the change brought, with {@code was} in their place when none of it is left.
     */
    private static List<Map.Entry<String, String>> without(List<Map.Entry<String, String>> now,
            List<Map.Entry<String, String>> was, List<Map.Entry<String, String>> made) {
        if (now.equals(made)) return was;
        Set<String> original = values(was);
        Set<String> brought = values(made);
        brought.removeAll(original);
        List<Map.Entry<String, String>> kept = new ArrayList<>();
        // Where the first of what the change made was, with all of it there; and the first it brought.
        int firstMade = -1;
        int firstBrought = -1;
        List<Map.Entry<String, String>> added = new ArrayList<>();
        int found = 0;
        for (Map.Entry<String, String> field : now) {
            String value = field.getValue();
            boolean isMade = found < made.size() && value.equals(made.get(found).getValue());
            if (isMade && found++ == 0) firstMade = added.size();
            if (brought.contains(value)) {
                if (firstBrought < 0) firstBrought = kept.size();
            } else {
                kept.add(field);
                if (!isMade) added.add(field);
            }
        }
        if (found > 0 && found == made.size()) {
            added.addAll(firstMade, was);
            return added;
        }
        if (firstBrought >= 0 && kept.stream().noneMatch(field -> original.contains(field.getValue()))) {
            kept.addAll(firstBrought, was);
        }
        return kept;
    }

    private static Set<String> values(List<Map.Entry<String, String>> fields) {
        Set<String> values = new HashSet<>();
        for (Map.Entry<String, String> field : fields) values.add(field.getValue());
        return values;
    }

    /** The fields called {@code name}, as they are spelled. */
    private static List<Map.Entry<String, String>> fields(HttpHeaders headers, String name) {
        List<Map.Entry<String, String>> fields = new ArrayList<>();
        for (Map.Entry<String, String> field : headers.entries()) {
            if (field.getKey().equalsIgnoreCase(name)) fields.add(Map.entry(field.getKey(), field.getValue()));
        }
        return fields;
    }
}
