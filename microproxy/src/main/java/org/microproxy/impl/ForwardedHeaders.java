package org.microproxy.impl;

import java.net.InetSocketAddress;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.microproxy.ForwardedField;
import org.microproxy.ForwardedHeadersAction;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpHeaders;

/**
 * The request fields in which a reverse proxy and a relay tell the servers who the client is ({@link
 * ForwardedHeadersAction}): takes out what a client says of itself, and sets what the proxy knows.
 */
final class ForwardedHeaders {

    static final String FOR = "X-Forwarded-For";
    static final String PROTO = "X-Forwarded-Proto";
    static final String HOST = "X-Forwarded-Host";
    static final String FORWARDED = "Forwarded";

    private ForwardedHeaders() {}

    /**
     * Whether a server may take {@code name}, in any case and with {@code _} read as {@code -}, for the word of
     * a hop on its client. (Not a client certificate's: {@link ProtectedHeaders#namesClientCertificate}.)
     */
    static boolean tells(String name) {
        // (Few names start so: the usual ones cost one look.)
        if (name.isEmpty() || "xXfF".indexOf(name.charAt(0)) < 0) return false;
        String n = name.replace('_', '-').toLowerCase(Locale.ROOT);
        return (n.startsWith("x-forwarded") || n.equals("forwarded") || n.equals("x-real-ip"))
                && !ProtectedHeaders.namesClientCertificate(n);
    }

    /**
     * What is known of a request's client.
     *
     * @param peer who connected; null if that is not known
     * @param trusted whether {@code peer} is a hop that is believed
     * @param hops which peers are believed
     * @param scheme {@code http} or {@code https}, as the client used it
     */
    record Client(InetSocketAddress peer, boolean trusted, ProxyProtocol.TrustedSources hops, String scheme) {}

    /**
     * Applies {@code action} to {@code headers}, a request's.
     *
     * @param family the field that trusted hops write, and this proxy after them
     * @param hostToSend the name to send for the {@code Host} the client sent, or null for none
     * @return the fields set, by their names in lower case
     */
    static Map<String, ForwardedField> apply(ForwardedHeadersAction action, HttpHeaders headers, Client client,
            ClientAddresses.Header family, UnaryOperator<String> hostToSend) {
        if (action == ForwardedHeadersAction.KEEP) return Map.of();
        boolean set = action == ForwardedHeadersAction.SET;
        boolean lists = family == ClientAddresses.Header.X_FORWARDED_FOR;
        String field = lists ? FOR : FORWARDED;
        List<String> before = set && client.trusted()
                ? ClientAddresses.vouched(client.hops(), family, headers.getAll(field)) : List.of();
        boolean others = set && lists && client.trusted();
        headers.removeIf(name -> tells(name) && !(others && isOther(name)));
        if (!set) return Map.of();

        Map<String, ForwardedField> fields = new LinkedHashMap<>();
        String address = client.peer() == null || client.peer().getAddress() == null ? null : address(client.peer());
        List<String> hosts = headers.getAll(HttpHeaderNames.HOST);
        String host = hosts.size() == 1 ? hostToSend.apply(hosts.getFirst()) : null;
        if (!lists) {
            StringBuilder value = new StringBuilder();
            StringBuilder said = new StringBuilder();
            StringBuilder schemes = new StringBuilder();
            for (String element : before) {
                value.append(element).append(", ");
                String rest = ClientAddresses.withoutNode(element, schemes);
                if (!rest.isEmpty()) said.append(rest).append(", ");
            }
            value.append("for=").append(address == null ? "unknown" : address.indexOf(':') < 0 ? address : "\"[" + address + "]\"")
                    .append(";proto=").append(client.scheme());
            if (host != null) {
                String quoted = ";host=\"" + host.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
                value.append(quoted);
                said.append(quoted);
            }
            set(headers, fields, FORWARDED, value.toString(), schemes + client.scheme(), said.toString());
            return fields;
        }
        String list = String.join(", ", before);
        if (address != null) list = list.isEmpty() ? address : list + ", " + address;
        if (!list.isEmpty()) set(headers, fields, FOR, list, "", "");
        set(headers, fields, PROTO, client.scheme(), client.scheme(), "");
        List<String> theirs = headers.getAll(HOST);
        if (theirs.size() == 1) fields.put(HOST.toLowerCase(Locale.ROOT), new ForwardedField(theirs.getFirst(), "", theirs.getFirst()));
        else if (theirs.isEmpty() && host != null) set(headers, fields, HOST, host, "", host);
        return fields;
    }

    /**
     * What a relay told of the user in {@code headers}, a request that came down its tunnel: the fields that
     * it names in {@link TunnelIdentity#TOLD_HEADER}, by their names in lower case. One that cannot be read is left out.
     */
    static Map<String, ForwardedField> fromRelay(HttpHeaders headers) {
        List<String> named = headers.getAllElements(TunnelIdentity.TOLD_HEADER).stream().map(n -> n.strip().toLowerCase(Locale.ROOT)).toList();
        if (named.isEmpty()) return Map.of();
        Map<String, ForwardedField> fields = new LinkedHashMap<>();
        for (String name : List.of(FOR, PROTO, HOST, FORWARDED)) {
            String key = name.toLowerCase(Locale.ROOT);
            List<String> values = headers.getAll(name);
            if (!named.contains(key) || values.size() != 1) continue;
            String value = values.getFirst();
            switch (name) {
                case FOR -> fields.put(key, new ForwardedField(value, "", ""));
                case HOST -> fields.put(key, new ForwardedField(value, "", value));
                case PROTO -> {
                    if (value.equals("http") || value.equals("https")) fields.put(key, new ForwardedField(value, value, ""));
                }
                default -> {
                    List<String> elements = ClientAddresses.elements(value);
                    if (elements == null) continue;
                    StringBuilder schemes = new StringBuilder();
                    StringBuilder others = new StringBuilder();
                    for (String element : elements) {
                        String rest = ClientAddresses.withoutNode(element, schemes);
                        if (!rest.isEmpty()) others.append(rest).append(", ");
                    }
                    fields.put(key, new ForwardedField(value, schemes.toString(), others.toString()));
                }
            }
        }
        return fields;
    }

    /** Whether {@code name}, a trusted hop's {@code X-Forwarded-*}, stays as it is. */
    private static boolean isOther(String name) {
        return name.regionMatches(true, 0, "x-forwarded-", 0, 12) && !name.equalsIgnoreCase(FOR);
    }

    private static void set(HttpHeaders headers, Map<String, ForwardedField> fields, String name, String value, String scheme,
            String others) {
        headers.set(name, value);
        fields.put(name.toLowerCase(Locale.ROOT), new ForwardedField(value, scheme, others));
    }

    /** The IP address alone, without a port or an interface. */
    private static String address(InetSocketAddress address) {
        String text = address.getAddress().getHostAddress();
        int zone = text.indexOf('%');
        return zone < 0 ? text : text.substring(0, zone);
    }
}
