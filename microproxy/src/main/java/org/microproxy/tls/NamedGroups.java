package org.microproxy.tls;

import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * Orders the JDK's named groups for the TLS connections the proxy makes itself: {@code
 * secp256r1} (P-256) stays enabled but moves to the end, as in curl (curl/curl#24326). Every other
 * group keeps its presence and order. Browser-profile ClientHellos keep the browsers' own order
 * and do not use this class.
 */
public final class NamedGroups {

    private static final String P256 = "secp256r1";

    private NamedGroups() {}

    /**
     * {@code groups} with {@code secp256r1} moved to the end.
     *
     * @param groups the named groups in preference order, or null
     * @return the same groups with {@code secp256r1} last; null for null
     */
    public static String[] p256Last(String[] groups) {
        if (groups == null) return null;
        List<String> ordered = new ArrayList<>(groups.length);
        boolean p256 = false;
        for (String g : groups) {
            if (P256.equals(g)) p256 = true;
            else ordered.add(g);
        }
        if (p256) ordered.add(P256);
        return ordered.toArray(String[]::new);
    }

    /**
     * Sets {@code params}' named groups to {@code defaults}' with {@code secp256r1} last. Leaves
     * {@code params} alone when {@code defaults} names no groups.
     *
     * @param params the parameters to change
     * @param defaults the platform's default parameters
     */
    public static void applyP256Last(SSLParameters params, SSLParameters defaults) {
        String[] groups = p256Last(defaults.getNamedGroups());
        if (groups != null) params.setNamedGroups(groups);
    }

    /**
     * Puts {@code secp256r1} last in {@code socket}'s named groups: those it already has, else
     * {@code context}'s defaults.
     *
     * @param socket the socket, before its handshake
     * @param context the context the socket came from
     */
    public static void p256Last(SSLSocket socket, SSLContext context) {
        SSLParameters params = socket.getSSLParameters();
        SSLParameters source = params.getNamedGroups() != null ? params : context.getDefaultSSLParameters();
        String[] groups = p256Last(source.getNamedGroups());
        if (groups == null) return;
        params.setNamedGroups(groups);
        socket.setSSLParameters(params);
    }
}
