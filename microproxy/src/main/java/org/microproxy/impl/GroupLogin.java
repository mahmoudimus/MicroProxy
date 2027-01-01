package org.microproxy.impl;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import org.microproxy.Group;
import org.microproxy.Groups;
import org.microproxy.ProxyAuthenticator;
import org.microproxy.http.HttpHeaderNames;
import org.microproxy.http.HttpRequest;

/**
 * The login of one request where the clients of {@linkplain Group groups} log in: it was accepted, as the connection's group. It is the
 * request's, never the connection's, whose streams may be those of several users of the group.
 *
 * @param live what the request goes by: the settings of its group
 * @param user who it is
 * @param password the password
 */
record GroupLogin(LiveSettings live, String user, String password) {

    /** What a client without a group, or with another's login, is told of the proxy: the same for all. */
    static final String CHALLENGE = "Basic realm=\"Restricted Files\"";

    /**
     * How many refused logins a connection may have, and then it ends. A browser that finds out with several requests at once
     * that it has to log in should get along with one connection, and whoever guesses should need many.
     */
    static final int MOST_REFUSED = 16;

    /** A user of a group, for the limits on client connections: one of the same name elsewhere is somebody else. */
    record User(Group group, String name) {}

    /** What a request says of who it is, before anybody was asked. */
    record Said(String user, String password) {

        /** Which one it is, to be compared ({@link MessageDigest#isEqual}); it says nothing of the password. */
        byte[] digest() {
            try {
                MessageDigest sha = MessageDigest.getInstance("SHA-256");
                byte[] name = user.getBytes(StandardCharsets.UTF_8);
                sha.update(java.nio.ByteBuffer.allocate(4).putInt(name.length).array());
                sha.update(name);
                return sha.digest(password.getBytes(StandardCharsets.UTF_8));
            } catch (NoSuchAlgorithmException e) {
                throw new AssertionError("SHA-256 is required by the JDK", e);
            }
        }

        @Override
        public String toString() {
            return "a login";
        }
    }

    /** Takes the login out of {@code request}, as nobody else is to see it; null if it has none, several, or none that can be read. */
    static Said taken(HttpRequest request) {
        List<String> given = request.headers().getAll(HttpHeaderNames.PROXY_AUTHORIZATION);
        Said[] said = new Said[1];
        if (given.size() == 1) {
            // (Read as for any other proxy.)
            ProxyAuthenticator reads = (user, password) -> {
                said[0] = new Said(user, password);
                return true;
            };
            reads.authenticate(request, null);
        }
        request.headers().remove(HttpHeaderNames.PROXY_AUTHORIZATION);
        return said[0];
    }

    /** Whether {@code now}, other settings than those it was accepted by, would accept it for the same group, from {@code client}. */
    boolean holds(LiveSettings now, java.net.InetSocketAddress client) {
        Group group = live.group.group();
        Groups.Login login = now.groups.byLogin(group, user, password).orElse(null);
        return login != null && login.group().equals(group) && login.binding().permitsSource(client);
    }

    /** {@return nothing of who it is} */
    @Override
    public String toString() {
        return "a login of the group " + live.group.group();
    }
}
