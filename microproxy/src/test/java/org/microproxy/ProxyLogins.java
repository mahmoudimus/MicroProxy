package org.microproxy;

import java.util.ArrayList;
import java.util.List;

/**
 * Many ways to write the URL of a proxy with a login, right and wrong, made of parts. The user and the password hold
 * {@link #USER} and {@link #PASSWORD}, by which a test finds them in whatever is shown.
 */
public final class ProxyLogins {

    public static final String USER = "qzu";
    public static final String PASSWORD = "qzp";

    private ProxyLogins() {}

    /** Whether {@code shown} has a part of a login, in any case. */
    public static boolean has(String shown) {
        String s = String.valueOf(shown).toLowerCase(java.util.Locale.ROOT);
        return s.contains(USER) || s.contains(PASSWORD);
    }

    /** The {@link #spellings()}, each alone, and some of them next to others in a list. */
    public static List<String> listed() {
        List<String> all = new ArrayList<>(spellings());
        List<String> alone = List.copyOf(all);
        for (int i = 0; i < alone.size(); i += 7) {
            all.add(alone.get(i) + ",http://b.test");
            all.add("http://b.test," + alone.get(i));
            all.add("http://qzu:qzp@b.test," + alone.get(i) + ",http://qzu:qzp@b.test");
        }
        return all;
    }

    public static List<String> spellings() {
        List<String> logins = new ArrayList<>(List.of("qzu", "--qzu", "qzu://qzp", "qzu:x://qzp", "qzu?bad qzp", "%71zu:%71zp", "qz u:qzp"));
        for (String password : List.of("qzp", "qzp/qzp", "12/qzp", "qzp?qzp", "qzp#qzp", "qzp@qzp", "qzp,qzp", "qzp%qzp", "qzp%2Fqzp", "qzp qzp",
                "qzp:qzp", "//qzp", "[qzp", "qzp\\qzp")) {
            logins.add("qzu:" + password);
            logins.add("--qzu:" + password);
        }
        List<String> all = new ArrayList<>();
        for (String scheme : List.of("", "http://", "HTTP://", "h2c://", "socks5://", "ftp://", "http:/", "//", "://", "agent:", "agent:x://", "reverse:http://",
                "--", "x-y.z+1://", "1x://")) {
            for (String login : logins) {
                for (String host : List.of("h.test", "H.test", "[::1]", "[fe80::1%eth0]", "")) {
                    for (String port : List.of("", ":81", ":0x5", ":99999")) all.add(scheme + login + "@" + host + port);
                }
            }
        }
        return all;
    }
}
