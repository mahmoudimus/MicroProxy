package org.microproxy;

import java.net.InetAddress;
import java.util.Locale;
import org.microproxy.dns.DnsMessage;

/**
 * Hosts in the one spelling to compare: a client may write {@code ADS.example.com.} for {@code
 * ads.example.com}, and {@code 0:0:0:0:0:0:0:1} for {@code ::1}. For filters and rules that judge a
 * request by its host. What goes to the server is for the caller to leave as it was.
 *
 * <p>Nothing is looked up or decoded, and an IPv4 address is known in its usual form only: to refuse
 * an address, whatever it is written as, use a {@link DestinationPolicy}.
 */
public final class HostNames {

    private HostNames() {}

    /**
     * {@code host} to compare: a name in lower case without one final dot, which only says that the
     * name is complete, and an IPv6 address in its shortest form (RFC 5952; an IPv4-mapped one as
     * the IPv4 address it is). Its zone follows a {@code %}, also when a URI's {@code %25} was there,
     * and is kept as it is written otherwise: interface names have a case. A port or brackets are not looked for: a host with them is an authority ({@link #ofAuthority}).
     *
     * @param host a name or an address, without a port or brackets, not null
     * @return the host to compare; {@code "."} stays, rather than become the empty text of no host
     */
    public static String of(String host) {
        if (host.indexOf(':') >= 0) {
            int zone = host.indexOf('%');
            String address = zone < 0 ? host : host.substring(0, zone);
            InetAddress parsed = DestinationPolicy.parseLiteral(address);
            String text = parsed == null ? address.toLowerCase(Locale.ROOT) : new DnsMessage.Address(parsed).text();
            if (zone < 0) return text;
            // (RFC 6874: a URI has %25 for the % before the zone.)
            return text + "%" + host.substring(host.startsWith("%25", zone) && host.length() > zone + 3 ? zone + 3 : zone + 1);
        }
        String h = host.toLowerCase(Locale.ROOT);
        return h.length() > 1 && h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
    }

    /**
     * {@code host:port} with the host to compare ({@link #of}), an IPv6 address in brackets.
     *
     * @param host a name or an address, without brackets
     * @param port the port
     * @return the authority
     */
    public static String authority(String host, int port) {
        return bracketed(of(host)) + ":" + port;
    }

    /**
     * An authority with its host to compare ({@link #of}); its port, if it has one, as it was.
     *
     * @param authority {@code host}, {@code host:port}, {@code [v6]} or {@code [v6]:port}
     * @return the authority
     */
    public static String ofAuthority(String authority) {
        int close = authority.startsWith("[") ? authority.indexOf(']') : -1;
        if (close > 0) return bracketed(of(authority.substring(1, close))) + authority.substring(close + 1);
        int colon = authority.lastIndexOf(':');
        return colon < 0 ? of(authority) : of(authority.substring(0, colon)) + authority.substring(colon);
    }

    private static String bracketed(String host) {
        return host.indexOf(':') >= 0 ? "[" + host + "]" : host;
    }
}
