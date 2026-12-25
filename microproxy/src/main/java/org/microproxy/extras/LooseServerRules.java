package org.microproxy.extras;

import java.util.ArrayList;
import java.util.List;
import org.microproxy.HttpFiltersChain;
import org.microproxy.HttpFiltersSource;

/**
 * Finds the rules that send something to a server, and look for its name in a way that also finds a name
 * that somebody else can register.
 */
public final class LooseServerRules {

    private LooseServerRules() {}

    /**
     * A rule that somebody else's server can be found by. It has no value that a rule sends.
     *
     * @param setting the property the rule was given with
     * @param allows what that server gets, or keeps from the filters
     * @param restore how to write the rule
     */
    public record Loose(String setting, String allows, String restore) {}

    /**
     * The rules in {@code source} that send something to such servers.
     *
     * @param source the proxy's filters
     * @return one for each; empty if there is no such rule
     */
    public static List<Loose> of(HttpFiltersSource source) {
        List<Loose> out = new ArrayList<>();
        find(source, out);
        return out;
    }

    /**
     * The patterns for hosts whose TLS is left closed: whoever has a server that one of them finds keeps
     * what clients send there from the filters.
     *
     * @param patterns the patterns, searched for in {@code host:port}
     * @return one for each; empty if there is no such pattern
     */
    public static List<Loose> ofIgnoredHosts(List<String> patterns) {
        return patterns.stream().filter(p -> !ServerNames.wholeHostAndPort(p)).map(p -> new Loose("ignore_hosts",
                "servers that others can name so that " + HttpLogger.printable(p) + " finds them are not intercepted either,"
                        + " as bank.test is found in bank.test.evil.example",
                "write the host whole, as in ^(.+\\.)?bank\\.test:443$")).toList();
    }

    /**
     * The patterns for hosts whose connections go past the HTTP filters.
     *
     * @param setting the property the patterns were given with
     * @param patterns the patterns, searched for in a host's name
     * @return one for each; empty if there is no such pattern
     */
    public static List<Loose> ofTcpHosts(String setting, List<String> patterns) {
        return patterns.stream().filter(p -> !ServerNames.wholeHost(p)).map(p -> new Loose(setting,
                "connections to servers that others can name so that " + HttpLogger.printable(p) + " finds them go past the HTTP"
                        + " filters, too, as bank.test is found in bank.test.evil.example",
                "write the host whole, as in ^(.+\\.)?bank\\.test$")).toList();
    }

    private static void find(HttpFiltersSource source, List<Loose> out) {
        switch (source) {
            case HttpFiltersChain chain -> chain.sources().forEach(s -> find(s, out));
            case ModifyHeaders h -> h.rules().stream().filter(ModifyHeaders.Rule::inserts)
                    .forEach(r -> say("modify_headers", "the header " + r.name(), r.filter(), out));
            case ModifyBody b -> b.rules().forEach(r -> say("modify_body", "its replacement", r.filter(), out));
            case MapRemote m -> m.rules().forEach(r -> say("map_remote", "its request", r.filter(), out));
            case StickyCookie c -> say("stickycookie", "cookies", c.filter(), out);
            case RewriteRules w -> w.looseUrls().forEach(u -> out.add(new Loose("RewriteRules", "a request header is also set for"
                    + " servers that others can name so that " + HttpLogger.printable(u) + " matches", "write the host whole, its"
                    + " dots escaped, and a slash after it, as in https://bank\\.test/.*")));
            case null, default -> { }
        }
    }

    private static void say(String setting, String what, FlowFilter filter, List<Loose> out) {
        for (String part : filter.looseParts()) {
            out.add(new Loose(setting, what + " is also for servers that others can name so that " + HttpLogger.printable(part)
                    + " finds them, as bank.test is found in bank.test.evil.example",
                    "write " + (part.startsWith("~u") ? "the host whole, as in ~u ^https://bank\\.test/"
                            : "~d bank.test for a host and its subdomains, or ~d ^bank\\.test$ for it alone")));
        }
    }
}
