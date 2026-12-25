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
     * What to say about the rules in {@code source}, a sentence for each. It has no value that a rule sends.
     *
     * @param source the proxy's filters
     * @return the sentences; empty if there is no such rule
     */
    public static List<String> of(HttpFiltersSource source) {
        List<String> out = new ArrayList<>();
        find(source, out);
        return out;
    }

    /**
     * What to say about patterns for hosts whose TLS is left closed: whoever has a server that one of them finds keeps
     * what clients send there from the filters.
     *
     * @param patterns the patterns, searched for in {@code host:port}
     * @return the sentences; empty if there is no such pattern
     */
    public static List<String> ofIgnoredHosts(List<String> patterns) {
        List<String> out = new ArrayList<>();
        for (String p : patterns) {
            if (ServerNames.wholeHostAndPort(p)) continue;
            out.add("ignore_hosts: servers that others can name so that " + HttpLogger.printable(p)
                    + " finds them are not intercepted either, as bank.test is found in bank.test.evil.example; write the host whole,"
                    + " as in ^(.+\\.)?bank\\.test:443$");
        }
        return out;
    }

    /**
     * What to say about patterns for hosts whose connections go past the HTTP filters.
     *
     * @param option the option's name, for the sentences
     * @param patterns the patterns, searched for in a host's name
     * @return the sentences; empty if there is no such pattern
     */
    public static List<String> ofTcpHosts(String option, List<String> patterns) {
        List<String> out = new ArrayList<>();
        for (String p : patterns) {
            if (ServerNames.wholeHost(p)) continue;
            out.add(option + ": connections to servers that others can name so that " + HttpLogger.printable(p)
                    + " finds them go past the HTTP filters, too, as bank.test is found in bank.test.evil.example; write the host"
                    + " whole, as in ^(.+\\.)?bank\\.test$");
        }
        return out;
    }

    private static void find(HttpFiltersSource source, List<String> out) {
        switch (source) {
            case HttpFiltersChain chain -> chain.sources().forEach(s -> find(s, out));
            case ModifyHeaders h -> h.rules().stream().filter(ModifyHeaders.Rule::inserts)
                    .forEach(r -> say("modify_headers", "the header " + r.name(), r.filter(), out));
            case ModifyBody b -> b.rules().forEach(r -> say("modify_body", "its replacement", r.filter(), out));
            case MapRemote m -> m.rules().forEach(r -> say("map_remote", "its request", r.filter(), out));
            case StickyCookie c -> say("stickycookie", "cookies", c.filter(), out);
            case RewriteRules w -> w.looseUrls().forEach(u -> out.add("RewriteRules: a request header is also set for servers"
                    + " that others can name so that " + u + " matches; write the host whole, its dots escaped, and a slash after"
                    + " it, as in https://bank\\.test/.*"));
            case null, default -> { }
        }
    }

    private static void say(String option, String what, FlowFilter filter, List<String> out) {
        for (String part : filter.looseParts()) {
            out.add(option + ": " + what + " is also for servers that others can name so that " + HttpLogger.printable(part)
                    + " finds them, as bank.test is found in bank.test.evil.example; write "
                    + (part.startsWith("~u") ? "the host whole, as in ~u ^https://bank\\.test/"
                            : "~d bank.test for a host and its subdomains, or ~d ^bank\\.test$ for it alone"));
        }
    }
}
