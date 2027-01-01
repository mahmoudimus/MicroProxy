package org.microproxy.impl;

import java.util.Set;
import org.microproxy.HttpProxyServer;
import org.microproxy.HttpProxyServerBootstrap;

/** What goes with groups, for tests of other packages. */
public final class GroupRulesProbe {

    private GroupRulesProbe() {}

    /** Has the proxy take this for Java {@code feature}; 0 for what it is. */
    public static void java(int feature) {
        GroupRules.javaForTests = feature;
    }

    /** What the settings have that does not go with groups. */
    public static Set<String> refused(HttpProxyServerBootstrap b) {
        return GroupRules.refused((DefaultHttpProxyServerBootstrap) b);
    }

    public static Set<String> flags() {
        return GroupRules.FLAGS;
    }

    /** Of the settings in use. */
    public static long version(HttpProxyServer server) {
        return ((DefaultHttpProxyServer) server).version();
    }

    public static boolean allowsTrace(HttpProxyServer server) {
        return ((DefaultHttpProxyServer) server).live().config.allowTrace;
    }
}
