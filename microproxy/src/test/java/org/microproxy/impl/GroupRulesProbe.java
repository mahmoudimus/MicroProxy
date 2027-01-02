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

    /** Has other settings go with groups, as they may one day. */
    public static void anySettings() {
        GroupRules.anySettingsForTests = true;
    }

    /** How often groups are asked for, and how long they may give no answer. */
    public static void watch(java.time.Duration every, java.time.Duration silence) {
        GroupConnections.everyNanos = every.toNanos();
        GroupConnections.silenceNanos = silence.toNanos();
    }

    /** How long groups have for an answer, in a proxy that is started or loaded again from now on; null for what it is without tests. */
    public static void answers(java.time.Duration within) {
        GroupAnswers.withinForTests = within == null ? 0 : within.toNanos();
    }

    /** How many client connections are {@code group}'s now. */
    public static int connections(HttpProxyServer server, org.microproxy.Group group) {
        return ((DefaultHttpProxyServer) server).groupConnections.connections(group);
    }

    /** How many client connections there are now, whosever they are. */
    public static int clients(HttpProxyServer server) {
        return ((DefaultHttpProxyServer) server).connections.size();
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
