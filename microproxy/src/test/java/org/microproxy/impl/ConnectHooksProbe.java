package org.microproxy.impl;

import java.time.Duration;
import org.microproxy.HttpProxyServer;

/** Lets tests say how long others wait for the filters that decide on an HTTP/3 connection, and look at who waits. */
public final class ConnectHooksProbe {

    private ConnectHooksProbe() {}

    /** Sets {@link Http3Origins#decisionNanos}; null for what it is without tests. */
    public static void decision(Duration wait) {
        Http3Origins.decisionNanos = wait == null ? Http3Origins.DECISION_NANOS : wait.toNanos();
    }

    private static Http3Origins origins(HttpProxyServer proxy) {
        return ((DefaultHttpProxyServer) proxy).http3Origins;
    }

    /** How many exchanges wait for an HTTP/3 connection that another makes. */
    public static int waiting(HttpProxyServer proxy) {
        return origins(proxy).waiting();
    }

    /** How many HTTP/3 connections are kept that have ended. */
    public static int endedKept(HttpProxyServer proxy) {
        return origins(proxy).endedKept();
    }

    /** How many that gave their place to another are still open. */
    public static int replaced(HttpProxyServer proxy) {
        return origins(proxy).replacedOpen();
    }

    /** Lets the time of the filters that decide now, and of all after them, be over. */
    public static void expire(HttpProxyServer proxy) {
        Http3Origins.decisionNanos = 0;
        origins(proxy).lookAgain();
    }

    /** Runs {@code hook} as an HTTP/3 connection to a server has been registered, before it starts; null for none. */
    public static void registered(Runnable hook) {
        Http3Origins.registered = hook;
    }

    /** Closes all HTTP/3 connections to servers, as the proxy does when it stops. */
    public static void closeAll(HttpProxyServer proxy) {
        origins(proxy).closeAll();
    }

    /** How many HTTP/3 connections exchanges can find. */
    public static int shared(HttpProxyServer proxy) {
        return origins(proxy).connections().size();
    }
}
